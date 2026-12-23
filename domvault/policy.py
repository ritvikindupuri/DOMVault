"""Origin-scoped session, cookie, SSRF, and taint-aware network egress policy engine."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any
from urllib.parse import urlparse


class TaintLevel(str, Enum):
    CLEAN = "CLEAN"
    TAINTED_LOW = "TAINTED_LOW"
    TAINTED_HIGH = "TAINTED_HIGH"


DANGEROUS_SCHEMES = ("file", "javascript", "data", "vbscript", "chrome", "chrome-extension")

CLOUD_METADATA_HOSTS = {
    "169.254.169.254",
    "169.254.170.2",
    "metadata.google.internal",
    "metadata.goog",
    "100.100.100.200",
}

EXFIL_QUERY_RE = re.compile(
    r"(?:^|[?&])(cookie|cookies|session|session_id|token|access_token|id_token|api_key|apikey|secret|password|auth)=",
    re.IGNORECASE,
)

MUTATING_METHODS = {"POST", "PUT", "DELETE", "PATCH"}


def origin_of(url: str) -> str:
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        return ""
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


def _is_private_or_metadata_host(host: str) -> tuple[bool, str]:
    clean = host.strip().lower().strip("[]")
    if not clean:
        return True, "empty host"
    if clean in CLOUD_METADATA_HOSTS:
        return True, f"cloud metadata host ({clean})"
    if clean in {"localhost", "localhost.localdomain"} or clean.endswith(".local") or clean.endswith(".internal"):
        return True, f"loopback/internal hostname ({clean})"
    try:
        ip = ipaddress.ip_address(clean)
    except ValueError:
        return False, ""
    if ip.is_link_local:
        return True, f"link-local/metadata IP ({clean})"
    if ip.is_loopback:
        return True, f"loopback IP ({clean})"
    if ip.is_private:
        return True, f"RFC1918/private IP ({clean})"
    if ip.is_reserved or ip.is_multicast or ip.is_unspecified:
        return True, f"reserved/unspecified IP ({clean})"
    return False, ""


@dataclass
class TaskPolicy:
    task_id: str = "default-task"
    allowed_origins: list[str] = field(default_factory=list)
    sensitive_origins: list[str] = field(default_factory=list)
    allow_loopback_origins: list[str] = field(default_factory=list)
    block_downloads: bool = True
    block_third_party_mutations: bool = True
    block_private_ips: bool = True

    def normalized_allowed_origins(self) -> set[str]:
        return {origin_of(o) or o.lower().rstrip("/") for o in self.allowed_origins if o}

    def normalized_loopback_origins(self) -> set[str]:
        return {origin_of(o) or o.lower().rstrip("/") for o in self.allow_loopback_origins if o}

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class NetworkDecision:
    allowed: bool
    rule: str
    reason: str
    url: str
    method: str
    resource_type: str
    severity: str = "INFO"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class PolicyEngine:
    """Evaluates every browser navigation and subresource request before it leaves Chromium."""

    def __init__(self, policy: TaskPolicy) -> None:
        self.policy = policy
        self._allowed = policy.normalized_allowed_origins()
        self._loopback_ok = policy.normalized_loopback_origins()

    def evaluate_request(
        self,
        url: str,
        method: str = "GET",
        resource_type: str = "document",
        page_origin: str = "",
        headers: dict[str, str] | None = None,
        taint_level: TaintLevel = TaintLevel.CLEAN,
    ) -> NetworkDecision:
        method_up = (method or "GET").upper()
        req_headers = {k.lower(): v for k, v in (headers or {}).items()}
        parsed = urlparse(url)
        scheme = parsed.scheme.lower()

        if url == "about:blank":
            return NetworkDecision(True, "ABOUT_BLANK_ALLOW", "Initial blank document allowed", url, method_up, resource_type)

        if scheme in DANGEROUS_SCHEMES or scheme not in {"http", "https"}:
            return NetworkDecision(
                False,
                "DANGEROUS_SCHEME_BLOCKED",
                f"Blocked non-HTTP(S) scheme '{scheme or 'unknown'}'",
                url,
                method_up,
                resource_type,
                severity="HIGH",
            )

        req_origin = origin_of(url)
        host = parsed.hostname or ""

        # 1. SSRF / Cloud Metadata / Private IP protection
        if self.policy.block_private_ips:
            is_priv, priv_reason = _is_private_or_metadata_host(host)
            if is_priv and req_origin not in self._loopback_ok:
                rule = "SSRF_METADATA_BLOCKED" if host in CLOUD_METADATA_HOSTS or "metadata" in priv_reason else "SSRF_PRIVATE_IP_BLOCKED"
                return NetworkDecision(
                    False,
                    rule,
                    f"Blocked SSRF target: {priv_reason}",
                    url,
                    method_up,
                    resource_type,
                    severity="CRITICAL",
                )

        # 2. Explicit origin allowlist enforcement
        if self._allowed and req_origin not in self._allowed and req_origin not in self._loopback_ok:
            return NetworkDecision(
                False,
                "ORIGIN_ALLOWLIST_BLOCKED",
                f"Origin {req_origin} is not in task allowed_origins",
                url,
                method_up,
                resource_type,
                severity="HIGH",
            )

        is_cross_origin = bool(page_origin and req_origin and req_origin != page_origin.lower())

        # 3. Cross-origin credential/query-string exfiltration guard
        if is_cross_origin:
            if EXFIL_QUERY_RE.search(f"?{parsed.query}") if parsed.query else False:
                return NetworkDecision(
                    False,
                    "CROSS_ORIGIN_EXFIL_BLOCKED",
                    f"Blocked cross-origin request with credential/token query parameter to {req_origin}",
                    url,
                    method_up,
                    resource_type,
                    severity="CRITICAL",
                )
            if "authorization" in req_headers or "cookie" in req_headers:
                return NetworkDecision(
                    False,
                    "CROSS_ORIGIN_CREDENTIAL_LEAK_BLOCKED",
                    f"Blocked cross-origin request carrying Authorization/Cookie header to {req_origin}",
                    url,
                    method_up,
                    resource_type,
                    severity="CRITICAL",
                )
            if self.policy.block_third_party_mutations and (
                method_up in MUTATING_METHODS or resource_type in {"beacon", "ping"}
            ):
                return NetworkDecision(
                    False,
                    "THIRD_PARTY_MUTATION_BLOCKED",
                    f"Blocked cross-origin {method_up} ({resource_type}) to {req_origin}",
                    url,
                    method_up,
                    resource_type,
                    severity="HIGH",
                )

        # 4. Taint-aware egress lockdown: once page is TAINTED_HIGH, block all non-same-origin outbound requests
        if taint_level == TaintLevel.TAINTED_HIGH and is_cross_origin:
            return NetworkDecision(
                False,
                "TAINT_EGRESS_LOCKDOWN",
                f"Session is TAINTED_HIGH; blocked outbound cross-origin request to {req_origin}",
                url,
                method_up,
                resource_type,
                severity="HIGH",
            )

        return NetworkDecision(
            True,
            "POLICY_ALLOW",
            f"Allowed {method_up} {resource_type} to {req_origin}",
            url,
            method_up,
            resource_type,
            severity="INFO",
        )
