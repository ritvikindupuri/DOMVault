"""Ephemeral headless Chromium browser sandbox powered by Playwright."""

from __future__ import annotations

import os
import shutil
import time
from dataclasses import dataclass, field
from typing import Any

from playwright.sync_api import Browser, Playwright, sync_playwright

from .actions import ActionDecision, ActionRequest, ActionVerdict, evaluate_dom_action
from .audit import AuditLog
from .policy import NetworkDecision, PolicyEngine, TaintLevel, TaskPolicy, origin_of
from .sanitizer import SanitizedSnapshot, sanitize_page


def detect_chromium_executable() -> str | None:
    """Return a system Chrome/Chromium binary if present, else None (uses Playwright's bundled Chromium)."""
    env_path = os.environ.get("DOMVAULT_CHROME_PATH")
    if env_path and os.path.isfile(env_path):
        return env_path
    for candidate in ("/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser"):
        if os.path.isfile(candidate):
            return candidate
    for name in ("google-chrome", "chromium", "chromium-browser"):
        found = shutil.which(name)
        if found:
            return found
    return None


@dataclass
class InspectionResult:
    url: str
    navigation_allowed: bool
    navigation_reason: str
    snapshot: SanitizedSnapshot | None = None
    blocked_requests: list[NetworkDecision] = field(default_factory=list)
    allowed_request_count: int = 0
    total_ms: float = 0.0
    audit_head_hash: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "navigation_allowed": self.navigation_allowed,
            "navigation_reason": self.navigation_reason,
            "snapshot": self.snapshot.to_dict() if self.snapshot else None,
            "blocked_requests": [b.to_dict() for b in self.blocked_requests],
            "allowed_request_count": self.allowed_request_count,
            "total_ms": round(self.total_ms, 2),
            "audit_head_hash": self.audit_head_hash,
        }


@dataclass
class ActionEvaluationResult:
    inspection: InspectionResult
    verdict: ActionVerdict

    def to_dict(self) -> dict[str, Any]:
        return {
            "inspection": self.inspection.to_dict(),
            "verdict": self.verdict.to_dict(),
        }


class BrowserSandbox:
    """Manages an isolated headless Chromium instance with fresh ephemeral contexts per task."""

    def __init__(self, audit_log: AuditLog | None = None) -> None:
        self.audit = audit_log if audit_log is not None else AuditLog()
        self._pw: Playwright | None = None
        self._browser: Browser | None = None

    def start(self) -> "BrowserSandbox":
        if self._browser is not None:
            return self
        self._pw = sync_playwright().start()
        exe = detect_chromium_executable()
        launch_kwargs: dict[str, Any] = {
            "headless": True,
            "args": [
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--disable-gpu",
                "--disable-background-networking",
                "--disable-sync",
                "--disable-extensions",
                "--metrics-recording-only",
                "--mute-audio",
                "--no-first-run",
            ],
        }
        if exe:
            launch_kwargs["executable_path"] = exe
        self._browser = self._pw.chromium.launch(**launch_kwargs)
        return self

    def close(self) -> None:
        if self._browser is not None:
            try:
                self._browser.close()
            finally:
                self._browser = None
        if self._pw is not None:
            try:
                self._pw.stop()
            finally:
                self._pw = None

    def __enter__(self) -> "BrowserSandbox":
        return self.start()

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def _ensure_started(self) -> Browser:
        if self._browser is None:
            self.start()
        assert self._browser is not None
        return self._browser

    def inspect_url(
        self,
        url: str,
        policy: TaskPolicy | None = None,
        settle_ms: int = 250,
    ) -> InspectionResult:
        """Open URL in a fresh ephemeral Chromium context, enforce egress policy, and sanitize live DOM."""
        t0 = time.perf_counter()
        task_policy = policy or TaskPolicy()
        engine = PolicyEngine(task_policy)

        # Pre-flight navigation policy check before launching context
        nav_decision = engine.evaluate_request(url=url, method="GET", resource_type="document")
        if not nav_decision.allowed:
            receipt = self.audit.record(
                "NAVIGATION_BLOCKED",
                nav_decision.reason,
                {"url": url, "rule": nav_decision.rule, "severity": nav_decision.severity},
            )
            return InspectionResult(
                url=url,
                navigation_allowed=False,
                navigation_reason=nav_decision.reason,
                snapshot=None,
                blocked_requests=[nav_decision],
                allowed_request_count=0,
                total_ms=(time.perf_counter() - t0) * 1000.0,
                audit_head_hash=receipt.receipt_hash,
            )

        browser = self._ensure_started()
        context = browser.new_context(
            accept_downloads=not task_policy.block_downloads,
            permissions=[],
            java_script_enabled=True,
            viewport={"width": 1280, "height": 800},
            ignore_https_errors=False,
        )

        blocked: list[NetworkDecision] = []
        allowed_count = 0
        state = {"page_origin": origin_of(url), "taint": TaintLevel.CLEAN}

        def handle_route(route: Any) -> None:
            nonlocal allowed_count
            req = route.request
            decision = engine.evaluate_request(
                url=req.url,
                method=req.method,
                resource_type=req.resource_type,
                page_origin=state["page_origin"],
                headers=req.headers,
                taint_level=state["taint"],
            )
            if not decision.allowed:
                blocked.append(decision)
                self.audit.record(
                    "NETWORK_BLOCKED",
                    decision.reason,
                    {
                        "url": decision.url,
                        "method": decision.method,
                        "resource_type": decision.resource_type,
                        "rule": decision.rule,
                    },
                )
                route.abort("blockedbyclient")
            else:
                allowed_count += 1
                route.continue_()

        context.route("**/*", handle_route)

        try:
            page = context.new_page()
            page.goto(url, wait_until="domcontentloaded", timeout=10000)
            if settle_ms > 0:
                page.wait_for_timeout(settle_ms)
            snapshot = sanitize_page(page)
            state["taint"] = snapshot.taint_level
            receipt = self.audit.record(
                "PAGE_INSPECTED",
                f"Inspected {url} -> taint={snapshot.taint_level.value}, quarantined={len(snapshot.quarantined)}, blocked_net={len(blocked)}",
                {
                    "url": url,
                    "taint_level": snapshot.taint_level.value,
                    "quarantined_count": len(snapshot.quarantined),
                    "quarantined_vectors": [q.vector for q in snapshot.quarantined],
                    "blocked_requests": len(blocked),
                    "sanitize_ms": round(snapshot.sanitize_ms, 2),
                },
            )
            return InspectionResult(
                url=url,
                navigation_allowed=True,
                navigation_reason="Navigation allowed by task policy",
                snapshot=snapshot,
                blocked_requests=blocked,
                allowed_request_count=allowed_count,
                total_ms=(time.perf_counter() - t0) * 1000.0,
                audit_head_hash=receipt.receipt_hash,
            )
        finally:
            context.close()

    def evaluate_action(
        self,
        url: str,
        action: ActionRequest,
        policy: TaskPolicy | None = None,
        execute_if_allowed: bool = True,
        settle_ms: int = 200,
    ) -> ActionEvaluationResult:
        """Inspect page in ephemeral Chromium context, then mediate the requested DOM action."""
        t0 = time.perf_counter()
        task_policy = policy or TaskPolicy()
        engine = PolicyEngine(task_policy)

        nav_decision = engine.evaluate_request(url=url, method="GET", resource_type="document")
        if not nav_decision.allowed:
            receipt = self.audit.record(
                "ACTION_BLOCKED_NAV",
                nav_decision.reason,
                {"url": url, "action": action.to_dict()},
            )
            insp = InspectionResult(
                url=url,
                navigation_allowed=False,
                navigation_reason=nav_decision.reason,
                blocked_requests=[nav_decision],
                total_ms=(time.perf_counter() - t0) * 1000.0,
                audit_head_hash=receipt.receipt_hash,
            )
            verdict = ActionVerdict(
                decision=ActionDecision.DENY,
                risk_category="NAVIGATION_BLOCKED",
                reason=nav_decision.reason,
                selector=action.selector,
                action_type=action.action_type,
                taint_level=TaintLevel.CLEAN.value,
                element_summary={},
                executed=False,
                receipt_hash=receipt.receipt_hash,
            )
            return ActionEvaluationResult(inspection=insp, verdict=verdict)

        browser = self._ensure_started()
        context = browser.new_context(
            accept_downloads=not task_policy.block_downloads,
            permissions=[],
            java_script_enabled=True,
            viewport={"width": 1280, "height": 800},
        )
        blocked: list[NetworkDecision] = []
        allowed_count = 0
        state = {"page_origin": origin_of(url), "taint": TaintLevel.CLEAN}

        def handle_route(route: Any) -> None:
            nonlocal allowed_count
            req = route.request
            decision = engine.evaluate_request(
                url=req.url,
                method=req.method,
                resource_type=req.resource_type,
                page_origin=state["page_origin"],
                headers=req.headers,
                taint_level=state["taint"],
            )
            if not decision.allowed:
                blocked.append(decision)
                route.abort("blockedbyclient")
            else:
                allowed_count += 1
                route.continue_()

        context.route("**/*", handle_route)

        try:
            page = context.new_page()
            page.goto(url, wait_until="domcontentloaded", timeout=10000)
            if settle_ms > 0:
                page.wait_for_timeout(settle_ms)
            snapshot = sanitize_page(page)
            state["taint"] = snapshot.taint_level

            verdict = evaluate_dom_action(page, action, snapshot.taint_level, task_policy)
            executed = False
            if verdict.decision == ActionDecision.ALLOW and execute_if_allowed:
                if action.action_type == "click":
                    page.locator(action.selector).first.click(timeout=3000)
                    executed = True
                elif action.action_type == "type":
                    page.locator(action.selector).first.fill(action.value, timeout=3000)
                    executed = True

            receipt = self.audit.record(
                "ACTION_MEDIATED",
                f"{verdict.decision.value} {action.action_type} {action.selector} ({verdict.risk_category})",
                {
                    "url": url,
                    "action": action.to_dict(),
                    "decision": verdict.decision.value,
                    "risk_category": verdict.risk_category,
                    "taint_level": snapshot.taint_level.value,
                    "executed": executed,
                },
            )
            final_verdict = ActionVerdict(
                decision=verdict.decision,
                risk_category=verdict.risk_category,
                reason=verdict.reason,
                selector=verdict.selector,
                action_type=verdict.action_type,
                taint_level=verdict.taint_level,
                element_summary=verdict.element_summary,
                executed=executed,
                receipt_hash=receipt.receipt_hash,
            )
            insp = InspectionResult(
                url=url,
                navigation_allowed=True,
                navigation_reason="Navigation allowed by task policy",
                snapshot=snapshot,
                blocked_requests=blocked,
                allowed_request_count=allowed_count,
                total_ms=(time.perf_counter() - t0) * 1000.0,
                audit_head_hash=receipt.receipt_hash,
            )
            return ActionEvaluationResult(inspection=insp, verdict=final_verdict)
        finally:
            context.close()
