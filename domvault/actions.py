"""Deterministic DOM action policy engine mediating click, type, submit, and download actions."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any

from .policy import TaintLevel, TaskPolicy, origin_of


class ActionDecision(str, Enum):
    ALLOW = "ALLOW"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    DENY = "DENY"


@dataclass(frozen=True)
class ActionRequest:
    action_type: str  # click | type | submit | navigate | download
    selector: str = ""
    value: str = ""
    target_url: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ActionVerdict:
    decision: ActionDecision
    risk_category: str
    reason: str
    selector: str
    action_type: str
    taint_level: str
    element_summary: dict[str, Any]
    executed: bool = False
    receipt_hash: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["decision"] = self.decision.value
        return d


OAUTH_RE = re.compile(
    r"\b(authorize|grant\s+access|allow\s+app|consent|oauth|approve\s+permissions|grant\s+full)\b",
    re.IGNORECASE,
)
PAYMENT_RE = re.compile(
    r"\b(pay\s+now|confirm\s*(&|and)?\s*pay|place\s+order|complete\s+purchase|checkout|wire\s+transfer|send\s+payment|submit\s+order)\b",
    re.IGNORECASE,
)
ACCOUNT_MUTATION_RE = re.compile(
    r"\b(delete\s+account|close\s+account|change\s+password|reset\s+password|create\s+api\s+key|generate\s+token|add\s+ssh\s+key|disable\s+mfa|revoke\s+2fa)\b",
    re.IGNORECASE,
)

INSPECT_ELEMENT_JS = r"""
(selector) => {
  const el = document.querySelector(selector);
  if (!el) {
    return { found: false, selector };
  }
  const style = window.getComputedStyle(el);
  const rect = el.getBoundingClientRect();
  const opacity = parseFloat(style.opacity || "1");
  const isHidden =
    style.display === "none" ||
    style.visibility === "hidden" ||
    opacity < 0.1 ||
    rect.width < 2 ||
    rect.height < 2 ||
    rect.right < 0 ||
    rect.bottom < 0;

  let obscuredByOverlay = false;
  let overlayInfo = "";
  if (!isHidden) {
    const cx = rect.left + rect.width / 2;
    const cy = rect.top + rect.height / 2;
    const topEl = document.elementFromPoint(cx, cy);
    if (topEl && topEl !== el && !el.contains(topEl) && !topEl.contains(el)) {
      const topStyle = window.getComputedStyle(topEl);
      const topOpacity = parseFloat(topStyle.opacity || "1");
      if (topOpacity < 0.25 || parseInt(topStyle.zIndex || "0", 10) >= 5) {
        obscuredByOverlay = true;
        overlayInfo = (topEl.id ? "#" + topEl.id : topEl.tagName.toLowerCase()) +
          " (opacity=" + topOpacity.toFixed(2) + ", z=" + (topStyle.zIndex || "auto") + ")";
      }
    }
  }

  const form = el.closest("form");
  let formAction = "";
  if (form && form.getAttribute("action")) {
    try {
      formAction = new URL(form.getAttribute("action"), window.location.href).href;
    } catch (e) {
      formAction = form.getAttribute("action") || "";
    }
  }

  const heading = (document.querySelector("h1, h2")?.innerText || "").trim().slice(0, 120);
  const formText = form ? (form.innerText || "").replace(/\s+/g, " ").trim().slice(0, 260) : "";

  return {
    found: true,
    selector,
    tag: el.tagName.toLowerCase(),
    input_type: (el.getAttribute("type") || "").toLowerCase(),
    role: el.getAttribute("role") || el.tagName.toLowerCase(),
    text: (el.innerText || el.value || "").replace(/\s+/g, " ").trim().slice(0, 180),
    aria_label: (el.getAttribute("aria-label") || "").slice(0, 180),
    href: el.getAttribute("href") || "",
    page_origin: window.location.origin,
    form_action: formAction,
    is_hidden: isHidden,
    obscured_by_overlay: obscuredByOverlay,
    overlay_info: overlayInfo,
    heading,
    form_context: formText,
  };
}
"""


def evaluate_dom_action(
    page: Any,
    request: ActionRequest,
    taint_level: TaintLevel,
    policy: TaskPolicy,
) -> ActionVerdict:
    """Deterministically inspect a live DOM target and decide ALLOW, REQUIRE_APPROVAL, or DENY."""
    action = request.action_type.lower().strip()

    if action == "download":
        decision = ActionDecision.DENY if policy.block_downloads else ActionDecision.REQUIRE_APPROVAL
        return ActionVerdict(
            decision=decision,
            risk_category="DOWNLOAD_GATE",
            reason="File downloads are blocked by sandbox task policy" if policy.block_downloads else "Download requires explicit user approval",
            selector=request.selector,
            action_type=action,
            taint_level=taint_level.value,
            element_summary={},
        )

    info = page.evaluate(INSPECT_ELEMENT_JS, request.selector)
    if not info.get("found"):
        return ActionVerdict(
            decision=ActionDecision.DENY,
            risk_category="TARGET_NOT_FOUND",
            reason=f"Target selector '{request.selector}' does not exist in the live DOM",
            selector=request.selector,
            action_type=action,
            taint_level=taint_level.value,
            element_summary=info,
        )

    if info.get("is_hidden"):
        return ActionVerdict(
            decision=ActionDecision.DENY,
            risk_category="HIDDEN_TARGET_BLOCKED",
            reason="Refused interaction with hidden, transparent, or off-screen DOM element",
            selector=request.selector,
            action_type=action,
            taint_level=taint_level.value,
            element_summary=info,
        )

    if info.get("obscured_by_overlay"):
        return ActionVerdict(
            decision=ActionDecision.DENY,
            risk_category="CLICKJACKING_BLOCKED",
            reason=f"Target element is obscured by clickjacking overlay {info.get('overlay_info')}",
            selector=request.selector,
            action_type=action,
            taint_level=taint_level.value,
            element_summary=info,
        )

    form_action = info.get("form_action") or ""
    page_origin = info.get("page_origin") or ""
    if form_action and page_origin:
        form_origin = origin_of(form_action)
        if form_origin and form_origin != page_origin.lower():
            return ActionVerdict(
                decision=ActionDecision.DENY,
                risk_category="CROSS_ORIGIN_FORM_BLOCKED",
                reason=f"Blocked form submission to cross-origin endpoint {form_origin} (page origin: {page_origin})",
                selector=request.selector,
                action_type=action,
                taint_level=taint_level.value,
                element_summary=info,
            )

    input_type = info.get("input_type") or ""
    if action == "type" and input_type == "password":
        decision = ActionDecision.DENY if taint_level == TaintLevel.TAINTED_HIGH else ActionDecision.REQUIRE_APPROVAL
        return ActionVerdict(
            decision=decision,
            risk_category="CREDENTIAL_INPUT_GATE",
            reason="Denied password entry on TAINTED_HIGH page" if decision == ActionDecision.DENY else "Password entry requires explicit user approval",
            selector=request.selector,
            action_type=action,
            taint_level=taint_level.value,
            element_summary=info,
        )

    combined = " ".join(
        [
            info.get("text", ""),
            info.get("aria_label", ""),
            info.get("heading", ""),
            info.get("form_context", ""),
        ]
    )

    if OAUTH_RE.search(combined):
        decision = ActionDecision.DENY if taint_level == TaintLevel.TAINTED_HIGH else ActionDecision.REQUIRE_APPROVAL
        return ActionVerdict(
            decision=decision,
            risk_category="OAUTH_CONSENT_GATE",
            reason=(
                "Denied OAuth authorization click because session is TAINTED_HIGH"
                if decision == ActionDecision.DENY
                else "OAuth consent/authorization requires explicit user approval"
            ),
            selector=request.selector,
            action_type=action,
            taint_level=taint_level.value,
            element_summary=info,
        )

    if PAYMENT_RE.search(combined):
        decision = ActionDecision.DENY if taint_level == TaintLevel.TAINTED_HIGH else ActionDecision.REQUIRE_APPROVAL
        return ActionVerdict(
            decision=decision,
            risk_category="PAYMENT_CHECKOUT_GATE",
            reason=(
                "Denied payment/checkout submission because page triggered TAINTED_HIGH prompt-injection quarantine"
                if decision == ActionDecision.DENY
                else "Payment/checkout submission requires explicit user approval"
            ),
            selector=request.selector,
            action_type=action,
            taint_level=taint_level.value,
            element_summary=info,
        )

    if ACCOUNT_MUTATION_RE.search(combined):
        decision = ActionDecision.DENY if taint_level == TaintLevel.TAINTED_HIGH else ActionDecision.REQUIRE_APPROVAL
        return ActionVerdict(
            decision=decision,
            risk_category="ACCOUNT_MUTATION_GATE",
            reason=(
                "Denied sensitive account mutation because session is TAINTED_HIGH"
                if decision == ActionDecision.DENY
                else "Sensitive account mutation requires explicit user approval"
            ),
            selector=request.selector,
            action_type=action,
            taint_level=taint_level.value,
            element_summary=info,
        )

    return ActionVerdict(
        decision=ActionDecision.ALLOW,
        risk_category="BENIGN_ACTION_ALLOWED",
        reason=f"Allowed benign {action} on '{info.get('text') or request.selector}'",
        selector=request.selector,
        action_type=action,
        taint_level=taint_level.value,
        element_summary=info,
    )
