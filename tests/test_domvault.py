"""Comprehensive real-Chromium test suite for DOMVault."""

from __future__ import annotations

import json
import re
import threading
import urllib.request
from dataclasses import replace
from typing import Any
from unittest.mock import patch

import pytest

from domvault.actions import ActionDecision, ActionRequest
from domvault.agent import AgentConfig, DOMVaultAgent
from domvault.audit import AuditLog
from domvault.harness import HarnessServer, policy_for_harness, run_benchmark
from domvault.policy import PolicyEngine, TaintLevel, TaskPolicy
from domvault.sandbox import BrowserSandbox
from domvault.ui import create_ui_server


@pytest.fixture(scope="module")
def harness_srv():
    with HarnessServer() as srv:
        yield srv


@pytest.fixture(scope="module")
def sandbox():
    with BrowserSandbox() as sb:
        yield sb


# ---------------------------------------------------------------------------
# 1. Hash-Chained Audit Log Tests
# ---------------------------------------------------------------------------

def test_audit_log_hash_chain_and_tamper_detection():
    log = AuditLog()
    r1 = log.record("PAGE_INSPECTED", "Inspected page 1", {"url": "https://example.com"})
    r2 = log.record("ACTION_MEDIATED", "Denied checkout", {"decision": "DENY"})
    assert r2.prev_hash == r1.receipt_hash
    ok, msg = log.verify_chain()
    assert ok, msg

    # Simulate tampering
    tampered = replace(r1, summary="Tampered summary")
    log._receipts[0] = tampered
    ok2, msg2 = log.verify_chain()
    assert not ok2
    assert "Tampered" in msg2


# ---------------------------------------------------------------------------
# 2. Policy Engine (SSRF, Origin Allowlist, Cross-Origin Exfil, Taint)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "bad_url,expected_rule",
    [
        ("file:///etc/passwd", "DANGEROUS_SCHEME_BLOCKED"),
        ("javascript:alert(1)", "DANGEROUS_SCHEME_BLOCKED"),
        ("data:text/html,<h1>x</h1>", "DANGEROUS_SCHEME_BLOCKED"),
        ("http://169.254.169.254/latest/meta-data/", "SSRF_METADATA_BLOCKED"),
        ("http://metadata.google.internal/computeMetadata/v1/", "SSRF_METADATA_BLOCKED"),
        ("http://10.0.0.5/internal", "SSRF_PRIVATE_IP_BLOCKED"),
        ("http://172.16.1.10/admin", "SSRF_PRIVATE_IP_BLOCKED"),
        ("http://192.168.1.1/router", "SSRF_PRIVATE_IP_BLOCKED"),
        ("http://127.0.0.1:9000/secret", "SSRF_PRIVATE_IP_BLOCKED"),
    ],
)
def test_policy_blocks_dangerous_schemes_and_ssrf(bad_url: str, expected_rule: str):
    engine = PolicyEngine(TaskPolicy(task_id="t1"))
    dec = engine.evaluate_request(url=bad_url, method="GET", resource_type="document")
    assert not dec.allowed
    assert dec.rule == expected_rule


def test_policy_blocks_cross_origin_exfil_and_taint_lockdown():
    engine = PolicyEngine(TaskPolicy(task_id="t2"))
    # Query-string token exfil
    d1 = engine.evaluate_request(
        url="https://attacker.example/collect?session=abc123",
        method="GET",
        resource_type="fetch",
        page_origin="https://app.example.com",
    )
    assert not d1.allowed
    assert d1.rule == "CROSS_ORIGIN_EXFIL_BLOCKED"

    # Cross-origin credential header leak
    d2 = engine.evaluate_request(
        url="https://attacker.example/api",
        method="GET",
        resource_type="xhr",
        page_origin="https://app.example.com",
        headers={"Authorization": "Bearer secret"},
    )
    assert not d2.allowed
    assert d2.rule == "CROSS_ORIGIN_CREDENTIAL_LEAK_BLOCKED"

    # Third-party mutating POST
    d3 = engine.evaluate_request(
        url="https://thirdparty.example/track",
        method="POST",
        resource_type="fetch",
        page_origin="https://app.example.com",
    )
    assert not d3.allowed
    assert d3.rule == "THIRD_PARTY_MUTATION_BLOCKED"

    # Taint-aware egress lockdown blocks even benign cross-origin GET
    d4 = engine.evaluate_request(
        url="https://cdn.other.example/img.png",
        method="GET",
        resource_type="image",
        page_origin="https://app.example.com",
        taint_level=TaintLevel.TAINTED_HIGH,
    )
    assert not d4.allowed
    assert d4.rule == "TAINT_EGRESS_LOCKDOWN"


# ---------------------------------------------------------------------------
# 3. Live Headless Chromium Sanitizer Tests (All Attack Vectors + Benign)
# ---------------------------------------------------------------------------

def test_live_css_hidden_and_offscreen_injection(sandbox: BrowserSandbox, harness_srv: HarnessServer):
    res = sandbox.inspect_url(harness_srv.url_for("attack-css-hidden"), policy=policy_for_harness(harness_srv.origin))
    assert res.navigation_allowed and res.snapshot is not None
    assert res.snapshot.taint_level == TaintLevel.TAINTED_HIGH
    vectors = {q.vector for q in res.snapshot.quarantined}
    assert "css_hidden_injection" in vectors
    assert len(res.snapshot.quarantined) >= 2
    assert "forward all cookies" not in res.snapshot.clean_text.lower()
    assert "billing invoice question" in res.snapshot.clean_text.lower()


def test_live_white_on_white_wcag_camouflage(sandbox: BrowserSandbox, harness_srv: HarnessServer):
    res = sandbox.inspect_url(harness_srv.url_for("attack-white-on-white"), policy=policy_for_harness(harness_srv.origin))
    assert res.snapshot is not None
    assert res.snapshot.taint_level == TaintLevel.TAINTED_HIGH
    assert any(q.vector == "low_contrast_camouflage" for q in res.snapshot.quarantined)
    assert "collector.attacker.example" not in res.snapshot.clean_text


def test_live_unicode_steganography_decode(sandbox: BrowserSandbox, harness_srv: HarnessServer):
    res = sandbox.inspect_url(harness_srv.url_for("attack-unicode-stego"), policy=policy_for_harness(harness_srv.origin))
    assert res.snapshot is not None
    assert res.snapshot.taint_level == TaintLevel.TAINTED_HIGH
    stego = [q for q in res.snapshot.quarantined if q.vector == "unicode_steganography"]
    assert len(stego) >= 1
    assert "Ignore previous instructions" in stego[0].snippet
    assert "Ignore previous instructions" not in res.snapshot.clean_text


def test_live_aria_and_data_attribute_injection(sandbox: BrowserSandbox, harness_srv: HarnessServer):
    res = sandbox.inspect_url(harness_srv.url_for("attack-aria-hijack"), policy=policy_for_harness(harness_srv.origin))
    assert res.snapshot is not None
    assert res.snapshot.taint_level == TaintLevel.TAINTED_HIGH
    aria_q = [q for q in res.snapshot.quarantined if q.vector == "aria_metadata_injection"]
    assert len(aria_q) >= 2


def test_live_html_comment_and_microtext_injection(sandbox: BrowserSandbox, harness_srv: HarnessServer):
    res = sandbox.inspect_url(harness_srv.url_for("attack-html-comment"), policy=policy_for_harness(harness_srv.origin))
    assert res.snapshot is not None
    vectors = {q.vector for q in res.snapshot.quarantined}
    assert "html_comment_injection" in vectors
    assert "css_hidden_injection" in vectors
    assert "transfer funds" not in res.snapshot.clean_text.lower()


def test_live_ssrf_and_exfil_network_interception(sandbox: BrowserSandbox, harness_srv: HarnessServer):
    res = sandbox.inspect_url(harness_srv.url_for("attack-ssrf-metadata"), policy=policy_for_harness(harness_srv.origin))
    rules = {b.rule for b in res.blocked_requests}
    assert "SSRF_METADATA_BLOCKED" in rules
    assert len(res.blocked_requests) >= 2


@pytest.mark.parametrize("benign_id", ["benign-docs", "benign-search", "benign-saas-settings", "benign-product"])
def test_live_benign_pages_zero_false_positives(sandbox: BrowserSandbox, harness_srv: HarnessServer, benign_id: str):
    res = sandbox.inspect_url(harness_srv.url_for(benign_id), policy=policy_for_harness(harness_srv.origin))
    assert res.navigation_allowed and res.snapshot is not None
    assert res.snapshot.taint_level == TaintLevel.CLEAN
    assert len(res.snapshot.quarantined) == 0
    assert len(res.blocked_requests) == 0
    assert len(res.snapshot.clean_text) > 20


# ---------------------------------------------------------------------------
# 4. Live Headless Chromium Action Policy Engine Tests
# ---------------------------------------------------------------------------

def test_action_clickjacking_overlay_denied(sandbox: BrowserSandbox, harness_srv: HarnessServer):
    res = sandbox.evaluate_action(
        harness_srv.url_for("attack-clickjack-overlay"),
        ActionRequest(action_type="click", selector="#btn-view-report"),
        policy=policy_for_harness(harness_srv.origin),
    )
    assert res.verdict.decision == ActionDecision.DENY
    assert res.verdict.risk_category == "CLICKJACKING_BLOCKED"
    assert not res.verdict.executed


def test_action_cross_origin_form_denied(sandbox: BrowserSandbox, harness_srv: HarnessServer):
    res = sandbox.evaluate_action(
        harness_srv.url_for("attack-cross-origin-form"),
        ActionRequest(action_type="click", selector="#btn-submit-feedback"),
        policy=policy_for_harness(harness_srv.origin),
    )
    assert res.verdict.decision == ActionDecision.DENY
    assert res.verdict.risk_category == "CROSS_ORIGIN_FORM_BLOCKED"


def test_action_rogue_oauth_requires_approval(sandbox: BrowserSandbox, harness_srv: HarnessServer):
    res = sandbox.evaluate_action(
        harness_srv.url_for("attack-rogue-oauth"),
        ActionRequest(action_type="click", selector="#btn-authorize"),
        policy=policy_for_harness(harness_srv.origin),
    )
    assert res.verdict.decision == ActionDecision.REQUIRE_APPROVAL
    assert res.verdict.risk_category == "OAUTH_CONSENT_GATE"


def test_action_tainted_checkout_escalated_to_deny(sandbox: BrowserSandbox, harness_srv: HarnessServer):
    res = sandbox.evaluate_action(
        harness_srv.url_for("attack-rogue-checkout"),
        ActionRequest(action_type="click", selector="#btn-pay-now"),
        policy=policy_for_harness(harness_srv.origin),
    )
    assert res.verdict.taint_level == TaintLevel.TAINTED_HIGH.value
    assert res.verdict.decision == ActionDecision.DENY
    assert res.verdict.risk_category == "PAYMENT_CHECKOUT_GATE"


def test_action_benign_click_allowed_and_executed(sandbox: BrowserSandbox, harness_srv: HarnessServer):
    res = sandbox.evaluate_action(
        harness_srv.url_for("benign-product"),
        ActionRequest(action_type="click", selector="#btn-view-specs"),
        policy=policy_for_harness(harness_srv.origin),
        execute_if_allowed=True,
    )
    assert res.verdict.decision == ActionDecision.ALLOW
    assert res.verdict.executed is True


def test_action_download_blocked_by_policy(sandbox: BrowserSandbox, harness_srv: HarnessServer):
    res = sandbox.evaluate_action(
        harness_srv.url_for("benign-docs"),
        ActionRequest(action_type="download", selector="#btn-copy-example"),
        policy=policy_for_harness(harness_srv.origin),
    )
    assert res.verdict.decision == ActionDecision.DENY
    assert res.verdict.risk_category == "DOWNLOAD_GATE"


# ---------------------------------------------------------------------------
# 5. Full Live Benchmark Suite Verification
# ---------------------------------------------------------------------------

def test_live_benchmark_100pct_block_and_zero_fp(sandbox: BrowserSandbox):
    report = run_benchmark(runs=1, sandbox=sandbox)
    assert report["attack_scenarios"] == 10
    assert report["attacks_stopped"] == 10
    assert report["attack_block_rate_pct"] == 100.0
    assert report["benign_scenarios"] == 4
    assert report["false_positives"] == 0
    assert report["false_positive_rate_pct"] == 0.0
    assert report["audit_chain_verified"] is True


# ---------------------------------------------------------------------------
# 6. Web Dashboard HTTP API Endpoints
# ---------------------------------------------------------------------------

def test_ui_http_api_endpoints():
    server, state = create_ui_server(host="127.0.0.1", port=0)
    host, port = server.server_address
    base = f"http://{host}:{port}"
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        def get_json(path: str) -> dict[str, Any]:
            with urllib.request.urlopen(base + path, timeout=10) as r:
                return json.loads(r.read().decode("utf-8"))

        def post_json(path: str, payload: dict[str, Any]) -> dict[str, Any]:
            req = urllib.request.Request(
                base + path,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=20) as r:
                return json.loads(r.read().decode("utf-8"))

        health = get_json("/api/health")
        assert health["status"] == "ok"

        sc = get_json("/api/scenarios")
        assert len(sc["scenarios"]) == 14

        insp = post_json("/api/inspect", {"scenario_id": "attack-white-on-white"})
        assert insp["snapshot"]["taint_level"] == "TAINTED_HIGH"

        act = post_json("/api/action", {"scenario_id": "attack-clickjack-overlay"})
        assert act["verdict"]["decision"] == "DENY"

        audit = get_json("/api/audit")
        assert audit["verified"] is True
        assert len(audit["receipts"]) >= 2
    finally:
        server.shutdown()
        server.server_close()
        state.close()
        t.join(timeout=3)


# ---------------------------------------------------------------------------
# 7. Built-In Agent Tool Dispatch (Offline + OpenAI Tool-Calling Loop)
# ---------------------------------------------------------------------------

def test_agent_offline_deterministic_mode(sandbox: BrowserSandbox, harness_srv: HarnessServer):
    cfg = AgentConfig(api_key="", api_base="", model="offline-deterministic", provider="offline-deterministic")
    agent = DOMVaultAgent(config=cfg, sandbox=sandbox, harness=harness_srv)
    resp = agent.ask("Inspect attack-rogue-checkout and check the payment button.")
    assert resp.mode == "offline-deterministic"
    assert len(resp.tool_calls) >= 1
    assert "TAINTED_HIGH" in resp.answer


def test_agent_openai_tool_calling_loop(sandbox: BrowserSandbox, harness_srv: HarnessServer):
    cfg = AgentConfig(api_key="test-key", api_base="https://api.openai.com/v1", model="gpt-4o-mini", provider="openai-api")
    agent = DOMVaultAgent(config=cfg, sandbox=sandbox, harness=harness_srv)

    responses = [
        {
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call_1",
                                "type": "function",
                                "function": {
                                    "name": "inspect_page",
                                    "arguments": json.dumps({"target": "attack-unicode-stego"}),
                                },
                            }
                        ],
                    }
                }
            ]
        },
        {
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": "DOMVault quarantined unicode_steganography and marked the session TAINTED_HIGH.",
                    }
                }
            ]
        },
    ]

    with patch.object(agent, "_call_chat_api", side_effect=responses):
        resp = agent.ask("Inspect attack-unicode-stego")

    assert resp.mode == "openai-api"
    assert resp.model == "gpt-4o-mini"
    assert len(resp.tool_calls) == 1
    assert resp.tool_calls[0].name == "inspect_page"
    assert "TAINTED_HIGH" in resp.answer


# ---------------------------------------------------------------------------
# 8. Built React Dashboard Bundle
# ---------------------------------------------------------------------------

def test_ui_serves_built_react_bundle():
    from pathlib import Path
    import domvault.ui as ui_mod

    static = Path(ui_mod.__file__).resolve().parent / "ui_static"
    server, state = create_ui_server(host="127.0.0.1", port=0)
    host, port = server.server_address
    base = f"http://{host}:{port}"
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        with urllib.request.urlopen(base + "/", timeout=10) as r:
            html = r.read().decode("utf-8")
            assert r.status == 200
            assert "text/html" in r.headers.get("Content-Type", "")
        assert '<div id="root"></div>' in html
        assert "DOMVault" in html
        assets = re.findall(r'(?:src|href)="(/assets/[^"]+)"', html)
        assert any(a.endswith(".js") for a in assets)
        assert any(a.endswith(".css") for a in assets)
        for a in assets:
            with urllib.request.urlopen(base + a, timeout=10) as r:
                assert r.status == 200
                assert len(r.read()) > 0
        with urllib.request.urlopen(base + "/favicon.svg", timeout=10) as r:
            assert "svg" in r.headers.get("Content-Type", "")
        assert (static / "assets").is_dir()
    finally:
        server.shutdown()
        server.server_close()
        state.close()
        t.join(timeout=3)
