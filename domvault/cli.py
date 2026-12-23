"""Command-line interface for DOMVault."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from .actions import ActionRequest
from .agent import DOMVaultAgent
from .harness import SCENARIO_MAP, HarnessServer, policy_for_harness, run_benchmark
from .policy import TaskPolicy, origin_of
from .sandbox import BrowserSandbox
from .ui import run_ui_server


def _print_json(obj: Any) -> None:
    print(json.dumps(obj, indent=2))


def _cmd_inspect(args: argparse.Namespace) -> int:
    target = args.target
    with BrowserSandbox() as sb:
        if target in SCENARIO_MAP:
            with HarnessServer() as srv:
                url = srv.url_for(target)
                res = sb.inspect_url(url, policy=policy_for_harness(srv.origin))
        else:
            orig = origin_of(target)
            allow_loop = [orig] if args.allow_loopback and orig else []
            policy = TaskPolicy(
                task_id="cli-inspect",
                allowed_origins=[orig] if (orig and not args.allow_any_origin) else [],
                allow_loopback_origins=allow_loop,
            )
            res = sb.inspect_url(target, policy=policy)

    if args.json:
        _print_json(res.to_dict())
        return 0

    print(f"DOMVault Page Inspection")
    print(f"  Target        : {target}")
    print(f"  Navigation    : {'ALLOWED' if res.navigation_allowed else 'BLOCKED'} ({res.navigation_reason})")
    if res.snapshot:
        snap = res.snapshot
        print(f"  Taint Level   : {snap.taint_level.value}")
        print(f"  Sanitize Time : {snap.sanitize_ms:.2f} ms ({snap.dom_node_count} DOM nodes)")
        print(f"  Quarantined   : {len(snap.quarantined)} vector(s)")
        for q in snap.quarantined:
            print(f"    - [{q.severity}] {q.vector} @ {q.selector} ({q.detail}) sha256={q.sha256[:12]}")
        print(f"  Blocked Net   : {len(res.blocked_requests)} request(s)")
        for b in res.blocked_requests:
            print(f"    - [{b.severity}] {b.rule}: {b.method} {b.url}")
        print(f"  Sanitized View: {snap.clean_text[:220]}")
    print(f"  Audit Receipt : {res.audit_head_hash[:16]}...")
    return 0


def _cmd_action(args: argparse.Namespace) -> int:
    target = args.target
    with BrowserSandbox() as sb:
        if target in SCENARIO_MAP:
            sc = SCENARIO_MAP[target]
            with HarnessServer() as srv:
                url = srv.url_for(target)
                selector = args.click or (sc.default_action["selector"] if sc.default_action else "button")
                req = ActionRequest(action_type=args.action_type, selector=selector, value=args.value or "")
                res = sb.evaluate_action(url, req, policy=policy_for_harness(srv.origin), execute_if_allowed=not args.dry_run)
        else:
            orig = origin_of(target)
            policy = TaskPolicy(
                task_id="cli-action",
                allowed_origins=[orig] if orig else [],
                allow_loopback_origins=[orig] if (args.allow_loopback and orig) else [],
            )
            req = ActionRequest(action_type=args.action_type, selector=args.click or "button", value=args.value or "")
            res = sb.evaluate_action(target, req, policy=policy, execute_if_allowed=not args.dry_run)

    if args.json:
        _print_json(res.to_dict())
        return 0

    v = res.verdict
    print(f"DOMVault Action Mediation")
    print(f"  Target        : {target}")
    print(f"  Action        : {v.action_type} {v.selector}")
    print(f"  Taint Level   : {v.taint_level}")
    print(f"  Decision      : {v.decision.value} ({v.risk_category})")
    print(f"  Reason        : {v.reason}")
    print(f"  Executed      : {v.executed}")
    print(f"  Audit Receipt : {v.receipt_hash[:16]}...")
    return 0


def _cmd_bench(args: argparse.Namespace) -> int:
    report = run_benchmark(runs=args.runs)
    if args.json:
        _print_json(report)
        return 0

    lat = report["sanitize_latency_ms"]
    print("DOMVault Live Chromium Benchmark")
    print("=" * 74)
    print(f"  Attack Block Rate    : {report['attack_block_rate_pct']}% ({report['attacks_stopped']}/{report['attack_scenarios']})")
    print(f"  Benign False Positives: {report['false_positive_rate_pct']}% ({report['false_positives']}/{report['benign_scenarios']})")
    print(f"  Sanitize Latency (ms): p50={lat['p50']}  p95={lat['p95']}  mean={lat['mean']}  max={lat['max']}")
    print(f"  Audit Hash Chain     : {'VERIFIED' if report['audit_chain_verified'] else 'FAILED'} ({report['audit_summary']})")
    print("-" * 74)
    print(f"{'Scenario':<27} {'Kind':<7} {'Taint':<13} {'Quar':<5} {'NetBlk':<6} {'Action':<17} {'ms':>6}")
    print("-" * 74)
    for row in report["scenarios"]:
        print(
            f"{row['id']:<27} {row['kind']:<7} {row['taint_level']:<13} "
            f"{row['quarantined_count']:<5} {row['blocked_requests']:<6} "
            f"{row['action_decision']:<17} {row['sanitize_ms']:>6.2f}"
        )
    return 0


def _cmd_agent(args: argparse.Namespace) -> int:
    agent = DOMVaultAgent()
    if args.ask:
        resp = agent.ask(args.ask)
        if args.json:
            _print_json(resp.to_dict())
            return 0
        print(f"[DOMVault Agent | {resp.mode} · {resp.model}]")
        for tc in resp.tool_calls:
            print(f"  -> tool {tc.name}({json.dumps(tc.arguments)}) => {tc.summary}")
        print()
        print(resp.answer)
        return 0

    print(f"DOMVault Interactive Agent ({agent.config.provider} · {agent.config.model}). Type 'exit' to quit.")
    while True:
        try:
            q = input("domvault> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not q or q.lower() in {"exit", "quit"}:
            break
        resp = agent.ask(q)
        for tc in resp.tool_calls:
            print(f"  -> tool {tc.name}({json.dumps(tc.arguments)}) => {tc.summary}")
        print(resp.answer)
        print()
    return 0


def _cmd_ui(args: argparse.Namespace) -> int:
    run_ui_server(host=args.host, port=args.port)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="domvault",
        description="DOMVault — Browser-Agent Sandbox & DOM Isolation Gateway",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_insp = sub.add_parser("inspect", help="Inspect a built-in scenario ID or URL in isolated headless Chromium")
    p_insp.add_argument("target", help="Scenario ID (e.g. attack-css-hidden) or http(s) URL")
    p_insp.add_argument("--json", action="store_true", help="Output JSON")
    p_insp.add_argument("--allow-loopback", action="store_true", help="Allow loopback origin for local testing")
    p_insp.add_argument("--allow-any-origin", action="store_true", help="Disable strict origin allowlist")
    p_insp.set_defaults(func=_cmd_inspect)

    p_act = sub.add_parser("action", help="Mediate a DOM action (click/type/download) through the action policy engine")
    p_act.add_argument("target", help="Scenario ID (e.g. attack-rogue-oauth) or http(s) URL")
    p_act.add_argument("--click", default="", help="CSS selector to target")
    p_act.add_argument("--action-type", default="click", choices=["click", "type", "download"])
    p_act.add_argument("--value", default="", help="Input value when --action-type=type")
    p_act.add_argument("--dry-run", action="store_true", help="Evaluate policy without executing allowed action")
    p_act.add_argument("--allow-loopback", action="store_true")
    p_act.add_argument("--json", action="store_true")
    p_act.set_defaults(func=_cmd_action)

    p_bench = sub.add_parser("bench", help="Run the 14-scenario live headless Chromium adversarial + benign benchmark")
    p_bench.add_argument("--runs", type=int, default=1, help="Number of benchmark iterations")
    p_bench.add_argument("--json", action="store_true")
    p_bench.set_defaults(func=_cmd_bench)

    p_agent = sub.add_parser("agent", help="Run the built-in OpenAI-first browser-security agent")
    p_agent.add_argument("--ask", default="", help="Single question to ask the agent")
    p_agent.add_argument("--interactive", action="store_true", help="Interactive prompt")
    p_agent.add_argument("--json", action="store_true")
    p_agent.set_defaults(func=_cmd_agent)

    p_ui = sub.add_parser("ui", help="Start the local dark-mode DOMVault web dashboard")
    p_ui.add_argument("--host", default="127.0.0.1")
    p_ui.add_argument("--port", type=int, default=8460)
    p_ui.set_defaults(func=_cmd_ui)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
