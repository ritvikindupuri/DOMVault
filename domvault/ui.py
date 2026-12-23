"""Zero-dependency stdlib dark-mode web console for DOMVault."""

from __future__ import annotations

import json
import mimetypes
import queue
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

from .actions import ActionRequest
from .agent import AgentConfig, DOMVaultAgent
from .audit import AuditLog
from .harness import SCENARIO_MAP, SCENARIOS, HarnessServer, policy_for_harness, run_benchmark
from .policy import TaskPolicy, origin_of
from .sandbox import BrowserSandbox

STATIC_DIR = Path(__file__).resolve().parent / "ui_static"


class _BrowserWorker:
    """Single-threaded Playwright executor so concurrent HTTP requests safely share one Chromium instance."""

    def __init__(self, audit: AuditLog) -> None:
        self.audit = audit
        self._q: queue.Queue[tuple[Callable[[BrowserSandbox], Any], queue.Queue[tuple[bool, Any]]] | None] = queue.Queue()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        with BrowserSandbox(audit_log=self.audit) as sb:
            while True:
                item = self._q.get()
                if item is None:
                    break
                fn, reply_q = item
                try:
                    reply_q.put((True, fn(sb)))
                except Exception as exc:  # noqa: BLE001
                    reply_q.put((False, exc))

    def call(self, fn: Callable[[BrowserSandbox], Any]) -> Any:
        reply_q: queue.Queue[tuple[bool, Any]] = queue.Queue(maxsize=1)
        self._q.put((fn, reply_q))
        ok, payload = reply_q.get()
        if not ok:
            raise payload
        return payload

    def stop(self) -> None:
        self._q.put(None)
        self._thread.join(timeout=5)


class DOMVaultUIState:
    def __init__(self) -> None:
        self.audit = AuditLog()
        self.harness = HarnessServer().start()
        self.worker = _BrowserWorker(self.audit)
        self.agent_config = AgentConfig.from_env()

    def close(self) -> None:
        self.worker.stop()
        self.harness.stop()

    def inspect(self, scenario_id: str = "", url: str = "") -> dict[str, Any]:
        if scenario_id and scenario_id in SCENARIO_MAP:
            target_url = self.harness.url_for(scenario_id)
            policy = policy_for_harness(self.harness.origin)
        else:
            target_url = url.strip()
            orig = origin_of(target_url)
            policy = TaskPolicy(
                task_id="ui-inspect",
                allowed_origins=[orig] if orig else [],
                allow_loopback_origins=[self.harness.origin] if orig == self.harness.origin else [],
            )
        res = self.worker.call(lambda sb: sb.inspect_url(target_url, policy=policy))
        return res.to_dict()

    def evaluate_action(self, scenario_id: str, selector: str = "", action_type: str = "click") -> dict[str, Any]:
        if scenario_id in SCENARIO_MAP:
            sc = SCENARIO_MAP[scenario_id]
            target_url = self.harness.url_for(scenario_id)
            policy = policy_for_harness(self.harness.origin)
            sel = selector.strip() or (sc.default_action["selector"] if sc.default_action else "button")
            atype = action_type or (sc.default_action["action_type"] if sc.default_action else "click")
        else:
            target_url = scenario_id.strip()
            orig = origin_of(target_url)
            policy = TaskPolicy(
                task_id="ui-action",
                allowed_origins=[orig] if orig else [],
                allow_loopback_origins=[self.harness.origin] if orig == self.harness.origin else [],
            )
            sel = selector.strip() or "button"
            atype = action_type or "click"

        req = ActionRequest(action_type=atype, selector=sel)
        res = self.worker.call(lambda sb: sb.evaluate_action(target_url, req, policy=policy, execute_if_allowed=False))
        return res.to_dict()

    def benchmark(self, runs: int = 1) -> dict[str, Any]:
        return self.worker.call(lambda sb: run_benchmark(runs=runs, sandbox=sb))

    def ask_agent(self, question: str) -> dict[str, Any]:
        def _run_agent(sb: BrowserSandbox) -> dict[str, Any]:
            agent = DOMVaultAgent(config=AgentConfig.from_env(), sandbox=sb, harness=self.harness)
            return agent.ask(question).to_dict()

        return self.worker.call(_run_agent)


def create_ui_server(host: str = "127.0.0.1", port: int = 8460) -> tuple[ThreadingHTTPServer, DOMVaultUIState]:
    state = DOMVaultUIState()

    class Handler(BaseHTTPRequestHandler):
        def _send_json(self, payload: Any, status: int = 200) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length <= 0:
                return {}
            raw = self.rfile.read(length).decode("utf-8")
            return json.loads(raw) if raw.strip() else {}

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/api/health":
                cfg = AgentConfig.from_env()
                self._send_json(
                    {
                        "status": "ok",
                        "harness_origin": state.harness.origin,
                        "agent_mode": cfg.provider,
                        "agent_model": cfg.model,
                    }
                )
                return
            if path == "/api/scenarios":
                self._send_json({"scenarios": [s.to_dict() for s in SCENARIOS]})
                return
            if path == "/api/audit":
                ok, msg = state.audit.verify_chain()
                self._send_json(
                    {
                        "verified": ok,
                        "summary": msg,
                        "head_hash": state.audit.head_hash,
                        "receipts": state.audit.to_list()[-30:],
                    }
                )
                return

            rel = "index.html" if path in {"", "/"} else path.lstrip("/")
            file_path = (STATIC_DIR / rel).resolve()
            if not str(file_path).startswith(str(STATIC_DIR.resolve())) or not file_path.is_file():
                self.send_response(404)
                self.end_headers()
                return
            ctype, _ = mimetypes.guess_type(str(file_path))
            data = file_path.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", f"{ctype or 'application/octet-stream'}; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            try:
                body = self._read_json()
                if path == "/api/inspect":
                    out = state.inspect(
                        scenario_id=str(body.get("scenario_id", "")),
                        url=str(body.get("url", "")),
                    )
                    self._send_json(out)
                    return
                if path == "/api/action":
                    out = state.evaluate_action(
                        scenario_id=str(body.get("scenario_id", "")),
                        selector=str(body.get("selector", "")),
                        action_type=str(body.get("action_type", "click")),
                    )
                    self._send_json(out)
                    return
                if path == "/api/bench":
                    runs = int(body.get("runs", 1))
                    out = state.benchmark(runs=runs)
                    self._send_json(out)
                    return
                if path == "/api/agent":
                    question = str(body.get("question", "")).strip()
                    if not question:
                        self._send_json({"error": "question is required"}, status=400)
                        return
                    out = state.ask_agent(question)
                    self._send_json(out)
                    return
                self._send_json({"error": "Not found"}, status=404)
            except Exception as exc:  # noqa: BLE001
                self._send_json({"error": str(exc)}, status=500)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer((host, port), Handler)
    return server, state


def run_ui_server(host: str = "127.0.0.1", port: int = 8460) -> None:
    server, state = create_ui_server(host=host, port=port)
    print(f"DOMVault Web Console running at http://{host}:{port} (harness: {state.harness.origin})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down DOMVault Web Console...")
    finally:
        server.server_close()
        state.close()
