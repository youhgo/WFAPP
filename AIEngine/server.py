#!/usr/bin/env python3
"""
Standalone HTTP server for WFAPP DFIR AIEngine (zero external server dependencies).
Exposes three selectable chat/integration interfaces over any local or network-mounted share:

  1. Web UI Chat & Report (`webui`):
       GET  /
       GET  /api/health
       GET  /api/cases
       POST /api/chat
       POST /api/analyze
       GET  /api/report
  2. OpenAI-compatible API (`openai`) — plug directly into Open WebUI, LibreChat, AnythingLLM, etc.:
       GET  /v1/models          (each parsed machine exposed as `dfir/<case>/<machine>`)
       POST /v1/chat/completions (supports `stream: false|true` + Open WebUI meta-task passthrough)
  3. MCP HTTP + OpenAPI Tools (`mcp`) — plug into MCP HTTP clients or Open WebUI External Tools:
       POST /mcp                (JSON-RPC 2.0: initialize, tools/list, tools/call)
       GET  /openapi.json       (OpenAPI 3.1 spec)
       POST /tools/<tool_name>  (direct tool execution)

Select modes via `--mode all` (default) or comma-separated `--mode webui,openai,mcp` / `AI_SERVER_MODE`.
"""

import argparse
import hmac
import json
import os
import sys
import threading
import time
import urllib.parse
import uuid
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

try:
    from agent_runner import run_dfir_chat_turn
    from agents import DfirMultiAgentOrchestrator
    from cli import _discover_machines, _load_env_file, _resolve_machine_dir, default_share_path
    from dfir_tools import DfirToolbox
    from llm_client import OpenAICompatibleClient
    from mcp_server import DfirToolRouter
except ImportError:
    from .agent_runner import run_dfir_chat_turn
    from .agents import DfirMultiAgentOrchestrator
    from .cli import _discover_machines, _load_env_file, _resolve_machine_dir, default_share_path
    from .dfir_tools import DfirToolbox
    from .llm_client import OpenAICompatibleClient
    from .mcp_server import DfirToolRouter

_STATIC_INDEX = _HERE / "static" / "index.html"
_VALID_MODES = {"webui", "openai", "mcp"}
_MAX_BODY_BYTES = 10 * 1024 * 1024
_MAX_STORED_JOBS = 200


def _parse_modes(raw_mode: str) -> Set[str]:
    txt = (raw_mode or "all").strip().lower()
    if txt in ("", "all"):
        return set(_VALID_MODES)
    chosen = {m.strip() for m in txt.split(",") if m.strip() in _VALID_MODES}
    return chosen or set(_VALID_MODES)


def _extract_openai_chat_parts(messages: List[Dict[str, Any]]) -> Tuple[List[Dict[str, str]], str, bool]:
    """
    Extract history + latest user message, and detect Open WebUI / LibreChat meta-prompts
    (title/tags/follow-up generation) so they bypass DFIR tool loops.
    """
    history: List[Dict[str, str]] = []
    user_message = ""
    for msg in messages:
        role = msg.get("role", "")
        content = msg.get("content", "")
        if isinstance(content, list):
            content = "\n".join(
                str(part.get("text", "")) for part in content if isinstance(part, dict) and part.get("type") == "text"
            )
        if role in ("user", "assistant") and isinstance(content, str) and content.strip():
            history.append({"role": role, "content": content})

    if history and history[-1]["role"] == "user":
        user_message = history.pop()["content"]
    elif history:
        user_message = history[-1]["content"]

    is_meta_task = user_message.lstrip().startswith("### Task:")
    return history, user_message, is_meta_task


class _AppState:
    def __init__(self, share_root: Path, modes: Set[str], default_machine: str = "", api_key: str = ""):
        self.share_root = share_root
        self.modes = modes
        self.default_machine = default_machine
        self.api_key = api_key.strip()
        self.router = DfirToolRouter(share_root=share_root, default_machine=default_machine, allow_direct=False)
        self.jobs: Dict[str, Dict[str, Any]] = {}
        self.jobs_lock = threading.Lock()

    def list_targets(self) -> List[Dict[str, Any]]:
        machines = _discover_machines(self.share_root)
        for m in machines:
            m["target"] = f"{m['case']}/{m['machine']}"
            m["openai_model_id"] = f"dfir/{m['target']}"
        return machines

    def resolve_target(self, target_or_model: str) -> Path:
        raw = (target_or_model or "").strip()
        if raw.startswith("dfir/"):
            raw = raw[5:]
        if not raw and self.default_machine:
            raw = self.default_machine
        if not raw:
            machines = self.list_targets()
            if len(machines) == 1:
                raw = machines[0]["target"]
        if not raw:
            raise FileNotFoundError("Missing machine target (specify '<case>/<machine>' or select a model).")
        return _resolve_machine_dir(raw, str(self.share_root), allow_direct=False)

    def start_analyze_job(self, target: str, analyst_prompt: str = "") -> str:
        machine_dir = self.resolve_target(target)
        job_id = str(uuid.uuid4())
        with self.jobs_lock:
            if len(self.jobs) >= _MAX_STORED_JOBS:
                done_ids = [jid for jid, j in self.jobs.items() if j.get("ready")]
                for jid in done_ids[: len(done_ids) // 2 or 1]:
                    del self.jobs[jid]
            self.jobs[job_id] = {"status": "running", "ready": False}

        def _worker() -> None:
            try:
                res = DfirMultiAgentOrchestrator(machine_dir).run(analyst_prompt=analyst_prompt)
                with self.jobs_lock:
                    self.jobs[job_id] = {"status": "finished", "ready": True, **res}
            except Exception as exc:
                with self.jobs_lock:
                    self.jobs[job_id] = {"status": "failed", "ready": True, "error": str(exc)}

        threading.Thread(target=_worker, daemon=True).start()
        return job_id


def _make_handler(state: _AppState):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            sys.stderr.write(f"[AI_SERVER] {self.address_string()} - {fmt % args}\n")

        def _send_cors_headers(self) -> None:
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")

        def _send_json(self, code: int, payload: Any) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self._send_cors_headers()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _send_html(self, code: int, html_bytes: bytes) -> None:
            self.send_response(code)
            self._send_cors_headers()
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html_bytes)))
            self.end_headers()
            self.wfile.write(html_bytes)

        def _read_json_body(self) -> Dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length < 0 or length > _MAX_BODY_BYTES:
                raise ValueError(f"Invalid Content-Length: {length}")
            raw = self.rfile.read(length) if length > 0 else b"{}"
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else {}

        def _is_authorized(self) -> bool:
            if not state.api_key:
                return True
            auth = self.headers.get("Authorization", "")
            token = auth[7:].strip() if auth.startswith("Bearer ") else auth.strip()
            return bool(token) and hmac.compare_digest(token, state.api_key)

        def do_OPTIONS(self) -> None:
            self.send_response(HTTPStatus.NO_CONTENT)
            self._send_cors_headers()
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            query = urllib.parse.parse_qs(parsed.query)

            if path == "/" and "webui" in state.modes:
                if _STATIC_INDEX.is_file():
                    return self._send_html(200, _STATIC_INDEX.read_bytes())
                return self._send_json(404, {"error": "static/index.html not found"})

            if path == "/api/health":
                client = OpenAICompatibleClient()
                return self._send_json(200, {
                    "status": "OK",
                    "share": str(state.share_root),
                    "modes": sorted(state.modes),
                    "llm_configured": client.is_configured(),
                    "llm_model": client.model,
                })

            if not self._is_authorized():
                return self._send_json(401, {"error": "Unauthorized"})

            if path == "/api/cases" and "webui" in state.modes:
                return self._send_json(200, {"status": "OK", "machines": state.list_targets()})

            if path == "/api/report" and "webui" in state.modes:
                job_id = (query.get("jobId") or [""])[0].strip()
                target = (query.get("target") or [""])[0].strip()
                if job_id:
                    with state.jobs_lock:
                        job = state.jobs.get(job_id)
                    if not job:
                        return self._send_json(404, {"status": "not_found", "ready": False})
                    if not job.get("ready"):
                        return self._send_json(200, {"status": job.get("status", "running"), "ready": False})
                    if job.get("status") == "failed":
                        return self._send_json(500, {"status": "failed", "ready": True, "error": job.get("error", "Unknown")})
                    md_path = job.get("report_md_path")
                    if md_path and os.path.exists(md_path):
                        return self._send_json(200, {
                            "status": "finished",
                            "ready": True,
                            "report": Path(md_path).read_text(encoding="utf-8", errors="ignore"),
                        })
                if target:
                    try:
                        mdir = state.resolve_target(target)
                        md_file = mdir / "parsed" / "ai_report" / "dfir_ai_report.md"
                        if md_file.is_file():
                            return self._send_json(200, {
                                "status": "finished",
                                "ready": True,
                                "report": md_file.read_text(encoding="utf-8", errors="ignore"),
                            })
                    except FileNotFoundError:
                        pass
                return self._send_json(404, {"status": "not_found", "ready": False})

            if path == "/v1/models" and "openai" in state.modes:
                models = [
                    {
                        "id": m["openai_model_id"],
                        "object": "model",
                        "created": int(time.time()),
                        "owned_by": "wfapp-dfir-aiengine",
                    }
                    for m in state.list_targets()
                ]
                return self._send_json(200, {"object": "list", "data": models})

            if path == "/openapi.json" and "mcp" in state.modes:
                host = self.headers.get("Host", "")
                fwd_proto = self.headers.get("X-Forwarded-Proto", "http").strip().lower()
                scheme = fwd_proto if fwd_proto in ("http", "https") else "http"
                base_url = f"{scheme}://{host}" if host else ""
                return self._send_json(200, state.router.build_openapi_spec(server_url=base_url))

            return self._send_json(404, {"error": f"Endpoint not enabled or not found: {path}"})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path

            if not self._is_authorized():
                return self._send_json(401, {"error": "Unauthorized"})

            try:
                body = self._read_json_body()
            except Exception as exc:
                return self._send_json(400, {"error": f"Invalid JSON body: {exc}"})

            # --- 1. Web UI endpoints ---
            if path == "/api/chat" and "webui" in state.modes:
                client = OpenAICompatibleClient()
                if not client.is_configured():
                    return self._send_json(400, {"error": "LLM_BASE_URL and LLM_MODEL are not configured."})
                target = str(body.get("target") or "")
                message = str(body.get("message") or "").strip()
                history = body.get("history") or []
                if not isinstance(history, list):
                    return self._send_json(400, {"error": "history must be a list"})
                if not message:
                    return self._send_json(400, {"error": "message is required"})
                try:
                    mdir = state.resolve_target(target)
                    report_md = mdir / "parsed" / "ai_report" / "dfir_ai_report.md"
                    report_ctx = report_md.read_text(encoding="utf-8", errors="ignore") if report_md.is_file() else ""
                    res = run_dfir_chat_turn(
                        client=client,
                        toolbox=DfirToolbox(mdir),
                        history=history,
                        user_message=message,
                        report_context=report_ctx,
                    )
                    return self._send_json(200, {"status": "finished", **res})
                except Exception as exc:
                    return self._send_json(500, {"error": str(exc)})

            if path == "/api/analyze" and "webui" in state.modes:
                client = OpenAICompatibleClient()
                if not client.is_configured():
                    return self._send_json(400, {"error": "LLM_BASE_URL and LLM_MODEL are not configured."})
                try:
                    job_id = state.start_analyze_job(
                        target=str(body.get("target") or ""),
                        analyst_prompt=str(body.get("analystPrompt") or ""),
                    )
                    return self._send_json(202, {"status": "queued", "jobId": job_id})
                except Exception as exc:
                    return self._send_json(400, {"error": str(exc)})

            # --- 2. OpenAI-compatible Chat Completions (Open WebUI / LibreChat / AnythingLLM) ---
            if path == "/v1/chat/completions" and "openai" in state.modes:
                client = OpenAICompatibleClient()
                if not client.is_configured():
                    return self._send_json(400, {"error": {"message": "LLM_BASE_URL and LLM_MODEL are not configured."}})

                model_id = str(body.get("model") or "")
                messages = body.get("messages") or []
                if not isinstance(messages, list):
                    return self._send_json(400, {"error": {"message": "messages must be a list."}})
                stream = bool(body.get("stream", False))
                history, user_msg, is_meta_task = _extract_openai_chat_parts(messages)
                if not user_msg:
                    return self._send_json(400, {"error": {"message": "No user message found in messages."}})

                try:
                    if is_meta_task:
                        raw = client.chat(messages=messages, model=client.fast_model)
                        reply_text = ((((raw.get("choices") or [{}])[0]).get("message") or {}).get("content") or "").strip()
                        tools_used: List[str] = []
                    else:
                        mdir = state.resolve_target(model_id)
                        report_md = mdir / "parsed" / "ai_report" / "dfir_ai_report.md"
                        report_ctx = report_md.read_text(encoding="utf-8", errors="ignore") if report_md.is_file() else ""
                        res = run_dfir_chat_turn(
                            client=client,
                            toolbox=DfirToolbox(mdir),
                            history=history,
                            user_message=user_msg,
                            report_context=report_ctx,
                        )
                        reply_text = res.get("reply", "")
                        tools_used = res.get("tools_used") or []
                except Exception as exc:
                    return self._send_json(500, {"error": {"message": str(exc)}})

                if tools_used and not is_meta_task:
                    reply_text = f"{reply_text}\n\n---\n*Outils DFIR utilisés : `{', '.join(tools_used)}`*"

                comp_id = f"chatcmpl-{uuid.uuid4().hex[:16]}"
                created = int(time.time())
                used_model = model_id or "dfir-aiengine"

                if not stream:
                    return self._send_json(200, {
                        "id": comp_id,
                        "object": "chat.completion",
                        "created": created,
                        "model": used_model,
                        "choices": [{
                            "index": 0,
                            "message": {"role": "assistant", "content": reply_text},
                            "finish_reason": "stop",
                        }],
                    })

                self.send_response(200)
                self._send_cors_headers()
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "close")
                self.close_connection = True
                self.end_headers()
                chunk1 = {
                    "id": comp_id,
                    "object": "chat.completion.chunk",
                    "created": created,
                    "model": used_model,
                    "choices": [{"index": 0, "delta": {"role": "assistant", "content": reply_text}, "finish_reason": None}],
                }
                chunk2 = {
                    "id": comp_id,
                    "object": "chat.completion.chunk",
                    "created": created,
                    "model": used_model,
                    "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                }
                for ch in (chunk1, chunk2):
                    line = f"data: {json.dumps(ch, ensure_ascii=False)}\n\n".encode("utf-8")
                    self.wfile.write(line)
                self.wfile.write(b"data: [DONE]\n\n")
                self.wfile.flush()
                return

            # --- 3. MCP HTTP JSON-RPC 2.0 & OpenAPI tool endpoints ---
            if path == "/mcp" and "mcp" in state.modes:
                resp = state.router.handle_mcp_jsonrpc(body)
                if resp is None:
                    self.send_response(HTTPStatus.ACCEPTED)
                    self._send_cors_headers()
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                return self._send_json(200, resp)

            if path.startswith("/tools/") and "mcp" in state.modes:
                tool_name = path[len("/tools/"):].strip("/")
                try:
                    out = state.router.call_tool(tool_name, body)
                    return self._send_json(200, out)
                except Exception as exc:
                    return self._send_json(400, {"error": str(exc)})

            return self._send_json(404, {"error": f"Endpoint not enabled or not found: {path}"})

    return Handler


def main() -> int:
    parser = argparse.ArgumentParser(description="Standalone HTTP Chat / OpenAI / MCP server for WFAPP DFIR AIEngine")
    parser.add_argument("--env-file", help="Path to .env file")
    parser.add_argument("--share", help="Root share path (overrides SHARED_FOLDER_PATH)")
    parser.add_argument("--machine", default="", help="Optional default <case>/<machine> for MCP/OpenAI")
    parser.add_argument("--host", default=os.environ.get("AI_SERVER_HOST", "0.0.0.0"), help="Bind address (default 0.0.0.0)")
    parser.add_argument("--port", type=int, default=int(os.environ.get("AI_SERVER_PORT", "8090")), help="Port (default 8090)")
    parser.add_argument(
        "--mode",
        default=os.environ.get("AI_SERVER_MODE", "all"),
        help="Enabled interfaces: 'all' (default) or comma-separated subset of webui,openai,mcp",
    )
    args = parser.parse_args()

    _load_env_file(args.env_file)
    modes = _parse_modes(args.mode)
    share_root = Path(args.share).expanduser() if args.share else default_share_path()
    default_machine = args.machine or os.environ.get("AI_DEFAULT_MACHINE", "")
    api_key = os.environ.get("AI_SERVER_API_KEY", "")

    state = _AppState(
        share_root=share_root,
        modes=modes,
        default_machine=default_machine,
        api_key=api_key,
    )
    server = ThreadingHTTPServer((args.host, args.port), _make_handler(state))
    print(f"[AI_SERVER] Listening on http://{args.host}:{args.port} | share={share_root} | modes={sorted(modes)}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[AI_SERVER] Shutting down.", flush=True)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
