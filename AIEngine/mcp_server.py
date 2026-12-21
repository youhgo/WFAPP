#!/usr/bin/env python3
"""
MCP (Model Context Protocol, JSON-RPC 2.0) & OpenAPI Tool bridge for WFAPP DFIR AIEngine.

Can be used in two ways:
  1. Imported by `server.py` to serve HTTP MCP (`POST /mcp`) and OpenAPI tools (`/openapi.json`, `/tools/{name}`).
  2. Run directly over stdio for MCP clients (Claude Desktop, Cursor, Antigravity, etc.):
       python3 mcp_server.py --share /mnt/wfapp_share
"""

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

try:
    from cli import _discover_machines, _load_env_file, _resolve_machine_dir, default_share_path
    from dfir_tools import DfirToolbox
except ImportError:
    from .cli import _discover_machines, _load_env_file, _resolve_machine_dir, default_share_path
    from .dfir_tools import DfirToolbox


class DfirToolRouter:
    """Routes MCP and OpenAPI tool calls across any machine directory on the share."""

    def __init__(self, share_root: Path, default_machine: str = "", allow_direct: bool = True):
        self.share_root = Path(share_root)
        self.default_machine = default_machine.strip()
        self.allow_direct = allow_direct

    def _get_toolbox(self, machine: str = "") -> DfirToolbox:
        target = (machine or self.default_machine).strip()
        if not target:
            machines = _discover_machines(self.share_root)
            if len(machines) == 1:
                target = f"{machines[0]['case']}/{machines[0]['machine']}"
            else:
                raise ValueError(
                    "Missing 'machine' parameter. Call list_machines() first and pass '<case>/<machine>'."
                )
        machine_dir = _resolve_machine_dir(target, str(self.share_root), allow_direct=self.allow_direct)
        return DfirToolbox(machine_dir)

    def get_mcp_tools(self) -> List[Dict[str, Any]]:
        tools: List[Dict[str, Any]] = [
            {
                "name": "list_machines",
                "description": "List all parsed Windows (ORC/KAPE) and Linux (UAC) machine folders available on the share.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "filter": {"type": "string", "description": "Optional substring filter on case or machine name."}
                    },
                    "required": [],
                },
            }
        ]
        for item in DfirToolbox.get_openai_tools_schema():
            fn = item["function"]
            params = json.loads(json.dumps(fn["parameters"]))
            props = params.setdefault("properties", {})
            props["machine"] = {
                "type": "string",
                "description": "Target '<case>/<machine>' (from list_machines) or absolute path. Optional if a default machine is set.",
            }
            tools.append({
                "name": fn["name"],
                "description": fn["description"],
                "inputSchema": params,
            })
        return tools

    def call_tool(self, name: str, arguments: Any) -> Dict[str, Any]:
        if isinstance(arguments, str):
            args = json.loads(arguments) if arguments.strip() else {}
        elif isinstance(arguments, dict):
            args = dict(arguments)
        else:
            args = {}

        if name == "list_machines":
            flt = str(args.get("filter") or "").strip().lower()
            machines = _discover_machines(self.share_root)
            if flt:
                machines = [
                    m for m in machines
                    if flt in f"{m['case']}/{m['machine']}".lower()
                ]
            return {"share": str(self.share_root), "machines": machines}

        machine = str(args.pop("machine", "") or "")
        toolbox = self._get_toolbox(machine)
        raw_json = toolbox.execute_tool(name, args)
        return json.loads(raw_json)

    def build_openapi_spec(self, server_url: str = "") -> Dict[str, Any]:
        """Build an OpenAPI 3.1 schema compatible with Open WebUI External Tools."""
        paths: Dict[str, Any] = {}
        for tool in self.get_mcp_tools():
            tname = tool["name"]
            paths[f"/tools/{tname}"] = {
                "post": {
                    "operationId": tname,
                    "summary": tool["description"],
                    "requestBody": {
                        "required": False,
                        "content": {
                            "application/json": {
                                "schema": tool["inputSchema"],
                            }
                        },
                    },
                    "responses": {
                        "200": {
                            "description": "JSON tool output",
                            "content": {"application/json": {"schema": {"type": "object"}}},
                        }
                    },
                }
            }
        spec: Dict[str, Any] = {
            "openapi": "3.1.0",
            "info": {
                "title": "WFAPP DFIR AIEngine Tools",
                "version": "1.0.0",
                "description": "Read-only DuckDB & timeline forensic tools over parsed Windows (ORC/KAPE) and Linux (UAC) artifacts.",
            },
            "paths": paths,
        }
        if server_url:
            spec["servers"] = [{"url": server_url.rstrip("/")}]
        return spec

    def handle_mcp_jsonrpc(self, msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Process a single MCP JSON-RPC 2.0 request. Returns None for notifications."""
        msg_id = msg.get("id")
        method = msg.get("method", "")
        params = msg.get("params") or {}

        if method.startswith("notifications/"):
            return None

        try:
            if method == "initialize":
                result = {
                    "protocolVersion": params.get("protocolVersion", "2024-11-05"),
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "wfapp-dfir-aiengine", "version": "1.0.0"},
                }
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": self.get_mcp_tools()}
            elif method == "tools/call":
                tname = params.get("name", "")
                targs = params.get("arguments") or {}
                out = self.call_tool(tname, targs)
                is_err = isinstance(out, dict) and "error" in out
                result = {
                    "content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False, indent=2)}],
                    "isError": is_err,
                }
            else:
                if msg_id is None:
                    return None
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32601, "message": f"Method not found: {method}"},
                }

            if msg_id is None:
                return None
            return {"jsonrpc": "2.0", "id": msg_id, "result": result}
        except Exception as exc:
            if msg_id is None:
                return None
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32000, "message": str(exc)},
            }


def _run_stdio(router: DfirToolRouter) -> None:
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            msg = json.loads(raw)
        except json.JSONDecodeError as exc:
            sys.stdout.write(json.dumps({
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }) + "\n")
            sys.stdout.flush()
            continue

        resp = router.handle_mcp_jsonrpc(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()


def main() -> int:
    parser = argparse.ArgumentParser(description="WFAPP DFIR AIEngine stdio MCP server")
    parser.add_argument("--env-file", help="Path to .env file")
    parser.add_argument("--share", help="Root share path (overrides SHARED_FOLDER_PATH)")
    parser.add_argument("--machine", default="", help="Optional default <case>/<machine> or absolute path")
    args = parser.parse_args()

    _load_env_file(args.env_file)
    share_root = Path(args.share).expanduser() if args.share else default_share_path()
    default_machine = args.machine or os.environ.get("AI_DEFAULT_MACHINE", "")
    _run_stdio(DfirToolRouter(share_root=share_root, default_machine=default_machine))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
