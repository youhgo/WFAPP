#!/usr/bin/env python3
"""
Standalone CLI for WFAPP DFIR AIEngine.
Runs multi-agent triage and interactive DFIR chat directly against any local or network-mounted
(NFS/SMB) parsed machine directory without requiring APPEngine, API, Redis, or Celery.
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
    from agent_runner import run_dfir_chat_turn
    from agents import DfirMultiAgentOrchestrator
    from dfir_tools import DfirToolbox
    from llm_client import OpenAICompatibleClient
except ImportError:
    from .agent_runner import run_dfir_chat_turn
    from .agents import DfirMultiAgentOrchestrator
    from .dfir_tools import DfirToolbox
    from .llm_client import OpenAICompatibleClient


def _load_env_file(env_path: Optional[str] = None) -> None:
    candidates: List[Path] = []
    if env_path:
        candidates.append(Path(env_path))
    else:
        candidates.extend([Path.cwd() / ".env", _HERE / ".env", _HERE.parent / ".env"])

    target = next((p for p in candidates if p.is_file()), None)
    if not target:
        return

    for raw in target.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if k and k not in os.environ:
            os.environ[k] = v


def default_share_path() -> Path:
    """Resolve default share path from env, container default, or local ./shared_files."""
    env_path = (os.environ.get("SHARED_FOLDER_PATH") or os.environ.get("SHARE_PATH") or "").strip()
    if env_path:
        return Path(env_path).expanduser()
    container_default = Path("/python-docker/shared_files")
    if container_default.exists():
        return container_default
    return _HERE / "shared_files"


def _is_machine_dir(path: Path) -> bool:
    parsed = path / "parsed"
    return (parsed / "parsed_for_ia").is_dir() or (parsed / "parsed_for_human").is_dir()


def _discover_machines(share_root: Path) -> List[Dict[str, Any]]:
    """Scan `<share>/work/<case>/<machine>` (and fallback `<share>/<case>/<machine>` / direct)."""
    if not share_root.exists():
        return []
    if _is_machine_dir(share_root):
        parsed = share_root / "parsed"
        return [{
            "case": share_root.parent.name,
            "machine": share_root.name,
            "path": str(share_root.resolve()),
            "has_ia_pack": (parsed / "parsed_for_ia").is_dir(),
            "has_report": (parsed / "ai_report" / "dfir_ai_report.md").is_file(),
        }]

    scan_base = (share_root / "work") if (share_root / "work").is_dir() else share_root
    found: List[Dict[str, Any]] = []
    for case_dir in sorted(scan_base.iterdir()):
        if not case_dir.is_dir() or case_dir.name == "execution_logs":
            continue
        if _is_machine_dir(case_dir):
            parsed = case_dir / "parsed"
            found.append({
                "case": scan_base.name,
                "machine": case_dir.name,
                "path": str(case_dir.resolve()),
                "has_ia_pack": (parsed / "parsed_for_ia").is_dir(),
                "has_report": (parsed / "ai_report" / "dfir_ai_report.md").is_file(),
            })
            continue
        for machine_dir in sorted(case_dir.iterdir(), reverse=True):
            if machine_dir.is_dir() and _is_machine_dir(machine_dir):
                parsed = machine_dir / "parsed"
                found.append({
                    "case": case_dir.name,
                    "machine": machine_dir.name,
                    "path": str(machine_dir.resolve()),
                    "has_ia_pack": (parsed / "parsed_for_ia").is_dir(),
                    "has_report": (parsed / "ai_report" / "dfir_ai_report.md").is_file(),
                })
    return found


def _resolve_machine_dir(target: str, share: Optional[str], allow_direct: bool = True) -> Path:
    if allow_direct:
        direct = Path(target).expanduser()
        if _is_machine_dir(direct):
            return direct.resolve()

    share_base = (Path(share).expanduser() if share else default_share_path()).resolve()
    for candidate in (
        share_base / "work" / target,
        share_base / target,
    ):
        resolved = candidate.resolve()
        if resolved.is_relative_to(share_base) and _is_machine_dir(resolved):
            return resolved

    raise FileNotFoundError(
        f"Parsed machine directory not found for '{target}' (checked share '{share_base}')."
    )


def _cmd_check(args: argparse.Namespace) -> int:
    try:
        import duckdb  # type: ignore
        duckdb_ver = getattr(duckdb, "__version__", "installed")
    except ImportError:
        duckdb_ver = "MISSING (fallback JSONL/CSV scan active)"

    client = OpenAICompatibleClient()
    info: Dict[str, Any] = {
        "duckdb": duckdb_ver,
        "llm_configured": client.is_configured(),
        "llm_base_url": client.base_url,
        "llm_model": client.model,
        "llm_fast_model": client.fast_model,
        "llm_timeout": client.timeout,
    }
    if not client.is_configured():
        print(json.dumps(info, indent=2, ensure_ascii=False))
        return 1

    try:
        models = client.list_models()
        info["reachable"] = True
        info["available_models_count"] = len(models)
        info["model_found"] = (client.model in models) or (f"models/{client.model}" in models) if models else None
        if not info["model_found"] and models:
            info["sample_models"] = models[:15]
        print(json.dumps(info, indent=2, ensure_ascii=False))
        return 0
    except Exception as e:
        info["reachable"] = False
        info["error"] = str(e)
        print(json.dumps(info, indent=2, ensure_ascii=False), file=sys.stderr)
        return 2


def _cmd_list(args: argparse.Namespace) -> int:
    share_root = Path(args.share).expanduser() if args.share else default_share_path()
    machines = _discover_machines(share_root)
    if args.json:
        print(json.dumps({"share": str(share_root), "machines": machines}, indent=2, ensure_ascii=False))
        return 0
    if not machines:
        print(f"No parsed machine directories found under: {share_root}")
        return 0
    for m in machines:
        flags = []
        if m["has_ia_pack"]:
            flags.append("parsed_for_ia")
        if m["has_report"]:
            flags.append("report")
        tag = f" [{' | '.join(flags)}]" if flags else ""
        print(f"- {m['case']}/{m['machine']}{tag}\n  {m['path']}")
    return 0


def _cmd_analyze(args: argparse.Namespace) -> int:
    machine_dir = _resolve_machine_dir(args.target, args.share)
    orch = DfirMultiAgentOrchestrator(machine_dir)
    res = orch.run(analyst_prompt=args.prompt or "")
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


def _read_report_context(machine_dir: Path) -> str:
    report_md = machine_dir / "parsed" / "ai_report" / "dfir_ai_report.md"
    if report_md.is_file():
        return report_md.read_text(encoding="utf-8", errors="ignore")
    return ""


def _cmd_ask(args: argparse.Namespace) -> int:
    machine_dir = _resolve_machine_dir(args.target, args.share)
    toolbox = DfirToolbox(machine_dir)
    client = OpenAICompatibleClient()
    res = run_dfir_chat_turn(
        client=client,
        toolbox=toolbox,
        history=[],
        user_message=args.question,
        report_context=_read_report_context(machine_dir),
    )
    if res.get("tools_used"):
        print(f"[Tools: {', '.join(res['tools_used'])}]\n", file=sys.stderr)
    print(res.get("reply", ""))
    return 0


def _cmd_chat(args: argparse.Namespace) -> int:
    machine_dir = _resolve_machine_dir(args.target, args.share)
    toolbox = DfirToolbox(machine_dir)
    client = OpenAICompatibleClient()
    if not client.is_configured():
        raise RuntimeError("LLM_BASE_URL and LLM_MODEL must be set in environment or .env")

    report_ctx = _read_report_context(machine_dir)
    history: List[Dict[str, str]] = []
    print(f"DFIR AI Chat attached to: {machine_dir}")
    print("Commands: /clear to reset history, exit/quit to leave.\n")

    while True:
        try:
            user_msg = input("analyst> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not user_msg:
            continue
        if user_msg.lower() in ("exit", "quit", "/exit", "/quit"):
            break
        if user_msg.lower() == "/clear":
            history.clear()
            print("(history cleared)\n")
            continue

        res = run_dfir_chat_turn(
            client=client,
            toolbox=toolbox,
            history=history,
            user_message=user_msg,
            report_context=report_ctx,
        )
        reply = res.get("reply", "")
        tools_used = res.get("tools_used") or []
        history.append({"role": "user", "content": user_msg})
        history.append({"role": "assistant", "content": reply})
        if tools_used:
            print(f"\n[Tools: {', '.join(tools_used)}]")
        print(f"\n{reply}\n")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Standalone DFIR AIEngine CLI (no APPEngine/Redis required)")
    parser.add_argument("--env-file", help="Path to .env file")
    parser.add_argument("--share", help="Root share path (overrides SHARED_FOLDER_PATH)")

    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Verify DuckDB and LLM endpoint connectivity")
    p_check.set_defaults(func=_cmd_check)

    p_list = sub.add_parser("list", help="List parsed machines under --share or SHARED_FOLDER_PATH")
    p_list.add_argument("--json", action="store_true", help="Output JSON")
    p_list.set_defaults(func=_cmd_list)

    p_analyze = sub.add_parser("analyze", help="Run full multi-agent DFIR investigation on a machine folder")
    p_analyze.add_argument("target", help="Full path to machine directory, or <case>/<machine> under share")
    p_analyze.add_argument("--prompt", default="", help="Optional analyst focus / hypothesis")
    p_analyze.set_defaults(func=_cmd_analyze)

    p_ask = sub.add_parser("ask", help="Ask a single DFIR question about a parsed machine")
    p_ask.add_argument("target", help="Full path to machine directory, or <case>/<machine> under share")
    p_ask.add_argument("question", help="DFIR question to investigate")
    p_ask.set_defaults(func=_cmd_ask)

    p_chat = sub.add_parser("chat", help="Start an interactive DFIR chat session in terminal")
    p_chat.add_argument("target", help="Full path to machine directory, or <case>/<machine> under share")
    p_chat.set_defaults(func=_cmd_chat)

    args = parser.parse_args()
    _load_env_file(args.env_file)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
