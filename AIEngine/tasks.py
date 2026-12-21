import os
import sys
import traceback
from pathlib import Path
from celery import Celery

try:
    from agents import DfirMultiAgentOrchestrator
    from agent_runner import run_dfir_chat_turn
    from dfir_tools import DfirToolbox
    from llm_client import OpenAICompatibleClient
except ImportError:
    from .agents import DfirMultiAgentOrchestrator
    from .agent_runner import run_dfir_chat_turn
    from .dfir_tools import DfirToolbox
    from .llm_client import OpenAICompatibleClient

_DEFAULT_CONTAINER_SHARED = "/python-docker/shared_files/"
_env_shared = (os.environ.get("SHARED_FOLDER_PATH") or os.environ.get("SHARE_PATH") or "").strip()
if _env_shared and Path(_env_shared).exists():
    SHARED_FOLDER_PATH = _env_shared
elif Path(_DEFAULT_CONTAINER_SHARED).exists():
    SHARED_FOLDER_PATH = _DEFAULT_CONTAINER_SHARED
else:
    SHARED_FOLDER_PATH = str(Path(__file__).resolve().parent / "shared_files")
WORK_FOLDER_PATH = Path(SHARED_FOLDER_PATH) / "work"

CELERY_BROKER_URL = os.environ.get("CELERY_BROKER_URL", "redis://redis:6379/0")
CELERY_RESULT_BACKEND = os.environ.get("CELERY_RESULT_BACKEND", "redis://redis:6379/0")
celery = Celery("ai_tasks", broker=CELERY_BROKER_URL, backend=CELERY_RESULT_BACKEND)


def _find_machine_dir(case_name: str, machine_folder: str) -> Path:
    work_root = WORK_FOLDER_PATH.resolve()
    case_dir = (work_root / case_name).resolve()
    if not case_dir.is_relative_to(work_root) or not case_dir.exists():
        raise FileNotFoundError(f"Case directory not found: {case_name}")
    if machine_folder:
        candidate = (case_dir / machine_folder).resolve()
        if candidate.is_relative_to(case_dir) and candidate.exists():
            return candidate
        raise FileNotFoundError(f"Machine directory not found: {machine_folder}")
    subdirs = sorted([p for p in case_dir.iterdir() if p.is_dir()], key=lambda p: p.stat().st_mtime, reverse=True)
    if not subdirs:
        raise FileNotFoundError(f"No machine folder found in {case_dir}")
    return subdirs[0]


@celery.task(name="ai.analyze_machine", queue="ai")
def analyze_machine(content):
    """
    Celery task that runs the multi-agent DFIR orchestrator on a parsed machine directory.
    """
    try:
        case_name = content.get("caseName", "")
        machine_folder = content.get("machineFolder", "")
        analyst_prompt = content.get("analystPrompt", "")

        machine_dir = _find_machine_dir(case_name, machine_folder)
        orchestrator = DfirMultiAgentOrchestrator(machine_dir)
        result = orchestrator.run(analyst_prompt=analyst_prompt)
        return {
            "taskId": str(analyze_machine.request.id),
            "status": "finished",
            **result,
        }
    except Exception as ex:
        sys.stderr.write(f"\n[AI_ENGINE][ERROR] {traceback.format_exc()}\n")
        return {
            "taskId": str(analyze_machine.request.id),
            "status": "failed",
            "error": str(ex),
        }


@celery.task(name="ai.chat_machine", queue="ai")
def chat_machine(content):
    """
    Celery task for interactive multi-turn DFIR chat over a parsed machine directory.
    """
    try:
        case_name = content.get("caseName", "")
        machine_folder = content.get("machineFolder", "")
        user_message = content.get("message", "")
        history = content.get("history") or []

        machine_dir = _find_machine_dir(case_name, machine_folder)
        toolbox = DfirToolbox(machine_dir)
        client = OpenAICompatibleClient()

        report_ctx = ""
        report_md = machine_dir / "parsed" / "ai_report" / "dfir_ai_report.md"
        if report_md.exists():
            report_ctx = report_md.read_text(encoding="utf-8", errors="ignore")

        res = run_dfir_chat_turn(
            client=client,
            toolbox=toolbox,
            history=history,
            user_message=user_message,
            report_context=report_ctx,
        )
        return {
            "taskId": str(chat_machine.request.id),
            "status": "finished",
            **res,
        }
    except Exception as ex:
        sys.stderr.write(f"\n[AI_ENGINE][CHAT_ERROR] {traceback.format_exc()}\n")
        return {
            "taskId": str(chat_machine.request.id),
            "status": "failed",
            "error": str(ex),
        }
