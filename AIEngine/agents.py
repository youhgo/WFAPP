import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

try:
    from .agent_runner import run_dfir_agent
    from .dfir_tools import DfirToolbox
    from .llm_client import OpenAICompatibleClient
except ImportError:
    from agent_runner import run_dfir_agent
    from dfir_tools import DfirToolbox
    from llm_client import OpenAICompatibleClient

_EVIDENCE_RULE = (
    "Strictly ground every finding in actual tool outputs (cite exact filename, timestamp, user, PID, IP, or command). "
    "Never fabricate IOCs or events. If an artifact is missing or clean, state it explicitly. "
    "Respond concisely in Markdown (French)."
)

SPECIALIST_SPECS = [
    {
        "role": "Triage & Context Agent",
        "system": f"You are a DFIR Triage Specialist analyzing host context (OS, users, groups, packages). {_EVIDENCE_RULE}",
        "task": (
            "1. Call list_artifacts() and get_system_summary().\n"
            "2. Identify OS/distribution, hostname, non-system user accounts (UID >= 1000 or UID 0), and notable packages/containers.\n"
            "3. Summarize the host baseline and any immediate anomalies."
        ),
    },
    {
        "role": "Persistence & Privileges Agent",
        "system": f"You are a DFIR Persistence Specialist hunting for autoruns, services, cron, SSH keys, sudoers, PAM, ld.so.preload, and SUID/capabilities. {_EVIDENCE_RULE}",
        "task": (
            "1. Call list_artifacts() to see available persistence CSVs (e.g. uac_persistence.csv, uac_cron_jobs.csv, uac_ssh_authorized_keys.csv, uac_suid_capabilities.csv, or Windows registry/autoruns).\n"
            "2. Query suspicious entries (e.g. ld.so.preload, NOPASSWD sudoers, pam_exec, /tmp or /dev/shm paths, unexpected systemd units/cron/autostart, Docker privileged/always-restart).\n"
            "3. Report any suspicious persistence or privilege escalation vectors."
        ),
    },
    {
        "role": "Execution & User Activity Agent",
        "system": f"You are a DFIR Execution Specialist analyzing running processes, shell histories, and binary hashes. {_EVIDENCE_RULE}",
        "task": (
            "1. Check available process/execution/history CSVs via list_artifacts() (e.g. uac_processes.csv, uac_shell_history.csv, uac_executable_hashes.csv, or Windows prefetch/amcache/process).\n"
            "2. Look for suspicious commands (curl/wget/nc/base64/python -c/chmod +x/reverse shells), binaries running from /tmp, /dev/shm, or unusual paths.\n"
            "3. Summarize notable executions with timestamps and users."
        ),
    },
    {
        "role": "Auth & Network Agent",
        "system": f"You are a DFIR Authentication & Network Specialist analyzing login logs, auth failures, sudo/ssh events, and active sockets. {_EVIDENCE_RULE}",
        "task": (
            "1. Check available auth/network CSVs via list_artifacts() (e.g. uac_auth_logs.csv, uac_utmp_wtmp.csv, uac_network_connections.csv, uac_hosts.csv, or Windows EVTX/network).\n"
            "2. Query authentication failures, ssh/sudo/user_mgmt events, external/unusual network connections, and listening ports.\n"
            "3. Highlight suspicious IPs, accounts, or lateral movement indicators."
        ),
    },
]


class DfirMultiAgentOrchestrator:
    """
    Coordinates specialist DFIR agents in parallel, runs a timeline pivot agent,
    and synthesizes a final DFIR report in parsed/ai_report/.
    """

    def __init__(self, machine_dir: Path, client: OpenAICompatibleClient = None):
        self.machine_dir = Path(machine_dir).resolve()
        self.toolbox = DfirToolbox(self.machine_dir)
        self.client = client or OpenAICompatibleClient()
        self.report_dir = self.machine_dir / "parsed" / "ai_report"

    def run(self, analyst_prompt: str = "") -> Dict[str, Any]:
        if not self.client.is_configured():
            raise RuntimeError("LLM_BASE_URL and LLM_MODEL must be configured in .env")

        inventory = self.toolbox.list_artifacts()
        if not inventory.get("artifacts"):
            raise RuntimeError(f"No parsed CSV artifacts found in {self.machine_dir / 'parsed'}")

        extra_focus = f"\n\nAdditional analyst focus:\n{analyst_prompt}" if analyst_prompt else ""

        # Stage 1: Run 4 domain specialists in parallel
        stage1_results: List[Dict[str, Any]] = []
        with ThreadPoolExecutor(max_workers=4) as pool:
            futures = {
                pool.submit(
                    run_dfir_agent,
                    self.client,
                    self.toolbox,
                    spec["role"],
                    spec["system"],
                    spec["task"] + extra_focus,
                    self.client.fast_model,
                    8,
                ): spec["role"]
                for spec in SPECIALIST_SPECS
            }
            for fut in as_completed(futures):
                role = futures[fut]
                try:
                    stage1_results.append(fut.result())
                except Exception as e:
                    stage1_results.append({"agent": role, "model": self.client.fast_model, "steps": 0, "findings": f"Error: {e}"})

        # Stage 2: Timeline Pivot Agent
        stage1_digest = "\n\n".join(f"### {r['agent']}\n{r['findings']}" for r in stage1_results)
        pivot_result = run_dfir_agent(
            self.client,
            self.toolbox,
            "Timeline Pivot Agent",
            f"You are a DFIR Timeline Correlation Specialist. {_EVIDENCE_RULE}",
            (
                "Review the specialist findings below, identify the most important timestamps or IOCs, "
                "and use query_timeline() / search_ioc() on narrow time windows to correlate filesystem, "
                "process, and log events.\n\n"
                f"{stage1_digest[:12000]}"
            ),
            model=self.client.fast_model,
            max_steps=6,
        )

        # Stage 3: Coordinator Synthesis
        all_findings = stage1_results + [pivot_result]
        synthesis_prompt = (
            "You are the Lead DFIR Incident Commander. Synthesize all specialist agent reports below into a clear, "
            "actionable DFIR investigation report in French Markdown.\n"
            "Structure:\n"
            "1. **Résumé exécutif & Verdict** (Compromis / Suspect / Sain + niveau de confiance)\n"
            "2. **Contexte système**\n"
            "3. **Découvertes clés** (Persistance, Exécution, Authentification & Réseau)\n"
            "4. **Chronologie corrélée des événements marquants**\n"
            "5. **Mapping MITRE ATT&CK** (uniquement les techniques appuyées par des preuves)\n"
            "6. **Recommandations / Remédiation**\n\n"
            f"Machine directory: {self.machine_dir.name}\n"
            + (f"Analyst focus: {analyst_prompt}\n\n" if analyst_prompt else "\n")
            + "\n\n".join(f"## {r['agent']}\n{r['findings']}" for r in all_findings)
        )

        synth_resp = self.client.chat(
            messages=[
                {"role": "system", "content": f"You are a Lead DFIR Analyst. {_EVIDENCE_RULE}"},
                {"role": "user", "content": synthesis_prompt},
            ],
            model=self.client.model,
        )
        final_md = (((synth_resp.get("choices") or [{}])[0]).get("message") or {}).get("content", "").strip()

        self.report_dir.mkdir(parents=True, exist_ok=True)
        md_path = self.report_dir / "dfir_ai_report.md"
        json_path = self.report_dir / "dfir_ai_report.json"

        md_path.write_text(final_md, encoding="utf-8")
        payload = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "machine_dir": str(self.machine_dir),
            "model": self.client.model,
            "fast_model": self.client.fast_model,
            "agents": all_findings,
            "report_markdown": final_md,
        }
        json_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

        return {
            "status": "finished",
            "report_md_path": str(md_path),
            "report_json_path": str(json_path),
        }
