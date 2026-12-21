import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import sys

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from agent_runner import run_dfir_agent, run_dfir_chat_turn
from agents import DfirMultiAgentOrchestrator
from cli import _discover_machines, _load_env_file, _resolve_machine_dir
from dfir_tools import DfirToolbox
from llm_client import OpenAICompatibleClient
from mcp_server import DfirToolRouter
from server import _AppState, _extract_openai_chat_parts, _make_handler, _parse_modes


def _create_sample_machine(base_dir: Path, with_ia: bool = True) -> Path:
    parsed = base_dir / "parsed"
    human = parsed / "parsed_for_human"
    human.mkdir(parents=True, exist_ok=True)
    (human / "uac_users.csv").write_text("user|uid|shell\nroot|0|/bin/bash\nalice|1000|/bin/bash\n", encoding="utf-8")

    if with_ia:
        ia = parsed / "parsed_for_ia"
        artifacts = ia / "artifacts"
        artifacts.mkdir(parents=True, exist_ok=True)
        (ia / "schema_catalog.json").write_text(
            json.dumps({
                "machine": base_dir.name,
                "artifacts": [
                    {"name": "uac_auth_logs", "tier": "artifacts", "rows": 2, "columns": ["ts", "user", "ip"]},
                    {"name": "uac_bodyfile", "tier": "bulk", "rows": 1, "columns": ["path"]},
                ],
            }),
            encoding="utf-8",
        )
        (ia / "host_summary.json").write_text(
            json.dumps({
                "platform": "linux",
                "host": {"hostname": "web-01"},
                "notable_users": [{"user": "alice", "uid": 1000}],
                "network": {"listening_or_active": ["0.0.0.0:22"]},
                "security_highlights": {"ssh_bruteforce": ["10.0.0.55"]},
            }),
            encoding="utf-8",
        )
        (ia / "timeline_buckets.json").write_text(
            json.dumps({"2026-01-10": {"total": 5}, "1970-01-01": {"total": 99}}),
            encoding="utf-8",
        )
        (ia / "high_signal_timeline.jsonl").write_text(
            "\n".join([
                json.dumps({"ts": "2026-01-10T10:00:00", "source": "uac_auth_logs", "user": "alice", "summary": "SSH login from 10.0.0.55"}),
                json.dumps({"ts": "2026-01-10T10:05:00", "source": "uac_processes", "user": "root", "summary": "Executed C:\\Users\\Admin\\payload.exe"}),
            ]) + "\n",
            encoding="utf-8",
        )
        (artifacts / "uac_auth_logs.jsonl").write_text(
            "\n".join([
                json.dumps({"ts": "2026-01-10T10:00:00", "user": "alice", "ip": "10.0.0.55"}),
                json.dumps({"ts": "2026-01-10T10:01:00", "user": "alice", "ip": "10.0.0.56"}),
            ]) + "\n",
            encoding="utf-8",
        )
    return base_dir


class TestDfirToolbox(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.machine = _create_sample_machine(self.root / "work" / "case1" / "host1", with_ia=True)
        self.tb = DfirToolbox(self.machine)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_validate_where_safety(self) -> None:
        self.assertEqual(DfirToolbox._validate_where("Event = 'Update' AND path = '/create'"), "Event = 'Update' AND path = '/create'")
        for bad in (
            "1=1; DROP TABLE x",
            "1=1 -- comment",
            "EXISTS (SELECT * FROM read_csv('/etc/passwd'))",
            "1=1 UNION SELECT 1",
        ):
            with self.assertRaises(ValueError):
                DfirToolbox._validate_where(bad)

    def test_list_artifacts_and_summary(self) -> None:
        all_art = self.tb.list_artifacts("all")
        self.assertEqual(len(all_art["artifacts"]), 2)
        self.assertIn("2026-01-10", all_art["timeline_buckets_summary"]["peak_days"])
        self.assertNotIn("1970-01-01", all_art["timeline_buckets_summary"]["peak_days"])

        only_art = self.tb.list_artifacts("artifacts")
        self.assertEqual(len(only_art["artifacts"]), 1)

        summary = self.tb.get_system_summary("users")
        self.assertEqual(summary["section"], "notable_users")
        self.assertEqual(summary["notable_users"][0]["user"], "alice")

    def test_query_and_aggregate(self) -> None:
        res = self.tb.query_csv("uac_auth_logs", where_clause="10.0.0.55" if self._no_duckdb() else "ip = '10.0.0.55'")
        self.assertGreaterEqual(res["row_count"], 1)

        agg = self.tb.aggregate_artifact("uac_auth_logs", group_by="user")
        self.assertEqual(agg["rows"][0]["user"], "alice")
        self.assertEqual(agg["rows"][0]["count"], 2)

    def test_timeline_and_search_ioc_windows_path(self) -> None:
        tl = self.tb.query_timeline(keyword="10.0.0.55")
        self.assertEqual(tl["row_count"], 1)

        hits = self.tb.search_ioc(r"C:\Users\Admin\payload.exe")
        self.assertEqual(len(hits["hits"]), 1)

    def test_resolve_safe_file_rejects_traversal(self) -> None:
        with self.assertRaises(FileNotFoundError):
            self.tb._resolve_safe_file("..")
        with self.assertRaises(FileNotFoundError):
            self.tb._resolve_safe_file("../../etc/passwd")

    @staticmethod
    def _no_duckdb() -> bool:
        try:
            import duckdb  # noqa: F401
            return False
        except ImportError:
            return True


class TestDiscoveryAndPathConfinement(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.share = self.root / "share"
        self.machine = _create_sample_machine(self.share / "work" / "caseA" / "win10", with_ia=False)
        self.outside = _create_sample_machine(self.root / "outside_secret", with_ia=False)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_discover_and_resolve(self) -> None:
        machines = _discover_machines(self.share)
        self.assertEqual(len(machines), 1)
        self.assertEqual(machines[0]["case"], "caseA")
        self.assertEqual(machines[0]["machine"], "win10")

        resolved = _resolve_machine_dir("caseA/win10", str(self.share), allow_direct=False)
        self.assertEqual(resolved, self.machine.resolve())

        with self.assertRaises(FileNotFoundError):
            _resolve_machine_dir(str(self.outside), str(self.share), allow_direct=False)

        with self.assertRaises(FileNotFoundError):
            _resolve_machine_dir("../../outside_secret", str(self.share), allow_direct=False)

        self.assertEqual(_resolve_machine_dir(str(self.outside), str(self.share), allow_direct=True), self.outside.resolve())

    def test_load_env_file(self) -> None:
        env_file = self.root / "test.env"
        env_file.write_text('TEST_DFIR_VAR="hello"\n# comment\n', encoding="utf-8")
        os.environ.pop("TEST_DFIR_VAR", None)
        _load_env_file(str(env_file))
        self.assertEqual(os.environ.get("TEST_DFIR_VAR"), "hello")
        os.environ.pop("TEST_DFIR_VAR", None)


class TestAgentsAndRunner(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.machine = _create_sample_machine(Path(self.tmp.name) / "case1" / "host1", with_ia=True)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_multi_agent_orchestrator_with_mock_llm(self) -> None:
        client = OpenAICompatibleClient(base_url="http://localhost:11434/v1", api_key="test", model="test-model")
        responses = iter([
            {"choices": [{"message": {"role": "assistant", "tool_calls": [{"id": "c1", "function": {"name": "get_system_summary", "arguments": "{}"}}]}}]},
            {"choices": [{"message": {"role": "assistant", "content": "Triage OK"}}]},
        ])

        def fake_chat(messages, tools=None, model=None, temperature=0.1, max_retries=3):
            if tools is None:
                return {"choices": [{"message": {"role": "assistant", "content": None}}]}
            return {"choices": [{"message": {"role": "assistant", "content": "Specialist OK"}}]}

        with patch.object(client, "chat", side_effect=fake_chat):
            orch = DfirMultiAgentOrchestrator(self.machine, client=client)
            res = orch.run()
            self.assertEqual(res["status"], "finished")
            self.assertTrue(Path(res["report_md_path"]).is_file())
            self.assertTrue(Path(res["report_json_path"]).is_file())

        tb = DfirToolbox(self.machine)
        with patch.object(client, "chat", side_effect=lambda **kw: next(responses)):
            agent_res = run_dfir_agent(client, tb, "Test", "sys", "task", max_steps=4)
            self.assertEqual(agent_res["findings"], "Triage OK")


class TestMcpAndHttpServer(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.share = Path(self.tmp.name) / "share"
        _create_sample_machine(self.share / "work" / "caseX" / "srv01", with_ia=True)
        self.state = _AppState(share_root=self.share, modes=_parse_modes("all"), api_key="secret-token")
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(self.state))
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.tmp.cleanup()

    def _req(self, path: str, method: str = "GET", body=None, token: str = "secret-token"):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8"))

    def test_auth_and_endpoints(self) -> None:
        code, health = self._req("/api/health", token=None)
        self.assertEqual(code, 200)
        self.assertEqual(health["status"], "OK")

        code, _ = self._req("/api/cases", token=None)
        self.assertEqual(code, 401)

        code, cases = self._req("/api/cases")
        self.assertEqual(code, 200)
        self.assertEqual(cases["machines"][0]["openai_model_id"], "dfir/caseX/srv01")

        code, models = self._req("/v1/models")
        self.assertEqual(code, 200)
        self.assertEqual(models["data"][0]["id"], "dfir/caseX/srv01")

        code, spec = self._req("/openapi.json")
        self.assertEqual(code, 200)
        self.assertIn("/tools/query_csv", spec["paths"])

        code, mcp_resp = self._req(
            "/mcp",
            method="POST",
            body={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_machines", "arguments": {}}},
        )
        self.assertEqual(code, 200)
        self.assertFalse(mcp_resp["result"]["isError"])

    def test_extract_openai_meta_task(self) -> None:
        hist, msg, is_meta = _extract_openai_chat_parts([
            {"role": "user", "content": "### Task:\nGenerate title"},
        ])
        self.assertTrue(is_meta)
        self.assertEqual(hist, [])
        self.assertIn("Generate title", msg)


if __name__ == "__main__":
    unittest.main()
