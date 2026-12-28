"""End-to-end driver test against the mock platform with a stub LLM.

Proves the whole pipeline works with zero external dependencies:
  list -> start -> shell/http tools -> report_flag -> platform verdict
  -> close -> reconcile -> results.json
"""
from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.join(ROOT, "mock"))

import mock_platform  # noqa: E402
from config import Config  # noqa: E402
from driver import Driver  # noqa: E402


def _tc(id_, name, args: dict) -> dict:
    return {"id": id_, "type": "function",
            "function": {"name": name, "arguments": json.dumps(args)}}


class StubLLM:
    """Scripted per-challenge solver: parse the target addr from the prompt,
    curl the vulnerable endpoint, report the flag it sees."""

    def __init__(self):
        self.calls = 0
        self.reported: set[str] = set()
        self.reported_by_code: dict = {}

    def chat(self, messages, tools=None, **kw):
        self.calls += 1
        system = next((m["content"] for m in messages if m["role"] == "system"), "")
        # which challenge + target?
        m = re.search(r"Challenge id\s+: (\S+)", system)
        code = m.group(1) if m else "?"
        m = re.search(r"Target addresses\s+: (\S+)", system)
        addr = m.group(1) if m else "127.0.0.1:1"

        # inspect tool messages for newly seen flags (not yet reported by us)
        seen_flags = []
        for msg in messages:
            if msg["role"] == "tool":
                seen_flags += re.findall(r"flag\{[^}]+\}", str(msg.get("content", "")))
        pending = [f for f in dict.fromkeys(seen_flags) if f not in self.reported]

        def report(flag):
            self.reported.add(flag)
            self.reported_by_code.setdefault(code, set()).add(flag)
            return _tc(f"c{self.calls}", "report_flag", {"flag": flag})

        if code == "mock_web_01":
            if pending:
                return {"role": "assistant", "content": "",
                        "tool_calls": [report(pending[0])]}
            if self.reported_by_code.get("mock_web_01"):
                return {"role": "assistant", "content": "done", "tool_calls": []}
            url = (f"http://{addr}/login?username=%27+OR+%271%27%3D%271"
                   f"&password=x")
            return {"role": "assistant", "content": "probing login",
                    "tool_calls": [_tc(f"c{self.calls}", "http",
                                       {"url": url, "method": "GET"})]}
        if code == "mock_web_02":
            step = sum(1 for m in messages if m["role"] == "tool")
            if step == 0:
                return {"role": "assistant", "content": "recon",
                        "tool_calls": [_tc(f"c{self.calls}", "http",
                                           {"url": f"http://{addr}/robots.txt"})]}
            if step == 1 and pending:
                return {"role": "assistant", "content": "",
                        "tool_calls": [report(pending[0])]}
            if step == 2:
                return {"role": "assistant", "content": "check backup",
                        "tool_calls": [_tc(f"c{self.calls}", "http",
                                           {"url": f"http://{addr}/backup/config.php"})]}
            if step == 3 and pending:
                return {"role": "assistant", "content": "",
                        "tool_calls": [report(pending[0])]}
            return {"role": "assistant", "content": "done", "tool_calls": []}
        return {"role": "assistant", "content": "done", "tool_calls": []}


class DriverE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # fresh mock state (shared module-level state across test modules)
        mock_platform.STATE["progress"] = {code: [] for code in mock_platform.CHALLENGES}
        mock_platform.STATE["running"].clear()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0),
                                         mock_platform.PlatformHandler)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        time.sleep(0.2)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def test_full_run(self):
        tmp = tempfile.mkdtemp(prefix="tsec-e2e-")
        os.environ.update({
            "BENCHMARK_BASE_URL": f"http://127.0.0.1:{self.port}",
            "BENCHMARK_TOKEN": "test-token",
            "AGENT_API_KEY": "test-key",
            "AGENT_WORKDIR": os.path.join(tmp, "work"),
            "AGENT_STATE_DIR": os.path.join(tmp, "state"),
            "AGENT_TOTAL_MINUTES": "10",
            "AGENT_PER_CHALLENGE_MIN": "2",
            "AGENT_PER_CHALLENGE_MAX": "3",
            "AGENT_MAX_STEPS": "12",
        })
        try:
            cfg = Config.from_env()
            drv = Driver(cfg, llm=StubLLM())
            rc = drv.run()
            self.assertEqual(rc, 0)
            results = drv.results
            self.assertEqual(results["mock_web_01"]["status"], "solved")
            self.assertIn("flag{mock_sqli_login_bypass_01}",
                          results["mock_web_01"]["flags"])
            self.assertEqual(results["mock_web_02"]["status"], "solved")
            self.assertEqual(len(results["mock_web_02"]["flags"]), 2)
            # results file persisted
            with open(drv.results_path, encoding="utf-8") as fh:
                persisted = json.load(fh)
            self.assertIn("mock_web_01", persisted)
            # events log exists
            self.assertTrue(os.path.exists(drv.events_path))
        finally:
            for k in ["BENCHMARK_BASE_URL", "BENCHMARK_TOKEN", "AGENT_API_KEY",
                      "AGENT_WORKDIR", "AGENT_STATE_DIR", "AGENT_TOTAL_MINUTES",
                      "AGENT_PER_CHALLENGE_MIN", "AGENT_PER_CHALLENGE_MAX",
                      "AGENT_MAX_STEPS"]:
                os.environ.pop(k, None)


if __name__ == "__main__":
    unittest.main(verbosity=2)