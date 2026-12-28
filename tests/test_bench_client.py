"""Integration tests for the platform client against the mock platform."""
from __future__ import annotations

import os
import sys
import threading
import time
import unittest
from http.server import ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.join(ROOT, "mock"))

import mock_platform  # noqa: E402
from bench_client import (  # noqa: E402
    TSecClient, TaskNotFound, DuplicateSubmit, ChallengeNotFound, ValidationError,
)


def _free_port_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), mock_platform.PlatformHandler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server


class BenchClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = _free_port_server()
        cls.port = cls.server.server_address[1]
        time.sleep(0.2)
        cls.client = TSecClient(f"http://127.0.0.1:{cls.port}", "test-token",
                                timeout=5, max_retries=1)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def setUp(self):
        # keep tests independent of execution order
        mock_platform.STATE["progress"] = {code: [] for code in mock_platform.CHALLENGES}
        mock_platform.STATE["running"].clear()

    def test_list_challenges(self):
        chs = self.client.list_challenges()
        codes = {c.unique_code for c in chs}
        self.assertIn("mock_web_01", codes)
        self.assertIn("mock_web_02", codes)
        web1 = next(c for c in chs if c.unique_code == "mock_web_01")
        self.assertEqual(web1.flag_count, 1)
        self.assertFalse(web1.is_completed)

    def test_bad_token(self):
        bad = TSecClient(f"http://127.0.0.1:{self.port}", "wrong",
                         timeout=5, max_retries=0)
        with self.assertRaises(TaskNotFound):
            bad.list_challenges()

    def test_full_lifecycle(self):
        code = "mock_web_01"
        # start
        st = self.client.start_challenge(code)
        self.assertTrue(st.container_addr)
        addr = st.container_addr[0]
        host, port = addr.rsplit(":", 1)
        # the fake target must answer
        import urllib.request
        with urllib.request.urlopen(f"http://{host}:{port}/", timeout=5) as r:
            self.assertEqual(r.status, 200)
        # list shows it running
        chs = {c.unique_code: c for c in self.client.list_challenges()}
        self.assertEqual(chs[code].container_status, "available")
        # wrong flag
        res = self.client.submit_flag(code, "flag{nope}")
        self.assertFalse(res.correct)
        # right flag
        res = self.client.submit_flag(code, "flag{mock_sqli_login_bypass_01}")
        self.assertTrue(res.correct)
        self.assertEqual(res.awarded, 100)
        # duplicate
        with self.assertRaises(DuplicateSubmit):
            self.client.submit_flag(code, "flag{mock_sqli_login_bypass_01}")
        # completed
        chs = {c.unique_code: c for c in self.client.list_challenges()}
        self.assertTrue(chs[code].is_completed)
        # close
        self.assertTrue(self.client.close_challenge(code))
        chs = {c.unique_code: c for c in self.client.list_challenges()}
        self.assertEqual(chs[code].container_status, "stopped")

    def test_challenge_not_found(self):
        with self.assertRaises(ChallengeNotFound):
            self.client.start_challenge("no_such_code")

    def test_unknown_code_close(self):
        with self.assertRaises(ChallengeNotFound):
            self.client.close_challenge("no_such_code")

    def test_hint(self):
        hint = self.client.get_hint("mock_web_01")
        self.assertIsInstance(hint, str)


if __name__ == "__main__":
    unittest.main(verbosity=2)