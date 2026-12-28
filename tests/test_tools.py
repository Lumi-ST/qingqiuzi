"""Unit tests for the tool executor."""
from __future__ import annotations

import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from tools import ToolExecutor, scrub_env  # noqa: E402
import shutil

HAS_BASH = shutil.which("bash") is not None
requires_bash = unittest.skipUnless(HAS_BASH, "bash not available on this host")


class ToolTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="tsec-test-")
        self.work = os.path.join(self.tmp, "work")
        self.state = os.path.join(self.tmp, "state")
        self.ex = ToolExecutor(self.work, self.state)

    @requires_bash
    def test_shell_basic(self):
        out = self.ex.shell("echo hello")
        self.assertIn("hello", out)
        self.assertIn("exit=0", out)

    @requires_bash
    def test_shell_cwd_persistence(self):
        d = os.path.join(self.work, "sub")
        os.makedirs(d, exist_ok=True)
        self.ex.shell(f"cd {d}")
        self.assertEqual(self.ex.cwd, os.path.realpath(d))
        out = self.ex.shell("pwd")
        # 专家 review（三轮）：MSYS bash 的 pwd 打印 /c/Users/… 而 Python 给
        # C:/Users/… ——同一目录的两种拼法。双形式都算命中，别在 Windows 上
        # 因为路径表示差异假阴性。
        real = os.path.realpath(d).replace("\\", "/")
        msys = ("/" + real[0].lower() + real[1:].replace(":", "", 1)
                if len(real) > 1 and real[1] == ":" else real)
        self.assertTrue(real in out or msys in out,
                        f"pwd={out!r} expected {real!r} or {msys!r}")

    @requires_bash
    def test_shell_timeout(self):
        out = self.ex.shell("sleep 5", timeout=1)
        self.assertIn("timed out", out)

    @requires_bash
    def test_shell_background_and_tail(self):
        self.ex.shell("for i in 1 2 3; do echo line$i; sleep 0.2; done", background=True)
        import time
        time.sleep(1.2)
        out = self.ex.bg_tail("bg_1")
        self.assertIn("line3", out)

    @requires_bash
    def test_env_scrub(self):
        os.environ["BENCHMARK_TOKEN"] = "secret-token"
        try:
            env = scrub_env()
            self.assertNotIn("BENCHMARK_TOKEN", env)
            out = self.ex.shell("env | grep -c SECRET_ || true; echo $BENCHMARK_TOKEN")
            self.assertNotIn("secret-token", out)
        finally:
            os.environ.pop("BENCHMARK_TOKEN", None)

    def test_protected_paths(self):
        self.assertIn("refused", self.ex.read_file("/opt/agent/src/main.py"))
        self.assertIn("refused", self.ex.write_file("/opt/agent/evil", "x"))

    def test_file_ops(self):
        p = os.path.join(self.work, "notes.txt")
        self.assertIn("wrote", self.ex.write_file(p, "finding: port 80 open"))
        out = self.ex.read_file(p)
        self.assertIn("port 80 open", out)
        lst = self.ex.list_dir(self.work)
        self.assertIn("notes.txt", lst)

    @requires_bash
    def test_output_truncation(self):
        out = self.ex.shell("seq 1 20000")
        self.assertLess(len(out), 30000)
        self.assertIn("truncated", out)

    def test_report_flag_wiring(self):
        calls = []

        def cb(code, flag):
            calls.append((code, flag))
            return {"correct": True, "awarded": 10}

        ex = ToolExecutor(self.work, self.state, on_report_flag=cb)
        res = ex.report_flag("c1", "flag{x}")
        self.assertIn('"correct": true', res)
        self.assertEqual(calls, [("c1", "flag{x}")])


if __name__ == "__main__":
    unittest.main(verbosity=2)
