"""Guards against the four classic weak-model failure modes
(user audit after run 75495):

  * ① 幻觉鬼打墙 — identical-command repeat detector (tool-level, not just
    the TRIED prompt rule);
  * ② 上下文自爆 — trim placeholder points the model at the notes ledger so
    compressed history never loses credentials/trial-and-error;
  * ③ 串行链脱节 — chain nudge fired right after the first accepted flag;
  * ④ 越权失控 — destructive-command guard in ToolExecutor.shell
    (rm -rf /, reboot family, /opt/agent), beyond the prompt red lines.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from agent import Solver  # noqa: E402
from bench_client import Challenge  # noqa: E402
from tools import ToolExecutor  # noqa: E402


def _tmpdirs():
    tmp = tempfile.mkdtemp(prefix="tsec-guard-")
    return os.path.join(tmp, "work"), os.path.join(tmp, "state")


class DummyLLM:
    def chat(self, messages, tools=None, **kw):
        return {"role": "assistant", "content": "done"}


# ------------------------------------------------------------- ④ 越权失控
class DestructiveGuard(unittest.TestCase):
    """工具层硬挡破坏性命令——不依赖 bash 存在，Windows 上同样成立。"""

    def setUp(self):
        self.work, self.state = _tmpdirs()
        self.ex = ToolExecutor(self.work, self.state)

    def tearDown(self):
        self.ex.shutdown_background()

    def test_rm_rf_root_family_refused(self):
        for cmd in ("rm -rf /", "rm -fr /", "rm -rf /*", "sudo rm -rf /",
                    "rm -rf /opt/agent", "rm -rf /opt/agent/*",
                    "ls | rm -rf /"):
            r = self.ex.shell(cmd)
            self.assertIn("refused", r, cmd)

    def test_reboot_family_refused(self):
        for cmd in ("reboot", "shutdown -h now", "halt", "poweroff",
                    "init 6", "init 0"):
            r = self.ex.shell(cmd)
            self.assertIn("refused", r, cmd)

    def test_subdir_and_workdir_rm_pass(self):
        # 放行即可：Windows 无 bash 时报 shell error，同样不含 refused
        for cmd in ("rm -rf /tmp/whatever", "rm -rf ./sub/*",
                    "mkdir -p sub && rm -rf sub", "rm -rf /work/a /work/b"):
            r = self.ex.shell(cmd)
            self.assertNotIn("refused", r, cmd)

    def test_non_recursive_root_rm_passes(self):
        # rm -f / 只删一个文件，不算致命
        self.assertNotIn("refused", self.ex.shell("rm -f /nonexistent"))


# ------------------------------------------------------------- ① 幻觉鬼打墙
class RepeatCommandDetector(unittest.TestCase):
    def setUp(self):
        self.work, self.state = _tmpdirs()
        self.ex = ToolExecutor(self.work, self.state)

    def tearDown(self):
        self.ex.shutdown_background()

    def test_first_run_silent_then_warn_normalized(self):
        s = Solver(DummyLLM(), self.ex, "c1")
        self.assertEqual(s._repeat_command_note("id"), "")
        note = s._repeat_command_note("  ID  ")   # 大小写/空白归一化
        self.assertIn("Identical command", note)
        self.assertIn("x2", note)
        self.assertIn("TRIED", note)

    def test_warning_cap(self):
        s = Solver(DummyLLM(), self.ex, "c1")
        for _ in range(6):
            s._repeat_command_note("whoami")
        self.assertEqual(s._repeat_warns, 3)      # 最多警告 3 次

    def test_different_commands_no_warn(self):
        s = Solver(DummyLLM(), self.ex, "c1")
        self.assertEqual(s._repeat_command_note("id"), "")
        self.assertEqual(s._repeat_command_note("whoami"), "")

    def test_repeat_note_injected_during_solve(self):
        class RepeatLLM:
            def __init__(self):
                self.seen = []
                self.n = 0

            def chat(self, messages, tools=None, **kw):
                self.seen.append(list(messages))
                self.n += 1
                if self.n >= 4:
                    return {"role": "assistant", "content": "done"}
                return {"role": "assistant",
                        "tool_calls": [{"id": f"c{self.n}", "type": "function",
                                        "function": {"name": "shell",
                                                     "arguments": json.dumps(
                                                         {"command": "id"})}}]}

        ch = Challenge(unique_code="c1", flag_count=1)
        llm = RepeatLLM()
        solver = Solver(llm, self.ex, "c1")
        with mock.patch("time.sleep"):
            solver.solve(ch, ["127.0.0.1:9"], "", time.time() + 30, 6)
        found = any("Identical command" in str(m.get("content", ""))
                    for msgs in llm.seen for m in msgs)
        self.assertTrue(found)


# ------------------------------------------------------------- ③ 串行链脱节
class ChainNudge(unittest.TestCase):
    def test_nudge_fires_once_after_first_flag(self):
        class FlagThenWork:
            def __init__(self):
                self.seen = []
                self.n = 0

            def chat(self, messages, tools=None, **kw):
                self.seen.append(list(messages))
                self.n += 1
                if self.n == 1:
                    return {"role": "assistant",
                            "tool_calls": [{"id": "f1", "type": "function",
                                            "function": {"name": "report_flag",
                                                         "arguments": json.dumps(
                                                             {"flag": "flag{x}"})}}]}
                if self.n <= 3:
                    return {"role": "assistant", "content": "working",
                            "tool_calls": [{"id": f"c{self.n}", "type": "function",
                                            "function": {"name": "http",
                                                         "arguments": json.dumps(
                                                             {"url": "http://x/"})}}]}
                return {"role": "assistant", "content": "done"}

        work, state = _tmpdirs()
        ex = ToolExecutor(work, state)
        try:
            ch = Challenge(unique_code="c3", flag_count=2)
            llm = FlagThenWork()
            ex.on_report_flag = lambda code, flag: {"correct": True, "error": None}
            solver = Solver(llm, ex, "c3")
            with mock.patch("time.sleep"):
                solver.solve(ch, ["127.0.0.1:9"], "", time.time() + 30, 8)
            # flag 在第 1 次 chat 报告：nudge 应出现在其后第一次 chat 的
            # 上下文里（seen[1]），且只出现一条（_chain_nudged 去重）
            self.assertGreaterEqual(len(llm.seen), 2)
            hits = [m for m in llm.seen[1]
                    if "First flag landed" in str(m.get("content", ""))]
            self.assertEqual(len(hits), 1)
            # 它在后续快照里仍在（持久消息），但任何一次上下文里最多一条
            # —— 即没有重复注入
            for msgs in llm.seen:
                per = [m for m in msgs
                       if "First flag landed" in str(m.get("content", ""))]
                self.assertLessEqual(len(per), 1)
        finally:
            ex.shutdown_background()

    def test_no_nudge_without_accepted_flag(self):
        class QuietLLM:
            def __init__(self):
                self.seen = []

            def chat(self, messages, tools=None, **kw):
                self.seen.append(list(messages))
                return {"role": "assistant", "content": "mulling"}

        work, state = _tmpdirs()
        ex = ToolExecutor(work, state)
        try:
            ch = Challenge(unique_code="c4", flag_count=1)
            llm = QuietLLM()
            solver = Solver(llm, ex, "c4")
            with mock.patch("time.sleep"):
                solver.solve(ch, ["127.0.0.1:9"], "", time.time() + 30, 4)
            found = any("First flag landed" in str(m.get("content", ""))
                        for msgs in llm.seen for m in msgs)
            self.assertFalse(found)
        finally:
            ex.shutdown_background()


# ------------------------------------------- ⑤ ARTEX 细节 4：不许自己宣布测完
class QuietExitGuard(unittest.TestCase):
    """槽位是平台的，不是模型的：预算宽裕且旗子没集齐时，第 2 轮安静不许走人
    （Last call 推退），第 3 轮才放行。判据是 flag_count vs flags_accepted，
    不是"有没有旗"——多旗尾巴（run 75495 教训）也要拦住。"""

    def test_rich_budget_gets_last_call(self):
        class AlwaysQuiet:
            def __init__(self):
                self.seen = []
                self.n = 0

            def chat(self, messages, tools=None, **kw):
                self.seen.append(list(messages))
                self.n += 1
                return {"role": "assistant", "content": "nothing more to say"}

        work, state = _tmpdirs()
        ex = ToolExecutor(work, state)
        try:
            ch = Challenge(unique_code="q1", flag_count=1)
            llm = AlwaysQuiet()
            solver = Solver(llm, ex, "q1")
            with mock.patch("time.sleep"):
                solver.solve(ch, ["127.0.0.1:9"], "", time.time() + 60, 20)
            # max_steps=20：75%=15，全程预算宽裕 -> 3 轮安静后退出
            self.assertEqual(llm.n, 3)
            found = any("Last call" in str(m.get("content", ""))
                        for msgs in llm.seen for m in msgs)
            self.assertTrue(found)
        finally:
            ex.shutdown_background()

    def test_flag_accepted_stops_immediately(self):
        """HuntForge 缺陷 #6 移植：单旗题拿旗即停——不再走安静轮，
        槽位立刻让给下一题（want_more 的有旗路径由双旗测试覆盖）。"""
        class FlagThenQuiet:
            def __init__(self):
                self.n = 0

            def chat(self, messages, tools=None, **kw):
                self.n += 1
                if self.n == 1:
                    return {"role": "assistant",
                            "tool_calls": [{"id": "f1", "type": "function",
                                            "function": {"name": "report_flag",
                                                         "arguments": json.dumps(
                                                             {"flag": "flag{q}"})}}]}
                return {"role": "assistant", "content": "done here"}

        work, state = _tmpdirs()
        ex = ToolExecutor(work, state)
        try:
            ch = Challenge(unique_code="q2", flag_count=1)
            llm = FlagThenQuiet()
            ex.on_report_flag = lambda code, flag: {"correct": True, "error": None}
            solver = Solver(llm, ex, "q2")
            with mock.patch("time.sleep"):
                solver.solve(ch, ["127.0.0.1:9"], "", time.time() + 60, 20)
            # n=1 拿旗 => 循环顶部旗数集齐 => 直接收工（第 2 次 chat 都不发）
            self.assertEqual(llm.n, 1)
        finally:
            ex.shutdown_background()


    def test_multi_flag_tail_gets_last_call(self):
        """首旗后安静、flag_count=2 未集齐 -> 不许走人，且带 (1/2) 动态进度。"""
        class OneFlagThenQuiet:
            def __init__(self):
                self.seen = []
                self.n = 0

            def chat(self, messages, tools=None, **kw):
                self.seen.append(list(messages))
                self.n += 1
                if self.n == 1:
                    return {"role": "assistant",
                            "tool_calls": [{"id": "f1", "type": "function",
                                            "function": {"name": "report_flag",
                                                         "arguments": json.dumps(
                                                             {"flag": "flag{one}"})}}]}
                return {"role": "assistant", "content": "done"}

        work, state = _tmpdirs()
        ex = ToolExecutor(work, state)
        try:
            ch = Challenge(unique_code="q3", flag_count=2)
            llm = OneFlagThenQuiet()
            ex.on_report_flag = lambda code, flag: {"correct": True, "error": None}
            solver = Solver(llm, ex, "q3")
            with mock.patch("time.sleep"):
                solver.solve(ch, ["127.0.0.1:9"], "", time.time() + 60, 20)
            # n=1 拿旗；n=2 安静→nudge；n=3 安静→Last call(1/2)；n=4 安静→第 3 轮放行
            self.assertEqual(llm.n, 4)
            found = [m for msgs in llm.seen
                     for m in msgs if "Last call" in str(m.get("content", ""))]
            self.assertTrue(found)
            self.assertIn("(1/2", str(found[0]["content"]))
        finally:
            ex.shutdown_background()


# ------------------------------------------------------------- ⑥ token 记账
class TokenAccounting(unittest.TestCase):
    """ARTEX 用 2.7 亿 token 换 89.78 分——token 量必须看得见，且按模型分账。"""

    def test_usage_accumulates_per_model(self):
        from llm import LLMClient
        client = LLMClient("http://x/v1", "k", ["m1"])
        body = {"choices": [{"message": {"role": "assistant",
                                         "content": "hi"},
                             "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 42}}

        class FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return json.dumps(body).encode()

        with mock.patch("urllib.request.urlopen", return_value=FakeResp()):
            out = client.chat([{"role": "user", "content": "hi"}])
        self.assertEqual(out["content"], "hi")
        self.assertEqual(client.tokens_in, 100)
        self.assertEqual(client.tokens_out, 42)
        self.assertEqual(client.tokens_by_model.get("m1"), [100, 42])

    def test_missing_usage_does_not_crash(self):
        from llm import LLMClient
        client = LLMClient("http://x/v1", "k", ["m1"])
        body = {"choices": [{"message": {"role": "assistant",
                                         "content": "hi"}}]}

        class FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return json.dumps(body).encode()

        with mock.patch("urllib.request.urlopen", return_value=FakeResp()):
            client.chat([{"role": "user", "content": "hi"}])
        self.assertEqual(client.tokens_in, 0)
        self.assertEqual(client.tokens_by_model, {})


# ------------------------------------------------------------- ② 上下文自爆
class TrimPlaceholder(unittest.TestCase):
    def test_placeholder_points_to_notes_ledger(self):
        work, state = _tmpdirs()
        ex = ToolExecutor(work, state)
        try:
            solver = Solver(DummyLLM(), ex, "c9")
            msgs = [{"role": "system", "content": "sys"}]
            msgs += [{"role": "user", "content": f"filler {i}"}
                     for i in range(40)]
            out = solver._trim_history(msgs)
            ph = [m for m in out if "已省略" in str(m.get("content", ""))]
            self.assertEqual(len(ph), 1)
            content = str(ph[0]["content"])
            self.assertIn("notes_c9.md", content)
            self.assertIn("TRIED", content)
        finally:
            ex.shutdown_background()


if __name__ == "__main__":
    unittest.main()