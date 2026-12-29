"""步骤白话解（src/steps.py）的行为钉子。

核心风险同 FRAMING：**加工具却忘了配白话解**。映射表是手写的，agent.py
的 TOOL_SCHEMAS 一变就会漏——下面第一条哨兵用例把两边名字集合钉在一起。
"""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "src"))

from agent import TOOL_SCHEMAS, Solver                  # noqa: E402
from steps import SHELL_PLAIN, TOOL_PLAIN, describe_step  # noqa: E402


class ToolCoverage(unittest.TestCase):
    def test_every_tool_has_a_plain_sentence(self):
        """工具清单与白话解表必须一一对应。"""
        # TOOL_SCHEMAS 是 OpenAI 工具形状：名字嵌在 function 里
        declared = sorted(t["function"]["name"] for t in TOOL_SCHEMAS)
        covered = sorted(TOOL_PLAIN)
        self.assertEqual(declared, covered,
                         "agent.TOOL_SCHEMAS 与 steps.TOOL_PLAIN 不一致："
                         f"只在清单={set(declared) - set(covered)}，"
                         f"只在映射={set(covered) - set(declared)}")

    def test_unknown_tool_still_gets_a_sentence(self):
        """映射表外的工具名也不能吐空——报表里不该出现一行没字的步骤。"""
        out = describe_step("teleport", {"x": 1})
        self.assertTrue(out.strip())
        self.assertIn("teleport", out)


class ShellRefinement(unittest.TestCase):
    def test_known_commands_get_the_specific_sentence(self):
        self.assertEqual(
            describe_step("shell", {"command": "nmap -sV -p- 10.0.0.5"}),
            "扫一遍目标：开了哪些端口、跑什么服务")
        self.assertEqual(
            describe_step("shell", {"command": "sqlmap -u 'http://x/' --batch"}),
            "对着参数试 SQL 注入")
        self.assertEqual(
            describe_step("shell", {"command": "hydra -l admin -P w.txt ssh://x"}),
            "拿字典撞用户名密码")

    def test_wrappers_are_stripped_before_matching(self):
        """`sudo nmap` 若只看到 sudo，就退化成通用句——解释就白给了。"""
        self.assertEqual(
            describe_step("shell", {"command": "sudo nmap -sV x"}),
            "扫一遍目标：开了哪些端口、跑什么服务")
        self.assertEqual(
            describe_step("shell", {"command": "timeout 30 nmap x"}),
            "扫一遍目标：开了哪些端口、跑什么服务")

    def test_unknown_command_falls_back_to_tool_plus_head(self):
        out = describe_step("shell", {"command": "frobnicate --the-whatever"})
        self.assertEqual(out, "敲一条命令：frobnicate")

    def test_priority_prefers_the_specific_match(self):
        """sqlmap 里也含 'map'、命令行里也可能有 grep——特异者须在前。"""
        out = describe_step("shell",
                            {"command": "sqlmap -u http://x/ | grep flag"})
        self.assertEqual(out, "对着参数试 SQL 注入")

    def test_empty_command_is_still_a_sentence(self):
        self.assertEqual(describe_step("shell", {"command": "   "}), "敲一条命令")


class NonShellDetail(unittest.TestCase):
    def test_key_arguments_are_summarised_not_dumped(self):
        out = describe_step("http", {"method": "post",
                                     "url": "http://10.0.0.5/login",
                                     "body": "u=a&p=b" * 40})
        self.assertTrue(out.startswith("发一个 HTTP 请求"))
        self.assertIn("POST http://10.0.0.5/login", out)
        self.assertNotIn("u=a&p=b", out)      # body 不倒进来

    def test_tcp_and_flag_and_kb(self):
        self.assertIn("10.0.0.5:1337",
                      describe_step("tcp", {"host": "10.0.0.5", "port": 1337}))
        self.assertIn("flag{abc}",
                      describe_step("report_flag", {"flag": "flag{abc}"}))
        self.assertIn("查「", describe_step("kb_lookup", {"query": "smb 横移"}))

    def test_missing_arguments_do_not_explode(self):
        for name in ("http", "tcp", "read_file", "write_file", "list_dir",
                     "kb_lookup", "crypto_probe", "cve_match", "report_flag",
                     "bg_tail", "shell"):
            out = describe_step(name, {})
            self.assertTrue(out.strip(), f"{name} 吐了空")

    def test_garbage_never_raises(self):
        """给人看的解释不该拖垮解题：畸形输入一律吞掉。"""
        self.assertEqual(describe_step("", {}), "（不明工具调用）")
        self.assertTrue(describe_step("http", None).strip())
        self.assertTrue(describe_step("shell", "not-a-dict").strip())


class StepEmission(unittest.TestCase):
    """solver 那侧：三个去处都要有，且回调抛错不能带崩解题。"""

    class _LLM:
        calls = 0
        failures = 0
        no_tools_fallbacks = 0
        simple_tools_fallbacks = 0
        truncated = 0
        tokens_in = 0
        tokens_out = 0
        tokens_by_model: dict = {}

        def chat(self, messages, tools=None, **kw):
            return {"role": "assistant", "content": "done", "tool_calls": []}

    def _dispatch_one(self, name, args):
        work = tempfile.mkdtemp(prefix="tsec-steps-")
        ex = _Ex(work)
        seen: list = []
        logger = _RecordingLogger()
        s = Solver(self._LLM(), ex, "c1", logger=logger,
                   on_step=lambda *a: seen.append(a))
        s.steps = 4
        s._dispatch(name, args, None)
        return s, seen, ex, logger

    def test_step_reaches_log_feed_and_callback(self):
        s, seen, ex, logger = self._dispatch_one(
            "shell", {"command": "nmap -sV x"})
        try:
            self.assertEqual(len(s.step_feed), 1)
            rec = s.step_feed[0]
            self.assertEqual(rec["tool"], "shell")
            self.assertEqual(rec["step"], 5)          # self.steps + 1
            self.assertEqual(rec["plain"],
                             "扫一遍目标：开了哪些端口、跑什么服务")
            self.assertEqual(seen, [("c1", "shell", rec["plain"], 5)])
            # 运行日志的步骤流：这一步得有一行白话
            self.assertTrue(any("[step 5]" in ln for ln in logger.lines),
                            logger.lines)
        finally:
            ex.shutdown_background()

    def test_callback_exception_does_not_break_dispatch(self):
        work = tempfile.mkdtemp(prefix="tsec-steps-")
        ex = _Ex(work)

        def boom(*a):
            raise RuntimeError("reporting is optional")

        s = Solver(self._LLM(), ex, "c1", on_step=boom)
        try:
            out = s._dispatch("shell", {"command": "ls /"}, None)
            self.assertNotIsInstance(out, type(None))   # 照常拿到工具结果
            self.assertEqual(len(s.step_feed), 1)
        finally:
            ex.shutdown_background()


class _RecordingLogger:
    """记账 logger：Solver 会 self.log.info(...)，测试要断言那行真打了。"""

    def __init__(self):
        self.lines: list = []

    def __getattr__(self, item):
        def _emit(msg, *args):
            self.lines.append(msg % args if args else str(msg))
        return _emit


class _Ex:
    """最小假执行器：只服务 _dispatch，别真跑 shell。"""

    def __init__(self, workdir):
        self.workdir = workdir
        self.on_report_flag = None

    def shell(self, command, timeout=120, background=False, session=""):
        return f"ran: {command}"

    def bg_tail(self, job_id, lines=50):
        return ""

    def http(self, **kw):
        return "200 ok"

    def tcp(self, *a, **kw):
        return ""

    def read_file(self, path, session=""):
        return ""

    def write_file(self, path, content, session=""):
        return "wrote"

    def list_dir(self, path=".", session=""):
        return ""

    def kb_lookup(self, query, limit=5):
        return ""

    def crypto_probe(self, data, keys=None, crib="", limit=8):
        return ""

    def cve_match(self, text, limit=5):
        return ""

    def shutdown_background(self):
        pass


class ReportRendering(unittest.TestCase):
    """报表页：步骤事件归"步骤"组，白话解提到主标签位。"""

    def test_step_events_render_as_plain_labels(self):
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), "tools"))
        import run_report
        events = [
            {"ts": 1000.0, "event": "step", "code": "c1", "tool": "shell",
             "plain": "扫一遍目标：开了哪些端口、跑什么服务", "step": 5},
            {"ts": 1001.0, "event": "flag_verdict", "code": "c1",
             "correct": True, "awarded": 10},
        ]
        rows, chips = run_report._timeline(events, {})
        step_rows = [r for r in rows if r["e"] == "step"]
        self.assertEqual(len(step_rows), 1)
        self.assertEqual(step_rows[0]["g"], "步骤")
        self.assertEqual(step_rows[0]["p"],
                         "扫一遍目标：开了哪些端口、跑什么服务")
        # plain 已从字段堆里 pop 出去当标签，不该再重复出现在 JSON 里
        self.assertNotIn("plain", step_rows[0]["d"])
        # 点 chip 能只筛"步骤"——否则它会被生命周期事件挤掉
        self.assertIn("步骤 (1)", chips)


class PerModeWording(unittest.TestCase):
    """一个进程里两种模式都会跑：覆盖表必须是入参，不能改写模块字典。

    渗透版没有平台裁决，report_flag 的白话解"看平台怎么判"是赛台口吻。
    原先唯一的修法是把 PentestSolver 的词写回 TOOL_PLAIN——于是平台版
    的报表也会被串改，而且谁先跑谁赢，测试顺序能决定结果。
    """

    def test_plain_argument_overrides_one_tool(self):
        before = dict(TOOL_PLAIN)
        out = describe_step("report_flag", {"flag": "flag{x}"},
                            plain={"report_flag": "记成一条发现"})
        self.assertTrue(out.startswith("记成一条发现："), out)
        self.assertIn("flag{x}", out)
        # 覆盖只影响这一次调用
        self.assertEqual(TOOL_PLAIN, before)
        self.assertIn("看平台怎么判", describe_step("report_flag",
                                                    {"flag": "flag{x}"}))

    def test_override_is_scoped_to_one_tool(self):
        """覆盖表只换指定的那一项，别把别的工具也拖下水。"""
        out = describe_step("shell", {"command": "nmap -sV 10.0.0.5"})
        self.assertIn("扫一遍目标", out)
        out2 = describe_step("shell", {"command": "nmap -sV 10.0.0.5"},
                             plain={"report_flag": "记成一条发现"})
        self.assertEqual(out, out2)

    def test_empty_override_is_noop(self):
        self.assertEqual(
            describe_step("report_flag", {"flag": "f"}),
            describe_step("report_flag", {"flag": "f"}, plain={}))
        # 值为 None 的键也不该把原句换成 None
        out = describe_step("report_flag", {"flag": "f"},
                            plain={"report_flag": None})
        self.assertIn("看平台怎么判", out)

    def test_fallback_branch_also_honours_override(self):
        """未登记的工具名走兜底，覆盖表同样得生效。"""
        out = describe_step("brand_new_tool", {},
                            plain={"brand_new_tool": "记成一条发现"})
        self.assertTrue(out.startswith("记成一条发现"), out)

    def test_solver_step_plain_wiring(self):
        """Solver 必须把 self.step_plain 透给 describe_step。

        壳测试：真 Solver 的 _note_step 走一遍，别只断言属性存在。
        """
        import inspect

        import agent as agent_mod
        src = inspect.getsource(agent_mod)
        self.assertIn("step_plain", src)
        seen = []
        real = agent_mod.describe_step

        def spy(name, args=None, plain=None):
            seen.append(plain)
            return real(name, args, plain=plain)

        agent_mod.describe_step = spy
        try:
            s = Solver.__new__(Solver)
            s.step_plain = {"report_flag": "记成一条发现"}
            s.step_feed = []
            s.code = "c1"
            s.steps = 0
            s.on_step = None
            s.log = None
            agent_mod.Solver._note_step(s, "report_flag", {"flag": "flag{x}"})
        finally:
            agent_mod.describe_step = real
        self.assertTrue(seen, "describe_step 没被调用")
        self.assertEqual(seen[-1], {"report_flag": "记成一条发现"})
        self.assertEqual(s.step_feed[-1]["plain"], "记成一条发现：flag{x}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
