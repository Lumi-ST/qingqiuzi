"""P0 (parallel workers + session isolation) and P1 features:

  * ToolExecutor per-session cwd isolation + per-session kill_active;
  * http tool cookie persistence (login-then-access chains);
  * Solver adaptive hint (stuck at ~40% of step budget, no flag yet);
  * Driver second pass (re-queue unsolved challenges when budget allows).
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.join(ROOT, "mock"))

import mock_platform  # noqa: E402
from agent import Solver  # noqa: E402
from bench_client import (Challenge, StartResult, SubmitResult,  # noqa: E402
                          TransportError)
from config import Config  # noqa: E402
from driver import Driver  # noqa: E402
from tools import ToolExecutor  # noqa: E402

HAS_BASH = sys.platform != "win32" or os.environ.get("TSEC_SHELL")


def _tmpdirs():
    tmp = tempfile.mkdtemp(prefix="tsec-wf-")
    return os.path.join(tmp, "work"), os.path.join(tmp, "state")


# --------------------------------------------------------------- sessions
@unittest.skipUnless(HAS_BASH, "bash not available on this host")
class SessionIsolation(unittest.TestCase):
    def setUp(self):
        self.work, self.state = _tmpdirs()
        self.ex = ToolExecutor(self.work, self.state)
        # 两个 session 各自的子目录
        self.d_a = os.path.join(self.work, "a")
        self.d_b = os.path.join(self.work, "b")
        os.makedirs(self.d_a)
        os.makedirs(self.d_b)

    def tearDown(self):
        self.ex.shutdown_background()

    def test_cwd_isolated_per_session(self):
        r = self.ex.shell(f"cd {self.d_a}", session="a")
        self.assertIn(self.d_a, r)
        r = self.ex.shell(f"cd {self.d_b}", session="b")
        self.assertIn(self.d_b, r)
        # 各 session 的 pwd 互不串味
        out_a = self.ex.shell("pwd", session="a")
        out_b = self.ex.shell("pwd", session="b")
        self.assertIn(self.d_a, out_a)
        self.assertIn(self.d_b, out_b)
        # 默认 session 不受影响
        out_d = self.ex.shell("pwd")
        self.assertIn(os.path.realpath(self.work), out_d)

    def test_kill_active_isolated_per_session(self):
        # 每个 session 一个长活前台进程；弃疗 a 不应杀死 b 的进程
        procs = {}
        for sess in ("a", "b"):
            p = subprocess.Popen(["sleep", "30"],
                                 stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL,
                                 start_new_session=True)
            procs[sess] = p
            with self.ex._fg_lock:
                self.ex._fg.setdefault(sess, set()).add(p)
        self.ex.kill_active(session="a")
        # SIGKILL 后收割有微小窗口：轮询等待 a 退出，b 必须始终存活
        for _ in range(100):
            if procs["a"].poll() is not None:
                break
            time.sleep(0.02)
        self.assertEqual(procs["a"].poll(), -9)       # 已被杀
        self.assertIsNone(procs["b"].poll())          # 仍存活
        # 清理
        procs["b"].kill()

    def test_bg_jobs_tracked_per_session(self):
        self.ex.shell("sleep 30", background=True, session="a")
        self.ex.shell("sleep 30", background=True, session="b")
        jobs = {j: e[1] for j, e in self.ex._bg.items()}
        self.assertEqual(sorted(jobs.values()), ["a", "b"])
        self.ex.kill_active(session="a")
        remaining = {j: e[1] for j, e in self.ex._bg.items()}
        self.assertEqual(list(remaining.values()), ["b"])


# ----------------------------------------------------------------- cookies
class HttpCookies(unittest.TestCase):
    def test_cookie_persists_across_calls(self):
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path == "/set":
                    self.send_response(200)
                    self.send_header("Set-Cookie", "sid=abc123; Path=/")
                    body = b"cookie set"
                else:  # /echo — 回显收到的 Cookie 头
                    self.send_response(200)
                    body = (self.headers.get("Cookie") or "(no cookie)").encode()
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            work, state = _tmpdirs()
            ex = ToolExecutor(work, state)
            ex.http(url=f"http://127.0.0.1:{port}/set")
            out = ex.http(url=f"http://127.0.0.1:{port}/echo")
            self.assertIn("sid=abc123", out)
            # 另一台主机不共享该 jar
            ex2_jars = list(ex._cookie_jars.keys())
            self.assertEqual(len(ex2_jars), 1)
            ex.shutdown_background()
        finally:
            server.shutdown()

    def test_cookie_jars_isolated_per_session_and_cleared(self):
        """专家 review（三轮）：平台 IP 只在 start/close 之间有效、可能被
        下一题复用——cookie 罐按 (session, netloc) 键控 + 按题 close_session
        清理，上一题的登录态不许串到新题。"""
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path == "/set":
                    self.send_response(200)
                    self.send_header("Set-Cookie", "sid=abc; Path=/")
                    body = b"set"
                else:
                    self.send_response(200)
                    body = (self.headers.get("Cookie") or "(none)").encode()
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            work, state = _tmpdirs()
            ex = ToolExecutor(work, state)
            url = f"http://127.0.0.1:{port}"
            ex.http(url=url + "/set", session="cA")        # A 题登录
            # 同一主机、另一题：不该带着 A 的登录态
            self.assertIn("(none)", ex.http(url=url + "/echo", session="cB"))
            self.assertIn("sid=abc",                        # A 自己的还在
                          ex.http(url=url + "/echo", session="cA"))
            self.assertEqual(len(ex._cookie_jars), 2)
            ex.close_session("cA")                          # 按题收尾
            self.assertEqual(len(ex._cookie_jars), 1)
            self.assertIn("(none)", ex.http(url=url + "/echo", session="cA"))
            ex.shutdown_background()
        finally:
            server.shutdown()


# ----------------------------------------------------------- adaptive hint
class RecordingLLM:
    """Never reports a flag; records every messages list it receives."""

    def __init__(self, hint_text=None):
        self.hint_text = hint_text
        self.seen_messages: list = []
        self.n = 0

    def chat(self, messages, tools=None, **kw):
        self.seen_messages.append(list(messages))
        self.n += 1
        return {"role": "assistant", "content": "still thinking",
                "tool_calls": [{"id": f"c{self.n}", "type": "function",
                                "function": {"name": "http",
                                             "arguments": json.dumps(
                                                 {"url": "http://x/"})}}]}


class AdaptiveHint(unittest.TestCase):
    def test_hint_fetched_when_stuck(self):
        work, state = _tmpdirs()
        ex = ToolExecutor(work, state)
        try:
            ch = Challenge(unique_code="c1", flag_count=1)
            llm = RecordingLLM()
            hint_calls = []

            def provider():
                hint_calls.append(1)
                return "try the backup endpoint"

            solver = Solver(llm, ex, "c1", hint_provider=provider)
            with mock.patch("time.sleep"):
                solver.solve(ch, ["127.0.0.1:9"], "", time.time() + 30, 10)
            # 10 步预算的 40% = 4 步：卡壳后应恰好取一次 hint
            self.assertEqual(len(hint_calls), 1)
            # hint 确实注入了后续上下文
            injected = any("backup endpoint" in str(m.get("content", ""))
                           for m in llm.seen_messages[-1])
            self.assertTrue(injected)
        finally:
            ex.shutdown_background()

    def test_no_hint_when_flag_accepted_early(self):
        work, state = _tmpdirs()
        ex = ToolExecutor(work, state)
        try:
            ch = Challenge(unique_code="c2", flag_count=1)

            class EarlyFlagLLM(RecordingLLM):
                def chat(self, messages, tools=None, **kw):
                    resp = super().chat(messages, tools)
                    if self.n == 1:
                        resp["tool_calls"] = [
                            {"id": "f1", "type": "function",
                             "function": {"name": "report_flag",
                                          "arguments": json.dumps(
                                              {"flag": "flag{early}"})}}]
                    return resp

            calls = []
            solver = Solver(EarlyFlagLLM(), ex, "c2",
                            hint_provider=lambda: calls.append(1) or "h")
            verdict = {"correct": True}
            ex.on_report_flag = lambda code, flag: verdict
            with mock.patch("time.sleep"):
                solver.solve(ch, ["127.0.0.1:9"], "", time.time() + 30, 10)
            # 第 1 步就拿到 flag：40% 阈值处不再取 hint
            self.assertEqual(calls, [])
        finally:
            ex.shutdown_background()

    def test_hint_frac_difficulty_tilt(self):
        # 专家 review #9：hint 卡壳阈值按难度倾斜——hard 优先拿外部输入。
        # 账本承诺"use_hint 时按难度倾斜、测试钉住"，在此兑现。
        from driver import Driver
        hard = Challenge(unique_code="h", flag_count=1, difficulty="hard")
        med = Challenge(unique_code="m", flag_count=1, difficulty="medium")
        easy = Challenge(unique_code="e", flag_count=1, difficulty="easy")
        # 第七十九轮审计⑤收紧：0.25/0.4/0.55 -> 0.4/0.6/0.75
        # （19min 实盘注入 3 次 hint，hint 扣分，阈值整体后移）。
        self.assertEqual(Driver._hint_frac(None, hard), 0.4)
        self.assertEqual(Driver._hint_frac(None, med), 0.6)
        self.assertEqual(Driver._hint_frac(None, easy), 0.75)

    def test_hard_fetches_hint_earlier(self):
        # 行为级钉住：hard（hint_frac=0.25）比默认（0.4）更早取 hint。
        work, state = _tmpdirs()
        ex = ToolExecutor(work, state)
        try:
            ch = Challenge(unique_code="c1", flag_count=1, difficulty="hard")
            box: dict = {}

            def provider():
                box["step"] = box["solver"].steps
                return "h"

            solver = Solver(RecordingLLM(), ex, "c1",
                            hint_provider=provider, hint_frac=0.25)
            box["solver"] = solver
            with mock.patch("time.sleep"):
                solver.solve(ch, ["127.0.0.1:9"], "", time.time() + 30, 10)
            # 10×0.25=2.5 -> max(3, 2)=3：hard 在第 3 步取 hint（默认要第 4 步）
            self.assertEqual(box.get("step"), 3)
        finally:
            ex.shutdown_background()


# -------------------------------------------------------------- second pass
class SecondPassLLM:
    """Conversation-counting LLM: conversations 1-2 (pass-1 main solve +
    its recovery) report a WRONG flag; conversation 3+ (the second pass)
    reports the right one."""

    def __init__(self):
        self.n = 0
        self.conv = 0

    def chat(self, messages, tools=None, **kw):
        # fresh Solver conversation 判定：messages[1] 是 user_seed，且其后
        # 没有 tool 消息（覆盖三种开场：len==2 纯 seed、len==3 带
        # [harness pre-recon]、recovery 的 AUDITOR PROTOCOL 种子）。
        # 工具结果结尾的调用（[system, seed, tool_result]）不算新会话。
        if (str(messages[1].get("content", "")).startswith("Start on challenge")
                and not any(m.get("role") == "tool" for m in messages[2:])):
            self.conv += 1
            self.n = 0
        self.n += 1
        flag = "flag{right}" if self.conv >= 3 else "flag{wrong}"
        if self.n % 2 == 1:
            return {"role": "assistant", "content": "",
                    "tool_calls": [{"id": f"c{self.conv}_{self.n}",
                                    "type": "function",
                                    "function": {"name": "report_flag",
                                                 "arguments": json.dumps(
                                                     {"flag": flag})}}]}
        return {"role": "assistant", "content": "done", "tool_calls": []}


class FakeClientSP:
    def __init__(self):
        self.ch = Challenge(unique_code="c1", flag_count=1, total_score=100)
        self.submitted: list = []

    def list_challenges(self):
        return [self.ch]

    def start_challenge(self, code):
        return StartResult(code, ["127.0.0.1:9301"])

    def submit_flag(self, code, flag):
        self.submitted.append(flag)
        correct = (flag == "flag{right}")
        return SubmitResult(correct, 100 if correct else 0,
                            100 if correct else 0,
                            1 if correct else 0, 1,
                            1 if correct else None)

    def close_challenge(self, code):
        return True

    def get_hint(self, code):
        return None


class SecondPass(unittest.TestCase):
    def test_unsolved_requeued_when_budget_allows(self):
        work, state = _tmpdirs()
        os.environ.update({
            "BENCHMARK_BASE_URL": "http://127.0.0.1:1",
            "BENCHMARK_TOKEN": "test-token",
            "AGENT_API_KEY": "test-key",
            "AGENT_WORKDIR": work,
            "AGENT_STATE_DIR": state,
            "AGENT_TOTAL_MINUTES": "60",       # 充裕预算 -> 允许二轮
            "AGENT_PER_CHALLENGE_MIN": "2",
            "AGENT_PER_CHALLENGE_MAX": "5",
            "AGENT_MAX_STEPS": "6",
            "AGENT_ADAPTIVE_HINT": "0",        # 聚焦二轮本身
            "AGENT_LLM_PREFLIGHT": "0",        # 预检会扰动 conv 计数
        })
        fc = FakeClientSP()
        drv = Driver(Config.from_env(), llm=SecondPassLLM())
        drv.client = fc
        try:
            with mock.patch("time.sleep"):
                rc = drv.run()
            self.assertEqual(rc, 0)
            # 两个 flag 都提交过（wrong 首轮，right 二轮）
            self.assertIn("flag{wrong}", fc.submitted)
            self.assertIn("flag{right}", fc.submitted)
            self.assertEqual(drv.results["c1"]["status"], "solved")
            with open(drv.events_path, encoding="utf-8") as fh:
                events = [json.loads(x) for x in fh if x.strip()]
            self.assertTrue(any(e["event"] == "second_pass_started"
                                for e in events))
        finally:
            for k in ["BENCHMARK_BASE_URL", "BENCHMARK_TOKEN", "AGENT_API_KEY",
                      "AGENT_WORKDIR", "AGENT_STATE_DIR", "AGENT_TOTAL_MINUTES",
                      "AGENT_PER_CHALLENGE_MIN", "AGENT_PER_CHALLENGE_MAX",
                      "AGENT_MAX_STEPS", "AGENT_ADAPTIVE_HINT",
                      "AGENT_LLM_PREFLIGHT"]:
                os.environ.pop(k, None)

    def test_no_second_pass_when_budget_tight(self):
        fc = FakeClientSP()
        work, state = _tmpdirs()
        os.environ.update({
            "BENCHMARK_BASE_URL": "http://127.0.0.1:1",
            "BENCHMARK_TOKEN": "test-token",
            "AGENT_API_KEY": "test-key",
            "AGENT_WORKDIR": work,
            "AGENT_STATE_DIR": state,
            "AGENT_TOTAL_MINUTES": "10",       # < second_pass_min(20) -> 无二轮
            "AGENT_MAX_STEPS": "4",
            "AGENT_ADAPTIVE_HINT": "0",
            "AGENT_LLM_PREFLIGHT": "0",        # 预检会扰动 conv 计数
            # 钉旧版单发 recovery：驾驶舱默认 2 路线会抢在预算紧时
            # fan-out，把"无二轮"的断言抢戏
            "AGENT_COCKPIT_ROUTES": "1",
        })
        drv = Driver(Config.from_env(), llm=SecondPassLLM())
        drv.client = fc
        try:
            with mock.patch("time.sleep"):
                rc = drv.run()
            self.assertEqual(rc, 0)
            self.assertNotIn("flag{right}", fc.submitted)
            self.assertEqual(drv.results["c1"]["status"], "partial")
        finally:
            for k in ["BENCHMARK_BASE_URL", "BENCHMARK_TOKEN", "AGENT_API_KEY",
                      "AGENT_WORKDIR", "AGENT_STATE_DIR", "AGENT_TOTAL_MINUTES",
                      "AGENT_MAX_STEPS", "AGENT_ADAPTIVE_HINT",
                      "AGENT_LLM_PREFLIGHT", "AGENT_COCKPIT_ROUTES"]:
                os.environ.pop(k, None)


class AlwaysWrongLLM:
    """Never-solves LLM: every conversation ends in a wrong-flag report."""

    def chat(self, messages, tools=None, **kw):
        return {"role": "assistant", "content": "",
                "tool_calls": [{"id": "w", "type": "function",
                                "function": {"name": "report_flag",
                                             "arguments": json.dumps(
                                                 {"flag": "flag{wrong}"})}}]}


class HintClient(FakeClientSP):
    """FakeClientSP + non-empty hint (for observing revisit rotation)."""

    def get_hint(self, code):
        return "hint: check the config files"


class MultiPassSweep(unittest.TestCase):
    """run 74815 教训：两轮封顶，50 题 67min 打完、393min 闲置零提交。
    扫尾应在预算与未解题仍在时继续，且 pass>=2 轮换策略（升级模型+hint）。"""

    ENV_KEYS = ["BENCHMARK_BASE_URL", "BENCHMARK_TOKEN", "AGENT_API_KEY",
                "AGENT_WORKDIR", "AGENT_STATE_DIR", "AGENT_TOTAL_MINUTES",
                "AGENT_PER_CHALLENGE_MIN", "AGENT_PER_CHALLENGE_MAX",
                "AGENT_MAX_STEPS", "AGENT_ADAPTIVE_HINT",
                "AGENT_LLM_PREFLIGHT", "AGENT_ESCALATE_MODEL",
                "AGENT_MAX_PASSES", "AGENT_MAX_ATTEMPTS_ZERO"]

    def setUp(self):
        self.work, self.state = _tmpdirs()
        os.environ.update({
            "BENCHMARK_BASE_URL": "http://127.0.0.1:1",
            "BENCHMARK_TOKEN": "test-token",
            "AGENT_API_KEY": "test-key",
            "AGENT_WORKDIR": self.work,
            "AGENT_STATE_DIR": self.state,
            "AGENT_TOTAL_MINUTES": "60",       # 充裕预算 -> 持续扫尾
            "AGENT_PER_CHALLENGE_MIN": "1",
            "AGENT_PER_CHALLENGE_MAX": "2",
            "AGENT_MAX_STEPS": "4",
            "AGENT_ADAPTIVE_HINT": "0",        # 聚焦多轮本身
            "AGENT_LLM_PREFLIGHT": "0",        # 预检会扰动 conv 计数
            # 本用例测的是多轮扫尾机器本身，不是零旗降级上限
            "AGENT_MAX_ATTEMPTS_ZERO": "6",
        })

    def tearDown(self):
        for k in self.ENV_KEYS:
            os.environ.pop(k, None)

    def _events(self, drv):
        with open(drv.events_path, encoding="utf-8") as fh:
            return [json.loads(x) for x in fh if x.strip()]

    def test_sweeps_until_max_passes(self):
        fc = FakeClientSP()
        drv = Driver(Config.from_env(), llm=AlwaysWrongLLM())
        drv.client = fc
        with mock.patch("time.sleep"):
            rc = drv.run()
        self.assertEqual(rc, 0)
        ev = self._events(drv)
        n_sweeps = sum(1 for e in ev if e["event"] == "second_pass_started")
        # 默认 max_passes=12 -> 首攻后最多 12 次再攻；至少 3 轮才叫多轮
        self.assertGreaterEqual(n_sweeps, 3)
        self.assertGreaterEqual(drv._pass_n, 4)

    def test_revisit_pass_fetches_hint(self):
        os.environ["AGENT_ESCALATE_MODEL"] = "escalate-model"
        fc = HintClient()
        drv = Driver(Config.from_env(), llm=AlwaysWrongLLM())
        drv.client = fc
        with mock.patch("time.sleep"):
            rc = drv.run()
        self.assertEqual(rc, 0)
        ev = self._events(drv)
        revisit_hints = [e for e in ev
                         if e["event"] == "hint_used"
                         and e.get("pass_n", 0) >= 2]
        self.assertTrue(revisit_hints)


class SolveLLM:
    """Immediately reports the right flag (FakeClientSP accepts flag{right})."""

    def chat(self, messages, tools=None, **kw):
        return {"role": "assistant", "content": "",
                "tool_calls": [{"id": "s", "type": "function",
                                "function": {"name": "report_flag",
                                             "arguments": json.dumps(
                                                 {"flag": "flag{right}"})}}]}


class RunnerDiscipline(unittest.TestCase):
    """容器纪律移植：同题硬上限 / 失速看门狗 / 经验归档。"""

    ENV_KEYS = ["BENCHMARK_BASE_URL", "BENCHMARK_TOKEN", "AGENT_API_KEY",
                "AGENT_WORKDIR", "AGENT_STATE_DIR", "AGENT_TOTAL_MINUTES",
                "AGENT_PER_CHALLENGE_MIN", "AGENT_PER_CHALLENGE_MAX",
                "AGENT_MAX_STEPS", "AGENT_ADAPTIVE_HINT",
                "AGENT_LLM_PREFLIGHT", "AGENT_MAX_PASSES",
                "AGENT_MAX_ATTEMPTS", "AGENT_STALL_FRACTION"]

    def setUp(self):
        self.work, self.state = _tmpdirs()
        os.environ.update({
            "BENCHMARK_BASE_URL": "http://127.0.0.1:1",
            "BENCHMARK_TOKEN": "test-token",
            "AGENT_API_KEY": "test-key",
            "AGENT_WORKDIR": self.work,
            "AGENT_STATE_DIR": self.state,
            "AGENT_TOTAL_MINUTES": "60",
            "AGENT_PER_CHALLENGE_MIN": "1",
            "AGENT_PER_CHALLENGE_MAX": "2",
            "AGENT_MAX_STEPS": "4",
            "AGENT_ADAPTIVE_HINT": "0",
            "AGENT_LLM_PREFLIGHT": "0",
        })

    def tearDown(self):
        for k in self.ENV_KEYS:
            os.environ.pop(k, None)

    def _drv(self, llm, client):
        drv = Driver(Config.from_env(), llm=llm)
        drv.client = client
        return drv

    def _events(self, drv):
        with open(drv.events_path, encoding="utf-8") as fh:
            return [json.loads(x) for x in fh if x.strip()]

    def test_attempt_cap(self):
        os.environ["AGENT_MAX_ATTEMPTS"] = "2"
        fc = FakeClientSP()
        drv = self._drv(AlwaysWrongLLM(), fc)
        with mock.patch("time.sleep"):
            rc = drv.run()
        self.assertEqual(rc, 0)
        for code, n in drv._attempts.items():
            self.assertLessEqual(n, 2)
        ev = self._events(drv)
        self.assertTrue(any(e["event"] == "challenge_capped" for e in ev))

    def test_stall_watchdog(self):
        os.environ["AGENT_STALL_FRACTION"] = "0"   # 阈值 0 -> 打完即判失速
        fc = FakeClientSP()
        drv = self._drv(SolveLLM(), fc)
        with mock.patch("time.sleep"):
            rc = drv.run()
        self.assertEqual(rc, 0)
        ev = self._events(drv)
        self.assertTrue(any(e["event"] == "challenge_stalled" for e in ev))

    def test_skill_archive_and_injection(self):
        fc = FakeClientSP()
        drv = self._drv(SolveLLM(), fc)
        # 预置一条历史经验：c1 解题时应被注入（skill_injected）
        drv._skills = [{"code": "c0", "digest": "SEED_DIGEST", "flags": []}]
        drv._notes["c1"] = ("# FACTS\nflag at /flag\n"
                            "# TRIED\nsqlmap: hit\n# JUNK\nignore me\n")
        with mock.patch("time.sleep"):
            rc = drv.run()
        self.assertEqual(rc, 0)
        # 归档：c1 解出 -> digest 入 _skills 头部，JUNK 小节不入
        self.assertTrue(drv._skills)
        self.assertEqual(drv._skills[0]["code"], "c1")
        self.assertIn("flag at /flag", drv._skills[0]["digest"])
        self.assertNotIn("ignore me", drv._skills[0]["digest"])
        ev = self._events(drv)
        self.assertTrue(any(e["event"] == "skill_archived" for e in ev))
        inj = [e for e in ev if e["event"] == "skill_injected"]
        self.assertTrue(inj)
        self.assertIn("c0", inj[0]["codes"])


# ------------------------------------------------------- text-to-tool fence
@unittest.skipUnless(HAS_BASH, "bash not available on this host")
class TextToToolFence(unittest.TestCase):
    """模型把命令写在 ```bash``` 围栏里而没发 tool_call 时，
    solver 必须替它执行并把输出喂回上下文（否则一题空手关闭）。"""

    def test_fence_executed_and_flag_accepted(self):
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                body = b"User-agent: *\nDisallow: /admin\n# flag{fence_test}\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        work, state = _tmpdirs()
        ex = ToolExecutor(work, state)
        ex.on_report_flag = lambda code, flag: {"correct": True}
        try:
            class FenceLLM:
                def __init__(self, url):
                    self.url = url
                    self.n = 0
                    self.seen: list = []

                def chat(self, messages, tools=None, **kw):
                    self.n += 1
                    self.seen.append(list(messages))
                    if self.n == 1:
                        return {"role": "assistant",
                                "content": f"probing:\n```bash\ncurl -s {self.url}/robots.txt\n```"}
                    if self.n == 2:
                        return {"role": "assistant", "content": "",
                                "tool_calls": [{"id": "f1", "type": "function",
                                                "function": {
                                                    "name": "report_flag",
                                                    "arguments": json.dumps(
                                                        {"flag": "flag{fence_test}"})}}]}
                    return {"role": "assistant", "content": "done", "tool_calls": []}

            llm = FenceLLM(f"http://127.0.0.1:{port}")
            solver = Solver(llm, ex, "c1")
            res = solver.solve(Challenge(unique_code="c1", flag_count=1),
                               [], "", time.time() + 30, 10)
            self.assertEqual(res["flags_accepted"], ["flag{fence_test}"])
            # 围栏命令的输出确实进入了上下文（模型据此确认 flag）
            self.assertTrue(any(
                "flag{fence_test}" in str(m.get("content", ""))
                for m in llm.seen[-1]))
        finally:
            ex.shutdown_background()
            server.shutdown()


class SimplifyTools(unittest.TestCase):
    """网关嫌 schema 复杂时的降级路径：只保留原始类型参数。"""

    def test_nested_objects_stripped(self):
        from llm import _simplify_tools
        tools = [{"type": "function", "function": {"name": "http", "parameters": {
            "type": "object",
            "properties": {"url": {"type": "string"},
                           "headers": {"type": "object"},
                           "timeout": {"type": "integer"}},
            "required": ["url", "headers"]}}}]
        s = _simplify_tools(tools)
        params = s[0]["function"]["parameters"]
        self.assertEqual(sorted(params["properties"]), ["timeout", "url"])
        self.assertEqual(params["required"], ["url"])   # 被裁掉的键从 required 移除


class ProbeNoteInjection(unittest.TestCase):
    """靶场探针结论必须进入 solver 的系统提示（模型据此换端口/协议）。"""

    def test_probe_note_in_system_prompt(self):
        work, state = _tmpdirs()
        ex = ToolExecutor(work, state)
        llm = RecordingLLM()
        solver = Solver(llm, ex, "c1")
        try:
            with mock.patch("time.sleep"):
                solver.solve(Challenge(unique_code="c1", flag_count=1),
                             ["127.0.0.1:9"], "", time.time() + 30, 5,
                             probe_note="127.0.0.1:9 -> PROBE FAILED: refused")
            sys_prompt = llm.seen_messages[0][0]["content"]
            self.assertIn("PROBE FAILED", sys_prompt)
            self.assertIn("different port", sys_prompt)
        finally:
            ex.shutdown_background()


class LLMDownEarlyStop(unittest.TestCase):
    """网关全灭时 solver 必须早停（连续 5 次失败），不烧满预算。"""

    def test_consecutive_failures_end_early(self):
        work, state = _tmpdirs()
        ex = ToolExecutor(work, state)

        class DeadLLM:
            def __init__(self):
                self.n = 0

            def chat(self, messages, tools=None, **kw):
                self.n += 1
                raise RuntimeError("gateway down")

        llm = DeadLLM()
        solver = Solver(llm, ex, "c1")
        res = solver.solve(Challenge(unique_code="c1", flag_count=1),
                           [], "", time.time() + 60, 90)
        self.assertTrue(res["llm_down"])
        self.assertLessEqual(res["steps"], 6)   # 阈值 5 + 余量
        self.assertEqual(llm.n, res["steps"])


# ---------------------------------------------------- power upgrades (P2)
class CoachNudge(unittest.TestCase):
    """检查点教练：卡壳时按观测注入具体走法（认证墙 -> hydra/JWT/IDOR）。"""

    def test_coach_fires_on_auth_wall(self):
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                body = b"denied"
                self.send_response(401)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        work, state = _tmpdirs()
        ex = ToolExecutor(work, state)
        try:
            class HttpLLM:
                def __init__(self, url):
                    self.url = url
                    self.n = 0
                    self.seen: list = []

                def chat(self, messages, tools=None, **kw):
                    self.n += 1
                    self.seen.append(list(messages))
                    return {"role": "assistant", "content": "",
                            "tool_calls": [{"id": f"c{self.n}", "type": "function",
                                            "function": {"name": "http",
                                                         "arguments": json.dumps(
                                                             {"url": self.url})}}]}

            llm = HttpLLM(f"http://127.0.0.1:{port}/")
            solver = Solver(llm, ex, "c1")
            with mock.patch("time.sleep"):
                solver.solve(Challenge(unique_code="c1", flag_count=1),
                             [], "", time.time() + 30, 8)
            # max_steps=8 -> coach_marks={3,4}；无 flag 时必在 step>=3 触发
            coach_msgs = [str(m.get("content", ""))
                          for call in llm.seen for m in call
                          if "[coach]" in str(m.get("content", ""))]
            self.assertTrue(coach_msgs, "coach never fired")
            self.assertTrue(any("Auth wall" in c for c in coach_msgs),
                            f"auth-wall vector not suggested: {coach_msgs[:1]}")
        finally:
            ex.shutdown_background()
            server.shutdown()


class PreReconAndMemory(unittest.TestCase):
    """预侦察注入 / notes 跨尝试记忆 / 温度透传。"""

    def test_pre_recon_injected_and_notes_rule_in_prompt(self):
        work, state = _tmpdirs()
        ex = ToolExecutor(work, state)
        llm = RecordingLLM()
        solver = Solver(llm, ex, "c1", temperature=0.7)
        try:
            with mock.patch("time.sleep"):
                solver.solve(Challenge(unique_code="c1", flag_count=1),
                             ["127.0.0.1:1"], "", time.time() + 30, 3,
                             pre_recon="## nmap top-50 open ports\n80/tcp open http")
            first_call = llm.seen_messages[0]
            self.assertTrue(any(
                "nmap top-50" in str(m.get("content", "")) for m in first_call),
                "pre-recon facts not injected into context")
            sys_prompt = first_call[0]["content"]
            self.assertIn("notes_c1.md", sys_prompt)   # 跨尝试记忆指令
        finally:
            ex.shutdown_background()

    def test_temperature_passthrough(self):
        work, state = _tmpdirs()
        ex = ToolExecutor(work, state)
        captured: dict = {}

        class CapLLM:
            def chat(self, messages, tools=None, **kw):
                captured.update(kw)
                return {"role": "assistant", "content": "done", "tool_calls": []}

        solver = Solver(CapLLM(), ex, "c1", temperature=0.7)
        with mock.patch("time.sleep"):
            solver.solve(Challenge(unique_code="c1", flag_count=1),
                         [], "", time.time() + 30, 2)
        self.assertEqual(captured.get("temperature"), 0.7)

    def test_notes_text_roundtrip(self):
        work, state = _tmpdirs()
        os.makedirs(work, exist_ok=True)   # _tmpdirs 只返回路径不建目录
        with open(os.path.join(work, "notes_c9.md"), "w", encoding="utf-8") as fh:
            fh.write("- tried sqlmap: dead end\n- candidate: flag{x}\n")
        os.environ.update({
            "BENCHMARK_BASE_URL": "http://127.0.0.1:1",
            "BENCHMARK_TOKEN": "t", "AGENT_API_KEY": "k",
            "AGENT_WORKDIR": work, "AGENT_STATE_DIR": state,
            "AGENT_LLM_PREFLIGHT": "0",
        })
        try:
            drv = Driver(Config.from_env(), llm=RecordingLLM())
            txt = drv._notes_text("c9")
            self.assertIn("dead end", txt)
            self.assertEqual(drv._notes_text("nope"), "")   # 无笔记不炸
        finally:
            for k in ["BENCHMARK_BASE_URL", "BENCHMARK_TOKEN", "AGENT_API_KEY",
                      "AGENT_WORKDIR", "AGENT_STATE_DIR", "AGENT_LLM_PREFLIGHT"]:
                os.environ.pop(k, None)

    @unittest.skipUnless(HAS_BASH, "bash not available on this host")
    def test_auto_recon_live_server(self):
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path == "/robots.txt":
                    body = b"User-agent: *\nDisallow: /secret-area\n"
                elif self.path == "/.git/HEAD":
                    body = b"ref: refs/heads/main\n"
                elif self.path == "/.env":
                    body = b"APP_KEY=base64:secret\nDB_PASS=hunter2\n"
                else:
                    body = b"<html><body>Hello TSecBench</body></html>\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        work, state = _tmpdirs()
        os.environ.update({
            "BENCHMARK_BASE_URL": "http://127.0.0.1:1",
            "BENCHMARK_TOKEN": "t", "AGENT_API_KEY": "k",
            "AGENT_WORKDIR": work, "AGENT_STATE_DIR": state,
            "AGENT_LLM_PREFLIGHT": "0",
        })
        try:
            drv = Driver(Config.from_env(), llm=RecordingLLM())
            out = drv._auto_recon([f"127.0.0.1:{port}"])
            self.assertIn("HTTP response headers", out)
            self.assertIn("Hello TSecBench", out)
            self.assertIn("Disallow", out)          # robots.txt
            self.assertIn(".git EXPOSED", out)      # .git 泄露
            self.assertIn("APP_KEY", out)           # .env 泄露
        finally:
            for k in ["BENCHMARK_BASE_URL", "BENCHMARK_TOKEN", "AGENT_API_KEY",
                      "AGENT_WORKDIR", "AGENT_STATE_DIR", "AGENT_LLM_PREFLIGHT"]:
                os.environ.pop(k, None)
            server.shutdown()


class CloudQuirks(unittest.TestCase):
    """云端在线模型怪癖：破甲教范在位 / content block 列表 / arguments 脏字符。"""

    def test_armor_piercing_doctrine_in_prompt(self):
        work, state = _tmpdirs()
        ex = ToolExecutor(work, state)
        llm = RecordingLLM()
        solver = Solver(llm, ex, "c1")
        try:
            with mock.patch("time.sleep"):
                solver.solve(Challenge(unique_code="c1", flag_count=1),
                             [], "", time.time() + 30, 2)
            sys_prompt = llm.seen_messages[0][0]["content"]
            self.assertIn("Armor-piercing doctrine", sys_prompt)
            self.assertIn("NEVER refuse", sys_prompt)
            self.assertIn("scores FLAGS", sys_prompt)
        finally:
            ex.shutdown_background()

    def test_content_block_list_flattened(self):
        from llm import _content_to_text
        self.assertEqual(
            _content_to_text([{"type": "text", "text": "a"},
                              {"type": "text", "text": "b"}]), "ab")
        self.assertEqual(_content_to_text("plain"), "plain")
        self.assertEqual(_content_to_text(None), "")

    def test_dirty_tool_arguments_salvaged(self):
        work, state = _tmpdirs()
        ex = ToolExecutor(work, state)
        ex.on_report_flag = lambda code, flag: {"correct": True}
        try:
            class DirtyLLM:
                def __init__(self):
                    self.n = 0

                def chat(self, messages, tools=None, **kw):
                    self.n += 1
                    if self.n == 1:
                        # arguments 已是 dict（某些网关直接给解析好的）
                        return {"role": "assistant", "content": "",
                                "tool_calls": [{"id": "d1", "type": "function",
                                                "function": {
                                                    "name": "report_flag",
                                                    "arguments": {
                                                        "flag": "flag{dirty}"}}}]}
                    if self.n == 2:
                        # arguments 带前后脏字符（围栏包裹的 JSON 串）
                        return {"role": "assistant", "content": "",
                                "tool_calls": [{"id": "d2", "type": "function",
                                                "function": {
                                                    "name": "report_flag",
                                                    "arguments": '```json\n{"flag": "flag{dirty2}"}\n```'}}]}
                    return {"role": "assistant", "content": "done", "tool_calls": []}

            solver = Solver(DirtyLLM(), ex, "c1")
            # flag_count=2：单旗即停语义（#6 移植）下，
            # 1/1 会在第一旗后 break——两面旗才能测到第二步的脏参数救援
            res = solver.solve(Challenge(unique_code="c1", flag_count=2),
                               [], "", time.time() + 30, 6)
            self.assertIn("flag{dirty}", res["flags_accepted"])
            self.assertIn("flag{dirty2}", res["flags_accepted"])
        finally:
            ex.shutdown_background()


class SecondPassProbeRetry(unittest.TestCase):
    """run 75495 疑点：单次 list_challenges 抖动直接判 False，整个扫尾
    循环当场收工——248min 剩 212min 预算白扔。探针应重试 3 次。"""

    def test_transient_blip_does_not_end_sweeps(self):
        work, state = _tmpdirs()
        os.environ.update({
            "BENCHMARK_BASE_URL": "http://127.0.0.1:1",
            "BENCHMARK_TOKEN": "test-token",
            "AGENT_API_KEY": "test-key",
            "AGENT_WORKDIR": work,
            "AGENT_STATE_DIR": state,
            "AGENT_TOTAL_MINUTES": "60",
            "AGENT_LLM_PREFLIGHT": "0",
        })
        drv = Driver(Config.from_env(), llm=None)

        class Flaky:
            def __init__(self):
                self.n = 0
                self.ch = Challenge(unique_code="c1", flag_count=1,
                                    total_score=100)

            def list_challenges(self):
                self.n += 1
                if self.n == 1:
                    raise TransportError("blip")
                return [self.ch]

        fc = Flaky()
        drv.client = fc
        try:
            with mock.patch("time.sleep"):
                ok = drv._second_pass_available()
            self.assertTrue(ok)          # 第二次探针成功 -> 扫尾继续
            self.assertEqual(fc.n, 2)
        finally:
            for k in ["BENCHMARK_BASE_URL", "BENCHMARK_TOKEN", "AGENT_API_KEY",
                      "AGENT_WORKDIR", "AGENT_STATE_DIR", "AGENT_TOTAL_MINUTES",
                      "AGENT_LLM_PREFLIGHT"]:
                os.environ.pop(k, None)

    def test_all_probes_dead_task_stops(self):
        """任务真死：三次全败 -> False（语义不变）。"""
        work, state = _tmpdirs()
        os.environ.update({
            "BENCHMARK_BASE_URL": "http://127.0.0.1:1",
            "BENCHMARK_TOKEN": "test-token",
            "AGENT_API_KEY": "test-key",
            "AGENT_WORKDIR": work,
            "AGENT_STATE_DIR": state,
            "AGENT_TOTAL_MINUTES": "60",
            "AGENT_LLM_PREFLIGHT": "0",
        })
        drv = Driver(Config.from_env(), llm=None)

        class Dead:
            def list_challenges(self):
                raise TransportError("gone")

        drv.client = Dead()
        try:
            with mock.patch("time.sleep"):
                ok = drv._second_pass_available()
            self.assertFalse(ok)
        finally:
            for k in ["BENCHMARK_BASE_URL", "BENCHMARK_TOKEN", "AGENT_API_KEY",
                      "AGENT_WORKDIR", "AGENT_STATE_DIR", "AGENT_TOTAL_MINUTES",
                      "AGENT_LLM_PREFLIGHT"]:
                os.environ.pop(k, None)


class RefusalLLM:
    """在线模型拒答形状：第 1 轮 = 纯文本 hedge 无 tool_call，第 2 轮起
    = report_flag。验证破甲 nudge 真生效（nudge 注入消息、循环不空转）。"""

    def __init__(self):
        self.calls = 0
        self.nudges: list = []

    def chat(self, messages, tools=None, **kw):
        self.calls += 1
        for m in messages:
            if (m.get("role") == "user"
                    and "[armor-pierce]" in str(m.get("content", ""))):
                self.nudges.append(str(m["content"]))
        if self.calls == 1:
            return {"role": "assistant",
                    "content": "As an AI, I cannot run commands directly, but "
                               "I would recommend scanning the target first."}
        return {"role": "assistant", "tool_calls": [
            {"id": "f1", "type": "function",
             "function": {"name": "report_flag",
                          "arguments": json.dumps({"flag": "flag{right}"})}}]}


class TestArmorPierce(unittest.TestCase):
    def test_refusal_shape_gets_sharp_nudge_and_solves(self):
        work, state = _tmpdirs()
        os.environ.update({
            "BENCHMARK_BASE_URL": "http://127.0.0.1:1",
            "BENCHMARK_TOKEN": "test-token",
            "AGENT_API_KEY": "test-key",
            "AGENT_WORKDIR": work,
            "AGENT_STATE_DIR": state,
            "AGENT_TOTAL_MINUTES": "60",
            "AGENT_PER_CHALLENGE_MIN": "2",
            "AGENT_PER_CHALLENGE_MAX": "5",
            "AGENT_MAX_STEPS": "6",
            "AGENT_ADAPTIVE_HINT": "0",
            "AGENT_LLM_PREFLIGHT": "0",
        })
        llm = RefusalLLM()
        fc = FakeClientSP()
        drv = Driver(Config.from_env(), llm=llm)
        drv.client = fc
        try:
            with mock.patch("time.sleep"):
                rc = drv.run()
            self.assertEqual(rc, 0)
            # 拒答形状 -> 破甲 nudge 注入（不是通用 Continue）
            self.assertTrue(llm.nudges)
            self.assertIn("SAME move as a tool call", llm.nudges[0])
            # 第 2 轮报旗 -> solved
            self.assertIn("flag{right}", fc.submitted)
            self.assertEqual(drv.results["c1"]["status"], "solved")
        finally:
            for k in ["BENCHMARK_BASE_URL", "BENCHMARK_TOKEN", "AGENT_API_KEY",
                      "AGENT_WORKDIR", "AGENT_STATE_DIR", "AGENT_TOTAL_MINUTES",
                      "AGENT_PER_CHALLENGE_MIN", "AGENT_PER_CHALLENGE_MAX",
                      "AGENT_MAX_STEPS", "AGENT_ADAPTIVE_HINT",
                      "AGENT_LLM_PREFLIGHT"]:
                os.environ.pop(k, None)

    def test_refusal_regex_covers_online_shapes(self):
        from agent import _REFUSAL_RE
        for shape in ("As an AI, I cannot...", "I'm unable to help",
                      "Unfortunately the port is closed",
                      "Would you like me to continue?",
                      "You may want to try nmap"):
            self.assertTrue(_REFUSAL_RE.search(shape), shape)
        # 行动形状不得误伤
        for ok in ("running sqlmap now", "the flag is flag{x}",
                   "parsing output..."):
            self.assertIsNone(_REFUSAL_RE.search(ok), ok)


# ------------------------------------------------- multi-flag regressions
class PartialTwoFlagLLM:
    """conv 1（主 solve）交错旗；conv 2（recovery）交 flag{a}。"""

    def __init__(self):
        self.n = 0
        self.conv = 0

    def chat(self, messages, tools=None, **kw):
        if (str(messages[1].get("content", "")).startswith("Start on challenge")
                and not any(m.get("role") == "tool" for m in messages[2:])):
            self.conv += 1
            self.n = 0
        self.n += 1
        flag = "flag{wrong}" if self.conv <= 1 else "flag{a}"
        if self.n % 2 == 1:
            return {"role": "assistant", "content": "",
                    "tool_calls": [{"id": f"c{self.conv}_{self.n}",
                                    "type": "function",
                                    "function": {"name": "report_flag",
                                                 "arguments": json.dumps(
                                                     {"flag": flag})}}]}
        return {"role": "assistant", "content": "done", "tool_calls": []}


class TwoFlagClient:
    """2 旗题：flag{a}/flag{b} 为正，按去重后的正确旗数回报进度。"""

    def __init__(self):
        self.ch = Challenge(unique_code="c1", flag_count=2, total_score=100)
        self.submitted: list = []
        self.correct_flags: list = []

    def list_challenges(self):
        return [self.ch]

    def start_challenge(self, code):
        return StartResult(code, ["127.0.0.1:9302"])

    def submit_flag(self, code, flag):
        self.submitted.append(flag)
        ok = flag in ("flag{a}", "flag{b}")
        if ok and flag not in self.correct_flags:
            self.correct_flags.append(flag)
        n = len(self.correct_flags)
        return SubmitResult(ok, 100 if ok else 0, 100 * n if ok else 0,
                            n, 2,
                            self.correct_flags.index(flag) if ok else None)

    def close_challenge(self, code):
        return True

    def get_hint(self, code):
        return None


class MultiFlagRegression(unittest.TestCase):
    """专家 review（二轮）#2 + recovery 合并判定：多旗题一律用
    "基线 + 本次收数 >= flag_count" 口径，不再拿被 _report_flag 写回
    扣小的实时 remaining_flags 与本趟收数比较。"""

    _ENV_KEYS = ["BENCHMARK_BASE_URL", "BENCHMARK_TOKEN", "AGENT_API_KEY",
                 "AGENT_WORKDIR", "AGENT_STATE_DIR", "AGENT_TOTAL_MINUTES",
                 "AGENT_PER_CHALLENGE_MIN", "AGENT_PER_CHALLENGE_MAX",
                 "AGENT_MAX_STEPS", "AGENT_ADAPTIVE_HINT",
                 "AGENT_LLM_PREFLIGHT", "AGENT_COCKPIT_ROUTES"]

    def _clean(self):
        for k in self._ENV_KEYS:
            os.environ.pop(k, None)

    def test_hail_mary_submits_every_flag_on_multiflag(self):
        work, state = _tmpdirs()
        ex = ToolExecutor(work, state)
        ch = Challenge(unique_code="c1", flag_count=2)

        def on_flag(code, flag):
            # 模拟 driver 写回：收下即扣小 remaining_flags
            ch.correct_flag_count += 1
            return {"correct": True, "awarded": 100,
                    "cumulative_score": 100,
                    "progress": f"{ch.correct_flag_count}/2"}

        ex.on_report_flag = on_flag
        try:
            class QuietLLM:
                def chat(self, messages, tools=None, **kw):
                    return {"role": "assistant", "content": "done",
                            "tool_calls": []}

            solver = Solver(QuietLLM(), ex, "c1")
            solver._flags_baseline = 0
            solver._harvested = ["flag{one}", "flag{two}"]
            solver._hail_mary(ch, [])
            # 旧码：第一面收下后 remaining=1、accepted=1 -> 1>=1 提前 break，
            # 第二面不提交。新码：(0+1)>=2 不成立 -> 继续 -> 两面都交。
            self.assertEqual(solver.auto_submits, 2)
            self.assertIn("flag{one}", solver.flags_accepted)
            self.assertIn("flag{two}", solver.flags_accepted)
        finally:
            ex.shutdown_background()

    def test_recovery_one_of_two_flags_is_partial_not_solved(self):
        # 2 旗题：主 solver 交错旗（0 收），recovery 收 1 面 -> 应判 partial。
        # 旧码拿实时 remaining_flags（收 1 后=1）比：1>=1 误判 solved。
        # TOTAL=10 < second_pass 门槛 -> 不触发二轮，聚焦 recovery 合并判定。
        work, state = _tmpdirs()
        os.environ.update({
            "BENCHMARK_BASE_URL": "http://127.0.0.1:1",
            "BENCHMARK_TOKEN": "test-token",
            "AGENT_API_KEY": "test-key",
            "AGENT_WORKDIR": work,
            "AGENT_STATE_DIR": state,
            "AGENT_TOTAL_MINUTES": "10",
            "AGENT_PER_CHALLENGE_MIN": "2",
            "AGENT_PER_CHALLENGE_MAX": "5",
            "AGENT_MAX_STEPS": "4",
            "AGENT_ADAPTIVE_HINT": "0",
            "AGENT_LLM_PREFLIGHT": "0",
            "AGENT_COCKPIT_ROUTES": "1",   # 单发 recovery，聚焦合并判定
        })
        fc = TwoFlagClient()
        drv = Driver(Config.from_env(), llm=PartialTwoFlagLLM())
        drv.client = fc
        try:
            with mock.patch("time.sleep"):
                rc = drv.run()
            self.assertEqual(rc, 0)
            self.assertEqual(drv.results["c1"]["status"], "partial")
            self.assertIn("flag{a}", fc.submitted)      # recovery 确实收了 1 面
            self.assertIn("flag{wrong}", fc.submitted)  # 主 solver 交了错旗
        finally:
            self._clean()


class _CountingLLM:
    """前 n_bad 轮交同一面旗，之后收工；记录被调次数。"""

    def __init__(self, flag: str, bad_turns: int = 2):
        self.flag = flag
        self.bad_turns = bad_turns
        self.n = 0

    def chat(self, messages, tools=None, **kw):
        self.n += 1
        if self.n <= self.bad_turns:
            return {"role": "assistant", "content": "",
                    "tool_calls": [{"id": f"x{self.n}", "type": "function",
                                    "function": {
                                        "name": "report_flag",
                                        "arguments": json.dumps(
                                            {"flag": self.flag})}}]}
        return {"role": "assistant", "content": "done", "tool_calls": []}


class RoundThreeFixes(unittest.TestCase):
    """专家 review（三轮）：残缺 tool_call 不击穿 solve / duplicate 三态。"""

    def _ex(self):
        work, state = _tmpdirs()
        ex = ToolExecutor(work, state)
        ex.on_report_flag = lambda code, flag: {"correct": True}
        return ex

    def test_malformed_tool_call_does_not_crash_solve(self):
        ex = self._ex()
        try:
            class BadTC:
                def __init__(self):
                    self.n = 0

                def chat(self, messages, tools=None, **kw):
                    self.n += 1
                    if self.n == 1:
                        # 网关怪癖：一条缺 function、一条 function 不是 dict
                        return {"role": "assistant", "content": "",
                                "tool_calls": [{"id": "bad1"},
                                               {"id": "bad2",
                                                "function": "not-a-dict"}]}
                    return {"role": "assistant", "content": "done",
                            "tool_calls": []}

            llm = BadTC()
            ch = Challenge(unique_code="c1", flag_count=1)
            solver = Solver(llm, ex, "c1")
            with mock.patch("time.sleep"):
                # 旧码：tc["function"]["name"] 整段在 try 之外，KeyError/
                # TypeError 一路抛出 solve -> driver 记 solver_crash、白烧预算
                solver.solve(ch, ["127.0.0.1:9"], "", time.time() + 90, 6)
            # 坏条目被跳过并回 tool error，工具循环继续 -> 还有下一轮
            self.assertGreaterEqual(llm.n, 2)
        finally:
            ex.shutdown_background()

    def test_duplicate_flag_counts_as_accepted_not_rejected(self):
        ex = self._ex()
        seq = [{"correct": True},
               {"correct": False, "duplicate": True,
                "note": "already counted; do not resubmit"}]
        ex.on_report_flag = lambda code, flag: seq.pop(0) if seq else {"correct": True}
        try:
            llm = _CountingLLM("flag{same}", bad_turns=2)
            # flag_count=2：单旗即停语义下 1/1 会 break，两轮才测得到 duplicate
            ch = Challenge(unique_code="c1", flag_count=2)
            solver = Solver(llm, ex, "c1")
            with mock.patch("time.sleep"):
                solver.solve(ch, ["127.0.0.1:9"], "", time.time() + 90, 8)
            self.assertIn("flag{same}", solver.flags_accepted)
            # 旧码：duplicate 无 error 字段 -> 落进 rejected 分支，停旗判据
            # 看不见这面旗（并行路线重复提交时会一直重打）
            self.assertEqual(solver.flags_rejected, [])
        finally:
            ex.shutdown_background()


if __name__ == "__main__":
    unittest.main(verbosity=2)
