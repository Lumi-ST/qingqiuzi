"""提交协议 + 协议直达工具：

  * **tcp 工具**——非 HTTP 端口直达（1337/1515 类协议题）：同 session
    socket 保活，多轮交互（读 banner → 发命令 → 读应答）。光有 http
    工具 = 协议题零提交。
  * **大小写变体提交回退**——flag{↔FLAG{}，答错零成本：判错自动换形态
    再交，每 (code, variant) 只试一次防回环。
  * **知识行**——base.md 的双容器"两个都打" + 协议题 tcp 指路。
"""
from __future__ import annotations

import glob
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from agent import Solver  # noqa: E402
from bench_client import Challenge, SubmitResult  # noqa: E402
from config import Config  # noqa: E402
from driver import Driver, _flag_case_variants  # noqa: E402
from llm import LLMAuthError, LLMClient  # noqa: E402
from tools import ToolExecutor  # noqa: E402


def _tmpdirs():
    tmp = tempfile.mkdtemp(prefix="tsec-hf-")
    return os.path.join(tmp, "work"), os.path.join(tmp, "state")


# ------------------------------------------------------------- 大小写回退
class TestFlagCaseVariants(unittest.TestCase):
    def test_prefix_flip_first(self):
        self.assertEqual(_flag_case_variants("flag{abc}")[0], "FLAG{abc}")
        self.assertEqual(_flag_case_variants("FLAG{abc}")[0], "flag{abc}")

    def test_bounded_and_deduped(self):
        for f in ("flag{abc}", "FLAG{abc}", "FLAG{ABC}", "nokey123",
                  "flag{", "xyz"):
            vs = _flag_case_variants(f)
            self.assertLessEqual(len(vs), 2)
            self.assertEqual(len(vs), len(set(vs)))
            self.assertNotIn(f, vs)

    def test_swapcase_only_when_no_flag_prefix(self):
        vs = _flag_case_variants("Abc123")
        self.assertIn("aBC123", vs)


class _ScriptClient:
    """submit 脚本器：记录每次提交的 flag，按剧本给裁决。"""

    def __init__(self, correct_flags):
        self.correct_flags = set(correct_flags)
        self.seen: list = []

    def submit_flag(self, code, flag):
        self.seen.append(flag)
        ok = flag in self.correct_flags
        return SubmitResult(ok, 200 if ok else 0, 200 if ok else 0,
                            1 if ok else 0, 1, 0 if ok else None)


class TestCaseVariantSubmit(unittest.TestCase):
    def _driver(self):
        tmp = tempfile.mkdtemp(prefix="tsec-hf-drv-")
        os.environ.update({
            "BENCHMARK_BASE_URL": "http://127.0.0.1:1",
            "BENCHMARK_TOKEN": "test-token",
            "AGENT_API_KEY": "test-key",
            "AGENT_WORKDIR": os.path.join(tmp, "work"),
            "AGENT_STATE_DIR": os.path.join(tmp, "state"),
            "AGENT_TOTAL_MINUTES": "10",
            "AGENT_PARALLEL": "1",
            "AGENT_LLM_PREFLIGHT": "0",
        })
        drv = Driver(Config.from_env(), llm=None)
        return drv

    def test_wrong_case_auto_retried_and_wins(self):
        drv = self._driver()
        fc = _ScriptClient({"FLAG{x}"})
        drv.client = fc
        verdict = drv._report_flag("c1", "flag{x}")
        self.assertTrue(verdict["correct"])
        self.assertEqual(verdict["via_variant"], "FLAG{x}")
        self.assertEqual(fc.seen, ["flag{x}", "FLAG{x}"])
        # 形态学习器也收变体样本（后续题对齐 FLAG{ 形态）
        self.assertIn("FLAG{x}", drv._accepted_flags)

    def test_variant_tried_once_per_code(self):
        drv = self._driver()
        fc = _ScriptClient({"FLAG{x}"})
        drv.client = fc
        v1 = drv._report_flag("c1", "flag{x}")
        self.assertTrue(v1["correct"])
        v2 = drv._report_flag("c2", "flag{x}")   # 另一题：变体重新给机会
        self.assertTrue(v2["correct"])
        v3 = drv._report_flag("c1", "flag{x}")   # 同题重交：变体不重试
        self.assertFalse(v3["correct"])
        self.assertEqual(fc.seen.count("FLAG{x}"), 2)   # c1/c2 各一次
        self.assertIn("FLAG{X}", fc.seen)               # swapcase 变体试过但没中

    def test_correct_first_hit_no_variant_spam(self):
        drv = self._driver()
        fc = _ScriptClient({"flag{x}"})
        drv.client = fc
        verdict = drv._report_flag("c1", "flag{x}")
        self.assertTrue(verdict["correct"])
        self.assertEqual(fc.seen, ["flag{x}"])    # 一发命中，不喷变体


# ------------------------------------------------------------- tcp 工具
class _EchoServer:
    """127.0.0.1 大写回显服务器：连接计数 + 多轮保活。"""

    def __init__(self):
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(5)
        self.port = self.srv.getsockname()[1]
        self.conns = 0
        self._stop = False

    def start(self):
        def serve(conn):
            try:
                conn.settimeout(10)
                while True:
                    data = conn.recv(4096)
                    if not data:
                        break
                    conn.sendall(data.upper())
            except OSError:
                pass
            finally:
                conn.close()

        def loop():
            while not self._stop:
                try:
                    conn, _ = self.srv.accept()
                except OSError:
                    return
                self.conns += 1
                # 每连接一线程：保活会话会长期占住连接，
                # 单线程 accept 循环会被第一条连接卡死
                threading.Thread(target=serve, args=(conn,),
                                 daemon=True).start()
        self.t = threading.Thread(target=loop, daemon=True)
        self.t.start()

    def stop(self):
        self._stop = True
        try:
            self.srv.close()
        except OSError:
            pass


class TcpTool(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = _EchoServer()
        cls.srv.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def test_send_recv_and_session_reuse(self):
        work, state = _tmpdirs()
        ex = ToolExecutor(work, state)
        try:
            base = self.srv.conns      # 服务器跨测试共享：用增量断言
            r1 = ex.tcp("127.0.0.1", self.srv.port, "hello",
                        timeout=2, session="s1")
            self.assertIn("HELLO", r1)
            self.assertIn("sent=", r1)
            self.assertEqual(self.srv.conns, base + 1)
            r2 = ex.tcp("127.0.0.1", self.srv.port, "world",
                        timeout=2, session="s1")
            self.assertIn("WORLD", r2)
            self.assertEqual(self.srv.conns, base + 1)   # 同 session 复用连接
            r3 = ex.tcp("127.0.0.1", self.srv.port, "again",
                        timeout=2, session="s2")
            self.assertIn("AGAIN", r3)
            self.assertEqual(self.srv.conns, base + 2)   # 不同 session = 新连接
        finally:
            ex.shutdown_background()

    def test_hex_encoding_no_newline(self):
        work, state = _tmpdirs()
        ex = ToolExecutor(work, state)
        try:
            r = ex.tcp("127.0.0.1", self.srv.port, "414243",
                       encoding="hex", newline=False,
                       timeout=2, session="hex")
            self.assertIn("ABC", r)
        finally:
            ex.shutdown_background()

    def test_connect_error_is_text_not_exception(self):
        dead = socket.socket()
        dead.bind(("127.0.0.1", 0))
        port = dead.getsockname()[1]
        dead.close()
        work, state = _tmpdirs()
        ex = ToolExecutor(work, state)
        try:
            r = ex.tcp("127.0.0.1", port, "x", timeout=2)
            self.assertIn("tcp connect error", r)
        finally:
            ex.shutdown_background()


# ------------------------------------------------------------- 缺陷 #11：截断重试
class TestTruncationRetry(unittest.TestCase):
    """#11：推理模型把 max_tokens 耗在 reasoning 上、tool call
    被拦腰切断（他们实测 ~1/3 概率）。修法：翻倍自动重试一次，每次尝试计量。"""

    def _client_with_bodies(self, bodies):
        client = LLMClient("http://x/v1", "k", ["m1"])
        seen: list = []

        class FakeResp:
            def __init__(self, body):
                self.body = body

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return json.dumps(self.body).encode()

        def fake_urlopen(req, timeout=None):
            payload = json.loads(req.data.decode())
            seen.append(payload.get("max_tokens"))
            return FakeResp(bodies[len(seen) - 1])

        return client, seen, fake_urlopen

    def test_length_triggers_doubled_retry(self):
        bodies = [
            {"choices": [{"message": {
                "role": "assistant", "content": "",
                "tool_calls": [{"id": "t", "type": "function",
                                "function": {"name": "shell",
                                             "arguments": '{"comm'}}]},
                "finish_reason": "length"}],
             "usage": {"prompt_tokens": 10, "completion_tokens": 8192}},
            {"choices": [{"message": {
                "role": "assistant", "content": "",
                "tool_calls": [{"id": "t2", "type": "function",
                                "function": {"name": "shell",
                                             "arguments": '{"command": "id"}'}}]},
                "finish_reason": "stop"}],
             "usage": {"prompt_tokens": 12, "completion_tokens": 20}},
        ]
        client, seen, fake_urlopen = self._client_with_bodies(bodies)
        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            out = client.chat([{"role": "user", "content": "go"}],
                              tools=[{"type": "function",
                                      "function": {"name": "shell",
                                                   "parameters": {}}}])
        self.assertEqual(seen, [8192, 16384])       # 翻倍重试了一次
        self.assertEqual(client.truncated, 1)
        self.assertEqual(out["tool_calls"][0]["function"]["name"], "shell")
        self.assertEqual(client.tokens_out, 8192 + 20)   # 每次尝试都计量

    def test_no_retry_when_budget_already_huge(self):
        bodies = [
            {"choices": [{"message": {"role": "assistant", "content": "x"},
                          "finish_reason": "length"}],
             "usage": {"prompt_tokens": 5, "completion_tokens": 20000}},
        ]
        client, seen, fake_urlopen = self._client_with_bodies(bodies)
        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            client.chat([{"role": "user", "content": "go"}], max_tokens=20000)
        self.assertEqual(seen, [20000])             # >=16384：不再翻倍


# ------------------------------------------------------------- 缺陷 #6：命中即停
class TestStopWhenSolved(unittest.TestCase):
    def test_single_flag_stops_immediately(self):
        class BusyLLM:
            """拿旗后继续疯狂发工具调用——旧行为会烧到步数预算用尽。"""

            def __init__(self):
                self.n = 0

            def chat(self, messages, tools=None, **kw):
                self.n += 1
                if self.n == 1:
                    return {"role": "assistant", "tool_calls": [
                        {"id": "f1", "type": "function",
                         "function": {"name": "report_flag",
                                      "arguments": json.dumps(
                                          {"flag": "flag{a}"})}}]}
                return {"role": "assistant", "tool_calls": [
                    {"id": f"c{self.n}", "type": "function",
                     "function": {"name": "shell",
                                  "arguments": json.dumps({"command": "id"})}}]}

        work, state = _tmpdirs()
        ex = ToolExecutor(work, state)
        submits: list = []
        try:
            ex.on_report_flag = lambda code, flag: (
                submits.append(flag), {"correct": True, "error": None})[1]
            ch = Challenge(unique_code="s1", flag_count=1)
            llm = BusyLLM()
            solver = Solver(llm, ex, "s1")
            with mock.patch("time.sleep"):
                solver.solve(ch, ["127.0.0.1:9"], "", time.time() + 60, 30)
            self.assertEqual(llm.n, 1)              # 拿旗即停
            self.assertEqual(submits, ["flag{a}"])  # 不再多交
        finally:
            ex.shutdown_background()

    def test_multi_flag_keeps_working(self):
        """对照：flag_count=2 只拿 1 面 -> 不许停（继续打到预算）。"""
        class BusyLLM:
            def __init__(self):
                self.n = 0

            def chat(self, messages, tools=None, **kw):
                self.n += 1
                if self.n == 1:
                    return {"role": "assistant", "tool_calls": [
                        {"id": "f1", "type": "function",
                         "function": {"name": "report_flag",
                                      "arguments": json.dumps(
                                          {"flag": "flag{a}"})}}]}
                return {"role": "assistant", "tool_calls": [
                    {"id": f"c{self.n}", "type": "function",
                     "function": {"name": "shell",
                                  "arguments": json.dumps({"command": "id"})}}]}

        work, state = _tmpdirs()
        ex = ToolExecutor(work, state)
        try:
            ex.on_report_flag = lambda code, flag: {"correct": True,
                                                    "error": None}
            ch = Challenge(unique_code="s3", flag_count=2)
            llm = BusyLLM()
            solver = Solver(llm, ex, "s3")
            with mock.patch("time.sleep"):
                solver.solve(ch, ["127.0.0.1:9"], "", time.time() + 60, 8)
            self.assertEqual(llm.n, 8)              # 打满步数预算
        finally:
            ex.shutdown_background()

    def test_hailmary_skipped_when_set_complete(self):
        work, state = _tmpdirs()
        ex = ToolExecutor(work, state)
        submits: list = []
        try:
            ex.on_report_flag = lambda code, flag: (
                submits.append(flag), {"correct": True, "error": None})[1]
            solver = Solver(DummyLLM(), ex, "s2")
            ch = Challenge(unique_code="s2", flag_count=1)
            solver.flags_accepted = ["flag{a}"]     # 已集齐
            solver._harvested = ["flag{decoy}"]
            msgs: list = []
            solver._hail_mary(ch, msgs)
            self.assertEqual(msgs, [])              # 集齐 -> 不喷
            self.assertEqual(submits, [])
        finally:
            ex.shutdown_background()


class DummyLLM:
    def chat(self, messages, tools=None, **kw):
        return {"role": "assistant", "content": "done"}


# ------------------------------------------------------------- 缺陷 #15：协议题侦察
class FakeExec:
    """_auto_recon 只碰 executor.shell/tcp——脚本化替身。"""

    def __init__(self, http_headers: str):
        self.http_headers = http_headers
        self.shell_calls: list = []
        self.tcp_calls: list = []

    def shell(self, command, timeout=None, background=False, session=""):
        self.shell_calls.append(command)
        if "-D -" in command:
            return self.http_headers
        if "head -c 500" in command:
            return "<html>hi</html>"
        return ""

    def tcp(self, host, port, payload="", **kw):
        self.tcp_calls.append((host, port, payload))
        return ("tcp h:p sent=5 recv=9\n--- text ---\nECHO: HELP\n"
                "--- hex ---\n4543484f")


class TestReconProtocolPort(unittest.TestCase):
    def _driver(self):
        tmp = tempfile.mkdtemp(prefix="tsec-hf-recon-")
        os.environ.update({
            "BENCHMARK_BASE_URL": "http://127.0.0.1:1",
            "BENCHMARK_TOKEN": "test-token",
            "AGENT_API_KEY": "test-key",
            "AGENT_WORKDIR": os.path.join(tmp, "work"),
            "AGENT_STATE_DIR": os.path.join(tmp, "state"),
            "AGENT_TOTAL_MINUTES": "10",
            "AGENT_PARALLEL": "1",
            "AGENT_LLM_PREFLIGHT": "0",
        })
        return Driver(Config.from_env(), llm=None)

    def test_non_http_port_grabs_banner_not_curls(self):
        drv = self._driver()
        fe = FakeExec(http_headers="")   # 协议服务不回 HTTP：curl 全空
        drv.executor = fe
        out = drv._auto_recon(["10.0.0.5:1337"])
        self.assertIn("NOT HTTP", out)
        self.assertIn("ECHO: HELP", out)          # banner 抓到了
        self.assertEqual(len(fe.tcp_calls), 1)
        self.assertFalse(any("robots.txt" in c for c in fe.shell_calls))
        self.assertFalse(any(".git" in c for c in fe.shell_calls))

    def test_http_port_does_normal_recon(self):
        drv = self._driver()
        fe = FakeExec(http_headers="HTTP/1.1 200 OK\r\nServer: nginx")
        drv.executor = fe
        out = drv._auto_recon(["10.0.0.5:80"])
        self.assertIn("HTTP response headers", out)
        self.assertIn("Body head", out)
        self.assertEqual(len(fe.tcp_calls), 0)
        self.assertTrue(any("robots.txt" in c for c in fe.shell_calls))


# ------------------------------------------------------------- 缺陷 #9：fail-closed
class TestPreflightAuthFatal(unittest.TestCase):
    def test_auth_failure_exits_run(self):
        tmp = tempfile.mkdtemp(prefix="tsec-hf-auth-")
        os.environ.update({
            "BENCHMARK_BASE_URL": "http://127.0.0.1:1",
            "BENCHMARK_TOKEN": "test-token",
            "AGENT_API_KEY": "test-key",
            "AGENT_WORKDIR": os.path.join(tmp, "work"),
            "AGENT_STATE_DIR": os.path.join(tmp, "state"),
            "AGENT_TOTAL_MINUTES": "10",
            "AGENT_PARALLEL": "1",
            "AGENT_LLM_PREFLIGHT": "1",
        })

        class AuthDeadLLM:
            last_model = ""
            truncated = 0
            tokens_in = 0
            tokens_out = 0
            tokens_by_model = {}

            def chat(self, messages, tools=None, **kw):
                raise LLMAuthError("HTTP 401 auth rejected")

        drv = Driver(Config.from_env(), llm=AuthDeadLLM())
        self.assertEqual(drv.run(), 2)    # 密钥全链被拒：当场判死，不烧预算


# ------------------------------------------------- 假设驱动：信息增益判据
class TestInfoGainStagnation(unittest.TestCase):
    """纪律"同一端点无新信息立即换方向"的移植：停转计数器
    不再每 12 步无脑开火——收割到新 flag 形状 token 或 flag 被接受时重置。"""

    def test_flag_nudge_resets_stagnation(self):
        work, state = _tmpdirs()
        ex = ToolExecutor(work, state)
        try:
            solver = Solver(DummyLLM(), ex, "ig1")
            solver.steps = 5
            msgs: list = []
            solver._flag_nudge("found flag{fresh} here", msgs)
            self.assertIn("flag{fresh}", solver._harvested)
            self.assertEqual(solver._last_new_info_step, 5)   # 重置
        finally:
            ex.shutdown_background()

    def _solve_with(self, shell_text: str, max_steps: int = 14):
        class BusyLLM:
            def __init__(self):
                self.seen: list = []

            def chat(self, messages, tools=None, **kw):
                self.seen.append([str(m.get("content", "")) for m in messages])
                return {"role": "assistant", "tool_calls": [
                    {"id": f"s{len(self.seen)}", "type": "function",
                     "function": {"name": "shell",
                                  "arguments": json.dumps({"command": "id"})}}]}

        work, state = _tmpdirs()
        ex = ToolExecutor(work, state)
        ex.on_report_flag = lambda code, flag: {"correct": True, "error": None}
        first = True

        def fake_shell(cmd, **kw):
            nonlocal first
            if shell_text and first:
                first = False
                return shell_text
            return ""

        ex.shell = fake_shell
        llm = BusyLLM()
        solver = Solver(llm, ex, "ig2")
        ch = Challenge(unique_code="ig2", flag_count=0)
        with mock.patch("time.sleep"):
            solver.solve(ch, [], "", time.time() + 60, max_steps)
        ex.shutdown_background()
        return llm.seen

    def test_stagnation_nudge_shifts_after_harvest(self):
        seen_plain = self._solve_with("")
        self.assertTrue(
            any("No new ground covered" in c for c in seen_plain[12]),
            "对照：无信息增益时 nudge 应从第 13 次调用可见（step12 触发）")
        seen_flag = self._solve_with("flag{fresh} here\n")
        self.assertFalse(
            any("No new ground covered" in c for c in seen_flag[12]),
            "收割后重置：第 13 次调用不该再看到 nudge")
        self.assertTrue(
            any("No new ground covered" in c for c in seen_flag[13]),
            "重置后满 12 步才再次开火（从第 14 次调用可见）")


# ------------------------------------------------------------- 知识行
class KnowledgeLines(unittest.TestCase):
    def test_base_md_protocol_and_dual_container_lines(self):
        p = os.path.join(ROOT, "src", "knowledge", "base.md")
        with open(p, encoding="utf-8") as fh:
            txt = fh.read()
        self.assertIn("tcp 工具", txt)      # 协议题指路
        self.assertIn("两个都打", txt)      # 双容器题


# --------------------------------------------------- 全局停机：stop_check
class TestGlobalStopCheck(unittest.TestCase):
    """run 75495 教训：平台 248min 掐实例时 solver 还在本题 90min 预算里
    跑，docker 10s 宽限一到 SIGKILL，两个在飞容器没来得及 close
    （CSV 里两行无尾 start）。stop_check 让每个循环迭代感知全局停机。"""

    def _mk_llm(self):
        class CountLLM:
            def __init__(self):
                self.n = 0

            def chat(self, messages, tools=None, **kw):
                self.n += 1
                return {"role": "assistant", "tool_calls": [
                    {"id": f"c{self.n}", "type": "function",
                     "function": {"name": "shell",
                                  "arguments": json.dumps({"command": "id"})}}]}
        return CountLLM()

    def test_stop_check_exits_before_first_llm_call(self):
        work, state = _tmpdirs()
        ex = ToolExecutor(work, state)
        try:
            ch = Challenge(unique_code="s9", flag_count=1)
            llm = self._mk_llm()
            solver = Solver(llm, ex, "s9", stop_check=lambda: True)
            with mock.patch("time.sleep"):
                solver.solve(ch, ["127.0.0.1:9"], "", time.time() + 60, 30)
            self.assertEqual(llm.n, 0)   # 第一次迭代就停，零 LLM 调用
        finally:
            ex.shutdown_background()

    def test_stop_check_mid_run_stops_early(self):
        """跑 2 步后停机 -> 立即退出，不烧到 30 步预算。"""
        work, state = _tmpdirs()
        ex = ToolExecutor(work, state)
        try:
            ch = Challenge(unique_code="s10", flag_count=1)
            llm = self._mk_llm()
            flag = {"stop": False}
            orig_chat = llm.chat

            def chat(messages, tools=None, **kw):
                r = orig_chat(messages, tools=tools, **kw)
                if llm.n >= 2:
                    flag["stop"] = True
                return r

            llm.chat = chat
            solver = Solver(llm, ex, "s10", stop_check=lambda: flag["stop"])
            with mock.patch("time.sleep"):
                solver.solve(ch, ["127.0.0.1:9"], "", time.time() + 60, 30)
            self.assertTrue(flag["stop"])
            self.assertLessEqual(llm.n, 3)   # 旧行为会打到 30
        finally:
            ex.shutdown_background()


# ------------------------------------------------- 专家 review 三·recon 三连
class _ReconStub:
    """_auto_recon 的替身：记录 curl/tcp/cve_match 调用，按主机回放响应。
    https_only 里的主机只有 https:// 探针才回 HTTP（验证 scheme 回退）。"""

    def __init__(self, workdir, https_only=()):
        self.workdir = workdir
        self.https_only = tuple(https_only)
        self.shell_calls: list = []
        self.tcp_calls: list = []
        self.cve_calls: list = []

    def shell(self, command, timeout=None, background=False, session=""):
        self.shell_calls.append(command)
        if "-D -" in command:                       # 头探针
            if "https://" in command:
                return "HTTP/1.1 200 OK\r\nServer: nginx\r\nX-App: demo\r\n"
            if any(h in command for h in self.https_only):
                return ""                           # 只有 https 才应答的主机
            return "HTTP/1.1 200 OK\r\nServer: apache\r\nX-App: demo\r\n"
        if "head -c 500" in command:
            return "<html>body-marker</html>"
        return ""

    def tcp(self, host, port, payload="", **kw):
        self.tcp_calls.append((host, port))
        return ""

    def cve_match(self, text, limit=5):
        self.cve_calls.append(text)
        return "### CVE-2021-9999 | demo | high | hit: nginx\nattack: pwn it"

    def shutdown_background(self):
        pass


class TestReconTrio(unittest.TestCase):
    """专家 review（二轮）三·recon 三连：遍历全部地址、scheme 保留 +
    https 回退、curl -k、cve_match 自动喂、recon_<code>.md 落盘复用。"""

    _ENV_KEYS = ["BENCHMARK_BASE_URL", "BENCHMARK_TOKEN", "AGENT_API_KEY",
                 "AGENT_WORKDIR", "AGENT_STATE_DIR", "AGENT_TOTAL_MINUTES",
                 "AGENT_PARALLEL", "AGENT_LLM_PREFLIGHT"]

    def _driver(self):
        tmp = tempfile.mkdtemp(prefix="tsec-recon3-")
        work = os.path.join(tmp, "work")
        os.makedirs(work, exist_ok=True)
        os.environ.update({
            "BENCHMARK_BASE_URL": "http://127.0.0.1:1",
            "BENCHMARK_TOKEN": "test-token",
            "AGENT_API_KEY": "test-key",
            "AGENT_WORKDIR": work,
            "AGENT_STATE_DIR": os.path.join(tmp, "state"),
            "AGENT_TOTAL_MINUTES": "10",
            "AGENT_PARALLEL": "1",
            "AGENT_LLM_PREFLIGHT": "0",
        })
        return Driver(Config.from_env(), llm=None), work

    def _clean(self):
        for k in self._ENV_KEYS:
            os.environ.pop(k, None)

    def test_multiaddr_scheme_ck_and_cve_autofeed(self):
        drv, work = self._driver()
        stub = _ReconStub(work, https_only=("tlsonly-host",))
        drv.executor = stub
        try:
            # 两个地址：普通 HTTP 主机 + 只有 https 应答的裸主机
            out = drv._auto_recon(["plain-host:8080", "tlsonly-host:8443"])
            # ① 遍历全部地址：两个主机都被探到（旧码只探 addrs[0]）
            self.assertTrue(any("plain-host:8080" in c for c in stub.shell_calls))
            self.assertTrue(any("tlsonly-host:8443" in c for c in stub.shell_calls))
            # ② https 回退：tlsonly 的后续请求落在 https:// 上（旧码写死 http://）
            self.assertTrue(any("https://tlsonly-host:8443" in c
                                for c in stub.shell_calls))
            # ③ curl -k：每条 curl 的旗标簇都带 k（自签证书不再整段失败；
            #    -k 常与 -s/-S 簇写为 -sk/-sSk，故查含 k 的旗标 token）
            curls = [c for c in stub.shell_calls if c.startswith("curl")]
            self.assertTrue(curls)
            self.assertTrue(all(any(t.startswith("-") and "k" in t
                                    for t in c.split()) for c in curls), curls)
            # ④ cve_match 自动喂 + 注入（旧码要模型自己想起调）
            self.assertTrue(stub.cve_calls)
            self.assertIn("CVE fingerprint matches", out)
            self.assertIn("CVE-2021-9999", out)
            # 多地址时段落带地址标签，便于模型区分双容器
            self.assertIn("[plain-host:8080]", out)
            self.assertIn("[tlsonly-host:8443]", out)
        finally:
            self._clean()

    def test_recon_written_and_reused(self):
        drv, work = self._driver()
        stub = _ReconStub(work)
        drv.executor = stub
        try:
            out1 = drv._auto_recon(["plain-host:8080"], "cX")
            # 四轮 review P1-3②：缓存键带地址摘要（recon_<code>_<hash>.md）
            paths = sorted(glob.glob(os.path.join(work, "recon_cX*.md")))
            self.assertEqual(len(paths), 1, paths)
            path = paths[0]
            self.assertTrue(os.path.isfile(path))            # 落盘
            # newline="" 与驱动一致：复用要字节保真（\r\n 不被归一成 \n）
            with open(path, encoding="utf-8", newline="") as fh:
                self.assertEqual(fh.read(), out1)
            n_after_first = len(stub.shell_calls)
            out2 = drv._auto_recon(["plain-host:8080"], "cX")
            self.assertEqual(out2, out1)                     # 复用同一份
            # 第二次没再发任何 shell（缓存命中）——后续趟/重排不重烧墙钟
            self.assertEqual(len(stub.shell_calls), n_after_first)
        finally:
            self._clean()

    def test_cache_key_follows_the_range(self):
        """四轮 review P1-3②：换了靶场地址就不许复用旧地图。

        原来缓存只按 code 键：pass2 平台重新分配了容器（新 IP），_auto_recon
        直接返回上一台的侦察结论——等于拿旧靶场的地图打新靶场。
        """
        drv, work = self._driver()
        stub = _ReconStub(work)
        drv.executor = stub
        try:
            drv._auto_recon(["old-host:8080"], "cY")
            n = len(stub.shell_calls)
            # 同一地址：命中缓存，一条 shell 都不发
            drv._auto_recon(["old-host:8080"], "cY")
            self.assertEqual(len(stub.shell_calls), n)
            # 换地址：必须重探，且落第二份缓存
            out = drv._auto_recon(["new-host:8080"], "cY")
            self.assertGreater(len(stub.shell_calls), n)
            self.assertIn("new-host:8080", out)
            self.assertEqual(len(sorted(glob.glob(
                os.path.join(work, "recon_cY*.md")))), 2)
        finally:
            self._clean()

    def test_targets_reach_cve_match_for_target_placeholder(self):
        """四轮 review P1-3①：地址必须进 facts，否则 cve_match 抽不到
        http(s):// 根，payload 里的 {target} 永远不替换。"""
        drv, work = self._driver()
        stub = _ReconStub(work)
        drv.executor = stub
        try:
            out = drv._auto_recon(["http://demo-host:8080"], "cZ")
            self.assertTrue(stub.cve_calls)
            fed = stub.cve_calls[0]
            self.assertIn("http://demo-host:8080", fed)
            # 真 _target_of 能从喂进去的文本里抽出根
            self.assertEqual(ToolExecutor._target_of(fed),
                             "http://demo-host:8080")
            # 人看的那份也带上目标清单
            self.assertIn("## Targets", out)
        finally:
            self._clean()

    def test_uncommon_port_goes_straight_to_banner(self):
        """四轮 review P1-3③：非常规端口的裸地址先走 tcp banner，
        不再 http+https 各 curl -m 8 白等 ~16s。"""
        drv, work = self._driver()
        stub = _ReconStub(work)
        drv.executor = stub
        try:
            out = drv._auto_recon(["proto-host:31337"], "cW")
            self.assertEqual(stub.tcp_calls, [("proto-host", 31337)])
            # HTTP 头探针一条都不该发（31337 不在 80/443/8080/8443 白名单）
            self.assertEqual([c for c in stub.shell_calls if "-D -" in c], [])
            self.assertIn("NOT HTTP", out)
        finally:
            self._clean()

    def test_conventional_bare_port_still_tries_http_then_https(self):
        """80/443/8080/8443 这些「大概率是 web」的端口保留原 scheme 回退。"""
        drv, work = self._driver()
        stub = _ReconStub(work, https_only=("tlsonly-host",))
        drv.executor = stub
        try:
            drv._auto_recon(["tlsonly-host:8443"], "cV")
            self.assertTrue(any("http://tlsonly-host:8443" in c
                                and "-D -" in c for c in stub.shell_calls))
            self.assertTrue(any("https://tlsonly-host:8443" in c
                                and "-D -" in c for c in stub.shell_calls))
        finally:
            self._clean()

if __name__ == "__main__":
    unittest.main()
