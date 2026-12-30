"""第七十九轮用户审计的回归网——五条逐条验真，每条「退回旧写法必须 FAIL」。

  ① 就绪探测：_wait_ready 拿到地址后等端口真监听；recon 把 refused 标
     「服务未就绪」而不是误判「协议题」。
  ② flag 门槛：_looks_like_flag 筛子（awk 输出 `1{print $2, $3}` 出局）
     + 证据门槛（旗必须在本 solve 工具输出里原样出现）+ 变体只对通过
     校验的候选生成。
  ③ 批量上限（每步 ≤4）+ 逐调用 deadline 检查 + 同轮去重 + 跨步缓存
     + 超时收紧（shell 60 / python 40 / curl 自动 -m 15 / http 封顶）。
  ④ 步级埋点：llm_ms / tools_ms / n_tools 进运行日志。
  ⑤ cockpit 小预算跳过（recover_budget < 120s 不 fanout 不 solver2）
     + 工具纪律提示词 + hint 阈值收紧。
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from agent import Solver, TOOL_BATCH_CAP, _looks_like_flag  # noqa: E402
from bench_client import (Challenge, StartResult,  # noqa: E402
                          SubmitResult)
from config import Config  # noqa: E402
from driver import Driver  # noqa: E402
from tools import ToolExecutor  # noqa: E402


def _cfg(**kw) -> Config:
    kw.setdefault("workdir", tempfile.mkdtemp(prefix="tsec-a79-"))
    kw.setdefault("state_dir", os.path.join(kw["workdir"], ".state"))
    os.makedirs(kw["state_dir"], exist_ok=True)
    kw.setdefault("base_url", "http://127.0.0.1:1")
    kw.setdefault("token", "t")
    kw.setdefault("api_key", "k")
    kw.setdefault("llm_preflight", False)
    return Config(**kw)


def _driver(**kw) -> Driver:
    return Driver(_cfg(**kw), llm=object())


def _events(drv) -> list:
    with open(drv.events_path, encoding="utf-8") as fh:
        return [json.loads(x) for x in fh if x.strip()]


def _tc(cid: str, name: str, **args) -> dict:
    return {"id": cid, "type": "function",
            "function": {"name": name, "arguments": json.dumps(args)}}


def _allmsg(llm) -> str:
    """LLM 每次 chat 看到的消息拼成一大段（工具回复都看得见）。"""
    return "\n".join(str(m.get("content", ""))
                     for snap in llm.seen for m in snap)


class ScriptLLM:
    """按列表回放响应；每次 chat 记录它看到的消息。放完后一律安静。"""

    def __init__(self, responses):
        self.responses = list(responses)
        self.seen: list = []
        self.n = 0

    def chat(self, messages, tools=None, **kw):
        self.n += 1
        self.seen.append(list(messages))
        if self.n <= len(self.responses):
            return self.responses[self.n - 1]
        return {"role": "assistant", "content": "done", "tool_calls": []}


class RecEx:
    """_dispatch 的最小替身：只有 shell 会碰它。"""

    def __init__(self, delay: float = 0.0):
        self.calls: list = []
        self.delay = delay
        self.workdir = ""

    def shell(self, command, timeout=60, background=False, session=""):
        self.calls.append(command)
        if self.delay:
            time.sleep(self.delay)
        return "out:" + command


# ------------------------------------------------------- ② flag 形状筛子
class LooksLikeFlag(unittest.TestCase):
    def test_rejects_junk(self):
        for tok in ("1{print $2, $3}",      # b-01 的 awk 输出
                    "flag{a b}",             # 体内空白
                    "flag{a\nb}",
                    "flag{$x}", "flag{a;b}", "flag{a|b}", "flag{a&b}",
                    'flag{"q"}', "flag{a`b}", "flag{a'b}",
                    "", "xyz", "ab{}x"):
            self.assertFalse(_looks_like_flag(tok), repr(tok))

    def test_accepts_real_shapes(self):
        for tok in ("flag{abc_def}", "FLAG{abc}", "tsec{a-b_c.d}",
                    "flag{x9}", "flag{9f2c1a}", "key{hello_world}",
                    "flag{}",
                    "flag{backup_files_can_be_dangerous_071222d85}"):
            self.assertTrue(_looks_like_flag(tok), repr(tok))


# ------------------------------------------------- ② 证据门槛（solve 主线）
class EvidenceGate(unittest.TestCase):
    def test_gate_blocks_unseen_flag(self):
        work = tempfile.mkdtemp(prefix="tsec-a79g-")
        state = os.path.join(work, ".state")
        os.makedirs(state, exist_ok=True)
        with open(os.path.join(work, "f.txt"), "w", encoding="utf-8") as fh:
            fh.write("config dump: the secret is flag{seen_here} here\n")
        ex = ToolExecutor(work, state)
        try:
            submits: list = []

            def on_flag(code, flag):
                submits.append(flag)
                return {"correct": flag == "flag{seen_here}", "error": None}

            ex.on_report_flag = on_flag
            llm = ScriptLLM([
                {"tool_calls": [_tc("r1", "read_file", path="f.txt")]},
                {"content": "",
                 "tool_calls": [_tc("r2", "report_flag",
                                    flag="flag{seen_here}")]},
                {"content": "",
                 "tool_calls": [_tc("r3", "report_flag",
                                    flag="flag{guessed_wrong}")]},
            ])
            s = Solver(llm, ex, "c1")
            ch = Challenge(unique_code="c1", flag_count=2)
            with mock.patch("time.sleep"):
                s.solve(ch, [], "", time.time() + 60, 8)
            # 工具输出里见过的交了；凭记忆盲猜的被门槛挡下
            self.assertEqual(submits, ["flag{seen_here}"])
            self.assertIn("evidence gate", _allmsg(llm))
        finally:
            ex.shutdown_background()
            shutil.rmtree(work, ignore_errors=True)


# --------------------------------------------- ② driver 变体只对合格候选
class VariantGating(unittest.TestCase):
    def test_junk_gets_no_variants_real_flag_does(self):
        work = tempfile.mkdtemp(prefix="tsec-a79v-")
        state = os.path.join(work, ".state")
        os.makedirs(state, exist_ok=True)
        drv = Driver(_cfg(workdir=work, state_dir=state), llm=object())

        class FC:
            def __init__(self):
                self.submits: list = []

            def submit_flag(self, code, flag):
                self.submits.append(flag)
                return SubmitResult(False, 0, 0, 0, 1, None)

        fc = FC()
        drv.client = fc
        # awk 输出：判错就完了，不喷变体（退回旧写法：1 误判变 3 fail）
        drv._report_flag("cA", "1{print $2, $3}")
        self.assertEqual(fc.submits, ["1{print $2, $3}"])
        # 真旗形状：判错后照旧生成大小写/归一化变体
        fc.submits.clear()
        drv._report_flag("cB", "flag{abc}")
        self.assertGreater(len(fc.submits), 2)
        ex = drv.executor
        ex.shutdown_background()
        shutil.rmtree(work, ignore_errors=True)


# ------------------------------------------- ③ 批量上限/逐调用 deadline/去重/缓存
class ToolCallGovernance(unittest.TestCase):
    def test_batch_cap_is_four(self):
        ex = RecEx()
        resp1 = {"content": "",
                 "tool_calls": [_tc("c%d" % i, "shell", command="cmd%d" % i)
                                for i in range(1, 7)]}
        llm = ScriptLLM([resp1])
        s = Solver(llm, ex, "c9")
        ch = Challenge(unique_code="c9", flag_count=0)
        with mock.patch("time.sleep"):
            s.solve(ch, [], "", time.time() + 60, 8)
        self.assertEqual(TOOL_BATCH_CAP, 4)
        self.assertEqual(ex.calls, ["cmd1", "cmd2", "cmd3", "cmd4"])
        # 超限的调用没有蒸发：回明确原因（tool_call_id 配对完整）
        last = "\n".join(str(m.get("content", "")) for m in llm.seen[-1])
        self.assertEqual(last.count("[step cap]"), 2)

    def test_deadline_checked_before_every_call(self):
        # 假时钟：shell 每跑一次推进 0.2s——截止判定完全确定性
        clock = {"t": 0.0}

        class TickEx(RecEx):
            def shell(self, command, timeout=60, background=False, session=""):
                self.calls.append(command)
                clock["t"] += 0.2
                return "out:" + command

        ex = TickEx()
        resp1 = {"content": "",
                 "tool_calls": [_tc("c%d" % i, "shell", command="cmd%d" % i)
                                for i in range(1, 5)]}
        llm = ScriptLLM([resp1])
        s = Solver(llm, ex, "c9")
        ch = Challenge(unique_code="c9", flag_count=0)
        clipped: list = []
        import agent as agent_mod
        real_clip = agent_mod._clip

        def spy_clip(text, limit=20000):
            clipped.append(str(text))
            return real_clip(text, limit)

        with mock.patch("time.time", side_effect=lambda: clock["t"]), \
                mock.patch("agent._clip", side_effect=spy_clip):
            s.solve(ch, [], "", 0.5, 8)   # 截止 = 0.5：c1..c3 跑（0.6 越线）
        # c4 之前查到 t=0.6 >= 0.5：不再开新调用，回明确原因
        self.assertEqual(ex.calls, ["cmd1", "cmd2", "cmd3"])
        self.assertTrue(any("[deadline]" in c for c in clipped))

    def test_same_step_duplicate_not_rerun(self):
        ex = RecEx()
        resp1 = {"content": "",
                 "tool_calls": [_tc("c1", "shell", command="ls -la"),
                                _tc("c2", "shell", command="ls -la")]}
        llm = ScriptLLM([resp1])
        s = Solver(llm, ex, "c9")
        ch = Challenge(unique_code="c9", flag_count=0)
        with mock.patch("time.sleep"):
            s.solve(ch, [], "", time.time() + 60, 8)
        self.assertEqual(ex.calls, ["ls -la"])
        self.assertIn("duplicate of call #1", _allmsg(llm))

    def _cache_solver(self, work):
        state = os.path.join(work, ".state")
        os.makedirs(state, exist_ok=True)
        with open(os.path.join(work, "f.txt"), "w", encoding="utf-8") as fh:
            fh.write("AAA\n")
        ex = ToolExecutor(work, state)
        n = {"k": 0}
        orig = ex.read_file

        def counting(path, session=""):
            n["k"] += 1
            return orig(path, session=session)

        ex.read_file = counting
        return ex, n

    def test_cross_step_cache_replays(self):
        work = tempfile.mkdtemp(prefix="tsec-a79k-")
        try:
            ex, n = self._cache_solver(work)
            llm = ScriptLLM([
                {"tool_calls": [_tc("r1", "read_file", path="f.txt")]},
                {"tool_calls": [_tc("r2", "read_file", path="f.txt")]},
            ])
            s = Solver(llm, ex, "c1")
            ch = Challenge(unique_code="c1", flag_count=0)
            with mock.patch("time.sleep"):
                s.solve(ch, [], "", time.time() + 60, 6)
            self.assertEqual(n["k"], 1)             # 第二次没真跑
            self.assertIn("[cached]", _allmsg(llm))
        finally:
            ex.shutdown_background()
            shutil.rmtree(work, ignore_errors=True)

    def test_write_file_invalidates_cache(self):
        work = tempfile.mkdtemp(prefix="tsec-a79i-")
        try:
            ex, n = self._cache_solver(work)
            llm = ScriptLLM([
                {"tool_calls": [_tc("r1", "read_file", path="f.txt")]},
                {"tool_calls": [_tc("w2", "write_file",
                                    path="g.txt", content="x")]},
                {"tool_calls": [_tc("r3", "read_file", path="f.txt")]},
            ])
            s = Solver(llm, ex, "c1")
            ch = Challenge(unique_code="c1", flag_count=0)
            with mock.patch("time.sleep"):
                s.solve(ch, [], "", time.time() + 60, 8)
            self.assertEqual(n["k"], 2)             # 缓存被 write_file 作废
            self.assertNotIn("[cached]", _allmsg(llm))
        finally:
            ex.shutdown_background()
            shutil.rmtree(work, ignore_errors=True)

    def test_shell_timeout_default_tightened(self):
        # 工具 schema 与 _dispatch 的默认值一起收紧（120 -> 60）
        import inspect
        import tools as tools_mod
        self.assertEqual(tools_mod.SHELL_DEFAULT_TIMEOUT, 60)
        src = inspect.getsource(Solver._dispatch)
        # 第八十轮审计③：默认值挪进 t_shell/t_py 变量（再被剩余时间封顶），
        # 源码钉值跟着形状走——默认值语义不变（60/40）。
        self.assertIn('t_shell = int(args.get("timeout") or 60)', src)
        self.assertIn('t_py = int(args.get("timeout") or 40)', src)


# ------------------------------------------------------- ① 端口就绪 + recon
class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"hello"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class PortReady(unittest.TestCase):
    def test_ready_when_listening(self):
        srv = HTTPServer(("127.0.0.1", 0), _Handler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            drv = _driver()
            addr = f"127.0.0.1:{port}"
            out = drv._port_ready("c1", [addr], timeout_s=5)
            self.assertEqual(out, [addr])
            self.assertTrue(any(e["event"] == "ports_ready"
                                for e in _events(drv)))
            srv.shutdown()
        finally:
            drv.executor.shutdown_background()

    def test_gives_up_on_closed_port(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        drv = _driver()
        addr = f"127.0.0.1:{port}"
        t0 = time.time()
        out = drv._port_ready("c1", [addr], timeout_s=2)
        self.assertEqual(out, [addr])               # 没就绪也照旧交地址
        self.assertLess(time.time() - t0, 8)
        self.assertTrue(any(e["event"] == "ports_not_ready"
                            for e in _events(drv)))
        drv.executor.shutdown_background()

    def test_wait_ready_gates_through_port_ready(self):
        drv = _driver()
        seen: list = []

        def fake(code, addrs, timeout_s=20.0):
            seen.append((code, list(addrs)))
            return addrs

        drv._port_ready = fake
        out = drv._wait_ready("c1", ["127.0.0.1:9"])
        self.assertEqual(seen, [("c1", ["127.0.0.1:9"])])
        self.assertEqual(out, ["127.0.0.1:9"])
        drv.executor.shutdown_background()


class ReconExDead:
    """recon 替身：curl 无应答 + tcp 全 refused（容器没起来的现场）。"""

    def shell(self, cmd, timeout=0, session=""):
        return ""

    def tcp(self, host, port, payload="", **kw):
        return "tcp connect error: ConnectionRefusedError: refused"

    def cve_match(self, text, limit=3):
        return "no CVE fingerprint hit"

    def shutdown_background(self):
        pass


class ReconExAlive(ReconExDead):
    def tcp(self, host, port, payload="", **kw):
        return ("tcp %s:%s sent=0 recv=10\n--- text ---\nWELCOME\r\n"
                "--- hex ---\n57" % (host, port))


class ReconReadiness(unittest.TestCase):
    def test_refused_is_not_ready_not_protocol(self):
        drv = _driver()
        drv.executor = ReconExDead()
        with mock.patch("time.sleep"):
            out = drv._auto_recon(["10.0.0.5:1337"])
        # 退回旧写法：refused 也下「NOT HTTP — protocol challenge」结论
        self.assertIn("not ready", out.lower())
        self.assertNotIn("NOT HTTP", out)
        drv.executor.shutdown_background()

    def test_alive_non_http_is_protocol(self):
        drv = _driver()
        drv.executor = ReconExAlive()
        with mock.patch("time.sleep"):
            out = drv._auto_recon(["10.0.0.5:1337"])
        self.assertIn("NOT HTTP", out)
        self.assertNotIn("not ready", out.lower())
        drv.executor.shutdown_background()


# ------------------------------------------- ⑤ cockpit 小预算跳过 + 提示词
class CockpitSkip(unittest.TestCase):
    def test_small_recovery_budget_skips_fanout(self):
        work = tempfile.mkdtemp(prefix="tsec-a79c-")
        drv = Driver(_cfg(workdir=work,
                          state_dir=os.path.join(work, ".state"),
                          total_minutes=60,
                          first_pass_min=1, first_pass_max=1,
                          max_steps_per_challenge=3,
                          no_info_exit_steps=0,
                          cockpit_routes=2),
                     llm=object())

        class FC:
            def list_challenges(self):
                c = Challenge(unique_code="c1", flag_count=1, total_score=100)
                c.container_status = "available"
                return [c]

            def start_challenge(self, code):
                return StartResult(code, ["127.0.0.1:9301"])

            def submit_flag(self, code, flag):
                return SubmitResult(False, 0, 0, 0, 1, None)

            def close_challenge(self, code):
                return True

            def get_hint(self, code):
                return None

        drv.client = FC()
        calls: list = []
        real = drv._cockpit_fanout

        def spy(ch, code, addrs, *a, **kw):
            calls.append(list(addrs))
            return real(ch, code, addrs, *a, **kw)

        drv._cockpit_fanout = spy
        try:
            with mock.patch("time.sleep"):
                drv._solve_challenge(
                    Challenge(unique_code="c1", flag_count=1, total_score=100),
                    remaining_count=1)
            # recover_budget < 120s：两条路线各跑一两分钟什么也做不了
            self.assertEqual(calls, [])
            self.assertTrue(any(e["event"] == "recovery_skipped_small_budget"
                                for e in _events(drv)))
        finally:
            drv.executor.shutdown_background()
            shutil.rmtree(work, ignore_errors=True)


class PromptAndHint(unittest.TestCase):
    def test_tool_discipline_in_prompt(self):
        s = Solver(object(), RecEx(), "c1")
        txt = s.build_system_prompt(Challenge(unique_code="c1", flag_count=1),
                                    ["127.0.0.1:80"], "KB")
        self.assertIn("Tool discipline", txt)
        self.assertIn("evidence gate", txt)
        self.assertIn("notes_c1.md", txt)

    def test_hint_frac_tightened(self):
        hard = Challenge(unique_code="h", flag_count=1, difficulty="hard")
        med = Challenge(unique_code="m", flag_count=1, difficulty="medium")
        easy = Challenge(unique_code="e", flag_count=1, difficulty="easy")
        self.assertEqual(Driver._hint_frac(None, hard), 0.4)
        self.assertEqual(Driver._hint_frac(None, med), 0.6)
        self.assertEqual(Driver._hint_frac(None, easy), 0.75)


# ------------------------------------------------------------- ④ 步级埋点
class StepTiming(unittest.TestCase):
    def test_timing_logged_per_step(self):
        ex = RecEx()
        llm = ScriptLLM([{"tool_calls": [_tc("c1", "shell", command="id")]}])
        s = Solver(llm, ex, "c1")            # 默认 logger = "agent"
        ch = Challenge(unique_code="c9", flag_count=0)
        with mock.patch("time.sleep"):
            with self.assertLogs("agent", level="INFO") as cm:
                s.solve(ch, [], "", time.time() + 30, 4)
        self.assertTrue(any("timing" in r and "llm_ms=" in r
                            and "tools_ms=" in r and "n_tools=" in r
                            for r in cm.output))


if __name__ == "__main__":
    unittest.main()
