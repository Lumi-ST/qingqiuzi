"""第八十轮用户审计的回归网——四条逐条验真，每条「退回旧写法必须 FAIL」。

  ① 协议服务被 http 工具打炸：BadStatusLine（HTTPException）不再穿透成
     PROBE FAILED；target_probe 记「non-HTTP service: <banner>」；
     _range_broken 不把协议 banner 当坏靶场。
  ② 时间戳/状态码被当成新进展：ISO 日期时间先剔除；host 只认 IPv4 或
     字母开头；端口 1~65535——d-04 的「每步都有进展」不再成立。
  ③ LLM 挂 4 分钟 watchdog 杀不到：单次尝试超时 = min(cfg.llm_timeout,
     本题剩余时间)；deadline 过后不重试本模型、不落下一模型；
     shell/python 超时同样被剩余时间封顶。
  ④ flag{test} 被放大成 3 次失败：占位词体黑名单；变体只对「确实在
     工具输出出现过」的候选生成。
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
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from agent import Solver, _looks_like_flag  # noqa: E402
from bench_client import (Challenge, StartResult,  # noqa: E402
                          SubmitResult)
from config import Config  # noqa: E402
from driver import Driver  # noqa: E402
from llm import LLMClient, LLMError  # noqa: E402
from tools import ToolExecutor  # noqa: E402


def _cfg(**kw) -> Config:
    kw.setdefault("workdir", tempfile.mkdtemp(prefix="tsec-a80-"))
    kw.setdefault("state_dir", os.path.join(kw["workdir"], ".state"))
    os.makedirs(kw["state_dir"], exist_ok=True)
    kw.setdefault("base_url", "http://127.0.0.1:1")
    kw.setdefault("token", "t")
    kw.setdefault("api_key", "k")
    kw.setdefault("llm_preflight", False)
    return Config(**kw)


def _events(drv) -> list:
    with open(drv.events_path, encoding="utf-8") as fh:
        return [json.loads(x) for x in fh if x.strip()]


class _BannerServer:
    """一行 banner 就半关的裸 TCP 服务——协议题的第一现场。"""

    def __init__(self, line: bytes):
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(8)
        self.port = self.srv.getsockname()[1]
        self._line = line
        self._stop = False
        self.th = threading.Thread(target=self._loop, daemon=True)
        self.th.start()

    def _loop(self):
        self.srv.settimeout(0.4)
        while not self._stop:
            try:
                conn, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.sendall(self._line)
                # Windows：close 太早会在客户端读数据前 RST（WinError 10053）
                # ——半关后留一拍让对面读完再关。
                try:
                    conn.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                time.sleep(0.15)
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def close(self):
        self._stop = True
        self.th.join(timeout=2)
        try:
            self.srv.close()
        except OSError:
            pass


# ------------------------------------------- ① 协议服务 / non-HTTP service
class ProbeNonHttp(unittest.TestCase):
    def test_http_tool_returns_banner_not_exception(self):
        srv = _BannerServer(b"Token Store v1.0\n")
        work = tempfile.mkdtemp(prefix="tsec-a80h-")
        ex = ToolExecutor(work, os.path.join(work, ".state"))
        try:
            out = ex.http("GET", f"http://127.0.0.1:{srv.port}/", timeout=5)
            # 退回旧写法：BadStatusLine 穿透 -> 测试直接炸（不是字符串）
            self.assertIn("non-HTTP response", out)
            self.assertIn("Token Store v1.0", out)
        finally:
            ex.shutdown_background()
            srv.close()
            shutil.rmtree(work, ignore_errors=True)

    def test_range_broken_ignores_protocol_banner(self):
        drv = Driver(_cfg(), llm=object())

        class FC:
            def list_challenges(self):
                return [Challenge(unique_code="c1", flag_count=1,
                                  total_score=100,
                                  container_status="available")]

        drv.client = FC()
        # f1-01 现场：协议 banner + 容器 available -> 不算坏，不重启
        self.assertFalse(drv._range_broken(
            "c1", "partial",
            "10.0.0.5:9000 -> non-HTTP service: Token Store v1.0"))
        # 真连不上才算坏
        self.assertTrue(drv._range_broken(
            "c1", "partial", "10.0.0.5:9 -> PROBE FAILED: URLError: refused"))
        drv.executor.shutdown_background()
        shutil.rmtree(drv.cfg.workdir, ignore_errors=True)

    def test_target_probe_records_non_http_service(self):
        srv = _BannerServer(b"Token Store v1.0\n")
        work = tempfile.mkdtemp(prefix="tsec-a80q-")
        state = os.path.join(work, ".state")
        os.makedirs(state, exist_ok=True)

        class QuietLLM:
            def chat(self, messages, tools=None, **kw):
                return {"role": "assistant", "content": "done",
                        "tool_calls": []}

        drv = Driver(_cfg(workdir=work, state_dir=state,
                          per_challenge_min=1, per_challenge_max=1,
                          max_steps_per_challenge=6), llm=QuietLLM())

        class FC:
            def start_challenge(self, code):
                return StartResult(code, [f"127.0.0.1:{srv.port}"])

            def list_challenges(self):
                return [Challenge(unique_code="f1-01", flag_count=1,
                                  total_score=100,
                                  container_status="available")]

            def close_challenge(self, code):
                return True

            def submit_flag(self, code, flag):
                return SubmitResult(False, 0, 0, 0, 1, None)

            def get_hint(self, code):
                return None

        drv.client = FC()

        class ProbeEx:
            workdir = work

            def http(self, method, url, **kw):
                return "HTTP error: non-HTTP response: Token Store v1.0\n"

            def tcp(self, host, port, payload="", **kw):
                return "tcp connect error: ConnectionRefusedError: refused"

            def shell(self, command, timeout=None, background=False,
                      session=""):
                return ""

            def cve_match(self, text, limit=5):
                return "none"

            def shutdown_background(self):
                pass

        drv.executor = ProbeEx()
        ch = Challenge(unique_code="f1-01", flag_count=1, total_score=100)
        drv._solve_challenge(ch, remaining_count=1)
        probes = [e for e in _events(drv) if e.get("event") == "target_probe"]
        self.assertTrue(probes, "target_probe 事件没落盘")
        res = str(probes[0].get("result", ""))
        self.assertIn("non-HTTP service", res)
        self.assertIn("Token Store v1.0", res)
        self.assertNotIn("PROBE FAILED", res)
        srv.close()
        drv.executor.shutdown_background()
        shutil.rmtree(work, ignore_errors=True)


# ------------------------------------------- ② 时间戳/状态码不是新进展
class ProgressNoise(unittest.TestCase):
    def _solver(self):
        work = tempfile.mkdtemp(prefix="tsec-a80p-")
        ex = ToolExecutor(work, os.path.join(work, ".state"))
        return Solver(object(), ex, "c9"), ex

    def test_iso_and_status_code_noise(self):
        cases = [
            "2026-12-30T01:22:05 boot time",
            "startTime:2026-12-30T01:22:05 tz=UTC",
            "HTTP 404:273 bytes=9",
            "403:276 len=12",
            "Mon Dec 29 12:30:00 CST 2026",
        ]
        for txt in cases:
            s, ex = self._solver()
            try:
                # 退回旧写法：这些全被当成 hp: 新进展，早停永远数不到
                self.assertFalse(s._progress_signal(txt, "shell"), repr(txt))
            finally:
                ex.shutdown_background()
                shutil.rmtree(ex.workdir, ignore_errors=True)

    def test_real_hosts_still_count(self):
        s, ex = self._solver()
        try:
            self.assertTrue(s._progress_signal("connecting to db:5432 ok",
                                               "shell"))
        finally:
            ex.shutdown_background()
            shutil.rmtree(ex.workdir, ignore_errors=True)
        s2, ex2 = self._solver()
        try:
            # ISO 串剔除后，同一条输出里的真 host 仍然算进展
            self.assertTrue(s2._progress_signal(
                "2026-12-30T01:22:05 then open 10.0.0.7:3306 mysql", "shell"))
        finally:
            ex2.shutdown_background()
            shutil.rmtree(ex2.workdir, ignore_errors=True)

    def test_port_range_guard(self):
        s, ex = self._solver()
        try:
            self.assertFalse(s._progress_signal("weird.example:99999",
                                                "shell"))
        finally:
            ex.shutdown_background()
            shutil.rmtree(ex.workdir, ignore_errors=True)


# ------------------------------------------- ③ LLM per-call 超时/截止
class _FakeResp:
    def __init__(self, payload: dict):
        self._b = json.dumps(payload).encode("utf-8")

    def read(self):
        return self._b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


_OK_BODY = {"choices": [{"message": {"role": "assistant", "content": "ok"}}]}


class LlmTimeoutClamp(unittest.TestCase):
    def test_per_call_timeout_is_min_with_client_timeout(self):
        c = LLMClient("http://x", "k", ["m"], timeout=120)
        seen: list = []

        def fake_urlopen(req, timeout=None):
            seen.append(timeout)
            return _FakeResp(_OK_BODY)

        msg = [{"role": "user", "content": "hi"}]
        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            c.chat(msg, timeout=5)        # 剩余时间小 -> 用它
            c.chat(msg, timeout=1000)     # 比 client 超时大 -> 夹到 120
            c.chat(msg)                   # 不传 -> client 超时
        self.assertEqual(seen, [5, 120, 120])

    def test_deadline_passed_no_attempts(self):
        c = LLMClient("http://x", "k", ["m"], timeout=120)
        msg = [{"role": "user", "content": "hi"}]
        with mock.patch("urllib.request.urlopen") as u:
            with self.assertRaises(LLMError):
                c.chat(msg, deadline_ts=time.time() - 1)
        u.assert_not_called()   # 退回旧写法：链上每个模型×每次尝试照打

    def test_retries_stop_when_deadline_passes_midway(self):
        clock = {"t": 100.0}
        c = LLMClient("http://x", "k", ["m"], timeout=120,
                      retries_per_model=2)
        n = {"i": 0}

        def boom(*a, **kw):
            n["i"] += 1
            clock["t"] += 200   # 这一次尝试挂过了 deadline
            raise LLMError("hang")

        msg = [{"role": "user", "content": "hi"}]
        with mock.patch.object(c, "_chat_once", side_effect=boom), \
                mock.patch("time.time", side_effect=lambda: clock["t"]), \
                mock.patch("time.sleep"):
            with self.assertRaises(LLMError):
                c.chat(msg, deadline_ts=200.0)
        self.assertEqual(n["i"], 1)   # 本模型只试了一次就不再重试


class ToolDeadlineClamp(unittest.TestCase):
    class _RecEx:
        def __init__(self):
            self.shell_t: list = []
            self.python_t: list = []
            self.workdir = ""

        def shell(self, command, timeout=60, background=False, session=""):
            self.shell_t.append(timeout)
            return "ok"

        def python(self, code, timeout=40, session=""):
            self.python_t.append(timeout)
            return "ok"

    def test_tool_timeouts_clamped_to_remaining(self):
        ex = self._RecEx()
        s = Solver(object(), ex, "c9")
        ch = Challenge(unique_code="c9", flag_count=0)
        s._deadline_ts = time.time() + 3.4
        s._dispatch("shell", {"command": "id", "timeout": 999}, ch)
        s._dispatch("python", {"code": "print(1)", "timeout": 999}, ch)
        self.assertTrue(1 <= ex.shell_t[0] <= 3, ex.shell_t)
        self.assertTrue(1 <= ex.python_t[0] <= 3, ex.python_t)

    def test_no_deadline_keeps_defaults(self):
        ex = self._RecEx()
        s = Solver(object(), ex, "c9")
        ch = Challenge(unique_code="c9", flag_count=0)
        s._dispatch("shell", {"command": "id"}, ch)
        s._dispatch("python", {"code": "print(1)"}, ch)
        self.assertEqual(ex.shell_t, [60])
        self.assertEqual(ex.python_t, [40])


class ConfigDefaults(unittest.TestCase):
    def test_llm_timeout_default_lowered(self):
        self.assertEqual(_cfg().llm_timeout, 120)


# ------------------------------------------- ④ flag{test} 不再 ×3
class FlagPlaceholder(unittest.TestCase):
    def test_placeholder_bodies_rejected(self):
        for tok in ("flag{test}", "FLAG{test}", "flag{TEST}", "flag{Demo}",
                    "flag{demo}", "flag{example}", "flag{sample}",
                    "flag{challenge}", "flag{null}", "flag{none}",
                    "flag{123}", "flag{1234}", "flag{ctf}", "flag{flag}",
                    "flag{your_flag_here}", "flag{placeholder}",
                    "flag{tbd}", "flag{todo}", "flag{hello}",
                    "flag{world}", "flag{xxx}", "flag{abc123}"):
            self.assertFalse(_looks_like_flag(tok), repr(tok))

    def test_real_bodies_still_accepted(self):
        for tok in ("flag{abc_def}", "flag{9f2c1a}", "flag{x9}",
                    "flag{backup_files_can_be_dangerous_071222d85}",
                    "key{hello_world}", "tsec{a-b_c.d}", "flag{}"):
            self.assertTrue(_looks_like_flag(tok), repr(tok))

    def test_flag_test_gets_one_submission_not_three(self):
        work = tempfile.mkdtemp(prefix="tsec-a80t-")
        drv = Driver(_cfg(workdir=work), llm=object())

        class FC:
            def __init__(self):
                self.submits: list = []

            def submit_flag(self, code, flag):
                self.submits.append(flag)
                return SubmitResult(False, 0, 0, 0, 1, None)

        fc = FC()
        drv.client = fc
        # c-05 现场：flag{test} 在页面示例里出现过 -> 交 1 次，变体不喷
        drv._report_flag("c-05", "flag{test}",
                         evidence=["the page shows: flag{test}"])
        self.assertEqual(fc.submits, ["flag{test}"])
        drv.executor.shutdown_background()
        shutil.rmtree(work, ignore_errors=True)

    def test_variants_need_evidence(self):
        work = tempfile.mkdtemp(prefix="tsec-a80v-")
        drv = Driver(_cfg(workdir=work), llm=object())

        class FC:
            def __init__(self):
                self.submits: list = []

            def submit_flag(self, code, flag):
                self.submits.append(flag)
                return SubmitResult(False, 0, 0, 0, 1, None)

        fc = FC()
        drv.client = fc
        # 台账非空而旗不在其中 = 没见过 -> 不喷变体
        drv._report_flag("cX", "flag{realsecret}",
                         evidence=["unrelated output"])
        self.assertEqual(fc.submits, ["flag{realsecret}"])
        # 确实在工具输出出现过 -> 变体照旧
        fc.submits.clear()
        drv._report_flag("cX", "flag{realsecret}",
                         evidence=["the flag is flag{realsecret} here"])
        self.assertGreater(len(fc.submits), 2)
        # evidence=None（直调/测试）不查——旧行为保留
        fc.submits.clear()
        drv._report_flag("cY", "flag{abc}")
        self.assertGreater(len(fc.submits), 2)
        drv.executor.shutdown_background()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()