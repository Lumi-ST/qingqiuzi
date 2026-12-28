"""Platform-semantics tests driven by the official HTTP API doc
(https://tsecbench.zc.tencent.com/developers/http-api).

Covers the doc-specific behaviors that English-only mocks used to hide:

  1. start 409 invalid_state with a CHINESE message (slot cap) while the task
     is still alive -> driver must NOT treat it as "task ended"; it retries.
     (The discriminator is the list_challenges probe, never message text.)
  2. task truly ended (every endpoint -> invalid_state) -> run loop breaks
     cleanly with rc=0 instead of hot-looping or crashing.
  3. §5.1 container lifecycle: start returns 200 but container is `pending`
     with an EMPTY container_addr -> driver polls until `available` and only
     then hands addresses to the solver.
  4. submit hitting invalid_state while the task is dead -> the solver gets
     abandoned via the watchdog event (no zombie tool calls).
  5. mock fidelity: hint on a completed challenge -> 409 invalid_state (§5.3),
     and the pending lifecycle in the mock itself.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.join(ROOT, "mock"))

import mock_platform  # noqa: E402
from bench_client import (Challenge, StartResult, SubmitResult,  # noqa: E402
                          InvalidState, TaskNotFound)
from config import Config  # noqa: E402
from driver import Driver  # noqa: E402

TASK_ENDED = InvalidState("任务已结束（超时过期或手动停止）", status=409)
SLOTS_FULL_ZH = InvalidState(
    "当前活跃的题目实例数已达到上限，需先关闭已有题目再启动新题目", status=409)


def _ch(code, flag_count=1, status="stopped", addrs=None, completed=False):
    return Challenge(unique_code=code, description="d", difficulty="easy",
                     level=1, total_score=100, flag_count=flag_count,
                     correct_flag_count=flag_count if completed else 0,
                     is_completed=completed, container_status=status,
                     container_addr=addrs or [])


class FakeClient:
    """Programmable client: per-call scripts for list/start/submit/close."""

    def __init__(self):
        self.challenges: list = []
        self.start_script: list = []      # exceptions / StartResult per call
        self.start_calls = 0
        self.submit_result = SubmitResult(True, 100, 100, 1, 1, 1)
        self.submit_exc: Exception | None = None
        self.submit_calls = 0
        self.close_calls: list = []
        self.hint_calls = 0
        self._list_script: list = []      # pops first; else _list_default
        self._list_default = None         # Exception -> raise, list -> return

    def list_challenges(self):
        if self._list_script:
            item = self._list_script.pop(0)
        elif self._list_default is not None:
            item = self._list_default
        else:
            item = self.challenges
        if isinstance(item, Exception):
            raise item
        return list(item)

    def start_challenge(self, code):
        self.start_calls += 1
        item = (self.start_script.pop(0) if self.start_script
                else StartResult(code, [f"127.0.0.1:{9000 + self.start_calls}"]))
        if isinstance(item, Exception):
            raise item
        return item

    def submit_flag(self, code, flag):
        self.submit_calls += 1
        if self.submit_exc is not None:
            raise self.submit_exc
        return self.submit_result

    def close_challenge(self, code):
        self.close_calls.append(code)
        return True

    def get_hint(self, code):
        self.hint_calls += 1
        return "hint"


class FlagLLM:
    """Reports one flag on call 1, then goes quiet (2 quiet rounds => exit)."""

    def __init__(self, flag="flag{semantics_test}"):
        self.flag = flag
        self.n = 0

    def chat(self, messages, tools=None, **kw):
        self.n += 1
        if self.n == 1:
            return {"role": "assistant", "content": "",
                    "tool_calls": [{"id": f"c{self.n}", "type": "function",
                                    "function": {"name": "report_flag",
                                                 "arguments":
                                                 json.dumps({"flag": self.flag})}}]}
        return {"role": "assistant", "content": "done", "tool_calls": []}


def _make_driver(fc: FakeClient, llm=None) -> Driver:
    tmp = tempfile.mkdtemp(prefix="tsec-sem-")
    os.environ.update({
        "BENCHMARK_BASE_URL": "http://127.0.0.1:1",   # unused; fc injected
        "BENCHMARK_TOKEN": "test-token",
        "AGENT_API_KEY": "test-key",
        "AGENT_WORKDIR": os.path.join(tmp, "work"),
        "AGENT_STATE_DIR": os.path.join(tmp, "state"),
        "AGENT_TOTAL_MINUTES": "10",
        "AGENT_PER_CHALLENGE_MIN": "2",
        "AGENT_PER_CHALLENGE_MAX": "3",
        "AGENT_MAX_STEPS": "8",
        # 隔离 cwd .env 泄漏 + 预检对 FlagLLM 计数的扰动
        "AGENT_PARALLEL": "1",
        "AGENT_LLM_PREFLIGHT": "0",
    })
    drv = Driver(Config.from_env(), llm=llm or FlagLLM())
    drv.client = fc
    return drv


class PlatformSemantics(unittest.TestCase):
    def _clean_env(self):
        for k in ["BENCHMARK_BASE_URL", "BENCHMARK_TOKEN", "AGENT_API_KEY",
                  "AGENT_WORKDIR", "AGENT_STATE_DIR", "AGENT_TOTAL_MINUTES",
                  "AGENT_PER_CHALLENGE_MIN", "AGENT_PER_CHALLENGE_MAX",
                  "AGENT_MAX_STEPS", "AGENT_PARALLEL", "AGENT_LLM_PREFLIGHT"]:
            os.environ.pop(k, None)

    # 1 ---------------------------------------------------------------
    def test_chinese_slots_full_message_is_not_task_end(self):
        """§5.2 start 409 invalid_state（中文文案=槽位满）+ 任务存活
        -> 重试而不是 break 整个 run。"""
        fc = FakeClient()
        fc.challenges = [_ch("c1")]
        fc.start_script = [SLOTS_FULL_ZH, StartResult("c1", ["127.0.0.1:9101"])]
        drv = _make_driver(fc)
        try:
            with mock.patch("time.sleep"):
                rc = drv.run()
            self.assertEqual(rc, 0)
            self.assertEqual(fc.start_calls, 2)          # 第一次被挡，重试成功
            self.assertEqual(drv.results["c1"]["status"], "solved")
        finally:
            self._clean_env()

    # 2 ---------------------------------------------------------------
    def test_task_ended_breaks_run_cleanly(self):
        """§3 任务结束后所有接口 invalid_state：start 被挡 + list 探针也
        invalid_state -> run 循环干净退出（rc=0），不热循环。"""
        fc = FakeClient()
        fc.challenges = [_ch("c1"), _ch("c2")]
        fc._list_script = [fc.challenges]        # build_queue 这一次成功
        fc._list_default = TASK_ENDED            # 之后 list 探针全部失败
        fc.start_script = [TASK_ENDED]
        drv = _make_driver(fc)
        try:
            with mock.patch("time.sleep"):
                rc = drv.run()
            self.assertEqual(rc, 0)
            self.assertNotIn("c2", drv.results)  # c1 之后直接收尾
        finally:
            self._clean_env()

    # 3 ---------------------------------------------------------------
    def test_pending_container_waited_until_available(self):
        """§5.1 start 返回 200 但容器 pending、地址为空 -> 轮询到
        available 拿到地址后才交给 solver。"""
        fc = FakeClient()
        fc.challenges = [_ch("c1")]
        fc.start_script = [StartResult("c1", [])]   # pending: 无地址
        fc._list_script = [
            fc.challenges,                          # build_queue
            [_ch("c1", status="pending", addrs=[])],          # _wait_ready 1
            [_ch("c1", status="available",
                 addrs=["127.0.0.1:9201"])],        # _wait_ready 2
        ]
        fc._list_default = [_ch("c1", status="available",
                                addrs=["127.0.0.1:9201"])]
        drv = _make_driver(fc)
        try:
            with mock.patch("time.sleep"):
                rc = drv.run()
            self.assertEqual(rc, 0)
            self.assertEqual(fc.start_calls, 1)     # 不需要重新 start
            self.assertEqual(drv.results["c1"]["status"], "solved")
            # 事件日志里应记录 pending -> available 的等待过程
            with open(drv.events_path, encoding="utf-8") as fh:
                events = [json.loads(x) for x in fh if x.strip()]
            self.assertTrue(any(e["event"] == "container_available"
                                for e in events))
        finally:
            self._clean_env()

    # 4 ---------------------------------------------------------------
    def test_submit_task_dead_abandons_solver(self):
        """submit 撞 invalid_state 且任务已死 -> 置 abandon 事件弃疗 solver，
        返回 task_ended 而不是上抛（_dispatch 会吞异常）。"""
        fc = FakeClient()
        fc.submit_exc = TASK_ENDED
        fc._list_default = TASK_ENDED
        drv = _make_driver(fc)
        try:
            ev = threading.Event()
            drv._abandons["c1"] = ev
            verdict = drv._report_flag("c1", "flag{x}")
            self.assertTrue(ev.is_set())
            self.assertEqual(verdict.get("error"), "task_ended")
        finally:
            self._clean_env()

    def test_submit_task_alive_is_transient(self):
        """submit 撞 invalid_state 但任务存活 -> 按瞬时错误处理，solver 可重试。"""
        fc = FakeClient()
        fc.submit_exc = TASK_ENDED
        drv = _make_driver(fc)     # list 默认返回 challenges -> 探针=存活
        try:
            ev = threading.Event()
            drv._abandons["c1"] = ev
            verdict = drv._report_flag("c1", "flag{x}")
            self.assertFalse(ev.is_set())
            self.assertEqual(verdict.get("error"), "transient")
        finally:
            self._clean_env()

    # 5 ---------------------------------------------------------------
    def test_mock_fidelity_hint_completed_and_pending(self):
        """mock 与官方文档语义对齐：已通关题目 hint -> 409 invalid_state；
        pending 阶段地址为空。"""
        mock_platform.STATE["progress"] = {
            code: list(meta["flags"]) for code, meta
            in mock_platform.CHALLENGES.items()}   # 全部通关
        server = ThreadingHTTPServer(("127.0.0.1", 0),
                                     mock_platform.PlatformHandler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/openapi/v1/challenges/hint"
                f"?unique_code=mock_web_01",
                headers={"BENCHMARK_TOKEN": "test-token"})
            try:
                urllib.request.urlopen(req, timeout=5)
                self.fail("expected 409 for hint on completed challenge")
            except urllib.error.HTTPError as e:
                body = json.loads(e.read().decode("utf-8"))
                self.assertEqual(e.code, 409)
                self.assertEqual(body["code"], "invalid_state")

            # pending 生命周期：直接操纵 STATE 验证 _container_view 语义
            mock_platform.STATE["running"]["mock_web_01"] = 12345
            mock_platform.STATE["pending"]["mock_web_01"] = time.time() + 0.4
            st, addr = mock_platform._container_view("mock_web_01")
            self.assertEqual(st, "pending")
            self.assertEqual(addr, [])              # §5.1: 非 available 无地址
            time.sleep(0.45)
            st, addr = mock_platform._container_view("mock_web_01")
            self.assertEqual(st, "available")
            self.assertEqual(addr, ["127.0.0.1:12345"])
            mock_platform.STATE["running"].pop("mock_web_01", None)
            mock_platform.STATE["pending"].pop("mock_web_01", None)
        finally:
            server.shutdown()
            mock_platform.STATE["progress"] = {
                code: [] for code in mock_platform.CHALLENGES}


class ActiveChWriteback(unittest.TestCase):
    """专家 review（二轮）#1/#3：_report_flag 经 _active_chs（按 code 索引）
    把平台计数写回 ch.correct_flag_count；并行 worker 下各写各的、互不覆盖
    （旧版单槽 _active_ch 会被后登记的 worker 冲掉，写回时有时无）。"""

    _ENV_KEYS = ["BENCHMARK_BASE_URL", "BENCHMARK_TOKEN", "AGENT_API_KEY",
                 "AGENT_WORKDIR", "AGENT_STATE_DIR", "AGENT_TOTAL_MINUTES",
                 "AGENT_PER_CHALLENGE_MIN", "AGENT_PER_CHALLENGE_MAX",
                 "AGENT_MAX_STEPS", "AGENT_PARALLEL", "AGENT_LLM_PREFLIGHT"]

    def _clean(self):
        for k in self._ENV_KEYS:
            os.environ.pop(k, None)

    def test_report_flag_writes_back_to_active_ch(self):
        fc = FakeClient()
        fc.submit_result = SubmitResult(True, 100, 100, 1, 2, 0)   # 1/2
        drv = _make_driver(fc)
        ch = _ch("c1", flag_count=2)
        drv._active_chs["c1"] = ch
        try:
            verdict = drv._report_flag("c1", "flag{x}")
            self.assertTrue(verdict["correct"])
            self.assertEqual(ch.correct_flag_count, 1)    # 写回发生
            self.assertEqual(ch.remaining_flags, 1)       # 属性随之缩小
        finally:
            self._clean()

    def test_active_chs_isolated_per_code_under_parallel(self):
        fc = FakeClient()
        fc.submit_result = SubmitResult(True, 100, 100, 1, 2, 0)
        drv = _make_driver(fc)
        chA = _ch("cA", flag_count=2)
        chB = _ch("cB", flag_count=3)
        # 模拟并行：两个 worker 各登记各的 ch（旧版单槽会互相覆盖）
        drv._active_chs["cA"] = chA
        drv._active_chs["cB"] = chB
        try:
            drv._report_flag("cA", "flag{a}")
            self.assertEqual(chA.correct_flag_count, 1)
            self.assertEqual(chB.correct_flag_count, 0)    # B 不受 A 影响
            self.assertEqual(chA.remaining_flags, 1)
            self.assertEqual(chB.remaining_flags, 3)
        finally:
            self._clean()


if __name__ == "__main__":
    unittest.main(verbosity=2)