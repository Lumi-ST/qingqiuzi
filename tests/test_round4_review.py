"""第四轮专家 review：八条逐条验真后的回归网。

  P0-1 零旗不等于靶场坏了——靶场没坏就别 close→start 清掉立足点；
        早停 + 零旗干脆不进 recovery。
  P0-2 早停判据不止认旗形状 token：新 uid / 新 host:port / 新凭据 /
        新 200 URL / notes 变长都算「新信息」。
  P0-3 watchdog 超时与 solver 崩溃分支也要把平台已计分的旗读回来。
  P1-1 http 工具默认不校验证书（靶场普遍自签）。
  P1-2 cve_db 加厚到 159 条（国产面板/中间件/K8s/2024-2026）。
  P1-3 recon：地址进 facts（{target} 可替换）、缓存键跟地址走、
        非常规端口先走 tcp banner。
  P1-4 命中指纹自动跑匹配到的 nuclei 模板。
  P2-1 零旗重打轮短下限 + 深挖趟步数按预算放大。
  P2-2 knowledge 选路按关键词命中数打分，不按规则表顺序。
  P2-3 flag 变体归一化 + 按已收旗前缀动态放宽收割。
"""
from __future__ import annotations

import json
import os
import ssl
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from agent import Solver  # noqa: E402
from bench_client import (Challenge, StartResult, SubmitResult)  # noqa: E402
from config import Config  # noqa: E402
from driver import Driver, _flag_norm_variants  # noqa: E402
from knowledge import load_knowledge  # noqa: E402
from knowledge import select_playbooks  # noqa: E402
from tools import ToolExecutor  # noqa: E402


def _cfg(**kw) -> Config:
    kw.setdefault("workdir", tempfile.mkdtemp(prefix="tsec-r4-"))
    kw.setdefault("state_dir", os.path.join(kw["workdir"], ".state"))
    kw.setdefault("base_url", "http://127.0.0.1:1")
    kw.setdefault("token", "t")
    kw.setdefault("api_key", "k")
    kw.setdefault("llm_preflight", False)
    return Config(**kw)


def _driver(**kw) -> Driver:
    return Driver(_cfg(**kw), llm=object())


def _ch(code: str = "c1", flag_count: int = 1, **kw) -> Challenge:
    kw.setdefault("total_score", 100)
    return Challenge(unique_code=code, flag_count=flag_count, **kw)


# --------------------------------------------------------------- P2-1 预算/步数
class ZeroRetryBudget(unittest.TestCase):
    def test_zero_retry_floor_is_shorter_than_deep_dive(self):
        # 真实现场：趟次只剩 60min、还有 37 题 -> share ≈ 1.6min，
        # 下限才是绑定项。deep 档 20min、zero_retry 档 10min。
        drv = _driver(parallel=3, per_challenge_min=20, per_challenge_max=90,
                      zero_retry_min=10, total_minutes=60)
        deep = drv._per_challenge_budget(37)
        zr = drv._per_challenge_budget(37, zero_retry=True)
        self.assertAlmostEqual(deep / 60, 20.0, places=1)
        self.assertAlmostEqual(zr / 60, 10.0, places=1)
        self.assertLess(zr, deep)

    def test_zero_retry_lets_more_challenges_fit(self):
        """37 题 × 20min ÷ 3 并发 ≈ 247min 打不进 35min 的趟次；
        10min 下限把趟次压进真实剩余时间。"""
        drv = _driver(parallel=3, per_challenge_min=20, per_challenge_max=90,
                      zero_retry_min=10, total_minutes=35)
        deep = drv._per_challenge_budget(37)
        zr = drv._per_challenge_budget(37, zero_retry=True)
        self.assertAlmostEqual(deep / 60, 20.0, places=1)
        self.assertAlmostEqual(zr / 60, 10.0, places=1)
        # 趟次预算 = 35min：deep 档只够 35/20≈1.75 题，zero_retry 档够 3.5 题
        self.assertGreater(35 / (zr / 60), 35 / (deep / 60))

    def test_zero_retry_floor_never_exceeds_max(self):
        drv = _driver(per_challenge_min=20, per_challenge_max=5,
                      zero_retry_min=60, total_minutes=460)
        zr = drv._per_challenge_budget(1, zero_retry=True)
        self.assertLessEqual(zr, 5 * 60)

    def test_zero_retry_does_not_disturb_partial(self):
        drv = _driver(parallel=3, per_challenge_min=20, per_challenge_max=90,
                      zero_retry_min=10, partial_budget_mult=1.5,
                      total_minutes=60)
        p = drv._per_challenge_budget(37, partial=True)
        self.assertAlmostEqual(p / 60, 30.0, places=1)


class StepsCap(unittest.TestCase):
    def test_first_pass_never_expands(self):
        drv = _driver(max_steps_per_challenge=90, deep_steps_cap=150)
        self.assertEqual(drv._steps_cap_for(90 * 60, first_pass=True), 90)

    def test_deep_pass_expands_with_budget(self):
        drv = _driver(max_steps_per_challenge=90, deep_steps_cap=150)
        # 20min -> 40 -> 夹到 90（不放大）
        self.assertEqual(drv._steps_cap_for(20 * 60), 90)
        # 90min -> 180 -> 夹到 deep_steps_cap
        self.assertEqual(drv._steps_cap_for(90 * 60), 150)

    def test_never_below_configured_base(self):
        drv = _driver(max_steps_per_challenge=120, deep_steps_cap=120)
        self.assertEqual(drv._steps_cap_for(3600), 120)

    def test_deep_cap_below_base_still_returns_base(self):
        """怪配置（deep < base）也不能把步数压到 base 以下。"""
        drv = _driver(max_steps_per_challenge=90, deep_steps_cap=10)
        self.assertEqual(drv._steps_cap_for(10 ** 6), 90)
        self.assertEqual(drv._steps_cap_for(0), 90)


# ------------------------------------------------------------- P0-1 靶场判死活
class RangeBroken(unittest.TestCase):
    class _FC:
        def __init__(self, status="available"):
            self.status = status

        def list_challenges(self):
            c = _ch()
            c.container_status = self.status
            return [c]

    def test_timeout_counts_as_broken(self):
        drv = _driver()
        drv.client = self._FC("available")
        self.assertTrue(drv._range_broken("c1", "timeout", "ok"))

    def test_failed_probe_counts_as_broken(self):
        drv = _driver()
        drv.client = self._FC("available")
        self.assertTrue(drv._range_broken("c1", "partial",
                                          "h:80 -> PROBE FAILED: refused"))

    def test_stopped_container_counts_as_broken(self):
        drv = _driver()
        drv.client = self._FC("stopped")
        self.assertTrue(drv._range_broken("c1", "partial", "ok"))

    def test_missing_from_platform_counts_as_broken(self):
        class FC:
            def list_challenges(self):
                return []

        drv = _driver()
        drv.client = FC()
        self.assertTrue(drv._range_broken("c1", "partial", "ok"))

    def test_healthy_range_is_kept(self):
        """容器在跑 + 探针通 = 没坏：别把立足点清掉。"""
        drv = _driver()
        drv.client = self._FC("available")
        self.assertFalse(drv._range_broken("c1", "partial", "h:80 -> 200 OK"))

    def test_platform_vocabulary_all_five(self):
        """复查修 P0-1：§5.1 的五个状态逐个判，别只认一个词。

        旧码 `st != "running"` 里 "running" 不在词表内，于是真平台唯一
        的可用态 "available" 反被判坏——range_kept 成了死分支。
        """
        expect = {"available": False, "running": False,     # 容错收下
                  "pending": True, "stop_pending": True, "stopped": True,
                  "": True}
        for st, broken in expect.items():
            drv = _driver()
            drv.client = self._FC(st)
            self.assertEqual(
                drv._range_broken("c1", "partial", "h:80 -> 200 OK"), broken,
                "container_status=%r 判错" % st)

    def test_platform_error_is_conservatively_broken(self):
        class FC:
            def list_challenges(self):
                raise RuntimeError("boom")

        drv = _driver()
        drv.client = FC()
        self.assertTrue(drv._range_broken("c1", "partial", "ok"))


class _AliveHandler(BaseHTTPRequestHandler):
    """200 + hello——RecoverySkipOnStall 的「活靶场」用。"""

    def do_GET(self):
        body = b"hello"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class RecoverySkipOnStall(unittest.TestCase):
    """早停 + 零旗 -> 不进 recovery（别把剩余 deadline 喂给驾驶舱）。"""

    class _FC:
        def __init__(self, port: int):
            self.starts = 0
            self.closes = 0
            self.port = port

        def list_challenges(self):
            c = _ch()
            c.container_status = "available"   # §5.1 的可用态
            return [c]

        def start_challenge(self, code):
            self.starts += 1
            return StartResult(code, [f"127.0.0.1:{self.port}"])

        def submit_flag(self, code, flag):
            return SubmitResult(False, 0, 0, 0, 1, None)

        def close_challenge(self, code):
            self.closes += 1
            return True

        def get_hint(self, code):
            return None

    class _NeverLLM:
        """永远敲 id：零旗、无新旗形状 token。"""

        def __init__(self):
            self.n = 0

        def chat(self, messages, tools=None, **kw):
            self.n += 1
            return {"role": "assistant", "tool_calls": [
                {"id": f"s{self.n}", "type": "function",
                 "function": {"name": "shell",
                              "arguments": json.dumps({"command": "true"})}}]}

    def _run(self, skip: bool):
        work = tempfile.mkdtemp(prefix="tsec-r4-rec-")
        # 第八十轮审计①：refused 探针现在记 PROBE FAILED（_range_broken
        # 判坏靶场）——本类钉的是「靶场活着 -> recovery 原地打」，
        # 所以给一个真在听的端口，别把 refused 当靶场状态测。
        srv = HTTPServer(("127.0.0.1", 0), _AliveHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        drv = Driver(_cfg(workdir=work,
                          state_dir=os.path.join(work, ".state"),
                          total_minutes=60, max_steps_per_challenge=4,
                          no_info_exit_steps=2,
                          skip_recovery_on_stall=skip,
                          cockpit_routes=2), llm=self._NeverLLM())
        fc = self._FC(srv.server_address[1])
        drv.client = fc
        try:
            with mock.patch("time.sleep"):
                drv._solve_challenge(_ch(), remaining_count=1)
        finally:
            srv.shutdown()
            srv.server_close()
        return drv, fc

    def test_stall_zero_flag_skips_recovery(self):
        drv, fc = self._run(True)
        # 主 solve 之外没有第二次 start（= 没重启靶场）
        events = [json.loads(l) for l in open(
            os.path.join(drv.cfg.state_dir, "events.jsonl"),
            encoding="utf-8")]
        names = [e.get("event") for e in events]
        self.assertIn("recovery_skipped_on_stall", names)
        self.assertNotIn("range_restarted", names)
        self.assertNotIn("cockpit_fanout", names)

    def test_switch_off_restores_old_behaviour(self):
        drv, fc = self._run(False)
        events = [json.loads(l) for l in open(
            os.path.join(drv.cfg.state_dir, "events.jsonl"),
            encoding="utf-8")]
        names = [e.get("event") for e in events]
        # 关掉开关：零旗仍然照老路走 recovery（至少重启或原地打一轮）
        self.assertIn("cockpit_fanout", names)
        self.assertIn("range_kept", names)


class HealthyRangeIsNotRestarted(unittest.TestCase):
    """靶场没坏时 recovery 用**原地址**，不重启。"""

    class _FC:
        def list_challenges(self):
            c = _ch()
            c.container_status = "available"   # §5.1 的可用态
            return [c]

        def start_challenge(self, code):
            return StartResult(code, ["127.0.0.1:9301"])

        def submit_flag(self, code, flag):
            return SubmitResult(False, 0, 0, 0, 1, None)

        def close_challenge(self, code):
            return True

        def get_hint(self, code):
            return None

    def test_recovery_uses_original_addrs(self):
        work = tempfile.mkdtemp(prefix="tsec-r4-keep-")
        drv = Driver(_cfg(workdir=work,
                          state_dir=os.path.join(work, ".state"),
                          total_minutes=60, max_steps_per_challenge=3,
                          no_info_exit_steps=0, cockpit_routes=0),
                     llm=object())
        drv.client = self._FC()
        seen: list = []
        real = drv._cockpit_fanout

        def spy(ch, code, addrs, *a, **kw):
            seen.append(list(addrs))
            return real(ch, code, addrs, *a, **kw)

        drv._cockpit_fanout = spy
        drv.cfg.cockpit_routes = 2
        with mock.patch("time.sleep"):
            drv._solve_challenge(_ch(), remaining_count=1)
        self.assertTrue(seen, "cockpit 该被调用")
        self.assertEqual(seen[0], ["127.0.0.1:9301"])


# ------------------------------------------------------- P0-3 活旗跨分支存活
class LiveFlags(unittest.TestCase):
    def test_report_flag_records_live_flags_per_code(self):
        drv = _driver()

        class FC:
            def submit_flag(self, code, flag):
                return SubmitResult(True, 100, 100, 1, 1, 1)

        drv.client = FC()
        drv._report_flag("cA", "flag{a}")
        drv._report_flag("cB", "flag{b}")
        drv._report_flag("cA", "flag{a}")     # 去重
        with drv._lock:
            self.assertEqual(drv._live_flags["cA"], ["flag{a}"])
            self.assertEqual(drv._live_flags["cB"], ["flag{b}"])

    def test_thinner_round_does_not_wipe_evidence(self):
        prev = {"code": "c1", "status": "solved", "flags": ["flag{r}"],
                "steps": 6, "routes": [{"category": "x"}]}
        thin = {"code": "c1", "status": "solved", "flags": ["flag{r}"],
                "steps": 0}
        self.assertTrue(Driver._outcome_is_thinner(thin, prev))
        richer = {"code": "c1", "status": "solved", "flags": ["flag{r}"],
                  "steps": 9, "routes": [{"category": "x"},
                                         {"category": "y"}]}
        self.assertFalse(Driver._outcome_is_thinner(richer, prev))
        more_flags = {"code": "c1", "status": "solved",
                      "flags": ["flag{r}", "flag{s}"], "steps": 0}
        self.assertFalse(Driver._outcome_is_thinner(more_flags, prev))
        self.assertFalse(Driver._outcome_is_thinner(thin, None))

    def test_cockpit_prev_without_steps_is_protected(self):
        """复查修 P0-3：驾驶舱解出的 prev **没有 steps 键**。

        _cockpit_fanout 只写 routes/status/flags。旧末句 `ns == 0 and
        ps > 0` 在这种 prev 上恒 False（ps=0），于是扫尾重解那轮把驾驶舱
        契约（routes）抹掉——正是本守卫 docstring 点名要保的场景。
        """
        prev = {"code": "c1", "status": "solved", "flags": ["flag{r}"],
                "routes": [{"category": "x"}, {"category": "y"}]}
        self.assertNotIn("steps", prev)
        thin = {"code": "c1", "status": "solved", "flags": ["flag{r}"],
                "steps": 0}
        self.assertTrue(Driver._outcome_is_thinner(thin, prev),
                        "routes 2->0 且旗数不增 = 被全面压制，该认旧的那轮")
        # 三项全相等 = 打平，留新一轮（别把等价的一轮当薄的丢掉）
        equal = {"code": "c1", "status": "solved", "flags": ["flag{r}"],
                 "steps": 0, "routes": [{"category": "x"},
                                        {"category": "y"}]}
        self.assertFalse(Driver._outcome_is_thinner(equal, prev))
        # 新一轮带回更多路线 = 不薄
        better = {"code": "c1", "status": "solved", "flags": ["flag{r}"],
                  "steps": 0,
                  "routes": [{"category": "x"}, {"category": "y"},
                             {"category": "z"}]}
        self.assertFalse(Driver._outcome_is_thinner(better, prev))


class AddrBoundary(unittest.TestCase):
    """复查修 P1-3②：legacy recon 缓存的认领要边界匹配 + 顺带落新键。"""

    def test_superset_address_not_claimed(self):
        self.assertTrue(Driver._addr_in_text("scan of 10.0.0.5 done\n",
                                             ["10.0.0.5"]))
        # "10.0.0.52" 含 "10.0.0.5" 子串，但边界不干净 -> 不认领
        self.assertFalse(Driver._addr_in_text("nmap report 10.0.0.52 open\n",
                                              ["10.0.0.5"]))
        self.assertFalse(Driver._addr_in_text("host=10.0.0.5:8080\n",
                                              ["10.0.0.5"]))
        self.assertTrue(Driver._addr_in_text("host=10.0.0.5:8080\n",
                                             ["10.0.0.5:8080"]))
        self.assertFalse(Driver._addr_in_text("nothing here\n", ["10.0.0.5"]))
        self.assertFalse(Driver._addr_in_text("x\n", ["", ""]))
        self.assertTrue(Driver._addr_in_text("- 10.0.0.5\n", ["10.0.0.5"]))

    def test_legacy_claim_promotes_to_keyed_cache(self):
        work = tempfile.mkdtemp(prefix="tsec-r4-legacy-")
        drv = _driver(workdir=work)
        code = "cL"
        with open(os.path.join(work, "recon_%s.md" % code), "w",
                  encoding="utf-8", newline="") as fh:
            fh.write("## Targets\n- 10.0.0.5:8080\nHTTP/1.1 200 OK\n")
        out = drv._auto_recon(["10.0.0.5:8080"], code)
        self.assertIn("10.0.0.5:8080", out)
        # 认领后必须落新键缓存，否则迁移是半截的、每趟重读 legacy
        keyed = [f for f in os.listdir(work)
                 if f.startswith("recon_%s_" % code) and f.endswith(".md")]
        self.assertEqual(len(keyed), 1, "legacy 认领后应生成 recon_<code>_<md5>.md")

    def test_stale_legacy_not_claimed_for_new_addr(self):
        work = tempfile.mkdtemp(prefix="tsec-r4-stale-")
        drv = _driver(workdir=work)
        with open(os.path.join(work, "recon_cS.md"), "w",
                  encoding="utf-8", newline="") as fh:
            fh.write("## Targets\n- 10.0.0.52:8080\nold map\n")
        out = drv._auto_recon(["10.0.0.5:8080"], "cS")
        self.assertNotIn("old map", out)


class TargetPlaceholder(unittest.TestCase):
    """复查修 P1-3①：裸地址（平台 §5.1 的 container_addr 格式）也要能替换 {target}。"""

    def test_bare_hostport_is_found(self):
        got = ToolExecutor._target_of("## Targets\n- 10.0.1.5:8080\n"
                                      "HTTP/1.1 200 OK\n")
        self.assertEqual(got, "10.0.1.5:8080")

    def test_explicit_url_still_wins(self):
        got = ToolExecutor._target_of("## Targets\n- http://demo:8080\n"
                                      "url=http://demo:8080/x\n")
        self.assertEqual(got, "http://demo:8080")

    def test_no_target_returns_placeholder(self):
        self.assertEqual(ToolExecutor._target_of("uid=0(root)\n"), "{target}")

    def test_clock_like_token_is_not_a_target(self):
        self.assertEqual(ToolExecutor._target_of("Dec 29 12:30\n"), "{target}")


class NotesBytesWalksTree(unittest.TestCase):
    """复查修 P0-2：notes 信号要跟着读回侧走全树（cwd 可被 cd 改）。"""

    def test_notes_in_subdir_counts(self):
        work = tempfile.mkdtemp(prefix="tsec-r4-notes-")
        ex = ToolExecutor(work, os.path.join(work, ".state"))
        s = Solver(object(), ex, "cN")
        sub = os.path.join(work, "deep")
        os.makedirs(sub, exist_ok=True)
        with open(os.path.join(sub, "notes_cN.md"), "w", encoding="utf-8") as fh:
            fh.write("x" * 200)
        self.assertEqual(s._notes_bytes(), 200)

    def test_clock_token_is_not_progress(self):
        work = tempfile.mkdtemp(prefix="tsec-r4-clock-")
        ex = ToolExecutor(work, os.path.join(work, ".state"))
        s = Solver(object(), ex, "cK")
        before = s._last_new_info_step
        self.assertFalse(s._progress_signal("Mon Dec 29 12:30:00 CST 2026\n", "shell"))
        self.assertEqual(s._last_new_info_step, before)
        # 真 host:port 仍算战利品
        self.assertTrue(s._progress_signal("connecting to 10.0.0.5:8080\n", "shell"))


class ProgressSignal(unittest.TestCase):
    """P0-2：新战利品重置停转计数器。"""

    def _solver(self):
        work = tempfile.mkdtemp(prefix="tsec-r4-prog-")
        ex = ToolExecutor(work, os.path.join(work, ".state"))
        s = Solver(object(), ex, "c1")
        return s, ex, work

    def test_new_uid_resets_the_counter(self):
        s, ex, _ = self._solver()
        try:
            s.steps = 10
            s._last_new_info_step = 0
            self.assertTrue(s._progress_signal("uid=0(root) gid=0(root)"))
            self.assertEqual(s._last_new_info_step, 10)
            # 同一个 uid 再来一次不算新信息
            s._last_new_info_step = 0
            self.assertFalse(s._progress_signal("uid=0(root) gid=0(root)"))
            self.assertEqual(s._last_new_info_step, 0)
        finally:
            ex.shutdown_background()

    def test_new_host_port_and_credential_count(self):
        s, ex, _ = self._solver()
        try:
            s.steps = 3
            s._last_new_info_step = 0
            self.assertTrue(s._progress_signal("open 10.0.0.7:3306 mysql"))
            self.assertTrue(s._progress_signal("user=root password=hunter2"))
            self.assertEqual(s._last_new_info_step, 3)
        finally:
            ex.shutdown_background()

    def test_notes_growth_counts(self):
        s, ex, work = self._solver()
        try:
            s.steps = 5
            s._last_new_info_step = 0
            p = os.path.join(work, "notes_c1.md")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write("## ASSETS\n- 10.0.0.1:22\n")
            self.assertTrue(s._progress_signal("nothing new here", "list_dir"))
            self.assertEqual(s._last_new_info_step, 5)
        finally:
            ex.shutdown_background()

    def test_tool_errors_are_not_progress(self):
        s, ex, _ = self._solver()
        try:
            s._last_new_info_step = 0
            self.assertFalse(s._progress_signal("tool error: boom"))
            self.assertFalse(s._progress_signal("HTTP error: URLError: x"))
        finally:
            ex.shutdown_background()

    def test_solver_uses_progress_to_avoid_early_exit(self):
        """两份不同的观测文件轮着读：每份都带来新 host:port。

        用 read_file 而不是 shell——Windows 开发机上没有 bash，
        shell 工具会回 "shell error:"，那条路径测不出信息增益。
        """
        class RotatingLLM:
            def __init__(self, paths):
                self.n = 0
                self.paths = list(paths)

            def chat(self, messages, tools=None, **kw):
                self.n += 1
                idx = (self.n - 1) % len(self.paths)
                return {"role": "assistant", "tool_calls": [
                    {"id": f"c{self.n}", "type": "function",
                     "function": {"name": "read_file",
                                  "arguments": json.dumps(
                                      {"path": self.paths[idx]})}}]}

        class HostLLM(RotatingLLM):
            pass

        work = tempfile.mkdtemp(prefix="tsec-r4-prog2-")
        for name, host in (("a.txt", "10.0.0.11:3306"),
                           ("b.txt", "10.0.0.12:6379")):
            with open(os.path.join(work, name), "w", encoding="utf-8") as fh:
                fh.write("found " + host + " open\n")
        ex = ToolExecutor(work, os.path.join(work, ".state"))
        try:
            s = Solver(RotatingLLM(["a.txt", "b.txt"]), ex, "c1",
                       no_info_exit_steps=3)
            res = s.solve(_ch(), ["127.0.0.1:9"], "", time.time() + 60, 30)
            # 两份文件轮流读 = 至少两次新信息 -> 早停判据被推迟，
            # 步数必须超过「一步新信息都没有」的基线。
            self.assertGreater(res["steps"], 3)
            self.assertTrue(res["steps"] <= 30)
        finally:
            ex.shutdown_background()


# ------------------------------------------------------- P1-1 自签证书 http
class SelfSignedHTTPS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cert = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "_testcert.pem")
        if not os.path.isfile(cert):
            raise unittest.SkipTest("self-signed test cert missing")
        ctx.load_cert_chain(cert)
        cls.ctx = ctx

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                body = b"<html>self-signed ok</html>"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        cls.srv = HTTPServer(("127.0.0.1", 0), H)
        cls.srv.socket = cls.ctx.wrap_socket(cls.srv.socket,
                                              server_side=True)
        cls.thread = threading.Thread(target=cls.srv.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def test_unverified_by_default(self):
        work = tempfile.mkdtemp(prefix="tsec-r4-ssl-")
        ex = ToolExecutor(work, os.path.join(work, ".state"))
        try:
            port = self.srv.server_address[1]
            out = ex.http("GET", f"https://127.0.0.1:{port}/", timeout=10)
            self.assertIn("status=200", out)
            self.assertIn("self-signed ok", out)
        finally:
            ex.shutdown_background()

    def test_verify_flag_can_be_turned_on(self):
        work = tempfile.mkdtemp(prefix="tsec-r4-ssl2-")
        ex = ToolExecutor(work, os.path.join(work, ".state"),
                          http_verify=True)
        try:
            port = self.srv.server_address[1]
            out = ex.http("GET", f"https://127.0.0.1:{port}/", timeout=10)
            self.assertIn("HTTP error:", out)
        finally:
            ex.shutdown_background()

    def test_config_wires_it(self):
        cfg = _cfg(http_verify=False)
        self.assertFalse(cfg.http_verify)
        work = tempfile.mkdtemp(prefix="tsec-r4-ssl3-")
        drv = Driver(cfg, llm=object())
        self.assertFalse(drv.executor.http_verify)


# ------------------------------------------------- P1-2 / P1-4 cve_db 与 nuclei
class CveDbThickness(unittest.TestCase):
    def test_at_least_150_entries(self):
        from tools import _mini_yaml_cves
        path = os.path.join(ROOT, "kb", "cve_db", "cve_db.yaml")
        with open(path, encoding="utf-8") as fh:
            entries = _mini_yaml_cves(fh.read())
        self.assertGreaterEqual(len(entries), 150)
        for e in entries:
            self.assertIn("cve", e)
            self.assertTrue(e.get("patterns"), e.get("cve"))

    def test_round4_products_present(self):
        from tools import _mini_yaml_cves
        path = os.path.join(ROOT, "kb", "cve_db", "cve_db.yaml")
        with open(path, encoding="utf-8") as fh:
            entries = _mini_yaml_cves(fh.read())
        prods = " ".join(str(e.get("product", "")) for e in entries)
        for want in ("宝塔", "RocketMQ", "Flink", "Spark", "Superset",
                     "FortiGate", "Exchange"):
            self.assertIn(want, prods)
        self.assertIn("kubelet", prods.lower())


class NucleiAutoRun(unittest.TestCase):
    class _Ex:
        def __init__(self, workdir, tpl):
            self.workdir = workdir
            self.tpl = tpl
            self.shell_calls: list = []

        def shell(self, command, timeout=None, background=False, session=""):
            self.shell_calls.append(command)
            if "-D -" in command:
                return "HTTP/1.1 200 OK\r\nServer: nginx\r\n"
            if "head -c 500" in command:
                return "<html>x</html>"
            # 第八十三轮：timeout 收到 30s（预算纪律）——钉意图不钉数字。
            if "nuclei -u" in command:
                return "[CVE-2021-43798] grafana: file read\n"
            return ""

        def tcp(self, host, port, payload="", **kw):
            return ""

        def cve_match(self, text, limit=5):
            return ("### CVE-2021-43798 | Grafana | high | hit: grafana\n"
                    f"    nuclei: {self.tpl}")

        def shutdown_background(self):
            pass

    def test_matched_templates_are_run(self):
        work = tempfile.mkdtemp(prefix="tsec-r4-nu-")
        tpl = os.path.join(work, "t.yaml")
        with open(tpl, "w", encoding="utf-8") as fh:
            fh.write("id: x\n")
        ex = self._Ex(work, tpl)
        drv = _driver(workdir=work,
                      state_dir=os.path.join(work, ".state"))
        drv.executor = ex
        try:
            which = "shutil.which"
            with mock.patch("shutil.which",
                            side_effect=lambda n: "/usr/bin/nuclei"
                            if n == "nuclei" else None):
                out = drv._auto_recon(["http://demo-host:8080"], "cN")
        finally:
            pass
        # 第八十三轮：nuclei 块按地址遍历 + timeout 收到 30s（自动探针
        # 总预算纪律）——钉子改钉意图「匹配模板真跑了」，不钉 timeout 数。
        nu = [c for c in ex.shell_calls if "nuclei -u" in c]
        self.assertEqual(len(nu), 1, ex.shell_calls)
        self.assertIn("-u http://demo-host:8080", nu[0])
        self.assertIn(tpl, nu[0])
        # 第八十三轮：标签带地址（多地址题逐个扫）——钉前缀不钉括号。
        self.assertIn("nuclei scan (auto-run on 1 matched templates", out)

    def test_missing_template_is_skipped(self):
        work = tempfile.mkdtemp(prefix="tsec-r4-nu2-")
        ex = self._Ex(work, os.path.join(work, "nope.yaml"))
        drv = _driver(workdir=work,
                      state_dir=os.path.join(work, ".state"))
        drv.executor = ex
        with mock.patch("shutil.which",
                        side_effect=lambda n: "/usr/bin/nuclei"
                        if n == "nuclei" else None):
            drv._auto_recon(["http://demo-host:8080"], "cN2")
        self.assertEqual([c for c in ex.shell_calls
                          if "nuclei -u" in c], [])


# ------------------------------------------------------- P2-2 knowledge 打分
class KnowledgeScoring(unittest.TestCase):
    def test_pivot_beats_web_when_pivot_dominates(self):
        """旧行为：web.md 永远排在 pivot.md 前面（规则表顺序）。"""
        ch = _ch(description="lateral movement through the intranet: "
                             "pivot, pivot, pivot, smb, ssh hop, domain chain")
        sel = select_playbooks(ch)
        self.assertEqual(sel[0], "pivot.md")
        self.assertIn("pivot.md", sel)

    def test_web_still_wins_when_web_dominates(self):
        ch = _ch(description="sqli xss ssti upload jwt api http php inject "
                             "sqli xss ssti upload jwt api http php inject")
        sel = select_playbooks(ch)
        self.assertEqual(sel[0], "web.md")

    def test_no_match_says_so(self):
        ch = _ch(description="zzz qqq nothing here")
        self.assertEqual(select_playbooks(ch), [])
        text = load_knowledge(ch)
        self.assertIn("No dimension-specific playbook matched", text)

    def test_scoring_is_order_independent_of_rule_table(self):
        """同一批关键词，只换描述重心 -> 选中的 playbook 跟着换。"""
        a = select_playbooks(_ch(
            description="pwn rop heap shellcode bof overflow format string"))
        b = select_playbooks(_ch(
            description="crypto rsa aes hash md5 steg cipher encoding decode"))
        self.assertEqual(a[0], "pwn.md")
        self.assertEqual(b[0], "crypto.md")
        self.assertNotIn("crypto.md", a)
        self.assertNotIn("pwn.md", b)

    def test_selected_is_capped(self):
        ch = _ch(description="web sqli pwn rop heap crypto rsa pivot smb "
                             "privesc sudo cloud docker k8s waf bypass "
                             "web sqli pwn rop heap crypto rsa pivot smb")
        self.assertLessEqual(len(select_playbooks(ch)), 3)

    def test_injection_budget_says_what_it_dropped(self):
        """复查补测：26k 额度与「超额明说 skipped」原先全仓零覆盖。

        静默丢一本 playbook 与「这题没有对应样板」在报表上长得一样，
        排障时分不出来——所以超额必须留痕。
        """
        import knowledge as K
        ch = _ch(description="web sqli pwn rop heap crypto rsa pivot smb "
                             "privesc sudo cloud docker k8s waf bypass forensics")
        real_chars = K._MAX_CHARS
        try:
            K._MAX_CHARS = 1          # 逼每一本都超额
            text = K.load_knowledge(ch)
            self.assertIn("skipped", text.lower())
            K._MAX_CHARS = real_chars
            normal = K.load_knowledge(ch)
            self.assertNotIn("skipped", normal.lower())
        finally:
            K._MAX_CHARS = real_chars


# --------------------------------------------- 复查补测：env 名真的接上了吗
class EnvKnobsWired(unittest.TestCase):
    """复查补测：四个新旋钮的 **env 名** 原先零覆盖——测试全用 kwargs
    直构 Config，名字拼错也全绿（.env.example 写了文档没人验）。"""

    def test_all_four_knobs_parse_from_env(self):
        env = {"AGENT_HTTP_VERIFY": "1",
               "AGENT_ZERO_RETRY_MIN": "7",
               # deep 被 validate 抬到 >= max_steps，故一并压低 max_steps
               "AGENT_MAX_STEPS": "20",
               "AGENT_DEEP_STEPS_CAP": "44",
               "AGENT_SKIP_RECOVERY_ON_STALL": "0"}
        with mock.patch.dict(os.environ, env, clear=False):
            c = Config.from_env()
        self.assertTrue(c.http_verify)
        self.assertEqual(c.zero_retry_min, 7)
        self.assertEqual(c.deep_steps_cap, 44)
        self.assertFalse(c.skip_recovery_on_stall)

    def test_defaults_when_env_absent(self):
        for k in ("AGENT_HTTP_VERIFY", "AGENT_ZERO_RETRY_MIN",
                  "AGENT_DEEP_STEPS_CAP", "AGENT_SKIP_RECOVERY_ON_STALL"):
            os.environ.pop(k, None)
        c = Config.from_env()
        self.assertFalse(c.http_verify)
        self.assertEqual(c.zero_retry_min, 10)
        self.assertEqual(c.deep_steps_cap, 150)
        self.assertTrue(c.skip_recovery_on_stall)


# ------------------------------------- 复查补测：cockpit 路线吃得到步数放大
class CockpitStepsCapWired(unittest.TestCase):
    def test_cockpit_fanout_accepts_steps_cap(self):
        """复查修 P2-1 后半：_cockpit_fanout 原先硬按
        max_steps_per_challenge//2，同轮 solver2 却用 steps_cap//2——
        默认 recovery 路径（cockpit_routes>=2）吃不到 P2-1 的放大。"""
        import inspect
        sig = inspect.signature(Driver._cockpit_fanout)
        self.assertIn("steps_cap", sig.parameters)
        self.assertEqual(sig.parameters["steps_cap"].default, 0)

    def test_source_passes_steps_cap_at_call_site(self):
        import inspect
        import driver as D
        src = inspect.getsource(D)
        self.assertIn("steps_cap=steps_cap", src)


# ------------------------------------------------------- P2-3 flag 变体/收割
class FlagVariants(unittest.TestCase):
    def test_normalisation_strips_quotes_and_punctuation(self):
        vs = _flag_norm_variants('"flag{abc}"')
        self.assertIn("flag{abc}", vs)

    def test_trailing_punctuation_stripped(self):
        vs = _flag_norm_variants("flag{abc}。")
        self.assertIn("flag{abc}", vs)

    def test_url_decoded(self):
        vs = _flag_norm_variants("flag%7Babc%7D")
        self.assertIn("flag{abc}", vs)

    def test_case_flip_still_first_class(self):
        self.assertEqual(_flag_norm_variants("flag{abc}")[0], "FLAG{abc}")

    def test_learned_prefix_is_used(self):
        vs = _flag_norm_variants("tsec{abc}", prefixes=["tsec{zzz}"])
        self.assertIn("TSEC{abc}", vs)

    def test_bounded(self):
        self.assertLessEqual(len(_flag_norm_variants("flag{abc}",
                                                     prefixes=["a{1}", "b{2}",
                                                               "c{3}", "d{4}"])), 6)


class PrefixHarvest(unittest.TestCase):
    def test_learned_prefix_finds_what_FLAG_RE_misses(self):
        work = tempfile.mkdtemp(prefix="tsec-r4-hv-")
        ex = ToolExecutor(work, os.path.join(work, ".state"))
        try:
            s = Solver(object(), ex, "c1")
            s.flags_accepted = ["tsec{A-B_c.d}"]
            got = s._prefix_harvest("leaked tsec{A-B_c.d} in the config")
            self.assertIn("tsec{A-B_c.d}", got)
        finally:
            ex.shutdown_background()

    def test_no_learned_prefix_no_harvest(self):
        work = tempfile.mkdtemp(prefix="tsec-r4-hv2-")
        ex = ToolExecutor(work, os.path.join(work, ".state"))
        try:
            s = Solver(object(), ex, "c1")
            self.assertEqual(s._prefix_harvest("tsec{A-B_c.d}"), [])
        finally:
            ex.shutdown_background()


# ------------------------------------------------- 跨趟旗数口径（复查第六轮）
class _TwoFlagFC:
    """2 旗题。flag{a} / flag{b} 皆真值；correct_flag_count 跟平台一样推进。"""

    def __init__(self):
        self.correct = 0
        self.submitted: list = []

    def _challenge(self) -> Challenge:
        c = _ch(flag_count=2)
        c.correct_flag_count = self.correct
        c.container_status = "available"
        return c

    def list_challenges(self):
        return [self._challenge()]

    def start_challenge(self, code):
        return StartResult(code, ["127.0.0.1:9301"])

    def submit_flag(self, code, flag):
        self.submitted.append(flag)
        if flag == "flag{a}" and self.correct == 0:
            self.correct = 1
        ok = flag in ("flag{a}", "flag{b}")
        return SubmitResult(ok, 50 if ok else 0, 50 * self.correct,
                            self.correct, 2, 0 if (ok and flag == "flag{a}") else None)

    def close_challenge(self, code):
        return True

    def get_hint(self, code):
        return None


class _OneFlagLLM:
    """整场只交一面 flag{a}；之后再不交任何旗（复现"本趟零新旗"）。"""

    def __init__(self):
        self.flagged = False

    def chat(self, messages, tools=None, **kw):
        if not self.flagged:
            self.flagged = True
            return {"role": "assistant", "tool_calls": [
                {"id": "f1", "type": "function",
                 "function": {"name": "report_flag",
                              "arguments": json.dumps({"flag": "flag{a}"})}}]}
        return {"role": "assistant", "content": "nothing new", "tool_calls": []}


class LandedTotalIsCrossPass(unittest.TestCase):
    """_live_flags 是跨趟并集，完成判定必须拿它跟**总旗数**比。"""

    def test_landed_total_is_the_union_size(self):
        drv = _driver()
        drv._live_flags["c1"] = ["flag{a}", "flag{b}"]
        self.assertEqual(drv._landed_total("c1", _ch(flag_count=2)), 2)

    def test_landed_total_counts_platform_preflagged_flags(self):
        # driver 起来之前平台就计过分的旗我们没见过字符串——靠平台计数兜住
        drv = _driver()
        ch = _ch(flag_count=2, correct_flag_count=2)
        self.assertEqual(drv._landed_total("c9", ch), 2)

    def test_landed_total_never_exceeds_platform_truth(self):
        # 平台预收 A,B；本趟重交 A（duplicate）→ 并集只有 A，不能把真值压小
        drv = _driver()
        drv._live_flags["c1"] = ["flag{a}"]
        self.assertEqual(drv._landed_total("c1", _ch(flag_count=2,
                                                    correct_flag_count=2)), 2)

    def test_unknown_code_is_zero(self):
        self.assertEqual(_driver()._landed_total("nope", _ch(flag_count=2)), 0)


class PartialPassWithNoNewFlag(unittest.TestCase):
    """2 旗题 pass0 收 flag{a}、pass1 零新旗 -> 必须仍是 partial。

    旧码拿 `_live_flags` 并集的长度去够 need（趟初剩余 = 1），
    上一趟的旗被当本趟新收，1 >= 1 判 solved —— 刚做好的 partial 专项打折。
    """

    def _two_passes(self):
        fc = _TwoFlagFC()
        llm = _OneFlagLLM()
        work = tempfile.mkdtemp(prefix="tsec-r4-pt-")
        drv = Driver(_cfg(workdir=work, state_dir=os.path.join(work, ".state"),
                          total_minutes=60, max_steps_per_challenge=3,
                          no_info_exit_steps=0, cockpit_routes=0),
                     llm=llm)
        drv.client = fc
        drv.deadline_ts = time.time() + 3600
        out0 = drv._solve_challenge(fc.list_challenges()[0], remaining_count=1)
        out1 = drv._solve_challenge(fc.list_challenges()[0], remaining_count=1)
        return drv, fc, out0, out1

    def test_first_pass_is_partial(self):
        _drv, _fc, out0, _out1 = self._two_passes()
        self.assertEqual(out0["flags"], ["flag{a}"])
        self.assertEqual(out0["status"], "partial")

    def test_second_pass_stays_partial(self):
        drv, fc, _out0, out1 = self._two_passes()
        # 并集没丢（证据保住），但判定不能因此翻成 solved
        self.assertEqual(out1["flags"], ["flag{a}"])
        self.assertNotIn("flag{b}", fc.submitted)
        self.assertEqual(out1["status"], "partial")
        self.assertEqual(drv._landed_total("c1", fc.list_challenges()[0]), 1)

    def test_results_record_partial_not_solved(self):
        drv, fc, _out0, out1 = self._two_passes()
        # 与 worker 同口径落盘（含"别用更薄的一轮覆盖"守卫）
        with drv._lock:
            drv.results["c1"] = out1
        drv.save_results()
        rec = json.loads(open(drv.results_path, encoding="utf-8").read())
        self.assertEqual(rec["c1"]["status"], "partial")
        solved = sum(1 for r in drv.results.values()
                     if r.get("status") == "solved")
        self.assertEqual(solved, 0)


class CockpitMergeUsesTotalFlagCount(unittest.TestCase):
    """驾驶舱合并分支同样是总口径：零新旗的路线不许把 partial 抬成 solved。"""

    def test_cockpit_zero_new_flag_does_not_flip_to_solved(self):
        fc = _TwoFlagFC()
        work = tempfile.mkdtemp(prefix="tsec-r4-cp-")
        drv = Driver(_cfg(workdir=work, state_dir=os.path.join(work, ".state"),
                          total_minutes=60, max_steps_per_challenge=3,
                          no_info_exit_steps=0, cockpit_routes=2),
                     llm=_OneFlagLLM())
        drv.client = fc
        drv.deadline_ts = time.time() + 3600
        ch = fc.list_challenges()[0]
        drv._active_chs["c1"] = ch
        with drv._lock:
            drv._live_flags["c1"] = ["flag{a}"]
        ch.correct_flag_count = 1
        outcome = {"code": "c1", "flags": ["flag{a}"], "status": "partial",
                   "attempts": 1}
        drv._cockpit_fanout(ch, "c1", ["127.0.0.1:9301"], "", "", "",
                            outcome, 120.0)
        self.assertEqual(outcome["flags"], ["flag{a}"])
        self.assertEqual(outcome["status"], "partial")

    def test_all_three_sites_compare_against_flag_count(self):
        """主流程 / recovery / 驾驶舱三处口径必须一致，且都不许再用 need。"""
        src = open(os.path.join(ROOT, "src", "driver.py"),
                   encoding="utf-8").read()
        self.assertIn("self._landed_total(code, ch) >= _total", src)
        self.assertIn("self._landed_total(code, ch) >= _total2", src)
        self.assertIn("self._landed_total(code, ch) >= _total3", src)
        self.assertNotIn("_pass_need", src)
        # partial 提示的 remaining 也是总口径
        self.assertIn("_total_left - self._landed_total(code, ch)", src)


if __name__ == "__main__":
    unittest.main()
