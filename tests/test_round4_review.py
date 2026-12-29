"""第四轮专家 review：八条逐条验真后的回归网。

  P0-1 零旗不等于靶场坏了——靶场没坏就别 close→start 清掉立足点；
        早停 + 零旗干脆不进 recovery。
  P0-2 早停判据不止认旗形状 token：新 uid / 新 host:port / 新凭据 /
        新 200 URL / notes 变长都算「新信息」。
  P0-3 watchdog 超时与 solver 崩溃分支也要把平台已计分的旗读回来。
  P1-1 http 工具默认不校验证书（靶场普遍自签）。
  P1-2 cve_db 加厚到 150 条量级（国产面板/中间件/K8s/2024-2026）。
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


# ------------------------------------------------------------- P0-1 靶场判死活
class RangeBroken(unittest.TestCase):
    class _FC:
        def __init__(self, status="running"):
            self.status = status

        def list_challenges(self):
            c = _ch()
            c.container_status = self.status
            return [c]

    def test_timeout_counts_as_broken(self):
        drv = _driver()
        drv.client = self._FC("running")
        self.assertTrue(drv._range_broken("c1", "timeout", "ok"))

    def test_failed_probe_counts_as_broken(self):
        drv = _driver()
        drv.client = self._FC("running")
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
        drv.client = self._FC("running")
        self.assertFalse(drv._range_broken("c1", "partial", "h:80 -> 200 OK"))

    def test_platform_error_is_conservatively_broken(self):
        class FC:
            def list_challenges(self):
                raise RuntimeError("boom")

        drv = _driver()
        drv.client = FC()
        self.assertTrue(drv._range_broken("c1", "partial", "ok"))


class RecoverySkipOnStall(unittest.TestCase):
    """早停 + 零旗 -> 不进 recovery（别把剩余 deadline 喂给驾驶舱）。"""

    class _FC:
        def __init__(self):
            self.starts = 0
            self.closes = 0

        def list_challenges(self):
            c = _ch()
            c.container_status = "running"
            return [c]

        def start_challenge(self, code):
            self.starts += 1
            return StartResult(code, ["127.0.0.1:9301"])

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
        drv = Driver(_cfg(workdir=work,
                          state_dir=os.path.join(work, ".state"),
                          total_minutes=60, max_steps_per_challenge=4,
                          no_info_exit_steps=2,
                          skip_recovery_on_stall=skip,
                          cockpit_routes=2), llm=self._NeverLLM())
        fc = self._FC()
        drv.client = fc
        with mock.patch("time.sleep"):
            drv._solve_challenge(_ch(), remaining_count=1)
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
            c.container_status = "running"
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
            if command.startswith("timeout 60 nuclei"):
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
        nu = [c for c in ex.shell_calls if c.startswith("timeout 60 nuclei")]
        self.assertEqual(len(nu), 1, ex.shell_calls)
        self.assertIn("-u http://demo-host:8080", nu[0])
        self.assertIn(tpl, nu[0])
        self.assertIn("nuclei scan (auto-run on 1 matched templates)", out)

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
                          if c.startswith("timeout 60 nuclei")], [])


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


if __name__ == "__main__":
    unittest.main()
