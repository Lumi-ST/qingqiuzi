"""第八十二轮用户审计的回归网——每条「退回旧写法必须 FAIL」。

  * 收尾专项（sprint）：最后 N 分钟只排 partial 题，按「剩余旗少、已收旗
    多」排序；没有 partial 就不把预算喂给零旗题；
  * 第一趟扫尾 easy/medium 专轮：未解的简单/中等排在 hard 前（验证
    「中等成功率最低是被纯分数排序饿死」假设），后续趟维持分数序；
  * 自动触发层：带参 URL -> lfi_probe、HTML 表单 -> web_forms 自动跑进
    pre_recon，白名单外参数不打；
  * chain-deepen 路线提示：已收旗 + 剩余旗数 + 别重做入口三件套必须在；
    多旗开局给「同一表面重探」指令；
  * 双模型差异化：flag_count>=3 首攻即升级模型（escalate_on_multi）；
  * 自报诊断：solver report 带 tools_used/fail_submits/hint_used，
    stdout 每题摘要行与 summary 聚合都能读到；
  * config：AGENT_SPRINT_MIN / AGENT_ESCALATE_ON_MULTI 解析 + 夹逼。
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from agent import Solver                           # noqa: E402
from bench_client import Challenge                 # noqa: E402
from config import Config                          # noqa: E402
from driver import CLEANUP_RESERVE_S, Driver       # noqa: E402
from tools import ToolExecutor                     # noqa: E402


def _cfg(**kw) -> Config:
    kw.setdefault("workdir", tempfile.mkdtemp(prefix="tsec-a82-"))
    kw.setdefault("state_dir", os.path.join(kw["workdir"], ".state"))
    os.makedirs(kw["state_dir"], exist_ok=True)
    kw.setdefault("base_url", "http://127.0.0.1:1")
    kw.setdefault("token", "t")
    kw.setdefault("api_key", "k")
    kw.setdefault("llm_preflight", False)
    return Config(**kw)


def _tc(cid: str, name: str, **args) -> dict:
    return {"id": cid, "type": "function",
            "function": {"name": name, "arguments": json.dumps(args)}}


class ScriptLLM:
    """按列表回放响应；放完后一律安静（test_audit79 同款）。"""

    def __init__(self, responses):
        self.responses = list(responses)
        self.n = 0

    def chat(self, messages, tools=None, **kw):
        self.n += 1
        if self.n <= len(self.responses):
            return self.responses[self.n - 1]
        return {"role": "assistant", "content": "done", "tool_calls": []}


class _EmptyFC:
    def list_challenges(self):
        return []


# ------------------------------------------------------- 自动触发层靶服务
_IDX_HTML = ('<html><body><a href="/index?page=home">home</a>'
             '<form method="post" action="/up.php">'
             '<input type="file" name="f">'
             '<input type="hidden" name="csrf" value="z9"></form>'
             "</body></html>")
_PLAIN_HTML = '<html><body><a href="/x?foo=bar">plain</a></body></html>'


class _IdxHandler(BaseHTTPRequestHandler):
    """任意路径带 ?page= 走穿越语义；/plain 只有白名单外参数。"""

    def log_message(self, *args):
        pass

    def _send(self, body: str) -> None:
        b = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        sp = urllib.parse.urlsplit(self.path)
        qs = urllib.parse.parse_qs(sp.query)
        if sp.path.rstrip("/") == "/plain":
            self._send(_PLAIN_HTML)
            return
        if "page" in qs:
            v = urllib.parse.unquote(qs["page"][0])
            if v == "../etc/passwd":
                self._send("root:x:0:0:root:/root:/bin/bash\n")
            else:
                self._send("index baseline " + "x" * 60)
        else:
            self._send(_IDX_HTML)


class _Site:
    def __init__(self):
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), _IdxHandler)
        self.port = self.srv.server_address[1]
        self.th = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.th.start()

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self):
        self.srv.shutdown()
        self.th.join(timeout=2)
        try:
            self.srv.server_close()
        except OSError:
            pass


# ------------------------------------------------------------- 收尾专项
class SprintTest(unittest.TestCase):
    def test_sprint_active_window(self):
        drv = Driver(_cfg(sprint_min=15), llm=object())
        # 剩 10min -> 窗口内
        drv.deadline_ts = time.time() + CLEANUP_RESERVE_S + 600
        self.assertTrue(drv._sprint_active())
        # 剩 30min -> 窗口外
        drv.deadline_ts = time.time() + CLEANUP_RESERVE_S + 1800
        self.assertFalse(drv._sprint_active())
        # sprint_min=0 -> 永远关闭
        drv.cfg.sprint_min = 0
        drv.deadline_ts = time.time() + CLEANUP_RESERVE_S + 10
        self.assertFalse(drv._sprint_active())
        drv.executor.shutdown_background()

    def test_sprint_key_closest_to_completion_first(self):
        drv = Driver(_cfg(), llm=object())
        # p_near：4 旗已收 3（剩 1）；p_far：4 旗已收 1（剩 3）——
        # 哪怕 p_far 分数更高，离收齐近的先打（纯收益口径）。
        p_near = Challenge(unique_code="p_near", flag_count=4,
                           correct_flag_count=3, total_score=100)
        p_far = Challenge(unique_code="p_far", flag_count=4,
                          correct_flag_count=1, total_score=900)
        self.assertLess(drv._sprint_key(p_near), drv._sprint_key(p_far))
        # 同剩余数：已收旗多者先
        a = Challenge(unique_code="a", flag_count=4, correct_flag_count=2,
                      total_score=100)
        b = Challenge(unique_code="b", flag_count=4, correct_flag_count=1,
                      total_score=50)
        self.assertLess(drv._sprint_key(a), drv._sprint_key(b))
        drv.executor.shutdown_background()

    def _sprint_worker(self, drv, queue, deadline_in_s: float):
        drv.deadline_ts = time.time() + CLEANUP_RESERVE_S + deadline_in_s
        drv._queue = list(queue)
        calls: list = []

        def fake_solve(ch, remaining_count=1):
            calls.append(ch.unique_code)
            return {"code": ch.unique_code, "flags": ["flag{x}"],
                    "status": "partial", "steps": 1,
                    "tools_used": {"shell": 2, "http": 1},
                    "fail_submits": 0, "hint_used": False}

        drv._solve_challenge = fake_solve
        buf = io.StringIO()
        with mock.patch("time.sleep"), contextlib.redirect_stdout(buf):
            drv._worker()
        return calls, buf.getvalue()

    def test_worker_sprint_picks_partials_only(self):
        drv = Driver(_cfg(sprint_min=15), llm=object())
        drv.client = _EmptyFC()
        z = Challenge(unique_code="z1", flag_count=1, total_score=900)
        p1 = Challenge(unique_code="p1", flag_count=4,
                       correct_flag_count=3, total_score=100)
        p2 = Challenge(unique_code="p2", flag_count=4,
                       correct_flag_count=1, total_score=900)
        drv.results["p1"] = {"code": "p1", "flags": ["flag{a}"]}
        drv.results["p2"] = {"code": "p2", "flags": ["flag{b}"]}
        calls, out = self._sprint_worker(drv, [z, p1, p2], 0.8)
        # 收尾窗口：零旗题 z1（分数最高）也不排；离收齐近的 p1 先打
        self.assertEqual(calls, ["p1", "p2"])
        # 自报诊断字段上 stdout 摘要行
        self.assertIn("[p1] status=partial", out)
        self.assertIn("tools_used=shell:2,http:1", out)
        self.assertIn("fail_submits=0", out)
        self.assertIn("hint_used=False", out)
        self.assertIn("attempts=1", out)
        drv.executor.shutdown_background()

    def test_worker_sprint_idle_when_no_partials(self):
        drv = Driver(_cfg(sprint_min=15), llm=object())
        drv.client = _EmptyFC()
        z1 = Challenge(unique_code="z1", flag_count=1, total_score=900)
        z2 = Challenge(unique_code="z2", flag_count=2, total_score=300)
        calls, _out = self._sprint_worker(drv, [z1, z2], 0.5)
        # 没有 partial 可打：零旗题一个都不开，等时间耗尽
        self.assertEqual(calls, [])
        drv.executor.shutdown_background()

    def test_non_sprint_window_takes_queue_head(self):
        # 窗口外维持旧行为：队首（最高分）照打——sprint 不是全程接管
        drv = Driver(_cfg(sprint_min=15), llm=object())
        drv.client = _EmptyFC()
        z = Challenge(unique_code="z1", flag_count=1, total_score=900)
        p1 = Challenge(unique_code="p1", flag_count=4,
                       correct_flag_count=3, total_score=100)
        drv.results["p1"] = {"code": "p1", "flags": ["flag{a}"]}
        calls, _out = self._sprint_worker(drv, [z, p1], 3600.0)
        self.assertEqual(calls[0], "z1")
        drv.executor.shutdown_background()


# --------------------------------------------------- easy/medium 专轮
class EasyMediumRoundTest(unittest.TestCase):
    def _drv_with(self, chans, pass_n: int) -> Driver:
        drv = Driver(_cfg(), llm=object())

        class FC:
            def list_challenges(self):
                return list(chans)

        drv.client = FC()
        drv._pass_n = pass_n
        drv._prepare_second_pass()
        return drv

    def test_first_sweep_puts_easy_medium_before_hard(self):
        h = Challenge(unique_code="h1", difficulty="hard", total_score=900)
        m = Challenge(unique_code="m1", difficulty="medium", total_score=300)
        e = Challenge(unique_code="e1", difficulty="easy", total_score=100)
        drv = self._drv_with([h, m, e], pass_n=1)
        codes = [c.unique_code for c in drv._queue]
        # 未解 easy/medium（按分数降序）排在 hard 前——验证「饿死」假设
        self.assertEqual(codes, ["m1", "e1", "h1"])
        drv.executor.shutdown_background()

    def test_solved_medium_drops_out_of_the_fast_tier(self):
        h = Challenge(unique_code="h1", difficulty="hard", total_score=900)
        m = Challenge(unique_code="m1", difficulty="medium", total_score=300)
        e = Challenge(unique_code="e1", difficulty="easy", total_score=100)
        drv = self._drv_with([h, m, e], pass_n=1)
        drv.results["m1"] = {"code": "m1", "status": "solved",
                             "flags": ["flag{a}"]}
        drv._pass_n = 1
        drv._prepare_second_pass()
        codes = [c.unique_code for c in drv._queue]
        self.assertGreater(codes.index("h1"), codes.index("e1"))
        drv.executor.shutdown_background()

    def test_later_sweeps_keep_score_order(self):
        h = Challenge(unique_code="h1", difficulty="hard", total_score=900)
        m = Challenge(unique_code="m1", difficulty="medium", total_score=300)
        e = Challenge(unique_code="e1", difficulty="easy", total_score=100)
        drv = self._drv_with([h, m, e], pass_n=2)
        codes = [c.unique_code for c in drv._queue]
        # pass>=2：纯分数序照旧（专轮只属于第一趟扫尾）
        self.assertEqual(codes, ["h1", "m1", "e1"])
        drv.executor.shutdown_background()


# ------------------------------------------------------- 自动触发层
class AutoWebProbesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.site = _Site()

    @classmethod
    def tearDownClass(cls):
        cls.site.close()

    def test_lfi_and_forms_fire_without_model_asking(self):
        drv = Driver(_cfg(), llm=object())
        parts: list = []
        ran = drv._auto_web_probes([self.site.base], parts)
        text = "\n".join(parts)
        self.assertIn("lfi_probe:page", ran)
        self.assertIn("web_forms", ran)
        self.assertIn("lfi_probe (auto-run", text)
        self.assertIn("passwd shape", text)         # 穿越真打中了
        self.assertIn("web_forms (auto-run", text)
        self.assertIn("up.php", text)
        drv.executor.shutdown_background()

    def test_whitelist_out_params_do_not_fire(self):
        drv = Driver(_cfg(), llm=object())
        parts: list = []
        ran = drv._auto_web_probes([self.site.base + "/plain"], parts)
        # ?foo= 不在白名单 -> lfi_probe 不打。
        # （第八十三轮后自动层会爬子页：/x?foo= 的页面带 <form>，
        #   web_forms 正常触发——与本断言无关，只管 foo 不触发 lfi。）
        self.assertNotIn("lfi_probe:foo", ran)
        drv.executor.shutdown_background()

    def test_auto_recon_includes_probe_header(self):
        # 端到端：_auto_recon 对带参/表单站点自动跑探针并钉「已跑过」头
        drv = Driver(_cfg(), llm=object())
        text = drv._auto_recon([self.site.base], code="auto82")
        self.assertIn("Auto-probes already run", text)
        self.assertIn("lfi_probe (auto-run", text)
        self.assertIn("web_forms (auto-run", text)
        drv.executor.shutdown_background()


# ------------------------------------------------- chain-deepen 提示
class ChainSeedTest(unittest.TestCase):
    def setUp(self):
        self.drv = Driver(_cfg(), llm=object())

    def tearDown(self):
        self.drv.executor.shutdown_background()

    def test_chain_seed_carries_partial_note(self):
        spec = {"category": "chain-deepen", "question": "q"}
        seed = self.drv._route_seed_for(
            1, spec, ["flag{first}"], 4)
        # 三件套：已收旗、剩余旗数、别重做入口
        self.assertIn("flag{first}", seed)
        self.assertIn("Remaining flags to find: 3", seed)
        self.assertIn("Do NOT repeat the entry", seed)

    def test_chain_seed_multi_flag_opening(self):
        spec = {"category": "chain-deepen", "question": "q"}
        seed = self.drv._route_seed_for(1, spec, [], 4)
        self.assertIn("Multi-flag challenge", seed)
        self.assertIn("4 flags total", seed)
        self.assertIn("SAME surface", seed)

    def test_other_categories_get_plain_seed(self):
        spec = {"category": "inject-data", "question": "q"}
        seed = self.drv._route_seed_for(1, spec, ["flag{a}"], 4)
        self.assertNotIn("Partial progress", seed)
        self.assertNotIn("Multi-flag challenge", seed)


# ------------------------------------------------- 双模型差异化
class ModelDifferentiationTest(unittest.TestCase):
    def test_multi_flag_first_pass_uses_escalate(self):
        drv = Driver(_cfg(escalate_model="E", escalate_on_hard=True,
                          escalate_on_multi=True), llm=object())
        ch = Challenge(unique_code="b1", flag_count=4, difficulty="medium")
        self.assertEqual(drv._main_model_override(ch), "E")
        # 两旗题不触发（多旗线 = >=3）
        ch2 = Challenge(unique_code="m1", flag_count=2, difficulty="medium")
        self.assertEqual(drv._main_model_override(ch2), "")
        drv.executor.shutdown_background()

    def test_escalate_on_multi_can_be_disabled(self):
        drv = Driver(_cfg(escalate_model="E", escalate_on_multi=False),
                     llm=object())
        ch = Challenge(unique_code="b1", flag_count=6, difficulty="easy")
        self.assertEqual(drv._main_model_override(ch), "")
        drv.executor.shutdown_background()

    def test_no_escalate_model_zero_regret(self):
        drv = Driver(_cfg(escalate_model="", escalate_on_multi=True),
                     llm=object())
        ch = Challenge(unique_code="b1", flag_count=4, difficulty="hard")
        self.assertEqual(drv._main_model_override(ch), "")
        drv.executor.shutdown_background()


# ------------------------------------------------------- 自报诊断
class DiagnosticsTest(unittest.TestCase):
    def test_solver_report_carries_diagnostics(self):
        work = tempfile.mkdtemp(prefix="tsec-a82d-")
        state = os.path.join(work, ".state")
        os.makedirs(state, exist_ok=True)

        class RecEx:
            def __init__(self):
                self.workdir = work
                self.on_finding = None

                def on_flag(code, flag, **kw):
                    # flag{alpha} 真收下；flag{beta} 平台判错（error=None）
                    return {"correct": flag == "flag{alpha}", "error": None}

                self.on_report_flag = on_flag

            def shell(self, command, timeout=60, background=False,
                      session=""):
                return "flag{alpha} and flag{beta}\n"

        ex = RecEx()
        llm = ScriptLLM([
            {"tool_calls": [_tc("c1", "shell", command="echo hi")]},
            {"tool_calls": [_tc("c2", "report_flag", flag="flag{alpha}")]},
            {"tool_calls": [_tc("c3", "report_flag", flag="flag{beta}")]},
        ])
        solver = Solver(llm, ex, "d1")
        ch = Challenge(unique_code="d1", flag_count=2, total_score=100)
        report = solver.solve(ch, ["10.0.0.5"], "", time.time() + 30, 12)
        # 工具计数全口径（含 report_flag）
        self.assertEqual(report["tools_used"].get("shell"), 1)
        self.assertEqual(report["tools_used"].get("report_flag"), 2)
        # 失败提交：flag{beta} 被平台判错（error=None、correct=False）
        self.assertEqual(report["fail_submits"], 1)
        self.assertIn("flag{alpha}", report["flags_accepted"])
        self.assertFalse(report["hint_used"])
        import shutil
        shutil.rmtree(work, ignore_errors=True)

    def test_evidence_gate_counts_as_fail_submit(self):
        work = tempfile.mkdtemp(prefix="tsec-a82g-")
        state = os.path.join(work, ".state")
        os.makedirs(state, exist_ok=True)

        class RecEx:
            def __init__(self):
                self.workdir = work
                self.on_report_flag = None
                self.on_finding = None

            def shell(self, command, timeout=60, background=False,
                      session=""):
                return "flag{seen}\n"

        ex = RecEx()
        llm = ScriptLLM([
            {"tool_calls": [_tc("c1", "shell", command="echo hi")]},
            # 证据门槛：flag{guessed} 从没在工具输出出现过 -> 不提交、计失败
            {"tool_calls": [_tc("c2", "report_flag", flag="flag{guessed}")]},
        ])
        solver = Solver(llm, ex, "d2")
        ch = Challenge(unique_code="d2", flag_count=1, total_score=100)
        report = solver.solve(ch, ["10.0.0.5"], "", time.time() + 30, 12)
        self.assertEqual(report["fail_submits"], 1)
        self.assertEqual(report["flags_accepted"], [])
        import shutil
        shutil.rmtree(work, ignore_errors=True)

    def test_early_summary_aggregates_tool_counts(self):
        drv = Driver(_cfg(), llm=object())
        drv.results["c1"] = {"code": "c1", "tools_used": {"shell": 3,
                                                          "http": 1}}
        drv.results["c2"] = {"code": "c2", "tools_used": {"shell": 2}}
        drv.results["c3"] = {"code": "c3"}          # 无 tools_used 不炸
        s = drv._early_summary("test")
        self.assertEqual(s["tool_calls_by_tool"], {"shell": 5, "http": 1})
        self.assertEqual(s["tool_calls_total"], 6)
        drv.executor.shutdown_background()


# ------------------------------------------------------------- config
class Config82Test(unittest.TestCase):
    def test_sprint_min_clamped_by_validate(self):
        c = Config(sprint_min=-5, total_minutes=30)
        c.validate()
        self.assertEqual(c.sprint_min, 0)
        c2 = Config(sprint_min=999, total_minutes=30)
        c2.validate()
        self.assertEqual(c2.sprint_min, 30)

    def test_env_parsing(self):
        env = {"AGENT_SPRINT_MIN": "25", "AGENT_ESCALATE_ON_MULTI": "0",
               "BENCHMARK_BASE_URL": "http://x", "BENCHMARK_TOKEN": "t",
               "AGENT_API_KEY": "k", "AGENT_MODELS": "m"}
        with mock.patch.dict(os.environ, env, clear=False):
            c = Config.from_env()
        self.assertEqual(c.sprint_min, 25)
        self.assertFalse(c.escalate_on_multi)

    def test_defaults(self):
        c = Config()
        self.assertEqual(c.sprint_min, 15)
        self.assertTrue(c.escalate_on_multi)


if __name__ == "__main__":
    unittest.main()