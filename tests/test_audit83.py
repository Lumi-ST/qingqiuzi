"""第八十三轮用户审计的回归网——每条「退回旧写法必须 FAIL」。

  * 单题 deadline 被全局 deadline 夹住（收尾窗口 15min 时 partial 不许
    拿 30min 预算跑过平台 Kill 点）；
  * _second_pass_available 在 sprint 窗口 + 有可打 partial 时豁免
    <20min 门槛（最后 10~19min 不再白扔）；
  * sprint 空转修复：partial 已被弹出队列时从 results 重建（清
    _attempted 再给一轮），不空转；
  * _http_raw：cookie jar 按 session 键控、POST/headers、http_verify
    口径——lfi_probe/web_forms/ssrf_meta 不再裸奔；
  * lfi_probe POST 档、web_forms files= 模板 + 绕过清单；
  * sqli_probe（报错/布尔/时间）、proto_sweep（banner + 探词表）；
  * 自动触发层：爬子页、ssrf 类参数走 ssrf_meta、总预算封顶；
  * solver 内钩子：模型 GET 带参/含表单 URL -> 探针自动回灌（每 URL 一次）；
  * 自报诊断再加两格：recon_ms / auto_ran / stop_reason + summary 聚合。
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import socket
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

from agent import Solver                            # noqa: E402
from bench_client import Challenge                  # noqa: E402
from config import Config                           # noqa: E402
from driver import CLEANUP_RESERVE_S, Driver        # noqa: E402
from tools import ToolExecutor                      # noqa: E402


def _cfg(**kw) -> Config:
    kw.setdefault("workdir", tempfile.mkdtemp(prefix="tsec-a83-"))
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


class _EmptyFC:
    def list_challenges(self):
        return []


# ---------------------------------------------------------------- 靶服务
class _WebHandler(BaseHTTPRequestHandler):
    """多形状靶服务：cookie 墙 / POST 读取 / SQL 语义 / 表单上传页。"""

    def log_message(self, *args):
        pass

    def _send(self, body: str, ctype: str = "text/html; charset=utf-8",
              cookie: str = "") -> None:
        b = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        sp = urllib.parse.urlsplit(self.path)
        qs = dict(urllib.parse.parse_qsl(sp.query, keep_blank_values=True))
        p = sp.path.rstrip("/") or "/"
        if p == "/cookiegate":
            # 只有带 sess cookie 才给旗（验证 _http_raw 的会话口径）
            ck = self.headers.get("Cookie", "")
            if "sess=abc" in ck:
                self._send("flag{cookie_wall}", "text/plain")
            else:
                self._send("login first", "text/plain")
        elif p == "/setcookie":
            self._send("ok", "text/plain", cookie="sess=abc; Path=/")
        elif p == "/sqli":
            v = qs.get("id", "")
            if "'" in v:
                self._send("You have an error in your SQL syntax near '''",
                           "text/plain")
            elif v.endswith("AND 1=1"):
                self._send("OK " + "item " * 30, "text/plain")
            elif v.endswith("AND 1=2"):
                self._send("EMPTY", "text/plain")
            elif "SLEEP(3)" in v.upper():
                time.sleep(3)
                self._send("slow ok", "text/plain")
            else:
                self._send("OK " + "item " * 30, "text/plain")
        elif p == "/fetch":
            self._send("fetched:" + qs.get("url", "") + " " + "w" * 40,
                       "text/plain")
        elif p == "/upload":
            self._send('<html><form method="post" action="/upload.php">'
                       '<input type="hidden" name="csrf" value="z9">'
                       '<input type="file" name="f">'
                       "</form></html>")
        elif p == "/postonly":
            # GET 永远 baseline——只有 POST body 里的 page 才读文件
            self._send("index baseline " + "x" * 60, "text/plain")
        elif p == "/home":
            self._send('<html><a href="/sub?lang=en">sub</a>'
                       '<a href="/upload">up</a></html>')
        elif p == "/sub":
            v = qs.get("lang", "")
            if v == "../etc/passwd":
                self._send("root:x:0:0:root:/root:/bin/bash\n", "text/plain")
            else:
                self._send("sub baseline " + "y" * 60, "text/plain")
        else:
            self._send("plain " + "z" * 60, "text/plain")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("utf-8", "replace") if n else ""
        sp = urllib.parse.urlsplit(self.path)
        if sp.path.rstrip("/") == "/postonly":
            form = urllib.parse.parse_qs(raw)
            v = (form.get("page") or [""])[0]
            if v == "../etc/passwd":
                self._send("root:x:0:0:root:/root:/bin/bash\n", "text/plain")
            else:
                self._send("post baseline " + "x" * 60, "text/plain")
        else:
            self._send("echo:" + raw, "text/plain")


class _Site:
    def __init__(self):
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), _WebHandler)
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


class _ProtoSrv:
    """只应答 HELP/LIST 的自定义 TCP 服务（proto_sweep 靶子）。"""

    def __init__(self):
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(4)
        self.port = self.srv.getsockname()[1]
        self.stop = False

        def _loop():
            self.srv.settimeout(0.5)
            while not self.stop:
                try:
                    conn, _ = self.srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    conn.sendall(b"PROTO 1.0 ready\r\n")
                    conn.settimeout(1.0)
                    buf = b""
                    while True:
                        try:
                            chunk = conn.recv(4096)
                        except socket.timeout:
                            continue
                        except OSError:
                            break
                        if not chunk:
                            break
                        buf += chunk
                        while b"\n" in buf:
                            line, buf = buf.split(b"\n", 1)
                            w = line.strip().decode("utf-8", "replace")
                            if w == "HELP":
                                conn.sendall(b"HELP: cmds LIST GET PUT\r\n")
                            elif w == "LIST":
                                conn.sendall(b"LIST: a b c\r\n")
                            else:
                                conn.sendall(b"ERR\r\n")
                finally:
                    try:
                        conn.close()
                    except OSError:
                        pass

        self.th = threading.Thread(target=_loop, daemon=True)
        self.th.start()

    def close(self):
        self.stop = True
        self.th.join(timeout=2)
        try:
            self.srv.close()
        except OSError:
            pass


# ------------------------------------------------- ① deadline 夹逼 + 停机原因
class DeadlineClampTest(unittest.TestCase):
    def test_challenge_deadline_clamped_by_global(self):
        drv = Driver(_cfg(), llm=object())
        # 全局只剩 10min：单题拿 30min 预算也不许超过 deadline_ts - 120
        drv.deadline_ts = time.time() + CLEANUP_RESERVE_S + 600
        d = drv._challenge_deadline(1800)
        self.assertLessEqual(d, time.time() + 601)
        # 全局宽裕：预算照旧
        drv.deadline_ts = time.time() + CLEANUP_RESERVE_S + 7200
        d2 = drv._challenge_deadline(1200)
        self.assertGreater(d2, time.time() + 1100)
        drv.executor.shutdown_background()

    def test_stop_reason_mapping(self):
        f = Driver._stop_reason_for
        self.assertEqual(f({"status": "solved"}), "solved")
        self.assertEqual(f({"status": "timeout"}), "timeout")
        self.assertEqual(f({"status": "solver_crash"}), "solver_crash")
        self.assertEqual(f({"status": "start_failed"}), "start_failed")
        self.assertEqual(f({"status": "partial", "flags": ["f"]}), "partial")
        self.assertEqual(f({"status": "partial", "stopped_early": True}),
                         "no_info")
        self.assertEqual(f({"status": "partial"}), "stall")


# ------------------------------------------------- ② sprint 豁免 + 队列重建
class SprintFixTest(unittest.TestCase):
    def test_second_pass_available_in_sprint_with_partials(self):
        drv = Driver(_cfg(sprint_min=15), llm=object())
        ch = Challenge(unique_code="p1", flag_count=4,
                       correct_flag_count=2, total_score=100)
        drv.client = _EmptyFC()
        drv.deadline_ts = time.time() + CLEANUP_RESERVE_S + 600   # 10min 剩
        drv.results["p1"] = {"code": "p1", "flags": ["flag{a}"],
                             "status": "partial"}
        drv._active_chs["p1"] = ch
        # <20min 门槛本来直接 False；sprint 窗口 + 有 partial -> True
        self.assertTrue(drv._second_pass_available())
        # 把 partial 抽走 -> 回到 False
        drv.results["p1"] = {"code": "p1", "flags": [], "status": "partial"}
        self.assertFalse(drv._second_pass_available())
        drv.executor.shutdown_background()

    def test_sprint_partials_filters(self):
        drv = Driver(_cfg(), llm=object())
        ch_p = Challenge(unique_code="p", flag_count=4,
                         correct_flag_count=1, total_score=100)
        ch_s = Challenge(unique_code="s", flag_count=1,
                         correct_flag_count=1, total_score=100)
        ch_z = Challenge(unique_code="z", flag_count=2, total_score=100)
        ch_c = Challenge(unique_code="c", flag_count=4,
                         correct_flag_count=1, total_score=100)
        drv._active_chs.update({"p": ch_p, "s": ch_s, "z": ch_z, "c": ch_c})
        drv.results.update({
            "p": {"code": "p", "flags": ["f1"], "status": "partial"},
            "s": {"code": "s", "flags": ["f2"], "status": "solved"},
            "z": {"code": "z", "flags": [], "status": "partial"},
            "c": {"code": "c", "flags": ["f3"], "status": "partial"},
        })
        drv._attempts["c"] = drv._attempt_cap("c")      # 封顶的不再给
        codes = [c.unique_code for c in drv._sprint_partials()]
        self.assertEqual(codes, ["p"])
        drv.executor.shutdown_background()

    def test_worker_rebuilds_sprint_queue_from_results(self):
        drv = Driver(_cfg(sprint_min=15), llm=object())
        drv.client = _EmptyFC()
        drv.deadline_ts = time.time() + CLEANUP_RESERVE_S + 0.8
        z = Challenge(unique_code="z1", flag_count=1, total_score=900)
        p1 = Challenge(unique_code="p1", flag_count=4,
                       correct_flag_count=3, total_score=100)
        drv._queue = [z]                       # 队列里只有零旗题
        drv._active_chs["p1"] = p1
        drv.results["p1"] = {"code": "p1", "flags": ["flag{a}"],
                             "status": "partial"}
        drv._attempted = {"p1"}                # 本趟已试过——重建必须清掉
        calls: list = []

        def fake_solve(ch, remaining_count=1):
            calls.append(ch.unique_code)
            return {"code": ch.unique_code, "flags": ["flag{x}"],
                    "status": "partial", "steps": 1, "tools_used": {},
                    "fail_submits": 0, "hint_used": False,
                    "recon_ms": 123, "auto_ran": ["lfi_probe:page"],
                    "stop_reason": "partial"}

        drv._solve_challenge = fake_solve
        buf = io.StringIO()
        with mock.patch("time.sleep"), contextlib.redirect_stdout(buf):
            drv._worker()
        # 旧写法：队列无 partial -> 空转到时间耗尽，calls == []
        self.assertEqual(calls, ["p1"])
        out = buf.getvalue()
        self.assertIn("stop_reason=partial", out)
        self.assertIn("recon_ms=123", out)
        self.assertIn("auto_ran=lfi_probe:page", out)
        drv.executor.shutdown_background()


# ------------------------------------------------- ③ _http_raw 会话/POST
class HttpRawTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.site = _Site()

    @classmethod
    def tearDownClass(cls):
        cls.site.close()

    def test_cookie_jar_per_session(self):
        work = tempfile.mkdtemp(prefix="tsec-a83h-")
        st = os.path.join(work, ".state")
        os.makedirs(st, exist_ok=True)
        ex = ToolExecutor(work, st)
        base = self.site.base
        # 没登录：login first；GET /setcookie 后同 session 再看：flag
        st1, _h1, b1 = ex._http_raw(base + "/cookiegate", 5)
        self.assertEqual(st1, 200)
        self.assertIn("login first", b1)
        ex._http_raw(base + "/setcookie", 5, session="s1")
        _st2, _h2, b2 = ex._http_raw(base + "/cookiegate", 5, session="s1")
        self.assertIn("flag{cookie_wall}", b2)
        # 另一个 session（无登录态）不串味
        _st3, _h3, b3 = ex._http_raw(base + "/cookiegate", 5, session="s2")
        self.assertIn("login first", b3)
        ex.shutdown_background()

    def test_post_and_headers(self):
        work = tempfile.mkdtemp(prefix="tsec-a83p-")
        st = os.path.join(work, ".state")
        os.makedirs(st, exist_ok=True)
        ex = ToolExecutor(work, st)
        stt, _h, body = ex._http_raw(self.site.base + "/anything", 5,
                                     method="POST", data=b"x=1&y=2",
                                     headers={"X-Qzz": "yes"})
        self.assertEqual(stt, 200)
        self.assertIn("echo:x=1&y=2", body)
        ex.shutdown_background()


# ------------------------------------------------- ④ lfi POST / forms / sqli / proto
class ToolExtensionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.site = _Site()
        cls.proto = _ProtoSrv()

    @classmethod
    def tearDownClass(cls):
        cls.site.close()
        cls.proto.close()

    def _ex(self):
        work = tempfile.mkdtemp(prefix="tsec-a83t-")
        st = os.path.join(work, ".state")
        os.makedirs(st, exist_ok=True)
        return ToolExecutor(work, st)

    def test_lfi_probe_post_fallback(self):
        ex = self._ex()
        out = ex.lfi_probe(self.site.base + "/postonly", param="page",
                           timeout=6)
        # GET 档全空 -> POST 档 ../etc/passwd 命中
        self.assertIn("POST page=", out)
        self.assertIn("passwd shape", out)
        ex.shutdown_background()

    def test_web_forms_file_template(self):
        ex = self._ex()
        out = ex.web_forms(self.site.base + "/upload", timeout=6)
        self.assertIn('files={"f": ["f.phtml"', out)
        self.assertIn("upload-bypass checklist", out)
        self.assertIn('.user.ini', out)
        self.assertIn('"csrf": "z9"', out)      # 隐藏域进 multipart
        ex.shutdown_background()

    def test_sqli_probe_hits(self):
        ex = self._ex()
        out = ex.sqli_probe(self.site.base + "/sqli?id=1", timeout=8)
        self.assertIn("ERROR-BASED", out)       # 引号报错
        self.assertIn("BOOLEAN-BASED", out)     # AND 1=1 vs 1=2
        ex.shutdown_background()

    def test_proto_sweep_answers(self):
        ex = self._ex()
        out = ex.proto_sweep("127.0.0.1", self.proto.port, timeout=6)
        self.assertIn("banner: PROTO 1.0 ready", out)
        self.assertIn("HELP", out)
        self.assertIn("summary:", out)
        ex.shutdown_background()

    def test_proto_sweep_connect_fail(self):
        ex = self._ex()
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        dead_port = s.getsockname()[1]
        s.close()
        out = ex.proto_sweep("127.0.0.1", dead_port, timeout=2)
        self.assertIn("connect failed", out)
        ex.shutdown_background()


# ------------------------------------------------- ⑤ 自动触发层（爬子页/ssrf/预算）
class AutoProbe83Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.site = _Site()

    @classmethod
    def tearDownClass(cls):
        cls.site.close()

    def test_subpages_are_crawled(self):
        drv = Driver(_cfg(), llm=object())
        parts: list = []
        ran = drv._auto_web_probes([self.site.base + "/home"], parts)
        # /home 只有子链接——旧写法只打 base 首页，子页的 ?lang= 与表单
        # 全漏；新写法爬到 /sub?lang=（lfi）与 /upload（form）
        self.assertIn("lfi_probe:lang", ran)
        self.assertIn("web_forms", ran)
        text = "\n".join(parts)
        self.assertIn("lfi_probe (auto-run, ?lang=)", text)
        self.assertIn("passwd shape", text)
        drv.executor.shutdown_background()

    def test_ssrf_params_go_ssrf_not_lfi(self):
        drv = Driver(_cfg(), llm=object())
        parts: list = []
        # /fetch?url= 是 SSRF 类参数——不该被当路径参数打 lfi_probe
        ran = drv._auto_web_probes([self.site.base + "/fetch?url=http://x"],
                                   parts)
        self.assertIn("ssrf_meta:url", ran)
        self.assertNotIn("lfi_probe:url", ran)
        drv.executor.shutdown_background()

    def test_total_budget_caps_the_block(self):
        drv = Driver(_cfg(auto_probe_budget_s=5), llm=object())
        drv.cfg.auto_probe_budget_s = 5
        parts: list = []
        t0 = time.time()
        drv._auto_web_probes([self.site.base + "/home"], parts, budget_s=2)
        # budget_s=2：墙钟封顶（爬页 + 探针全算在内，最多超一个探针的零头）
        self.assertLess(time.time() - t0, 12)
        drv.executor.shutdown_background()


# ------------------------------------------------- ⑥ solver 内钩子
class SolverHookTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.site = _Site()

    @classmethod
    def tearDownClass(cls):
        cls.site.close()

    def test_hook_fires_once_per_url(self):
        work = tempfile.mkdtemp(prefix="tsec-a83k-")
        st = os.path.join(work, ".state")
        os.makedirs(st, exist_ok=True)
        ex = ToolExecutor(work, st)
        solver = Solver(object(), ex, "h1")
        # ① 带白名单参数的 URL -> lfi_probe 自动回灌
        url = self.site.base + "/sub?lang=en"
        out1 = solver._auto_probe_hook(url, "h1", "<html>plain</html>")
        self.assertIn("[auto:", out1)
        self.assertIn("lfi_probe", out1)
        # 同一 URL 第二次：不再回灌（每 URL 一次）
        out2 = solver._auto_probe_hook(url, "h1", "<html>plain</html>")
        self.assertEqual(out2, "")
        # ② 响应含 <form> -> web_forms 自动回灌（页面本身带表单）
        url_form = self.site.base + "/upload"
        out3 = solver._auto_probe_hook(url_form, "h1",
                                       "<html><form></form></html>")
        self.assertIn("[auto:web_forms", out3)
        ex.shutdown_background()

    def test_hook_skips_plain_urls(self):
        work = tempfile.mkdtemp(prefix="tsec-a83s-")
        st = os.path.join(work, ".state")
        os.makedirs(st, exist_ok=True)
        ex = ToolExecutor(work, st)
        solver = Solver(object(), ex, "h2")
        out = solver._auto_probe_hook(self.site.base + "/plain", "h2",
                                      "<html>no params here</html>")
        self.assertEqual(out, "")
        ex.shutdown_background()


# ------------------------------------------------- ⑦ 诊断聚合
class Diagnostics83Test(unittest.TestCase):
    def test_early_summary_new_fields(self):
        drv = Driver(_cfg(), llm=object())
        drv.results["c1"] = {"code": "c1", "stop_reason": "partial",
                             "auto_ran": ["lfi_probe:page"], "recon_ms": 300}
        drv.results["c2"] = {"code": "c2", "stop_reason": "solved",
                             "auto_ran": [], "recon_ms": 100}
        s = drv._early_summary("test")
        self.assertEqual(s["stop_reasons"], {"partial": 1, "solved": 1})
        self.assertEqual(s["auto_probe_runs"], 1)
        self.assertEqual(s["recon_ms_avg"], 200)
        drv.executor.shutdown_background()


if __name__ == "__main__":
    unittest.main()
