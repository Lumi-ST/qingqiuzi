"""第八十一轮用户审计的回归网——每条「退回旧写法必须 FAIL」。

  * lfi_probe：本地穿越语义服务吃旗（passwd 形状 / flag / php://filter
    base64 解码三路证据都要出）；
  * web_forms：表单页解析（method/action/hidden CSRF/提交模板）；
  * bin_triage：本地文件与 URL 下载两条路，缺工具逐层降级不炸；
  * ssrf_meta：META-HIT 服务——?url= 换元数据地址后回旗；
  * cve_db：gradio/mlflow/langflow/ray/streamlit 五条新指纹 + templates:
    字段的模板直达输出；
  * 预算/角色：flag_count>=3 的首轮多旗档（15~20min）与 chain-deepen
    多旗开局入选；cockpit 多旗全路线升级由 test_cockpit 家族兜底。
"""
from __future__ import annotations

import base64
import os
import shutil
import sys
import tempfile
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from agent import TOOL_SCHEMAS, Solver          # noqa: E402
from bench_client import Challenge              # noqa: E402
from config import Config                       # noqa: E402
from driver import Driver, _select_roles        # noqa: E402
from steps import TOOL_PLAIN                    # noqa: E402
from tools import ToolExecutor                  # noqa: E402

NEW_TOOLS = ("lfi_probe", "web_forms", "bin_triage", "ssrf_meta")

FAKE_ELF = (b"\x7fELF\x02\x01\x01\x00" + bytes(56)
            + b"secret_flag=flag{bin_triage}\npassword=hunter2\n")

FORMS_HTML = """<html><body>
<form method="post" action="/upload.php" enctype="multipart/form-data">
  <input type="hidden" name="csrf" value="abc123">
  <input type="text" name="user" value="admin">
  <input type="file" name="uploadfile">
  <select name="mode"><option value="a">Mode A</option></select>
  <textarea name="note">hi there</textarea>
  <input type="submit" name="submit" value="Go">
</form>
<form method="get" action="/search"><input type="text" name="q"></form>
</body></html>"""


class _Handler(BaseHTTPRequestHandler):
    """本地语义靶：/lfi 穿越、/forms 表单、/binfile 二进制、/fetch SSRF。"""

    def log_message(self, *args):
        pass

    def _send(self, code: int, body) -> None:
        b = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        sp = urllib.parse.urlsplit(self.path)
        qs = urllib.parse.parse_qs(sp.query)
        if sp.path == "/lfi":
            v = (qs.get("page") or [""])[0]
            uv = urllib.parse.unquote(v)
            if "php://filter" in v:
                dec = base64.b64encode(
                    b"<?php // secret\n$flag = 'flag{lfi_filter}';\n?>")
                self._send(200, dec.decode())
            elif uv == "../etc/passwd":
                # 只认深度 1 的明文穿越——深层变体全回 baseline，逼着
                # lfi_probe 把编码变体/绝对路径/filter 三路都走完。
                self._send(200, "root:x:0:0:root:/root:/bin/bash\n"
                                "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n")
            elif uv.endswith("flag.txt"):
                self._send(200, "flag{lfi_flag}\n")
            else:
                self._send(200, "index baseline " + "x" * 60)
        elif sp.path == "/forms":
            self._send(200, FORMS_HTML)
        elif sp.path == "/binfile":
            self._send(200, FAKE_ELF)
        elif sp.path == "/fetch":
            u = (qs.get("url") or [""])[0]
            if "169.254.169.254" in u:
                self._send(200, "instance-id/i-abc123\nflag{ssrf_meta}\n")
            else:
                self._send(200, "fetched: " + u)
        else:
            self._send(404, "nope")


class _Site:
    def __init__(self):
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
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


def _cfg(**kw) -> Config:
    kw.setdefault("workdir", tempfile.mkdtemp(prefix="tsec-a81-"))
    kw.setdefault("state_dir", os.path.join(kw["workdir"], ".state"))
    os.makedirs(kw["state_dir"], exist_ok=True)
    kw.setdefault("base_url", "http://127.0.0.1:1")
    kw.setdefault("token", "t")
    kw.setdefault("api_key", "k")
    kw.setdefault("llm_preflight", False)
    return Config(**kw)


class ToolCoverage81(unittest.TestCase):
    def test_new_tools_registered_on_both_sides(self):
        declared = {t["function"]["name"] for t in TOOL_SCHEMAS}
        for name in NEW_TOOLS:
            self.assertIn(name, declared, f"{name} 不在 TOOL_SCHEMAS")
            self.assertIn(name, TOOL_PLAIN, f"{name} 缺白话解")
        # report_flag 仍是最后一条（交付语义钉）
        self.assertEqual(TOOL_SCHEMAS[-1]["function"]["name"], "report_flag")


class LfiProbeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.site = _Site()
        cls.work = tempfile.mkdtemp(prefix="tsec-a81-lfi-")
        cls.ex = ToolExecutor(cls.work, os.path.join(cls.work, ".state"))

    @classmethod
    def tearDownClass(cls):
        cls.site.close()
        cls.ex.shutdown_background()

    def test_traversal_reads_passwd_flag_and_filter(self):
        out = self.ex.lfi_probe(self.site.base + "/lfi", param="page",
                                timeout=3)
        self.assertIn("HIT", out)
        self.assertIn("passwd shape", out)          # ../etc/passwd 一路
        self.assertIn("flag{lfi_flag}", out)        # /flag.txt 一路
        self.assertIn("flag{lfi_filter}", out)      # php://filter base64 一路

    def test_no_hit_says_so_with_next_steps(self):
        # 同一服务但参数名换成不存在的键：没有 query 键可换时按路径追加，
        # 全不中 -> 人话收尾 + 下一步建议，不许空着。
        out = self.ex.lfi_probe(self.site.base + "/lfi", param="nosuch",
                                timeout=3)
        self.assertIn("no hit", out)
        self.assertIn("web_forms", out)


class WebFormsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.site = _Site()
        cls.work = tempfile.mkdtemp(prefix="tsec-a81-forms-")
        cls.ex = ToolExecutor(cls.work, os.path.join(cls.work, ".state"))

    @classmethod
    def tearDownClass(cls):
        cls.site.close()
        cls.ex.shutdown_background()

    def test_form_fields_csrf_and_fire_templates(self):
        out = self.ex.web_forms(self.site.base + "/forms", timeout=5)
        self.assertIn("form #1", out)
        self.assertIn("method=POST", out)
        self.assertIn("upload.php", out)
        self.assertIn("csrf", out)
        self.assertIn("abc123", out)
        self.assertIn("fire: http method=POST", out)
        self.assertIn("form #2", out)
        self.assertIn("method=GET", out)

    def test_formless_page_points_somewhere(self):
        out = self.ex.web_forms(self.site.base + "/lfi", timeout=5)
        self.assertIn("no <form>", out)


class BinTriageTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.site = _Site()
        cls.work = tempfile.mkdtemp(prefix="tsec-a81-bin-")
        cls.ex = ToolExecutor(cls.work, os.path.join(cls.work, ".state"))
        cls.path = os.path.join(cls.work, "fake.elf")
        with open(cls.path, "wb") as fh:
            fh.write(FAKE_ELF)

    @classmethod
    def tearDownClass(cls):
        cls.site.close()
        cls.ex.shutdown_background()

    def test_local_file_magic_and_degradation(self):
        out = self.ex.bin_triage(self.path, timeout=15)
        self.assertIn("ELF", out)                   # 魔术字节嗅探（零依赖）
        self.assertIn("bin_triage", out)
        # 本地 Windows 盒子上 file/nm/strings 多半没有——每层都要说人话，
        # 不许抛也不许装死。
        self.assertTrue("not installed" in out or "file:" in out)

    def test_url_download_path(self):
        out = self.ex.bin_triage(self.site.base + "/binfile", timeout=20)
        self.assertIn("ELF", out)
        self.assertIn("bintriage_", out)            # 下载落盘进 workdir

    def test_missing_target_says_so(self):
        out = self.ex.bin_triage(os.path.join(self.work, "nope.bin"))
        self.assertIn("not a file", out)


class SsrfMetaTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.site = _Site()
        cls.work = tempfile.mkdtemp(prefix="tsec-a81-ssrf-")
        cls.ex = ToolExecutor(cls.work, os.path.join(cls.work, ".state"))

    @classmethod
    def tearDownClass(cls):
        cls.site.close()
        cls.ex.shutdown_background()

    def test_param_swap_hits_metadata(self):
        out = self.ex.ssrf_meta(self.site.base + "/fetch?url=http://example.com",
                                timeout=2)
        self.assertIn("VIA ?url=", out)
        self.assertIn("flag{ssrf_meta}", out)
        self.assertIn("instance-id", out)

    def test_explicit_param_and_no_hit_message(self):
        out = self.ex.ssrf_meta(self.site.base + "/fetch", param="url",
                                timeout=2)
        # 显式 param：键不存在会被追加；/fetch 对非元数据地址回 "fetched:"，
        # 与 baseline 相同 -> 不算命中，收尾要说人话。
        self.assertTrue("VIA ?url=" in out or "no metadata hit" in out)


class CveDb81Test(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.mkdtemp(prefix="tsec-a81-cve-")
        self.ex = ToolExecutor(self.work, os.path.join(self.work, ".state"))
        self._tpl_env = os.environ.get("AGENT_TEMPLATES_DIR")

    def tearDown(self):
        if self._tpl_env is None:
            os.environ.pop("AGENT_TEMPLATES_DIR", None)
        else:
            os.environ["AGENT_TEMPLATES_DIR"] = self._tpl_env
        self.ex.shutdown_background()

    def test_gradio_fingerprint_and_payload(self):
        out = self.ex.cve_match(
            "HTTP/1.1 200 OK\nServer: gradio\nbody: __gradio_mode__ true")
        self.assertIn("GRADIO-COMPONENT-LFI", out)
        self.assertIn("component_server", out)
        self.assertIn("payload:", out)

    def test_mlflow_langflow_ray_streamlit_fingerprints(self):
        self.assertIn("MLFLOW-UNAUTH",
                      self.ex.cve_match("tracking server /ajax-api mlflow"))
        self.assertIn("CVE-2025-3248",
                      self.ex.cve_match("langflow flow editor"))
        self.assertIn("RAY-DASHBOARD-UNAUTH",
                      self.ex.cve_match("Ray Dashboard :8265"))
        self.assertIn("STREAMLIT-DETECT",
                      self.ex.cve_match("streamlit app _stcore"))

    def test_templates_field_reaches_output(self):
        tpl_dir = tempfile.mkdtemp(prefix="tsec-a81-tpl-")
        sub = os.path.join(tpl_dir, "http", "vulnerabilities", "gradio")
        os.makedirs(sub, exist_ok=True)
        with open(os.path.join(sub, "gradio-lfi.yaml"), "w",
                  encoding="utf-8") as fh:
            fh.write("id: gradio-component-server-lfi\n")
        os.environ["AGENT_TEMPLATES_DIR"] = tpl_dir
        out = self.ex.cve_match("__gradio_mode__ gradio")
        self.assertIn("template: http/vulnerabilities/gradio/gradio-lfi.yaml",
                      out)


class BudgetAndRoles81(unittest.TestCase):
    def test_multi_flag_first_pass_tier(self):
        drv = Driver(_cfg(), llm=object())
        b_multi = drv._per_challenge_budget(10, first_pass=True, flag_count=4)
        b_single = drv._per_challenge_budget(10, first_pass=True, flag_count=1)
        # 多旗档 15~20min（share 充足时顶到上限），单旗仍是 5~10min 档。
        self.assertGreaterEqual(b_multi, 15 * 60)
        self.assertLessEqual(b_multi, 20 * 60)
        self.assertLessEqual(b_single, 10 * 60)
        self.assertGreater(b_multi, b_single)

    def test_config_defaults_and_clamp(self):
        c = Config(workdir=tempfile.mkdtemp(prefix="tsec-a81-cfg-"),
                   state_dir=tempfile.mkdtemp(prefix="tsec-a81-cfg2-"),
                   base_url="http://127.0.0.1:1", token="t", api_key="k",
                   llm_preflight=False,
                   first_pass_multi_min=0, first_pass_multi_max=0)
        c.validate()          # clamp 在 validate() 里（与 first_pass 同口径）
        self.assertGreaterEqual(c.first_pass_multi_min, 1)
        self.assertGreaterEqual(c.first_pass_multi_max, c.first_pass_multi_min)
        c2 = Config(workdir=tempfile.mkdtemp(prefix="tsec-a81-cfg3-"),
                    state_dir=tempfile.mkdtemp(prefix="tsec-a81-cfg4-"),
                    base_url="http://127.0.0.1:1", token="t", api_key="k",
                    llm_preflight=False)
        self.assertEqual(c2.first_pass_multi_min, 15)
        self.assertEqual(c2.first_pass_multi_max, 20)

    def test_chain_deepen_multi_flag_opening(self):
        ch = Challenge(unique_code="b-01", flag_count=4,
                       description="opaque multi flag challenge")
        roles = _select_roles(ch, [], "", "", [], 3)
        cats = [r["category"] for r in roles]
        self.assertIn("chain-deepen", cats)     # 4 面旗开局，链式专家首趟入选
        ch1 = Challenge(unique_code="x-01", flag_count=1,
                        description="opaque single flag challenge")
        cats1 = [r["category"] for r in _select_roles(ch1, [], "", "", [], 3)]
        self.assertNotIn("chain-deepen", cats1)  # 单旗无信号：维持旧口径


class Dispatch81Test(unittest.TestCase):
    def test_lfi_probe_dispatches_through_solver(self):
        site = _Site()
        work = tempfile.mkdtemp(prefix="tsec-a81-disp-")
        ex = ToolExecutor(work, os.path.join(work, ".state"))
        try:
            s = Solver(object(), ex, "c1")
            out = s._dispatch("lfi_probe",
                              {"url": site.base + "/lfi", "param": "page"},
                              Challenge(unique_code="c1", flag_count=1))
            self.assertIn("lfi_probe", out)
            self.assertIn("HIT", out)
        finally:
            site.close()
            ex.shutdown_background()


if __name__ == "__main__":
    unittest.main()