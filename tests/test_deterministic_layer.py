"""确定性攻击面层：crypto 解密管线 + CVE 指纹直达层。

离线可跑：无网络、无 LLM、无 bash 依赖（纯函数 + kb 文件 + 迷你 YAML 读取器）。
"""
from __future__ import annotations

import base64
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

import crypto  # noqa: E402
from tools import ToolExecutor, _mini_yaml_cves  # noqa: E402


def _plains(cands) -> list:
    return [c["plaintext"] for c in cands]


class TestCryptoPipeline(unittest.TestCase):
    def test_base64(self):
        blob = base64.b64encode(b"flag{b64win}")
        cands = crypto.probe(blob)
        self.assertIn("flag{b64win}", _plains(cands))

    def test_hex_via_tool(self):
        work = tempfile.mkdtemp(prefix="tsec-det-")
        ex = ToolExecutor(work, os.path.join(work, "state"))
        try:
            out = ex.crypto_probe(b"flag{hexwin}".hex())
            self.assertIn("flag{hexwin}", out)
        finally:
            ex.shutdown_background()

    def test_xor1_brute(self):
        blob = bytes(b ^ 0x41 for b in b"flag{xor1win}")
        cands = crypto.probe(blob)
        self.assertTrue(any(c["plaintext"] == "flag{xor1win}" for c in cands))

    def test_xor_crib_repeating_key(self):
        """重复密钥 XOR：crib "flag{" 恢复 keystream，密钥长 3。"""
        key = b"KEY"
        pt = b"flag{cribkeystream}"
        blob = bytes(pt[i] ^ key[i % 3] for i in range(len(pt)))
        cands = crypto.probe(blob)
        self.assertTrue(any(c["plaintext"] == "flag{cribkeystream}"
                            for c in cands))

    def test_custom_crib(self):
        key = b"abc"
        pt = b"THE{customcrib}"
        blob = bytes(pt[i] ^ key[i % 3] for i in range(len(pt)))
        cands = crypto.probe(blob, crib=b"THE{")
        self.assertTrue(any(c["plaintext"] == "THE{customcrib}"
                            for c in cands))

    def test_rc4(self):
        pt = b"flag{rc4win}"
        blob = crypto.rc4(pt, b"secret")
        cands = crypto.probe(blob, keys=["secret"])
        self.assertTrue(any(c["plaintext"] == "flag{rc4win}" for c in cands))
        # 错误密钥解不出同一明文
        cands2 = crypto.probe(blob, keys=["wrong"])
        self.assertNotIn("flag{rc4win}", _plains(cands2))

    def test_rc4_symmetric_replay(self):
        data = b"the quick brown fox"
        self.assertEqual(crypto.rc4(crypto.rc4(data, b"k"), b"k"), data)

    def test_combo_enc_then_xor(self):
        inner = bytes(b ^ 0x5A for b in b"flag{combo}")
        blob = base64.b64encode(inner)
        cands = crypto.probe(blob)
        self.assertTrue(any(c["plaintext"] == "flag{combo}" for c in cands))
        self.assertTrue(any(c["recipe"].startswith("combo") for c in cands))

    def test_replay_verified_top_candidate(self):
        blob = bytes(b ^ 7 for b in b"flag{verify}")
        cands = crypto.probe(blob)
        top = cands[0]
        self.assertEqual(top["plaintext"], "flag{verify}")
        self.assertTrue(top["verified"])

    def test_junk_outranked_by_flag_text(self):
        """XOR 穷举总能为垃圾找到可打印钥匙——判据是相对排序：
        真 flag 文本必须压过二进制垃圾的最高候选。"""
        junk = crypto.probe(bytes(range(32)))
        real = crypto.probe(b"flag{real}")
        self.assertTrue(junk and real)
        self.assertLess(junk[0]["score"], real[0]["score"])

    def test_rot13(self):
        cands = crypto.probe(b"Uryyb jbeyq")      # "Hello world" 的 rot13
        self.assertIn("Hello world", _plains(cands))

    def test_empty_input(self):
        self.assertEqual(crypto.probe(b""), [])
        work = tempfile.mkdtemp(prefix="tsec-det2-")
        ex = ToolExecutor(work, os.path.join(work, "state"))
        try:
            self.assertIn("empty input", ex.crypto_probe(""))
        finally:
            ex.shutdown_background()

    def test_limit_respected(self):
        cands = crypto.probe(b"flag{a}" * 8, limit=3)
        self.assertLessEqual(len(cands), 3)


_MINI_YAML = """\
# 注释行应被跳过
cves:
  - cve: CVE-TEST-0001
    product: Weaver Test
    severity: critical
    patterns: ["weaver", "ecology"]
    attack: "Test SQLi: POST /weaver/x, fileid injection."
    payloads:
      - method: POST
        path: /weaver/x
        headers:
          Content-Type: application/x-www-form-urlencoded
        data: "fileid=1"
    confidence: 0.7

  - cve: TEST-NOID
    product: Noise
    severity: low
    patterns: ["nothing", "matches"]
    attack: "Never hits."
    payloads: []
    confidence: 0.1
"""


class TestMiniYaml(unittest.TestCase):
    def test_shape(self):
        doc = _mini_yaml_cves(_MINI_YAML)
        self.assertEqual(len(doc), 2)
        e = doc[0]
        self.assertEqual(e["cve"], "CVE-TEST-0001")
        self.assertEqual(e["product"], "Weaver Test")
        self.assertEqual(e["patterns"], ["weaver", "ecology"])
        self.assertEqual(e["payloads"][0]["method"], "POST")
        self.assertEqual(e["payloads"][0]["headers"]["Content-Type"],
                         "application/x-www-form-urlencoded")
        self.assertEqual(e["payloads"][0]["data"], "fileid=1")
        self.assertEqual(str(e["confidence"]), "0.7")
        self.assertEqual(doc[1]["payloads"], [])

    def test_multi_line_flow_list(self):
        """真实 cve_db.yaml 里有跨行 flow 列表（JOLOKIA 条目）。"""
        text = ('cves:\n  - cve: X\n    patterns: ["a", "b",\n'
                '               "c"]\n    confidence: 0.5\n')
        doc = _mini_yaml_cves(text)
        self.assertEqual(doc[0]["patterns"], ["a", "b", "c"])

    def test_real_db_parses(self):
        """仓库自带 kb/cve_db/cve_db.yaml 全量过一遍迷你读取器。"""
        path = os.path.join(ROOT, "kb", "cve_db", "cve_db.yaml")
        with open(path, encoding="utf-8") as fh:
            doc = _mini_yaml_cves(fh.read())
        self.assertGreater(len(doc), 50)
        cves = [e.get("cve") for e in doc]
        self.assertIn("CVE-2021-44228", cves)      # Log4Shell
        self.assertIn("CVE-2023-34599", cves)      # 泛微 SQLi
        for e in doc:
            self.assertIsInstance(e.get("patterns", []), list)


class TestCveMatch(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.mkdtemp(prefix="tsec-cve-")
        self.kb = tempfile.mkdtemp(prefix="tsec-kb-")
        os.makedirs(os.path.join(self.kb, "cve_db"))
        with open(os.path.join(self.kb, "cve_db", "cve_db.yaml"), "w",
                  encoding="utf-8") as fh:
            fh.write(_MINI_YAML)
        self._prev_kb = os.environ.get("AGENT_KB_DIR")
        os.environ["AGENT_KB_DIR"] = self.kb

    def tearDown(self):
        if self._prev_kb is None:
            os.environ.pop("AGENT_KB_DIR", None)
        else:
            os.environ["AGENT_KB_DIR"] = self._prev_kb

    def _ex(self) -> ToolExecutor:
        return ToolExecutor(self.work, os.path.join(self.work, "state"))

    def test_fingerprint_hit(self):
        ex = self._ex()
        try:
            out = ex.cve_match("Server: weaver ecology /wui/theme/ecology login")
            self.assertIn("CVE-TEST-0001", out)
            self.assertIn("attack:", out)
            self.assertIn("payload: POST /weaver/x", out)
            self.assertNotIn("TEST-NOID", out)     # 未命中的不出现
        finally:
            ex.shutdown_background()

    def test_no_hit(self):
        ex = self._ex()
        try:
            out = ex.cve_match("totally unrelated text")
            self.assertIn("no CVE fingerprint hit", out)
        finally:
            ex.shutdown_background()

    def test_missing_db_graceful(self):
        empty = tempfile.mkdtemp(prefix="tsec-kb-empty-")
        os.environ["AGENT_KB_DIR"] = empty
        ex = self._ex()
        try:
            out = ex.cve_match("weaver")
            self.assertIn("cve_db unavailable", out)
        finally:
            ex.shutdown_background()

    def test_real_db_fingerprint(self):
        """仓库 kb 回退路径（无 AGENT_KB_DIR）：真实 87 条指纹。"""
        os.environ.pop("AGENT_KB_DIR", None)
        ex = self._ex()
        try:
            out = ex.cve_match("X-Powered-By: PHP   e-cology weaver ecology")
            self.assertIn("CVE-", out)
            self.assertIn("attack:", out)
        finally:
            ex.shutdown_background()


class TestToolDispatch(unittest.TestCase):
    """schema + dispatch 接线：新工具走 Solver._dispatch 全链路。"""

    def test_dispatch_crypto_and_cve(self):
        from agent import TOOL_SCHEMAS
        names = {s["function"]["name"] for s in TOOL_SCHEMAS}
        self.assertIn("crypto_probe", names)
        self.assertIn("cve_match", names)

        work = tempfile.mkdtemp(prefix="tsec-disp-")
        ex = ToolExecutor(work, os.path.join(work, "state"))
        try:
            class Ch:
                unique_code = "d1"
            solver = _mk_solver(ex, "d1")
            out = solver._dispatch(
                "crypto_probe",
                {"data": base64.b64encode(b"flag{dispatch}").decode()}, Ch())
            self.assertIn("flag{dispatch}", out)
            out2 = solver._dispatch("cve_match", {"text": "weaver"}, Ch())
            self.assertIn("CVE-", out2)
        finally:
            ex.shutdown_background()


def _mk_solver(ex, code):
    from agent import Solver

    class NullLLM:
        def chat(self, messages, tools=None, **kw):
            return {"role": "assistant", "content": ""}

    return Solver(NullLLM(), ex, code)


if __name__ == "__main__":
    unittest.main(verbosity=2)
