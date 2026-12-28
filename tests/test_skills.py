"""Skill-pack installation: kb_lookup tool, always-on flaghunt, privesc routing.

The agent ships a vendored knowledge base (kb/: GTFOBins, payloadsallthethings,
6 skill packs, index) plus two distilled playbooks. These tests pin the wiring:
tool schema + dispatch, search semantics (exact/technique/catalog/graceful),
and the knowledge router (flaghunt always loaded, privesc keyword-routed).
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.join(ROOT, "mock"))


def _write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


class _FakeChallenge:
    def __init__(self, unique_code: str = "c1", description: str = ""):
        self.unique_code = unique_code
        self.description = description


class KbLookupTest(unittest.TestCase):
    def setUp(self):
        from tools import ToolExecutor
        self.tmp = tempfile.TemporaryDirectory()
        root = self.tmp.name
        kb = os.path.join(root, "kb")
        _write(os.path.join(kb, "gtfobins", "sudo"),
               "# sudo\n\nShell:\n  sudo ...\n")
        _write(os.path.join(kb, "payloadsallthethings",
                            "Server Side Template Injection", "README.md"),
               "SSTI payloads: {{7*7}} jinja2 twig mako")
        _write(os.path.join(kb, "skills", "demo", "SKILL.md"),
               "# 401 bypass skill\n\nhow to bypass 401 walls\n")
        self.kb = kb
        self.prev = os.environ.get("AGENT_KB_DIR")
        os.environ["AGENT_KB_DIR"] = kb
        self.ex = ToolExecutor(workdir=root,
                               state_dir=os.path.join(root, ".state"))

    def tearDown(self):
        if self.prev is None:
            os.environ.pop("AGENT_KB_DIR", None)
        else:
            os.environ["AGENT_KB_DIR"] = self.prev
        self.tmp.cleanup()

    def test_exact_binary_name_returns_recipe(self):
        out = self.ex.kb_lookup("sudo")
        self.assertIn("gtfobins/sudo", out)
        self.assertIn("Shell:", out)          # full recipe inlined

    def test_technique_query_hits_payload_collection(self):
        out = self.ex.kb_lookup("ssti")
        self.assertIn("payloadsallthethings", out)
        self.assertIn("{{7*7}}", out)

    def test_multiword_query_hits_skill(self):
        out = self.ex.kb_lookup("401 bypass")
        self.assertIn("skills/demo/SKILL.md", out)

    def test_empty_query_returns_catalog(self):
        out = self.ex.kb_lookup("")
        self.assertIn("gtfobins", out)
        self.assertIn("skills", out)
        self.assertIn("payloadsallthethings", out)

    def test_missing_kb_is_graceful(self):
        # Explicit AGENT_KB_DIR pointing nowhere = authoritative empty KB.
        os.environ["AGENT_KB_DIR"] = os.path.join(self.tmp.name, "nope")
        out = self.ex.kb_lookup("sudo")
        self.assertIn("not installed", out)

    def test_no_hits_suggests_catalog(self):
        out = self.ex.kb_lookup("zzzqqq-nothing")
        self.assertIn("no KB hits", out)

    def test_tool_schema_and_dispatch(self):
        from agent import TOOL_SCHEMAS, Solver
        names = [t["function"]["name"] for t in TOOL_SCHEMAS]
        self.assertIn("kb_lookup", names)
        s = Solver(object(), self.ex, "c1")
        out = s._dispatch("kb_lookup", {"query": "sudo"}, _FakeChallenge())
        self.assertIn("gtfobins/sudo", out)


class SkillRoutingTest(unittest.TestCase):
    def test_flaghunt_always_loaded(self):
        from knowledge import load_knowledge
        kb = load_knowledge(_FakeChallenge(description="some opaque web thing"))
        self.assertIn("Flag Hunt", kb)

    def test_privesc_keywords_route(self):
        from knowledge import load_knowledge
        kb = load_knowledge(
            _FakeChallenge(description="linux privilege escalation, sudo, get root"))
        self.assertIn("Privilege Escalation", kb)

    def test_dimension_cap_still_applies(self):
        from knowledge import load_knowledge
        kb = load_knowledge(_FakeChallenge(
            description="web sql pivot cloud waf crypto pwn binary"))
        # base + flaghunt + cve（常驻）+ 至多 3 本维度手册 = 6 本封顶。
        # 描述命中 7 个维度，cap 生效只留 3 本——否则会是 3+7=10 本。
        heads = sum(1 for ln in kb.splitlines() if ln.startswith("# "))
        self.assertLessEqual(heads, 6)


if __name__ == "__main__":
    unittest.main()