"""驾驶舱模式（HuntForge 模式 A 移植）：路线 fan-out + 契约 JSON。

run 75495 实证：单向量恋战（Galehouse 17 败 / Kilnhouse 12 败零解）、
中场 94 分钟干旱。驾驶舱在主 solver 打满预算后委派 ≤3 条并行路线打
同一容器扩搜索面；路线共享 notes 账本，lead 统一 submit/close。
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from bench_client import Challenge, StartResult, SubmitResult  # noqa: E402
from config import Config  # noqa: E402
from driver import Driver  # noqa: E402

_ENV_KEYS = ["BENCHMARK_BASE_URL", "BENCHMARK_TOKEN", "AGENT_API_KEY",
             "AGENT_WORKDIR", "AGENT_STATE_DIR", "AGENT_TOTAL_MINUTES",
             "AGENT_PER_CHALLENGE_MIN", "AGENT_PER_CHALLENGE_MAX",
             "AGENT_MAX_STEPS", "AGENT_ADAPTIVE_HINT", "AGENT_LLM_PREFLIGHT",
             "AGENT_ESCALATE_MODEL", "AGENT_COCKPIT_ROUTES"]


class CockpitClient:
    """FakeClient 同款：单题、flag{right} 为真值。desc 可注入题面信号。"""

    def __init__(self, desc: str = ""):
        self.ch = Challenge(unique_code="c1", flag_count=1, total_score=100,
                            description=desc or None)
        self.submitted: list = []

    def list_challenges(self):
        return [self.ch]

    def start_challenge(self, code):
        return StartResult(code, ["127.0.0.1:9301"])

    def submit_flag(self, code, flag):
        self.submitted.append(flag)
        correct = (flag == "flag{right}")
        return SubmitResult(correct, 100 if correct else 0, 100 if correct else 0,
                            1 if correct else 0, 1, 1 if correct else None)

    def close_challenge(self, code):
        return True

    def get_hint(self, code):
        return None


class RouteAwareLLM:
    """主 solver = 永不得旗的 shell 循环；消息里出现 cockpit route 标记
    = 路线 solver -> 报 flag{right}。按消息内容判定，与线程交错无关。"""

    def chat(self, messages, tools=None, **kw):
        text = " ".join(str(m.get("content", "")) for m in messages)
        if "cockpit route" in text:
            return {"role": "assistant", "tool_calls": [
                {"id": "f1", "type": "function",
                 "function": {"name": "report_flag",
                              "arguments": json.dumps(
                                  {"flag": "flag{right}"})}}]}
        return {"role": "assistant", "tool_calls": [
            {"id": "s", "type": "function",
             "function": {"name": "shell",
                          "arguments": json.dumps({"command": "id"})}}]}


class TestCockpitFanout(unittest.TestCase):
    def _run(self, routes_env: str, desc: str = ""):
        work = tempfile.mkdtemp(prefix="tsec-cockpit-")
        os.environ.update({
            "BENCHMARK_BASE_URL": "http://127.0.0.1:1",
            "BENCHMARK_TOKEN": "test-token",
            "AGENT_API_KEY": "test-key",
            "AGENT_WORKDIR": work,
            "AGENT_STATE_DIR": os.path.join(work, "state"),
            "AGENT_TOTAL_MINUTES": "60",       # 充裕预算 -> recovery 可达
            "AGENT_PER_CHALLENGE_MIN": "2",
            "AGENT_PER_CHALLENGE_MAX": "5",
            "AGENT_MAX_STEPS": "6",
            "AGENT_ADAPTIVE_HINT": "0",
            "AGENT_LLM_PREFLIGHT": "0",        # 预检会扰动 LLM 调用
            "AGENT_ESCALATE_MODEL": "big-model",
            "AGENT_COCKPIT_ROUTES": routes_env,
        })
        fc = CockpitClient(desc=desc)
        drv = Driver(Config.from_env(), llm=RouteAwareLLM())
        drv.client = fc
        try:
            with mock.patch("time.sleep"):
                rc = drv.run()
            return rc, drv, fc
        finally:
            for k in _ENV_KEYS:
                os.environ.pop(k, None)

    def test_fanout_two_routes_with_contracts(self):
        rc, drv, fc = self._run("2")
        self.assertEqual(rc, 0)
        res = drv.results["c1"]
        self.assertEqual(res["status"], "solved")     # 路线拿旗 -> lead 判完成
        self.assertIn("flag{right}", fc.submitted)
        routes = res.get("routes") or []
        self.assertEqual(len(routes), 2)
        for contract in routes:
            # 契约 JSON 五键齐全（HuntForge 模式 A 契约）
            for key in ("category", "question", "summary",
                        "artifactPaths", "expectedOutput"):
                self.assertIn(key, contract)
            self.assertEqual(contract["expectedOutput"], "flag")
            self.assertIn("notes_c1.md", contract["artifactPaths"])
        cats = {c["category"] for c in routes}
        self.assertEqual(len(cats), 2)                # 问题域互不重叠
        self.assertIn("inject-data", cats)
        self.assertIn("access-auth", cats)

    def test_routes_one_falls_back_to_legacy(self):
        """cockpit_routes=1 -> 旧版单发 recovery（无 routes 键）。"""
        rc, drv, fc = self._run("1")
        self.assertEqual(rc, 0)
        res = drv.results["c1"]
        self.assertNotIn("routes", res)
        # 旧版 recovery 用 AUDITOR_NOTE（无 cockpit 标记）-> 路线 LLM 走
        # shell 分支不报旗 -> partial 但 recovery 路径确实执行了
        self.assertIn(res["status"], ("partial", "solved"))

    def test_fanout_uses_fingerprint_selected_roles(self):
        """源码味题面 -> 角色池选 source-audit，契约随选角走。"""
        rc, drv, fc = self._run("2", desc="leaked .git repo — audit the php source")
        self.assertEqual(rc, 0)
        routes = drv.results["c1"].get("routes") or []
        self.assertEqual(len(routes), 2)
        cats = {c["category"] for c in routes}
        self.assertIn("source-audit", cats)
        self.assertIn("inject-data", cats)     # 基线恒近顶

    def test_route_budget_capped(self):
        """路线预算上限 420s：recover_budget 再大也不逐路累加墙钟。"""
        # 直接单元测 _cockpit_fanout 的夹逼逻辑（不起整轮 run）
        work = tempfile.mkdtemp(prefix="tsec-cockpit2-")
        os.environ.update({
            "BENCHMARK_BASE_URL": "http://127.0.0.1:1",
            "BENCHMARK_TOKEN": "test-token",
            "AGENT_API_KEY": "test-key",
            "AGENT_WORKDIR": work,
            "AGENT_STATE_DIR": os.path.join(work, "state"),
            "AGENT_MAX_STEPS": "6",
            "AGENT_LLM_PREFLIGHT": "0",
            "AGENT_ESCALATE_MODEL": "big-model",
        })
        drv = Driver(Config.from_env(), llm=RouteAwareLLM())
        drv.client = CockpitClient()   # submit 走假平台（真 client 指着不可达地址）
        try:
            ch = Challenge(unique_code="c9", flag_count=1, total_score=100)
            outcome = {"code": "c9", "flags": [], "status": "partial"}
            seen_budgets = []
            real_log = drv.log_event

            def spy(event, **kw):
                if event == "cockpit_fanout":
                    seen_budgets.append(kw.get("budget_s"))
                return real_log(event, **kw)

            drv.log_event = spy
            drv._cockpit_fanout(ch, "c9", ["127.0.0.1:9301"], "", "", "",
                                outcome, 99_999.0)   # 远超上限
            self.assertEqual(seen_budgets, [420])     # min(99999, 420)
            self.assertEqual(outcome["status"], "solved")
        finally:
            for k in ["BENCHMARK_BASE_URL", "BENCHMARK_TOKEN", "AGENT_API_KEY",
                      "AGENT_WORKDIR", "AGENT_STATE_DIR", "AGENT_MAX_STEPS",
                      "AGENT_LLM_PREFLIGHT", "AGENT_ESCALATE_MODEL"]:
                os.environ.pop(k, None)


class TestRolePool(unittest.TestCase):
    """角色池指纹选角（ARTEX 8 专家移植）：确定性、零 LLM、可复现。"""

    def _sel(self, desc="", addrs=None, probe="", notes="", flags=None, n=2):
        from driver import _select_roles
        ch = Challenge(unique_code="x", flag_count=1, description=desc or None)
        return [r["category"] for r in _select_roles(
            ch, addrs or ["h:80"], probe, notes, flags or [], n)]

    def test_pool_has_eight_roles(self):
        from driver import _ROLE_POOL
        self.assertEqual(len(_ROLE_POOL), 8)
        self.assertEqual(len({r["category"] for r in _ROLE_POOL}), 8)
        for role in _ROLE_POOL:
            self.assertIn("category", role)
            self.assertIn("question", role)
            self.assertIn("signals", role)

    def test_default_selection_backward_compat(self):
        # 无信号 -> 基线 inject-data + access-auth（兼容旧三路线默认）
        self.assertEqual(self._sel(), ["inject-data", "access-auth"])

    def test_source_signals_promote_audit(self):
        cats = self._sel(desc="leaked .git repo, audit the php source")
        self.assertIn("source-audit", cats)

    def test_multiaddr_promotes_lateral(self):
        cats = self._sel(addrs=["a:80", "b:22"])
        self.assertIn("lateral-pivot", cats)

    def test_failed_probe_promotes_recon(self):
        cats = self._sel(probe="127.0.0.1:9301 -> PROBE FAILED: refused")
        self.assertIn("recon-sweep", cats)

    def test_crypto_signals_promote_decode(self):
        cats = self._sel(desc="xor encrypted blob, decode it")
        self.assertIn("crypto-decode", cats)

    def test_landed_flag_promotes_chain_deepen(self):
        from driver import _select_roles
        ch = Challenge(unique_code="x", flag_count=2)
        sel = _select_roles(ch, ["h:80"], "", "", ["flag{a}"], 2)
        self.assertIn("chain-deepen", [r["category"] for r in sel])

    def test_selection_is_deterministic(self):
        # 同输入两次选角一致（稳定排序 + 池序 tiebreak）
        a = self._sel(desc="login form with upload", addrs=["x:80"])
        b = self._sel(desc="login form with upload", addrs=["x:80"])
        self.assertEqual(a, b)


if __name__ == "__main__":
    unittest.main(verbosity=2)