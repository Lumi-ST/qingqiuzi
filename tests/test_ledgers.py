"""账本与升级特性：

  * 三账本纪律 (three-ledger notes): ASSETS / FACTS / TRIED in the system
    prompt, never-repeat-TRIED rule, evidence-pointer rule;
  * Auditor 第二生命种子协议 (third perspective of the three-view protocol),
    injected by the driver on recovery;
  * 升级模型路由（escalation model routing）：
    AGENT_ESCALATE_MODEL goes first for the recovery pass, configured chain
    stays as fallback;
  * Recovery wiring end-to-end: driver passes model_override + AUDITOR_NOTE.
"""
from __future__ import annotations

import os
import sys
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.join(ROOT, "mock"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from agent import Solver                       # noqa: E402
from bench_client import Challenge             # noqa: E402
from config import Config                      # noqa: E402
from driver import AUDITOR_NOTE, Driver        # noqa: E402
from llm import LLMClient, LLMError            # noqa: E402
from tools import ToolExecutor                 # noqa: E402
from test_worker_features import (             # noqa: E402
    FakeClientSP, SecondPassLLM, _tmpdirs)


# ------------------------------------------------------- three ledgers
class LedgerDiscipline(unittest.TestCase):
    def test_system_prompt_contains_three_ledgers(self):
        work, state = _tmpdirs()
        os.makedirs(work, exist_ok=True)
        os.makedirs(state, exist_ok=True)
        ex = ToolExecutor(work, state)
        try:
            s = Solver(object(), ex, "c1")
            p = s.build_system_prompt(Challenge(unique_code="c1", flag_count=1),
                                      ["127.0.0.1:9"], "", "")
            for token in ("## ASSETS", "## FACTS", "## TRIED",
                          "[observed] or [inferred]",
                          "NEVER re-run a TRIED vector",
                          "Evidence pointer"):
                self.assertIn(token, p)
        finally:
            ex.shutdown_background()

    def test_base_knowledge_mentions_three_ledgers(self):
        from knowledge import load_knowledge
        kb = load_knowledge(Challenge(unique_code="c1", description=""))
        self.assertIn("三账本", kb)
        self.assertIn("## TRIED", kb)


# ------------------------------------------------------- auditor seed
class AuditorSeedInjection(unittest.TestCase):
    def test_seed_note_injected_as_user_message(self):
        work, state = _tmpdirs()
        os.makedirs(work, exist_ok=True)
        os.makedirs(state, exist_ok=True)
        ex = ToolExecutor(work, state)
        seen: list = []

        class StopLLM:
            def chat(self, messages, tools=None, **kw):
                seen.append(list(messages))
                return {"role": "assistant", "content": "done", "tool_calls": []}

        try:
            ch = Challenge(unique_code="c1", flag_count=1)
            s = Solver(StopLLM(), ex, "c1")
            with mock.patch("time.sleep"):
                s.solve(ch, ["127.0.0.1:9"], "", time.time() + 30, 10,
                        seed_note=AUDITOR_NOTE)
            self.assertTrue(seen)
            first = seen[0]
            self.assertTrue(any("AUDITOR PROTOCOL" in str(m.get("content", ""))
                                for m in first if m.get("role") == "user"))
        finally:
            ex.shutdown_background()

    def test_no_seed_note_means_no_extra_message(self):
        work, state = _tmpdirs()
        os.makedirs(work, exist_ok=True)
        os.makedirs(state, exist_ok=True)
        ex = ToolExecutor(work, state)
        seen: list = []

        class StopLLM:
            def chat(self, messages, tools=None, **kw):
                seen.append(list(messages))
                return {"role": "assistant", "content": "done", "tool_calls": []}

        try:
            ch = Challenge(unique_code="c1", flag_count=1)
            s = Solver(StopLLM(), ex, "c1")
            with mock.patch("time.sleep"):
                s.solve(ch, ["127.0.0.1:9"], "", time.time() + 30, 10)
            self.assertEqual(len(seen[0]), 2)   # system + seed only
        finally:
            ex.shutdown_background()


# --------------------------------------------------- escalation routing
class _RecLLM(LLMClient):
    """Records the model actually used for each _chat_once."""

    def __init__(self, models, fail_models=()):
        super().__init__("http://x", "k", models, retries_per_model=0)
        self.seen_models: list = []
        self._fail = set(fail_models)

    def _chat_once(self, model, messages, tools, temperature, max_tokens,
                   timeout: float = 0.0):
        self.seen_models.append(model)
        if model in self._fail:
            raise LLMError(f"{model} is down")
        return {"role": "assistant", "content": "ok"}


class EscalationRouting(unittest.TestCase):
    MSG = [{"role": "user", "content": "hi"}]

    def test_override_goes_first_and_chain_falls_back(self):
        c = _RecLLM(["weak"])
        with mock.patch("time.sleep"):
            c.chat(self.MSG, model="strong")
        self.assertEqual(c.seen_models, ["strong"])
        c.seen_models.clear()
        c.chat(self.MSG)
        self.assertEqual(c.seen_models, ["weak"])

    def test_override_failure_falls_back_to_chain(self):
        c = _RecLLM(["weak"], fail_models=("strong",))
        with mock.patch("time.sleep"):
            c.chat(self.MSG, model="strong")
        self.assertEqual(c.seen_models, ["strong", "weak"])

    def test_override_already_in_chain_not_duplicated(self):
        c = _RecLLM(["strong", "weak"])
        with mock.patch("time.sleep"):
            c.chat(self.MSG, model="strong")
        self.assertEqual(c.seen_models, ["strong"])

    def test_model_missing_skips_retry_and_falls_back(self):
        """主炮换装零后悔：网关上没有的模型（404）不重试，直落链上下一个。"""
        import urllib.error
        from llm import LLMModelMissing

        class MissingLLM(_RecLLM):
            def __init__(self, models):
                super().__init__(models)
                self.retries_per_model = 2   # 有重试的话 ghost 会被打 3 次

            def _chat_once(self, model, messages, tools, temperature,
                           max_tokens, timeout: float = 0.0):
                self.seen_models.append(model)
                if model == "ghost":
                    raise LLMModelMissing("HTTP 404: model ghost not found")
                return {"role": "assistant", "content": "ok"}

        c = MissingLLM(["ghost", "weak"])
        c.chat(self.MSG)
        self.assertEqual(c.seen_models, ["ghost", "weak"])   # 各一次
        self.assertEqual(c.last_model, "weak")               # 应答模型可见

    def test_http_404_classified_as_model_missing(self):
        import urllib.error
        from llm import LLMModelMissing
        c = LLMClient("http://x", "k", ["m"])
        err = urllib.error.HTTPError("http://x", 404, "nf", {}, None)
        with mock.patch("urllib.request.urlopen", side_effect=err):
            with self.assertRaises(LLMModelMissing):
                c._chat_once("m", [], None, 0.2, 100)


# --------------------------------------------------- recovery end-to-end
class RecoveryWiring(unittest.TestCase):
    def test_recovery_uses_escalate_model_and_auditor_seed(self):
        work, state = _tmpdirs()

        class RecordLLM(SecondPassLLM):
            def __init__(self):
                super().__init__()
                self.model_calls: list = []
                self.auditor_seen = False

            def chat(self, messages, tools=None, **kw):
                self.model_calls.append(kw.get("model", ""))
                if any("AUDITOR PROTOCOL" in str(m.get("content", ""))
                       for m in messages):
                    self.auditor_seen = True
                return super().chat(messages, tools, **kw)

        os.environ.update({
            "BENCHMARK_BASE_URL": "http://127.0.0.1:1",
            "BENCHMARK_TOKEN": "test-token",
            "AGENT_API_KEY": "test-key",
            "AGENT_WORKDIR": work,
            "AGENT_STATE_DIR": state,
            "AGENT_TOTAL_MINUTES": "60",
            "AGENT_PER_CHALLENGE_MAX": "5",
            "AGENT_MAX_STEPS": "6",
            "AGENT_ADAPTIVE_HINT": "0",
            "AGENT_LLM_PREFLIGHT": "0",
            "AGENT_ESCALATE_MODEL": "strong-model",
            # 本测试钉旧版单发 recovery 接线；驾驶舱 fan-out 是默认值，
            # 不钉的话 recovery 走路线委派，AUDITOR 种子不会出现在会话里
            "AGENT_COCKPIT_ROUTES": "1",
        })
        llm = RecordLLM()
        drv = Driver(Config.from_env(), llm=llm)
        drv.client = FakeClientSP()
        try:
            with mock.patch("time.sleep"):
                rc = drv.run()
            self.assertEqual(rc, 0)
            # auditor 种子确实进入了 recovery 会话
            self.assertTrue(llm.auditor_seen)
            # 升级模型只用于 recovery：既有 ""（主 solve/二轮）也有 "strong-model"
            self.assertIn("", llm.model_calls)
            self.assertIn("strong-model", llm.model_calls)
            # 行为不回归：wrong 首轮 + right 二轮，最终 solved
            self.assertEqual(drv.results["c1"]["status"], "solved")
        finally:
            for k in ["BENCHMARK_BASE_URL", "BENCHMARK_TOKEN", "AGENT_API_KEY",
                      "AGENT_WORKDIR", "AGENT_STATE_DIR", "AGENT_TOTAL_MINUTES",
                      "AGENT_PER_CHALLENGE_MAX", "AGENT_MAX_STEPS",
                      "AGENT_ADAPTIVE_HINT", "AGENT_LLM_PREFLIGHT",
                      "AGENT_ESCALATE_MODEL", "AGENT_COCKPIT_ROUTES"]:
                os.environ.pop(k, None)

    def test_no_escalate_config_keeps_chain(self):
        # cwd 的 .env 会漏进 Config.from_env（repo .env 带 escalate 模型），
        # chdir 到空目录 + 清掉真实 env，验证"没配升级模型"的默认行为
        import tempfile
        empty = tempfile.mkdtemp(prefix="tsec-noenv-")
        cwd = os.getcwd()
        os.chdir(empty)
        try:
            os.environ.pop("AGENT_ESCALATE_MODEL", None)
            c = Config.from_env()
            self.assertEqual(c.escalate_model, "")
            self.assertTrue(c.escalate_on_hard)   # 默认开
        finally:
            os.chdir(cwd)


if __name__ == "__main__":
    unittest.main(verbosity=2)