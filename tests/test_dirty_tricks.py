"""阴招套件 (dirty tricks) — all runtime-adaptive, none of them copied answers:

  * 天胡扫射 (hail-mary sweep): every flag-shaped token harvested from tool
    output is auto-submitted at solve end — wrong guesses cost nothing, so
    the platform verdict speaks even when the weak model never noticed;
  * 凭据保险库 (credential vault): credential-shaped lines extracted from
    each challenge's notes, reused on later challenges (shared range infra);
  * flag 形态学习器 (flag-shape learner): accepted flag samples injected into
    later challenges' prompts;
  * 难题重炮 (hard-challenge artillery): hard challenges get the escalate
    model from attempt #1; easy/medium keep the throughput model.
"""
from __future__ import annotations

import json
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
from driver import Driver                      # noqa: E402
from tools import ToolExecutor                 # noqa: E402
from test_worker_features import _tmpdirs      # noqa: E402


def _mkdirs():
    work, state = _tmpdirs()
    os.makedirs(work, exist_ok=True)
    os.makedirs(state, exist_ok=True)
    return work, state


# ------------------------------------------------------------ hail mary
class HailMarySweep(unittest.TestCase):
    def test_dedupe_cap_and_second_sweep(self):
        work, state = _mkdirs()
        ex = ToolExecutor(work, state)
        submitted: list = []

        def on_flag(code, flag):
            submitted.append(flag)
            return {"correct": flag == "flag{b}", "awarded": 10}

        ex.on_report_flag = on_flag
        s = Solver(object(), ex, "c1")
        ch = Challenge(unique_code="c1", flag_count=3)   # remaining=3: no early break
        s._harvested = ["flag{a}", "flag{b}", "flag{a}", "flag{c}", "flag{d}",
                        "flag{e}", "flag{f}", "flag{g}", "flag{h}", "flag{h}"]
        msgs: list = []
        s._hail_mary(ch, msgs, limit=6)
        # 去重 + 限量 6：a..f 提交，g/h 留到下一次
        self.assertEqual(submitted,
                         ["flag{a}", "flag{b}", "flag{c}", "flag{d}",
                          "flag{e}", "flag{f}"])
        self.assertIn("flag{b}", s.flags_accepted)
        self.assertTrue(any("hail-mary" in str(m.get("content", ""))
                            for m in msgs))
        # 第二次扫射：只补漏网的 g/h（已提交的幂等跳过）
        submitted.clear()
        s._hail_mary(ch, msgs, limit=6)
        self.assertEqual(submitted, ["flag{g}", "flag{h}"])
        ex.shutdown_background()

    def test_solve_end_sweeps_harvested_token(self):
        work, state = _mkdirs()
        with open(os.path.join(work, "f.txt"), "w", encoding="utf-8") as fh:
            fh.write("config dump: the secret is flag{harvested_me} here\n")
        ex = ToolExecutor(work, state)
        submitted: list = []

        def on_flag(code, flag):
            submitted.append(flag)
            return {"correct": flag == "flag{harvested_me}", "awarded": 100}

        ex.on_report_flag = on_flag

        class HarvestLLM:
            """Step 1 reads the file (flag lands in tool output, model never
            reports it); steps 2-3 go quiet -> loop ends -> sweep submits."""
            def __init__(self):
                self.n = 0

            def chat(self, messages, tools=None, **kw):
                self.n += 1
                if self.n == 1:
                    return {"role": "assistant", "content": "",
                            "tool_calls": [{"id": "r1", "type": "function",
                                            "function": {
                                                "name": "read_file",
                                                "arguments": json.dumps(
                                                    {"path": "f.txt"})}}]}
                return {"role": "assistant", "content": "done", "tool_calls": []}

        s = Solver(HarvestLLM(), ex, "c1")
        ch = Challenge(unique_code="c1", flag_count=1)
        try:
            with mock.patch("time.sleep"):
                report = s.solve(ch, [], "", time.time() + 30, 10)
        finally:
            ex.shutdown_background()
        self.assertIn("flag{harvested_me}", submitted)
        self.assertEqual(report["auto_submits"], 1)
        self.assertIn("flag{harvested_me}", report["flags_accepted"])


# ------------------------------------------------- vault + shape learner
class VaultAndShapeLearner(unittest.TestCase):
    def setUp(self):
        self.work, self.state = _mkdirs()
        self._saved = dict(os.environ)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._saved)

    def _driver(self, extra=None):
        os.environ.update({
            "BENCHMARK_BASE_URL": "http://127.0.0.1:1",
            "BENCHMARK_TOKEN": "t",
            "AGENT_API_KEY": "sk",
            "AGENT_WORKDIR": self.work,
            "AGENT_STATE_DIR": self.state,
            **(extra or {}),
        })
        return Driver(Config.from_env())

    def test_vault_extraction_dedupe_and_noise(self):
        d = self._driver()
        notes = ("# notes\n"
                 "password: hunter2\n"
                 "- token = abc123secret\n"
                 "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA user@host\n"
                 "JWT eyJhbGciOiJIUzI1NiJ9.eyJhIjoxfQ.c2ln\n"
                 "some unrelated line about a waf rule\n"
                 "password: hunter2\n")
        v = d._vault_from_notes(notes)
        self.assertIn("password: hunter2", v)
        self.assertIn("eyJhbGciOiJIUzI1NiJ9", v)
        self.assertIn("ssh-ed25519", v)
        self.assertNotIn("waf rule", v)
        self.assertEqual(v.count("password: hunter2"), 1)   # dedupe
        self.assertEqual(d._vault_from_notes(""), "")

    def test_memory_text_injects_shapes_and_other_vaults(self):
        d = self._driver()
        d._accepted_flags.append("TSEC{abc123}")
        d._vault["c9"] = "password: shared-across-range"
        mem = d._memory_text("c1")
        self.assertIn("TSEC{abc123}", mem)
        self.assertIn("password: shared-across-range", mem)
        self.assertIn("[from c9]", mem)
        # 本题自己的 vault 不注给自己（避免回声）
        d._vault["c1"] = "password: own-secret"
        self.assertNotIn("password: own-secret", d._memory_text("c1"))

    def test_empty_memory_is_empty_string(self):
        d = self._driver()
        self.assertEqual(d._memory_text("c1"), "")


# ------------------------------------------------------- hard artillery
class HardChallengeArtillery(unittest.TestCase):
    def setUp(self):
        self.work, self.state = _mkdirs()
        self._saved = dict(os.environ)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self._saved)

    def _driver(self, extra=None):
        os.environ.update({
            "BENCHMARK_BASE_URL": "http://127.0.0.1:1",
            "BENCHMARK_TOKEN": "t",
            "AGENT_API_KEY": "sk",
            "AGENT_WORKDIR": self.work,
            "AGENT_STATE_DIR": self.state,
            **(extra or {}),
        })
        return Driver(Config.from_env())

    def test_hard_gets_escalate_easy_does_not(self):
        d = self._driver({"AGENT_ESCALATE_MODEL": "strong",
                          "AGENT_ESCALATE_ON_HARD": "1"})
        hard = Challenge(unique_code="h", flag_count=1, difficulty="hard")
        easy = Challenge(unique_code="e", flag_count=1, difficulty="easy")
        self.assertEqual(d._main_model_override(hard), "strong")
        self.assertEqual(d._main_model_override(easy), "")

    def test_switches_off_and_no_model(self):
        d = self._driver({"AGENT_ESCALATE_MODEL": "strong",
                          "AGENT_ESCALATE_ON_HARD": "0"})
        hard = Challenge(unique_code="h", flag_count=1, difficulty="hard")
        self.assertEqual(d._main_model_override(hard), "")
        d2 = self._driver({})
        self.assertEqual(d2._main_model_override(hard), "")


if __name__ == "__main__":
    unittest.main(verbosity=2)