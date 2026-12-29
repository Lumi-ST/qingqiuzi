"""Scheduling & budget policy tests (run 81271 post-mortem).

Covers the three levers added after the 20.12/100 run:
  * first-pass quick sweep budget vs. retry / partial budget;
  * score-first queue priority and partial-first sweep ordering;
  * zero-progress attempt cap vs. partial attempt cap;
  * solver early exit after no new flag-shaped clue for N steps;
  * the partial-progress hand-off note.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from agent import Solver  # noqa: E402
from bench_client import Challenge  # noqa: E402
from config import Config  # noqa: E402
from driver import Driver  # noqa: E402
from tools import ToolExecutor  # noqa: E402


def _tmpdirs():
    tmp = tempfile.mkdtemp(prefix="tsec-sched-")
    return os.path.join(tmp, "work"), os.path.join(tmp, "state")


def _driver(**kw) -> Driver:
    work, state = _tmpdirs()
    kw.setdefault("workdir", work)
    kw.setdefault("state_dir", state)
    kw.setdefault("total_minutes", 460)
    return Driver(Config(**kw), llm=object())


class BudgetPolicy(unittest.TestCase):
    def test_first_pass_is_a_quick_sweep(self):
        drv = _driver(parallel=3, first_pass_min=5, first_pass_max=10,
                      per_challenge_min=20, per_challenge_max=90)
        # 50 remaining -> share ~9.2min, inside [5, 10] -> quick pass
        b = drv._per_challenge_budget(50, first_pass=True)
        self.assertGreaterEqual(b, 4.5 * 60)
        self.assertLessEqual(b, 10 * 60)

    def test_retry_and_partial_budgets(self):
        drv = _driver(parallel=3, first_pass_min=5, first_pass_max=10,
                      per_challenge_min=20, per_challenge_max=90,
                      partial_budget_mult=1.5)
        retry = drv._per_challenge_budget(37)
        partial = drv._per_challenge_budget(37, partial=True)
        self.assertAlmostEqual(retry / 60, 20.0, places=1)
        self.assertAlmostEqual(partial / 60, 30.0, places=1)

    def test_first_pass_respects_tighter_per_challenge_max(self):
        drv = _driver(parallel=3, first_pass_min=5, first_pass_max=10,
                      per_challenge_min=2, per_challenge_max=5)
        b = drv._per_challenge_budget(1, first_pass=True)
        self.assertLessEqual(b, 5 * 60)

    def test_priority_prefers_higher_score(self):
        drv = _driver()
        easy = Challenge(unique_code="e1", difficulty="easy", total_score=100,
                         level=1)
        hard = Challenge(unique_code="h1", difficulty="hard", total_score=500,
                         level=3)
        self.assertLess(drv._priority(hard), drv._priority(easy))


class AttemptCaps(unittest.TestCase):
    def test_zero_progress_gets_lower_cap(self):
        drv = _driver(max_attempts_per_challenge=6, max_attempts_zero=3)
        drv.results["p1"] = {"code": "p1", "flags": ["flag{x}"]}
        drv.results["z1"] = {"code": "z1", "flags": []}
        self.assertEqual(drv._attempt_cap("p1"), 6)
        self.assertEqual(drv._attempt_cap("z1"), 3)

    def test_zero_cap_never_exceeds_global_cap(self):
        drv = _driver(max_attempts_per_challenge=2, max_attempts_zero=3)
        drv.results["z1"] = {"code": "z1", "flags": []}
        self.assertEqual(drv._attempt_cap("z1"), 2)


class SweepOrder(unittest.TestCase):
    def test_partials_first_then_score(self):
        drv = _driver()
        drv.results["p_low"] = {"code": "p_low", "flags": ["flag{a}"],
                                "status": "partial"}
        drv.results["p_high"] = {"code": "p_high", "flags": ["flag{b}"],
                                 "status": "partial"}
        chans = [
            Challenge(unique_code="h_high", total_score=900, flag_count=1),
            Challenge(unique_code="p_low", total_score=100, flag_count=2),
            Challenge(unique_code="p_high", total_score=500, flag_count=2),
        ]

        class FC:
            def list_challenges(self):
                return chans

        drv.client = FC()
        with mock.patch("time.sleep"):
            drv._prepare_second_pass()
        codes = [c.unique_code for c in drv._queue]
        self.assertEqual(codes, ["p_high", "p_low", "h_high"])


class PartialNote(unittest.TestCase):
    def test_note_mentions_flags_and_remaining(self):
        note = Driver._partial_note(["flag{a}", "flag{b}"], 2)
        self.assertIn("flag{a}", note)
        self.assertIn("Remaining flags to find: 2", note)
        self.assertIn("Do NOT repeat", note)


class _ListingLLM:
    """Calls list_dir forever (never yields flag-shaped output unless dirs have it)."""

    def __init__(self, paths=None):
        self.n = 0
        self.paths = list(paths or ["."])

    def chat(self, messages, tools=None, **kw):
        self.n += 1
        idx = min(self.n - 1, len(self.paths) - 1)
        return {"role": "assistant", "content": "",
                "tool_calls": [{"id": f"c{self.n}", "type": "function",
                                "function": {"name": "list_dir",
                                             "arguments": json.dumps(
                                                 {"path": self.paths[idx]})}}]}


class EarlyExit(unittest.TestCase):
    def _ex(self):
        work, state = _tmpdirs()
        return ToolExecutor(work, state), work

    def test_no_info_exits_before_step_cap(self):
        ex, _ = self._ex()
        try:
            llm = _ListingLLM(["."])
            solver = Solver(llm, ex, "c1", no_info_exit_steps=5)
            ch = Challenge(unique_code="c1", flag_count=1)
            res = solver.solve(ch, ["127.0.0.1:9"], "", time.time() + 60, 50)
            self.assertEqual(res["steps"], 5)
            self.assertEqual(llm.n, 5)
            self.assertTrue(res["stopped_early"])
        finally:
            ex.shutdown_background()

    def test_new_flag_clue_resets_the_counter(self):
        ex, work = self._ex()
        # 两个目录各放一个 flag 形状文件名：先 d1 → d2 制造两次新线索
        for d, name in (("d1", "flag{aaa}.txt"), ("d2", "flag{bbb}.txt")):
            os.makedirs(os.path.join(work, d), exist_ok=True)
            with open(os.path.join(work, d, name), "w", encoding="utf-8") as fh:
                fh.write("x")
        try:
            llm = _ListingLLM(["d1", "d1", "d2", "d1", "d1", "d1", "d1",
                               "d1", "d1", "d1"])
            solver = Solver(llm, ex, "c2", no_info_exit_steps=4)
            ch = Challenge(unique_code="c2", flag_count=1)
            res = solver.solve(ch, ["127.0.0.1:9"], "", time.time() + 60, 50)
            # 最后一次新线索在第 3 步 -> 第 7 步早停（而不是第 4 步）
            self.assertGreater(res["steps"], 4)
            self.assertLessEqual(res["steps"], 8)
            self.assertTrue(res["stopped_early"])
        finally:
            ex.shutdown_background()

    def test_disabled_when_zero(self):
        ex, _ = self._ex()
        try:
            llm = _ListingLLM(["."])
            solver = Solver(llm, ex, "c3")       # 默认 0 = 关闭
            ch = Challenge(unique_code="c3", flag_count=1)
            res = solver.solve(ch, ["127.0.0.1:9"], "", time.time() + 60, 6)
            self.assertEqual(res["steps"], 6)
            self.assertFalse(res["stopped_early"])
        finally:
            ex.shutdown_background()


class NewConfigKnobs(unittest.TestCase):
    KEYS = ["AGENT_FIRST_PASS_MIN", "AGENT_FIRST_PASS_MAX",
            "AGENT_MAX_ATTEMPTS_ZERO", "AGENT_NO_INFO_EXIT_STEPS",
            "AGENT_PARTIAL_RECOVERY_EXTRA", "AGENT_PARTIAL_BUDGET_MULT"]

    def test_env_parsing_and_clamps(self):
        old = {k: os.environ.get(k) for k in self.KEYS}
        try:
            os.environ.update({
                "AGENT_FIRST_PASS_MIN": "4",
                "AGENT_FIRST_PASS_MAX": "7",
                "AGENT_MAX_ATTEMPTS_ZERO": "2",
                "AGENT_NO_INFO_EXIT_STEPS": "18",
                "AGENT_PARTIAL_RECOVERY_EXTRA": "8",
                "AGENT_PARTIAL_BUDGET_MULT": "1.8",
            })
            cfg = Config.from_env()
            self.assertEqual(cfg.first_pass_min, 4)
            self.assertEqual(cfg.first_pass_max, 7)
            self.assertEqual(cfg.max_attempts_zero, 2)
            self.assertEqual(cfg.no_info_exit_steps, 18)
            self.assertEqual(cfg.partial_recovery_extra, 8)
            self.assertAlmostEqual(cfg.partial_budget_mult, 1.8)
            # 夹逼：max < min 被抬到 min；mult < 1 被抬到 1
            os.environ.update({"AGENT_FIRST_PASS_MIN": "12",
                               "AGENT_FIRST_PASS_MAX": "3",
                               "AGENT_PARTIAL_BUDGET_MULT": "0.5"})
            cfg2 = Config.from_env()
            cfg2.validate()
            self.assertEqual(cfg2.first_pass_max, cfg2.first_pass_min)
            self.assertEqual(cfg2.partial_budget_mult, 1.0)
        finally:
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v


if __name__ == "__main__":
    unittest.main()
