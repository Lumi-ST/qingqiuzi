"""run_report.py 报表页：三件套齐全出全页 / 缺件降级不炸 / CLI 端到端。"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import run_report  # noqa: E402


def _full_state(d):
    results = {
        "c1": {"code": "c1", "status": "solved", "steps": 42,
               "flags": ["flag{a}"],
               "routes": [{"category": "source-audit",
                           "question": "audit the source",
                           "summary": "1 flag(s) accepted, 12 steps",
                           "artifactPaths": ["notes_c1.md"],
                           "expectedOutput": "flag"}]},
        "c2": {"code": "c2", "status": "partial", "steps": 17,
               "flags": []},
    }
    events = [
        {"ts": 1000.0, "event": "run_start"},
        {"ts": 1001.0, "event": "challenge_started", "code": "c1"},
        {"ts": 1010.0, "event": "flag_candidate", "code": "c1",
         "flag": "flag{a}"},
        {"ts": 1011.0, "event": "flag_verdict", "code": "c1",
         "correct": True, "awarded": 100, "progress": "1/1"},
        {"ts": 1020.0, "event": "cockpit_fanout", "code": "c1",
         "routes": 2, "categories": ["source-audit", "inject-data"],
         "budget_s": 300},
        {"ts": 1030.0, "event": "range_restarted", "code": "c2"},
        {"ts": 1040.0, "event": "hint_used", "code": "c2"},
        {"ts": 1050.0, "event": "run_end", "solved": 1, "total": 2,
         "elapsed_s": 50.0, "stop_reason": "sweeps_done"},
    ]
    summary = {"solved": 1, "touched": 2, "elapsed_min": 0.8,
               "stop_reason": "sweeps_done", "llm_tokens_in": 12345,
               "llm_tokens_out": 678,
               "llm_tokens_by_model": {"deepseek-v4.1-flash-1214":
                                       {"in": 12345, "out": 678}},
               "hail_mary_submits": 3}
    with open(os.path.join(d, "results.json"), "w", encoding="utf-8") as fh:
        json.dump(results, fh, ensure_ascii=False)
    with open(os.path.join(d, "events.jsonl"), "w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, ensure_ascii=False) + "\n")
    with open(os.path.join(d, "summary.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, ensure_ascii=False)
    return results, events, summary


class TestRunReport(unittest.TestCase):
    def test_full_state_renders_everything(self):
        d = tempfile.mkdtemp(prefix="tsec-report-")
        _full_state(d)
        out = os.path.join(d, "run_report.html")
        html = run_report.generate(d, out)
        self.assertTrue(os.path.exists(out))
        # 汇总卡片
        self.assertIn("sweeps_done", html)
        self.assertIn("12,345", html)          # tokens_in 千分位
        self.assertIn("deepseek-v4.1-flash-1214", html)
        # 得分曲线（2 个以上 correct verdict 才有——这里 1 个，应降级提示）
        self.assertIn("curve-empty", html)
        # 逐题卡片 + 驾驶舱契约
        self.assertIn("source-audit", html)
        self.assertIn("1 flag(s) accepted, 12 steps", html)
        self.assertIn("c2", html)
        # 时间线数据内嵌
        self.assertIn("cockpit_fanout", html)
        self.assertIn("range_restarted", html)

    def test_score_curve_needs_two_points(self):
        pts = run_report._score_curve([
            {"ts": 1.0, "event": "flag_verdict", "correct": True,
             "awarded": 100},
            {"ts": 2.0, "event": "flag_verdict", "correct": True,
             "awarded": 50},
            {"ts": 3.0, "event": "flag_verdict", "correct": False,
             "awarded": 0},
        ])
        self.assertEqual(len(pts), 2)
        self.assertEqual([p[1] for p in pts], [100, 150])
        svg = run_report._svg_curve(pts)
        self.assertIn("<svg", svg)
        self.assertIn("polyline", svg)

    def test_partial_state_degrades_not_crashes(self):
        d = tempfile.mkdtemp(prefix="tsec-report2-")
        with open(os.path.join(d, "results.json"), "w", encoding="utf-8") as fh:
            json.dump({"c9": {"code": "c9", "status": "partial",
                              "flags": [], "steps": 3}}, fh)
        # events.jsonl / summary.json 全缺 -> 降级不炸
        out = os.path.join(d, "r.html")
        html = run_report.generate(d, out)
        self.assertIn("c9", html)
        self.assertIn("curve-empty", html)
        self.assertIn("0", html)   # touched 降级计数仍在

    def test_cli_end_to_end(self):
        d = tempfile.mkdtemp(prefix="tsec-report3-")
        _full_state(d)
        out = os.path.join(d, "report.html")
        rc = run_report.main(["--state", d, "--out", out])
        self.assertEqual(rc, 0)
        self.assertTrue(os.path.exists(out))
        # state 目录不存在 -> rc 2
        rc = run_report.main(["--state", os.path.join(d, "nope"),
                              "--out", out])
        self.assertEqual(rc, 2)

    def test_bad_event_lines_tolerated(self):
        d = tempfile.mkdtemp(prefix="tsec-report4-")
        _full_state(d)
        with open(os.path.join(d, "events.jsonl"), "a", encoding="utf-8") as fh:
            fh.write("{broken json\n")
            fh.write("\n")
            fh.write('{"ts": 9.0, "event": "run_end"}\n')
        results, events, _ = run_report.load_state(d)
        self.assertEqual(len(events), 9)   # 8 好行 + 1 好行，坏行跳过


if __name__ == "__main__":
    unittest.main(verbosity=2)