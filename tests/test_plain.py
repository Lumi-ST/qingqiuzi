"""人话层（src/plain.py）的行为钉子。

这层的全部价值在"人读得懂"，所以钉子钉的是**可读性约束**：行话必须跟着
解释、每条必须有"为什么要紧"和"怎么办"、排序必须最坏的在前、同一件事不
许报三遍。措辞漂移不会炸测试，但结构塌了会。
"""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "src"))

import plain                                                # noqa: E402


class ReviewBasics(unittest.TestCase):
    def test_findings_are_sorted_worst_first(self):
        notes = plain.review("port 3306 open\nadmin:admin\nIndex of /")
        self.assertGreater(len(notes), 1)
        ranks = [n.rank() for n in notes]
        self.assertEqual(ranks, sorted(ranks),
                         "最坏的必须排第一——顶部只给人看一条")

    def test_a_rule_fires_at_most_once(self):
        """同一件事在账本里被记三次，不该报三遍。"""
        text = "\n".join(["Apache/2.4.49", "Apache/2.4.50", "Apache 2.4.49"])
        hits = [n for n in plain.review(text) if "版本号" in n.what]
        self.assertEqual(len(hits), 1)

    def test_empty_evidence_yields_nothing(self):
        self.assertEqual(plain.review(""), [])
        self.assertEqual(plain.review(None), [])
        self.assertEqual(plain.review("   \n\t "), [])

    def test_garbage_never_raises(self):
        """这层是给人看的，不该带崩出报告。"""
        self.assertIsInstance(plain.review(12345), list)   # 连非字符串都不炸
        self.assertIsInstance(plain.verdict(None), str)
        self.assertTrue(plain.verdict([]))
        self.assertIsInstance(plain.evidence_table(None), list)


class PlainSentences(unittest.TestCase):
    def test_port_jargon_is_always_explained(self):
        """说了端口号就得说它是什么——普通人不知道 3306 是数据库。"""
        notes = plain.review("port 3306 open")
        hit = next((n for n in notes if "3306" in n.what), None)
        self.assertIsNotNone(hit, "3306 应该被认出来")
        self.assertIn("数据库", hit.what)
        self.assertTrue(hit.matters.strip(), "少了「为什么要紧」")
        self.assertTrue(hit.todo.strip(), "少了「怎么办」")

    def test_level_labels_are_human(self):
        for lvl, label in plain.LEVEL_LABEL.items():
            self.assertIn(lvl, plain.LEVELS)
            self.assertFalse(label.isascii(),
                             f"{lvl} 的标签不是人话：{label!r}")

    def test_every_rule_is_wellformed(self):
        for pat, lvl, what, matters, todo in plain.RULES:
            self.assertIn(lvl, plain.LEVELS, f"要紧度不在表里：{pat}")
            self.assertTrue(what.strip(), f"「发现了什么」是空的：{pat}")
            self.assertTrue(matters.strip(), f"「为什么」是空的：{pat}")
            re.compile(pat, re.I)          # 正则本身不能炸

    def test_note_line_reads_as_one_sentence(self):
        n = plain.Note("warn", "目录能被直接列出来", "文件名全摊开了",
                       "关掉目录索引")
        line = n.line()
        self.assertIn("【要处理】", line)
        self.assertIn("建议：", line)
        self.assertEqual(line.count("\n"), 0)


class Verdict(unittest.TestCase):
    def test_verdict_points_at_the_worst_finding(self):
        notes = plain.review("admin:admin default login\n3306 open")
        self.assertTrue(any(n.level == "bad" for n in notes),
                        "样例证据本该触发一条 bad")
        v = plain.verdict(notes)
        self.assertIn("要紧", v)
        self.assertTrue(any(n.what in v for n in notes),
                        "总评该点到具体那条，不能只说数量")

    def test_quiet_target_gets_a_next_step(self):
        """没发现东西时别只说"没有"，要给下一步。"""
        v = plain.verdict([])
        self.assertIn("换条路", v)

    def test_all_good_still_reads_as_a_verdict(self):
        notes = [plain.Note("ok", "网页走 HTTPS", "中间是加密的")]
        v = plain.verdict(notes)
        self.assertTrue(v)
        self.assertNotIn("要紧", v)


class EvidenceTable(unittest.TestCase):
    def test_table_shape_is_four_strings_per_row(self):
        rows = plain.evidence_table(plain.review("Index of / backup.zip"))
        self.assertTrue(rows)
        for row in rows:
            self.assertEqual(len(row), 4)
            self.assertTrue(all(isinstance(c, str) for c in row))

    def test_table_of_nothing_is_empty(self):
        self.assertEqual(plain.evidence_table([]), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)