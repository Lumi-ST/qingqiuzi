"""findings 模型：一条发现要有档位、类别、位置、证据、修复建议。

专家 review 的核心改造是「目标模型从 flag 换成 findings + 证据 + 严重度 +
修复建议」。管道本来就在，缺的是 report_flag 的入参形状——所以这里钉的是
新形状：字段归一化、去重口径、复核交叉校验、以及出表。
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "src"))

import findings as fd                                         # noqa: E402


class Severity(unittest.TestCase):
    def test_canonical_and_aliases(self):
        self.assertEqual(fd.normalise_severity("critical"), "critical")
        self.assertEqual(fd.normalise_severity("CRIT"), "critical")
        self.assertEqual(fd.normalise_severity("High"), "high")
        self.assertEqual(fd.normalise_severity("中"), "medium")
        self.assertEqual(fd.normalise_severity("要紧"), "critical")
        self.assertEqual(fd.normalise_severity("informational"), "info")

    def test_unknown_is_not_guessed(self):
        """猜出来的严重度是误报的主要来源：认不出就当没给。"""
        self.assertEqual(fd.normalise_severity(""), "")
        self.assertEqual(fd.normalise_severity("挺严重的"), "")
        self.assertEqual(fd.normalise_severity(None), "")

    def test_label_reuses_plain(self):
        import plain
        self.assertEqual(fd.label("critical"), plain.LEVEL_LABEL["bad"])
        self.assertEqual(fd.label(""), "没判")

    def test_rank_puts_unknown_last(self):
        self.assertGreater(fd.rank(""), fd.rank("info"))
        self.assertLess(fd.rank("critical"), fd.rank("low"))


class FindingShape(unittest.TestCase):
    def test_fields_are_cleaned_and_clipped(self):
        f = fd.Finding("c1", "  flag{x}  ", kind="  SQLi ",
                       severity="HIGH", where="  /login\n?id=  ",
                       evidence="e" * 5000, fix="f" * 5000)
        self.assertEqual(f.flag, "flag{x}")
        self.assertEqual(f.kind, "sqli")
        self.assertEqual(f.severity, "high")
        self.assertEqual(f.where, "/login ?id=")
        self.assertLessEqual(len(f.evidence), 600)
        self.assertLessEqual(len(f.fix), 400)

    def test_title_prefers_kind_and_where(self):
        f = fd.Finding(flag="flag{x}", kind="sqli", where="/login?id=")
        self.assertEqual(f.title, "sqli · /login?id=")

    def test_title_survives_an_empty_finding(self):
        self.assertIn("没写是什么", fd.Finding().title)

    def test_line_says_how_to_fix_and_admits_when_it_cant(self):
        f = fd.Finding(flag="x", kind="rce", severity="high",
                       where="/upload", evidence="uid=0(root)")
        line = f.line()
        self.assertIn("凭什么", line)
        self.assertIn("怎么修：没给", line)

    def test_table_row_escapes_pipes(self):
        f = fd.Finding(flag="x", kind="a|b", where="p|q")
        self.assertNotIn(" a|b ", f.table_row())
        self.assertIn("\\|", f.table_row())


class Dedup(unittest.TestCase):
    def test_same_hole_three_writings_is_one(self):
        """同一处洞模型常报成三种写法：按 (位置, 类别, 载荷) 归一化。"""
        fs = fd.Findings()
        fs.add("c1", "flag{X}", {"where": "/login", "kind": "sqli"})
        fs.add("c1", "FLAG{x}", {"where": "/login", "kind": "sqli"})
        fs.add("c2", "flag{x}", {"where": "/login", "kind": "sqli"})
        self.assertEqual(len(fs), 1)
        self.assertTrue(next(iter(fs)).dup)

    def test_different_parameter_is_a_different_finding(self):
        fs = fd.Findings()
        fs.add("c1", "flag{a}", {"where": "/p?id=", "kind": "sqli"})
        fs.add("c1", "flag{b}", {"where": "/p?cat=", "kind": "sqli"})
        self.assertEqual(len(fs), 2)

    def test_missing_fields_get_backfilled(self):
        """已有那条信息更全就不覆盖；缺的字段这次补上。"""
        fs = fd.Findings()
        fs.add("c1", "flag{x}", {"where": "/login"})
        fs.add("c1", "flag{x}", {"where": "/login", "severity": "high",
                                 "fix": "参数化查询"})
        one = next(iter(fs))
        self.assertEqual(len(fs), 1)
        self.assertEqual(one.severity, "high")
        self.assertEqual(one.fix, "参数化查询")

    def test_empty_flag_is_not_recorded(self):
        fs = fd.Findings()
        fs.add("c1", "")
        self.assertEqual(len(fs), 0)

    def test_legacy_two_arg_call_still_works(self):
        """平台版：report_flag(flag) 一个字段都不给，行为与旧版一致。"""
        fs = fd.Findings()
        fs.add("c1", "flag{a}")
        self.assertEqual(fs.texts, ["flag{a}"])
        self.assertEqual(fs.counts()["未判"], 1)


class Review(unittest.TestCase):
    def test_overclaimed_severity_is_flagged(self):
        """模型爱把一切都报成「要紧」，证据往往只支持「留意」——复核是误报率的抓手。"""
        f = fd.Finding(flag="x", kind="info", severity="critical",
                       where="/", evidence="只有 80 端口，没看到 HTTPS")
        self.assertTrue(f.needs_review())

    def test_matching_severity_is_quiet(self):
        f = fd.Finding(flag="x", kind="rce", severity="high",
                       where="/upload", evidence="uid=0(root) gid=0(root)")
        self.assertEqual(f.needs_review(), "")

    def test_no_severity_means_no_review(self):
        f = fd.Finding(flag="x", where="/a")
        self.assertEqual(f.needs_review(), "")

    def test_reviews_are_listed_for_the_report(self):
        fs = fd.Findings()
        fs.add("c1", "x", {"severity": "critical", "where": "/",
                           "kind": "info",
                           "evidence": "只有 80 端口，没看到 HTTPS"})
        self.assertEqual(len(fs.reviews()), 1)


class Output(unittest.TestCase):
    def _some(self):
        fs = fd.Findings()
        fs.add("c1", "flag{rce}", {"kind": "rce", "severity": "critical",
                                   "where": "/upload", "evidence": "uid=0",
                                   "fix": "上传目录去掉执行位"})
        fs.add("c1", "flag{idor}", {"kind": "idor", "severity": "medium",
                                    "where": "/api/order/123",
                                    "evidence": "换个 id 看到别人的单"})
        return fs

    def test_ranked_worst_first(self):
        fs = self._some()
        self.assertEqual(next(iter(fs.ranked())).severity, "critical")

    def test_table_has_all_five_columns(self):
        rows = self._some().table()
        self.assertIn("怎么修", rows[0])
        self.assertEqual(len(rows), 2 + 2)

    def test_summary_counts_and_duplicates(self):
        fs = self._some()
        fs.add("c2", "flag{rce}", {"kind": "rce", "severity": "critical",
                                   "where": "/upload"})
        text = fs.summary()
        self.assertIn("共 2 条发现", text)      # rce + idor，第三条并进去了
        self.assertIn("重复确认", text)

    def test_empty_summary_reads(self):
        self.assertIn("0 条", fd.Findings().summary())

    def test_lines_for_the_human_table(self):
        self.assertTrue(self._some().lines())

    def test_fully_empty_row_does_not_reach_the_table(self):
        """五栏全空的一条都不该出表。

        write_report 的注释一直这么写着，可 table() 原来只滤"一行都没有"。
        本地演示实测：模型报两条裸载荷（没有 kind/where/evidence/fix）就出
        两行 `| 没判 | — | — | — | — |`——报告写了但没人能照着做。
        """
        fs = self._some()
        fs.add("c1", "flag{hunter2}", {})                      # 五栏全空
        fs.add("c1", "db_pass='hunter2'", {})
        rows = fs.table()
        self.assertEqual(len(rows), 2 + 2)                     # 只剩真发现
        self.assertNotIn("| 没判 | — | — | — | — |", rows)

    def test_one_filled_column_is_enough_to_stay(self):
        """只填了一栏也算发现——滤的是全空，不是稀疏。"""
        fs = fd.Findings()
        fs.add("c1", "flag{x}", {"where": "/admin"})
        rows = fs.table()
        self.assertEqual(len(rows), 3)
        self.assertIn("/admin", rows[2])

    def test_severity_alone_does_not_rescue_an_empty_row(self):
        """档位是 table_row 的占位列，不算"有内容"——否则过滤形同虚设。"""
        fs = fd.Findings()
        fs.add("c1", "flag{x}", {"severity": "high"})
        self.assertEqual(fs.table(), [])

    def test_all_empty_yields_no_table_at_all(self):
        """整份都没有实料时宁可不画表，别给客户一张空骨架。"""
        fs = fd.Findings()
        fs.add("c1", "flag{x}", {})
        self.assertEqual(fs.table(), [])

    def test_as_dict_roundtrip(self):
        d = next(iter(self._some())).as_dict()
        self.assertEqual(set(d), {"flag", "kind", "severity", "where",
                                  "evidence", "fix", "code"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
