"""防呆层（src/guard.py）的行为钉子。

钉的是"打错方向"这件事：地址写歪了要收拾并说清楚，预算太小要明确讲，
报告要交代凭什么。措辞可以改，**行为**不能塌。
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "src"))

import guard                                                 # noqa: E402
import plain                                                 # noqa: E402


class TargetFixups(unittest.TestCase):
    """写歪的地址：收拾 + 说清楚收拾了什么。"""

    def test_strips_wrapping_punctuation(self):
        t = guard.normalise_target('  "https://10.0.0.5/"  ')
        self.assertEqual(t.value, "https://10.0.0.5/")
        self.assertTrue(t.changed)
        self.assertTrue(t.hints)

    def test_restores_missing_slashes_after_scheme(self):
        t = guard.normalise_target("http:/10.0.0.5")
        self.assertEqual(t.value, "http://10.0.0.5")
        self.assertTrue(any("//" in h for h in t.hints), t.hints)

    def test_lowercases_scheme(self):
        t = guard.normalise_target("HTTPS://10.0.0.5/")
        self.assertTrue(t.value.startswith("https://"), t.value)

    def test_collapses_repeated_slashes(self):
        t = guard.normalise_target("https://10.0.0.5///")
        self.assertEqual(t.value, "https://10.0.0.5")

    def test_collapses_repeated_slashes_in_path(self):
        """路径中间的 ///admin 也要收——大写协议 + 多斜杠是最常见的手滑组合。"""
        t = guard.normalise_target("HTTPS://10.0.0.5///admin")
        self.assertEqual(t.value, "https://10.0.0.5/admin")
        self.assertTrue(any("斜杠" in h for h in t.hints), t.hints)
        self.assertIn("小写", " ".join(t.hints), t.hints)

    def test_keeps_single_path_slashes(self):
        t = guard.normalise_target("https://10.0.0.5/a/b/c")
        self.assertEqual(t.value, "https://10.0.0.5/a/b/c")
        self.assertEqual(t.hints, [])

    def test_fixes_stray_dots_in_hostname(self):
        t = guard.normalise_target("https://10.0.0..5/")
        self.assertIn("10.0.0.5", t.value)

    def test_clean_url_is_left_alone(self):
        """最干净的情况：不改、不啰嗦。防呆不该变成噪音。"""
        t = guard.normalise_target("https://10.0.0.5/login")
        self.assertEqual(t.value, "https://10.0.0.5/login")
        self.assertEqual(t.hints, [])
        self.assertTrue(t.ok)
        self.assertFalse(t.changed)


class TargetKinds(unittest.TestCase):
    """地址类型决定提示措辞——这是"简单"的部分。"""

    def test_bare_port_explains_the_fallback(self):
        t = guard.normalise_target("10.0.0.5:8080")
        self.assertEqual(t.kind, "bare_port")
        self.assertTrue(any("http" in h for h in t.hints), t.hints)

    def test_bare_host_explains_the_fallback(self):
        t = guard.normalise_target("web.example.com")
        self.assertEqual(t.kind, "bare_host")
        self.assertTrue(any("端口" in h for h in t.hints), t.hints)

    def test_loopback_warns_about_the_container(self):
        """容器里打 localhost 是最常见的栽法——写不写协议都要提醒。"""
        for raw in ("http://localhost:8080", "localhost:8080", "localhost"):
            t = guard.normalise_target(raw)
            self.assertEqual(t.kind, "loopback", raw)
            self.assertTrue(any("容器自己" in h for h in t.hints), (raw, t.hints))

    def test_prose_is_flagged_but_not_blocked(self):
        t = guard.normalise_target("打一下那台服务器")
        self.assertEqual(t.kind, "weird")
        self.assertFalse(t.ok)
        self.assertTrue(t.hints)

    def test_empty_target(self):
        t = guard.normalise_target("   ")
        self.assertFalse(t.ok)
        self.assertEqual(t.value, "")

    def test_credentials_in_url_are_noted(self):
        t = guard.normalise_target("http://admin:s3cret@10.0.0.5/")
        self.assertTrue(any("账号密码" in h for h in t.hints), t.hints)
        self.assertNotEqual(t.kind, "weird")


class DescribeTarget(unittest.TestCase):
    def test_shows_the_original_when_changed(self):
        t = guard.normalise_target("http:/10.0.0.5")
        out = guard.describe_target(t)
        self.assertIn("http://10.0.0.5", out)
        self.assertIn("http:/10.0.0.5", out)      # 原样也要看得见

    def test_clean_target_shows_only_itself(self):
        t = guard.normalise_target("https://10.0.0.5/")
        self.assertEqual(guard.describe_target(t), "https://10.0.0.5/")

    def test_empty(self):
        self.assertIn("没有地址", guard.describe_target(guard.Target()))


class BudgetNote(unittest.TestCase):
    def test_default_budget_is_not_nagged(self):
        """0 = 用配置默认值，这时候报"预算太小"是噪音。"""
        self.assertEqual(guard.budget_note(0), [])
        self.assertEqual(guard.budget_note(60), [])

    def test_quick_look_is_called_out(self):
        notes = guard.budget_note(2)
        self.assertTrue(notes)
        self.assertTrue(any("看一眼" in n for n in notes), notes)

    def test_shallow_budget_is_called_out(self):
        notes = guard.budget_note(6)
        self.assertTrue(any("扫一轮" in n for n in notes), notes)

    def test_few_steps_is_called_out(self):
        notes = guard.budget_note(60, 5)
        self.assertTrue(any("步数上限" in n for n in notes), notes)

    def test_unreadable_budget(self):
        self.assertTrue(guard.budget_note("abc"))


class MethodSection(unittest.TestCase):
    def test_reports_scope_method_and_rationale(self):
        notes = plain.review("3306 open\nadmin:admin\nIndex of /")
        lines = guard.method_section(
            guard.normalise_target("https://10.0.0.5/"), "体检", 30, 90,
            ["flag{a}", "admin:admin"], notes)
        body = "\n".join(lines)
        self.assertIn("## 范围与方法", body)
        self.assertIn("https://10.0.0.5/", body)
        self.assertIn("证据来源", body)
        self.assertIn("没打到的不算", body)          # 局限要写明
        for label in ("要紧", "要处理", "留意", "没问题"):
            self.assertIn(label, body)               # 严重度口径要交代
        self.assertIn("本轮计数", body)

    def test_budget_warning_survives_into_the_report(self):
        lines = guard.method_section(guard.Target("x", "x"), "", 1, 3, [], [])
        self.assertTrue(any("预算提醒" in ln for ln in lines), lines)

    def test_no_findings_still_reads(self):
        body = "\n".join(guard.method_section(
            guard.normalise_target("10.0.0.5"), "", 0, 0, [], []))
        self.assertIn("## 范围与方法", body)
        self.assertIn("配置默认值", body)


class NeverRaises(unittest.TestCase):
    """这层是给人兜底的，不该自己成为新的失败点。"""

    def test_garbage_in_garbage_out(self):
        for bad in (None, 0, 123, [], {}, object(), "   "):
            t = guard.normalise_target(bad)
            self.assertIsInstance(t.value, str)
            self.assertIsInstance(guard.describe_target(t), str)
            self.assertIsInstance(guard.budget_note(bad, bad), list)
            self.assertIsInstance(guard.method_section(
                t, bad, bad, bad, bad, bad), list)

    def test_method_section_tolerates_hostile_notes(self):
        class Weird:
            level = None
        lines = guard.method_section(None, None, None, None, None, [Weird()])
        self.assertIn("## 范围与方法", "\n".join(lines))


if __name__ == "__main__":
    unittest.main(verbosity=2)
