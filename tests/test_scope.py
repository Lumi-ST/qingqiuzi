"""授权范围闸门：解析、匹配、挡下、以及"挡下了还要看得见"。

专家 review 的原话是**安全闸门要落在工具/网络层，光靠提示词不行**——
所以这里钉的不只是 Scope 的算术，还有 ToolExecutor 上三个出网口
（http / tcp / shell）真的会挡，且挡下的理由是人话。
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "src"))

import scope as sc                                            # noqa: E402


class HostOf(unittest.TestCase):
    def test_urls_and_ports(self):
        self.assertEqual(sc.host_of("https://10.0.0.5/admin"), "10.0.0.5")
        self.assertEqual(sc.host_of("10.0.0.5:8080"), "10.0.0.5")
        self.assertEqual(sc.host_of("HTTP://Web.Example.COM/x"), "web.example.com")
        self.assertEqual(sc.host_of("user:pw@10.0.0.5:443/x"), "10.0.0.5")

    def test_ipv6_literal(self):
        self.assertEqual(sc.host_of("[::1]:8080"), "::1")

    def test_never_raises(self):
        for raw in ("", None, "://", "http://", 12345, ["a"]):
            self.assertIsInstance(sc.host_of(raw), str)


class Parsing(unittest.TestCase):
    def test_wildcard_is_open(self):
        self.assertTrue(sc.Scope(["*"]).open)
        self.assertTrue(sc.Scope(["10.0.0.5", "*"]).open)

    def test_empty_scope_is_open_and_says_so(self):
        s = sc.Scope([])
        self.assertTrue(s.open)
        self.assertIn("没设范围", s.describe())

    def test_cidr(self):
        s = sc.Scope(["10.0.0.0/24"])
        self.assertTrue(s.matches("10.0.0.7"))
        self.assertFalse(s.matches("10.0.1.7"))
        self.assertTrue(s.cidr_ok("10.0.0.0/25"))      # 与范围有交集

    def test_domain_covers_subdomains_and_itself(self):
        s = sc.Scope(["example.com"])
        self.assertTrue(s.matches("example.com"))
        self.assertTrue(s.matches("www.example.com"))
        self.assertFalse(s.matches("notexample.com"))

    def test_wildcard_domain(self):
        s = sc.Scope(["*.internal.example.com"])
        self.assertTrue(s.matches("a.internal.example.com"))
        self.assertFalse(s.matches("internal.example.com"))

    def test_loopback_is_always_in(self):
        """容器自己是执行者，不是"范围外的资产"。"""
        s = sc.Scope(["10.0.0.5"])
        for h in ("localhost", "127.0.0.1", "::1"):
            self.assertTrue(s.matches(h), h)

    def test_unparseable_specs_are_skipped_not_fatal(self):
        s = sc.Scope(["10.0.0.5", "这看起来不像地址", ""])
        self.assertEqual([r.value for r in s.rules], ["10.0.0.5"])
        self.assertEqual(s.skipped, ["这看起来不像地址"])
        self.assertIn("认不出的写法", s.describe())

    def test_specs_accept_a_comma_string(self):
        s = sc.Scope("10.0.0.5, 10.1.0.0/16")
        self.assertEqual(len(s.rules), 2)

    def test_hostname_scope_also_matches_its_addresses(self):
        """靶机写域名、模型直接打解析出来的 IP —— 同一种资产，别自己挡自己。"""
        s = sc.Scope(["localhost"])
        self.assertTrue(s.matches("127.0.0.1"))


class CheckAndAudit(unittest.TestCase):
    def test_check_gives_a_human_reason(self):
        s = sc.Scope(["10.0.0.5"])
        ok, reason = s.check("other.host")
        self.assertFalse(ok)
        self.assertIn("不在授权范围", reason)
        self.assertIn("10.0.0.5", reason)          # 说清范围是什么

    def test_reason_does_not_nest_parentheses(self):
        """`（范围：x（由靶机地址推出））` 读起来像绕口令——引用时只列范围本身。"""
        s = sc.Scope(["10.0.0.5"], derived=True)
        _, reason = s.check("other.host")
        self.assertEqual(reason.count("（"), 1)
        self.assertIn("范围：10.0.0.5）", reason)
        self.assertEqual(s.short(), "10.0.0.5")

    def test_escape_counter_dedupes(self):
        s = sc.Scope(["10.0.0.5"])
        for _ in range(3):
            s.note_escape("evil.example.com", "http")
        s.note_escape("cdn.example.net", "http")
        self.assertEqual(len(s.escapes), 2)
        self.assertEqual(s.lines()[1].count("次"), 1)

    def test_lines_for_the_report(self):
        s = sc.Scope(["10.0.0.5"])
        s.note_escape("evil.example.com")
        text = "\n".join(s.lines())
        self.assertIn("授权范围", text)
        self.assertIn("出圈尝试", text)
        self.assertIn("evil.example.com", text)

    def test_derived_scope_is_labelled(self):
        s = sc.Scope(["10.0.0.5"], derived=True)
        self.assertIn("由靶机地址推出", s.describe())

    def test_from_target(self):
        s = sc.from_target("https://10.0.0.5/admin")
        self.assertTrue(s.matches("10.0.0.5"))
        self.assertFalse(s.matches("10.0.0.6"))
        self.assertTrue(s.derived)

    def test_from_unparseable_target_is_open(self):
        """推不出范围就当不限：宁可不挡，别乱挡。"""
        self.assertTrue(sc.from_target("一句话说明").open)


class TextExtraction(unittest.TestCase):
    def test_hosts_in_commands(self):
        cmd = ('curl -k http://10.0.0.5/x; nmap -p- 10.0.0.6; '
               'ssh admin@db.internal; for h in 10.0.0.7 10.0.0.8; do nc $h 80; done')
        found = sc.hosts_in(cmd)
        for h in ("10.0.0.5", "10.0.0.6", "db.internal", "10.0.0.7", "10.0.0.8"):
            self.assertIn(h, found, cmd)

    def test_version_numbers_are_not_hosts(self):
        """主机名只在网络动词后认——否则 `--version=1.2` 之类全会被当主机。"""
        self.assertEqual(sc.hosts_in("openssl version && awk '{print $1}'"), [])

    def test_cidrs_in(self):
        self.assertEqual(sc.cidrs_in("nmap 10.0.0.0/24 -p- && x 1.2.3.0/28"),
                         ["10.0.0.0/24", "1.2.3.0/28"])

    def test_never_raises(self):
        for raw in ("", None, 42, ["nmap"]):
            self.assertIsInstance(sc.hosts_in(raw), list)
            self.assertIsInstance(sc.cidrs_in(raw), list)


class ExecutorGate(unittest.TestCase):
    """闸门真的接在工具层上了吗——三个出网口各钉一条。"""

    def setUp(self):
        from tools import ToolExecutor
        import tempfile
        self.dir = tempfile.mkdtemp(prefix="tsec-scope-")
        self.ex = ToolExecutor(self.dir, os.path.join(self.dir, ".state"),
                               scope=sc.Scope(["10.0.0.5"]))

    def test_http_refuses_out_of_scope_before_requesting(self):
        out = self.ex.http(url="http://other.example/x")
        self.assertIn("refused", out)
        self.assertIn("不在授权范围", out)
        self.assertEqual(len(self.ex.scope.escapes), 1)

    def test_http_allows_in_scope(self):
        # 连不上也要比"被挡"不一样：这里应该是网络错误，不是 refused
        out = self.ex.http(url="http://10.0.0.5:1/", timeout=2)
        self.assertNotIn("refused", out)

    def test_tcp_refuses_out_of_scope(self):
        out = self.ex.tcp("other.example", 80)
        self.assertIn("refused", out)

    def test_shell_refuses_a_command_aimed_elsewhere(self):
        out = self.ex.shell("nmap -p- 10.9.9.9")
        self.assertIn("refused", out)
        self.assertIn("10.9.9.9", out)

    def test_shell_allows_the_target(self):
        out = self.ex.shell("echo hi 10.0.0.5")
        self.assertNotIn("refused", out)

    def test_shell_cidr_with_overlap_passes(self):
        """nmap 扫一段是常规动作：有交集就放行，全不相交才挡。"""
        self.assertNotIn("refused",
                         self.ex.shell("echo 10.0.0.0/24"))
        self.assertIn("refused", self.ex.shell("echo 192.168.0.0/24"))

    def test_no_scope_means_no_gate(self):
        """平台版不传 scope：一个字节都不拦（五十题的并集当范围没意义）。"""
        import tempfile
        from tools import ToolExecutor
        d = tempfile.mkdtemp(prefix="tsec-noscope-")
        ex = ToolExecutor(d, os.path.join(d, ".state"))
        self.assertIsNone(ex.scope)
        self.assertEqual(ex._gate("anywhere.example"), "")


if __name__ == "__main__":
    unittest.main(verbosity=2)
