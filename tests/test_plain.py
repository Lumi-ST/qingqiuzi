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


class TriedIsNotAFinding(unittest.TestCase):
    """三账本里的 TRIED 是"试过什么"，不是"发现了什么"。

    外部 review 实测：证据里整份三账本被全文正则扫过，于是
    `admin/admin -> fail` 报出"默认口令能进"、`GET /.git/HEAD -> 404`
    报出"代码仓库能被直接下到"——两条客户一查就倒的误报。
    """

    LEDGER = ("## ASSETS\n- 10.0.0.5:80 nginx\n"
              "## FACTS\n- [observed] 有登录页\n"
              "## TRIED\n"
              "- GET /.git/HEAD -> 404\n"
              "- admin/admin -> fail\n"
              "- sqlmap /login -> 403 wall\n")

    def _whats(self, text):
        return [n.what for n in plain.review(text)]

    def test_tried_section_is_not_scanned(self):
        only_tried = ("## TRIED\n- admin/admin -> fail\n"
                      "- GET /.env -> 404\n- mysql 3306 -> refused\n")
        self.assertEqual(self._whats(only_tried), [],
                         "纯试错记录不该报出任何发现")

    def test_dead_lines_are_dropped_everywhere(self):
        """失败行在哪个段都剔——包括模型写在 ASSETS 里的试错。"""
        text = ("## ASSETS\n- hydra admin -> fail\n"
                "- /server-status 开着\n")
        whats = self._whats(text)
        self.assertTrue(any("调试" in w for w in whats),
                        "活着的观测行还得报得出来")

    def test_observed_lines_survive(self):
        notes = plain.review(self.LEDGER)
        self.assertTrue(any("登录页" in n.what for n in notes))
        self.assertFalse(any("默认/常见账号密码" in n.what for n in notes),
                         "TRIED 里的 admin/admin -> fail 不是发现")
        self.assertFalse(any("代码仓库" in n.what for n in notes),
                         "TRIED 里的 .git/HEAD -> 404 不是发现")

    def test_observed_text_keeps_sections_and_drops_dead_lines(self):
        out = plain.observed_text(self.LEDGER)
        self.assertIn("## ASSETS", out)
        self.assertIn("10.0.0.5:80", out)
        self.assertNotIn("admin/admin", out)
        self.assertNotIn("sqlmap", out)

    def test_never_raises_on_garbage(self):
        self.assertIsInstance(plain.observed_text(None), str)
        self.assertIsInstance(plain.observed_text(42), str)


class PortAndStatusContext(unittest.TestCase):
    """裸数字不是端口、不是状态码。"""

    def test_bare_numbers_do_not_fire(self):
        text = ("Content-Length: 23\nDate: Mon, 21 Aug 2023 09:04:05\n"
                "took 500ms\ncode=401 attempts\nsize=3306\n")
        whats = [n.what for n in plain.review(text)]
        self.assertNotIn("Telnet 开着", whats)
        self.assertNotIn("FTP 开着", whats)
        self.assertNotIn("数据库的端口（3306）对外开着", whats)
        self.assertNotIn("程序报了错，而且错误信息印在页面上", whats)

    def test_port_shapes_do_fire(self):
        for text, want in (("3306/tcp open mysql", "数据库"),
                           ("open port 23 telnet", "Telnet"),
                           ("10.0.0.5:445 open", "文件共享"),
                           ("端口 6379 对外开放", "数据/缓存")):
            hit = [n.what for n in plain.review(text) if want in n.what]
            self.assertTrue(hit, f"{text!r} 该报出含「{want}」的那条")

    def test_status_shapes_do_fire(self):
        texts = ("HTTP/1.1 \" 500 Internal Server Error",
                 "status=401 Unauthorized",
                 "403 Forbidden")
        for t in texts:
            self.assertTrue(plain.review(t), f"{t!r} 一条都没报")

    def test_ssh_is_named_not_silent(self):
        # 22/SSH 是最常见的一扇门：报告里对着它一句话不说，读者会以为报告坏了。
        for text in ("开放 22/tcp，SSH 服务在跑", "22/tcp open ssh",
                     "ssh port 22 is open"):
            hit = [n.what for n in plain.review(text) if "SSH" in n.what]
            self.assertTrue(hit, f"{text!r} 该报出含「SSH」的那条")


class CookieAndHttps(unittest.TestCase):
    def test_set_cookie_without_httponly_fires(self):
        hit = [n for n in plain.review("Set-Cookie: session=abc123; Path=/")
               if "HttpOnly" in n.what]
        self.assertEqual(len(hit), 1, "缺 HttpOnly 的 Set-Cookie 该被报出来")

    def test_set_cookie_with_httponly_is_quiet(self):
        text = "Set-Cookie: session=abc123; Path=/; HttpOnly; Secure"
        self.assertFalse([n for n in plain.review(text) if "HttpOnly" in n.what])

    def test_plain_word_cookie_does_not_fire(self):
        """旧规则要求值里出现单词 cookie，于是有无 HttpOnly 都不命中。"""
        self.assertFalse([n for n in plain.review("a cookie jar is nice")
                          if "HttpOnly" in n.what])

    def test_http_only_when_no_https(self):
        self.assertTrue(any("没看到 HTTPS" in n.what
                            for n in plain.review("open port 80 / http")))

    def test_negated_https_mention_still_counts_as_missing(self):
        """「没看到 HTTPS」里也有 HTTPS 这个词——否定要先剔掉。"""
        self.assertTrue(any("没看到 HTTPS" in n.what
                            for n in plain.review("80 端口开着，没看到 HTTPS")))
        self.assertFalse(any("没看到 HTTPS" in n.what
                             for n in plain.review("https on 443")))


class TargetIsNotAPivot(unittest.TestCase):
    """靶机自己的地址不是"新出现的跳板线索"。"""

    def test_own_address_is_excluded(self):
        notes = plain.review("target 10.0.0.5:8080 up; Server: nginx",
                             exclude=["10.0.0.5:8080"])
        whats = [n.what for n in notes]
        self.assertNotIn("证据里出现了内网地址", whats)
        self.assertNotIn("出现了 地址:端口 形式的目标", whats)

    def test_new_address_still_fires(self):
        notes = plain.review("10.0.0.5:8080 up; internal 10.0.0.9:3306 open",
                             exclude=["10.0.0.5:8080"])
        whats = [n.what for n in notes]
        self.assertIn("证据里出现了内网地址", whats)
        self.assertIn("出现了 地址:端口 形式的目标", whats)

    def test_without_exclude_it_would_fire(self):
        notes = plain.review("target 10.0.0.5:8080 up")
        self.assertIn("出现了 地址:端口 形式的目标", [n.what for n in notes])


class DefaultCredentialWording(unittest.TestCase):
    def test_descriptive_text_does_not_fire(self):
        self.assertNotIn("用默认/常见账号密码就能进",
                         [n.what for n in plain.review("admin password policy")])

    def test_credential_pair_fires(self):
        for text in ("login admin:admin ok", "creds admin/admin",
                     "default password for user admin"):
            self.assertIn("用默认/常见账号密码就能进",
                          [n.what for n in plain.review(text)], text)

    def test_prefixed_credential_names_fire(self):
        """带前缀的凭据命名（db_pass / user_pass）必须命中。

        原正则只列裸 password/passwd/pwd，`db_pass='hunter2'` 一条不中——
        而这恰恰是客户一查就倒的典型条目。本地演示实测：报了发现，
        人话结论表里却没有它。
        """
        for text in ("db_pass='hunter2'", "user_pass = s3cr3t",
                     "mysql_secret: hunter2", "api_token=abc123"):
            self.assertIn("看到一串凭据/密钥",
                          [n.what for n in plain.review(text)], text)

    def test_bare_credential_still_fires(self):
        for text in ("password: hunter2", "passwd=hunter2",
                     "secret = abc", "token: abc"):
            self.assertIn("看到一串凭据/密钥",
                          [n.what for n in plain.review(text)], text)

    def test_assignment_shape_is_required(self):
        """只要求 `[: =]` 的赋值形状——裸提一个词不算凭据泄露。"""
        for text in ("the db_pass was mentioned", "mysql_pass hunter2",
                     "rotate your password", "token bucket algorithm"):
            self.assertNotIn("看到一串凭据/密钥",
                             [n.what for n in plain.review(text)], text)

    def test_bypass_does_not_count_as_pass(self):
        """左边界要挡掉 `bypass = 1`：里面含 "pass"，但不是口令。

        用 `\\b` 挡不住——`bypass` 里 pass 前面是字母，边界本来就不成立；
        而 `db_pass=` 里 pass 前面是下划线，`\\b` 也不成立。所以左边界必须
        是字符类否定，两个方向同时管住。
        """
        for text in ("SQL injection bypass = 1", "bypass=1", "bypassed"):
            self.assertNotIn("看到一串凭据/密钥",
                             [n.what for n in plain.review(text)], text)

    def test_no_stray_english_in_user_facing_text(self):
        """用户可见文案里不许夹英文单词（"sometimes" 真漏过一回）。

        协议名与产品名（HTTPS/SFTP/SSH）是行话本体，留着；这里抓的是
        **句子里混进来的英文虚词**——那才是"翻译翻一半"的痕迹。
        """
        for pat, lvl, what, matters, todo in plain.RULES:
            for field in (what, matters, todo):
                words = re.findall(r"[A-Za-z]{4,}", field)
                allowed = {"index", "listing", "directory", "self", "signed",
                           "sftp", "ssh", "encrypt", "let", "public",
                           "selfsigned", "internal", "server", "error",
                           "traceback", "stack", "trace", "syntax", "cookie",
                           "httponly", "secure", "https", "mysql", "postgres",
                           "mssql", "mongo", "elasticsearch", "redis",
                           "memcached", "smb", "samba", "rdp", "vnc",
                           "telnet", "ftp", "snmp", "rsync", "nfs", "login",
                           "required", "forbidden", "default", "credentials",
                           "password", "flag", "token", "api", "key"}
                stray = [w for w in words if w.lower() not in allowed]
                self.assertEqual(stray, [], f"用户可见文案夹了英文：{stray}")


class VerdictWording(unittest.TestCase):
    def test_all_ok_does_not_say_zero(self):
        notes = [plain.Note("ok", "网页走 HTTPS（443）", "中间是加密的", "保持")]
        v = plain.verdict(notes)
        self.assertNotIn("0 条", v)
        self.assertTrue(v)

    def test_info_count_is_stated(self):
        notes = [plain.Note("info", "FTP 开着", "老协议", "确认是否还需要")]
        self.assertIn("1 条留意项", plain.verdict(notes))


if __name__ == "__main__":
    unittest.main(verbosity=2)
