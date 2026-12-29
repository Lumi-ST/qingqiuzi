"""封装层（src/toolext.py）与 http 增强的行为钉子。

这批改动最大的风险不是"跑不起来"，而是"跑起来了但解析出空的"——上游
（ffuf/nuclei/nmap/sqlmap）一升版、输出格式一变，封装层就静默退化成空
清单。所以每个解析器都喂**真实形状**的样例输出，纯函数喂边界形状。

判据同上轮：每处修复都要能退回旧写法并 FAIL——下面的用例就是按这个
标准写的（缓存路径、降级人话、优先级提示、raw 路径透传都各有归属）。
"""
import base64
import hashlib
import hmac
import os
import shutil
import socket
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "src"))

import toolext                                            # noqa: E402
import tools                                              # noqa: E402
from toolext import ToolExtras, _b64url_json              # noqa: E402
from tools import ToolExecutor, _encode_multipart, _parse_raw  # noqa: E402


# --------------------------------------------------------------- 解析器
class Parsers(unittest.TestCase):
    def test_parse_ffuf_csv_shape(self):
        """位置 CSV `path,status,size`；exit= 行与重复要去掉。"""
        text = ("exit=0\n"
                "--- stdout ---\n"
                "/admin,200,534\n"
                "/login,302,10\n"
                "/admin,200,534\n"     # 重复：去重但保序
                "# comment\n"
                "garbage line\n")      # 两种形状都不认：跳过
        rows = toolext._parse_ffuf(text)
        self.assertEqual(rows, [("/admin", 200, 534), ("/login", 302, 10)])

    def test_parse_ffuf_real_csv_header(self):
        """探针验真的真 CSV：表头 FUZZ,url,…,status_code,content_length,…。
        路径取 url 列——FUZZ 列只是字典词，拿它当路径报表里全是半截。"""
        text = ("FUZZ,url,redirectlocation,position,status_code,"
                "content_length,content_words,content_lines,resultfile\n"
                "bash,http://127.0.0.1:8099/bash,/bash/,591,301,0,1,1,\n"
                "admin,http://127.0.0.1:8099/admin,,592,200,534,20,20,\n")
        rows = toolext._parse_ffuf(text)
        self.assertEqual(rows, [
            ("http://127.0.0.1:8099/bash", 301, 0),
            ("http://127.0.0.1:8099/admin", 200, 534),
        ])

    def test_parse_ffuf_table_shape(self):
        """不带 -of 的表格形态也认——上游版本一变还能兜住。"""
        rows = toolext._parse_ffuf("/admin  [Status: 200, Size: 534, Words: 20]")
        self.assertEqual(rows, [("/admin", 200, 534)])

    def test_parse_gobuster(self):
        text = ("/admin  (Status: 200) [Size: 534]\n"
                "/x  (Status: 403)\n"          # 无 Size：记 0，不是丢行
                "/admin  (Status: 200) [Size: 534]\n"
                "================================================\n")
        rows = toolext._parse_gobuster(text)
        self.assertEqual(rows, [("/admin", 200, 534), ("/x", 403, 0)])

    def test_parse_nuclei(self):
        """nuclei -json 行流：info 嵌套形状 + 顶层兜底形状都要认。"""
        text = ("\n".join([
            '{"template-id":"cve/2021/x","info":{"name":"Log4j","severity":"high"},"matched-at":"http://t/"}',
            "not json at all",
            '{"type":"http-expose-panels","host":"http://t/","matcher-name":"phpinfo"}',
        ]) + "\n")
        rows = toolext._parse_nuclei(text)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0], ("high", "cve/2021/x", "Log4j", "http://t/"))
        # 第二行走顶层兜底：id=type、name=matcher-name、at=host
        self.assertEqual(rows[1], ("", "http-expose-panels", "phpinfo", "http://t/"))

    def test_parse_nmap_grepable(self):
        """探针验真的 -oG 形状：`Ports: 22/open/tcp//ssh//OpenSSH 7.4/, …`
        ——不是普通模式的 `22/tcp open ssh`。"""
        text = ("# Nmap 7.93 scan initiated\n"
                "Host: 10.0.0.5 (target)\tStatus: Up\n"
                "Ports: 80/open/tcp//http//nginx 1.18/, "
                "22/open/tcp//ssh//OpenSSH 7.4p1/, "
                "443/open/tcp//ssl|http//\n"
                "Host: other\n")
        rows = toolext._parse_nmap_grepable(text)
        self.assertEqual(rows, [
            (22, "open", "ssh", "OpenSSH 7.4p1"),
            (80, "open", "http", "nginx 1.18"),
            (443, "open", "ssl|http", ""),     # 版本段空着也认
        ])

    def test_crack_engine_dispatch(self):
        """探针验真的引擎分派：john CLASSIC 没有 raw MD5/SHA——裸哈希走
        hashcat，crypt 形状走 john。分派错了爆破会"成功"地空转。"""
        self.assertEqual(toolext._crack_engine("md5"), ("hashcat", 0))
        self.assertEqual(toolext._crack_engine("ntlm"), ("hashcat", 1000))
        self.assertEqual(toolext._crack_engine("sha256"), ("hashcat", 1400))
        self.assertEqual(toolext._crack_engine("bcrypt"), ("john", "bcrypt"))
        self.assertEqual(toolext._crack_engine("md5crypt"),
                         ("john", "md5crypt"))
        self.assertEqual(toolext._crack_engine("md4"), ("", ""))  # 两边都打不动

    def test_parse_sqlmap_keeps_conclusions_drops_progress(self):
        text = ("[INFO] testing connection\n"
                "---\n"
                "Database: webapp\n"
                "Parameter: id (#1)\n"
                "Database: webapp\n"      # 重复：去重保序
                "exit=0\n"
                "some progress noise\n")
        rows = toolext._parse_sqlmap(text)
        self.assertEqual(rows, ["Database: webapp", "Parameter: id (#1)"])


# --------------------------------------------------------------- 纯函数
class PureHelpers(unittest.TestCase):
    def test_norm_ext(self):
        self.assertEqual(toolext._norm_ext(".php, .HTML"), "php,html")
        self.assertEqual(toolext._norm_ext("php html"), "php,html")
        self.assertEqual(toolext._norm_ext("php,php,.php"), "php")   # 去重
        self.assertEqual(toolext._norm_ext(""), "")

    def test_host_only(self):
        self.assertEqual(toolext._host_only("http://10.0.0.5:8080/x"), "10.0.0.5")
        self.assertEqual(toolext._host_only("example.com"), "example.com")
        self.assertEqual(toolext._host_only("http://u@h:80/p?q"), "h")

    def test_b64url_json(self):
        doc = {"a": 1, "b": [2, 3]}
        s = base64.urlsafe_b64encode(
            __import__("json").dumps(doc).encode()).decode().rstrip("=")
        self.assertEqual(_b64url_json(s), doc)
        self.assertIsNone(_b64url_json("!!not base64!!"))
        # 非 dict 的 JSON：包一层而不是炸
        arr = base64.urlsafe_b64encode(b"[1,2]").decode().rstrip("=")
        self.assertEqual(_b64url_json(arr), {"_": [1, 2]})

    def test_split_sentinel(self):
        body, rc = toolext._split_sentinel(
            "hello\nworld\n__QZZ_3_0__END__\n", "__QZZ_3_")
        self.assertEqual(body, "hello\nworld")
        self.assertEqual(rc, 0)
        _, rc2 = toolext._split_sentinel("x\n__QZZ_1_-1__END__", "__QZZ_1_")
        self.assertEqual(rc2, -1)
        text, rc3 = toolext._split_sentinel("no sentinel here", "__QZZ_9_")
        self.assertEqual((text, rc3), ("no sentinel here", None))

    def test_pat_hit_matches_tools_implementation(self):
        """两份 _pat_hit 是刻意复制的等价实现——tests 钉住一致性。"""
        cases = [("use sudo -l", "sudo"), ("ubsudo", "sudo"),
                 ("sudosu", "sudo"), ("", "sudo"), ("x", "")]
        for low, pat in cases:
            self.assertEqual(toolext._pat_hit(low, pat),
                             tools.ToolExecutor._pat_hit(low, pat),
                             msg=f"pat={pat!r} low={low!r}")

    def test_scrub_env_matches_tools(self):
        saved = {k: os.environ.get(k) for k in ("BENCHMARK_X", "AGENT_API_KEY")}
        os.environ["BENCHMARK_X"] = "1"
        os.environ["AGENT_API_KEY"] = "k"
        try:
            a = toolext._scrub_env_local()
            b = tools.scrub_env()
            self.assertEqual(set(a), set(b))
            self.assertNotIn("BENCHMARK_X", a)
            self.assertNotIn("AGENT_API_KEY", a)
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_max_output_identical(self):
        """MAX_OUTPUT 是复制的常量（toolext 不 import tools 免得成环），
        两边漂移就是静默 bug——钉住。"""
        self.assertEqual(toolext.MAX_OUTPUT, tools.MAX_OUTPUT)

    def test_guess_hash_types(self):
        g = toolext._guess_hash_types
        fmts32 = [f for _, f in g("5f4dcc3b5aa765d61d8327deb882cf99")]
        self.assertIn("md5", fmts32)
        self.assertIn("ntlm", fmts32)                       # 32 hex 的歧义要认
        self.assertEqual([f for _, f in g("a" * 40)], ["sha1"])
        self.assertEqual([f for _, f in g("a" * 64)], ["sha256"])
        self.assertEqual([f for _, f in g("a" * 128)], ["sha512"])
        self.assertEqual([f for _, f in g("$2y$10$x" + "a" * 22)], ["bcrypt"])
        self.assertEqual([f for _, f in g("$6$" + "a" * 16)],
                         ["md5crypt", "sha512crypt"])
        self.assertEqual(g("nothex!"), [])                  # 非 hex：让调用方说人话

    def test_shape(self):
        self.assertEqual(toolext._shape("ab12" * 8), "hex")
        self.assertEqual(toolext._shape("$2y$abc"), "bcrypt")
        self.assertEqual(toolext._shape("$6$abc"), "crypt")
        self.assertEqual(toolext._shape("zz!"), "other")

    def test_summarise_http(self):
        res = "status=200 time=0.01s\n--- headers ---\n--- body\n(12 bytes)\nhello world"
        out = toolext._summarise_http(res)
        self.assertIn("200 in 0.01s", out)
        self.assertIn("hello world", out)
        self.assertNotIn("12 bytes", out)                   # 字节前缀要被剥掉
        # 无状态行：退化成首行，不炸
        self.assertEqual(toolext._summarise_http("boom\nmore"), "boom")
        self.assertEqual(toolext._summarise_http(""), "no reply")

    def test_hit_host(self):
        self.assertEqual(toolext._hit_host("sess-10.0.0.5-web"), "10.0.0.5")
        self.assertEqual(toolext._hit_host(""), "TARGET")

    def test_redis_args(self):
        self.assertEqual(toolext._redis_args("KEYS *"), ["KEYS", "*"])
        self.assertEqual(toolext._redis_args(""), ["--help"])

    def test_encode_multipart_shapes(self):
        body, boundary = _encode_multipart(
            {"f": ("shell.php", "<?php echo 1;", "image/php")})
        self.assertIn(b"--" + boundary.encode(), body)
        self.assertIn(b'filename="shell.php"', body)
        self.assertIn(b"Content-Type: image/php", body)
        self.assertIn(b"<?php echo 1;", body)
        self.assertTrue(body.endswith(b"--\r\n"),      # 尾界后恰好 CRLF
                        msg="多一个换行就多一个空字段，有些解析器会错位")
        # 同一输入 -> 同一 boundary（确定性，缓存与重试才对得上）
        _, b2 = _encode_multipart({"f": ("shell.php", "<?php echo 1;", "image/php")})
        self.assertEqual(boundary, b2)
        # 纯字段（无文件名）形状
        body2, _ = _encode_multipart({"note": "hi"})
        self.assertIn(b'name="note"', body2)
        self.assertNotIn(b"filename=", body2)
        self.assertIn(b"hi", body2)

    def test_parse_raw(self):
        m, p, h, b = _parse_raw("POST /upload HTTP/1.1\nHost: x\n\nDATA",
                                "http://h")
        self.assertEqual((m, p, b), ("POST", "http://h/upload", "DATA"))
        self.assertEqual(h.get("Host"), "x")
        # 相对路径拼基准
        _, p2, _, _ = _parse_raw("GET /x HTTP/1.1\n", "http://h/base/")
        self.assertEqual(p2, "http://h/base/x")
        # 首行缺失 -> None（http() 靠这个说人话）
        self.assertIsNone(_parse_raw("just some text", "http://h"))
        # CRLF 形状：终端粘贴的原始请求常带 \r，不能让首行正则整个 miss
        m3, p3, _, b3 = _parse_raw("GET /y HTTP/1.1\r\nHost: h\r\n\r\nBODY",
                                   "http://h")
        self.assertEqual((m3, p3, b3), ("GET", "http://h/y", "BODY"))


# --------------------------------------------------------------- http 增强
class _Recorder(BaseHTTPRequestHandler):
    """把收到的请求记下来，回一个固定的 JSON——测的是"线上字节"。"""
    last: dict = {}

    def _go(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode("utf-8", "replace") if n else ""
        type(self).last = {"method": self.command, "path": self.path,
                           "ctype": self.headers.get("Content-Type"),
                           "xqzz": self.headers.get("X-QZZ"),
                           "body": body}
        payload = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = do_PUT = _go

    def log_message(self, *args):
        pass


class HttpExtensions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Recorder)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever,
                         daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def setUp(self):
        work = tempfile.mkdtemp(prefix="tsec-httpext-")
        self.ex = ToolExecutor(work, os.path.join(work, "state"))
        self.url = f"http://127.0.0.1:{self.port}/"

    def test_files_multipart(self):
        out = self.ex.http("POST", self.url,
                           files={"f": ("a.php", "DATA", "image/php")})
        last = _Recorder.last
        self.assertTrue((last["ctype"] or "").startswith("multipart/form-data"),
                        msg=out)
        self.assertIn('filename="a.php"', last["body"])
        self.assertIn("DATA", last["body"])

    def test_json_body(self):
        self.ex.http("POST", self.url, json_body={"a": 1})
        last = _Recorder.last
        self.assertEqual(last["ctype"], "application/json")
        self.assertEqual(last["body"], '{"a": 1}')

    def test_form(self):
        self.ex.http("POST", self.url, form={"a": "1", "b": "2"})
        last = _Recorder.last
        self.assertEqual(last["ctype"], "application/x-www-form-urlencoded")
        self.assertEqual(last["body"], "a=1&b=2")

    def test_raw_sends_its_own_method_path_headers(self):
        """raw 首行的方法/路径/头才是"原样发出"的那条——url 只是基准。"""
        raw = ("POST /raw HTTP/1.1\r\nHost: h\r\nX-QZZ: 1\r\n\r\nBODY")
        self.ex.http("GET", self.url, raw=raw)
        last = _Recorder.last
        self.assertEqual(last["method"], "POST")
        self.assertEqual(last["path"], "/raw")
        self.assertEqual(last["xqzz"], "1")
        self.assertEqual(last["body"], "BODY")

    def test_raw_without_request_line_says_so(self):
        out = self.ex.http("GET", self.url, raw="just some text")
        self.assertIn("needs at least a request line", out)

    def test_priority_note_points_at_the_winner(self):
        """body+form 同时给：实际用 form（优先级高），提示也必须说 form。
        旧写法 given 按 body→raw 排，提示指的是被忽略的那个。"""
        out = self.ex.http("POST", self.url, body="x", form={"a": "1"})
        self.assertIn("[注意]", out)
        self.assertIn("（form）", out)   # 提示必须点名真正被用的那个
        self.assertEqual(_Recorder.last["body"], "a=1")


# --------------------------------------------------------------- 执行层行为
def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class ExecutorBehavior(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.mkdtemp(prefix="tsec-ext-")
        self.ex = ToolExecutor(self.work, os.path.join(self.work, "state"))

    # ---- python ----------------------------------------------------------
    def test_python_runs_in_interpreter(self):
        saved = os.environ.get("AGENT_PYTHON")
        os.environ["AGENT_PYTHON"] = sys.executable
        try:
            out = self.ex.python("print(6*7)")
        finally:
            if saved is None:
                os.environ.pop("AGENT_PYTHON", None)
            else:
                os.environ["AGENT_PYTHON"] = saved
        self.assertIn("42", out)
        self.assertIn("saved as snip_", out)     # 脚本留在盘上可复跑

    def test_python_empty_code(self):
        self.assertIn("empty code", self.ex.python("   "))

    # ---- jwt -------------------------------------------------------------
    def test_jwt_alg_none_flagged(self):
        def b64o(d: bytes) -> str:
            return base64.urlsafe_b64encode(d).decode().rstrip("=")
        head = b64o(b'{"alg":"none","typ":"JWT"}')
        payload = b64o(b'{"role":"admin"}')
        out = self.ex.jwt_probe(f"{head}.{payload}.")
        self.assertIn("alg=none", out)
        self.assertIn("admin", out)

    def test_jwt_given_secret_cracked(self):
        head = base64.urlsafe_b64encode(b'{"alg":"HS256"}').decode().rstrip("=")
        payload = base64.urlsafe_b64encode(b'{"sub":"1"}').decode().rstrip("=")
        signing = f"{head}.{payload}".encode()
        sig = base64.urlsafe_b64encode(
            hmac.new(b"s3cret", signing, hashlib.sha256).digest()
        ).decode().rstrip("=")
        out = self.ex.jwt_probe(f"{head}.{payload}.{sig}", secret="s3cret")
        self.assertIn("s3cret (given)", out)

    def test_jwt_not_a_jwt(self):
        self.assertIn("not a JWT", self.ex.jwt_probe("singleblob"))

    # ---- hash ------------------------------------------------------------
    def test_hash_crack_identifies_without_wordlist(self):
        d = hashlib.md5(b"password").hexdigest()
        out = self.ex.hash_crack(d)
        self.assertIn("32 chars", out)
        self.assertIn("MD5", out)
        self.assertIn("NTLM", out)               # 32 hex 的歧义候选要列出来
        # 本机没有 /opt/agent/wordlists：字典缺失要说明白，不是静默空跑
        self.assertTrue("wordlist" in out and "not found" in out, msg=out)

    # ---- dir_scan：缓存 + 引擎降级 ----------------------------------------
    def test_dir_scan_cache_hit(self):
        wl = os.path.join(self.work, "wl.txt")
        with open(wl, "w", encoding="utf-8") as fh:
            fh.write("admin\nlogin\n")
        csv_text = ("exit=0\n--- stdout ---\n"
                    "/admin,200,534\n/login,302,10\n")
        calls = {"n": 0}

        def fake_ffuf(*a, **k):
            calls["n"] += 1
            return csv_text
        self.ex._ffuf = fake_ffuf
        first = self.ex.dir_scan("http://x", wordlist=wl)
        second = self.ex.dir_scan("http://x", wordlist=wl)
        self.assertEqual(calls["n"], 1, "第二次必须走缓存，不许重扫")
        self.assertIn("2 hits", first)
        self.assertIn("/admin [200, 534]", first)
        self.assertIn("(cached)", second)
        # 缓存真的落了盘（跨进程可复用）
        dumps = [f for f in os.listdir(self.ex.state_dir)
                 if f.startswith("dirscan_")]
        self.assertEqual(len(dumps), 1)

    def test_dir_scan_falls_back_to_gobuster(self):
        wl = os.path.join(self.work, "wl.txt")
        with open(wl, "w", encoding="utf-8") as fh:
            fh.write("admin\n")
        self.ex._ffuf = lambda *a, **k: "exit=0\n"        # ffuf 空产出
        self.ex._gobuster = lambda *a, **k: (
            "exit=0\n--- stdout ---\n/admin  (Status: 200) [Size: 9]\n")
        out = self.ex.dir_scan("http://x", wordlist=wl)
        self.assertIn("/admin [200, 9]", out)

    def test_dir_scan_missing_url(self):
        self.assertIn("missing url", self.ex.dir_scan(""))

    # ---- nuclei / port_scan：缺二进制的降级人话 ----------------------------
    @unittest.skipIf(shutil.which("nuclei"), "nuclei 在装：降级分支验不到")
    def test_nuclei_missing_binary_says_so(self):
        out = self.ex.nuclei_scan("http://x")
        self.assertIn("not installed on this box", out)

    @unittest.skipIf(shutil.which("nmap"), "nmap 在装：降级分支验不到")
    def test_port_scan_missing_binary_says_so(self):
        out = self.ex.port_scan("10.0.0.5")
        self.assertIn("not installed on this box", out)

    def test_nuclei_missing_target(self):
        self.assertIn("missing target", self.ex.nuclei_scan(""))

    def test_port_scan_missing_host(self):
        self.assertIn("missing host", self.ex.port_scan(""))

    # ---- cve_probe --------------------------------------------------------
    def test_cve_probe_unknown_cve(self):
        out = self.ex.cve_probe(cve="CVE-0000-0000", target="http://x")
        self.assertIn("not in the offline CVE", out)

    def test_cve_probe_no_hit_no_target(self):
        out = self.ex.cve_probe(text="nothing-matches-this", target="http://x")
        self.assertIn("no fingerprint hit", out)

    # ---- db_query ----------------------------------------------------------
    def test_db_query_missing_sql(self):
        self.assertIn("missing sql", self.ex.db_query(sql=""))

    def test_db_query_sqlite_missing_file(self):
        out = self.ex.db_query(engine="sqlite", database="nope.db",
                               sql="select 1")
        self.assertIn("no such file", out)

    def test_db_query_unknown_engine(self):
        out = self.ex.db_query(engine="mongodb", sql="x")
        self.assertIn("unknown engine", out)

    # ---- sqlmap -------------------------------------------------------------
    def test_sqlmap_missing_url(self):
        self.assertIn("missing url", self.ex.sqlmap_scan(""))

    def test_sqlmap_unknown_action(self):
        out = self.ex.sqlmap_scan("http://x", action="everything")
        self.assertIn("unknown action", out)

    # ---- listen --------------------------------------------------------------
    def test_listen_timeout_gives_reverse_shell_hint(self):
        port = _free_port()
        out = self.ex.listen(port=port, timeout=1)
        self.assertIn("nothing connected", out)
        self.assertIn("/dev/tcp/", out)          # 反向 shell 提示语要在

    def test_listen_connection_survives_calls(self):
        """监听 socket 跨调用保活：第一次收字节，第二次带 send 回复。

        注意 bind 发生在 listen() 内部——客户端得在监听起来之后连，
        所以第一次 listen 放线程里跑，主线程重试连接。"""
        import time
        port = _free_port()
        result: dict = {}

        def first_listen():
            result["out"] = self.ex.listen(port=port, timeout=2)
        t = threading.Thread(target=first_listen)
        t.start()
        client = None
        for _ in range(50):
            try:
                client = socket.create_connection(("127.0.0.1", port))
                break
            except OSError:
                time.sleep(0.1)
        self.assertIsNotNone(client, "监听没起来")
        client.sendall(b"id\nuid=0(root)\n")
        t.join(timeout=10)
        first = result.get("out", "")
        self.assertIn("--- received ---", first)
        self.assertIn("uid=0(root)", first)
        client.sendall(b"more\n")
        second = self.ex.listen(port=port, timeout=2, send="ok\n")
        self.assertIn("existing connection", second)
        client.settimeout(3)
        got = client.recv(100)
        self.assertEqual(got, b"ok\n")            # send= 真的发给了对面
        client.close()

    # ---- shell_session -------------------------------------------------------
    def test_shell_session_or_graceful_degradation(self):
        """有 bash 就验持久性（export 跨调用不丢）；没有就验降级人话。"""
        if shutil.which("bash"):
            out = self.ex.shell_session("export QZZ_PERSIST=hello",
                                        session="s1")
            self.assertIn("exit=0", out, msg=out)
            out2 = self.ex.shell_session("echo $QZZ_PERSIST", session="s1")
            self.assertIn("hello", out2, msg=out2)
            closed = self.ex.shell_session(kill=True, session="s1")
            self.assertIn("closed", closed)
        else:
            out = self.ex.shell_session("echo hi", session="s1")
            self.assertIn("cannot spawn", out)

    # ---- MRO ------------------------------------------------------------------
    def test_mro_extras_under_executor(self):
        """toolext 不 import tools（免成环），靠 MRO 让 ToolExecutor 吃到
        ToolExtras——这个接线断了，11 个新工具全体消失。"""
        self.assertIsInstance(self.ex, ToolExtras)
        self.assertEqual([c.__name__ for c in type(self.ex).__mro__][:3],
                         ["ToolExecutor", "ToolExtras", "object"])


if __name__ == "__main__":
    unittest.main()