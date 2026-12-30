"""Tool executor for the solving agent — stdlib only.

Design rules (learned from long-horizon autonomous agents):
  * Candidate-only flags: the agent never talks to the platform API itself;
    `report_flag` hands candidates to the driver, which submits and returns
    the authoritative verdict.
  * Credential hygiene: platform/LLM secrets are scrubbed from every child
    process environment.
  * Context protection: every tool result is truncated; the agent cannot
    blow up the context window with a single `cat`.
  * Light self-protection: the agent cannot delete or kill the driver.
"""
from __future__ import annotations

import hashlib
import http.cookiejar
import http.client
import json
import os
import re
import shlex
import signal
import subprocess
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import crypto
from toolext import ToolExtras

MAX_OUTPUT = 24_000          # chars per tool result
MAX_HTTP_BODY = 262_144     # bytes read from an HTTP response
SHELL_DEFAULT_TIMEOUT = 60   # 第七十九轮审计③：120->60——一个挂住的请求
                             # 不该吃掉两分钟步数预算（curl/wget 另自动补
                             # -m 15，见 shell()）
SHELL_MAX_TIMEOUT = 600
REAP_INTERVAL_S = 30        # 后台任务周期性 reap 间隔（秒）
BG_SHUTDOWN_GRACE_S = 5.0   # 优雅退出时等待后台任务 terminate 的宽限（秒）

SCRUB_ENV_PREFIXES = ("BENCHMARK_", "AGENT_API_KEY")
PROTECTED_PATHS = ("/opt/agent", "/proc", "/sys")

# --- CVE 指纹直达层（cve_db 移植）---
_CVE_DB_RELS = ("cve_db", "cve_db.yaml")
_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _truncate(text: str, limit: int = MAX_OUTPUT) -> str:
    if len(text) <= limit:
        return text
    head = text[: limit // 2]
    tail = text[-limit // 2 :]
    return f"{head}\n...[{len(text) - limit} chars truncated]...\n{tail}"


# ------------------------------------------------------- http 请求体编码
# 后加的 files / json / form / raw 四条（专家 review P1）。抽成模块级纯函数：
# 它们不碰网络也不碰进程，可以直接喂样例测——而"上传绕过"这类题的失败几乎
# 全出在编码形状上（boundary 少一段、multipart 尾界多一个换行）。
def _encode_multipart(files: dict):
    """{name: (filename, content, ctype)} 或 {name: content} -> (bytes, boundary)。

    只支持一层字段 + 文件，够用：上传题要的就是"把这张图交上去"。
    文件名/类型可省——省了就用 application/octet-stream，靶子照样收。
    """
    boundary = "----qzz" + hashlib.sha1(
        repr(sorted(files.items(), key=lambda kv: str(kv[0]))).encode()
    ).hexdigest()[:12]
    parts: list = [b"--" + boundary.encode()]
    for name, val in files.items():
        if isinstance(val, (tuple, list)):
            fname, content = str(val[0]), val[1] if len(val) > 1 else ""
            ctype = str(val[2]) if len(val) > 2 else "application/octet-stream"
            disp = (f'form-data; name="{name}"; filename="{fname}"')
            head = (f"Content-Disposition: {disp}\r\n"
                    f"Content-Type: {ctype}\r\n\r\n")
        else:
            content = val
            head = f'Content-Disposition: form-data; name="{name}"\r\n\r\n'
        parts.append(head.encode("utf-8"))
        parts.append(content.encode("utf-8")
                     if isinstance(content, str) else bytes(content))
        parts.append(b"--" + boundary.encode())
    # 尾界后面必须是 CRLF（多一个换行就多一个空字段，有些解析器会读出错位）
    body = b"\r\n".join(parts) + b"--\r\n"
    return body, boundary


def _parse_raw(raw: str, url: str):
    """整条原始请求 -> (method, path, headers, body)。首行缺失回 None。"""
    text = str(raw or "").strip("\n")
    # rstrip("\r")：终端粘贴的原始请求常带 CRLF，首行末尾的 \r 会让
    # 请求行正则整个 miss（\S+ 不吃 \r，$ 也不认它）。
    lines = [ln.rstrip("\r") for ln in text.split("\n")]
    first = lines[0].strip()
    m = re.match(r"^([A-Za-z]+)\s+(\S+)\s+(HTTP/[\d.]+)?$", first)
    if not m:
        return None
    method, path = m.group(1).upper(), m.group(2)
    if not path.startswith(("/", "http://", "https://")):
        path = "/" + path
    hdrs: dict = {}
    idx = 1
    while idx < len(lines) and lines[idx].strip():
        line = lines[idx]
        if ":" in line:
            k, v = line.split(":", 1)
            hdrs[k.strip()] = v.strip()
        idx += 1
    body = "\n".join(lines[idx + 1:]).strip("\n") if idx < len(lines) else ""
    if not re.match(r"^https?://", path):
        base = re.sub(r"/+$", "", url)
        path = base + path
    return method, path, hdrs, body


def scrub_env(extra: dict | None = None) -> dict:
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(SCRUB_ENV_PREFIXES)}
    if extra:
        env.update(extra)
    return env


# ------------------------------------------------------- mini YAML 读取器
# pyyaml 在镜像里（Dockerfile pip 层），但本地/服务器系统 python 未必有。
# cve_db.yaml 形状固定（顶层 cves: 列表；条目为平铺 dict；值 = 引号标量 /
# 内联 flow 列表字典（可跨延续行）/ 嵌套块 dict），够写个降级读取器——
# 有 pyyaml 用 pyyaml，没有用它，零依赖处处可跑。不支持 anchors/块标量。
def _scan_depth(s: str) -> tuple[int, str]:
    """扫一行的括号深度与未闭合引号字符（引号内不计括号）。"""
    depth = 0
    q = ""
    i = 0
    while i < len(s):
        c = s[i]
        if q:
            if c == "\\" and q == '"':
                i += 2
                continue
            if c == q:
                q = ""
        else:
            if c in "\"'":
                q = c
            elif c in "[{":
                depth += 1
            elif c in "]}":
                depth -= 1
        i += 1
    return depth, q


def _join_continuations(text: str) -> list:
    """物理行 -> [(indent, 逻辑行)]。括号未闭合的行并入上一逻辑行。"""
    logical: list = []
    depth = 0
    cur = ""
    cur_indent = 0
    for raw in text.splitlines():
        s = raw.lstrip()
        if not depth:
            if not s or s.startswith("#"):
                continue
            cur_indent = len(raw) - len(s)
            cur = raw
        else:
            cur = cur + " " + s
        depth, _q = _scan_depth(cur)
        if depth == 0:
            logical.append((cur_indent, cur.strip()))
            cur = ""
    if cur.strip():
        logical.append((cur_indent, cur.strip()))
    return logical


def _split_flow(s: str) -> list:
    """flow 集合内部按顶层逗号切分（引号/括号内不计）。

    入参是已剥掉外层括号的内部文本：顶层逗号在 depth==0 处切分，
    嵌套 [ ]/{ } 里的逗号（depth>0）不切。"""
    parts: list = []
    depth = 0
    q = ""
    cur = ""
    for c in s:
        if q:
            cur += c
            if c == q:
                q = ""
            continue
        if c in "\"'":
            q = c
            cur += c
            continue
        if c in "[{":
            depth += 1
        elif c in "]}":
            depth -= 1
        if c == "," and depth == 0:
            parts.append(cur)
            cur = ""
            continue
        cur += c
    if cur.strip():
        parts.append(cur)
    return [p.strip() for p in parts if p.strip()]


def _unquote(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        body = v[1:-1]
        if v[0] == '"':
            body = (body.replace("\\\\", "\x00")
                        .replace("\\n", "\n").replace("\\t", "\t")
                        .replace('\\"', '"').replace("\x00", "\\"))
        return body
    return v


def _parse_value(v: str):
    v = v.strip()
    if v.startswith("[") or v.startswith("{"):
        close = v.rfind("]") if v.startswith("[") else v.rfind("}")
        inner = v[1:close] if close > 0 else v[1:]
        items = _split_flow(inner)
        if v.startswith("["):
            return [_parse_value(x) for x in items]
        d = {}
        for it in items:
            k, val = _split_kv(it)
            if k:
                d[_unquote(k)] = _parse_value(val) if val else ""
        return d
    if v[:1] in ("'", '"'):
        return _unquote(v)
    i = v.find(" #")           # 尾注释（本文件罕见，防御性处理）
    if i >= 0:
        v = v[:i].rstrip()
    return v


def _split_kv(s: str):
    """'key: value' -> (key, value)；'key:' -> (key, "")；否则 (None, None)。"""
    s = s.strip()
    if not s:
        return None, None
    if s.endswith(":") and not s[:1] in ("[", "{", "'", '"'):
        return s[:-1].strip(), ""
    i = s.find(": ")
    if i < 0:
        return None, None
    k = s[:i].strip()
    if not k or k[:1] in ("[", "{", "'", '"'):
        return None, None
    return k, s[i + 1:].strip()


def _mini_yaml_cves(text: str) -> list:
    """读 cve_db.yaml 固定形状 -> cves 列表（pyyaml 缺失时的降级路径）。"""
    cves: list = []
    cur_item = None
    cur_sub = None
    nested_owner = None        # (dict, 该行 indent)：块嵌套 dict（如 headers）
    last_list_key = "payloads"  # 当前列表归属（payloads / templates）
    for indent, line in _join_continuations(text):
        if indent == 0:
            continue           # 顶层段标记（cves:）
        is_item = line.startswith("- ")
        body = line[2:].strip() if is_item else line
        k, v = _split_kv(body)
        if is_item and indent < 6:
            cur_item = {}      # cves 列表新条目
            cves.append(cur_item)
            cur_sub = None
            nested_owner = None
            ctx = cur_item
            last_list_key = "payloads"
            if k is None:
                continue
        elif is_item:
            if k is None:
                # 裸字符串列表项（templates: 的模板路径等）：原样收进
                # 当前列表——第八十一轮 audit 把 templates 提成一等字段。
                if cur_item is not None:
                    cur_item.setdefault(last_list_key, []).append(
                        _parse_value(body))
                cur_sub = None
                nested_owner = None
                continue
            cur_sub = {}       # payloads/templates 列表新条目
            if cur_item is not None:
                cur_item.setdefault(last_list_key, []).append(cur_sub)
            nested_owner = None
            ctx = cur_sub
        else:
            if k is None:
                continue
            if indent == 4:
                ctx = cur_item          # 条目字段
                cur_sub = None
                nested_owner = None
            elif (nested_owner and indent > nested_owner[1]
                    and isinstance(nested_owner[0], dict)):
                ctx = nested_owner[0]   # headers: 之类的块嵌套
            else:
                ctx = cur_sub if cur_sub is not None else cur_item
            if ctx is None:
                continue
        if v == "":
            ctx[k] = [] if k in ("payloads", "templates") else {}
            nested_owner = (ctx[k], indent)
            if k in ("payloads", "templates"):
                last_list_key = k
        else:
            ctx[k] = _parse_value(v)
            nested_owner = None
    return cves


class ToolExecutor(ToolExtras):
    """工具执行器。

    `ToolExtras`（toolext.py）是后加的一层**封装**：python / dir_scan /
    nuclei_scan / cve_probe / port_scan / db_query / listen /
    shell_session / jwt_probe / hash_crack 都在那边。分文件的理由是
    关注点不同——这里管"怎么跑一条命令"，那边管"怎么把 ffuf 的三千行
    输出变成八行人话"。混入而不是继承链：`self.shell` / `self._gate` /
    `self.workdir` 对封装层全都可见，封装层只用 self.* 不用反向 import。
    """

    def __init__(self, workdir: str, state_dir: str, on_report_flag=None,
                 shell_bin: str | None = None, scope=None, on_finding=None,
                 http_verify: bool = False):
        self.workdir = workdir
        self.state_dir = state_dir
        self.shell_bin = shell_bin or os.environ.get("TSEC_SHELL", "bash")
        self.on_report_flag = on_report_flag   # callable(code, flag) -> dict
        # 四轮 review P1-1：靶场普遍自签证书（渗透场景证书本来就不该挡路）。
        # recon 用 `curl -k` 打得通，模型的 http 工具却 CERTIFICATE_VERIFY_FAILED
        # ——同一台靶机两套结论。http_verify=False（默认）时挂一个不校验的
        # HTTPSHandler；True 走系统 CA（外网抓资料时才需要）。
        self.http_verify = bool(http_verify)
        # --- 授权范围闸门（专家 review：闸门要落在工具层，不能只靠提示词）---
        # scope 为 None 时完全不拦（平台版默认：平台每题只给一个 IP，
        # 五十题的并集当范围没有意义）。渗透版从靶机地址推出范围。
        self.scope = scope
        # findings 模型：callable(code, flag, meta) -> dict。与 on_report_flag
        # 分开，是为了平台版那十五处 `lambda code, flag: ...` 一行都不用改。
        self.on_finding = on_finding
        # --- session 隔离（并行 worker 的地基）---
        # 每个 solver 一个 session（= 题目 unique_code，默认 "" 为兼容路径）。
        # cwd 持久化、前台进程追踪、后台任务归属全部按键隔离：
        # 并发解题时 A 题 cd 不会踩 B 题，watchdog 弃疗 A 题不会误杀 B 题。
        self._cwds: dict[str, str] = {"": workdir}
        self._bg: dict[str, tuple] = {}        # job_id -> (Popen, session)
        self._bg_seq = 0
        self._bg_lock = threading.Lock()
        # 前台命令的 Popen 追踪：watchdog 放弃超时 solver 时需要整组击杀，
        # 防止其残留进程继续攻击可能已重新分配给其他题目的 IP
        self._fg: dict[str, set] = {}          # session -> {Popen}
        self._fg_lock = threading.Lock()
        # --- 离线知识库（技能库，烤在镜像 /opt/agent/kb）---
        # 惰性建索引 + 按目录键控缓存：并行 solver 共享同一份索引，
        # AGENT_KB_DIR 变化（测试/平台覆盖）时自动重建。
        self._kb_lock = threading.Lock()
        self._kb_index: tuple[str | None, list] | None = None
        # CVE 直达层缓存（与 kb 索引共用锁；AGENT_KB_DIR 变化自动重建）
        self._cve_cache: tuple[str | None, list] | None = None
        # --- http cookie 会话（按 (session, 靶机 host) 键控）---
        # web 题常见"先登录再访问内页"的会话链；无 cookie 会在登录后断链。
        # 键含 session：平台 IP 只在 start/close 之间有效、且可能被下一题
        # 复用，纯 netloc 键会让上一题的登录态串到新题（close_session 清理）。
        self._cookie_jars: dict = {}           # (session, netloc) -> CookieJar
        self._cookies_lock = threading.Lock()
        # --- 原始 TCP 会话（f1 协议题移植）---
        # 协议题（EchoDeck:1337、Baudline:1515 这类非 HTTP 端口）需要
        # "连上→发→读→再发"的多轮交互；socket 按 (host, port, session)
        # 键控保活，跨调用复用，shutdown 时统一关闭。
        self._tcp_sessions: dict = {}          # (host, port, sess) -> socket
        self._tcp_lock = threading.Lock()
        self._reap_stop = threading.Event()
        # 周期性 reap 已退出的后台进程，避免僵尸进程堆积（daemon 线程，随进程退出）
        self._reaper = threading.Thread(target=self._reap_loop, daemon=True,
                                        name="bg-reaper")
        self._reaper.start()
        os.makedirs(workdir, exist_ok=True)
        os.makedirs(state_dir, exist_ok=True)

    # ---------------------------------------------------------------- session
    @property
    def cwd(self) -> str:
        """默认 session 的持久 cwd（向后兼容旧调用方/测试）。"""
        return self._cwds.get("", self.workdir)

    @cwd.setter
    def cwd(self, value: str) -> None:
        self._cwds[""] = value

    def _cwd_for(self, session: str) -> str:
        return self._cwds.get(session) or self._cwds.get("", self.workdir)

    def _resolve(self, path: str, session: str) -> str:
        """相对路径按 session 的 cwd 解析（并行时各题互不串味）。

        专家 review（三轮）：Python 3.13 的 Windows 上 os.path.isabs("/opt/…")
        返回 False（无驱动器前缀就不算绝对），受保护路径于是被拼成 C:/opt/…
        ——_check_path 的字面前缀检查看到的是拼后串，/opt/agent 保护失效。
        以 "/" 起头即视为绝对路径，原样交回。
        """
        path = path or ""
        if os.path.isabs(path) or path.startswith("/"):
            return path
        return os.path.join(self._cwd_for(session), path)

    # ------------------------------------------------------------------ shell
    def shell(self, command: str, timeout: int = SHELL_DEFAULT_TIMEOUT,
              background: bool = False, session: str = "") -> str:
        timeout = max(1, min(int(timeout or SHELL_DEFAULT_TIMEOUT), SHELL_MAX_TIMEOUT))
        command = (command or "").strip()
        if not command:
            return "(empty command)"
        # 第七十九轮审计③：curl/wget 没带超时自动补 -m 15——一个挂住的
        # 请求曾吃掉整个 shell 预算（连带整步）。只在第一个 curl/wget
        # token 后面补；已出现 -m/--max-time 就不动。
        if (re.search(r"\b(curl|wget)\b", command)
                and not re.search(r"(?:^|\s)(?:--max-time|-m)(?:\s|=|$)",
                                  command)):
            _mc = re.search(r"\b(curl|wget)\b", command)
            command = command[:_mc.end()] + " -m 15" + command[_mc.end():]
        cwd = self._cwd_for(session)

        # `cd <dir>` as a standalone command changes the persistent cwd.
        m = re.fullmatch(r"cd\s+(.+)", command)
        if m:
            target = m.group(1).strip().strip("'\"")
            path = Path(target) if os.path.isabs(target) else Path(cwd) / target
            try:
                path = path.resolve()
                if path.is_dir():
                    self._cwds[session] = str(path)
                    return f"cwd -> {path}"
                return f"cd: no such directory: {path}"
            except OSError as e:
                return f"cd: {e}"

        # Guard: never let the agent kill the driver / itself.
        # （advisory 级防护：挡手滑与明显恶意，硬隔离靠容器/命名空间层）
        _pid = os.getpid()
        if re.search(r"\b(pkill|killall)\b.*\b(python3?|main\.py|driver)\b", command):
            return "refused: killing the driver process is not allowed"
        if re.search(r"\bkill\b[^|;&]*\b" + str(_pid) + r"\b", command):
            return "refused: killing the driver process is not allowed"
        if re.search(r"\bkill\b[^|;&]*\s(-9\s+)?(-1|0|1)\b", command):
            return "refused: mass-kill commands are not allowed"

        # 破坏性命令守卫：靶场与 agent 自己的知识库必须活到 run 结束
        # （prompt 红线会被弱模型忽略，这里硬挡）。刻意收紧——误杀一次
        # 就浪费模型一步，所以只挡真正致命的：rm -rf /（及 /*、/opt/agent）、
        # reboot/shutdown/halt/poweroff、init 0/6、裸写块设备。
        # `rm -rf /tmp/x`、`rm -rf ./work/*` 必须照过。
        for seg in re.split(r"[|;&]", command.lower()):
            seg = seg.strip()
            if (re.match(r"^(?:sudo\s+)?(reboot|shutdown|halt|poweroff)\b", seg)
                    or re.match(r"^init\s+[06]\b", seg)
                    or re.match(r"^>\s*/dev/sd", seg)):
                return (f"refused: `{seg}` takes the range down — the target "
                        "must stay alive for later stages and later attempts")
            if re.match(r"^(?:sudo\s+)?rm\s", seg) or seg == "rm":
                try:
                    toks = shlex.split(seg)
                except ValueError:
                    toks = seg.split()
                recursive = any((t.startswith("-") and "r" in t)
                                or t == "--recursive" for t in toks[1:])
                if recursive:
                    for t in toks[1:]:
                        if t.startswith("-"):
                            continue
                        norm = t.rstrip("/") or "/"
                        if (norm in ("/", "/opt/agent")
                                or t in ("/", "/*", "/opt/agent", "/opt/agent/*")):
                            return (f"refused: `rm` on `{t}` — the range and "
                                    "your knowledge base must survive; delete "
                                    "inside your workdir instead")

        # 授权范围闸门：出网的命令在跑之前就挡下（不是跑完才发现打错地方）。
        # 与上面的破坏性守卫同一套办法——硬挡 + 说清理由，而不是问一句
        # "确定吗"：普通人不会去点确认，问了等于没问。
        gate = self._shell_gate(command)
        if gate:
            return f"refused: {gate}"

        if background:
            with self._bg_lock:
                self._bg_seq += 1
                job_id = f"bg_{self._bg_seq}"
            log_path = os.path.join(self.state_dir, f"{job_id}.log")
            with open(log_path, "wb") as fh:
                proc = subprocess.Popen(
                    [self.shell_bin, "-lc", command],
                    cwd=cwd, env=scrub_env(),
                    stdout=fh, stderr=subprocess.STDOUT,
                    start_new_session=True,
                )
            with self._bg_lock:
                self._bg[job_id] = (proc, session)
            return f"started background job {job_id}; output -> {log_path}\n(check later with: tail {log_path})"

        # 用 Popen + 进程组击杀代替 subprocess.run：run 在超时后只杀直接子进程，
        # 若孙进程仍占着管道，排空输出会永久卡死。start_new_session 保证命令
        # 独立成组，超时可整组击杀，排空管道后正常返回。输出截断/超时语义不变。
        try:
            proc = subprocess.Popen(
                [self.shell_bin, "-lc", command],
                cwd=cwd, env=scrub_env(),
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                start_new_session=True,
            )
        except OSError as e:
            return f"shell error: {e}"

        with self._fg_lock:
            self._fg.setdefault(session, set()).add(proc)
        try:
            out_b, err_b = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            self._kill_group(proc)
            try:
                proc.communicate(timeout=5)   # 整组已死，排空残留管道数据
            except Exception:  # noqa: BLE001
                pass
            return f"(command timed out after {timeout}s — consider a shorter command, a smaller target range, or background=true)"
        finally:
            with self._fg_lock:
                self._fg.get(session, set()).discard(proc)

        out = out_b.decode("utf-8", errors="replace")
        err = err_b.decode("utf-8", errors="replace")
        result = f"exit={proc.returncode}\n"
        if out:
            result += f"--- stdout ---\n{out}\n"
        if err:
            result += f"--- stderr ---\n{err}\n"
        return _truncate(result)

    @staticmethod
    def _kill_group(proc: subprocess.Popen) -> None:
        """杀掉整个进程组（start_new_session 保证独立 pgid）。

        Windows 没有 os.killpg，退回 proc.kill()（TerminateProcess）。
        """
        if hasattr(os, "killpg") and hasattr(os, "getpgid"):
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                return
            except OSError:
                pass
        try:
            proc.kill()
        except OSError:
            pass

    def bg_tail(self, job_id: str, lines: int = 50) -> str:
        log_path = os.path.join(self.state_dir, f"{job_id}.log")
        if not os.path.exists(log_path):
            return f"no such job: {job_id}"
        try:
            with open(log_path, "rb") as fh:
                data = fh.read()
            tail = data.decode("utf-8", errors="replace").splitlines()[-lines:]
            return _truncate("\n".join(tail))
        except OSError as e:
            return f"bg_tail error: {e}"

    # ------------------------------------------------------------------- http
    def http(self, method: str = "GET", url: str = "", headers: dict | None = None,
             body: str = "", timeout: int = 20, follow_redirects: bool = True,
             session: str = "", files: dict | None = None,
             json_body: dict | None = None, form: dict | None = None,
             proxy: str = "", raw: str = "") -> str:
        """一个 HTTP 请求。

        `files` / `json_body` / `form` / `proxy` / `raw` 是后加的（专家
        review P1）：上传绕过、XXE、API 题原来都得绕道 `shell curl`，
        而弱模型拼 curl 的 `-F`/`-H`/引号最容易错——同一个意思两种写法、
        错一种就白跑一趟。这里参数化，命令由本层拼。

        优先级：`raw` > `files` > `json_body` > `form` > `body`。
        同时给多个不算错，但后者会被忽略——所以返回值里说一声。
        """
        if not url:
            return "(missing url)"
        if not re.match(r"^https?://", url):
            url = "http://" + url
        method = (method or "GET").upper()
        # 范围闸门第一跳：请求之前先查，别等 302 把人带出去才发现
        gate = self._gate(url, "http")
        if gate:
            return f"refused: {gate}"
        hdrs = {"User-Agent": "Mozilla/5.0 (compatible; qingqiuzi/0.2)"}
        if headers:
            hdrs.update({str(k): str(v) for k, v in headers.items()})
        # 顺序 = 优先级（raw > files > json_body > form > body），与下面的
        # elif 链一致——否则「只用第一个」的提示指的是最低优先级那个，
        # 模型照着提示改参数会越改越错。
        given = [n for n, v in (("raw", raw), ("files", files),
                                ("json_body", json_body), ("form", form),
                                ("body", body)) if v]
        data = None
        note = ""
        if raw:
            # raw：整条请求原样发出（方法/路径从首行解析）。XXE、奇怪的头、
            #  smuggling 这类"要精确控制线上字节"的场合用它。
            parsed = _parse_raw(raw, url)
            if parsed is None:
                return "http: `raw` needs at least a request line (e.g. `GET / HTTP/1.1`)."
            method, path, raw_hdrs, raw_body = parsed
            hdrs.update(raw_hdrs)
            data = raw_body.encode("utf-8") if raw_body else None
            # 首行的路径才是"原样发出"的那条：url 参数只是基准（拼相对
            # 路径用）。不改这里，raw="POST /other" 会打到 url 的路径上。
            if path and path != url:
                url = path
        elif files:
            data, boundary = _encode_multipart(files)
            hdrs["Content-Type"] = f"multipart/form-data; boundary={boundary}"
        elif json_body is not None:
            data = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        elif form:
            data = urllib.parse.urlencode(
                {str(k): str(v) for k, v in form.items()}).encode("utf-8")
            hdrs.setdefault("Content-Type",
                            "application/x-www-form-urlencoded")
        elif body:
            data = body.encode("utf-8")
            if "Content-Type" not in hdrs:
                hdrs["Content-Type"] = "application/x-www-form-urlencoded"
        if len(given) > 1:
            note = (f"\n[注意] 同时给了 {', '.join(given)} —— 只用第一个"
                    f"（{given[0]}），其余忽略。")

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers_, newurl):
                return None

        # 范围闸门第二跳：重定向逐跳查。出圈就停在圈外第一跳，并把"它想
        # 飘去哪"记下来——光挡不说是防呆的半成品，模型下回还会再飘一次。
        redirect_stop: list = []

        class ScopedRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers_, newurl):
                if self.scope is not None and not self.scope.matches(newurl):
                    redirect_stop.append(newurl)
                    return None
                return super().redirect_request(req, fp, code, msg,
                                                headers_, newurl)

        # cookie 会话：按 (session, 靶机 host) 键控——登录态跨调用保持
        # （web 题会话链），但跨题不串味：平台 IP 只在 start/close 之间有效、
        # 可能被下一题复用，纯 netloc 键会把上一题的登录态漏进来。
        netloc = urllib.parse.urlparse(url).netloc
        ckey = (session or "_", netloc)
        with self._cookies_lock:
            jar = self._cookie_jars.get(ckey)
            if jar is None:
                jar = http.cookiejar.CookieJar()
                self._cookie_jars[ckey] = jar
        handlers = [urllib.request.HTTPCookieProcessor(jar)]
        if not follow_redirects:
            handlers.append(NoRedirect())
        else:
            ScopedRedirect.scope = self.scope
            handlers.append(ScopedRedirect())
        # proxy：走一层代理（reducer 类题目常见"靶子只认内网源地址"，
        # 或反过来要从一个跳板出去）。空串 = 不用代理，与原来完全一致。
        if proxy:
            handlers.insert(0, urllib.request.ProxyHandler(
                {"http": proxy, "https": proxy}))
        opener = urllib.request.build_opener(*handlers)
        if not self.http_verify:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            # HTTPSHandler 必须排在 cookie/redirect 处理器之后：urllib 取最后
            # 一个同类处理器，而这里没有别的 HTTPSHandler，顺序无冲突。
            opener = urllib.request.build_opener(
                urllib.request.HTTPSHandler(context=ctx), *handlers)
        req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
        t0 = time.time()
        try:
            with opener.open(req, timeout=timeout) as resp:
                body_b = resp.read(MAX_HTTP_BODY)
                status = resp.status
                resp_headers = dict(resp.headers.items())
                final_url = resp.geturl()
        except urllib.error.HTTPError as e:
            body_b = e.read(MAX_HTTP_BODY) if hasattr(e, "read") else b""
            status = e.code
            resp_headers = dict(e.headers.items()) if e.headers else {}
            final_url = url
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            return f"HTTP error: {type(e).__name__}: {e}"
        except http.client.HTTPException as e:
            # 第八十轮审计①：连上但不讲 HTTP 的协议服务（BadStatusLine /
            # RemoteDisconnected / IncompleteRead…）——banner 首行就是一手
            # 情报，原样带回。旧码让它穿透到 target_probe 的 except ->
            # PROBE FAILED -> _range_broken 判靶场坏了重启（f1 系列协议题
            # 正常打满 8 分钟后被关进重开）。
            line = str(getattr(e, "line", "") or "").strip() or str(e).strip()
            return f"HTTP error: non-HTTP response: {line[:160]}"

        elapsed = time.time() - t0
        text = body_b.decode("utf-8", errors="replace")
        result = (f"status={status} time={elapsed:.2f}s url={final_url}\n"
                  f"--- headers ---\n{json.dumps(resp_headers, ensure_ascii=False)}\n"
                  f"--- body ({len(body_b)} bytes) ---\n"
                  f"{_truncate(text, 16000)}")
        if note:
            result += note
        if redirect_stop:
            where = redirect_stop[0]
            self._gate(where, "http-redirect")
            result += (f"\n\n[scope] 302 想把请求带到 `{where}` ——"
                       f"不在授权范围，停在圈外第一跳。"
                       f"要跟着走过去就把它加进范围。")
        return result

    # ------------------------------------------------------------------- tcp
    def tcp(self, host: str, port: int, payload: str = "",
            encoding: str = "text", timeout: int = 8, session: str = "",
            newline: bool = True) -> str:
        """原始 TCP 收发（f1 协议题移植：HELP 枚举→边界攻击→reveal）。

        同一 (host, port, session) 的 socket 跨调用保活——协议交互本来就是
        多轮的：先发空 payload 读 banner，再发命令读应答。EOF/超时都算正常
        收尾，返回已收到的字节（文本 + hex 预览），绝不抛异常炸掉工具循环。
        """
        import socket as _socket
        if not host:
            return "(missing host)"
        gate = self._gate(host, "tcp")
        if gate:
            return f"refused: {gate}"
        try:
            port = int(port)
        except (TypeError, ValueError):
            return f"(bad port: {port!r})"
        key = (str(host), port, session or "_")
        sock = None
        with self._tcp_lock:
            sock = self._tcp_sessions.get(key)
        if sock is None:
            try:
                sock = _socket.create_connection((str(host), port),
                                                 timeout=max(2, timeout))
            except OSError as e:
                return f"tcp connect error: {type(e).__name__}: {e}"
            with self._tcp_lock:
                self._tcp_sessions[key] = sock
        else:
            sock.settimeout(max(2, timeout))
        sent = 0
        if payload:
            data = (bytes.fromhex(payload) if (encoding or "").lower() == "hex"
                    else payload.encode("utf-8"))
            if newline and encoding != "hex":
                data += b"\n"
            try:
                sent = sock.send(data)
            except OSError as e:
                # 连接已被对端关掉：丢掉会话，下次调用重连
                with self._tcp_lock:
                    self._tcp_sessions.pop(key, None)
                try:
                    sock.close()
                except OSError:
                    pass
                return f"tcp send error: {type(e).__name__}: {e} (session dropped)"
        # 读到超时/EOF 为止（协议服务常见"应答完不断开"，靠 timeout 收尾）
        chunks = bytearray()
        deadline = time.time() + max(2, timeout)
        while len(chunks) < 65536:
            remain = deadline - time.time()
            if remain <= 0:
                break
            sock.settimeout(max(0.2, min(remain, 3.0)))
            try:
                block = sock.recv(4096)
            except TimeoutError:
                break
            except OSError:
                break
            if not block:
                break   # EOF：对端收线
            chunks += block
        text = chunks.decode("utf-8", errors="replace")
        return (f"tcp {host}:{port} sent={sent} recv={len(chunks)}\n"
                f"--- text ---\n{_truncate(text, 8000)}\n"
                f"--- hex ---\n{chunks[:512].hex()}")

    # ------------------------------------------------------------------ files
    def _check_path(self, path: str, write: bool = False) -> str:
        # Literal-prefix check first (works even when the path does not exist
        # locally, and normalizes Windows backslashes).
        raw = (path or "").replace("\\", "/")
        for prot in PROTECTED_PATHS:
            if raw == prot or raw.startswith(prot + "/"):
                return ""
        p = os.path.realpath(path) if os.path.exists(path) else os.path.abspath(path)
        p_norm = p.replace("\\", "/")
        for prot in PROTECTED_PATHS:
            if p_norm == prot or p_norm.startswith(prot + "/"):
                return ""
        if write and self.state_dir and (p == self.state_dir or p.startswith(self.state_dir + os.sep)):
            return ""
        return p

    def read_file(self, path: str, max_bytes: int = 65536, session: str = "") -> str:
        p = self._check_path(self._resolve(path, session))
        if not p:
            return "refused: path is protected"
        try:
            with open(p, "rb") as fh:
                data = fh.read(max_bytes)
            return _truncate(data.decode("utf-8", errors="replace"))
        except OSError as e:
            return f"read_file error: {e}"

    def write_file(self, path: str, content: str, session: str = "") -> str:
        p = self._check_path(self._resolve(path, session), write=True)
        if not p:
            return "refused: path is protected"
        try:
            os.makedirs(os.path.dirname(p) or ".", exist_ok=True)
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(content)
            return f"wrote {len(content)} chars to {p}"
        except OSError as e:
            return f"write_file error: {e}"

    def list_dir(self, path: str = ".", session: str = "") -> str:
        p = self._check_path(self._resolve(path, session))
        if not p:
            return "refused: path is protected"
        target = Path(p)
        try:
            entries = sorted(target.iterdir(), key=lambda e: e.name)
        except OSError as e:
            return f"list_dir error: {e}"
        lines = []
        for e in entries[:500]:
            try:
                kind = "d" if e.is_dir() else "f"
                size = e.stat().st_size
            except OSError:
                kind, size = "?", -1
            lines.append(f"{kind} {size:>10} {e.name}")
        return _truncate("\n".join(lines) or "(empty)")

    # ------------------------------------------------------------------ flags
    # --- 离线知识库：GTFOBins / payloadsallthethings / 技能包 / 索引 ---
    _KB_SIZE_CAP = 500_000   # bytes; larger files are indexed by name only

    def _kb_dir(self) -> str | None:
        env = os.environ.get("AGENT_KB_DIR", "")
        if env:
            # 显式指定即权威：指到不存在的目录就返回 None（不再回退）。
            return env if os.path.isdir(env) else None
        for cand in ("/opt/agent/kb",
                     str(Path(__file__).resolve().parent.parent / "kb")):
            if os.path.isdir(cand):
                return cand
        return None

    def _kb_entries(self) -> list[tuple[str, str]]:
        """(relpath, text) for every file under the KB; built once per dir."""
        with self._kb_lock:
            root = self._kb_dir()
            if self._kb_index is not None and self._kb_index[0] == root:
                return self._kb_index[1]
            entries: list[tuple[str, str]] = []
            if root:
                for dirpath, _dirs, files in os.walk(root):
                    for fn in files:
                        full = os.path.join(dirpath, fn)
                        rel = os.path.relpath(full, root).replace(os.sep, "/")
                        try:
                            if os.path.getsize(full) > self._KB_SIZE_CAP:
                                entries.append((rel, ""))
                                continue
                            with open(full, encoding="utf-8",
                                      errors="replace") as fh:
                                entries.append((rel, fh.read()))
                        except OSError:
                            continue
            self._kb_index = (root, entries)
            return entries

    def kb_lookup(self, query: str, limit: int = 5) -> str:
        """Search the offline skill/knowledge base.

        Empty query returns the KB catalog (what's in the box). Scored hits:
        basename/exact > path > content. Small recipe/skill files (.md,
        gtfobins/*) come back in full; bigger files return matching-line
        excerpts; read_file fetches the complete text of any hit.
        """
        entries = self._kb_entries()
        if not entries:
            return ("knowledge base not installed (bake /opt/agent/kb or set "
                    "AGENT_KB_DIR). Rely on the playbooks and your own judgment.")
        q = (query or "").strip().lower()
        if not q:
            tops: dict[str, int] = {}
            for rel, _t in entries:
                top = rel.split("/", 1)[0]
                tops[top] = tops.get(top, 0) + 1
            lines = [f"KB catalog ({len(entries)} files):"]
            lines += [f"  {top}/  ({n} files)" for top, n in
                      sorted(tops.items(), key=lambda kv: (-kv[1], kv[0]))]
            lines.append('Use kb_lookup("<tool|technique>") for recipes, e.g. '
                         '"sudo", "ssti", "401 bypass"; read_file for full text.')
            return "\n".join(lines)
        tokens = [t for t in re.split(r"[\s,;/]+", q) if t]
        limit = max(1, min(int(limit or 5), 10))
        scored: list[tuple[int, str, str]] = []
        for rel, text in entries:
            base = rel.rsplit("/", 1)[-1].lower()
            low_path = rel.lower()
            score = 0
            for t in tokens:
                if t == base or base.startswith(t):
                    score += 12
                elif t in base:
                    score += 6
                if t in low_path:
                    score += 3
                if text:
                    score += min(text.lower().count(t), 6)
            if score:
                scored.append((score, rel, text))
        if not scored:
            return (f"no KB hits for {query!r} — try kb_lookup(\"\") for the "
                    f"catalog, or grep via shell over the KB directory.")
        scored.sort(key=lambda x: (-x[0], x[1]))
        out: list[str] = []
        used = 0
        for score, rel, text in scored[:limit]:
            if text and len(text) <= 1600 and (
                    rel.startswith("gtfobins/")
                    or rel.lower().endswith(".md")):
                body = text.strip() or "(empty file)"
            elif text:
                keep = [ln.strip()[:300] for ln in text.splitlines()
                        if any(t in ln.lower() for t in tokens)][:6]
                if not keep:
                    keep = [ln.strip()[:300] for ln in text.splitlines()
                            if ln.strip()][:3]
                body = "\n".join(keep) or "(no textual excerpt)"
            else:
                body = "(too large to inline — name match; read_file it)"
            block = f"### {rel} (score {score})\n{body}"
            if used + len(block) > MAX_OUTPUT - 2000:
                break
            out.append(block)
            used += len(block)
        return "\n\n".join(out) if out else f"no KB hits for {query!r}."

    # ------------------------------------------------- 确定性攻击面层
    def _cve_db(self) -> list:
        """cve_db.yaml -> 条目列表（pyyaml 优先，迷你读取器降级；按目录键控缓存）。"""
        with self._kb_lock:
            root = self._kb_dir()
            if self._cve_cache is not None and self._cve_cache[0] == root:
                return self._cve_cache[1]
            entries: list = []
            if root:
                path = os.path.join(root, *_CVE_DB_RELS)
                try:
                    with open(path, encoding="utf-8") as fh:
                        text = fh.read()
                    try:
                        import yaml
                        doc = yaml.safe_load(text) or {}
                        entries = doc.get("cves") or []
                    except ImportError:
                        entries = _mini_yaml_cves(text)
                    if not isinstance(entries, list):
                        entries = []
                except OSError:
                    entries = []
            self._cve_cache = (root, entries)
            return entries

    def _templates_dir(self) -> str | None:
        env = os.environ.get("AGENT_TEMPLATES_DIR", "")
        if env:
            return env if os.path.isdir(env) else None
        cand = "/opt/agent/nuclei-templates"
        return cand if os.path.isdir(cand) else None

    @staticmethod
    def _pat_hit(low: str, pat: str) -> bool:
        """词边界指纹匹配：cve_db 注释明写 patterns 是正则语义，不是裸
        子串——"a6" 不该命中 "a6b2"。pattern 以 / 等非字母结尾时免尾边界，
        保住 "ecology/" 这类前缀 pattern。"""
        p = (pat or "").lower()
        if not p:
            return False
        esc = re.escape(p)
        pre = r"(?<![a-z0-9])"
        post = r"(?![a-z0-9])" if p[-1].isalnum() else ""
        return re.search(pre + esc + post, low) is not None

    # 复查修：平台 §5.1 的 container_addr 是**裸地址** host:port（无 scheme），
    # 而 recon 的 `## Targets` 就是按这个原样拼的（`- 10.0.1.5:8080`）。
    # 旧 _target_of 只认 http(s)://，于是裸地址题的 {target} 永远不替换、
    # payload 里留着字面量 {target} 打空气。这里补一条行首裸地址规则：
    # 主机名要像名字（点分/全数字 IP/localhost），端口 2~5 位。
    _BARE_TARGET_RE = re.compile(
        r"(?m)^[\s\-*]*((?:[A-Za-z0-9._-]+\.)+[A-Za-z]{2,}"
        r"|\d{1,3}(?:\.\d{1,3}){3}|localhost):(\d{2,5})(?!\d)")

    @staticmethod
    def _target_of(text: str) -> str:
        """从侦察文本里抽一个目标根（payload 的 {target} 占位替换用）。"""
        text = text or ""
        m = re.search(r"https?://[^\s/]+", text)
        if m:
            return m.group(0)
        m = ToolExecutor._BARE_TARGET_RE.search(text)
        if m:
            return f"{m.group(1)}:{m.group(2)}"
        return "{target}"

    def cve_match(self, text: str, limit: int = 5) -> str:
        """指纹 → 模板直达层（cve_db 移植，零 LLM 成本）。

        喂侦察事实（响应头/正文片段/URL 路径/技术栈），命中指纹的 CVE 条目
        按 severity+confidence 排序返回：攻击路径、内置 payload 模板、
        nuclei 模板路径（镜像里有模板库时）。先于手写探测调用。
        """
        entries = self._cve_db()
        if not entries:
            return ("cve_db unavailable (kb/cve_db/cve_db.yaml missing or "
                    "unreadable) — fall back to cve.md manuals and your judgment.")
        low = (text or "").lower()
        hits: list = []
        for e in entries:
            if not isinstance(e, dict):
                continue
            pats = e.get("patterns") or []
            matched = [str(p) for p in pats if self._pat_hit(low, str(p))]
            if not matched:
                continue
            sev = str(e.get("severity", "medium")).lower()
            try:
                conf = float(e.get("confidence") or 0.5)
            except (TypeError, ValueError):
                conf = 0.5
            hits.append(((_SEV_ORDER.get(sev, 2), -conf), e, matched))
        if not hits:
            return (f"no CVE fingerprint hit in {len(text or '')} chars — "
                    f"feed response headers / body snippets / URL paths.")
        hits.sort(key=lambda h: h[0])
        tdir = self._templates_dir()
        tgt = self._target_of(text)
        out: list = []
        for _rank, e, matched in hits[:max(1, min(int(limit or 5), 10))]:
            cve = str(e.get("cve", "?"))
            lines = [f"### {cve} | {e.get('product', '?')} | "
                     f"{e.get('severity', '?')} conf={e.get('confidence', '?')} | "
                     f"hit: {', '.join(matched[:4])}"]
            atk = str(e.get("attack", "")).strip()
            if atk:
                lines.append(f"    attack: {atk[:220]}")
            for pl in (e.get("payloads") or [])[:2]:
                if not isinstance(pl, dict):
                    continue
                # 专家 review #4：headers/data（真正的利用 payload）一并
                # 给出，{target} 占位用抽到的目标替换——不再只丢 method+path。
                method = str(pl.get("method", "GET")).upper()
                path = str(pl.get("path", "/")).replace("{target}", tgt)
                lines.append(f"    payload: {method} {path[:160]}")
                hdrs = pl.get("headers")
                if isinstance(hdrs, dict) and hdrs:
                    lines.append("      headers: " + "; ".join(
                        f"{k}: {str(v).replace('{target}', tgt)[:80]}"
                        for k, v in list(hdrs.items())[:6]))
                data = pl.get("data")
                if data:
                    lines.append("      data: "
                                 + str(data).replace("{target}", tgt)[:200])
            m = re.match(r"CVE-(\d{4})-(\d+)", cve)
            if tdir and m:
                tpath = os.path.join(tdir, "http", "cves", m.group(1),
                                     f"{cve}.yaml")
                if os.path.isfile(tpath):
                    lines.append(f"    nuclei: {tpath}")
            # 第八十一轮审计：组件型条目（gradio/mlflow/ray/...）没有
            # http/cves/<year>/ 路径——templates: 字段直指模板库相对路径，
            # 存在才给（本地开发机没模板库时静默跳过）。
            if tdir:
                for tpl in (e.get("templates") or []):
                    tpl = str(tpl).strip()
                    if not tpl:
                        continue
                    tpath2 = os.path.join(tdir, tpl)
                    if os.path.isfile(tpath2):
                        lines.append(f"    template: {tpl}")
            out.append("\n".join(lines))
        return "\n".join(out)

    def crypto_probe(self, data: str, keys=None, crib: str = "",
                     limit: int = 8) -> str:
        """确定性解密管线入口：喂密文 blob（原文/hex/base64 皆可）+ 可选
        RC4 候选密钥与 crib 前缀，返回按分数排序的明文候选（带回放标记）。
        高熵 blob 先调这里，别让模型徒手猜编码。"""
        raw = (data or "").strip()
        if not raw:
            return "crypto_probe: empty input."
        blob = raw.encode("utf-8", "replace")[:16384]
        # hex 观感输入先解码成字节（hex blob 是常见形状；短于 16 字符不当 hex，
        # 避免把碰巧全 hex 字符的普通单词误杀）
        if (len(blob) >= 16 and len(blob) % 2 == 0
                and re.fullmatch(rb"[0-9a-fA-F\s]+", blob)):
            try:
                blob = bytes.fromhex(blob.decode("ascii"))
            except ValueError:
                pass
        cands = crypto.probe(blob, keys=keys or [],
                             crib=(crib.encode("utf-8", "replace")
                                   if crib else b"flag{"),
                             limit=limit)
        if not cands:
            return ("crypto_probe: no candidate decoded — input may be binary, "
                    "multi-layer, or need a key (pass `keys`).")
        lines = []
        for c in cands:
            pt = c["plaintext"].replace("\n", " ")[:240]
            mark = "✓" if c["verified"] else "·"
            keypart = f" key={c['key']}" if c["key"] else ""
            lines.append(f"[{c['score']:.2f}{mark}] {c['recipe']}{keypart} -> {pt}")
        return "\n".join(lines)

    def report_flag(self, unique_code: str, flag: str, meta: dict = None) -> str:
        """Hand a candidate flag to the driver; platform verdict comes back.

        `meta` 是 findings 模型的可选字段（kind/severity/where/evidence/fix）。
        接了 `on_finding` 就走它（渗透版）；否则走老两参回调（平台版，
        十五处 `lambda code, flag: ...` 一行都不用改）。
        """
        cb = self.on_finding or self.on_report_flag
        if not cb:
            return "report_flag is not wired in this context"
        try:
            if self.on_finding:
                verdict = cb(unique_code, flag, meta or {})
            else:
                verdict = cb(unique_code, flag)
            return json.dumps(verdict, ensure_ascii=False)
        except Exception as e:  # noqa: BLE001
            return f"submit error: {e}"

    # ------------------------------------------------------------ scope gate
    def _gate(self, host: str, what: str = "") -> str:
        """出网闸门：host 在授权范围外就返回人话拒绝理由（"" = 放行）。

        挡下不抛、不中断：模型看得到理由，能换向量。每次挡下记一笔账
        （`scope.escapes`），报告里的"出圈 N 次"就是它——产品化之后这是
        最有说服力的一条审计指标：范围到底有没有边界。
        """
        sc = self.scope
        if sc is None:
            return ""
        try:
            ok, reason = sc.check(host)
        except Exception:                                   # noqa: BLE001
            return ""
        if ok:
            return ""
        sc.note_escape(host, what)
        return reason

    def _shell_gate(self, command: str) -> str:
        """shell 版的闸门：整条命令里有任何一个圈外主机就挡下整条。"""
        sc = self.scope
        if sc is None:
            return ""
        try:
            import scope as _scope
            for cidr in _scope.cidrs_in(command):
                if not sc.cidr_ok(cidr):
                    sc.note_escape(cidr, "shell")
                    return (f"`{cidr}` 整段都在授权范围外（范围：{sc.short()}）"
                            "——收窄到圈内地址，或把它加进范围")
            for host in _scope.hosts_in(command):
                reason = self._gate(host, "shell")
                if reason:
                    return reason
        except Exception:                                   # noqa: BLE001
            return ""
        return ""

    # ------------------------------------------------------------------ misc
    def _reap_loop(self) -> None:
        """周期性 reap 已退出的后台进程（daemon 线程主体）。"""
        while not self._reap_stop.wait(REAP_INTERVAL_S):
            try:
                self.reap_background()
            except Exception:  # noqa: BLE001
                pass

    def reap_background(self) -> int:
        """回收已退出的后台进程（poll 即收割），返回回收个数。"""
        reaped = 0
        with self._bg_lock:
            for job_id in list(self._bg):
                entry = self._bg.get(job_id)
                if entry is not None and entry[0].poll() is not None:
                    self._bg.pop(job_id, None)
                    reaped += 1
        return reaped

    def _kill_bg_procs(self, procs: list, grace: float = BG_SHUTDOWN_GRACE_S) -> None:
        """terminate -> (宽限等待) -> kill -> wait 一批后台进程。"""
        # 第一轮：全部温和终止
        for _job_id, proc in procs:
            if proc.poll() is not None:
                continue
            try:
                proc.terminate()
            except OSError:
                pass
        # 第二轮：宽限期内等退出，超时则强杀
        deadline = time.time() + grace
        for _job_id, proc in procs:
            if proc.poll() is not None:
                continue
            try:
                proc.wait(timeout=max(0.1, deadline - time.time()))
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                    proc.wait(timeout=2)
                except Exception:  # noqa: BLE001
                    pass
            except Exception:  # noqa: BLE001
                pass

    def kill_active(self, session: str | None = None) -> None:
        """watchdog 放弃路径：整组击杀该 session 的前台命令 + 后台任务。

        driver 放弃超时 solver 时调用：防止其残留进程继续攻击可能在
        close 之后已重新分配给其他题目的 IP（平台官方最佳实践第 2 条）。
        session=None 时击杀全部（旧语义/收尾路径）；并行模式下按题隔离，
        弃疗一题不误杀其他 worker 的活跃进程。reap 线程保持运行。
        """
        with self._fg_lock:
            if session is None:
                sessions = list(self._fg)
            else:
                sessions = [session] if session in self._fg else []
            fg = [p for s in sessions for p in self._fg.pop(s, set())]
        for proc in fg:
            self._kill_group(proc)
        with self._bg_lock:
            if session is None:
                entries = list(self._bg.items())
                self._bg.clear()
            else:
                entries = [(j, e) for j, e in self._bg.items() if e[1] == session]
                for j, _e in entries:
                    self._bg.pop(j, None)
        self._kill_bg_procs([(j, e[0]) for j, e in entries])

    def close_session(self, session: str) -> None:
        """按题收尾：丢掉该 session 的 http cookie 罐 + 保活 TCP socket。

        平台 IP 只在 start/close 之间有效、可能被下一题复用——不在此清理，
        上一题的登录态会串到新题、容器重启后还带着旧 cookie；_tcp_sessions
        原本只在全进程 shutdown 时关闭，长跑会积累指向已关闭容器的 socket。
        driver 在每道题解完（含异常/重入队路径）按 code 调一次。
        """
        if not session:
            return
        with self._cookies_lock:
            for k in [k for k in self._cookie_jars if k[0] == session]:
                self._cookie_jars.pop(k, None)
        with self._tcp_lock:
            keys = [k for k in self._tcp_sessions if k[2] == session]
            socks = [self._tcp_sessions.pop(k) for k in keys]
        for s in socks:
            try:
                s.close()
            except OSError:
                pass

    def shutdown_background(self, grace: float = BG_SHUTDOWN_GRACE_S) -> None:
        """优雅退出：停掉 reap 线程，对残留后台任务 terminate -> kill -> wait，
        关闭全部保活 TCP 会话。"""
        self._reap_stop.set()
        with self._bg_lock:
            entries = list(self._bg.items())
            self._bg.clear()
        self._kill_bg_procs([(j, e[0]) for j, e in entries], grace)
        with self._tcp_lock:
            socks = list(self._tcp_sessions.values())
            self._tcp_sessions.clear()
        for s in socks:
            try:
                s.close()
            except OSError:
                pass

    def wait_background(self) -> None:
        for _job_id, (proc, _sess) in list(self._bg.items()):
            try:
                proc.wait(timeout=1)
            except subprocess.TimeoutExpired:
                pass
            except Exception:  # noqa: BLE001
                pass
