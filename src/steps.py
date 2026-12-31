"""步骤白话解 —— 每一步配一句人话，零 token、每步必有。

系统提示明确叫模型"别写前言、别自言自语"（那省的是预算），于是运行日志与
报表时间线里只剩裸工具调用：`nmap -sV 10.0.0.5`、`http://…`、`report_flag
flag{…}`。看得懂命令的人不需要解释，翻报表的人需要。这里用**确定性映射**
补上——不调模型、不占预算、不会偷懒：弱模型经常不写，或写成"让我想想"
这类套话（那正是提示里禁掉的东西）。

两层：
  * 工具级兜底：每个工具各一句"这一步在干什么"；
  * 命令级细化：shell 里认出 nmap / sqlmap / hydra / … 就换成具体那句，
    认不出才退回工具级 + 带上命令首词。

永不抛：这是给人看的，不该拖垮解题。
"""
from __future__ import annotations

# 与 src/agent.py 的 TOOLS 一一对应（26 个）。tests/test_steps.py 断言两边
# 名字集合一致——加工具却忘了配白话解，会被那条测试钉出来。
TOOL_PLAIN = {
    "shell":        "敲一条命令",
    "bg_tail":      "看后台作业的进展",
    "http":         "发一个 HTTP 请求，看靶子怎么回",
    "tcp":          "往一个端口塞数据，看它怎么答",
    "read_file":    "读一个文件",
    "write_file":   "往文件里写点东西（一般是记发现或记账本）",
    "list_dir":     "列一个目录，看有什么",
    "kb_lookup":    "查内置知识库里的打法",
    "crypto_probe": "拿密文试解密配方",
    "cve_match":    "拿组件指纹去比对 CVE 情报库",
    "python":       "跑一小段 Python（靶场 venv，pwntools/z3 都在）",
    "dir_scan":     "暴目录和文件路径",
    "nuclei_scan":  "拿模板扫已知漏洞",
    "port_scan":    "扫一遍目标：开了哪些端口、跑什么服务",
    "cve_probe":    "把 CVE 情报库给的打法真发一遍",
    "sqlmap_scan":  "对着参数试 SQL 注入",
    "db_query":     "连数据库直接查",
    "listen":       "蹲一个反向 shell 回来",
    "shell_session": "在同一个 shell 里接着上一步干（环境变量不丢）",
    "jwt_probe":    "拆 JWT 看里面写了什么、签名能不能省",
    "hash_crack":   "破口令哈希",
    "lfi_probe":    "拿 ../ 和读文件 payload 试一个 URL 参数，看它读不读文件",
    "web_forms":    "解析页面表单：有哪些字段、提交到哪、怎么提交",
    "bin_triage":   "二进制分诊：文件类型、保护、符号、字符串、ROP 一次看全",
    "ssrf_meta":    "SSRF 探针：让靶子替自己取云元数据，看掉出什么来",
    "sqli_probe":   "轻量 SQL 注入探针：报错/布尔/时间盲注三发见分晓",
    "proto_sweep":  "自定义 TCP 服务分诊：banner + 探词表，看它答什么话",
    "report_flag":  "把挖到的东西交上去，看平台怎么判",
}

# shell 命令级细化。元组内任一词命中即算；列表顺序即优先级（更特异的在前，
# 于是 `sqlmap` 不会被后面的通用 grep 抢走）。键写成带空格/标点的小写子串，
# 避免 "file" 命中 "profile"、"nc " 命中 "func" 这类误伤。
SHELL_PLAIN = (
    (("sqlmap",),        "对着参数试 SQL 注入"),
    (("nmap",),          "扫一遍目标：开了哪些端口、跑什么服务"),
    (("masscan",),       "快速扫一批端口，看哪些是开的"),
    (("nikto",),         "用 nikto 过一遍常见 Web 坑"),
    (("whatweb",),       "认一下靶子用的什么技术栈"),
    (("nuclei",),        "拿模板扫已知漏洞"),
    (("gobuster", "dirb", "dirsearch", "ffuf", "wfuzz"), "暴目录和文件路径"),
    (("hydra", "medusa"), "拿字典撞用户名密码"),
    (("john", "hashcat"), "破口令哈希"),
    (("secretsdump", "psexec", "wmiexec", "smbclient", "impacket",
      "crackmapexec"), "走 Windows 那套协议（SMB/WMI）摸进去"),
    (("ssh ", "sshpass"), "ssh 进去看看"),
    (("mysql", "psql", "sqlite3", "redis-cli"), "连数据库直接查"),
    (("unzip", "tar ", "binwalk", "strings ", "file "), "拆一个文件，看里面有什么"),
    (("base64", "xxd", "openssl", "hashid", "rot13"), "解编码或认哈希"),
    (("curl", "wget"),   "取一个 URL，看返回什么"),
    (("nc ", "netcat", "socat"), "连上端口手工说两句"),
    (("python", "perl", "ruby", "php -r"), "跑一小段脚本算一下"),
    (("grep", "rg ", "egrep", "cat ", "head ", "tail ", "less ", "wc ",
      "sort ", "uniq "), "翻输出找线索"),
    (("ls ", "find ", "tree ", "stat "), "看目录结构"),
    (("chmod", "chown", "kill ", "ps ", "top", "df ", "free "),
     "动一下进程或权限"),
    (("pwntools", "rop", "checksec", "gdb"), "搞二进制利用"),
)

# 包装器前缀：剥掉才认得出真命令（`sudo nmap` 否则只看到 sudo）
_WRAPPERS = ("sudo ", "env ", "timeout ", "time ", "nohup ",
             "bash -c ", "sh -c ", "exec ")


def _clip(text: str, n: int = 60) -> str:
    """压成一行 + 截断：白话解是给人扫的，不是给人读的长文。"""
    text = " ".join(str(text).split())
    return text if len(text) <= n else text[: n - 1] + "…"


def _shell_command(args: dict) -> str:
    cmd = " ".join(str(args.get("command", "")).split())
    low = cmd.lower()
    while True:
        for pre in _WRAPPERS:
            if low.startswith(pre):
                cmd = cmd[len(pre):].lstrip()
                low = low[len(pre):].lstrip()
                break
        else:
            return cmd


def _shell_plain(cmd: str) -> str:
    low = cmd.lower()
    for keys, plain in SHELL_PLAIN:
        if any(k in low for k in keys):
            return plain
    head = (cmd.split() or [""])[0]
    if head:
        return f"{TOOL_PLAIN['shell']}：{_clip(head, 32)}"
    return TOOL_PLAIN["shell"]


def _detail(name: str, args: dict) -> str:
    """非 shell 工具的补充：把关键参数摘一句，别把整坨 JSON 倒给人看。"""
    if name == "http":
        url = str(args.get("url", "")).strip()
        if not url:
            return ""
        return f"{str(args.get('method', 'GET')).upper()} {_clip(url, 70)}"
    if name == "tcp":
        host, port = str(args.get("host", "")).strip(), args.get("port")
        if not host or not port:
            return ""
        return f"{host}:{port}"
    if name in ("read_file", "write_file", "list_dir"):
        path = str(args.get("path", "")).strip()
        return _clip(path, 70) if path else ""
    if name == "kb_lookup":
        q = str(args.get("query", "")).strip()
        return f"查「{_clip(q, 40)}」" if q else ""
    if name == "crypto_probe":
        data = str(args.get("data", "")).strip()
        if not data:
            return ""
        return f"密文 {_clip(data, 30)}"
    if name == "cve_match":
        text = str(args.get("text", "")).strip()
        return f"指纹 {_clip(text, 50)}" if text else ""
    if name == "dir_scan":
        url = str(args.get("url", "")).strip()
        return _clip(url, 70) if url else ""
    if name == "nuclei_scan":
        tgt = str(args.get("target", "")).strip()
        return _clip(tgt, 70) if tgt else ""
    if name == "port_scan":
        host = str(args.get("host", "")).strip()
        if not host:
            return ""
        ports = str(args.get("ports") or "top").strip()
        return f"{host}（{ports}）" if ports and ports != "top" else host
    if name == "cve_probe":
        cve = str(args.get("cve", "")).strip()
        if cve:
            return cve
        text = str(args.get("text", "")).strip()
        return f"指纹 {_clip(text, 50)}" if text else ""
    if name == "sqlmap_scan":
        url = str(args.get("url", "")).strip()
        act = str(args.get("action") or "dbs").strip()
        if not url:
            return ""
        return f"{_clip(url, 50)}（{act}）"
    if name == "db_query":
        sql = " ".join(str(args.get("sql", "")).split())
        eng = str(args.get("engine") or "sqlite").strip()
        if not sql:
            return ""
        return f"{eng}：{_clip(sql, 60)}"
    if name == "listen":
        port = args.get("port")
        return f"端口 {port}" if port else ""
    if name == "shell_session":
        cmd = " ".join(str(args.get("command", "")).split())
        if bool(args.get("show_env")):
            return "看环境"
        return _clip(cmd, 60) if cmd else ""
    if name == "jwt_probe":
        tok = str(args.get("token", "")).strip()
        return _clip(tok, 50) if tok else ""
    if name == "hash_crack":
        dig = str(args.get("digest", "")).strip()
        return _clip(dig, 50) if dig else ""
    if name == "report_flag":
        flag = str(args.get("flag", "")).strip()
        if not flag:
            return "（空旗）"
        # findings 模型：报了什么类别、判了什么档、在哪——扫日志的人
        # 不用翻到报告里就知道这条发现值不值得看。
        bits: list = []
        kind = str(args.get("kind") or "").strip()
        sev = str(args.get("severity") or "").strip()
        where = str(args.get("where") or "").strip()
        if kind:
            bits.append(kind)
        if sev:
            bits.append(f"判{sev}")
        if where:
            bits.append(_clip(where, 40))
        head = f"（{'，'.join(bits)}）" if bits else ""
        return f"{head}{_clip(flag, 50)}"
    if name == "bg_tail":
        job = str(args.get("job_id", "")).strip()
        return f"作业 {_clip(job, 24)}" if job else ""
    return ""


def describe_step(name: str, args: dict | None = None,
                  plain: dict | None = None) -> str:
    """一个工具调用 -> 一句白话。这是本模块唯一的公开入口。

    `plain`：本模式对 TOOL_PLAIN 的覆盖表。渗透版没有平台，"看平台怎么判"
    是赛台口吻——PentestSolver 用 STEP_PLAIN 传进来换掉那句。做成入参而
    不是改模块字典，是因为一个进程里两种模式都可能跑（unittest），
    模块级改写会互相串。
    """
    try:
        args = args if isinstance(args, dict) else {}
        if not name:
            return "（不明工具调用）"
        table = TOOL_PLAIN
        if plain:
            table = dict(TOOL_PLAIN)
            table.update({k: v for k, v in plain.items() if v})
        if name == "shell":
            return _shell_plain(_shell_command(args))
        base = table.get(name) or f"调用工具 {name}"
        detail = _detail(name, args)
        return f"{base}：{detail}" if detail else base
    except Exception:                                       # noqa: BLE001
        return (TOOL_PLAIN.get(name) if not plain else
                (plain.get(name) or TOOL_PLAIN.get(name))) or "敲一条命令"
