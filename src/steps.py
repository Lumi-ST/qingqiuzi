"""步骤白话解 —— 每一步配一句人话，零 token、每步必有。

系统提示明确叫模型"别写前言、别自言自语"（那省的是预算），于是运行日志与
报表时间线里只剩裸工具调用：`nmap -sV 10.0.0.5`、`http://…`、`report_flag
flag{…}`。看得懂命令的人不需要解释，翻报表的人需要。这里用**确定性映射**
补上——不调模型、不占预算、不会偷懒：弱模型经常不写，或写成"让我想想"
这类套话（那正是提示里禁掉的东西）。

两层：
  * 工具级兜底：11 个工具各一句"这一步在干什么"；
  * 命令级细化：shell 里认出 nmap / sqlmap / hydra / … 就换成具体那句，
    认不出才退回工具级 + 带上命令首词。

永不抛：这是给人看的，不该拖垮解题。
"""
from __future__ import annotations

# 与 src/agent.py 的 TOOLS 一一对应（11 个）。tests/test_steps.py 断言两边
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
