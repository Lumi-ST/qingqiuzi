"""人话层 —— 把渗透发现翻成"普通人也能看懂"的结论。

渗透报告原本只给懂行的人看：端口号、状态码、组件版本、一串密钥。这里加
一层**确定性翻译**（理由同 steps.py：不调模型、不占预算、不会偷懒——弱
模型经常只复述命令输出，或者写成"疑似存在低风险配置项"这类谁看了都不痛的
话），把每条发现拆成三句人话：

    发现了什么  ->  要不要紧、为什么  ->  怎么办

用法：
    notes  = plain.review(evidence_text)   # 扫证据 -> 人话结论（按要紧度排序）
    verdict = plain.verdict(notes)         # 一句话总评
    for n in notes: print(n.line())

证据文本从哪来：侦察摘要 + 三账本（notes_<code>.md）+ 已报发现。不需要新
数据源——扫的就是 agent 本来就在记的东西，所以这层永远不会比技术层先瞎。

去重：一条规则最多出一条结论（同一件事在账本里被记三次不该报三遍）。
"""
from __future__ import annotations

import re
from dataclasses import dataclass

# 要紧度：bad > warn > info > ok。报告顶部的一句话结论取最坏那条。
LEVELS = ("bad", "warn", "info", "ok")
LEVEL_LABEL = {"bad": "要紧", "warn": "要处理", "info": "留意", "ok": "没问题"}


@dataclass
class Note:
    """一条人话结论：发现了什么 / 为什么 / 怎么办。"""

    level: str
    what: str
    matters: str
    todo: str = ""

    def line(self) -> str:
        label = LEVEL_LABEL.get(self.level, self.level)
        out = f"【{label}】{self.what}"
        if self.matters:
            out += f"——{self.matters}"
        if self.todo:
            out += f"。建议：{self.todo}"
        return out

    def rank(self) -> int:
        return LEVELS.index(self.level) if self.level in LEVELS else len(LEVELS)


# (正则, 要紧度, 发现了什么, 为什么/要不要紧, 怎么办)
# 正则在证据文本上跑，大小写不敏感。措辞按"没学过安全的人一读就懂"写：
# 名词后面紧跟一句它是什么，不用行话裸奔。
RULES: tuple = (
    # ---------------------------------------------------------------- 服务暴露
    (r"\b3306\b|mysql", "warn",
     "数据库的端口（3306）对外开着",
     "数据库直接对着网络——网络能到它的人都能连它，不必经过网页",
     "收到内网里，或只放行应用所在的那台"),
    (r"\b5432\b|postgres", "warn",
     "另一个数据库端口（5432）对外开着",
     "同上：数据库直接暴露在网络里",
     "收到内网，或限制来源"),
    (r"\b(1433|mssql|27017|mongo|9200|elasticsearch|6379|redis|11211)\b", "warn",
     "还有一批数据/缓存端口对外开着",
     "这类端口常常不设口令就能连——拿到网络位置就等于拿到数据",
     "确认是否要口令，没有就补上"),
    (r"\b445\b|smb|samba", "warn",
     "文件共享端口（445/SMB）开着",
     "同网段的人可以直接翻这台机器的共享目录",
     "限制来源，或检查共享权限"),
    (r"\b(3389|rdp)\b|\b5900\b|vnc", "info",
     "远程桌面端口开着（3389/5900）",
     "能从网络直接看到并操作这台机器的桌面",
     "确认谁该能连，其余关掉"),
    (r"\b23\b|telnet", "warn",
     "Telnet 开着",
     "这是老协议：口令在网线上是明文传的，同网段能截到",
     "换成 SSH"),
    (r"\b21\b|ftp", "info",
     "FTP 开着",
     "文件传输服务，老协议、通常明文",
     "确认是否还需要，能换 SFTP 就换"),
    (r"\b(161|snmp)\b", "info",
     "SNMP 开着",
     "监控协议——默认配置常把设备信息全抖出来",
     "改默认 community 字符串"),
    (r"\b(873|rsync)\b", "info",
     "rsync 端口开着",
     "有时不设口令就能整目录拉走",
     "确认是否要认证"),
    (r"\b(2049|nfs)\b", "info",
     "NFS 共享开着",
     "挂载权限配错时，别人能读写你的目录",
     "检查导出权限与来源限制"),

    # -------------------------------------------------------------------- HTTPS
    (r"\b443\b|https", "ok",
     "网页走 HTTPS（443）",
     "浏览器到服务器之间是加密的，旁路的人看不到内容",
     "保持"),
    (r"self-signed|selfsigned|自签", "info",
     "证书是自签的",
     "加密有，但「这台机器确实是它」没人背书——浏览器会弹警告",
     "换成正规证书（Let's Encrypt 就够）"),
    (r"\b80\b(?!.*\b443\b)", "info",
     "只看到 HTTP（80），没看到 HTTPS",
     "页面内容是明文传的，同网段能读到",
     "上 HTTPS"),

    # ------------------------------------------------------------------ 访问控制
    (r"\b401\b|需要登录|login required|authorization required", "info",
     "有一道要口令的墙（401）",
     "墙后面是有东西的——口令强度就是这道墙的高度",
     "试常见口令，或确认口令策略"),
    (r"\b403\b|forbidden|拒绝访问", "info",
     "有一处被拦住了（403）",
     "路径存在但不给看——常有绕过方式（换大小写、加点号、换编码）",
     "试几种绕过，或确认这就是预期"),
    (r"admin.{0,12}admin|admin.{0,12}password|默认口令|弱口令|root.{0,8}root", "bad",
     "用默认/常见账号密码就能进",
     "这是最常见的一条路：字典里排第一的就是它",
     "改掉默认口令"),
    (r"\b登录页|login page|signin|sign in\b", "info",
     "找到一个登录页",
     "登录页后面通常就是真正的内容——口令是主要入口",
     "看它收不收用户名枚举、有没有次数限制"),

    # ------------------------------------------------------------------ 信息外泄
    (r"(apache|nginx|iis|tomcat|lighttpd)\s*/?\s*v?\d[\d.]*|"
     r"php\s*/?\s*\d[\d.]*|openssl\s*\d", "warn",
     "组件版本号露在外面",
     "版本一露，就能去查「这个版本有没有已知漏洞」——不必靠猜",
     "对版本号查一遍 CVE，能关的就关掉版本回显"),
    (r"index of /|directory listing|目录列表", "warn",
     "目录能被直接列出来",
     "里面的文件名全摊开了——包括本该藏起来的那些",
     "关掉目录索引，或确认列出来的都该被看见"),
    (r"\.env\b|\.git/|\.svn/|web\.inf|\.bash_history|id_rsa|"
     r"backup\.zip|www\.zip|site\.zip|\.sql\b|phpinfo", "bad",
     "配置文件/代码仓库/备份文件能被直接下到",
     "这类文件里常有数据库口令、内网地址、甚至私钥——是性价比最高的一类漏",
     "把它们挡在网页外（挡 . 开头的路径与备份后缀）"),
    (r"server-status|server-info|actuator|/debug|phpinfo|trace\b", "warn",
     "一个调试/状态页开着",
     "它会把内部信息直接印给人看：路径、参数、 sometimes 环境变量",
     "生产环境关掉，或加口令"),
    (r"\b500\b|internal server error|traceback|stack trace|"
     r"sql syntax|you have an error in your sql", "bad",
     "程序报了错，而且错误信息印在页面上",
     "错误里常带着内部路径、文件名、SQL 语句——顺手就把内部结构交出去了",
     "把报错收进日志，页面只留一句人话"),
    (r"\b(502|503|504)\b", "info",
     "后端有过一次网关错误",
     "说明前面还有一层代理，后端当时没答上来",
     "看后端日志，确认是偶发还是常态"),
    (r"Set-Cookie:[^\n]*(?<!HttpOnly)\bcookie\b", "info",
     "Cookie 没设 HttpOnly / Secure",
     "网页脚本能读到会话 Cookie，且它可能走明文",
     "给会话 Cookie 补上 HttpOnly 与 Secure"),

    # ------------------------------------------------------------------ 拿到东西
    (r"flag\{[^}]*\}", "ok",
     "拿到一个标记（flag）",
     "这是记分牌：说明这条路确实走通了，不是猜的",
     "照这条路的思路继续往里挖"),
    (r"(password|passwd|pwd|secret|token|api[_-]?key)\s*[:=]\s*\S+", "warn",
     "看到一串凭据/密钥",
     "凭据一旦露出来就等于发出去了——拿到的人不必再猜",
     "确认它的权限范围，能轮换的就轮换"),
    (r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "info",
     "页面里出现了邮箱地址",
     "常用来发通知/找回密码——也常是用户名枚举的线索",
     "看它是否泄露了内部命名规律"),
    (r"\b(10|172|192)\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", "info",
     "证据里出现了内网地址",
     "说明这台机器知道内网里还有什么——顺着地址能继续往里走",
     "拿这些地址继续探，找下一跳"),
    (r"\b\d{1,3}(\.\d{1,3}){3}:\d{2,5}\b", "info",
     "出现了 地址:端口 形式的目标",
     "每多一个 地址:端口，就多一条可打的路",
     "逐个试，别只打第一个"),
)

_COMPILED = tuple((re.compile(pat, re.I), lvl, what, matters, todo)
                  for pat, lvl, what, matters, todo in RULES)


def review(text: str, limit: int = 0) -> list:
    """扫证据文本 -> 人话结论列表（按要紧度排序，一条规则最多一条）。

    limit=0 表示不限。永不抛：这层是给人看的，不该拖垮出报告。
    """
    out: list = []
    try:
        blob = str(text or "")
        if not blob.strip():
            return []
        for rx, lvl, what, matters, todo in _COMPILED:
            if rx.search(blob):
                out.append(Note(lvl, what, matters, todo))
        out.sort(key=lambda n: n.rank())
        return out[:limit] if limit else out
    except Exception:                                       # noqa: BLE001
        return out


def verdict(notes: list) -> str:
    """一句话总评：给只看顶部的人。"""
    try:
        notes = list(notes or [])
        if not notes:
            return ("这轮没扫出什么名堂——靶子可能很安静，"
                    "也可能需要换条路打（换端口、换协议、换入口）。")
        worst = notes[0]
        n_bad = sum(1 for n in notes if n.level == "bad")
        n_warn = sum(1 for n in notes if n.level == "warn")
        n_info = sum(1 for n in notes if n.level == "info")
        if worst.level == "bad":
            return (f"有几处要紧的：{n_bad} 条建议尽快处理，"
                    f"另有 {n_warn} 条要处理、{n_info} 条留意。"
                    f"最该先看的一条：{worst.what}。")
        if worst.level == "warn":
            return (f"没有当场要命的，但有 {n_warn} 条建议处理、"
                    f"{n_info} 条留意。最该先看的一条：{worst.what}。")
        return (f"整体是好的：{n_info} 条留意项，没有要处理的。"
                f"可以从这里开始挑软柿子：{worst.what}。")
    except Exception:                                       # noqa: BLE001
        return "总评生成失败——看下面的逐条结论。"


def evidence_table(notes: list) -> list:
    """给人话表用：(要紧度标签, 发现了什么, 为什么, 建议)。"""
    return [(LEVEL_LABEL.get(n.level, n.level), n.what, n.matters, n.todo)
            for n in (notes or [])]