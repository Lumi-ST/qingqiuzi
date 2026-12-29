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

**只扫"看到的事实"，不扫"试过的记录"**（专家 review 三轮实测出来的误报）：
三账本里 `## TRIED` 段与带失败标记的行（`-> fail` / 404 / denied / refused /
closed / timeout / unreachable）都是**否定结果**——"admin/admin -> fail" 不是
"默认口令能进"，"GET /.git/HEAD -> 404" 不是"代码仓库能被下到"。所以进规则
表之前先过 `observed_text()`：剔 TRIED 段、剔失败行。漏掉一条真发现的代价是
少一行结论；把失败记录当发现的代价是**报告里出现客户一查就倒的条目**。

**端口与状态码要带上下文**：`\b23\b` 会命中正文里的任意数字（Content-Length、
耗时、日期、字节数），所以端口规则一律要求 `23/tcp` / `:23` / `port 23` /
`open 23` 这类端口形状，状态码规则要求 `HTTP/1.1 500` / `status=500` 形状。

**目标自己的地址不算跳板线索**：`review(..., exclude=[target])` 把靶机地址
的字面量先从证据里剔掉，剩下的内网地址才是"新出现的、值得继续走的路"。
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
        elif self.todo:
            out += f"。建议：{self.todo}"
        return out

    def rank(self) -> int:
        return LEVELS.index(self.level) if self.level in LEVELS else len(LEVELS)


# --------------------------------------------------------------------------
# 上下文模式：端口与状态码不许拿裸数字凑
# --------------------------------------------------------------------------
def _port(*nums: int) -> str:
    """端口形状：`23/tcp`、`:23`、`port 23`、`open 23`、`23 open`。

    裸 `\\b23\\b` 会命中正文里的任意数字——一条 "Content-Length: 23" 就能
    报出"Telnet 开着"。所以只认端口形状。
    """
    alts = []
    for n in nums:
        # 每个候选分支自带一层 (?: … )：外层再包一层给整组用。
        # 少写这个收尾括号会让整条规则编译失败（真踩过：11 条端口规则
        # 一起静默失效，报告里"人话结论"少了一半）。
        body = (rf"(?:(?<![\d.]){n}(?![\d.])\s*/\s*(?:tcp|udp)?\b"
                rf"|(?<![\d.]):{n}(?![\d.])"
                rf"|\bport\s+{n}\b"
                rf"|\bopen\s+{n}\b"
                rf"|\b{n}\s+open\b"
                rf"|端口\s*{n}\b|\b{n}\s*端口")
        alts.append(body + ")")
    return "(?:" + "|".join(alts) + ")"


def _status(*codes: int) -> str:
    """状态码形状：`HTTP/1.1 403`、`status=403`、`403 Forbidden`。"""
    alts = []
    for c in codes:
        alts.append(
            rf"(?:HTTP/[0-9.]\"?\s*{c}\b"
            rf"|\bstatus\b[^0-9\n]{{0,6}}{c}\b"
            rf"|\b{c}\s*(?:forbidden|unauthorized|unavailable|"
            rf"gateway timeout|internal server error|bad gateway)\b)")
    return "(?:" + "|".join(alts) + ")"


# (正则, 要紧度, 发现了什么, 为什么/要不要紧, 怎么办)
# 正则在证据文本上跑，大小写不敏感。措辞按"没学过安全的人一读就懂"写：
# 名词后面紧跟一句它是什么，不用行话裸奔。
RULES: tuple = (
    # ---------------------------------------------------------------- 服务暴露
    (_port(3306) + r"|\bmysql\b", "warn",
     "数据库的端口（3306）对外开着",
     "数据库直接对着网络——网络能到它的人都能连它，不必经过网页",
     "收到内网里，或只放行应用所在的那台"),
    (_port(5432) + r"|\bpostgres\b", "warn",
     "另一个数据库端口（5432）对外开着",
     "同上：数据库直接暴露在网络里",
     "收到内网，或限制来源"),
    (_port(1433, 27017, 9200, 6379, 11211)
     + r"|\b(?:mssql|mongo|elasticsearch|redis|memcached)\b", "warn",
     "还有一批数据/缓存端口对外开着",
     "这类端口常常不设口令就能连——拿到网络位置就等于拿到数据",
     "确认是否要口令，没有就补上"),
    (_port(445) + r"|\bsmb\b|samba", "warn",
     "文件共享端口（445/SMB）开着",
     "同网段的人可以直接翻这台机器的共享目录",
     "限制来源，或检查共享权限"),
    (_port(3389, 5900) + r"|\brdp\b|\bvnc\b", "info",
     "远程桌面端口开着（3389/5900）",
     "能从网络直接看到并操作这台机器的桌面",
     "确认谁该能连，其余关掉"),
    (_port(22) + r"|\bssh\b", "info",
     "SSH 端口开着（22）",
     "这是最常见的一扇门：能连上就能试口令，口令弱就等于门没锁",
     "确认要口令登录，别留空口令或默认口令"),
    (_port(23) + r"|\btelnet\b", "warn",
     "Telnet 开着",
     "这是老协议：口令在网线上是明文传的，同网段能截到",
     "换成 SSH"),
    (_port(21) + r"|\bftp\b", "info",
     "FTP 开着",
     "文件传输服务，老协议、通常明文",
     "确认是否还需要，能换 SFTP 就换"),
    (_port(161) + r"|\bsnmp\b", "info",
     "SNMP 开着",
     "监控协议——默认配置常把设备信息全抖出来",
     "换掉出厂默认串，别留着一看就是没改过"),
    (_port(873) + r"|\brsync\b", "info",
     "rsync 端口开着",
     "有时不设口令就能整目录拉走",
     "确认是否要认证"),
    (_port(2049) + r"|\bnfs\b", "info",
     "NFS 共享开着",
     "挂载权限配错时，别人能读写你的目录",
     "检查导出权限与来源限制"),

    # -------------------------------------------------------------------- HTTPS
    (_port(443) + r"|\bhttps\b", "ok",
     "网页走 HTTPS（443）",
     "浏览器到服务器之间是加密的，旁路的人看不到内容",
     "保持"),
    (r"self-signed|selfsigned|自签", "info",
     "证书是自签的",
     "加密有，但「这台机器确实是它」没人背书——浏览器会弹警告",
     "换成正规证书（Let's Encrypt 就够）"),

    # ------------------------------------------------------------------ 访问控制
    (_status(401) + r"|需要登录|login required|authorization required", "info",
     "有一道要口令的墙（401）",
     "墙后面是有东西的——口令强度就是这道墙的高度",
     "试常见口令，或确认口令策略"),
    (_status(403) + r"|\bforbidden\b|拒绝访问", "info",
     "有一处被拦住了（403）",
     "路径存在但不给看——常有绕过方式（换大小写、加点号、换编码）",
     "试几种绕过，或确认这就是预期"),
    # 默认口令：要成对的凭据形状（admin:admin / admin/admin / user=admin），
    # 不许被「admin password policy」这种描述性文字触发。
    (r"(?:admin|root|user(?:name)?|password|pwd)\s*[:=/|]\s*(?:admin|root|"
     r"password|123456|changeme|default)\b"
     r"|默认口令|弱口令|default\s+(?:password|credentials?)\b", "bad",
     "用默认/常见账号密码就能进",
     "这是最常见的一条路：字典里排第一的就是它",
     "改掉默认口令"),
    # `\b` 挡不住中文：「有登录页」里 登 前面是汉字（也算 word 字符），
    # 词边界不成立 -> 这条规则在中文证据上永远不触发。测试钉出来的。
    (r"登录页|login page|signin|sign in\b", "info",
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
    (r"server-status|server-info|actuator|/debug|phpinfo|\btrace\b", "warn",
     "一个调试/状态页开着",
     "它会把内部信息直接印给人看：路径、参数，有时连环境变量",
     "生产环境关掉，或加口令"),
    (_status(500) + r"|internal server error|traceback|stack trace|"
     r"sql syntax|you have an error in your sql", "bad",
     "程序报了错，而且错误信息印在页面上",
     "错误里常带着内部路径、文件名、SQL 语句——顺手就把内部结构交出去了",
     "把报错收进日志，页面只留一句人话"),
    (_status(502, 503, 504), "info",
     "后端有过一次网关错误",
     "说明前面还有一层代理，后端当时没答上来",
     "看后端日志，确认是偶发还是常态"),

    # ------------------------------------------------------------------ 拿到东西
    (r"flag\{[^}]*\}", "ok",
     "拿到一个标记（flag）",
     "这是记分牌：说明这条路确实走通了，不是猜的",
     "照这条路的思路继续往里挖"),
    # 凭据形状。原来只列 password/passwd/pwd/secret/token/api_key——
    # `db_pass='hunter2'` 这类**带前缀的常见命名**（db_pass / user_pass /
    # mysql_pass）一条都不命中，而它恰恰是"客户一查就倒"的典型条目
    # （本地演示实测：报了发现，人话结论表里却没有它）。
    # 左边界用 (?<![a-z0-9]) 而不是 \b：`bypass = 1` 里的 "pass" 前面是
    # 字母，必须挡掉；`db_pass=` 里的 "pass" 前面是下划线，要放行。
    (r"(?<![a-z0-9])(?:[a-z0-9]+[_-])?"
     r"(pass(?:word|wd)?|pwd|secret|token|api[_-]?key|credential)"
     r"\s*[:=]\s*\S+", "warn",
     "看到一串凭据/密钥",
     "凭据一旦露出来就等于发出去了——拿到的人不必再猜",
     "确认它的权限范围，能轮换的就轮换"),
    (r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "info",
     "页面里出现了邮箱地址",
     "常用来发通知/找回密码——也常是用户名枚举的线索",
     "看它是否泄露了内部命名规律"),
)

def _compile_rules() -> tuple:
    """编译规则表；写坏一条只跳过它，不拖垮整层。

    这层是给人看结论的——一条正则的手误不该让报告里没有"人话结论"一节。
    """
    out = []
    for i, (pat, lvl, what, matters, todo) in enumerate(RULES):
        try:
            out.append((re.compile(pat, re.I), lvl, what, matters, todo))
        except re.error as exc:
            log.warning("plain: 规则 #%d 写坏了，已跳过（%s）: %r", i, exc, pat[:60])
    return tuple(out)


log = __import__("logging").getLogger("plain")
_COMPILED = _compile_rules()

# --------------------------------------------------------------------------
# 需要按行/按集合判断的规则（正则表达不动的部分）
# --------------------------------------------------------------------------
_SET_COOKIE = re.compile(r"^\s*set-cookie:", re.I)
_HAS_HTTPONLY = re.compile(r"httponly", re.I)
_HAS_SECURE = re.compile(r"\bsecure\b", re.I)
_IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_ADDR_PORT = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}:\d{2,5}\b")
_INTERNAL = re.compile(r"\b(?:10|192)\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"
                       r"|\b172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b")


def _rule_set_cookie(text: str, excl: set) -> Note | None:
    """Set-Cookie 缺 HttpOnly / Secure——必须按行看。

    旧写法 `Set-Cookie:[^\\n]*(?<!HttpOnly)\\bcookie\\b` 要求值里再出现单词
    cookie，于是**有无 HttpOnly 都不命中**（实测）。改成按行解析。
    """
    try:
        for line in text.splitlines():
            if not _SET_COOKIE.match(line):
                continue
            if _HAS_HTTPONLY.search(line):
                continue
            if _HAS_SECURE.search(line):
                continue
            return Note("info",
                        "Cookie 没设 HttpOnly / Secure",
                        "网页脚本能读到会话 Cookie，且它可能走明文",
                        "给会话 Cookie 补上 HttpOnly 与 Secure")
    except Exception:                                       # noqa: BLE001
        return None
    return None


_NEG_HTTPS = re.compile(r"(?:没看到|没见|未见|没有|无|不含|no|not|without)\s*"
                        r"\bhttps?\b|https?\b[^\n]{0,6}(?:缺席|没有|未见)", re.I)


def _https_seen(text: str) -> bool:
    """HTTPS 到底有没有——**先剔掉否定式提及**。

    "没看到 HTTPS" 里也有 HTTPS 这个词。不剔否定，这条规则会被自己引用的
    结论噎住（证据文本里常写「只有 80 端口，没看到 HTTPS」）。
    """
    stripped = _NEG_HTTPS.sub(" ", text)
    return bool(re.search(_port(443), stripped, re.I)
                or re.search(r"\bhttps\b", stripped, re.I))


def _rule_http_only(text: str, excl: set) -> Note | None:
    """只看到 HTTP、没看到 HTTPS。

    旧写法 `\\b80\\b(?!.*\\b443\\b)` 是全文前瞻——正文里任何位置出现过 443
    就永久闭嘴，而 80 本身又是裸数字。改成端口形状 + 否定感知的集合判断。
    """
    try:
        if not re.search(_port(80), text, re.I):
            return None
        if _https_seen(text):
            return None
        return Note("info",
                    "只看到 HTTP（80），没看到 HTTPS",
                    "页面内容是明文传的，同网段能读到",
                    "上 HTTPS")
    except Exception:                                       # noqa: BLE001
        return None


def _rule_new_internal(text: str, excl: set) -> Note | None:
    """剔除靶机自己之后还剩内网地址 = 真的有新的一跳可走。"""
    try:
        rest = _drop_excluded(text, excl)
        if _INTERNAL.search(rest):
            return Note("info",
                        "证据里出现了内网地址",
                        "说明这台机器知道内网里还有什么——顺着地址能继续往里走",
                        "拿这些地址继续探，找下一跳")
    except Exception:                                       # noqa: BLE001
        return None
    return None


def _rule_new_addr_port(text: str, excl: set) -> Note | None:
    """剔除靶机自己（含端口）之后还剩 地址:端口 = 多一条可打的路。"""
    try:
        rest = _drop_excluded(text, excl)
        if _ADDR_PORT.search(rest):
            return Note("info",
                        "出现了 地址:端口 形式的目标",
                        "每多一个 地址:端口，就多一条可打的路",
                        "逐个试，别只打第一个")
    except Exception:                                       # noqa: BLE001
        return None
    return None


SPECIALS = (_rule_set_cookie, _rule_http_only,
            _rule_new_internal, _rule_new_addr_port)

# --------------------------------------------------------------------------
# 只扫"看到的事实"：剔 TRIED 段 + 剔失败行
# --------------------------------------------------------------------------
_HEAD = re.compile(r"^\s{0,3}#{1,6}\s*(\**)([A-Za-z \u4e00-\u9fff_-]+)\1")
_DEAD = re.compile(
    r"(?:->|=>|\bresult\b|\bgot\b|\breturned\b|\banswer\b)?\s*"
    r"(?:fail(?:ed|s|ure|ing)?\b|denied\b|rejected\b|refused\b|closed\b"
    r"|timeout|timed out\b|\b404\b|not found\b|no route\b|unreachable\b"
    r"|connection (?:reset|refused)\b|\bn/?a\b|\bno match\b|空响应\b|失败\b)",
    re.I)


def observed_text(text: str) -> str:
    """把证据文本压成"只有观测、没有试错"的版本。

    两条剔除规则（都是实测出来的误报源）：
      1. `## TRIED` 段整段剔掉——那一段按定义是"试过什么、结果如何"；
      2. 任何带失败标记的行剔掉（`-> fail` / 404 / denied / refused /
         closed / timeout / unreachable / 失败），无论它在哪个段。

    段落标题认 `#`..`######`；标题里含 TRIED（不区分大小写）即算试错段。
    """
    try:
        keep: list = []
        in_tried = False
        for line in str(text or "").splitlines():
            m = _HEAD.match(line)
            if m:
                in_tried = "tried" in m.group(2).lower()
                keep.append(line)          # 标题本身留着（无害）
                continue
            if in_tried:
                continue
            if _DEAD.search(line):
                continue
            keep.append(line)
        return "\n".join(keep)
    except Exception:                                       # noqa: BLE001
        return str(text or "")


def _exclude_literals(exclude) -> list:
    """靶机地址的字面量形态：带协议/带路径/带端口都要能剔掉。"""
    out: set = set()
    for raw in (exclude or ()):
        s = str(raw or "").strip().lower()
        if not s:
            continue
        s = re.sub(r"^[a-z][a-z0-9+.-]*://", "", s)
        s = s.split("/")[0].strip()
        if not s:
            continue
        out.add(s)
        host = s.rsplit(":", 1)[0] if s.count(":") == 1 else s.strip(".")
        if host:
            out.add(host)
    return sorted(out, key=len, reverse=True)     # 长的先剔，避免剔半截


def _drop_excluded(text: str, literals: list) -> str:
    rest = text
    for lit in literals:
        rest = re.sub(r"(?<![\w.-])" + re.escape(lit) + r"(?![\w.-])", " ", rest)
    return rest


def review(text: str, limit: int = 0, exclude=None) -> list:
    """扫证据文本 -> 人话结论列表（按要紧度排序，一条规则最多一条）。

    limit=0 表示不限。exclude 是要从"新地址"判断里剔掉的已知地址（靶机自己）。
    永不抛：这层是给人看的，不该拖垮出报告。
    """
    out: list = []
    try:
        blob = str(text or "")
        if not blob.strip():
            return []
        seen_text = observed_text(blob)
        lits = _exclude_literals(exclude)
        for rx, lvl, what, matters, todo in _COMPILED:
            if rx.search(seen_text):
                out.append(Note(lvl, what, matters, todo))
        for fn in SPECIALS:
            try:
                note = fn(seen_text, set(lits))
            except Exception:                               # noqa: BLE001
                continue
            if note is not None:
                out.append(note)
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
        # 只剩 ok 条目时别说「0 条留意项」——那是数出来的，不是看出来的
        if n_info == 0:
            return (f"没有要处理也没有要留意的：{worst.what}。"
                    f"可以从这里开始挑软柿子。")
        return (f"整体是好的：{n_info} 条留意项，没有要处理的。"
                f"可以从这里开始挑软柿子：{worst.what}。")
    except Exception:                                       # noqa: BLE001
        return "总评生成失败——看下面的逐条结论。"


def evidence_table(notes: list) -> list:
    """给人话表用：(要紧度标签, 发现了什么, 为什么, 建议)。"""
    return [(LEVEL_LABEL.get(n.level, n.level), n.what, n.matters, n.todo)
            for n in (notes or [])]