"""授权范围闸门：哪些主机可以打。

专家 review 点名的一条：**安全闸门要落在工具/网络层，光靠提示词不行**。
系统提示里写着"别打出圈"——弱模型会忘、长上下文会稀释；更糟的是 http
工具默认跟随 302，一条重定向就能把人带到范围外，而模型根本不知道发生了什么。

所以出网的每一跳都过这道闸：

* **http**——请求前查 host；跟随重定向时逐跳查，出圈就停在圈外第一跳，
  并在回包里写明"它想飘去哪"。挡下之外还要**看得见**，这是防呆的一半。
* **shell**——从命令里认出主机（URL / CIDR / 网络命令的第一个参数 / 裸 IP），
  认出圈外的就整条挡下，理由写清是哪一段越界。
* **tcp**——连之前查 host。

挡下不抛异常、不中断会话：返回一句人话理由，模型看得到、能换向量。
范围本身**永不抛**：解析不出来的条目直接忽略（记进 `skipped`），
一条都解析不出来就当"不限"，并在报告里说清"没设范围"而不是假装设了。
"""
from __future__ import annotations

import ipaddress
import re

from dataclasses import dataclass

# 容器自己：localhost / 回环永远算在范围内——它不是"范围外的资产"，
# 是执行者本人。guard.normalise_target 另有一条专门的容器陷阱提醒。
LOOPBACK = ("localhost", "127.0.0.1", "0.0.0.0", "::1", "[::1]", "")

# 常见网络命令：它们的第一个位置参数几乎总是主机。只在这些动词后认主机，
# 是为了不把版本号、awk 变量、路径里的点当成主机误挡。
_NET_VERBS = (
    "nmap", "curl", "wget", "nc", "ncat", "ssh", "scp", "sftp", "rsync",
    "hydra", "medusa", "sqlmap", "gobuster", "dirb", "ffuf", "nikto",
    "whatweb", "wafw00f", "enum4linux", "smbclient", "smbmap", "nuclei",
    "dig", "nslookup", "host", "ping", "fping", "masscan", "mysql", "psql",
    "redis-cli", "mongosh", "rclone", "telnet", "openssl",
)

# 命令里能认出主机的四种形状
_URL_RE = re.compile(r"(?:https?|ftp|socks5?)://([^\s/;'\"|&]+)", re.I)
_CIDR_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})\b")
_IPV4_RE = re.compile(r"(?<![\d./])(\d{1,3}(?:\.\d{1,3}){3})(?![\d./])")
_VERB_HOST_RE = re.compile(
    r"(?:^|[\s|;&(])(" + "|".join(_NET_VERBS) + r")\s+"
    r"(?:-{1,2}[^\s]*\s+)*([^\s|;&()]+)", re.I)

_HOSTISH_RE = re.compile(r"^[a-z0-9][a-z0-9._~-]*$", re.I)


def host_of(spec: str) -> str:
    """从 URL / host[:port] / [v6]:port 里取出主机名（小写）。取不出返回 ""。"""
    try:
        s = str(spec or "").strip()
        if not s:
            return ""
        rest = s.split("://", 1)[1] if "://" in s else s
        rest = rest.split("/")[0].split("?")[0].split("#")[0]
        rest = rest.rsplit("@", 1)[-1]                 # user:pass@host
        if rest.startswith("["):                       # [::1]:8080
            end = rest.find("]")
            return rest[1:end].lower() if end > 0 else ""
        return rest.split(":")[0].lower()
    except Exception:                                   # noqa: BLE001
        return ""


@dataclass
class Rule:
    """一条范围规则。kind: any / host / domain / cidr。"""

    kind: str = "host"
    value: str = ""
    net: object = None          # ipaddress network（cidr）
    suffix: str = ""            # ".example.com"（domain 的子域匹配）
    apex: bool = True           # False = `*.d` 的严格写法：裸 d 不算在内

    @property
    def label(self) -> str:
        return self.value or "*"

    def matches(self, host: str) -> bool:
        """host 是否落在这条规则里。host 为空 = 判不了，放行。"""
        try:
            h = host_of(host)
        except Exception:                               # noqa: BLE001
            return True
        if not h or h in LOOPBACK:
            return True
        if self.kind == "any":
            return True
        if self.kind == "cidr":
            try:
                return ipaddress.ip_address(h) in self.net
            except ValueError:
                return False
        if self.kind == "domain":
            # 裸写 example.com 含它自己与全部子域：人这么写就是要这一整片；
            # `*.example.com` 是显式的严格写法，裸 example.com 不算在内。
            if self.apex and h == self.value:
                return True
            return bool(self.suffix) and h.endswith(self.suffix)
        return h == self.value


def parse_spec(spec: str) -> Rule | None:
    """解析一条范围写法。解析不出来返回 None（由调用方记进 skipped）。"""
    try:
        s = str(spec or "").strip().strip("\"'`()[]{}<>，。；;、")
        if not s:
            return None
        if s in ("*", "all", "any", "-"):
            return Rule("any", "*")
        if s.startswith("*."):               # 通配域：先剥再判，否则 * 过不了主机名正则
            rest = s[2:].strip().lower()
            if not _HOSTISH_RE.match(rest):
                return None
            return Rule("domain", rest, suffix="." + rest, apex=False)
        if "/" in s:                         # CIDR 必须在 host_of 之前判——
            try:                             # host_of 会把 `/24` 当路径切掉
                net = ipaddress.ip_network(s.lower(), strict=False)
            except ValueError:
                return None
            return Rule("cidr", str(net), net=net)
        s = host_of(s) or s.lower()          # 带协议/端口也认：http://x/ -> x
        if not s or s in LOOPBACK:
            return Rule("host", s or "localhost")
        if not _HOSTISH_RE.match(s):
            return None
        if "." in s:
            return Rule("domain", s, suffix="." + s)
        return Rule("host", s)
    except Exception:                                   # noqa: BLE001
        return None


def parse_specs(specs) -> tuple:
    """多条写法 -> (rules, skipped)。永不抛。"""
    if isinstance(specs, str):
        specs = specs.split(",")
    rules: list = []
    skipped: list = []
    seen: set = set()
    for raw in list(specs or []):
        raw = str(raw or "").strip()
        if not raw:
            continue
        rule = parse_spec(raw)
        if rule is None:
            skipped.append(raw)
            continue
        key = (rule.kind, rule.value)
        if key in seen:
            continue
        seen.add(key)
        rules.append(rule)
    return rules, skipped


class Scope:
    """授权范围。空范围 = 不限（并在 describe 里说清，别假装设了）。"""

    def __init__(self, specs=None, *, derived: bool = False):
        self.rules, self.skipped = parse_specs(specs)
        self.derived = derived          # True = 从靶机地址推出来的，不是人指定的
        self.escapes: list = []         # [(host, what)] 想飘出圈的记录
        # 域规则解析出来的地址也收进范围：靶机写 web.internal，模型直接打
        # 10.0.0.5 是同一种资产，不该被自己的范围规则挡下来。
        self._extra: set = set()
        for rule in self.rules:
            if rule.kind != "domain":
                continue
            for addr in _resolve(rule.value):
                self._extra.add(addr)

    # ------------------------------------------------------------------
    @property
    def open(self) -> bool:
        """True = 不限范围（没设、或显式 `*`）。"""
        return (not self.rules) or any(r.kind == "any" for r in self.rules)

    def matches(self, host: str) -> bool:
        try:
            h = host_of(host)
            if not h or h in LOOPBACK or h in self._extra:
                return True
            if self.open:
                return True
            return any(r.matches(h) for r in self.rules)
        except Exception:                                   # noqa: BLE001
            return True

    def check(self, host: str) -> tuple:
        """(ok, 人话理由)。ok=True 时理由为空串。"""
        if self.matches(host):
            return True, ""
        h = host_of(host)
        return False, (f"`{h}` 不在授权范围里（范围：{self.short()}）——"
                       "要打出圈就把它加进范围，或者换个圈内的目标")

    def cidr_ok(self, cidr: str) -> bool:
        """CIDR 只要与范围有交集就放行（nmap 扫一段是常规动作）。

        完全不相交才挡：那种情况整段都是范围外的资产。
        """
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            return True
        if self.open:
            return True
        for rule in self.rules:
            if rule.kind == "cidr":
                try:
                    if net.overlaps(rule.net):
                        return True
                except (TypeError, ValueError):
                    continue
            elif rule.kind == "domain":
                continue
            else:
                try:
                    if ipaddress.ip_address(rule.value) in net:
                        return True
                except ValueError:
                    continue
        # 域规则解析出的地址也算交集
        for addr in self._extra:
            try:
                if ipaddress.ip_address(addr) in net:
                    return True
            except ValueError:
                continue
        return False

    # ------------------------------------------------------------------
    def note_escape(self, host: str, what: str = "") -> str:
        """记一笔"想飘出圈"，返回去重后的计数串。审计用。"""
        h = host_of(host)
        if not h:
            return ""
        tag = (h, what)
        if tag not in self.escapes:
            self.escapes.append(tag)
        return f"出圈 {len(self.escapes)} 次"

    def short(self) -> str:
        """只列范围本身，不带「由靶机地址推出」「认不出的写法」那些后缀。

        给别的句子引用时用——`（范围：10.0.0.5（由靶机地址推出））` 这种
        括号套括号读起来像绕口令。
        """
        if self.open:
            return "不限"
        return " / ".join(r.label for r in self.rules)

    def describe(self) -> str:
        if self.open:
            if not self.rules:
                return "不限（没设范围）"
            return "不限（`*`）"
        text = " / ".join(r.label for r in self.rules)
        if self.derived:
            text += "（由靶机地址推出）"
        if self.skipped:
            text += f"；认不出的写法：{'、'.join(self.skipped)}"
        return text

    def lines(self) -> list:
        """给人话层/报告用的几行说明。"""
        out: list = []
        if self.open:
            out.append(f"**授权范围**：{self.describe()}"
                       + ("——范围没设，等于没有边界；出圈不会被挡"
                          if not self.rules else ""))
        else:
            out.append(f"**授权范围**：{self.describe()}")
        if self.escapes:
            hosts = "、".join(f"`{h}`" for h, _ in self.escapes[:6])
            out.append(f"**出圈尝试**：{len(self.escapes)} 次"
                       f"（{hosts}{'…' if len(self.escapes) > 6 else ''}"
                       "）——都被挡在圈外，没打出去")
        return out


def _resolve(name: str) -> list:
    """尽力解析域名到地址（/etc/hosts 与 DNS 都算）。失败返回空表。"""
    import socket
    try:
        infos = socket.getaddrinfo(name, None)
    except Exception:                                       # noqa: BLE001
        return []
    seen: list = []
    for info in infos or []:
        try:
            addr = info[4][0]
        except (IndexError, TypeError):
            continue
        if addr not in seen:
            seen.append(addr)
    return seen


def hosts_in(text: str) -> list:
    """从一段文本里认出主机（shell 命令用）。宁少勿滥——误挡一次就浪费模型一步。

    三种形状：
    * URL：`curl http://x/`、`sqlmap -u "http://x/?id=1"`
    * 网络动词的第一个位置参数：`ssh x`、`hydra -L .. x`、`nmap -p- x`
    * 裸 IPv4：`for h in 10.0.0.1 10.0.0.2`
    主机名只在动词后认、且**必须带点**——否则 `openssl version` 会把
    `version` 当主机，版本号、awk 变量、路径里的点同理。单标签主机名
    （`ssh db`）因此漏认：漏认只是少挡一次，误挡要浪费模型一步。
    """
    blob = str(text or "")
    found: list = []
    for m in _URL_RE.finditer(blob):
        found.append(m.group(1))
    for m in _VERB_HOST_RE.finditer(blob):
        found.append(m.group(2))
    for m in _IPV4_RE.finditer(blob):
        found.append(m.group(1))
    out: list = []
    seen: set = set()
    for tok in found:
        tok = str(tok or "").strip().strip("\"'")
        if not tok or tok.startswith("-") or "/" in tok or "." not in tok:
            continue                        # 单标签：见 docstring，宁漏勿误
        h = host_of(tok)
        if not h or h in seen:
            continue
        seen.add(h)
        out.append(h)
    return out


def cidrs_in(text: str) -> list:
    """从一段文本里认出 CIDR 写法（`nmap 10.0.0.0/24`）。"""
    try:
        return list(dict.fromkeys(_CIDR_RE.findall(str(text or ""))))
    except Exception:                                       # noqa: BLE001
        return []


def from_target(target: str) -> "Scope":
    """从靶机地址推默认范围：就是那台主机（含它解析出的地址）。

    推不出来（空、或整句是说明文字）就当不限——宁可不挡，别乱挡。
    """
    h = host_of(target)
    if not h:
        return Scope([], derived=True)
    return Scope([h], derived=True)
