"""防呆层：开打之前把能提前发现的都发现掉，打完之后把凭什么说清楚。

三条，各对应实盘里真实摔过的跟头：

* **地址防呆** —— 人手打的地址十次有三次写法不标准：少协议、多一层斜杠、
  带引号、在容器里打 localhost（那指的是容器自己）。这里收拾干净并**说清
  收拾了什么**，而不是让 agent 打满预算才发现打错了地方。
* **预算防呆** —— 预算小到只够看一眼时明确说出来。否则"跑完了"会冒充
  "打过了"，报告看着完整，其实什么都没碰。
* **范围与方法** —— 报告的专业骨架。人话层回答"要不要紧"，这节回答
  "凭什么这么说"：打的是什么、用了什么手段、证据从哪来、严重度怎么定的、
  这轮**没**覆盖什么。

同样是确定性映射（同 plain.py / steps.py 的理由）：不调模型、不占预算、
每步必有。所有函数永不抛——这层是给人兜底的，不该自己成为新的失败点。
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# 地址里允许出现的字符（主机名/点分十进制/localhost/百分号编码）。
# 出现别的（空格、中文、问号井号）基本就是打错了东西。
_HOSTISH = re.compile(r"^[A-Za-z0-9._~:%\-/@+]+$")
_LOOPBACK = ("localhost", "127.0.0.1", "0.0.0.0", "::1", "[::1]")


@dataclass
class Target:
    """规整后的目标地址 + 人话提示。

    raw   用户原样打的
    value 收拾干净、可以直接拿去打的
    hints 做了什么 / 可能想打什么（给人看的）
    ok    像不像个地址；False 不阻断，只是提醒
    kind  url / bare_port / bare_host / loopback / weird —— 决定提示措辞
    """

    raw: str = ""
    value: str = ""
    hints: list = field(default_factory=list)
    ok: bool = True
    kind: str = "url"

    @property
    def changed(self) -> bool:
        return self.value != self.raw


def normalise_target(raw: str) -> Target:
    """把人手打的地址收拾成能打的形状。永不抛。"""
    try:
        s = str(raw or "")
        orig = s
        hints: list = []

        # 1) 首尾空白与包裹符号：粘贴地址常带上引号/括号/尖括号
        s = s.strip().strip("\"'`()[]{}<>，。；;、")
        if s != orig:
            hints.append("去掉了首尾的空白或包裹符号")
        if not s:
            return Target(orig, "", ["没给地址"], False, "weird")

        # 2) 协议写错：http:/ / http// / https:foo —— 补回 //
        m = re.match(r"^(https?)\s*:/*\s*(.*)$", s, re.I)
        if m and ("//" not in s):
            scheme, rest = m.group(1).lower(), m.group(2)
            rest = rest.lstrip(":/")
            s = f"{scheme}://{rest}"
            hints.append(f"补回了协议后面缺的 `//`（现在按 {scheme}:// 打）")
        elif m and s[: m.end(1)] != m.group(1).lower():
            s = f"{m.group(1).lower()}{s[m.end(1):]}"
            hints.append("把协议改成小写")

        # 3) 多余的斜杠：协议后 `////`、路径中间 `///admin`、结尾 `///`
        before = s
        s = re.sub(r"(?<=:)//{2,}", "//", s)
        m2 = re.match(r"^(https?://[^/]*)(/.*)$", s, re.I)
        if m2:
            head, path = m2.group(1), m2.group(2)
            # 原样结尾就是重复斜杠（`///`、`//`）：那是手滑，不是根路径
            tail_dup = bool(re.search(r"/{2,}$", s))
            path = re.sub(r"/{2,}", "/", path)
            if tail_dup:
                path = "" if path == "/" else re.sub(r"/+$", "", path)
            s = head + path
        if s != before:
            hints.append("收掉了重复的斜杠")

        # 4) 主机名里的怪点：开头/结尾的点、连续点
        hostish = s.split("://", 1)[-1].split("/")[0]
        host = hostish.rsplit("@", 1)[-1].split(":")[0]
        fixed_host = host.strip(".")
        if ".." in fixed_host:
            fixed_host = re.sub(r"\.{2,}", ".", fixed_host)
        if fixed_host != host and fixed_host:
            s = s.replace(host, fixed_host, 1)
            hints.append("修掉了主机名里多出来的点")

        low = s.lower()
        bare_host = low.split("://", 1)[-1].split("/")[0]
        host_only = bare_host.rsplit("@", 1)[-1].split(":")[0]

        # 5) 认不出的字符 —— 大概是把说明当地址打了
        kind = "url"
        if not _HOSTISH.match(s) or re.search(r"[\s\u4e00-\u9fff]", s):
            kind = "weird"
            hints.append("这看起来不像地址（含空格或中文）——"
                         "例：`10.0.0.5` / `web.example.com:8080` / `https://…`")

        # 6) 容器里的回环地址：十次有两次栽在这儿。写不写协议都要提醒
        #    ——`localhost:8080` 这种裸写法同样是在打容器自己。
        if host_only in _LOOPBACK:
            kind = "loopback"
            hints.append(f"`{host_only}` 在容器里指容器自己，不是你的机器——"
                         "想打宿主或内网就换成那个地址")

        # 7) 没写协议 / 没写端口：说明会怎么兜底，而不是报错。
        #    weird 已经说过"这不像地址"了，再补一条端口提示只是噪音；
        #    loopback 的容器提醒更具体，kind 也让给它。
        if "://" not in low and kind != "weird":
            if re.search(r":\d{1,5}$", bare_host):
                if kind != "loopback":
                    kind = "bare_port"
                hints.append("没写协议——会自己试 http 与 https，两个都不通再报")
            else:
                if kind != "loopback":
                    kind = "bare_host"
                hints.append("没写协议和端口——会自己试常见端口（80/443/8080…）")

        # 8) 地址里带了账号密码：能用，但值得说一声
        if "@" in bare_host and "://" in low:
            hints.append("地址里带了账号密码——侦察与请求会一起拿去试")

        return Target(orig, s, hints, kind != "weird", kind)
    except Exception:                                       # noqa: BLE001
        return Target(str(raw or ""), str(raw or "").strip(),
                      ["地址规整出错，按原样打"], True, "url")


def describe_target(t: Target) -> str:
    """一行给人看的地址说明。"""
    try:
        if not t.value:
            return "（没有地址）"
        out = t.value
        if t.changed:
            out += f"（原样 `{t.raw}`）"
        return out
    except Exception:                                       # noqa: BLE001
        return str(getattr(t, "value", "") or "（没有地址）")


# 预算下限：低于这个数，报告再完整也只是"看了一眼"。
_QUICK_LOOK_MIN = 3.0
_SHALLOW_MIN = 10.0
_MIN_USEFUL_STEPS = 10


def budget_note(minutes: float = 0.0, steps: int = 0) -> list:
    """预算/步数太小时的人话提醒。0 = 用配置默认值，不瞎报。"""
    try:
        m = float(minutes or 0)
    except (TypeError, ValueError):
        return ["预算读不出来——按配置里的默认值走"]
    out: list = []
    if m <= 0:
        return []
    if m < _QUICK_LOOK_MIN:
        out.append(f"预算只有 {m:g} 分钟——大概只够看一眼，很可能打不深")
    elif m < _SHALLOW_MIN:
        out.append(f"预算 {m:g} 分钟——够扫一轮，深挖要另开一次")
    try:
        n = int(steps or 0)
    except (TypeError, ValueError):
        n = 0
    if 0 < n < _MIN_USEFUL_STEPS:
        out.append(f"步数上限 {n}——工具调用不到十次，很多手段来不及试")
    return out


def method_section(target: Target, goals: str, budget_min: float,
                   steps: int, findings: list, notes: list,
                   scope=None) -> list:
    """报告的「范围与方法」：回答"凭什么这么说"。"""
    try:
        lines = ["## 范围与方法", ""]
        lines.append(f"- **打的对象**：{describe_target(target)}")
        lines.append(f"- **委托**：{(goals or '').strip() or '体检（默认）'}")
        # 授权范围：闸门在工具层（见 scope.py），报告里要看得见边界在哪。
        # 「出圈 N 次」是产品化后最有说服力的一条审计指标。
        if scope is not None:
            try:
                for h in scope.lines():
                    lines.append(f"- {h}")
            except Exception:                                   # noqa: BLE001
                pass
        try:
            m = float(budget_min or 0)
            budget_txt = (f"{m:g} 分钟" if m > 0 else "配置默认值")
        except (TypeError, ValueError):
            budget_txt = "配置默认值"
        lines.append(f"- **预算**：{budget_txt}"
                     + (f" / 步数上限 {int(steps)}" if steps else ""))
        # 工具数从 steps.TOOL_PLAIN 的键集合取——它是与 TOOL_SCHEMAS 钉在
        # 一起的注册表。写死数字的旧版每次加工具都要记得改这里，忘一次
        # 报告就说谎（11 -> 22 那轮就差点漏）。
        tool_note = ""
        try:
            from steps import TOOL_PLAIN
            tool_note = f"，共 {len(TOOL_PLAIN)} 个工具"
        except Exception:                                       # noqa: BLE001
            pass
        lines.append("- **手段**：预侦察（多地址探测 + 协议回退 + `curl -k`）"
                     "→ shell / http / tcp / 文件读写列 / 知识库查册 / "
                     "密文试解 / CVE 比对 / 目录·端口·模板扫描 / "
                     "注入·监听·解码爆破" + tool_note)
        lines.append("- **证据来源**：三账本（ASSETS / FACTS / TRIED）"
                     "+ 步骤流水 + 预侦察摘要。上面的每条人话结论都只从这三处"
                     "推出来——**没打到的不算「没有」，算「没看」**。")
        lines.append("- **严重度口径**：")
        lines.append("  - **要紧**——拿到手就能用，或内部结构直接漏出去；先处理")
        lines.append("  - **要处理**——多了一条可走的路，或暴露面比预期大")
        lines.append("  - **留意**——不算错，但值得确认是不是有意为之")
        lines.append("  - **没问题**——这条路走通了或配置正确，留着当基线")
        counts: dict = {}
        for n in (notes or []):
            lvl = getattr(n, "level", "") or "?"
            counts[lvl] = counts.get(lvl, 0) + 1
        if counts:
            tally = "、".join(f"{lvl} {counts[lvl]}" for lvl in
                              ("bad", "warn", "info", "ok") if lvl in counts)
            lines.append(f"- **本轮计数**：{tally}；"
                         f"已报发现 {len(findings or [])} 条")
        for h in budget_note(budget_min, steps):
            lines.append(f"- **预算提醒**：{h}")
        lines.append("")
        return lines
    except Exception:                                       # noqa: BLE001
        return ["## 范围与方法", "", "- （生成失败——见其余各节）", ""]
