"""发现（finding）的模型：从「一面旗」升级到「一条能交付的发现」。

专家 review 的核心改造：**目标模型从 flag 换成 findings + 证据 + 严重度 +
修复建议**。好消息是管道都在——三账本、events.jsonl、人话结论表、分层报告
都已就位；缺的只是 `report_flag` 的入参形状：原来只有一个字符串字段，于是

* 严重度是事后用正则从文本里猜的（plain.py 的规则表）；
* 去重是精确串比，同一处洞换个写法就记两条；
* 没有位置、没有证据指针、没有修复建议——客户收不了。

所以这里把可选字段补齐。**全部可选**：平台版一个字段都不用改，缺省即旧行为
（`report_flag(flag)` 照旧），渗透版的报告因此能出发现清单表。

严重度还有一道交叉校验：模型自己说的档位，与 plain.py 从证据文本里独立
判出的档位不一致时，在报告里标成「复核」——这是误报率唯一的抓手。
两套判据共用同一张规则表，不另养一份。
"""
from __future__ import annotations

import re

import plain

# 严重度档位（由重到轻）。用五档而不是四档：CVSS 的通行说法客户认。
SEVERITIES = ("critical", "high", "medium", "low", "info")

# 档位 -> plain 的四档要紧度（复用同一套标签与排序，措辞不在两处漂移）
SEV_TO_LEVEL = {"critical": "bad", "high": "bad", "medium": "warn",
                "low": "info", "info": "ok"}

# 模型可能用中文或缩写答，都认。认不出来就当没给（不猜）。
_SEV_ALIAS = {
    "crit": "critical", "critical": "critical", "urgent": "critical",
    "severe": "critical", "高": "high", "严重": "high", "high": "high",
    "major": "high", "中": "medium", "medium": "medium", "med": "medium",
    "moderate": "medium", "低": "low", "low": "low", "minor": "low",
    "信息": "info", "提示": "info", "info": "info", "informational": "info",
    "none": "info",
    "要紧": "critical", "紧急": "critical", "一般": "low",
}

_LEVEL_TO_SEV = {v: k for k, v in SEV_TO_LEVEL.items()}


def normalise_severity(raw: str) -> str:
    """认档位。认不出来返回 ""（不猜——猜出来的严重度是误报的主要来源）。"""
    try:
        s = str(raw or "").strip().lower()
        if not s:
            return ""
        s = re.sub(r"[\s_\-]+", "", s)
        if s in _SEV_ALIAS:
            return _SEV_ALIAS[s]
        for key, sev in _SEV_ALIAS.items():
            if s.startswith(key):
                return sev
        return ""
    except Exception:                                       # noqa: BLE001
        return ""


def rank(severity: str) -> int:
    """排序用：认不出的排最后。"""
    try:
        return SEVERITIES.index(severity) if severity in SEVERITIES else 99
    except Exception:                                       # noqa: BLE001
        return 99


def label(severity: str) -> str:
    """人话档位标签（复用 plain.LEVEL_LABEL）。"""
    return plain.LEVEL_LABEL.get(SEV_TO_LEVEL.get(severity, ""), "没判")


def _clean(text: str) -> str:
    return re.sub(r"\s+", " ", str(text or "")).strip()


class Finding:
    """一条发现。字段全可选，除了 flag（那是它存在的理由）。"""

    __slots__ = ("code", "flag", "kind", "severity", "where", "evidence",
                 "fix", "dup")

    def __init__(self, code: str = "", flag: str = "", kind: str = "",
                 severity: str = "", where: str = "", evidence: str = "",
                 fix: str = ""):
        self.code = _clean(code)
        self.flag = _clean(flag)
        self.kind = _clean(kind).lower()[:40]
        self.severity = normalise_severity(severity)
        self.where = _clean(where)[:200]
        self.evidence = _clean(evidence)[:600]
        self.fix = _clean(fix)[:400]
        self.dup = False          # True = 撞到已有条目，只是又确认了一次

    # ------------------------------------------------------------------
    @property
    def key(self) -> tuple:
        """去重键：位置 + 类别 + 载荷。

        为什么不是精确串比：同一处洞模型常报成 `flag{x}`、`FLAG{X}`、
        `/login?id=1 -> flag{x}` 三种写法；按这三段归一化后就能认出是
        同一处，而不同参数上的同类洞（`?id=` vs `?cat=`）仍然是两条。
        """
        return (self.where.lower(), self.kind, self.flag.lower())

    @property
    def title(self) -> str:
        """一句话标题：类别 + 位置。给人扫表格用。"""
        bits = [b for b in (self.kind, self.where) if b]
        return " · ".join(bits) if bits else (self.flag[:80] or "（没写是什么）")

    def line(self) -> str:
        """一行人话：档位 + 标题 + 凭什么 + 怎么修。"""
        parts = [f"[{label(self.severity)}] {self.title}"]
        if self.evidence:
            parts.append(f"凭什么：{self.evidence}")
        if self.fix:
            parts.append(f"怎么修：{self.fix}")
        elif self.severity:
            parts.append("怎么修：没给（报告里会标出来）")
        return "；".join(parts)

    def table_row(self) -> str:
        cells = [label(self.severity) or "没判", self.kind or "—",
                 self.where or "—", self.evidence or "—", self.fix or "—"]
        return "| " + " | ".join(c.replace("|", "\\|") for c in cells) + " |"

    def needs_review(self) -> str:
        """交叉校验：模型说的档位 vs 证据独立判出的档位。不一致给人话。

        返回空串 = 一致或没法判。这条是误报率的抓手：模型爱把一切都报成
        "要紧"，而证据文本往往只支持"留意"。
        """
        if not self.severity:
            return ""
        notes = plain.review(self.evidence or self.flag, limit=1)
        if not notes:
            return ""
        guessed = SEV_TO_LEVEL.get(notes[0].level, "")
        if not guessed:
            return ""
        mine, theirs = rank(self.severity), rank(guessed)
        # 差两档以上才报：一档之差在口径模糊地带，报多了是噪音
        if abs(mine - theirs) < 2:
            return ""
        return (f"模型说「{label(self.severity)}」，可证据独立看只有"
                f"「{plain.LEVEL_LABEL.get(notes[0].level, '?')}」"
                "——复核一下是不是拔高了")

    def as_dict(self) -> dict:
        return {"flag": self.flag, "kind": self.kind,
                "severity": self.severity, "where": self.where,
                "evidence": self.evidence, "fix": self.fix,
                "code": self.code}


class Findings:
    """一条会话收到的全部发现：去重、排序、出表。永不抛。"""

    def __init__(self):
        self.items: list = []
        self._seen: dict = {}

    # ------------------------------------------------------------------
    def add(self, code: str = "", flag: str = "", meta: dict = None) -> Finding:
        meta = meta or {}
        f = Finding(code, flag,
                    kind=str(meta.get("kind") or ""),
                    severity=str(meta.get("severity") or ""),
                    where=str(meta.get("where") or ""),
                    evidence=str(meta.get("evidence") or ""),
                    fix=str(meta.get("fix") or ""))
        if not f.flag:
            return f
        hit = self._seen.get(f.key)
        if hit is not None:
            hit.dup = True
            # 已有的那条信息更全就不覆盖；缺的字段这次补上
            for name in ("kind", "severity", "where", "evidence", "fix"):
                if not getattr(hit, name) and getattr(f, name):
                    setattr(hit, name, getattr(f, name))
            return hit
        self._seen[f.key] = f
        self.items.append(f)
        return f

    # ------------------------------------------------------------------
    def __len__(self) -> int:
        return len(self.items)

    def __iter__(self):
        return iter(self.items)

    def __bool__(self) -> bool:
        return bool(self.items)

    @property
    def texts(self) -> list:
        """载荷列表——results.json / 报表页 / guard 都吃这个，保持旧形状。"""
        return [f.flag for f in self.items]

    def ranked(self) -> list:
        return sorted(self.items, key=lambda f: (rank(f.severity), f.dup))

    def counts(self) -> dict:
        out = {s: 0 for s in SEVERITIES}
        out["未判"] = 0
        for f in self.items:
            out[f.severity if f.severity in out else "未判"] += 1
        return out

    def deduped(self) -> int:
        """重复确认过几次（并行路线/多轮重打的痕迹）。"""
        return sum(1 for f in self.items if f.dup)

    def reviews(self) -> list:
        """需要复核的条目（人话串）。"""
        out: list = []
        for f in self.items:
            note = f.needs_review()
            if note:
                out.append(f"{f.title}——{note}")
        return out

    # ------------------------------------------------------------------
    def lines(self) -> list:
        """人话结论表用的一行行（档位 / 标题 / 凭什么 / 建议）。"""
        return [f.line() for f in self.ranked()]

    def table(self) -> list:
        """markdown 发现清单表（客户交付物的骨架）。

        五栏全空（只剩"没判"这个占位）的行不出表：write_report 的注释写着
        「五栏全空的一条都不该有——那是报告写了但没人能照着做的来源」，
        可原来只滤"一行都没有"。本地演示实测：模型报两条裸载荷
        （`db_pass='hunter2'` / `flag{…}`，没有 kind/where/evidence/fix）
        就出两行 `| 没判 | — | — | — | — |`，正是那句注释点名要避免的东西。
        """
        head = ["| 档位 | 类别 | 位置 | 凭什么 | 怎么修 |",
                "|---|---|---|---|---|"]
        rows = [f.table_row() for f in self.ranked()
                if (f.kind or f.where or f.evidence or f.fix)]
        return head + rows if rows else []

    def summary(self) -> str:
        try:
            c = self.counts()
            bits = [f"{plain.LEVEL_LABEL[SEV_TO_LEVEL[s]]} {c[s]}"
                    for s in ("critical", "high", "medium", "low") if c[s]]
            if c["info"]:
                bits.append(f"留意 {c['info']}")
            if c["未判"]:
                bits.append(f"没判档 {c['未判']}")
            dup = self.deduped()
            text = f"共 {len(self.items)} 条发现：" + ("、".join(bits) if bits else "空")
            if dup:
                text += f"（其中 {dup} 条被重复确认过，已并成一条）"
            return text
        except Exception:                                       # noqa: BLE001
            return f"共 {len(self.items)} 条发现"