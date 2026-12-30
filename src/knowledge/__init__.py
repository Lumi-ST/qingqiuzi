"""Knowledge pack loader: pick playbooks by challenge signals."""
from __future__ import annotations

import os

_DIR = os.path.dirname(os.path.abspath(__file__))

# keyword -> playbook file(s)
_RULES = [
    (("web", "sql", "xss", "ssti", "upload", "csrf", "jwt", "api", "http",
      "php", "java", "shiro", "fastjson", "log4j", "struts", "inject"), "web.md"),
    (("binary", "rev", "reverse", "crackme", "elf", "exe", "apk", "jadx",
      "ghidra", "ida", "serial", "keygen"), "binary.md"),
    (("pwn", "overflow", "rop", "heap", "format", "shellcode", "bof"), "pwn.md"),
    (("pivot", "lateral", "intranet", "internal", "内网", "domain", "smb",
      "ssh", "hop", "chain", "multi"), "pivot.md"),
    (("cloud", "oss", "cos", "s3", "metadata", "imds", "sts", "k8s",
      "kubernetes", "docker", "container", "serverless", "ram", "cam"), "cloud.md"),
    (("waf", "evasion", "evade", "bypass", "filter", "detect", "对抗", "规避",
      "免杀"), "evasion.md"),
    (("crypto", "rsa", "aes", "hash", "md5", "steg", "encode", "cipher",
      "encoding", "密码", "隐写"), "crypto.md"),
    (("privesc", "privilege", "sudo", "suid", "sgid", "getcap", "capability",
      "root", "提权", "linpeas", "alwaysinstallelevated"), "privesc.md"),
]

# Universal skill packs: loaded on EVERY challenge — getting the flag is the
# common endpoint of all challenges, so the flag-hunt playbook is never
# routed away (installed from the lcl-tsecbench-100 full-score kb lineage).
# cve.md：CVE 指纹单（164 条 CVE 情报库移植）——实盘 CTF 大半是
# 「认出它是谁」的题，指纹→payload 的映射每场都用得上，故与 flaghunt 同为常驻。
_ALWAYS = ["flaghunt.md", "cve.md"]

# 四轮 review P2-2：选路不再按规则书写顺序取前 3。原来一道「内网 + Web +
# 提权」的题，web.md 永远排在 pivot.md / privesc.md 前面——规则表里谁写在前
# 谁赢，跟题面重心无关。改成按关键词命中数打分排序，同分按规则顺序（稳定）。
_MAX_SELECT = 3
# 注入总量上限（字符）：命中数够多时宁少选几本，别把 prompt 撑爆。
_MAX_CHARS = 26000


def _score(keywords, text: str) -> int:
    """命中数打分。长关键词权重高一点——「sql injection」比单字 "sql" 更像重心。"""
    n = 0
    for k in keywords:
        c = text.count(k)
        if c:
            n += c + (1 if len(k) >= 5 else 0)
    return n


def select_playbooks(ch) -> list:
    """题面 -> 选中的维度 playbook 文件名（按关键词命中数排序）。

    抽成独立函数是为了可测：选路是确定性逻辑，不该靠读拼出来的长文本
    反推「有没有选中某本」。
    """
    text = f"{getattr(ch, 'unique_code', '')} {getattr(ch, 'description', '') or ''}".lower()
    ranked = []
    for idx, (keywords, fname) in enumerate(_RULES):
        s = _score(keywords, text)
        if s > 0:
            ranked.append((-s, idx, fname))
    ranked.sort()
    selected: list[str] = []
    for _neg, _idx, fname in ranked:
        if fname not in selected:
            selected.append(fname)
        if len(selected) >= _MAX_SELECT:
            break
    return selected


def load_knowledge(ch) -> str:
    """Return base playbook + selected dimension playbooks for a challenge."""
    selected = select_playbooks(ch)
    parts = []
    used = 0
    dropped: list[str] = []
    for fname in ["base.md"] + _ALWAYS + selected:
        path = os.path.join(_DIR, fname)
        try:
            with open(path, encoding="utf-8") as fh:
                body = fh.read()
        except OSError:
            continue
        # 常驻两本不吃额度；维度 playbook 超额度就停选（保住重心在前面的几本）
        if fname in selected:
            if used + len(body) > _MAX_CHARS and parts:
                dropped.append(fname)
                continue
            used += len(body)
        parts.append(body)
    if not selected and not dropped:
        parts.append("(No dimension-specific playbook matched; rely on the general rules and your own judgment.)")
    if dropped:
        parts.append("(Playbooks over the injection budget, skipped: "
                     + ", ".join(dropped) + ")")
    return "\n\n".join(parts)
