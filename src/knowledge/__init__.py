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
# cve.md：组件指纹单（HuntForge 88 条 CVE 情报库移植）——实盘 CTF 大半是
# "认出组件"的题，指纹→payload 的映射每场都用得上，故与 flaghunt 同为常驻。
_ALWAYS = ["flaghunt.md", "cve.md"]


def load_knowledge(ch) -> str:
    """Return base playbook + selected dimension playbooks for a challenge."""
    text = f"{getattr(ch, 'unique_code', '')} {getattr(ch, 'description', '') or ''}".lower()
    selected: list[str] = []
    for keywords, fname in _RULES:
        if any(k in text for k in keywords):
            if fname not in selected:
                selected.append(fname)
    # cap to avoid bloating the prompt
    selected = selected[:3]
    parts = []
    for fname in ["base.md"] + _ALWAYS + selected:
        path = os.path.join(_DIR, fname)
        try:
            with open(path, encoding="utf-8") as fh:
                parts.append(fh.read())
        except OSError:
            continue
    if not selected:
        parts.append("(No dimension-specific playbook matched; rely on the general rules and your own judgment.)")
    return "\n\n".join(parts)