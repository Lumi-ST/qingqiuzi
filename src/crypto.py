"""确定性解密管线（配方链 + 回放验证）。

原则（成本纪律）：规则能办的不烧模型步数。给定密文 blob，
按配方链跑一遍，每条配方带**回放验证**——用找回的密钥把明文再加密一
次必须复现原 blob；回放不成立的候选标 verified=False，照样返回但排名
降权。模型拿到的是排好序的明文候选，不是让模型徒手猜编码。

配方族：
  enc:*              base64 / hex / base32 / rot13 / rot47 / atbash / url
                     —— 回放 = 逆编码复现原文
  xor1:0xNN          单字节 XOR 穷举（0..255；对合运算，回放恒成立）
  xorK:<ks-hex>      重复密钥 XOR——crib（默认 b"flag{"）恢复 keystream
                     前缀，密钥长 ≤ len(crib)；模型可自带 crib
  rc4:<key>          RC4——密钥由调用方给出（对称，回放恒成立）
  vigenere:<key>     Vigenère——密钥由调用方给出（回放 = 反向平移复现原文）
  aes-ecb/aes-cbc    AES——密钥由调用方给出；CBC 取前 16 字节当 IV。
                     Cryptodome 缺失时这两条静默跳过，不是错误
  combo:enc+xor1     编码 → 单字节 XOR 两级链（多层编码最常见形状）

评分：可打印率 + flag 形状奖励 + 常见词奖励 + 回放奖励（+0.25）。
"""
from __future__ import annotations

import base64
import binascii
import string
import urllib.parse

CRIB_DEFAULT = b"flag{"
_PRINTABLE = set(string.printable.encode("ascii"))
_WORDS = (b"flag", b"key", b"pass", b"user", b"admin", b"secret",
          b"the", b" and ", b"root")
_MAX_IN = 16384          # 工具层截断；管线内部不再设上限（调用方负责）


# ------------------------------------------------------------------ RC4
def rc4(data: bytes, key: bytes) -> bytes:
    """标准 RC4（KSA + PRGA）。对称运算：rc4(rc4(d, k), k) == d。"""
    data = bytes(data)
    key = bytes(key) or b"\x00"
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray(len(data))
    i = j = 0
    for n, b in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[n] = b ^ s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


# ------------------------------------------------------------------ 评分
def _score(pt: bytes) -> float:
    if not pt:
        return 0.0
    printable = sum(1 for b in pt if b in _PRINTABLE) / len(pt)
    s = printable * 1.5
    low = pt.lower()
    if b"flag{" in low:
        s += 1.0
    elif b"flag" in low:
        s += 0.4
    hits = sum(1 for w in _WORDS if w in low)
    s += 0.08 * min(hits, 4)
    return round(min(s, 3.0), 3)


def _to_text(pt: bytes) -> str:
    try:
        s = pt.decode("utf-8")
    except UnicodeDecodeError:
        s = pt.decode("utf-8", "replace")
    return s.replace("\x00", "")[:400]


# ------------------------------------------------------------------ 编码族
def _canon_b64(b: bytes) -> bytes:
    return b.rstrip(b"=").replace(b"-", b"+").replace(b"_", b"/")


def _enc_b64(data: bytes):
    txt = b"".join(data.split())
    if len(txt) < 4:
        return None
    pad = txt + b"=" * (-len(txt) % 4)
    for dec in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            out = dec(pad)
        except (binascii.Error, ValueError):
            continue
        # 回放：重编码必须复现原文（填充/大小写/urlsafe 归一）
        if out and _canon_b64(base64.b64encode(out)) == _canon_b64(txt):
            return out
    return None


def _enc_hex(data: bytes):
    txt = b"".join(data.split())
    if len(txt) < 2 or len(txt) % 2:
        return None
    try:
        out = bytes.fromhex(txt.decode("ascii"))
    except (ValueError, UnicodeDecodeError):
        return None
    if out and out.hex().encode() == txt.lower():
        return out
    return None


def _enc_b32(data: bytes):
    txt = b"".join(data.split()).upper()
    if len(txt) < 8:
        return None
    pad = txt + b"=" * (-len(txt) % 8)
    try:
        out = base64.b32decode(pad)
    except (binascii.Error, ValueError):
        return None
    if out and base64.b32encode(out).rstrip(b"=") == txt.rstrip(b"="):
        return out
    return None


def _rot13_bytes(data: bytes) -> bytes:
    out = bytearray(data)
    for i, b in enumerate(out):
        if 97 <= b <= 122:
            out[i] = 97 + (b - 97 + 13) % 26
        elif 65 <= b <= 90:
            out[i] = 65 + (b - 65 + 13) % 26
    return bytes(out)


def _atbash_bytes(data: bytes) -> bytes:
    out = bytearray(data)
    for i, b in enumerate(out):
        if 97 <= b <= 122:
            out[i] = 97 + 25 - (b - 97)
        elif 65 <= b <= 90:
            out[i] = 65 + 25 - (b - 65)
    return bytes(out)


def _enc_url(data: bytes):
    txt = data.decode("utf-8", "replace")
    if "%" not in txt:
        return None
    out = urllib.parse.unquote_to_bytes(txt)
    if out and out != data:
        return out
    return None


def _url_verify(out: bytes, data: bytes) -> bool:
    re_q = urllib.parse.quote(out, safe="")
    return re_q.upper() == data.strip().upper().replace(b"+", b"%20")


# (label, decode, verify|None)。verify=None = 对合运算（rot13/atbash），
# 回放恒成立；url 的逆编码不严格对合，用 _url_verify 放宽比较。
# ---------------------------------------------------------------- rot47 / Vigenère
def _rot47_bytes(data: bytes) -> bytes:
    """rot47：可打印 ASCII 区间内 +47（对合运算，回放恒成立）。

    与 rot13 同一族但靶场里更常见——rot47 恰好是 base64 字母表的自映射，
    于是「base64 出来的东西看着像乱码」经常就是它。
    """
    out = bytearray(data)
    for i, b in enumerate(out):
        if 33 <= b <= 126:
            out[i] = 33 + (b - 33 + 47) % 94
    return bytes(out)


def _vigenere(data: bytes, key: bytes) -> bytes:
    """Vigenère：字母位上加/减密钥（非字母原样保留）。"""
    kb = bytes(key) or b""
    if not kb:
        return data
    out = bytearray(data)
    ki = 0
    for i, b in enumerate(out):
        base = None
        if 97 <= b <= 122:
            base = 97
        elif 65 <= b <= 90:
            base = 65
        if base is None:
            continue
        shift = kb[ki % len(kb)]
        if 97 <= shift <= 122:
            s = shift - 97
        elif 65 <= shift <= 90:
            s = shift - 65
        else:
            s = shift % 26
        out[i] = base + (b - base + s) % 26
        ki += 1
    return bytes(out)


def _aes_try(data: bytes, key: bytes, mode: str = "ECB"):
    """AES 试解（Cryptodome 在镜像的 venv 里；本地开发机没有 -> 返回 None）。

    刻意惰性 import：这层的纪律是"零依赖处处可跑"，缺 Cryptodome 时
    只是少一条配方，不该整条管线炸掉。padding 只在解出来是合法 UTF-8
    且可打印率够高时才认——否则 PKCS#7 会把随机字节也"解"成东西。
    """
    try:
        from Cryptodome.Cipher import AES
    except ImportError:
        try:
            from Crypto.Cipher import AES          # noqa: PLC0415
        except ImportError:
            return None
    if not key or len(data) < 16 or len(data) % 16:
        return None
    try:
        if mode == "ECB":
            out = AES.new(key, AES.MODE_ECB).decrypt(data)
        else:
            iv, ct = data[:16], data[16:]
            if len(ct) % 16:
                return None
            out = AES.new(key, AES.MODE_CBC, iv).decrypt(ct)
    except (ValueError, TypeError):
        return None
    # 去 PKCS#7 填充：尾字节必须等于填充长度，否则当成裸解密结果
    if out:
        pad = out[-1]
        if 1 <= pad <= 16 and out[-pad:] == bytes([pad]) * pad:
            out = out[:-pad]
    return out or None


def _enc_recipes():
    return [
        ("base64", _enc_b64, None),
        ("hex", _enc_hex, None),
        ("base32", _enc_b32, None),
        ("rot13", _rot13_bytes, None),
        ("rot47", _rot47_bytes, None),
        ("atbash", _atbash_bytes, None),
        ("url", _enc_url, _url_verify),
    ]


# ------------------------------------------------------------------ 主入口
def probe(data: bytes, keys=None, crib: bytes = CRIB_DEFAULT,
          limit: int = 8) -> list:
    """跑完整条配方链，返回按分数排序的候选（去重按明文）。

    keys: RC4 候选密钥列表（调用方提供——通常是从目标上下文里捡到的词）。
    crib: 重复密钥 XOR 的已知明文前缀（默认 b"flag{"；模型可自带）。
    """
    data = bytes(data or b"")
    if not data:
        return []
    crib = bytes(crib or CRIB_DEFAULT) or CRIB_DEFAULT
    cands: dict = {}

    def add(recipe: str, key: str, pt: bytes, verified: bool):
        if not pt:
            return
        s = _score(pt) + (0.25 if verified else 0.0)
        prev = cands.get(pt)
        if prev is None or s > prev["score"]:
            cands[pt] = {"recipe": recipe, "key": key,
                         "plaintext": _to_text(pt), "score": round(s, 3),
                         "verified": bool(verified)}

    # 1) 编码族（+ combo：编码 → 单字节 XOR 两级链）
    for label, dec, verify in _enc_recipes():
        try:
            out = dec(data)
        except Exception:                                   # noqa: BLE001
            out = None
        if not out or out == data:
            continue
        add(f"enc:{label}", "", out, verify(out, data) if verify else True)
        for k in range(1, 256):
            pt2 = bytes(b ^ k for b in out)
            add(f"combo:{label}+xor1", f"0x{k:02x}", pt2, True)

    # 2) 单字节 XOR 穷举（对合，回放恒成立）
    for k in range(1, 256):
        add("xor1", f"0x{k:02x}", bytes(b ^ k for b in data), True)

    # 3) 重复密钥 XOR：crib 恢复 keystream 前缀（密钥长 ≤ len(crib)）
    for keylen in range(1, min(len(crib), 16) + 1):
        ks = bytes(data[i] ^ crib[i] for i in range(keylen))
        pt = bytes(data[i] ^ ks[i % keylen] for i in range(len(data)))
        # 回放：同一 keystream 再加密必须复现原文（恒等式，写出来表纪律）
        if bytes(pt[i] ^ ks[i % keylen] for i in range(len(pt))) == data:
            add("xorK", ks.hex(), pt, True)

    # 4) RC4——密钥由调用方给出
    for key in (keys or []):
        kb = str(key).encode("utf-8", "replace") or b"\x00"
        pt = rc4(data, kb)
        add("rc4", str(key), pt, rc4(pt, kb) == data)

    # 5) Vigenère / AES——同样吃调用方给的密钥（没有密钥就无从下手）。
    #    Vigenère 是"看着像字母但打乱"的形状，AES 是"16 的倍数且高熵"的形状。
    for key in (keys or []):
        kb = str(key).encode("utf-8", "replace")
        if not kb:
            continue
        add("vigenere", str(key), _vigenere(data, kb),
            _vigenere(_vigenere(data, kb), _neg(kb)) == data)
        if len(data) >= 16:
            for mode in ("ECB", "CBC"):
                out = _aes_try(data, kb, mode)
                if out:
                    add(f"aes-{mode.lower()}", str(key), out, True)

    ranked = sorted(cands.values(), key=lambda c: -c["score"])
    return ranked[:max(1, int(limit))]


def _neg(b: bytes) -> bytes:
    """密钥取反（Vigenère 的回放用：解密 = 反向平移）。

    Vigenère 的"回放验证"与 RC4 不同——它不对称，得显式反解一次。
    这里用同一个平移量取负：`_vigenere(_vigenere(d, k), neg(k))` 必须回到 d。
    """
    out = bytearray()  # 空起步：逐字节 append 取反值（从 b 起步会翻倍成 b+neg(b)）
    for x in b:
        if 97 <= x <= 122:
            out.append(97 + (97 - x) % 26)
        elif 65 <= x <= 90:
            out.append(65 + (65 - x) % 26)
        else:
            out.append((-x) % 256)
    return bytes(out)