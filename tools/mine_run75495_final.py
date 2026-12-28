# -*- coding: utf-8 -*-
"""run-75495 终版 CSV 深挖（557 行）。只读不写，输出到 stdout。

CSV 路径：argv[1] 或环境变量 TSEC_EVENTS_CSV；默认找同目录
run-75495-events.csv（平台导出的 events 表）。
"""
import csv
import collections
import os
import re
import sys
from datetime import datetime

PATH = os.environ.get("TSEC_EVENTS_CSV") or (
    sys.argv[1] if len(sys.argv) > 1 else "run-75495-events.csv")
rows = list(csv.DictReader(open(PATH, encoding="utf-8-sig")))

def ts(r):
    return datetime.strptime(r["时间"], "%Y/%m/%d %H:%M:%S")

T0, T1 = ts(rows[0]), ts(rows[-1])
print(f"rows={len(rows)}  span={T0} -> {T1}  ({(T1-T0).total_seconds()/60:.0f} min)")

# ---- 每类事件的附加信息样例
seen = set()
for r in rows:
    if r["事件类型"] not in seen:
        seen.add(r["事件类型"])
        print("SAMPLE", r["事件类型"], "=>", " | ".join(r.values())[:200])

# ---- 每题统计
EV = {"答题失败": "fail", "得分成功": "ok", "启动靶场": "start",
      "关闭靶场": "close", "查看提示": "hint", "任务开始": "run"}
stats = collections.defaultdict(lambda: dict(name="", start=0, close=0,
                                             ok=0, fail=0, hint=0, run=0,
                                             first=None, last=None,
                                             ok_times=[], fail_times=[]))
for r in rows:
    code = r["题目编码"] or "(run)"
    s = stats[code]
    if r["关联题目"]:
        s["name"] = r["关联题目"]
    if s["first"] is None:
        s["first"] = r["时间"]
    s["last"] = r["时间"]
    s[EV[r["事件类型"]]] += 1
    if r["事件类型"] == "得分成功":
        s["ok_times"].append(r["时间"])
        m = re.search(r"\+(\d+)\s*点", r["附加信息"])
        if m:
            s["points"] = s.get("points", 0) + int(m.group(1))
    elif r["事件类型"] == "答题失败":
        s["fail_times"].append(r["时间"])

print("\n%-9s %3s %3s %5s %4s %6s  %s" % ("code", "st", "ok", "fail", "hint", "pts", "name"))
for code in sorted(stats, key=lambda c: (-stats[c]["ok"], c)):
    s = stats[code]
    print("%-9s %3d %3d %5d %4d %6d  %s" % (code, s["start"], s["ok"],
                                             s["fail"], s["hint"],
                                             s.get("points", 0), s["name"][:58]))
print("TOTAL POINTS:", sum(s.get("points", 0) for s in stats.values()))

# ---- 命中率
tot_ok = sum(s["ok"] for s in stats.values())
tot_fail = sum(s["fail"] for s in stats.values())
print(f"\nHIT RATE: {tot_ok} ok / {tot_fail} fail = {tot_ok/(tot_ok+tot_fail)*100:.1f}%")

# ---- 失败信息的形态：有没有提交内容可辨？
fail_infos = collections.Counter()
for r in rows:
    if r["事件类型"] == "答题失败":
        info = re.sub(r"\d+", "N", r["附加信息"])[:80]
        fail_infos[info] += 1
print("\nFAIL INFO SHAPES (top 12):")
for k, v in fail_infos.most_common(12):
    print(f"{v:4d}  {k}")

ok_infos = collections.Counter()
for r in rows:
    if r["事件类型"] == "得分成功":
        ok_infos[re.sub(r"\d+", "N", r["附加信息"])[:80]] += 1
print("\nOK INFO SHAPES:")
for k, v in ok_infos.most_common():
    print(f"{v:4d}  {k}")

# ---- 链式家族（*house / portal→vault）战况
print("\nCHAIN FAMILIES (house/portal/vault/relay):")
for code in sorted(stats):
    s = stats[code]
    nm = s["name"].lower()
    if any(w in nm for w in ("house", "portal", "vault", "relay", "core")):
        print(f"  {code:9s} ok={s['ok']} fail={s['fail']:3d}  {s['name'][:60]}")

# ---- 同秒喷子（hail-mary 指纹）：同一题同一秒 >=3 次失败
spray = 0
intentional_ok = tot_ok
by_sec = collections.Counter()
for r in rows:
    if r["事件类型"] == "答题失败":
        by_sec[(r["题目编码"], r["时间"])] += 1
for (code, t), n in by_sec.items():
    if n >= 3:
        spray += n
print(f"\nSPRAY (same code+second, n>=3): {spray} fails; "
      f"deliberate hit rate = {tot_ok}/{tot_ok + (tot_fail - spray)} "
      f"= {tot_ok/(tot_ok + tot_fail - spray)*100:.1f}%")

# ---- 时间轴：成功事件分布
print("\nSUCCESS TIMELINE:")
for r in rows:
    if r["事件类型"] == "得分成功":
        print(f"  {r['时间']}  {r['题目编码']:9s} {r['关联题目'][:50]}")

# ---- 从未碰过的题？（50 题里没出现的编码）
print("\nALL CODES SEEN:", len([c for c in stats if c != "(run)"]))

# ---- 僵尸检测：启动后 >20min 无该题任何事件
print("\nZOMBIES (start then >20min silence, no ok):")
per_code = collections.defaultdict(list)
for r in rows:
    if r["题目编码"]:
        per_code[r["题目编码"]].append(r)
for code, rs in sorted(per_code.items()):
    s = stats[code]
    for i, r in enumerate(rs):
        if r["事件类型"] == "启动靶场":
            nxt = ts(rs[i + 1]) if i + 1 < len(rs) else T1
            gap = (nxt - ts(r)).total_seconds() / 60
            if gap > 20 and s["ok"] == 0:
                print(f"  {code:9s} start {r['时间']} -> next event +{gap:.0f}min "
                      f"({rs[i+1]['事件类型'] if i+1 < len(rs) else 'END'})  {s['name'][:40]}")
                break

# ---- hint 效率
print("\nHINT EFFICIENCY: challenges with hints and their outcome")
for code in sorted(stats):
    s = stats[code]
    if s["hint"]:
        print(f"  {code:9s} hint={s['hint']:2d} ok={s['ok']} fail={s['fail']:3d}  {s['name'][:45]}")