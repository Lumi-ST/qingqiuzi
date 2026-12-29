#!/usr/bin/env python3
"""run_report.py —— run 产物的一键报表页（零依赖、单文件、离线可开）。

读 state_dir/{results.json, events.jsonl, summary.json}，产出 run_report.html：
  - 汇总卡片：solved/touched、耗时、stop_reason、token 账、hail-mary
  - 得分曲线：correct flag_verdict 的 awarded 累计（inline SVG）
  - 逐题卡片：状态徽章 / flags / steps / 路线契约 / 关键事件计数
  - 事件时间线：按类型分组过滤（客户端 JS，数据内嵌页面）

数据缺失一律降级为空区（半程 run 也出报表），不炸。

用法：
  python3 tools/run_report.py --state /work/.state --out /work/run_report.html
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from html import escape

_EVENT_GROUPS = (
    ("旗子", ("flag_candidate", "flag_verdict", "flag_duplicate",
              "flag_variant_submit", "flag_submit_transient",
              "flag_submit_invalid_state")),
    # 步骤白话流：单独一组，于是点这个 chip 就能只看"每步在干什么"，
    # 不被生命周期事件挤掉。数据源是 solver 的 _note_step（确定性映射）。
    ("步骤", ("step",)),
    ("驾驶舱", ("cockpit_fanout", "range_restarted", "second_pass_started",
                "recovery_solver_crash", "solver_crash",
                "solver_timeout_abandon")),
    ("生命周期", ("run_start", "run_end", "challenge_started",
                  "challenge_closed", "queue_built", "container_available",
                  "container_stopped_early", "start_retry",
                  "start_blocked_slots_full", "start_no_addr",
                  "invalid_state_requeue", "close_retry", "close_failed",
                  "close_gave_up", "restart_failed", "restart_start_retry",
                  "wait_ready_list_failed", "target_probe", "auto_recon",
                  "skip_completed", "task_dead_during_submit")),
    ("LLM/提示", ("llm_preflight", "llm_toolcall_check", "hint_used",
                  "hint_fetch_failed")),
    ("技能", ("skill_archived", "skill_injected")),
)

_EVENT_GROUP_OF = {name: grp for grp, names in _EVENT_GROUPS
                   for name in names}

# 逐题卡片里值得单独计数的事件
_CHALLENGE_INTERESTING = ("cockpit_fanout", "hint_used", "range_restarted",
                          "flag_candidate", "flag_verdict")


def _event_group(name: str) -> str:
    return _EVENT_GROUP_OF.get(name, "其他")


def load_state(state_dir: str):
    """读三件套；缺哪个空哪个，绝不炸。"""
    results, events, summary = {}, [], {}
    rp = os.path.join(state_dir, "results.json")
    if os.path.exists(rp):
        try:
            with open(rp, encoding="utf-8") as fh:
                results = json.load(fh)
        except (OSError, ValueError):
            pass
    ep = os.path.join(state_dir, "events.jsonl")
    if os.path.exists(ep):
        try:
            with open(ep, encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        events.append(json.loads(line))
                    except ValueError:
                        continue
        except OSError:
            pass
    sp = os.path.join(state_dir, "summary.json")
    if os.path.exists(sp):
        try:
            with open(sp, encoding="utf-8") as fh:
                summary = json.load(fh)
        except (OSError, ValueError):
            pass
    return results, events, summary


def _score_curve(events):
    """(ts, 累计 awarded) 折线点：只计 correct 的 flag_verdict。"""
    pts, cum, base = [], 0, None
    for ev in events:
        if ev.get("event") != "flag_verdict" or not ev.get("correct"):
            continue
        ts = ev.get("ts")
        if ts is None:
            continue
        if base is None:
            base = ts
        cum += int(ev.get("awarded") or 0)
        pts.append((round(ts - base, 1), cum))
    return pts


def _fmt_ts(ts, base):
    try:
        sec = int(ts - base)
    except (TypeError, ValueError):
        return "--:--:--"
    h, rem = divmod(sec, 3600)
    m, s = divmod(rem, 60)
    return f"{h:02d}:{m:02d}:{s:02d}"


def _svg_curve(pts):
    """极简 inline SVG 折线：无坐标轴装饰，够看就行。"""
    if len(pts) < 2:
        return ('<div class="curve-empty">得分事件不足（&ge;2 个 correct '
                'flag_verdict 才画曲线）</div>')
    w, h, pad = 720, 170, 26
    xs = [p[0] for p in pts]
    ys = [p[1] for p in pts]
    x0, x1 = xs[0], xs[-1]
    y0, y1 = 0, max(ys[-1], 1)
    span_x = max(x1 - x0, 1)
    span_y = max(y1 - y0, 1)
    coords = " ".join(
        f"{pad + (x - x0) / span_x * (w - 2 * pad):.1f},"
        f"{h - pad - (y - y0) / span_y * (h - 2 * pad):.1f}"
        for x, y in pts)
    return (f'<svg viewBox="0 0 {w} {h}" class="curve" role="img">'
            f'<polyline points="{coords}" fill="none" stroke="#4ade80" '
            f'stroke-width="2"/>'
            f'<text x="{pad}" y="16" fill="#9ca3af" font-size="11">'
            f'score {y1}</text>'
            f'<text x="{w - pad}" y="{h - 8}" fill="#9ca3af" '
            f'font-size="11" text-anchor="end">{x1:.0f}s</text>'
            f'</svg>')


def _challenge_cards(results, events):
    counts = Counter()
    for ev in events:
        code = ev.get("code")
        if code and ev.get("event") in _CHALLENGE_INTERESTING:
            counts[(code, ev["event"])] += 1
    cards = []
    for code, res in sorted(results.items(), key=lambda kv: str(kv[0])):
        if not isinstance(res, dict):
            continue
        status = str(res.get("status", "?"))
        badge_cls = {"solved": "ok", "partial": "warn"}.get(status, "muted")
        flags = res.get("flags") or []
        bits = [f"<li>flags: <b>{len(flags)}</b></li>",
                f"<li>steps: {escape(str(res.get('steps', '?')))}</li>"]
        for ev_name in _CHALLENGE_INTERESTING:
            n = counts.get((code, ev_name), 0)
            if n:
                bits.append(f"<li>{escape(ev_name)}: {n}</li>")
        routes = res.get("routes") or []
        route_html = ""
        if routes:
            rows = "".join(
                f"<tr><td>{escape(str(r.get('category', '?')))}</td>"
                f"<td>{escape(str(r.get('summary', '')))}</td></tr>"
                for r in routes if isinstance(r, dict))
            route_html = (f'<table class="routes"><tr><th>角色</th>'
                          f'<th>契约摘要</th></tr>{rows}</table>')
        cards.append(
            f'<div class="card"><h3>{escape(str(code))} '
            f'<span class="badge {badge_cls}">{escape(status)}</span></h3>'
            f'<ul>{"".join(bits)}</ul>{route_html}</div>')
    if not cards:
        cards.append('<div class="card muted">（results.json 为空——'
                     'run 没碰到任何题或文件缺失）</div>')
    return "".join(cards)


def _timeline(events, summary):
    base = None
    for ev in events:
        if ev.get("ts") is not None:
            base = ev["ts"]
            break
    if base is None:
        base = 0.0
    rows = []
    for ev in events:
        name = str(ev.get("event", "?"))
        grp = _event_group(name)
        ts = _fmt_ts(ev.get("ts"), base)
        code = ev.get("code", "")
        detail = {k: v for k, v in ev.items()
                  if k not in ("ts", "event", "code")}
        # 步骤行的白话解提到主标签位（从字段堆里 pop 出来）：翻报表的人要的
        # 是"这步在干什么"，不是 {"tool":…,"step":…} 这坨 JSON。
        plain = str(detail.pop("plain", "") or "")
        rows.append({"t": ts, "e": name, "g": grp, "c": str(code),
                     "p": plain, "d": detail})
    groups = [g for g, _ in _EVENT_GROUPS] + ["其他"]
    present = [g for g in groups
               if any(r["g"] == g for r in rows)] or ["其他"]
    chips = "".join(
        f'<button class="chip" data-g="{escape(g)}">{escape(g)}'
        f' ({sum(1 for r in rows if r["g"] == g)})</button>'
        for g in present)
    all_chip = f'<button class="chip on" data-g="">全部 ({len(rows)})</button>'
    return rows, all_chip + chips


def build_html(results, events, summary) -> str:
    solved = summary.get("solved",
                        sum(1 for r in results.values()
                            if isinstance(r, dict) and r.get("status") == "solved"))
    touched = summary.get("touched", len(results))
    elapsed = summary.get("elapsed_min")
    stop_reason = summary.get("stop_reason", "?")
    tokens_in = summary.get("llm_tokens_in", 0)
    tokens_out = summary.get("llm_tokens_out", 0)
    by_model = summary.get("llm_tokens_by_model") or {}
    model_html = ""
    if by_model:
        model_html = "<br>".join(
            f"{escape(m)}: in {v.get('in', 0):,} / out {v.get('out', 0):,}"
            for m, v in sorted(by_model.items()))
    cards = _challenge_cards(results, events)
    rows, chips = _timeline(events, summary)
    curve = _svg_curve(_score_curve(events))
    data_json = json.dumps(rows, ensure_ascii=False)
    tokens_by_model_line = model_html or "（无分账数据）"
    return f"""<!DOCTYPE html>
<html lang="zh">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>青丘子 · Run Report</title>
<style>
:root {{ color-scheme: dark; }}
body {{ background:#0b1120; color:#e5e7eb; font-family:ui-monospace,'Cascadia Mono',Consolas,monospace; margin:0; padding:24px; }}
h1 {{ font-size:20px; margin:0 0 4px; }}
h2 {{ font-size:15px; margin:28px 0 10px; color:#93c5fd; }}
h3 {{ font-size:14px; margin:0 0 6px; }}
.sub {{ color:#6b7280; font-size:12px; margin-bottom:18px; }}
.cards {{ display:flex; flex-wrap:wrap; gap:12px; }}
.kpi {{ background:#111a2e; border:1px solid #1f2a44; border-radius:10px; padding:12px 16px; min-width:150px; }}
.kpi .v {{ font-size:22px; font-weight:700; color:#4ade80; }}
.kpi .k {{ font-size:11px; color:#9ca3af; margin-top:2px; }}
.grid {{ display:grid; grid-template-columns:repeat(auto-fill,minmax(300px,1fr)); gap:12px; }}
.card {{ background:#111a2e; border:1px solid #1f2a44; border-radius:10px; padding:12px 14px; }}
.card ul {{ margin:6px 0; padding-left:18px; font-size:12px; color:#d1d5db; }}
.badge {{ font-size:11px; padding:1px 8px; border-radius:999px; vertical-align:middle; }}
.badge.ok {{ background:#14532d; color:#4ade80; }}
.badge.warn {{ background:#713f12; color:#fbbf24; }}
.badge.muted {{ background:#1f2937; color:#9ca3af; }}
.routes {{ width:100%; border-collapse:collapse; font-size:11px; margin-top:6px; }}
.routes th {{ text-align:left; color:#6b7280; border-bottom:1px solid #1f2a44; }}
.routes td {{ padding:3px 6px 3px 0; vertical-align:top; color:#d1d5db; }}
.curve {{ width:100%; max-width:760px; background:#111a2e; border:1px solid #1f2a44; border-radius:10px; }}
.curve-empty {{ color:#6b7280; font-size:12px; padding:14px; background:#111a2e; border:1px solid #1f2a44; border-radius:10px; }}
.chips {{ display:flex; flex-wrap:wrap; gap:6px; margin-bottom:10px; }}
.chip {{ background:#111a2e; color:#9ca3af; border:1px solid #1f2a44; border-radius:999px; padding:3px 10px; font-size:11px; cursor:pointer; font-family:inherit; }}
.chip.on {{ background:#1d4ed8; color:#fff; border-color:#1d4ed8; }}
.timeline {{ max-height:520px; overflow-y:auto; border:1px solid #1f2a44; border-radius:10px; background:#111a2e; }}
.ev {{ display:flex; gap:10px; padding:4px 10px; border-bottom:1px solid #16203a; font-size:12px; }}
.ev .t {{ color:#6b7280; white-space:nowrap; }}
.ev .e {{ color:#93c5fd; min-width:190px; }}
.ev .c {{ color:#fbbf24; min-width:70px; }}
.ev .d {{ color:#9ca3af; word-break:break-all; }}
.ev .d.hl {{ color:#d1fae5; }}
.muted {{ color:#6b7280; }}
</style>
</head>
<body>
<h1>青丘子 · Run Report</h1>
<div class="sub">run_report.py 生成 · 数据源 results.json / events.jsonl / summary.json</div>

<h2>汇总</h2>
<div class="cards">
  <div class="kpi"><div class="v">{escape(str(solved))} / {escape(str(touched))}</div><div class="k">solved / touched</div></div>
  <div class="kpi"><div class="v">{escape(str(elapsed if elapsed is not None else "?"))} min</div><div class="k">耗时</div></div>
  <div class="kpi"><div class="v" style="font-size:14px">{escape(str(stop_reason))}</div><div class="k">stop_reason</div></div>
  <div class="kpi"><div class="v">{escape(f"{tokens_in:,}")}</div><div class="k">tokens_in</div></div>
  <div class="kpi"><div class="v">{escape(f"{tokens_out:,}")}</div><div class="k">tokens_out</div></div>
  <div class="kpi"><div class="v" style="font-size:11px;line-height:1.5">{tokens_by_model_line}</div><div class="k">token 分账</div></div>
  <div class="kpi"><div class="v">{escape(str(summary.get("hail_mary_submits", 0)))}</div><div class="k">hail-mary 自动提交</div></div>
</div>

<h2>得分曲线</h2>
{curve}

<h2>逐题（{escape(str(len(results)))}）</h2>
<div class="grid">{cards}</div>

<h2>事件时间线（{escape(str(len(rows)))}）</h2>
<div class="chips" id="chips">{chips}</div>
<div class="timeline" id="tl"></div>
<script>
const DATA = {data_json};
const tl = document.getElementById("tl");
function render(g) {{
  const rows = g ? DATA.filter(r => r.g === g) : DATA;
  tl.innerHTML = rows.map(r =>
    `<div class="ev"><span class="t">${{r.t}}</span>` +
    `<span class="e">${{r.e}}</span>` +
    `<span class="c">${{r.c}}</span>` +
    `<span class="d${{r.p ? ' hl' : ''}}">${{r.p ? escapeHtml(r.p) : escapeHtml(JSON.stringify(r.d))}}</span></div>`).join("");
}}
function escapeHtml(s) {{
  return s.replace(/[&<>"]/g, c => ({{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}}[c]));
}}
document.getElementById("chips").addEventListener("click", e => {{
  const b = e.target.closest(".chip"); if (!b) return;
  document.querySelectorAll(".chip").forEach(c => c.classList.remove("on"));
  b.classList.add("on"); render(b.dataset.g);
}});
render("");
</script>
</body>
</html>
"""


def generate(state_dir: str, out_path: str) -> str:
    results, events, summary = load_state(state_dir)
    html = build_html(results, events, summary)
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(html)
    return html


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--state", default=os.environ.get("TSEC_STATE_DIR",
                                                      "/work/.state"),
                    help="state 目录（results.json / events.jsonl / summary.json）")
    ap.add_argument("--out", default="run_report.html", help="输出 HTML 路径")
    args = ap.parse_args(argv)
    if not os.path.isdir(args.state):
        print(f"state dir not found: {args.state}", file=sys.stderr)
        return 2
    html = generate(args.state, args.out)
    print(f"wrote {args.out} ({len(html):,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
