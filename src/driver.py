"""Driver: the autonomous orchestrator.

Loop:
  reconcile (GET challenges) -> schedule -> for each challenge:
    start container -> solve with timebox (flags submitted live via
    report_flag -> platform verdict) -> close container.

Robustness requirements from the platform docs are implemented here:
  * retry with backoff on 503/transport errors (start/submit/close are
    idempotent by design);
  * reconcile state through `list_challenges` after anomalies;
  * stop->start cycle to recover a broken range instance;
  * never associate a container IP with a challenge across stop/start;
  * watchdog + graceful shutdown (close containers, persist results);
  * a global wall-clock budget with a reserve for cleanup.
"""
from __future__ import annotations

import json
import hashlib
import logging
import os
import re
import shutil
import signal
import socket
import threading
import time
import traceback
import urllib.parse

from bench_client import (
    TSecClient, BenchError, TaskNotFound, ChallengeNotFound, InvalidState,
    DuplicateSubmit, ResourceUnavailable, TransportError,
)
from llm import LLMAuthError, LLMClient
from tools import ToolExecutor
from agent import Solver, TOOL_SCHEMAS, _clip, _looks_like_flag
from knowledge import load_knowledge
from config import Config

log = logging.getLogger("driver")

CLEANUP_RESERVE_S = 120      # keep this much wall-clock for closing things
SOLVER_GRACE_S = 120         # watchdog: solver 超出本题 deadline 后的宽限，超过即硬切断

# 第七十九轮审计⑤：recovery 下限预算。实盘 budget_s 30/63/66/70/73——
# 驾驶舱两条路线各跑一两分钟什么也做不了，白烧并发 token。低于此
# 下限整个 recovery 跳过（fanout 与 solver2 都不跑），槽位留给趟次
# 预算里的其他题。
MIN_RECOVERY_BUDGET_S = 120.0

# Auditor 种子协议（三视角 protocol 的第三视角）：recovery 二轮时注入，
# 强制"从三账本里挑一个没试过的向量"而不是从头瞎逛
AUDITOR_NOTE = (
    "AUDITOR PROTOCOL (second life): the previous attempt on this challenge "
    "burned its budget without landing every flag. You are the auditor now. "
    "Read the notes (ASSETS / FACTS / TRIED). Pick the ONE vector that "
    "appears in FACTS or is implied by ASSETS but is NOT yet in TRIED, "
    "commit to it, and drive it to a flag. Never repeat a TRIED vector with "
    "the same parameters. If truly nothing is untried, go one level DEEPER "
    "on the closest near-miss (bigger wordlist, more threads, raw protocol, "
    "auth-bypass variants) instead of starting over from scratch."
)

# 驾驶舱角色池（8 专家移植——planner 派 intent，我们派专家）。
# 每角色 = 问题域 + 问题陈述 + 指纹信号。_select_roles 按题打分取 top-n：
# 基线 inject-data/access-auth 恒近顶（兼容旧三路线默认），信号命中把
# 专家顶上来——"8 位专家角色协作，覆盖信息收集、渗透测试、代码审计到
# 内网横向的全链路"的 CTF 化简版（借鉴不照抄：是 planner-worker，
# 我们是主 solver 先行 + 指纹选专家 fan-out）。
_ROLE_POOL = (
    {"category": "recon-sweep",
     "question": ("Deep recon: full port sweep (top-1000 first), service banners, "
                  "directory bruteforce (dirb/ffuf wordlists), virtual-host and "
                  "version fingerprints. Map the target before digging — an "
                  "unmapped port hides flags more often than a weak payload."),
     "signals": r"(?i)(port scan|nmap|unknown service|failed|down|timeout|端口|扫描)"},
    {"category": "inject-data",
     "question": ("Injection & data layer: SQLi/NoSQLi/command injection/decode "
                  "chains — run every input point once; if a DB is reachable, dump "
                  "the flag table (sqlmap --sql-query / UNION column enumeration "
                  "first)."),
     "signals": r"(?i)(inject|sql|database|query|login form|search|upload|参数|注入)"},
    {"category": "access-auth",
     "question": ("Auth & access control: login bypass / default creds / session "
                  "forgery / unauthenticated endpoints / IDOR — enumerate who can "
                  "reach what, and what the auth layer hides."),
     "signals": r"(?i)(login|auth|admin|session|token|password|user|role|权限|登录)"},
    {"category": "source-audit",
     "question": ("Code audit: find and read the source — .git/config, *.bak, "
                  "~ files, *.php/*.py/*.js, robots.txt, comments, config dumps. "
                  "Audit for hardcoded secrets, debug flags, logic flaws, hidden "
                  "routes; kb_lookup the audit skills."),
     "signals": r"(?i)(source|\.git|repo|code|php|python|\.bak|源码|代码|审计|review)"},
    {"category": "lateral-pivot",
     "question": ("Lateral movement: map every address/service in the range, reuse "
                  "found credentials across hosts, look for internal-only services, "
                  "SSH keys, pivot routes; the flag may live on a second host."),
     "signals": r"(?i)(internal|intranet|pivot|lateral|ssh|second host|内网|横向|跳板)"},
    {"category": "surface-protocol",
     "question": ("Attack surface & protocol: custom line protocols, binary files, "
                  "pcap/media formats, side channels — the flag may hide in a "
                  "non-HTTP service or behind a file format. tcp tool for raw "
                  "streams; file/xxd/strings for binaries."),
     "signals": r"(?i)(protocol|binary|elf|exe|pcap|tcp|raw|format|逆向|协议|二进制)"},
    {"category": "crypto-decode",
     "question": ("Crypto & encoding: run crypto_probe on every blob first "
                  "(base64/hex/XOR/RC4 chain with replay verification); brute "
                  "short keys; check rot/atbash/reversed text; decode in place, "
                  "report the decoded flag."),
     "signals": r"(?i)(decode|cipher|encrypt|rot13|base64|hex|xor|decrypt|encode|解码|加密|密码)"},
    {"category": "chain-deepen",
     "question": ("Chain deepening: a flag already landed, or the challenge "
                  "carries multiple flags — the NEXT stage is the scoring "
                  "engine. Take what the first flag gave (credentials, files, "
                  "access) and drive one level deeper: second host, second "
                  "table, priv-esc, the vault behind the door; on multi-flag "
                  "challenges, re-hunt the SAME surface for the next flag."),
     "signals": r"(?i)(vault|next stage|deeper|second flag|chain|进阶|第二)"},
)


def _select_roles(ch, addrs, probe_note: str, notes_text: str,
                  landed_flags: list, n: int) -> list:
    """角色池指纹选角（planner 派 intent → 我们派专家）。

    确定性、零 LLM：题面/探针/账本里的信号命中把专家顶上来；基线
    inject-data/access-auth 恒近顶（无信号时与旧三路线默认兼容）。
    同分按池序稳定排序——可测、可复现。
    """
    text = " ".join(x for x in (getattr(ch, "description", "") or "",
                                probe_note or "", notes_text or "") if x)
    _fc = int(getattr(ch, "flag_count", 0) or 0)
    scored = []
    for i, role in enumerate(_ROLE_POOL):
        score = (1.0 if role["category"] in ("inject-data", "access-auth")
                 else 0.0)
        if re.search(role["signals"], text):
            score += 2.0
        if role["category"] == "recon-sweep" and "FAILED" in (probe_note or ""):
            score += 2.0                       # 探针都挂了：先测绘再挖
        if role["category"] == "lateral-pivot" and len(addrs or []) > 1:
            score += 2.0                       # 多地址：横向天然有一席之地
        if (role["category"] == "chain-deepen" and landed_flags
                and _fc > len(landed_flags)):
            score += 2.0                       # 首旗已落：第二跳是得分引擎
        elif (role["category"] == "chain-deepen" and not landed_flags
                and _fc >= 3):
            # 第八十一轮审计：多旗开局（b-01/02/03 = 4/6/4 面旗、合计 4200
            # 分最亏）——首趟就给 chain-deepen 一席，别等落了旗才想起链式。
            score += 2.0
        scored.append((score, i, role))
    scored.sort(key=lambda t: (-t[0], t[1]))
    return [role for _, _, role in scored[:max(1, n)]]


def _route_seed(i: int, spec: dict) -> str:
    return (
        f"[cockpit route {i}] category={spec['category']}\n"
        f"Your question: {spec['question']}\n"
        "Parallel routes hunt the SAME container; notes_<code>.md is the shared "
        "ledger — read it first, then work YOUR question only (do not re-tread "
        "siblings' vectors). Write findings under a `## ROLE: "
        f"{spec['category']}` heading in the ledger so siblings and the lead "
        "build on your work instead of duplicating it. Verify-or-refute with "
        "the cheapest check; report_flag whatever you confirm."
    )

# 阴招·凭据保险库：notes 里哪些行算"凭据形状"（密码/密钥/token/JWT/SSH key）
_VAULT_LINE_RE = re.compile(
    r"(?i)(password|passwd|pwd|secret|token|api[_-]?key|credential"
    r"|BEGIN [A-Z ]*PRIVATE KEY|ssh-(rsa|ed25519|dss)\s"
    r"|eyJ[A-Za-z0-9_-]{8,})")


_FLAG_PREFIX_RE = re.compile(r"^([A-Za-z0-9_]{1,20})\s*\{")


def _flag_norm_variants(flag: str, prefixes=()) -> list:
    """提交判错后自动尝试的 flag 形态（四轮 review P2-3 扩版）。

    顺序即优先级，全部零成本（答错不扣分）：
      ①归一化：去首尾空白 / 去包裹引号 / 去尾部标点——模型从工具输出里
        抄 flag 时最常带上的就是这三样（`"flag{abc}"`、`flag{abc}。`）。
      ②URL-decode：从 URL / JSON 里抄来的 flag 常是 %7B %7D 形态。
      ③前缀大小写翻转：flag{↔FLAG{}（他们实盘失败提交的主要形态）。
        prefixes 非空时按**已收旗的前缀**也翻一遍——同一平台的旗前缀
        通常一致，学到的前缀比硬编码的 "flag" 更准。
      ④整体 swapcase。
    去重、去自身，最多 6 个——零成本，但别喷成 hail-mary 第二春。
    """
    s = (flag or "").strip()
    out: list = []

    def _add(v: str) -> None:
        v = (v or "").strip()
        if v and v != s and v not in out and len(out) < 6:
            out.append(v)

    # ① 归一化
    n = s
    if len(n) >= 2 and n[0] == n[-1] and n[0] in "\"'`":
        n = n[1:-1].strip()
    n = n.rstrip(".,;:!)])>》」』”’。、")
    if " " in n or "\t" in n:
        n2 = re.sub(r"\s+", " ", n).strip()
        _add(n2)
        n = n2
    _add(n)
    # ② URL-decode
    if "%" in n:
        try:
            import urllib.parse
            _add(urllib.parse.unquote(n))
        except (ValueError, AttributeError):
            pass
    # ③ 前缀大小写翻转（含学到的前缀）
    cands = ["flag"]
    m = _FLAG_PREFIX_RE.match(n)
    if m:
        cands.append(m.group(1))
    for p in prefixes or ():
        pm = _FLAG_PREFIX_RE.match(str(p))
        if pm:
            cands.append(pm.group(1))
    for p in dict.fromkeys(c for c in cands if c):
        if n.lower().startswith(p.lower() + "{"):
            tail = n[len(p) + 1:]
            for alt in (p.upper(), p.lower()):
                cand = alt + "{" + tail
                if cand != n:
                    _add(cand)
            break
    # ④ swapcase
    _add(n.swapcase())
    return out


def _flag_case_variants(flag: str, prefixes=()) -> list:
    """旧名保留（测试与外部调用点）：等价于 _flag_norm_variants。"""
    return _flag_norm_variants(flag, prefixes)


class Driver:
    def __init__(self, cfg: Config, llm=None):
        self.cfg = cfg
        self.client = TSecClient(cfg.base_url, cfg.token)
        self.llm = llm or LLMClient(cfg.api_base, cfg.api_key, cfg.models,
                                    timeout=cfg.llm_timeout)
        self.executor = ToolExecutor(cfg.workdir, cfg.state_dir,
                                     on_report_flag=self._report_flag,
                                     http_verify=cfg.http_verify)
        self.start_ts = time.time()
        self.deadline_ts = self.start_ts + cfg.total_minutes * 60
        self.results: dict = {}
        self.events_path = os.path.join(cfg.state_dir, "events.jsonl")
        self.results_path = os.path.join(cfg.state_dir, "results.json")
        self._stop = False
        self._stop_reason = ""   # 停机原因：CSV 看不出退出路径，这里留痕
        self._active_code: str | None = None
        # 专家 review（二轮）#3：单槽 _active_ch 在 parallel=3 下被三个 worker
        # 互相覆盖，只有最后一个 unique_code 匹配、写回时有时无 → 多旗状态
        # 判定随机化。改成按 code 索引：各 worker 各写各键，无竞态。
        self._active_chs: dict = {}
        # 第八十三轮审计：recon 元数据（recon_ms / auto_ran）——进
        # outcome、stdout 摘要行、summary 聚合（「时间花在哪」）。
        self._recon_meta: dict = {}
        # 第八十三轮审计：收尾窗口从 results 重建 partial 队列只做一次。
        self._sprint_built = False
        # 槽位治理：start 成功但未成功 close 的 code（close 失败会泄漏活跃槽位，
        # 平台上限 3 道；槽位满时先回收这些泄漏容器再重试 start）
        self._leaked: set = set()
        # 正在被 worker 解题的 code（run 75495 教训：槽位满时把在飞容器
        # 全关掉腾槽 = 自相残杀；只有"泄漏且不在飞"的才回收）
        self._in_flight: set = set()
        # 每题的 watchdog abandon 事件（任务结束探针需要它能弃疗 solver）；
        # 并行模式下按 code 隔离，_report_flag 经 code 找到对应事件
        self._abandons: dict = {}
        # invalid_state 重入队计数（防止槽位永久满时无限循环）
        self._requeue_count: dict = {}
        # 跨尝试记忆：每题的 notes_<code>.md 内容（solver 写、driver 读回，
        # recovery/二轮注入 knowledge——上一轮的自己变成资产而不是陌生人）
        self._notes: dict = {}
        # --- 阴招·范围记忆（跨题，全部经 _lock 保护）---
        # 凭据保险库：各题 notes 里抽出的凭据形状行，注入后续题的 knowledge
        self._vault: dict = {}
        # flag 形态学习器：本场已收 flag 样本，供后续题生成候选时对齐形态
        self._accepted_flags: list = []
        # 大小写变体已试记录（code, variant）：移植——提交判错
        # 自动回退 flag{↔FLAG{} 形态，每形态每旗只试一次，防止回环
        self._variant_tried: set = set()
        # 专家 review（四轮）#3：按 code 记「平台已裁决收下」的旗。
        # solver 被 watchdog 击杀（timeout）或崩溃时 result_box 里没有
        # report，outcome["flags"] 会是空的——可平台那边已经计分，于是
        # results / _has_landed_flags / partial 优先 / 零旗上限四条判据
        # 全看不见这批旗。_report_flag 是唯一收口，在这儿记账就够。
        self._live_flags: dict = {}
        # 天胡扫射计数（hail-mary 自动提交次数，进 summary 供判读）
        self._auto_submits = 0
        # --- 并行 worker 共享状态（全部经 _lock 保护）---
        self._lock = threading.RLock()
        self._queue: list = []
        self._attempted: set = set()
        self._pass_n = 0   # 多轮扫尾计数器（0 = 首攻；run 74815 后新增）
        # --- 容器纪律移植（全部经 _lock 保护）---
        self._attempts: dict = {}    # code -> solver 次数（主+recovery），同题硬上限
        self._capped: set = set()    # 已上报封顶的 code（事件只记一次）
        self._spent: dict = {}       # code -> 累计 solver 墙钟，失速看门狗
        self._stalled: set = set()   # 已判失速的 code（事件只记一次）
        self._skills: list = []      # 解题经验归档：蒸馏 digest，新->旧，上限 8

    # ------------------------------------------------------------------ util
    def log_event(self, event: str, quiet: bool = False, **fields):
        rec = {"ts": round(time.time(), 3), "event": event, **fields}
        for _attempt in range(2):
            try:
                with self._lock:
                    with open(self.events_path, "a", encoding="utf-8") as fh:
                        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
                break
            except FileNotFoundError:
                # state 目录可能被误删（agent 破坏自身环境的兜底）：自愈重建
                try:
                    os.makedirs(self.cfg.state_dir, exist_ok=True)
                except OSError:
                    break
            except OSError:
                break
        log.info("%s %s", event, {k: v for k, v in fields.items() if k != "ts"})

    def _on_step(self, code: str, tool: str, plain: str, step: int) -> None:
        """solver 的每一步白话解 -> events.jsonl（报表页时间线的数据源）。

        quiet=True：solver 已经把自己那条日志打过了，这里再打一遍就是同
        一件事说两遍——运行日志的步骤流会挤成双份。
        """
        self.log_event("step", quiet=True, code=code, tool=tool,
                       plain=plain, step=step)

    def save_results(self):
        try:
            os.makedirs(self.cfg.state_dir, exist_ok=True)
            with self._lock:
                snapshot = json.loads(json.dumps(self.results))  # 深拷贝，锁外写盘
            with open(self.results_path, "w", encoding="utf-8") as fh:
                json.dump(snapshot, fh, ensure_ascii=False, indent=2)
        except OSError as e:
            log.error("save_results failed: %s", e)

    def time_left(self) -> float:
        return max(0.0, self.deadline_ts - CLEANUP_RESERVE_S - time.time())

    def _install_signal_handlers(self):
        def handler(signum, _frame):
            log.warning("signal %s received; shutting down gracefully", signum)
            self._stop = True
            self._stop_reason = f"signal {signum}"
            # 专家 review（三轮）：只置 _stop 不够。solver 若卡在一条最长
            # 600s 的 shell 或一次 LLM 调用里，要等它返回才会检查
            # _abandoned()（solver_thread.join 在 _solve_challenge 里）。
            # 所以同时弃疗所有在飞 solver + 击杀活跃子进程；新题与 recovery
            # 由 _stop 挡住（见 run 主循环与 recovery 判据）。
            with self._lock:
                pending = list(self._abandons.values())
            for _ev in pending:
                _ev.set()
            try:
                self.executor.kill_active()
            except Exception:  # noqa: BLE001
                pass
        for s in (signal.SIGINT, signal.SIGTERM):
            try:
                signal.signal(s, handler)
            except (OSError, ValueError):
                pass

    # ------------------------------------------------- platform semantics
    def _task_alive(self):
        """任务存活探针（官方文档 §3/§4.2：任务结束后【所有】接口都返回
        invalid_state）。invalid_state 的文案语言不可依赖（可能是中文），
        所以用 list_challenges 作为权威判据，而不是匹配错误文案。

        返回 True=存活 / False=已死（或 token 失效）/ None=探测本身失败
        （网络波动等，保守当作存活，靠重试与总预算兜底）。
        """
        try:
            self.client.list_challenges()
            return True
        except InvalidState:
            return False
        except TaskNotFound:
            return False
        except BenchError:
            return None

    def _wait_ready(self, code: str, addrs: list, timeout_s: float = 90.0) -> list:
        """官方文档 §5.1：container_status ∈ pending/available/stop_pending/stopped，
        且【仅当 available 时 container_addr 才非空】。start 返回 200 后容器
        可能仍在启动（pending、地址为空）——轮询 challenges 列表直到拿到
         可用地址，绝不把空地址/半启动靶场交给 solver。"""
        addrs = list(addrs or [])
        if addrs:
            return self._port_ready(code, addrs)
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            time.sleep(3)
            try:
                fresh = {c.unique_code: c for c in self.client.list_challenges()}
            except InvalidState:
                raise  # 任务已结束：交给上层收尾，不在这里空转
            except BenchError as e:
                self.log_event("wait_ready_list_failed", code=code, error=str(e))
                continue
            ch = fresh.get(code)
            if ch is None:
                return []
            st = getattr(ch, "container_status", "")
            if st == "available" and ch.container_addr:
                self.log_event("container_available", code=code,
                               addrs=list(ch.container_addr))
                return self._port_ready(code, list(ch.container_addr))
            if st == "stopped":
                self.log_event("container_stopped_early", code=code)
                return []
        return []

    # ------------------------------------------------------ port readiness
    # 第七十九轮审计①：container_status=available 只代表容器起来了，
    # 里面的服务可能还在启动。实盘：b-01 探针 status=200 但 b-02/b-03
    # refused、target_probe 连吃 7 次 refused、recon 缩到 251 字符。
    # 拿到地址后等端口真监听（1s 一轮 × 20s）再交给 solver。
    @staticmethod
    def _split_addr(addr: str):
        """addr -> (host, [候选端口])。显式端口优先；裸地址试 80/443。"""
        rest = addr.split("://", 1)[1] if "://" in str(addr) else str(addr)
        rest = rest.split("/")[0]
        if ":" in rest:
            host, prt = rest.rsplit(":", 1)
            try:
                return host, [int(prt)]
            except ValueError:
                return rest, [80, 443]
        return rest, [80, 443]

    def _port_ready(self, code: str, addrs: list,
                    timeout_s: float = 20.0) -> list:
        """轮询全部地址的端口（1s 一轮，至多 timeout_s）：全部连上 =
        就绪。一个都没就绪也照旧返回原地址——recon/solver 自有重试探活，
        这一层只负责少把「半启动靶场」直接塞给模型。"""
        addrs = list(addrs or [])
        if not addrs:
            return addrs
        deadline = time.time() + timeout_s
        passes = max(1, int(timeout_s))
        pending = list(addrs)
        for _ in range(passes):
            pending = []
            for a in addrs:
                host, ports = self._split_addr(a)
                ok = False
                for p in ports:
                    try:
                        with socket.create_connection((host, p), timeout=1.0):
                            ok = True
                            break
                    except OSError:
                        continue
                if not ok:
                    pending.append(a)
            if not pending:
                self.log_event("ports_ready", code=code, addrs=list(addrs))
                return addrs
            if time.time() >= deadline:
                break
            time.sleep(1.0)
        self.log_event("ports_not_ready", code=code, pending=pending)
        return addrs

    def _tcp_alive(self, host: str, port, timeout: float = 2.0,
                   tries: int = 3) -> bool:
        """端口上有没有活服务？用 executor.tcp 判（与 recon banner 探针
        同一口径；测试替身脚本化响应同样适用）。connect error 全灭 = 死。"""
        dead_prefixes = ("tcp connect error:", "(missing", "(bad port")
        for i in range(max(1, int(tries))):
            try:
                out = str(self.executor.tcp(str(host), int(port), "",
                                            timeout=max(2, int(timeout)),
                                            session="__recon__") or "")
            except Exception:  # noqa: BLE001
                out = "tcp connect error: raised"
            # 空应答 = 连上了但没说话（协议题常见无 banner）：算活。
            # 只有 connect error / 坏参数才算死。
            if not out.startswith(dead_prefixes):
                return True
            if i < tries - 1:
                time.sleep(1.0)
        return False

    # ------------------------------------------------------- flag pipeline
    def _report_flag(self, code: str, flag: str,
                     evidence: list | None = None) -> dict:
        """Single choke point for flag submission. Platform verdict is truth.

        evidence（第八十轮审计④）：solver 的证据台账（本 solve 工具输出）。
        变体只对「确实出现过」的候选喷——None（直调/测试）不查。"""
        self.log_event("flag_candidate", code=code, flag=flag[:80])
        if self.cfg.dry_run:
            return {"correct": None, "awarded": 0, "dry_run": True,
                    "note": "would submit"}
        try:
            res = self.client.submit_flag(code, flag)
            verdict = {
                "correct": res.correct,
                "awarded": res.awarded,
                "cumulative_score": res.cumulative_score,
                "progress": f"{res.correct_flag_count}/{res.total_flag_count}",
            }
            self.log_event("flag_verdict", code=code, correct=res.correct,
                           awarded=res.awarded,
                           progress=verdict["progress"])
            if res.correct:
                # 专家 review #1：把平台计数写回 ch，让 solver 的
                # remaining_flags 在 solve 内部实时（否则多旗题收旗后 ch
                # 陈旧、停旗/推退判据失效）。
                _ach = self._active_chs.get(code)
                if _ach is not None:
                    _ach.correct_flag_count = res.correct_flag_count
                # 阴招·flag 形态学习器：收下样本，后续题对齐形态
                with self._lock:
                    if flag not in self._accepted_flags:
                        self._accepted_flags.append(flag)
                        del self._accepted_flags[:-12]
                    # 四轮 #3：按 code 记账，超时/崩溃分支也读得到
                    self._live_flags.setdefault(code, [])
                    if flag not in self._live_flags[code]:
                        self._live_flags[code].append(flag)
                return verdict
            # 移植·大小写回退：他们实盘"失败提交多为大小写变体"
            # （flag{↔FLAG{}），且答错零成本——判错就自动换形态再交，
            # 每 (code, variant) 只试一次防回环。run 75495 的喷子失败里
            # 若藏着几发"形状对了大小写错"的，这里就捞回来了。
            # 四轮 review P2-3：把已收旗的前缀也交进去——同平台旗前缀通常
            # 一致，学到的前缀比硬编码 "flag" 准。
            with self._lock:
                _pref = list(self._accepted_flags)
            # 第七十九轮审计②：只对通过校验的候选生成变体——awk 输出
            # `1{print $2, $3}` 之类不再喷大小写变体（b-01：1 误判变 3 fail）。
            if not _looks_like_flag(flag):
                return verdict
            # 第八十轮审计④：台账非空而旗不在其中 = 没见过 → 不喷变体
            # （c-05：flag{test} 页面示例被放大成 3 次失败）。子串口径，
            # 与 solver 证据门槛一致。
            if evidence is not None and not any(
                    flag in str(e) for e in evidence):
                return verdict
            for vf in _flag_norm_variants(flag, _pref):
                if (code, vf) in self._variant_tried:
                    continue
                self._variant_tried.add((code, vf))
                try:
                    res2 = self.client.submit_flag(code, vf)
                except (DuplicateSubmit, InvalidState,
                        ResourceUnavailable, TransportError):
                    continue
                self.log_event("flag_variant_submit", code=code,
                               flag=vf[:80], correct=res2.correct,
                               awarded=res2.awarded)
                if res2.correct:
                    _ach = self._active_chs.get(code)
                    if _ach is not None:
                        _ach.correct_flag_count = res2.correct_flag_count
                    with self._lock:
                        if vf not in self._accepted_flags:
                            self._accepted_flags.append(vf)
                            del self._accepted_flags[:-12]
                        self._live_flags.setdefault(code, [])
                        if vf not in self._live_flags[code]:
                            self._live_flags[code].append(vf)
                    return {"correct": True, "awarded": res2.awarded,
                            "cumulative_score": res2.cumulative_score,
                            "progress": f"{res2.correct_flag_count}/{res2.total_flag_count}",
                            "via_variant": vf}
            return verdict
        except DuplicateSubmit:
            self.log_event("flag_duplicate", code=code)
            with self._lock:
                # 已计过分的旗同样进账（上一趟收的、这趟重交）
                self._live_flags.setdefault(code, [])
                if flag not in self._live_flags[code]:
                    self._live_flags[code].append(flag)
            return {"correct": False, "duplicate": True,
                    "note": "already counted; do not resubmit this exact flag"}
        except InvalidState as e:
            # 官方文档 §4.2：invalid_state 属共性异常（任务已结束/超时）。
            # 不依赖文案判死活——用 list_challenges 探针确认：
            # 任务已死 -> 弃疗本题 solver（置 abandon），上抛无意义（_dispatch
            # 会把异常吞成文本）；任务存活 -> 按瞬时错误处理，solver 可重试。
            if self._task_alive() is False:
                self.log_event("task_dead_during_submit", code=code)
                abandon = self._abandons.get(code)
                if abandon is not None:
                    abandon.set()
                return {"correct": False, "error": "task_ended",
                        "message": "platform task has ended; stopping"}
            self.log_event("flag_submit_invalid_state", code=code, error=str(e))
            return {"correct": False, "error": "transient",
                    "message": "platform refused submission; retry shortly"}
        except (ResourceUnavailable, TransportError) as e:
            self.log_event("flag_submit_transient", code=code, error=str(e))
            return {"correct": False, "error": "transient",
                    "message": "platform unreachable; retry shortly"}

    # ------------------------------------------------------- range memory (阴招)
    def _vault_from_notes(self, notes: str) -> str:
        """阴招·凭据保险库：从 notes 抽凭据形状的行（去重、限量 12 行）。"""
        if not notes:
            return ""
        lines: list = []
        seen: set = set()
        for ln in notes.splitlines():
            s = ln.strip().lstrip("#-*| ").strip()
            if not s or s in seen or len(s) < 6:
                continue
            if _VAULT_LINE_RE.search(s):
                seen.add(s)
                lines.append(s[:200])
            if len(lines) >= 12:
                break
        return "\n".join(lines)

    def _memory_text(self, code: str) -> str:
        """阴招·范围记忆：flag 形态学习器 + 跨题凭据保险库（排除本题）。"""
        parts: list = []
        with self._lock:
            samples = list(self._accepted_flags[-8:])
            vault = [(k, v) for k, v in self._vault.items() if k != code and v]
        if samples:
            parts.append("## Flag shapes accepted earlier in this run\n"
                         + ", ".join(f"`{f}`" for f in samples)
                         + "\nWhen the target's flag format is ambiguous, "
                           "generate candidates in these shapes first.")
        if vault:
            vtext = "\n\n".join(f"[from {k}]\n{v}" for k, v in vault[:4])
            parts.append("## Secrets found on OTHER targets in this range\n"
                         "(shared infrastructure is common — try these "
                         "credentials, keys and tokens here too)\n" + vtext)
        return "\n\n".join(parts)

    def _main_model_override(self, ch) -> str:
        """阴招·难题重炮：hard 题从第一步就用升级模型抢分；
        easy/medium 留给主模型抢吞吐（升级模型不可用时自动落回退链）。

        第八十二轮审计：多旗题（flag_count>=3，b-01/02/03 = 4200 分最亏的
        一档）同样从首攻第一步就用升级模型——多阶段链对弱模型最苛刻，
        与 escalate_on_hard 并列、互不覆盖。"""
        if not self.cfg.escalate_model:
            return ""
        if (self.cfg.escalate_on_hard
                and (ch.difficulty or "").lower() == "hard"):
            return self.cfg.escalate_model
        if (self.cfg.escalate_on_multi
                and int(getattr(ch, "flag_count", 0) or 0) >= 3):
            return self.cfg.escalate_model
        return ""

    def _hint_frac(self, ch) -> float:
        """专家 review #9 + 第七十九轮审计⑤：hint 卡壳阈值按难度倾斜——
        hard 题更早取 hint（外部输入对难题最值钱），easy/medium 顺延。
        第七十九轮收紧：19min 实盘注入 3 次 hint（a-06/a-11/a-18
        step 22）——hint 扣分，阈值整体后移，留给真卡壳。"""
        return {"hard": 0.4, "medium": 0.6}.get(
            (ch.difficulty or "").lower(), 0.75)

    # ------------------------------------------------------------- scheduling
    def _priority(self, ch) -> tuple:
        # run 81271：easy 优先不等于得分优先（简单 2/5、中等 2/12、困难 9/33）。
        # 改为高分题先打（同分再按难度/题号），把高分目标放在预算最充裕时。
        diff_rank = {"easy": 0, "medium": 1, "hard": 2}.get(ch.difficulty.lower(), 1)
        return (-ch.total_score, diff_rank, ch.level, ch.unique_code)

    def _build_queue(self) -> list:
        challenges = self.client.list_challenges()
        queue = []
        for ch in challenges:
            if ch.is_completed:
                self.log_event("skip_completed", code=ch.unique_code)
                continue
            if self.cfg.only_codes and ch.unique_code not in self.cfg.only_codes:
                continue
            if ch.unique_code in self.cfg.skip_codes:
                continue
            queue.append(ch)
        queue.sort(key=self._priority)
        return queue

    def _per_challenge_budget(self, remaining_count: int,
                              first_pass: bool = False,
                              partial: bool = False,
                              zero_retry: bool = False,
                              flag_count: int = 0) -> float:
        """单题预算（秒）。

        run 81271 复盘：
          * first_pass（首轮快扫）用 first_pass_min/max（默认 5~10min）——
            50 题 × 20min 下限 ÷ 3 并发要 5.5h 才扫一遍，没时间回头；
          * 第八十一轮审计：多旗题（flag_count>=3）走 first_pass_multi_min/
            max（默认 15~20min）——b-01/02/03 合计 4200 分，5~10min 快扫档
            连一面旗的链都挖不完，是最亏的一档；
          * 后续轮次用 per_challenge_min/max，已落旗（partial）的题下限
            再乘 partial_budget_mult（默认 1.5）——离收齐最近的题优先吃预算。

        四轮 review P2-1：零旗重打轮（zero_retry）单独一档。零旗题还按
        per_challenge_min（20min）算下限，扫尾趟 37 题 × 20min ÷ 3 并发
        ≈ 247min，而趟次只剩 35min——一半题连开都开不起来。改用
        zero_retry_min（默认 10min）起步，把趟次预算压进真实剩余时间。
        """
        left = self.time_left()
        if remaining_count <= 0 or left <= 0:
            return 0.0
        share = left / remaining_count
        if first_pass:
            # 不与 per_challenge_max 打架（测试/配置可能把上限压得更小）
            cap = self.cfg.per_challenge_max * 60
            if flag_count >= 3:
                lo = min(self.cfg.first_pass_multi_min * 60, cap)
                hi = min(self.cfg.first_pass_multi_max * 60, cap)
            else:
                lo = min(self.cfg.first_pass_min * 60, cap)
                hi = min(self.cfg.first_pass_max * 60, cap)
        elif zero_retry:
            cap = self.cfg.per_challenge_max * 60
            lo = min(self.cfg.zero_retry_min * 60, cap)
            hi = cap
        else:
            lo = self.cfg.per_challenge_min * 60
            hi = self.cfg.per_challenge_max * 60
            if partial:
                lo = min(hi, lo * max(1.0, self.cfg.partial_budget_mult))
        # 单位统一为秒：per_challenge_min/max 配置语义是分钟（run 74815
        # 真凶——share 是秒、夹逼值是分钟，90s 预算造成每题 ~2min 早退）
        return float(min(max(share, lo), hi))

    def _has_landed_flags(self, code: str) -> bool:
        """该题是否已收到过至少一面旗（partial / 已解出）。"""
        with self._lock:
            rec = self.results.get(code) or {}
            return bool(rec.get("flags"))

    # ------------------------------------------------- 收尾专项（第八十二轮）
    def _sprint_active(self) -> bool:
        """收尾窗口：剩余预算 <= sprint_min 分钟。0 = 关闭。"""
        return (self.cfg.sprint_min > 0
                and self.time_left() <= self.cfg.sprint_min * 60)

    def _sprint_key(self, ch) -> tuple:
        """收尾排序：离收齐最近 = 纯收益最大。剩余旗数少者先、已收旗多者先，
        再按分数降序、题号稳定——确定性、可测。"""
        landed = self._landed_total(ch.unique_code, ch)
        total = int(getattr(ch, "flag_count", 0) or 0)
        remain = max(0, total - landed)
        return (remain, -landed, -ch.total_score, ch.unique_code)

    def _sprint_partials(self) -> list:
        """收尾窗口的弹药库：results 里落了旗、没解出、没到尝试上限的题。
        第八十三轮审计——partial 可能已被本趟弹出队列（打过了），此时
        _sprint_active 只盯队列会整段空转；这里从 results 重建。
        Challenge 对象取 _active_chs（没在里面的跳过）。"""
        out = []
        with self._lock:
            res = dict(self.results)
            achs = dict(self._active_chs)
            attempts = dict(self._attempts)
            in_flight = set(self._in_flight)
        for code_, r in res.items():
            if not (r.get("flags") or []) or r.get("status") == "solved":
                continue
            if code_ in in_flight:
                continue          # 别的 worker 正在打——别双开（close 竞态）
            ch = achs.get(code_)
            if ch is None:
                continue
            total = int(getattr(ch, "flag_count", 0) or 0)
            if total and self._landed_total(code_, ch) >= total:
                continue
            if attempts.get(code_, 0) >= self._attempt_cap(code_):
                continue
            out.append(ch)
        return out

    def _challenge_deadline(self, budget: float) -> float:
        """第八十三轮审计：单题预算被全局 deadline 夹住——budget 有
        20/30min 下限，但收尾窗口只剩 15min 时 partial 题不许跑过平台
        Kill 点（否则 close 来不及、旗被连锅端）。"""
        return min(time.time() + budget,
                   self.deadline_ts - CLEANUP_RESERVE_S)

    @staticmethod
    def _stop_reason_for(outcome: dict) -> str:
        """每题停机原因（第八十三轮审计）：solved / partial / timeout /
        solver_crash / start_failed / no_info（早停）/ stall（跑满没线索）。
        summary 聚合它——「收尾为什么空转、时间花在哪」不再靠猜。"""
        st = outcome.get("status")
        if st == "solved":
            return "solved"
        if st == "timeout":
            return "timeout"
        if st == "solver_crash":
            return "solver_crash"
        if st == "start_failed":
            return "start_failed"
        if outcome.get("flags"):
            return "partial"
        if outcome.get("stopped_early"):
            return "no_info"
        return "stall"

    def _landed_total(self, code: str, ch) -> int:
        """本题**已受理旗总数**（跨趟并集口径），用来跟 ch.flag_count 比。

        跟 _has_landed_flags 的「有没有」不同，这里要的是「几面」。两个来源
        取 max：
          * self._live_flags[code] —— _report_flag 记的本题已收旗字符串并集，
            跨趟不清空（watchdog 击杀 / solver 崩溃 / 重解都不丢）；
          * ch.correct_flag_count —— 平台计数，_report_flag 每次裁决都写回。
            driver 起来之前平台就计过分的旗，我们没见过它们的字符串，
            只能靠这个计数兜住。
        任一都是真下界、且都不会超过平台真值，所以 max 即真值。

        为什么不拿它跟"本趟还差几面"比：_live_flags 是并集，本趟没交出新旗时
        上一趟的旗也在里面，拿并集长度去够 need（趟初剩余）必然虚高 ——
        2 旗题 pass0 收 A、pass1 零新旗，会被判成 solved。
        """
        with self._lock:
            n_live = len(self._live_flags.get(code) or [])
        n_ch = int(getattr(ch, "correct_flag_count", 0) or 0)
        return max(n_live, n_ch)

    def _attempt_cap(self, code: str) -> int:
        """同题尝试上限：已落旗的题给 max_attempts，零旗题给
        min(max_attempts, max_attempts_zero)——把预算从纯空转分给 partial。"""
        if self._has_landed_flags(code):
            return self.cfg.max_attempts_per_challenge
        return min(self.cfg.max_attempts_per_challenge,
                   self.cfg.max_attempts_zero)

    def _steps_cap_for(self, budget: float, first_pass: bool = False) -> int:
        """单题步数上限（四轮 review P2-1）。

        max_steps_per_challenge（默认 90）是「首轮快扫」的口径；深挖趟单题
        能拿到 40~90min，90 步会在 ~20min 就断——有预算没步数等于白留。
        按每步 ~30s 折算，夹在 max_steps_per_challenge ~ deep_steps_cap
        （默认 150）。首轮不放大：快扫趟的价值在「多碰几题」不在「一题打深」。
        """
        base = self.cfg.max_steps_per_challenge
        if first_pass:
            return base
        return int(max(base,
                       min(self.cfg.deep_steps_cap,
                           max(base, int(budget // 30)))))

    # 容器「还能打」的状态集合。官方文档 §5.1 的词表是
    # pending / available / stop_pending / stopped，其中**只有 available
    # 才有 container_addr**（_wait_ready 同口径，见本文件上方那段注释）。
    # 复查抓到：这里原先写 st != "running"，而 "running" 不在词表里——
    # 健康靶场报 available 时被判成「坏了」，range_kept 分支在真平台上
    # 是死代码，P0-1 的「原地接着打」等于没落地。
    # "running" 一并收下只是容错（万一平台换词表），不再当判据主轴。
    _RANGE_ALIVE_STATUSES = ("available", "running")

    def _range_broken(self, code: str, status: str, probe_note: str) -> bool:
        """靶场是不是真的坏了（四轮 review P0-1）。

        判据（任一命中即「坏了」，才值得 close→start 换一台）：
          * 本次 solve 是 watchdog 超时杀掉的（容器大概率被打挂/卡死）；
          * 上一次探活探针明确失败（PROBE FAILED）；
          * 平台侧对账显示容器不在 §5.1 的可用态（available）。
        三条都不命中 = 容器还活着、探针也通，只是没打出来——那就原地
        接着打，别把立足点（shell / 会话 / 已试凭据 / cwd 里的文件）清掉。
        """
        if status == "timeout":
            return True
        if probe_note and "PROBE FAILED" in probe_note:
            return True
        try:
            fresh = {c.unique_code: c for c in self.client.list_challenges()}
        except Exception:  # noqa: BLE001 —— 对账不了就保守当「坏了」
            return True
        rec = fresh.get(code)
        if rec is None:
            return True
        st = getattr(rec, "container_status", "")
        return st not in self._RANGE_ALIVE_STATUSES

    @staticmethod
    def _outcome_is_thinner(outcome: dict, prev: dict) -> bool:
        """新一轮是不是比已记录的那轮「更薄」（四轮 review P0-3 补）。

        扫尾会重解已收过旗的题（is_completed 是平台字段、滞后于本轮收旗），
        而重解那轮因 ch.correct_flag_count 已刷新、solver 第 0 步就判集齐、
        直接跳过 recovery——它的 outcome 只剩 _live_flags 补回来的旗，
        驾驶舱契约（routes）与真实步数全丢。原来的守卫只比旗数，
        _live_flags 一上就把两边旗数拉平、守卫失效（四轮 cockpit 测试实证）。
        判据（复查修）：新一轮在旗数 / routes / steps 三项证据上**全面不
        超过**旧一轮、且至少一项更少 -> 被全面压制 -> 认旧的那轮。
        旧写法末句是 `ns == 0 and ps > 0`，对**驾驶舱解出的 prev** 失效：
        _cockpit_fanout 只写 routes/status/flags、从不写 steps，于是 ps=0，
        末句恒 False -> 扫尾重解那轮把驾驶舱契约（routes）抹掉——正是本
        函数 docstring 点名要保的场景。改成「被全面压制」后，缺 steps 键
        的 prev 也能判对（routes 2 -> 0 就是被压制）。
        """
        if not prev or prev.get("status") != "solved":
            return False
        nf = len(outcome.get("flags") or [])
        pf = len(prev.get("flags") or [])
        nr = len(outcome.get("routes") or [])
        np_ = len(prev.get("routes") or [])
        ns = outcome.get("steps") or 0
        ps = prev.get("steps") or 0
        # 任何一项更多 = 新一轮真带回了东西，别覆盖
        if nf > pf or nr > np_ or ns > ps:
            return False
        # 三项都不更多：至少一项严格更少才算「薄」（全相等 = 打平，留新的）
        return nf < pf or nr < np_ or ns < ps

    @staticmethod
    def _partial_note(accepted: list, remaining: int) -> str:
        """部分解出（已收旗、未集齐）的接力提示——写给 recovery / 驾驶舱路线。"""
        flags = ", ".join(f"`{f}`" for f in (accepted or [])[:6]) or "(see notes)"
        return (
            "\n\n# Partial progress — finish the remaining flag(s) FIRST\n"
            f"Already accepted on this challenge: {flags}\n"
            f"Remaining flags to find: {remaining}\n"
            "Do NOT repeat the entry/initial exploit: the next flag is one hop "
            "deeper in the foothold you already have. Enumerate /etc/hosts, env, "
            "application config, database rows, ~/.ssh, tokens/keys, and re-use "
            "every credential across services and hosts. Re-read your notes "
            "ledger first; chase the next stage with a fresh vector.")

    def _route_seed_for(self, rno: int, spec: dict, landed: list,
                        total: int) -> str:
        """路线种子 + chain-deepen 接力情报（第八十二轮审计）。

        chain-deepen 路线拿到的提示必须明确包含：已收旗、剩余旗数、
        别重做入口（_partial_note 三件套）。多旗开局（一面没落、总旗数
        >=3）则给「同一表面重探」指令——链式题的旗都藏在同一条链上。
        """
        seed = _route_seed(rno, spec)
        if spec.get("category") == "chain-deepen":
            if landed and total > len(landed):
                seed += self._partial_note(landed, total - len(landed))
            elif total >= 3 and not landed:
                seed += (
                    f"\n\n# Multi-flag challenge — {total} flags total, "
                    "none accepted yet on this pass\n"
                    "Re-hunt the SAME surface for every flag: alternate "
                    "vectors on the same endpoint/host, and after each "
                    "flag re-read the notes ledger for the next hop. "
                    "Do NOT restart from scratch between flags.\n")
        return seed

    # ------------------------------------------------------------ challenge
    def _close_with_retry(self, code: str, attempts: int = 6) -> bool:
        """close 幂等；官方须知：start/stop 超时与 503-resource_unavailable
        为预期内响应，应重试直到启停成功（最佳实践第 3 条）。"""
        for i in range(attempts):
            try:
                self.client.close_challenge(code)
                self.log_event("challenge_closed", code=code)
                return True
            except InvalidState:
                # 已停止/未在运行：等效已关闭
                self.log_event("challenge_closed", code=code, note="already stopped")
                return True
            except (ResourceUnavailable, TransportError) as e:
                self.log_event("close_retry", code=code, attempt=i + 1, error=str(e))
                time.sleep(min(30.0, 5.0 * (i + 1)))
            except BenchError as e:
                self.log_event("close_failed", code=code, error=str(e))
                return False
        return False

    # ------------------------------------------------------- recon / notes
    @staticmethod
    def _addr_in_text(text: str, addrs: list) -> bool:
        """地址是否以「边界完整」的形式出现在 text 里（复查修 P1-3 legacy 迁移）。

        地址两侧不许再跟地址字符（字母/数字/点/冒号/连字符），否则
        "10.0.0.5" 会被含 "10.0.0.52" 的正文蒙对。
        """
        _edge = set("abcdefghijklmnopqrstuvwxyz"
                    "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.:-")
        for a in addrs:
            if not a:
                continue
            for m in re.finditer(re.escape(a), text):
                s, e = m.start(), m.end()
                before = text[s - 1] if s else ""
                after = text[e] if e < len(text) else ""
                if before in _edge or after in _edge:
                    continue
                return True
        return False

    def _auto_recon(self, addrs: list, code: str = "") -> str:
        """确定性预侦察：harness 替模型跑掉最 boring 的前几步
        （HTTP 头/正文、robots.txt、.git 泄露、.env 泄露、nmap top-50），
        把事实注入 solver——弱模型不再浪费 3-5 步重新发现"目标是什么"。

        专家 review（二轮）三·recon 三连：
          - 遍历全部地址（双容器/多端口不再只盯 addrs[0]）；
          - 保留地址自带 scheme，裸地址 http 无应答时回退 https；
          - curl 带 -k（自签证书不再整段失败）；
          - 侦察事实自动喂 cve_match（指纹直达，零 LLM 成本）；
          - 落盘 recon_<code>.md，后续趟/重排直接复用。
        全部 try/except 包裹：任何一步失败都不拖垮 solve。"""
        if not addrs:
            return ""
        _t_recon = time.time()
        # 四轮 review P1-3②：缓存只按 code 键——pass2 换了新容器/新地址
        # 会复用上一台的侦察结论，等于拿旧靶场的地图打新靶场。键里带地址
        # 摘要：地址没变就照旧命中，变了就重探。
        _akey = hashlib.md5("\n".join(sorted(addrs)).encode("utf-8")) \
            .hexdigest()[:8]
        if code:
            cache = os.path.join(self.executor.workdir,
                                 f"recon_{code}_{_akey}.md")
            try:
                with open(cache, encoding="utf-8", newline="") as fh:
                    cached = fh.read()
                if cached.strip():
                    # 第八十三轮：缓存命中也认 meta——否则重排趟的
                    # summary recon_ms/auto_ran 随机缺失。
                    try:
                        with open(cache + ".json", encoding="utf-8") as _mfh:
                            self._recon_meta[code] = json.load(_mfh)
                    except (OSError, ValueError):
                        self._recon_meta[code] = {"recon_ms": 0,
                                                  "auto_ran": []}
                    return cached
            except OSError:
                pass
            # 迁移：旧版无摘要的 recon_<code>.md——正文里出现当前地址之一
            # 才认领，否则是上一台靶场的旧地图。复查修两处：
            #   ① 认领要用**边界匹配**：裸子串会把 "10.0.0.5" 认进含
            #      "10.0.0.52" 的旧正文（nmap / 端口列表很容易出现超串）；
            #   ② 认领后**顺带落新键缓存**，否则迁移是半截的——
            #      recon_<code>_<md5>.md 永远不生成，legacy 被每趟重读。
            legacy = os.path.join(self.executor.workdir, f"recon_{code}.md")
            try:
                with open(legacy, encoding="utf-8", newline="") as fh:
                    old = fh.read()
                if old.strip() and self._addr_in_text(old, addrs):
                    try:
                        with open(cache, "w", encoding="utf-8", newline="") as fh2:
                            fh2.write(old)
                    except OSError:
                        pass
                    return old
            except OSError:
                pass

        def _run(cmd: str, timeout: int) -> str:
            try:
                out = (self.executor.shell(cmd, timeout=timeout,
                                           session="__recon__") or "").strip()
                # 无 shell 环境（如 Windows 开发机）：错误文本不算情报
                if out.startswith("shell error:"):
                    return ""
                # shell 工具输出有包装（exit=N\n--- stdout ---\n…）：
                # 取 stdout 段，否则 HTTP 性/robots/.git 判定全被包装骗
                if "--- stdout ---" in out:
                    out = out.split("--- stdout ---\n", 1)[1]
                    out = out.split("\n--- stderr ---", 1)[0].strip()
                return out
            except Exception:  # noqa: BLE001
                return ""

        parts: list[str] = []
        facts: list[str] = []            # 喂 cve_match 的原始事实
        seen_hosts: list[str] = []
        http_bases: list[str] = []       # 有 HTTP 应答的地址（自动触发层用）
        # 四轮 review P1-3①：facts 原来只有 headers/body，没有 URL——
        # cve_match._target_of() 抽不到 http(s):// 根，payload 里的
        # {target} 占位一直不替换，模型拿到的是字面量 {target}。
        # 这里把地址摘要一起塞进 parts 头部，并在下面喂进 facts。
        target_line = "## Targets\n" + "\n".join("- " + a for a in addrs)
        for addr in addrs:
            if "://" in addr:
                scheme, rest = addr.split("://", 1)
            else:
                scheme, rest = "", addr
            hostport = rest.split("/")[0]
            host, port = hostport, ""
            if ":" in hostport:
                host, port = hostport.rsplit(":", 1)
            if host not in seen_hosts:
                seen_hosts.append(host)
            # 候选 scheme：显式优先；裸地址先 http，无 HTTP 应答回退 https。
            # 四轮 review P1-3③：非常规端口的裸地址（协议题常给 9000/31337）
            # 先走 tcp banner——原来 http+https 各 curl -m 8 要白等 ~16s，
            # 而 banner 探针只要 5s 还顺手把协议答案抓了。
            if scheme:
                schemes = [scheme]
            elif port and port not in ("80", "443", "8080", "8443"):
                schemes = []
            else:
                schemes = ["http", "https"]
            headers, is_http, used = "", False, (scheme or "http")
            for s in schemes:
                base0 = f"{s}://{host}" + (f":{port}" if port else "")
                h = _run(f"curl -sSk -m {8 if not port else 4} "
                         f"-D - -o /dev/null {base0}/", 12)
                if h.lstrip().startswith("HTTP/"):
                    headers, is_http, used = h, True, s
                    break
            base = f"{used}://{host}" + (f":{port}" if port else "")
            tag = f" [{addr}]" if len(addrs) > 1 else ""
            banner = ""
            if not is_http and port:
                # 非 HTTP 迹象：一次 tcp 探针两用——curl 缺席/shell 不可用时定
                # HTTP 性（服务回 "HTTP/..." 哪怕 4xx/5xx = 会说 HTTP）；真协议题
                # 则顺手把 banner 抓了，下面 NOT HTTP 分支直接复用不重发。
                try:
                    banner = self.executor.tcp(host, int(port),
                                               "HELP / HTTP/1.0\r\n\r\n",
                                               timeout=5, session="__recon__")
                    m0 = re.search(r"--- text ---\n(.*?)\n--- hex ---",
                                   banner or "", re.S)
                    first = (m0.group(1) if m0 else (banner or "")).lstrip()
                    if first.startswith("HTTP/"):
                        is_http, headers = True, first
                except Exception:  # noqa: BLE001
                    banner = ""
            if is_http:
                if base not in http_bases:
                    http_bases.append(base)
                facts.append(headers)
                parts.append("## HTTP response headers" + tag + "\n"
                             + _clip(headers, 500))
                body = _run(f"curl -sk -m 8 {base}/ | head -c 500", 12)
                if body:
                    facts.append(body)
                    parts.append("## Body head" + tag + "\n" + _clip(body, 400))
                robots = _run(f"curl -sk -m 6 {base}/robots.txt | head -c 250", 10)
                if robots and "404" not in robots[:80]:
                    parts.append("## robots.txt" + tag + "\n" + _clip(robots, 250))
                gitchk = _run(f"curl -sk -m 6 {base}/.git/HEAD | head -c 120", 10)
                if gitchk and "ref:" in gitchk:
                    parts.append("## .git EXPOSED (dump it: git-dumper or manual)"
                                 + tag + "\n" + _clip(gitchk, 120))
                envf = _run(f"curl -sk -m 6 {base}/.env | head -c 200", 10)
                if envf and "=" in envf and "404" not in envf[:60]:
                    parts.append("## .env leaked" + tag + "\n" + _clip(envf, 200))
            elif port:
                # 缺陷 #15：非 HTTP 端口 = 协议题——curl 白烧，一次 banner
                # 抓取 + 直接指路 tcp 工具。
                # 第七十九轮审计①：先问「端口上有没有活物」——b-01/b-02/
                # b-03 首轮 refused 全是「服务没起来」，不是「协议题」。
                # 端口活口才下协议结论；没活口标未就绪，让模型稍后重试。
                # banner 探针上面已经连上（非 connect-error 输出，含空
                # 应答——协议题常见连上不说话）就不再复测——只有探针
                # 拿到 connect error 才重试探活（区分慢启动与真死）。
                banner_connected = not banner.startswith("tcp connect error:")
                if not banner_connected and not self._tcp_alive(
                        host, port, timeout=2.0, tries=3):
                    parts.append(
                        f"## Service not ready on port {port}" + tag +
                        " — connection refused/timeout after retries; the "
                        "container may still be booting. Do NOT conclude "
                        "protocol yet: retry `nc -z <host> <port>` or the "
                        "tcp tool in a few steps.\n")
                else:
                    note = (f"## Port {port} is NOT HTTP — protocol challenge. "
                            f"Use the tcp tool (same session stays connected): "
                            f"send empty/HELP first, read the banner, then "
                            f"probe commands turn by turn.\n")
                    m = re.search(r"--- text ---\n(.*?)\n--- hex ---",
                                  banner or "", re.S)
                    grab = (m.group(1).strip() if m else "")
                    if grab:
                        note += "Banner: " + _clip(grab, 400)
                    parts.append(note + tag)
        # 目标摘要进 parts（模型看）+ 进 facts（cve_match 的 {target} 用）
        parts.insert(0, target_line)
        facts.insert(0, target_line)
        # 第八十二轮审计·自动触发层：不指望模型「想起」用新工具——确定性层
        # 看到攻击面就直接打，结果写进 pre_recon（= 本函数返回的 recon 文本），
        # 模型只做利用决策。带参 URL -> lfi_probe、HTML 表单 -> web_forms。
        auto_ran: list = []
        if http_bases:
            try:
                auto_ran += self._auto_web_probes(http_bases, parts)
            except Exception:  # noqa: BLE001
                self.log_event("auto_web_probes_failed", code=code,
                               error=traceback.format_exc()[-400:])
        # 自动喂 cve_match：侦察事实直达指纹层（零 LLM 成本）
        if facts:
            try:
                hit = self.executor.cve_match("\n".join(facts), limit=3)
                if (hit and "no CVE fingerprint hit" not in hit
                        and "unavailable" not in hit):
                    parts.append("## CVE fingerprint matches (auto-fed)\n"
                                 + _clip(hit, 900))
                    # 四轮 review P1-4：命中指纹就顺手把匹配到的 nuclei 模板
                    # 跑一遍（60s 封顶）。模板库一直躺在镜像里等人想起来调，
                    # 而 recon 已经知道该调哪几个了——这一步零 LLM 成本。
                    # 第八十二轮：templates: 字段（组件型条目）也一并喂进去。
                    tpls = [m.group(1) for m in re.finditer(r"nuclei:\s*(\S+)",
                                                             hit)]
                    try:
                        _td = self.executor._templates_dir()
                    except Exception:  # noqa: BLE001
                        _td = ""
                    if _td:
                        tpls += [os.path.join(_td, m.group(1).strip())
                                 for m in re.finditer(
                                     r"^\s+template:\s*(\S+)", hit, re.M)]
                    tpls = [t for t in dict.fromkeys(tpls)
                            if os.path.isfile(t)][:4]
                    # 第八十三轮审计：多地址题（c-01 的 10086+22、
                    # c-04 的 8080+5005）——逐个地址扫，封顶 2 个。
                    if tpls and addrs and shutil.which("nuclei"):
                        for _tgt in addrs[:2]:
                            base = (_tgt if "://" in _tgt
                                    else f"http://{_tgt}")
                            cmd = ("timeout 30 nuclei -u " + base
                                   + " -silent -nc -nl -timeout 5"
                                   + "".join(" -t " + t for t in tpls))
                            scan = _run(cmd, 40)
                            if scan:
                                parts.append(
                                    f"## nuclei scan (auto-run on "
                                    f"{len(tpls)} matched templates, "
                                    f"{_tgt})\n" + _clip(scan, 700))
                    # 第八十二轮审计：命中即 cve_probe 真发——cve_match 只出
                    # 文字，弱模型经常看完不执行；这里把 payload 直接打出去。
                    for _tgt in (addrs or [])[:2]:
                        _base0 = (_tgt if "://" in _tgt
                                  else f"http://{_tgt}")
                        try:
                            probe = self.executor.cve_probe(
                                text="\n".join(facts), target=_base0,
                                limit=2, timeout=15)
                            if (probe and "unavailable" not in probe
                                    and "no fingerprint" not in probe):
                                parts.append("## cve_probe (auto-fired "
                                             f"payloads, {_tgt})\n"
                                             + _clip(probe, 700))
                                auto_ran.append("cve_probe")
                        except Exception:  # noqa: BLE001
                            pass
            except Exception:  # noqa: BLE001
                # 复查修：这里原先是裸 pass——cve_db 形状意外时 P1-4 整段
                # 「指纹直达 + nuclei 自动扫」会静默消失，events.jsonl 零
                # 痕迹，排障时无从查起。留一条事件就够（不拖垮 recon）。
                self.log_event("recon_cve_nuclei_failed",
                               code=code, error=traceback.format_exc()[-400:])
        # nmap：每个唯一主机扫一次 top-50
        if shutil.which("nmap"):
            for h in seen_hosts:
                scan = _run(f"nmap -sT -Pn -T4 --top-ports 50 {h}", 40)
                if scan:
                    open_lines = [l for l in scan.splitlines()
                                  if "/tcp" in l and "open" in l]
                    parts.append(f"## nmap top-50 open ports ({h})\n"
                                 + ("\n".join(open_lines) or "(none found)"))
        if auto_ran:
            # 「这些已跑过，直接用结果」——把自动触发层的结论钉在情报区顶部，
            # 模型只做利用决策，不再从零重跑同一批探针。
            parts.insert(
                1,
                "## Auto-probes already run (results below)\n"
                "lfi_probe / web_forms / ssrf_meta / sqli_probe / cve_probe "
                "were fired for you "
                "automatically — USE their results directly and make "
                "exploitation decisions; do NOT re-run the same probes "
                "from scratch.")
        text = "\n\n".join(parts)
        if code and text:
            try:
                with open(os.path.join(self.executor.workdir,
                                       f"recon_{code}_{_akey}.md"), "w",
                          encoding="utf-8", newline="") as fh:
                    fh.write(text)
                # 第八十三轮：recon 元数据随缓存落盘（命中时认账）。
                with open(os.path.join(self.executor.workdir,
                                       f"recon_{code}_{_akey}.md.json"),
                          "w", encoding="utf-8") as mfh:
                    json.dump({"recon_ms": int((time.time() - _t_recon) * 1000),
                               "auto_ran": list(auto_ran)}, mfh)
            except OSError:
                pass
        if code:
            self._recon_meta[code] = {
                "recon_ms": int((time.time() - _t_recon) * 1000),
                "auto_ran": list(auto_ran)}
        return text

    # 带参 URL 的参数分类（第八十二轮建、第八十三轮扩）：
    # 同一参数名不同类，打法不同——url/target 类是 SSRF 面，id/q 类是
    # 注入面，path/file 类才是文件读取面。
    _LFI_PARAMS = frozenset((
        "path", "file", "page", "dir", "lang", "doc", "folder",
        "template", "php_path", "include", "loc", "show", "site", "cat",
        "pg", "view", "content", "action", "f", "p", "d", "l", "u"))
    _SSRF_PARAMS = frozenset((
        "url", "uri", "target", "dest", "callback", "redirect",
        "webhook", "src", "source", "link"))
    _SQTI_PARAMS = frozenset((
        "id", "q", "search", "keyword", "name", "item", "pid",
        "user", "sort"))

    def _auto_web_probes(self, bases: list, parts: list,
                         budget_s: int | None = None) -> list:
        """自动触发层（第八十二轮建，第八十三轮审计补强）：
          ① 爬同源子页（封顶 6 个）——日志里实际出现的是 /upload.php、
             /login、/services.php?lang=、/api/userdata?path=，全在子页，
             只打首页命中率太低；
          ② 带参 URL 按类触发：ssrf 类 -> ssrf_meta、lfi 类 -> lfi_probe、
             注入类 -> sqli_probe（每类每 base 封顶 1-2 发）；
          ③ 含 <form> 的页面 -> web_forms（file 字段给 files= 模板）。
        整段总预算封顶（默认 auto_probe_budget_s=40s）——旧版最坏
        2 参 x 60s + forms + cve 能吃掉 3-4min，quick pass 被挤爆。
        返回跑过的探针名单（进事件/摘要/诊断）。"""
        ran: list = []
        t_end = time.time() + max(
            10, int(budget_s if budget_s is not None
                    else self.cfg.auto_probe_budget_s))
        for base in bases[:3]:
            if time.time() > t_end:
                break
            try:
                st, _h, html = self.executor._http_raw(base + "/", 6)
            except Exception:  # noqa: BLE001
                continue
            if st == 0 or not html or len(html) < 20:
                continue
            # 同源 <a href> / <form action> -> 子页清单（封顶 6 个）
            pages = [base]
            netloc = urllib.parse.urlparse(base).netloc
            try:
                for m in re.finditer(r"(?:href|action)=[\"']([^\"'>]+)[\"']",
                                     html, re.I):
                    link = m.group(1).strip()
                    if (not link or link.startswith(("#", "mailto:",
                                                     "javascript:"))):
                        continue
                    absu = urllib.parse.urljoin(base + "/", link)
                    pu = urllib.parse.urlsplit(absu)
                    if pu.netloc and pu.netloc != netloc:
                        continue
                    if (absu not in pages
                            and not absu.lower().endswith(
                                (".png", ".jpg", ".jpeg", ".gif", ".css",
                                 ".js", ".ico", ".svg"))):
                        pages.append(absu)
                    if len(pages) >= 7:
                        break
            except Exception:  # noqa: BLE001
                pass
            fired_lfi = fired_ssrf = fired_sqli = fired_forms = 0
            for page in pages:
                if time.time() > t_end:
                    break
                if page == base:
                    page_html = html
                else:
                    try:
                        st2, _h2, body2 = self.executor._http_raw(page, 5)
                    except Exception:  # noqa: BLE001
                        continue
                    if st2 == 0 or not body2:
                        continue
                    page_html = body2
                try:
                    qs = urllib.parse.urlsplit(page).query
                    keys = list(dict.fromkeys(
                        k.lower() for k, _ in
                        urllib.parse.parse_qsl(qs, keep_blank_values=True)))
                except ValueError:
                    keys = []
                # 类优先级：ssrf > lfi > sqli（每页至多触发一类一发）
                ssrf_k = next((k for k in keys if k in self._SSRF_PARAMS), "")
                lfi_k = next((k for k in keys if k in self._LFI_PARAMS), "")
                sqli_k = next((k for k in keys if k in self._SQTI_PARAMS), "")
                if ssrf_k and fired_ssrf < 1:
                    fired_ssrf += 1
                    try:
                        out = self.executor.ssrf_meta(page, param=ssrf_k,
                                                      timeout=6)
                    except Exception:  # noqa: BLE001
                        out = ""
                    if out and "no metadata hit" not in out:
                        parts.append(f"## ssrf_meta (auto-run, ?{ssrf_k}=)\n"
                                     + _clip(out, 600))
                        ran.append(f"ssrf_meta:{ssrf_k}")
                elif lfi_k and fired_lfi < 2:
                    fired_lfi += 1
                    try:
                        out = self.executor.lfi_probe(page, param=lfi_k,
                                                      timeout=6)
                    except Exception:  # noqa: BLE001
                        out = ""
                    if out and "no hit" not in out:
                        parts.append(f"## lfi_probe (auto-run, ?{lfi_k}=)\n"
                                     + _clip(out, 600))
                        ran.append(f"lfi_probe:{lfi_k}")
                elif sqli_k and fired_sqli < 1:
                    fired_sqli += 1
                    try:
                        out = self.executor.sqli_probe(page, param=sqli_k,
                                                       timeout=6)
                    except Exception:  # noqa: BLE001
                        out = ""
                    if out and "no injection shape" not in out:
                        parts.append(f"## sqli_probe (auto-run, ?{sqli_k}=)\n"
                                     + _clip(out, 600))
                        ran.append(f"sqli_probe:{sqli_k}")
                # 含表单的页面 -> web_forms（封顶 2 页）
                if (re.search(r"<form[\s>]", page_html, re.I)
                        and fired_forms < 2):
                    fired_forms += 1
                    try:
                        out = self.executor.web_forms(page, timeout=8)
                    except Exception:  # noqa: BLE001
                        out = ""
                    if out and "no <form>" not in out:
                        parts.append(f"## web_forms (auto-run, {page})\n"
                                     + _clip(out, 700))
                        ran.append("web_forms")
        return ran

    def _notes_text(self, code: str) -> str:
        """读取 solver 留下的跨尝试笔记（截断防 prompt 爆炸）。

        专家 review（二轮）小项 a：根目录与子目录统一按 mtime 取最新——
        原先"先读根目录、落空才 rglob"，根目录有旧版 + cd 后子目录有新版
        时会返回旧版。`**/` 可匹配零层目录，单次 rglob 即覆盖根目录。"""
        import glob as _glob
        fname = f"notes_{code}.md"
        try:
            cands = [c for c in _glob.glob(
                os.path.join(self.executor.workdir, "**", fname),
                recursive=True) if os.path.isfile(c)]
            if cands:
                newest = max(cands, key=os.path.getmtime)
                with open(newest, encoding="utf-8") as fh:
                    return fh.read()[:3000]
        except OSError:
            pass
        return ""

    def _archive_skill(self, code: str, outcome: dict) -> None:
        """解出的题蒸馏成 digest 供后续题借鉴（经验归档移植）。

        只保留 notes_<code>.md 里 FACTS/ASSETS/TRIED/FLAG 小节，40 行封顶，
        新->旧、总量上限 8——知识是方法论不是答案：后续题借鉴的是
        "这类题怎么打出来的"，不是这道题的 flag。
        """
        notes = self._notes.get(code) or ""
        if not notes:
            return
        keep: list = []
        section = ""
        for line in notes.splitlines():
            s = line.strip()
            if s.startswith("#"):
                section = s
                continue
            if not s:
                continue
            if any(k in section.upper()
                   for k in ("FACT", "ASSET", "TRIED", "FLAG")):
                keep.append(line)
        if not keep:
            return
        digest = "\n".join(keep[:40])
        with self._lock:
            self._skills.insert(
                0, {"code": code, "digest": digest,
                    "flags": list(outcome.get("flags") or [])})
            del self._skills[8:]
        self.log_event("skill_archived", code=code,
                       lines=len(keep[:40]),
                       flags=len(outcome.get("flags") or []))

    def _solve_challenge(self, ch, remaining_count: int = 1) -> dict:
        code = ch.unique_code
        self._active_code = code
        self._active_chs[code] = ch
        # 专家 review（二轮）#1：入口快照"还差几面"，供本趟的 partial 接力提示
        # 用（_partial_note 要告诉 solver 这趟还差几面）。
        # status 判定不用它——见 _landed_total：_live_flags 是跨趟并集，
        # 跟"趟初剩余"比会把上一趟的旗当本趟新收。
        need = ch.remaining_flags
        # 预算按"剩余题数"分摊（worker 弹出时传入真实 remaining）：
        # 首轮快扫用短预算（first_pass_min/max），后续轮次按常规上下限，
        # 且已落旗的 partial 题下限乘 partial_budget_mult。
        first_pass = (self._pass_n == 0)
        partial_in = self._has_landed_flags(code)
        # 四轮 review P2-1：扫尾趟里的零旗题走零旗重打档（短下限），
        # 别再用 20min 下限把趟次预算撑爆。
        zero_retry = (not first_pass) and (not partial_in)
        budget = self._per_challenge_budget(max(1, remaining_count),
                                            first_pass=first_pass,
                                            partial=partial_in,
                                            zero_retry=zero_retry,
                                            flag_count=int(getattr(ch, "flag_count", 0) or 0))
        deadline = self._challenge_deadline(budget)
        # 专家 review #2：给 recovery/驾驶舱预留一片预算——主 solver 若把
        # deadline 吃满，deadline - now <= 0 会让 recover_budget=0、整个
        # recovery 被跳过。预留 ~20%（夹 45s~240s）：主 solver 用
        # solve_deadline，recovery 用满 deadline。
        recover_reserve = min(240.0, max(45.0, budget * 0.2))
        # 第八十三轮：deadline 被夹短时窗口同步缩——预留跟着缩（地板
        # 15s），否则 solve_deadline 为负、solver 一秒都拿不到。
        recover_reserve = min(recover_reserve,
                              max(15.0, (deadline - time.time()) * 0.5))
        solve_deadline = deadline - recover_reserve
        steps_cap = self._steps_cap_for(budget, first_pass)
        outcome = {"code": code, "flags": [], "status": "unknown",
                   "attempts": 0, "tools_used": {}, "fail_submits": 0,
                   "hint_used": False,
                   # 第八十三轮审计·自报诊断再加两格：recon 耗时 /
                   # 自动探针名单 / 停机原因（stdout + summary 聚合）。
                   "recon_ms": 0, "auto_ran": [], "stopped_early": False,
                   "stop_reason": ""}

        # start container (idempotent; 官方须知：503/超时可重试直到成功——第 3 条)
        addrs: list = []
        started = False
        for attempt in range(8):
            try:
                res = self.client.start_challenge(code)
            except InvalidState as e:
                # 官方文档 §5.2：start 的 invalid_state = 活跃实例数达上限（3）。
                # 文案语言不可依赖（可能是中文），用探针判任务死活：
                # 任务死了才上抛；活着则先回收泄漏槽位再退避重试。
                if self._task_alive() is False:
                    raise
                with self._lock:
                    leaked_snapshot = sorted(
                        c for c in self._leaked if c not in self._in_flight)
                for leaked in leaked_snapshot:
                    if leaked != code:
                        self._close_with_retry(leaked, attempts=2)
                self.log_event("start_blocked_slots_full", code=code,
                               attempt=attempt + 1, error=str(e))
                time.sleep(min(30.0, 10.0 * (attempt + 1)))
                continue
            except (ResourceUnavailable, TransportError) as e:
                self.log_event("start_retry", code=code, attempt=attempt + 1,
                               error=str(e))
                time.sleep(min(30.0, 5.0 * (attempt + 1)))
                continue
            # start 成功 ≠ 容器就绪：pending 阶段地址为空（§5.1），
            # 轮询等到 available 拿到地址为止；拿不到就关掉重来
            addrs = self._wait_ready(code, list(res.container_addr or []))
            if addrs:
                started = True
                break
            self.log_event("start_no_addr", code=code, attempt=attempt + 1)
            self._close_with_retry(code, attempts=2)
            time.sleep(5)
        if not started:
            outcome["status"] = "start_failed"
            outcome["stop_reason"] = self._stop_reason_for(outcome)
            return outcome

        with self._lock:
            self._leaked.add(code)
            self._in_flight.add(code)
        self.log_event("challenge_started", code=code, addrs=addrs,
                       budget_s=round(budget))

        # 靶场连通性探针：start 成功后立刻探一次目标地址。把
        # "VPN 没通/容器没起来" 与 "模型不会打" 两类死因分开，
        # 并把结论注入 solver 的系统提示（模型能据此决定换端口/换协议）。
        probe_note = ""
        if addrs:
            # 挑 HTTP 地址再探：双容器/协议题的 addrs[0] 可能是非 HTTP 端口
            # （EchoDeck:1337）——http 探它只剩错误文本（#15 同族）。
            # 依次试，取第一个有真实 HTTP 应答的；全错就用第一个的结论。
            probe_addr = addrs[0]
            head = "(empty)"
            try:
                for cand in addrs:
                    probe_addr = cand
                    probe_url = cand if "://" in cand else f"http://{cand}"
                    probe = self.executor.http("GET", probe_url, timeout=10)
                    head = (probe or "").splitlines()[0] if probe else "(empty)"
                    # 第八十轮审计①：连上但不讲 HTTP 的协议服务——banner
                    # 就是一手情报，记 non-HTTP service；_range_broken 看
                    # 不到 PROBE FAILED，健康容器不再被误判「坏了」重启。
                    if "non-HTTP response" in head:
                        banner = head.split("non-HTTP response:", 1)[-1].strip()
                        head = f"non-HTTP service: {banner[:70]}"
                        break
                    if not head.startswith("HTTP error"):
                        break   # 真 HTTP 应答
                    # 连不上（refused/timeout）才记 PROBE FAILED——其余
                    # 地址可能还活着，继续试。
                    _low = head.lower()
                    if any(k in _low for k in ("refused", "timed out",
                                               "timeouterror", "urlopen error",
                                               "connection")):
                        head = ("PROBE FAILED: "
                                + head.split("HTTP error: ", 1)[-1][:60])
                probe_note = f"{probe_addr} -> {head[:80]}"
                self.log_event("target_probe", code=code, addr=probe_addr,
                               result=head[:120])
            except Exception as e:  # noqa: BLE001
                probe_note = f"{probe_addr} -> PROBE FAILED: {str(e)[:80]}"
                self.log_event("target_probe", code=code, addr=probe_addr,
                               error=str(e)[:120])

        # harness 预侦察：把 boring 的前几步跑掉，事实直接喂给模型
        # （传 code -> 落盘 recon_<code>.md，后续趟复用，见 _auto_recon）
        recon = self._auto_recon(addrs, code) if addrs else ""
        if recon:
            self.log_event("auto_recon", code=code, chars=len(recon))
        # 第八十三轮：recon 元数据进 outcome（recon_ms / auto_ran）。
        _rmeta = self._recon_meta.get(code) or {}
        outcome["recon_ms"] = int(_rmeta.get("recon_ms") or 0)
        outcome["auto_ran"] = list(_rmeta.get("auto_ran") or [])

        # hint 策略（官方文档 §5.3：hint 可能为空，为空时扣分比例为 0）：
        #   AGENT_USE_HINT=1  -> 解题前直接取（旧行为，扣分确定）；
        #   默认（自适应）    -> solver 卡壳（40% 步数预算无 flag）才取，
        #                       空 hint 零成本，难题多一条活路。
        def _fetch_hint():
            try:
                return self.client.get_hint(code)
            except BenchError as e:
                self.log_event("hint_fetch_failed", code=code, error=str(e))
                return None

        knowledge = load_knowledge(ch)
        # partial 专项：之前轮次已落旗、未集齐的题，先把"还差几面 + 别重做
        # 入口"写进 knowledge——首旗后的第二跳是这类题的主要得分点。
        if partial_in:
            prev_flags = list((self.results.get(code) or {}).get("flags") or [])
            knowledge += self._partial_note(prev_flags, need)
        # 跨尝试记忆：上一轮（或二轮重排前）的 notes 注回 knowledge
        prev_notes = self._notes.get(code) or ""
        if prev_notes:
            knowledge += (f"\n\n# Notes from a previous attempt on this challenge\n"
                          f"(the full file is notes_{code}.md in your workdir — "
                          f"read it with read_file first, build on it, and do "
                          f"NOT repeat the dead ends recorded there)\n"
                          + prev_notes)
        # flag 形态学习器 + 凭据保险库：跨题范围记忆注进 knowledge
        mem = self._memory_text(code)
        if mem:
            knowledge += "\n\n" + mem
        # 经验归档（移植）：已解题的蒸馏 digest 注入最近两条——
        # 后面的题站在前面的肩膀上
        with self._lock:
            skills = list(self._skills[:2])
        if skills:
            knowledge += "".join(
                "\n\n# Solved-skill digest: " + sk["code"] + "\n" + sk["digest"]
                for sk in skills)
            self.log_event("skill_injected", count=len(skills),
                           codes=[sk["code"] for sk in skills])

        if self.cfg.use_hint and not ch.is_completed:
            hint = _fetch_hint()
            if hint:
                knowledge += f"\n\n# Platform hint (score penalty applied)\n{hint}\n"
                outcome["hint_used"] = True
                self.log_event("hint_used", code=code)

        # solve 放工作线程 + 硬墙钟截止（watchdog，官方须知第 5 条兜底机制）：
        # 卡死的 LLM 调用/ shell 不得拖垮整个 run。超时即置 abandon 标志
        # （solver 在检查点退出）并击杀其活跃进程——防止残留进程攻击
        # close 后可能已重新分配给其他题目的 IP（第 2 条）。
        abandon = threading.Event()
        with self._lock:
            self._abandons[code] = abandon
        adaptive = not self.cfg.use_hint and self.cfg.adaptive_hint
        # 多轮扫尾轮换：pass>=2 且配了升级模型 -> 升级模型当主炮、温度 0.7
        # 换攻击多样性、use_hint 关闭时强制取 hint。run 74815 教训：
        # 两轮同策略零提交，轮换制造差异才有翻面机会。
        revisit = self._pass_n >= 2 and bool(self.cfg.escalate_model)
        model_override = self._main_model_override(ch)
        solver_temp = 0.2
        if revisit:
            model_override = self.cfg.escalate_model
            solver_temp = 0.7
            if not self.cfg.use_hint:
                hint = _fetch_hint()
                if hint:
                    knowledge += (f"\n\n# Platform hint (revisit pass "
                                  f"{self._pass_n}, score penalty applied)\n"
                                  f"{hint}\n")
                    outcome["hint_used"] = True
                    self.log_event("hint_used", code=code,
                                   pass_n=self._pass_n)
        solver = Solver(self.llm, self.executor, code, abandon_event=abandon,
                        hint_provider=_fetch_hint if adaptive else None,
                        temperature=solver_temp,
                        model_override=model_override,
                        hint_frac=self._hint_frac(ch),
                        stop_check=lambda: self._stop,
                        on_step=self._on_step,
                        no_info_exit_steps=self.cfg.no_info_exit_steps)
        result_box: dict = {}

        def _run_solver():
            try:
                result_box["report"] = solver.solve(
                    ch, addrs, knowledge, solve_deadline,
                    steps_cap, probe_note=probe_note,
                    pre_recon=recon)
            except Exception:  # noqa: BLE001
                result_box["error"] = traceback.format_exc()[-2000:]

        solver_thread = threading.Thread(target=_run_solver, daemon=True,
                                         name=f"solve-{code}")
        solver_thread.start()
        solver_thread.join(timeout=max(1.0, deadline + SOLVER_GRACE_S - time.time()))

        def _live(code_: str) -> list:
            """平台已裁决收下的旗（跨 watchdog 击杀 / 崩溃存活）。"""
            with self._lock:
                return list(self._live_flags.get(code_) or [])

        stalled_early = False
        if solver_thread.is_alive():
            abandon.set()
            try:
                self.executor.kill_active(session=code)
            except Exception:  # noqa: BLE001
                pass
            self.log_event("solver_timeout_abandon", code=code,
                           budget_s=round(budget))
            outcome["status"] = "timeout"
            # 四轮 #3：超时分支同样读活旗——平台已经计分，
            # 不读就等于把已收的旗从 results 里抹掉。
            outcome["flags"] = _live(code)
        elif "error" in result_box:
            outcome["status"] = "solver_crash"
            self.log_event("solver_crash", code=code,
                           traceback=result_box["error"])
            outcome["flags"] = _live(code)
        else:
            report = result_box.get("report") or {}
            stalled_early = bool(report.get("stopped_early"))
            # 本轮 solve 收到的旗 ∪ 之前几趟已收的旗：results 是整题覆盖写，
            # 只写本轮会让扫尾轮把首轮的旗抹掉。
            with self._lock:
                merged0 = list(dict.fromkeys(
                    (report.get("flags_accepted") or []) + _live(code)))
            outcome["flags"] = merged0
            outcome["steps"] = report.get("steps")
            # 第八十二轮审计·自报诊断：工具调用计数 / 失败提交 / hint 使用
            # 全部进 results（stdout 每题摘要行 + summary 聚合都读这里）。
            outcome["tools_used"] = report.get("tools_used") or {}
            outcome["fail_submits"] = int(report.get("fail_submits") or 0)
            outcome["hint_used"] = bool(report.get("hint_used"))
            outcome["stopped_early"] = stalled_early
            with self._lock:
                self._auto_submits += int(report.get("auto_submits") or 0)
            # status 口径：本题已受理旗总数（跨趟并集）vs 总旗数。
            # flag_count=0（无记分牌的渗透题）一律不按旗判 solved。
            _total = int(getattr(ch, "flag_count", 0) or 0)
            outcome["status"] = ("solved" if _total
                                 and self._landed_total(code, ch) >= _total
                                 else "partial")
        with self._lock:
            self._abandons.pop(code, None)

        # 收走本轮笔记：存入 _notes（供二轮重排用），若有增量且即将
        # recovery，直接追加进 knowledge 让 solver2 带着记忆重启
        notes_now = self._notes_text(code)
        if notes_now:
            with self._lock:
                self._notes[code] = notes_now
            # 阴招·凭据保险库：本题 notes 里的凭据形状行入库，供后续题复用
            v = self._vault_from_notes(notes_now)
            if v:
                with self._lock:
                    self._vault[code] = v
            if notes_now != prev_notes:
                knowledge += ("\n\n# Notes written during the attempt that "
                              "just ended\n" + notes_now)

        # one recovery attempt if the range seems broken: stop -> start
        # （官方须知第 1 条：agent 可能把靶场打挂——dos/误删 flag 文件——
        #   stop→start 重启全新靶场环境即可恢复；启停均幂等、可重试）
        # partial 专项：主 solve 已收部分旗但未集齐 → 把进度写进 knowledge
        # （recovery / 驾驶舱路线共用），并把 recovery 预算至少拉到
        # partial_recovery_extra（分钟）——原来的 20% 预留对 partial 只有
        # ~2 分钟，第二跳根本来不及打。
        if outcome["flags"]:
            # 还差几面 = 总旗数 - 已受理总数（同样是总口径；拿 need 减并集长度
            # 会把上一趟的旗当本趟新收减掉，永远算成 0）。
            _total_left = int(getattr(ch, "flag_count", 0) or 0)
            knowledge += self._partial_note(
                outcome["flags"],
                max(0, _total_left - self._landed_total(code, ch)))
        recover_budget = min(600.0, self.time_left(), max(0.0, deadline - time.time()))
        if outcome["flags"] and self.cfg.partial_recovery_extra > 0:
            extra = min(600.0, self.time_left(),
                        self.cfg.partial_recovery_extra * 60)
            recover_budget = max(recover_budget, extra)
        # not self._stop：收到平台 stop 信号后不再进 recovery/驾驶舱——
        # 收尾时间要留给 close 在飞容器 + 落盘，而不是再开一轮攻击。
        _recover_ok = (outcome["status"] != "solved" and recover_budget > 0
                       and self.time_left() > 120 and not self._stop)
        # 第七十九轮审计⑤：recover_budget < 120s 不 fanout 也不 solver2——
        # 两条路线各打一两分钟等于没打，白烧并发 token。
        if _recover_ok and recover_budget < MIN_RECOVERY_BUDGET_S:
            self.log_event("recovery_skipped_small_budget", code=code,
                           budget_s=round(recover_budget))
            _recover_ok = False
        if _recover_ok:
            if (stalled_early and not outcome["flags"]
                    and self.cfg.skip_recovery_on_stall):
                # 四轮 review P0-1：早停 + 零旗 = 模型自己承认没线索，不等于
                # 靶场坏了。这时把剩余 deadline（最多 10min）喂给驾驶舱是纯
                # 浪费——留给趟次预算里的其他题。
                self.log_event("recovery_skipped_on_stall", code=code,
                               reason="stopped_early with zero flags")
            else:
                # 四轮 review P0-1：靶场没坏就别清空立足点。原来只要
                # status != solved 就 close -> start，shell / 会话 / 已试凭据 /
                # cwd 里落下的文件全没了——刚拿到 shell 还没 dump 的题最亏。
                # 先判「靶场是不是真坏了」，坏了才换一台，没坏就原地接着打。
                addrs2, probe_note2 = addrs, probe_note
                if self._range_broken(code, outcome["status"], probe_note):
                    try:
                        self._close_with_retry(code)
                        time.sleep(3)
                        res = None
                        for i in range(3):
                            try:
                                res = self.client.start_challenge(code)
                                break
                            except (ResourceUnavailable, TransportError) as e:
                                self.log_event("restart_start_retry", code=code,
                                               attempt=i + 1, error=str(e))
                                time.sleep(min(20.0, 5.0 * (i + 1)))
                        if res is None:
                            self.log_event("restart_failed", code=code,
                                           error="start after restart kept failing")
                            addrs2 = None
                        else:
                            addrs2 = self._wait_ready(
                                code, list(res.container_addr or []))
                            if addrs2:
                                self.log_event("range_restarted", code=code,
                                               addrs=addrs2)
                                # 重启后靶场地址可能已变：重探一次并注入结论
                                try:
                                    pa = addrs2[0]
                                    pu = pa if "://" in pa else f"http://{pa}"
                                    p = self.executor.http("GET", pu, timeout=10)
                                    h = ((p or "").splitlines()[0]
                                         if p else "(empty)")
                                    probe_note2 = f"{pa} -> {h[:80]} (after restart)"
                                except Exception as e:  # noqa: BLE001
                                    probe_note2 = (
                                        f"{addrs2[0]} -> PROBE FAILED: "
                                        f"{str(e)[:80]} (after restart)")
                            else:
                                self.log_event("restart_failed", code=code,
                                               error="container never became ready")
                    except BenchError as e:
                        self.log_event("restart_failed", code=code, error=str(e))
                        addrs2 = None
                else:
                    self.log_event("range_kept", code=code,
                                   status=outcome["status"])
                if addrs2:
                    # recovery = auditor 第二生命：驾驶舱并行委派（≥2 路线）
                    # 或旧版单发升级模型——AGENT_COCKPIT_ROUTES 选路
                        routes_n = max(0, min(3, self.cfg.cockpit_routes))
                        if routes_n >= 2:
                            self._cockpit_fanout(ch, code, addrs2, knowledge,
                                                 notes_now, probe_note2,
                                                 outcome, recover_budget,
                                                 pre_recon=recon,
                                                 steps_cap=steps_cap)
                        else:
                            # recovery = auditor 第二生命：升级模型（AGENT_ESCALATE_MODEL，
                            # 配置则优先于回退链）+ 更高温度换攻击多样性 + auditor 种子
                            # 协议强制"挑一个 TRIED 之外的向量"（三视角/三通道借鉴）
                            solver2 = Solver(self.llm, self.executor, code,
                                             hint_provider=_fetch_hint if adaptive else None,
                                             temperature=0.7,
                                             model_override=self.cfg.escalate_model,
                                             hint_frac=self._hint_frac(ch),
                                             stop_check=lambda: self._stop,
                                             on_step=self._on_step,
                                             no_info_exit_steps=self.cfg.no_info_exit_steps)
                            deadline2 = time.time() + recover_budget
                            try:
                                report2 = solver2.solve(ch, addrs2, knowledge, deadline2,
                                                        max(20, steps_cap // 2),
                                                        probe_note=probe_note2,
                                                        pre_recon=recon,
                                                        seed_note=AUDITOR_NOTE)
                            except Exception:  # noqa: BLE001
                                # recovery 阶段 solver 崩溃（含不可恢复 LLM 错误）不拖垮整个 run
                                self.log_event("recovery_solver_crash", code=code,
                                               traceback=traceback.format_exc()[-2000:])
                                report2 = {"flags_accepted": []}
                            merged = list(dict.fromkeys(outcome["flags"] + report2["flags_accepted"]))
                            outcome["flags"] = merged
                            # 第八十二轮：recovery 的工具计数/失败提交并账
                            for k, v in (report2.get("tools_used") or {}).items():
                                outcome["tools_used"][k] = (
                                    outcome["tools_used"].get(k, 0)
                                    + int(v or 0))
                            outcome["fail_submits"] += int(
                                report2.get("fail_submits") or 0)
                            outcome["hint_used"] = (
                                outcome["hint_used"]
                                or bool(report2.get("hint_used")))
                            # 完成判定：已受理总数 vs 总旗数（与主流程一致）
                            _total2 = int(getattr(ch, "flag_count", 0) or 0)
                            if (_total2
                                    and self._landed_total(code, ch) >= _total2):
                                outcome["status"] = "solved"

        # 经验归档：解出即蒸馏三账本为可复用 digest
        # （"成功解题自动归档经验"移植；内存态，上限 8 条）
        if outcome["status"] == "solved":
            self._archive_skill(code, outcome)

        # close container, release the slot（幂等；重试直到成功——第 3 条）
        if self._close_with_retry(code):
            with self._lock:
                self._leaked.discard(code)
        else:
            # close 持续失败时用 challenges 列表对账真实容器状态，避免槽位泄漏（第 4 条）
            try:
                fresh = {c.unique_code: c for c in self.client.list_challenges()}
                st = getattr(fresh.get(code), "container_status", "?")
                self.log_event("close_gave_up", code=code, container_status=st)
            except BenchError:
                pass

        with self._lock:
            self._in_flight.discard(code)
        self._active_code = None
        outcome["stop_reason"] = self._stop_reason_for(outcome)
        return outcome

    # ------------------------------------------------------------ cockpit
    def _cockpit_fanout(self, ch, code: str, addrs: list, knowledge: str,
                        notes_text: str, probe_note: str, outcome: dict,
                        budget_s: float, pre_recon: str = "",
                        steps_cap: int = 0) -> None:
        """驾驶舱委派（模式 A 移植 + 角色池选角）。

        前提（调用方已满足）：主 solver 打满本次预算没拿旗 / 靶场已重启
        并重探 / 预算有剩。路线并行打同一容器（共享 session cwd + 共享
        notes 账本）；路线不动容器、不吃 hint、不 close——lead（这里）
        统一 submit（report_flag 已接平台裁决）+ 判完成 + close。
        每路回报契约 JSON 进 outcome["routes"]（results.json 可见）。

        选角信号只读题面/探针/账本（notes_text）——knowledge 是样板
        playbook，人人共享，扫它会偏置所有题向同一批角色。
        """
        n = max(2, min(3, self.cfg.cockpit_routes))
        # 并行语义：墙钟 ≈ 单路预算（路线同时跑），不逐路累加。
        # 专家 review（三轮）：budget_s 是 recover_budget，而重启容器+探活已经
        # 吃掉一部分时间——不拿本题 deadline 的剩余墙钟封顶，路线会跑过本题
        # deadline 几十秒。
        _left = max(0.0, self.deadline_ts - CLEANUP_RESERVE_S - time.time())
        route_budget = max(30.0, min(budget_s, 420.0, _left))
        # 统一绝对截止：所有路线共用一个截止时刻，join 取剩余值——旧码每路
        # 都等满 route_budget+grace，n 路串行叠加，整体越过本题 deadline。
        route_deadline = min(time.time() + route_budget,
                             self.deadline_ts - CLEANUP_RESERVE_S)
        # 与同轮 recovery 的 solver2 路线同口径（复查修）：P2-1 把深挖趟的
        # 步数帽放大到 deep_steps_cap，而这里原先仍按 max_steps_per_challenge
        # 折半——默认 cockpit_routes>=2 走的正是这条默认 recovery 路径，
        # 吃不到放大。调用方传了 steps_cap 就用它。
        _cap = steps_cap or self.cfg.max_steps_per_challenge
        steps = max(20, _cap // 2)
        # 角色池指纹选角（planner 派专家）：题面/探针/账本信号决定
        # 上哪几位专家；无信号时与旧三路线默认兼容（inject-data + access-auth）
        specs = _select_roles(ch, addrs, probe_note, notes_text,
                              outcome.get("flags") or [], n)
        threads: list = []
        boxes: list = []
        for i, spec in enumerate(specs):
            box = {"report": None, "error": None, "timeout": False}
            boxes.append(box)
            # 路线差异化（抄细不照抄）：第一路 = 升级模型 + 0.7 温度，
            # 其余 = 主链模型 + 高温度；问题域互不重叠。
            # 第八十一轮审计：多旗题（flag_count>=3，最亏的一档）全路线
            # 升级模型；单旗题维持首路升级的原口径。
            _multi = int(getattr(ch, "flag_count", 0) or 0) >= 3
            model_ovr = (self.cfg.escalate_model
                         if (self.cfg.escalate_model and (i == 0 or _multi))
                         else "")
            temp = (0.7, 0.9, 0.9)[i]
            abandon = threading.Event()
            rno = i + 1
            # 第八十二轮审计：chain-deepen 路线的提示必须自带接力情报——
            # 已收旗 + 剩余旗数 + 别重做入口（_partial_note 同款）。多旗
            # 开局（一面没落）则给「同一表面重探」指令，别让它从首页重打。
            _seed = self._route_seed_for(rno, spec,
                                         list(outcome.get("flags") or []),
                                         int(getattr(ch, "flag_count", 0) or 0))

            def _run(box=box, spec=spec, model_ovr=model_ovr, temp=temp,
                     abandon=abandon, rno=rno, _seed=_seed):
                try:
                    solver = Solver(self.llm, self.executor, code,
                                    hint_provider=None,   # hint 预算归主线；路线用共享账本
                                    temperature=temp,
                                    model_override=model_ovr,
                                    stop_check=lambda: self._stop,
                                    on_step=self._on_step,
                                    no_info_exit_steps=self.cfg.no_info_exit_steps)
                    box["report"] = solver.solve(
                        ch, addrs, knowledge, route_deadline,
                        steps, probe_note=probe_note, pre_recon=pre_recon,
                        seed_note=_seed)
                except Exception:  # noqa: BLE001
                    box["error"] = traceback.format_exc()[-1200:]

            t = threading.Thread(target=_run, daemon=True,
                                 name=f"cockpit-{code}-r{rno}")
            threads.append((t, abandon, spec))
            t.start()

        self.log_event("cockpit_fanout", code=code, routes=n,
                       categories=[s["category"] for s in specs],
                       budget_s=round(route_budget))

        contracts: list = []
        for (t, abandon, spec), box in zip(threads, boxes):
            # 取到统一绝对截止的剩余值，而不是每路都等满一份完整预算
            t.join(timeout=max(1.0, route_deadline - time.time()
                               + SOLVER_GRACE_S))
            if t.is_alive():
                # per-route 看门狗：只 abandon 不 kill_active——共享 session
                # 会误杀兄弟路线的前台进程（主 solver 独享 session 时才杀）
                abandon.set()
                box["timeout"] = True
            report = box.get("report") or {}
            contracts.append({
                "category": spec["category"],
                "question": spec["question"],
                "summary": (f"{len(report.get('flags_accepted') or [])} flag(s) "
                            f"accepted, {report.get('steps', '?')} steps"
                            + (" (timeout)" if box["timeout"] else "")
                            + (f" | error: {box['error'][:120]}"
                               if box["error"] else "")),
                "artifactPaths": [f"notes_{code}.md"],
                "expectedOutput": "flag",
            })
        outcome["routes"] = contracts

        route_flags = [f for box in boxes
                       for f in (box.get("report") or {}).get("flags_accepted") or []]
        merged = list(dict.fromkeys(outcome["flags"] + route_flags))
        outcome["flags"] = merged
        # 第八十二轮：路线的工具计数/失败提交也并进本题诊断账
        # （第八十三轮修：outcome 可能是调用方给的简装 dict——
        #   setdefault/get 防御，test_cockpit 的最小 outcome 不再炸）
        for box in boxes:
            _r = box.get("report") or {}
            _tu = outcome.setdefault("tools_used", {})
            for k, v in (_r.get("tools_used") or {}).items():
                _tu[k] = _tu.get(k, 0) + int(v or 0)
            outcome["fail_submits"] = (outcome.get("fail_submits", 0)
                                       + int(_r.get("fail_submits") or 0))
            outcome["hint_used"] = (outcome.get("hint_used", False)
                                    or bool(_r.get("hint_used")))
        with self._lock:
            self._auto_submits += sum(
                int((box.get("report") or {}).get("auto_submits") or 0)
                for box in boxes)
        # 完成判定：已受理总数 vs 总旗数（与主流程/recovery 一致）
        _total3 = int(getattr(ch, "flag_count", 0) or 0)
        if _total3 and self._landed_total(code, ch) >= _total3:
            outcome["status"] = "solved"

    # ------------------------------------------------------------------ run
    def run(self) -> int:
        self._install_signal_handlers()
        os.makedirs(self.cfg.state_dir, exist_ok=True)
        os.makedirs(self.cfg.workdir, exist_ok=True)

        problems = self.cfg.validate()
        if problems:
            for p in problems:
                log.error("config: %s", p)
            return 2

        self.log_event("run_start", base_url=self.cfg.base_url,
                       models=self.cfg.models, total_minutes=self.cfg.total_minutes,
                       env_file=self.cfg.env_file or "-")

        # LLM 预检：平台跑分第一时间暴露网关/密钥/模型名/工具能力问题，
        # 避免"50 道题全部空转关闭"这种事后才能发现的失败。
        # 结论同时打 stdout（用户在沙箱外唯一能看的地方）。
        if self.cfg.llm_preflight:
            try:
                probe = self.llm.chat(
                    [{"role": "user", "content": "Reply with exactly: PONG"}])
                reply = str(probe.get("content", ""))[:40]
                self.log_event("llm_preflight", ok=True, reply=reply,
                              model=getattr(self.llm, "last_model", ""))
                print(f"[preflight] llm=OK reply={reply!r} "
                      f"model={getattr(self.llm, 'last_model', '?')}", flush=True)
            except LLMAuthError as e:
                # 缺陷 #9：fail-closed——密钥被拒不会越跑越好，
                # 别用 460 分钟把 50 道题全部空转关闭（auth 在 chat() 里
                # 零重试直接上抛，这里接住就是全链判死）。
                self.log_event("llm_preflight", ok=False, error=str(e)[:200])
                print(f"[preflight] llm=AUTH FAILED (fatal): {str(e)[:120]}",
                      flush=True)
                self._write_summary(
                    self._early_summary("preflight_auth_failed"))
                return 2
            except Exception as e:  # noqa: BLE001
                self.log_event("llm_preflight", ok=False, error=str(e)[:200])
                log.warning("LLM preflight FAILED: %s — check AGENT_API_BASE / "
                            "AGENT_API_KEY / AGENT_MODELS and network (VPN?)", e)
                print(f"[preflight] llm=FAILED: {str(e)[:120]}", flush=True)
                # 专家 review（二轮）小项 b：空模型链（AGENT_MODELS 漏配）在
                # chat() 里零候选直接上抛。与 auth 失败同样 fail-closed，
                # 别拿整场预算把全部题空转关闭。
                if not self.cfg.models:
                    self._write_summary(
                        self._early_summary("preflight_no_models"))
                    return 2
            # 工具调用能力检查：带 tools 请求，看 tool_calls 回不回得来。
            # 回不来 = 网关/模型不支持函数调用格式，text-to-tool 围栏兜底成为主力。
            try:
                resp = self.llm.chat(
                    [{"role": "user",
                      "content": "Call the shell tool with command `echo hi`."}],
                    tools=TOOL_SCHEMAS)
                can_tools = bool(resp.get("tool_calls"))
                self.log_event("llm_toolcall_check", ok=can_tools)
                print("[preflight] tool_calls=" + (
                    "yes" if can_tools else
                    "NO — falling back to text-fence execution"), flush=True)
            except Exception as e:  # noqa: BLE001
                self.log_event("llm_toolcall_check", ok=False, error=str(e)[:200])
                print(f"[preflight] toolcall_check=FAILED: {str(e)[:100]}",
                      flush=True)

        try:
            queue = self._build_queue()
        except TaskNotFound as e:
            log.error("task_not_found — check BENCHMARK_TOKEN: %s", e)
            self._write_summary(self._early_summary("task_not_found"))
            return 3
        except (BenchError, TransportError) as e:
            log.error("cannot list challenges: %s", e)
            self._write_summary(self._early_summary("bench_error"))
            return 3

        self.log_event("queue_built", count=len(queue),
                       codes=[c.unique_code for c in queue])
        if not queue:
            log.info("nothing to do (all completed or filtered out)")
            self._write_summary(self._early_summary("empty_queue"))
            return 0

        with self._lock:
            self._queue = list(queue)
            self._attempted = set()

        # 主跑 + 多轮扫尾：预算剩余且存在未解题就持续再攻。
        # run 74815 教训：旧逻辑封顶两轮，50 题 67min 打完、393min 闲置退场。
        # 每轮是一次策略轮换（见 _solve_challenge 的 revisit 分支）：
        # 升级模型主炮 + 强制 hint + 更高温度——同题不同火力不同攻面。
        passes = 0
        try:
            while True:
                self._run_pass()
                if not self._second_pass_available():
                    break
                if passes >= self.cfg.max_passes:
                    log.info("max_passes (%d) reached; stopping sweeps",
                             self.cfg.max_passes)
                    break
                passes += 1
                self._pass_n = passes
                self._prepare_second_pass()
                if not self._queue:
                    break
        finally:
            # 优雅退出（正常结束 / _stop 信号路径）：回收所有后台任务，
            # terminate -> kill -> wait，避免孤儿进程残留
            try:
                self.executor.shutdown_background()
            except Exception:  # noqa: BLE001
                pass

        # final summary
        solved = sum(1 for r in self.results.values() if r.get("status") == "solved")
        # 停机原因：run 75495 在 248/460min 收工且留两行无尾 start，
        # CSV 分辨不出"平台掐的"还是"自己退的"——stdout 留痕供下次对账
        stop_reason = self._stop_reason or (
            "budget_exhausted" if time.time() >= self.deadline_ts
            else "sweeps_done")
        self.log_event("run_end", solved=solved,
                       total=len(self.results),
                       elapsed_s=round(time.time() - self.start_ts),
                       stop_reason=stop_reason)
        self.save_results()
        # 汇总里带上 LLM 健康度：用户在沙箱外唯一能看到的输出，
        # no_tools_fallbacks≈calls 即"模型全程没拿到工具"的头号死因
        # 第八十二轮：工具调用计数按 tool 名聚合（跨题）——lfi_probe/
        # web_forms 到底有没有被用到，summary 一眼可见。
        _tool_totals: dict = {}
        for r in self.results.values():
            for k, v in (r.get("tools_used") or {}).items():
                _tool_totals[k] = _tool_totals.get(k, 0) + int(v or 0)
        # 第八十三轮审计·自报诊断聚合：每题停机原因分布 / 自动探针
        # 总发数 / recon 平均耗时——「新工具用没用、时间花在哪、
        # 收尾为什么空转」三问，沙箱日志拿不到也能答。
        _stop_reasons: dict = {}
        _auto_runs = 0
        _recon_ms_list: list = []
        for r in self.results.values():
            _sr = r.get("stop_reason") or ""
            if _sr:
                _stop_reasons[_sr] = _stop_reasons.get(_sr, 0) + 1
            _auto_runs += len(r.get("auto_ran") or [])
            if r.get("recon_ms"):
                _recon_ms_list.append(int(r["recon_ms"]))
        _recon_avg = (round(sum(_recon_ms_list) / len(_recon_ms_list))
                      if _recon_ms_list else 0)
        summary = {
            "solved": solved,
            "touched": len(self.results),
            "elapsed_min": round((time.time() - self.start_ts) / 60, 1),
            "stop_reason": stop_reason,
            "llm_calls": getattr(self.llm, "calls", 0),
            "llm_failures": getattr(self.llm, "failures", 0),
            "llm_no_tools_fallbacks": getattr(self.llm, "no_tools_fallbacks", 0),
            "llm_simple_tools_fallbacks": getattr(self.llm, "simple_tools_fallbacks", 0),
            "llm_truncated": getattr(self.llm, "truncated", 0),
            "llm_tokens_in": getattr(self.llm, "tokens_in", 0),
            "llm_tokens_out": getattr(self.llm, "tokens_out", 0),
            "llm_tokens_by_model": {m: {"in": v[0], "out": v[1]}
                                    for m, v in (getattr(self.llm,
                                                         "tokens_by_model",
                                                         None) or {}).items()},
            "hail_mary_submits": self._auto_submits,
            "tool_calls_by_tool": _tool_totals,
            "tool_calls_total": sum(_tool_totals.values()),
            "stop_reasons": _stop_reasons,
            "auto_probe_runs": _auto_runs,
            "recon_ms_avg": _recon_avg,
            "llm_model": getattr(self.llm, "last_model", ""),
            "results_file": self.results_path,
        }
        self._write_summary(summary)
        print(json.dumps(summary, ensure_ascii=False))
        return 0

    def _write_summary(self, summary: dict) -> None:
        """summary.json 落盘：run_report.py 报表页的数据源之一。
        尽力而为——写不进 state 目录不拖垮收尾。"""
        try:
            with open(os.path.join(self.cfg.state_dir, "summary.json"),
                      "w", encoding="utf-8") as fh:
                json.dump(summary, fh, ensure_ascii=False, indent=2)
        except OSError:
            pass

    def _early_summary(self, stop_reason: str) -> dict:
        """早退死因：终版 summary 之前也写 summary.json——平台没日志时，
        /work 里仍能看到为什么死（rc=0/2/3 都是秒退路径）。"""
        llm = getattr(self, "llm", None)

        def g(name, default=0):
            return getattr(llm, name, default) if llm is not None else default

        _tool_totals: dict = {}
        for r in self.results.values():
            for k, v in (r.get("tools_used") or {}).items():
                _tool_totals[k] = _tool_totals.get(k, 0) + int(v or 0)
        _stop_reasons: dict = {}
        _auto_runs = 0
        _recon_ms_list: list = []
        for r in self.results.values():
            _sr = r.get("stop_reason") or ""
            if _sr:
                _stop_reasons[_sr] = _stop_reasons.get(_sr, 0) + 1
            _auto_runs += len(r.get("auto_ran") or [])
            if r.get("recon_ms"):
                _recon_ms_list.append(int(r["recon_ms"]))

        return {
            "solved": 0,
            "touched": len(self.results),
            "elapsed_min": round((time.time() - self.start_ts) / 60, 1),
            "stop_reason": stop_reason,
            "llm_calls": g("calls"),
            "llm_failures": g("failures"),
            "llm_no_tools_fallbacks": g("no_tools_fallbacks"),
            "llm_simple_tools_fallbacks": g("simple_tools_fallbacks"),
            "llm_truncated": g("truncated"),
            "llm_tokens_in": g("tokens_in"),
            "llm_tokens_out": g("tokens_out"),
            "llm_tokens_by_model": {},
            "hail_mary_submits": self._auto_submits,
            "tool_calls_by_tool": _tool_totals,
            "tool_calls_total": sum(_tool_totals.values()),
            "stop_reasons": _stop_reasons,
            "auto_probe_runs": _auto_runs,
            "recon_ms_avg": (round(sum(_recon_ms_list) / len(_recon_ms_list))
                             if _recon_ms_list else 0),
            "llm_model": g("last_model", ""),
            "results_file": self.results_path,
        }

    # ------------------------------------------------------------ worker pool
    def _run_pass(self) -> None:
        """跑一轮：parallel 个 worker 并发消费队列（平台活跃容器上限 3）。

        50 题 / 8h 的赛制下串行平均每题不足 10 分钟；并行是吞吐的第一杠杆。
        各 worker 的 solver/executor session/预算/弃疗全部按题隔离。
        """
        n = max(1, self.cfg.parallel)
        workers = [threading.Thread(target=self._worker, daemon=True,
                                     name=f"worker-{i}") for i in range(n)]
        for w in workers:
            w.start()
        for w in workers:
            w.join()

    def _worker(self) -> None:
        while not self._stop and self.time_left() > 0:
            try:
                _idle = False
                with self._lock:
                    if not self._queue:
                        return
                    if self._sprint_active():
                        # 第八十二轮审计·收尾专项：最后 sprint_min 分钟只排
                        # partial 题（离收齐最近 = 每补一面旗都是纯收益），
                        # 零旗题不再分预算。队列里没有 partial 就干等到时间
                        # 耗尽——不把预算喂给大概率零产出的题。
                        _parts = [c for c in self._queue
                                  if self._has_landed_flags(c.unique_code)]
                        if _parts:
                            _parts.sort(key=self._sprint_key)
                            ch = _parts[0]
                            self._queue.remove(ch)
                            self.log_event("sprint_pick",
                                           code=ch.unique_code,
                                           queue_left=len(self._queue))
                        else:
                            if not self._sprint_built:
                                # 第八十三轮审计：partial 可能已被本趟
                                # 弹出队列（打过了），此时队列里没有
                                # partial，worker 会空转到时间耗尽。从
                                # results 重建：落了旗的题重新入队并清
                                # _attempted（收尾窗口再给一轮火力）。
                                self._sprint_built = True
                                _have = {c.unique_code for c in self._queue}
                                _added = 0
                                for _ch2 in self._sprint_partials():
                                    if _ch2.unique_code not in _have:
                                        self._queue.append(_ch2)
                                        self._attempted.discard(
                                            _ch2.unique_code)
                                        _added += 1
                                if _added:
                                    self.log_event("sprint_queue_rebuilt",
                                                   added=_added)
                                    continue
                            # 第八十三轮修（test_full_run 饿死）：sprint
                            # 从 t=0 就激活的短程跑（10min 档）里，零旗题
                            # 还没碰过就干等 = 必零产。整段预算还在（>2min）
                            # 就照打队列——有打有不吃亏；只剩零头才真干等
                            # （audit82 的 0.5s 档照旧 idle）。
                            _fresh = [c for c in self._queue
                                      if c.unique_code not in self._attempted]
                            if _fresh and self.time_left() > 120:
                                ch = _fresh[0]
                                self._queue.remove(ch)
                                self.log_event("sprint_fresh_pick",
                                               code=ch.unique_code,
                                               queue_left=len(self._queue))
                            else:
                                _idle = True
                    else:
                        ch = self._queue.pop(0)
                    if not _idle:
                        if ch.unique_code in self._attempted:
                            continue
                        # 同题尝试硬上限（容器纪律）：封顶即让位，
                        # 预算留给还没碰过的题；事件只记一次。
                        # 零旗题用更低的 max_attempts_zero（partial 保持全额）。
                        _cap = self._attempt_cap(ch.unique_code)
                        if (self._attempts.get(ch.unique_code, 0)
                                >= _cap):
                            if ch.unique_code not in self._capped:
                                self._capped.add(ch.unique_code)
                                self.log_event(
                                    "challenge_capped", code=ch.unique_code,
                                    attempts=self._attempts.get(
                                        ch.unique_code, 0),
                                    cap=_cap)
                            continue
                        self._attempted.add(ch.unique_code)
                        remaining = len(self._queue) + 1
                        _partial_now = self._has_landed_flags(ch.unique_code)
                        # 第八十二轮审计：第一趟扫尾的 easy/medium 未解题走
                        # 常规档（20min 下限），不落零旗重打档——中等成功率
                        # 最低（3/12）疑似被纯分数排序饿死，这趟验证它。
                        _em_round = (self._pass_n == 1
                                     and not _partial_now
                                     and (ch.difficulty or "").lower()
                                     in ("easy", "medium"))
                        _budget_log = self._per_challenge_budget(
                            remaining, first_pass=(self._pass_n == 0),
                            partial=_partial_now,
                            zero_retry=(self._pass_n != 0
                                        and not _partial_now
                                        and not _em_round),
                            flag_count=int(getattr(ch, "flag_count", 0) or 0))
                if _idle:
                    # 收尾无 partial 可打：等时间耗尽，别空转烧 CPU
                    time.sleep(10)
                    continue
                log.info("solving %s (score=%d flags=%d/%d) budget=%.0fmin%s",
                         ch.unique_code, ch.total_score,
                         ch.correct_flag_count, ch.flag_count,
                         _budget_log / 60,
                         " [partial]" if _partial_now else "")
                _t0 = time.time()
                try:
                    outcome = self._solve_challenge(ch, remaining_count=remaining)
                except TaskNotFound:
                    log.error("task_not_found mid-run; workers stopping")
                    self._stop = True
                    self._stop_reason = "task_not_found"
                    return
                except InvalidState as e:
                    # 不依赖文案判任务死活（可能是中文）：list 探针说了算。
                    # 任务死了才停；活着（槽位满等）退避重入队，
                    # 重入队需次数上限，防止槽位永久满时无限循环。
                    if self._task_alive() is False:
                        log.error("task ended (invalid_state): %s", e)
                        self._stop = True
                        self._stop_reason = "task ended (invalid_state)"
                        return
                    with self._lock:
                        n = self._requeue_count.get(ch.unique_code, 0) + 1
                        self._requeue_count[ch.unique_code] = n
                    if n >= 3:
                        log.warning("challenge %s keeps hitting invalid_state; moving on",
                                    ch.unique_code)
                        with self._lock:
                            self.results[ch.unique_code] = {
                                "code": ch.unique_code, "status": "error",
                                "error": str(e)}
                        self.save_results()
                        continue
                    self.log_event("invalid_state_requeue", code=ch.unique_code,
                                   requeue_n=n, error=str(e))
                    # 重入队等待槽位释放：必须从 attempted 移除，
                    # 否则下次弹出时被去重逻辑永久跳过，重试形同虚设
                    with self._lock:
                        self._attempted.discard(ch.unique_code)
                        self._queue.append(ch)
                    time.sleep(15)
                    continue
                except (BenchError, TransportError) as e:
                    log.error("challenge %s failed: %s", ch.unique_code, e)
                    outcome = {"code": ch.unique_code, "status": "error",
                               "error": str(e)}
                finally:
                    # 专家 review（三轮）：按题清掉 http cookie 罐 + 保活 TCP
                    # socket。平台 IP 只在 start/close 之间有效、可能被下一题
                    # 复用——不清则上一题登录态串到新题，长跑还会积累指向已
                    # 关闭容器的 socket。放 finally 是因为上面有三条出口
                    # （正常返回 / 重入队 continue / 平台报错）。
                    try:
                        self.executor.close_session(ch.unique_code)
                    except Exception:  # noqa: BLE001
                        pass

                with self._lock:
                    prev = self.results.get(ch.unique_code)
                    if self._outcome_is_thinner(outcome, prev):
                        # 别用证据更少的一轮覆盖已解出的一轮（见上）。
                        outcome = dict(prev)
                    self.results[ch.unique_code] = outcome
                    # 容器纪律记账：尝试次数 + 累计墙钟（失速看门狗）
                    self._attempts[ch.unique_code] = (
                        self._attempts.get(ch.unique_code, 0) + 1)
                    self._spent[ch.unique_code] = (
                        self._spent.get(ch.unique_code, 0.0)
                        + (time.time() - _t0))
                    stall_line = (self.cfg.stall_fraction
                                  * self.cfg.total_minutes * 60)
                    if (self._spent[ch.unique_code] >= stall_line
                            and ch.unique_code not in self._stalled):
                        self._stalled.add(ch.unique_code)
                        self.log_event(
                            "challenge_stalled", code=ch.unique_code,
                            spent_min=round(
                                self._spent[ch.unique_code] / 60, 1),
                            threshold_min=round(stall_line / 60, 1))
                self.save_results()
                # 每题一行动摘要（stdout）：沙箱日志看不见时，
                # 用户也能在平台运行输出里追踪战况。
                # 第八十二轮审计·自报诊断：attempts / tools_used /
                # fail_submits / hint_used 全上——拿不到 events.jsonl 也能
                # 从平台 stdout 看到 lfi_probe/web_forms 到底用没用、
                # 失败提交还多不多，不再盲猜。
                _tu = outcome.get("tools_used") or {}
                _tu_s = (",".join(f"{k}:{v}" for k, v in
                                  sorted(_tu.items(), key=lambda kv: -kv[1])[:6])
                         or "-")
                print(f"[{ch.unique_code}] status={outcome.get('status')} "
                      f"flags={len(outcome.get('flags') or [])}/{ch.flag_count} "
                      f"steps={outcome.get('steps', '?')} "
                      f"attempts={self._attempts.get(ch.unique_code, 0)} "
                      f"tools_used={_tu_s} "
                      f"fail_submits={outcome.get('fail_submits', 0)} "
                      f"hint_used={outcome.get('hint_used', False)} "
                      f"stop_reason={outcome.get('stop_reason') or '-'} "
                      f"recon_ms={outcome.get('recon_ms', 0)} "
                      f"auto_ran={','.join(outcome.get('auto_ran') or []) or '-'}",
                      flush=True)

                # reconcile: drop queue entries that are completed now
                try:
                    fresh = {c.unique_code: c for c in self.client.list_challenges()}
                    with self._lock:
                        self._queue = [c for c in self._queue
                                       if not (c.unique_code in fresh
                                               and fresh[c.unique_code].is_completed)]
                except InvalidState:
                    log.error("task ended during reconcile (invalid_state)")
                    self._stop = True
                    self._stop_reason = "task ended during reconcile"
                    return
                except BenchError as e:
                    log.warning("reconcile failed: %s", e)
            except Exception:  # noqa: BLE001  worker 兜底：单 worker 崩溃不拖垮整轮
                log.error("worker crashed:\n%s", traceback.format_exc()[-1500:])

    # ------------------------------------------------------------ second pass
    def _eligible_for_requeue(self, ch) -> bool:
        if ch.is_completed:
            return False
        if ch.unique_code in self.cfg.skip_codes:
            return False
        if self.cfg.only_codes and ch.unique_code not in self.cfg.only_codes:
            return False
        # 同题尝试硬上限：封顶的题不再进扫尾队列（事件只记一次——
        # pop 处与可用性探针两处都会经过这里）；零旗题上限更低。
        _cap = self._attempt_cap(ch.unique_code)
        if (self._attempts.get(ch.unique_code, 0) >= _cap):
            if ch.unique_code not in self._capped:
                self._capped.add(ch.unique_code)
                self.log_event(
                    "challenge_capped", code=ch.unique_code,
                    attempts=self._attempts.get(ch.unique_code, 0),
                    cap=_cap)
            return False
        return True

    def _second_pass_available(self) -> bool:
        if self._stop:
            return False
        if self.time_left() < self.cfg.second_pass_min * 60:
            # 第八十三轮审计：收尾窗口活跃且还有可再打的 partial 时，
            # 不因 <20min 直接退——否则某趟结束剩 10~19min 时既不进
            # 新一趟也不进 sprint，最后这段预算白白扔掉。
            return bool(self._sprint_active() and self._sprint_partials())
        # run 75495 疑点之一：单次探针抖动（TransportError）直接判 False，
        # 整个扫尾循环当场收工——248min 剩 212min 预算就白扔。重试 3 次，
        # 全败才认（任务真死时三次都会败，语义不变）。
        fresh = None
        for probe_n in range(3):
            try:
                fresh = self.client.list_challenges()
                break
            except BenchError as e:
                log.warning("second-pass probe failed (%d/3): %s",
                            probe_n + 1, e)
                time.sleep(5)
        if fresh is None:
            return False
        return any(self._eligible_for_requeue(c) for c in fresh)

    def _prepare_second_pass(self) -> None:
        """剩余预算充裕：未解/部分解的题按分数降序重新入队再攻一轮。
        已接触过的题优先（首轮已建立靶场认知，二轮边际成本更低）。"""
        try:
            fresh = self.client.list_challenges()
        except BenchError as e:
            log.warning("second pass: list failed: %s", e)
            return
        requeue = [c for c in fresh if self._eligible_for_requeue(c)]
        stall_line = self.cfg.stall_fraction * self.cfg.total_minutes * 60
        # 第八十二轮审计：第一趟扫尾（pass_n==1）加一层 easy/medium 专轮——
        # 纯分数排序把深挖时间全喂了 hard，而中等成功率最低（3/12），疑似
        # 被饿死。这趟让未解的 easy/medium 排在 hard 之前（worker 侧配套
        # 给它们常规 20min 档预算），验证「饿死」假设。
        _first_sweep = (self._pass_n == 1)

        def _requeue_key(c):
            _solved = ((self.results.get(c.unique_code) or {})
                       .get("status") == "solved")
            _em = (1 if (_first_sweep and not _solved
                         and (c.difficulty or "").lower()
                         not in ("easy", "medium"))
                   else 0)
            return (
                # 失速看门狗（移植）：吃掉预算份额的题排最后——
                # 不杀，预算有剩仍会打到；只是不再优先
                1 if self._spent.get(c.unique_code, 0.0) >= stall_line else 0,
                # run 81271 复盘：partial（已落旗未集齐）排最前——离收齐最近，
                # 每补一面旗都是确定收益；零旗题排后
                0 if self._has_landed_flags(c.unique_code) else 1,
                # 第一趟扫尾：未解 easy/medium 排在 hard 前（同层内分数降序）
                _em,
                -c.total_score, c.unique_code)

        requeue.sort(key=_requeue_key)
        with self._lock:
            self._queue = requeue
            self._attempted.clear()
            self._requeue_count.clear()
        self.log_event("second_pass_started", count=len(requeue),
                       pass_n=self._pass_n,
                       codes=[c.unique_code for c in requeue],
                       time_left_min=round(self.time_left() / 60, 1))
