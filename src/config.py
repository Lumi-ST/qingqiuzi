"""Configuration loaded from environment variables.

The image is credential-free by design: every secret arrives at runtime via
environment variables (local evaluation) or platform injection (hosted mode).

The platform also accepts a `.env` file (KEY=VALUE, one per line) as an
alternative to environment variables — `_load_env_file()` picks it up from
well-known locations before parsing. Real environment variables always win
over the file, so platform-injected BENCHMARK_* values are never overridden.
"""
from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field

log = logging.getLogger("config")


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def _env_int(name: str, default: int) -> int:
    raw = _env(name)
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    raw = _env(name)
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _load_env_file() -> str:
    """把 .env 文件的 KEY=VALUE 载入 os.environ（已存在的环境变量优先）。

    搜索顺序：$AGENT_ENV_FILE -> /work/.env -> 当前目录 .env -> /opt/agent/.env。
    返回被加载文件的描述串（空串 = 没找到）。
    """
    candidates: list = []
    explicit = os.environ.get("AGENT_ENV_FILE", "").strip()
    if explicit:
        candidates.append(explicit)
    candidates += ["/work/.env", os.path.join(os.getcwd(), ".env"),
                   "/opt/agent/.env"]
    seen: set = set()
    for path in candidates:
        try:
            rp = os.path.realpath(path)
        except OSError:
            continue
        if rp in seen:
            continue
        seen.add(rp)
        if not os.path.isfile(path):
            continue
        try:
            with open(path, encoding="utf-8") as fh:
                content = fh.read()
        except OSError:
            continue
        n = 0
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export "):
                line = line[len("export "):].strip()
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            key, value = key.strip(), value.strip()
            # 去掉成对包裹引号（不处理行内注释，避免误伤含 # 的值）
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            if key and key not in os.environ:   # 真实环境变量优先
                os.environ[key] = value
                n += 1
        return f"{path} (+{n} vars)"
    return ""


@dataclass
class Config:
    # --- platform ---
    base_url: str = ""
    token: str = ""
    # --- LLM (OpenAI-compatible endpoint) ---
    api_base: str = ""   # 无烤死默认：AGENT_API_BASE 必填（.env.example 有模板）
    api_key: str = ""
    models: list = field(default_factory=list)
    llm_timeout: int = 120   # 第八十轮审计③：180->120（单模型单次尝试的
                             # 超时上限；d-04 挂 4 分钟的教训。per-call 还有
                             # 本题剩余时间封顶，见 agent.Solver 主循环）
    # --- Scheduling / budget ---
    total_minutes: int = 350          # wall-clock budget for the whole run
    parallel: int = 1                 # active challenges（平台上限 3，run 75495 实证）
    max_steps_per_challenge: int = 90
    per_challenge_min: int = 20       # minimum minutes granted to a challenge
    per_challenge_max: int = 90       # cap per challenge when there is slack
    second_pass_min: int = 20         # 剩余时间超过该值时启动二轮扫尾（未解题再攻一轮）
    max_passes: int = 12              # 多轮扫尾上限（run 74815 教训：67min 跑完 460min 预算早退）
    # --- 容器纪律移植 ---
    max_attempts_per_challenge: int = 6   # 同题 solver 次数硬上限（主+recovery 合计）
    stall_fraction: float = 0.25          # 失速看门狗：单题吃掉总预算该比例 -> 降权（不杀）
    # --- 首轮快扫 / 早停 / partial 专项（run 81271 复盘）---
    # 50 题 × 20min 下限 ÷ 3 并发 = 5.5h 才扫完一遍，后 2.5h 零产出。
    # 首轮用短预算快扫全部题目，剩余时间按 partial 优先 + 高分优先做深挖。
    first_pass_min: int = 5               # 首轮快扫单题下限（分钟）
    first_pass_max: int = 10              # 首轮快扫单题上限（分钟）
    # 第八十一轮审计：多旗题（flag_count>=3）的首轮档——b-01/02/03 合计
    # 4200 分，5~10min 快扫连一面旗的链都挖不完。多旗题首趟就给深挖预算。
    first_pass_multi_min: int = 15        # 多旗题首轮快扫下限（分钟）
    first_pass_multi_max: int = 20        # 多旗题首轮快扫上限（分钟）
    max_attempts_zero: int = 3            # 零旗题尝试上限（与 max_attempts 取小）
    no_info_exit_steps: int = 24          # 连续无新 flag 线索步数 -> 提前结束本次 solve
    partial_recovery_extra: int = 5       # 已收部分旗的题：recovery 额外预算下限（分钟）
    partial_budget_mult: float = 1.5      # 已落旗题的后续轮次预算下限倍率
    # --- 四轮 review：零旗重打轮的下限 + 停滞早退不再无脑重启靶场 ---
    # per_challenge_min（20min）是「首攻深挖」的口径。扫尾趟里零旗题还按
    # 20min 算下限：37 题 × 20min ÷ 3 并发 ≈ 247min，而趟次只剩 35min —
    # 一半题连开都开不起来。零旗重打按 zero_retry_min 起步。
    zero_retry_min: int = 10
    deep_steps_cap: int = 150             # 深挖趟单题步数上限（按预算放大）
    # --- 第八十二轮审计：收尾专项 + 多旗题首攻重炮 ---
    # 收尾专项（sprint）：剩余预算的最后 N 分钟只排 partial 题（已落旗未
    # 集齐），零旗题不再分预算——每补一面旗都是纯收益。0 = 关闭。
    sprint_min: int = 15
    # 自动触发层总预算（秒）：recon 里 lfi_probe/web_forms/ssrf_meta/
    # sqli_probe 整段封顶——旧版最坏 3-4min，quick pass 被挤爆。
    auto_probe_budget_s: int = 40
    # 多旗题重炮：flag_count>=3 的题（b-01/02/03 = 4200 分最亏）从**首攻**
    # 第一步就用升级模型，不等 hard 才触发。与 escalate_on_hard 并列、互不
    # 覆盖（升级模型为空时两者都零后悔落回退链）。
    escalate_on_multi: bool = True
    # 靶场没坏（容器还在跑 / 探针没失败）时，零旗不再强制 close→start。
    # 原来只要 status != solved 就重启，把 shell / 会话 / 已试凭据全清空——
    # 刚拿到 shell 还没 dump 的题最亏。
    skip_recovery_on_stall: bool = True
    # --- 四轮 review：http 工具证书校验（靶场普遍自签）---
    # recon 用 curl -k 打得通，模型的 http 工具 CERTIFICATE_VERIFY_FAILED
    # 直接失败——同一台靶机两套结论。默认不校验（渗透场景证书本来就不该挡路）。
    http_verify: bool = False
    # --- Runtime paths ---
    workdir: str = "/work"
    state_dir: str = "/work/.state"
    vpn_config: str = ""              # path to .ovpn for the range VPN
    # --- Behavior flags ---
    only_codes: list = field(default_factory=list)   # restrict to these codes
    skip_codes: list = field(default_factory=list)
    use_hint: bool = False            # hints cost score; off by default
    adaptive_hint: bool = True        # 卡壳（40% 预算无 flag）时自动取 hint
    llm_preflight: bool = True        # 启动时一次 LLM 连通性预检
    escalate_model: str = ""          # recovery/二轮升级模型（优先于配置链）
    escalate_on_hard: bool = True     # 阴招·难题重炮：hard 题首攻即用升级模型
    cockpit_routes: int = 2           # 驾驶舱并行路线数（模式 A 移植；
                                      # 0/1 = 旧版单发 recovery，≥2 = 委派 fan-out，上限 3）
    smoke: bool = False               # list challenges and exit
    dry_run: bool = False             # no submits
    # --- 授权范围（专家 review：闸门要落在工具层）---
    # 空 = 不限。渗透版没设时会从靶机地址推出范围（见 scope.from_target）；
    # 平台版保持不限——五十题的并集当范围没有意义。
    scope_specs: list = field(default_factory=list)
    # --- Provenance (diagnostics) ---
    env_file: str = ""                # .env file that contributed config

    @classmethod
    def from_env(cls) -> "Config":
        # .env 兜底：平台可能以文件形式下发配置（环境变量仍优先）
        env_file = _load_env_file()
        if env_file:
            log.info("loaded .env config: %s", env_file)

        models_raw = _env("AGENT_MODELS") or _env("AGENT_MODEL")
        models = [m.strip() for m in models_raw.split(",") if m.strip()] if models_raw else []

        only = [c.strip() for c in _env("AGENT_ONLY_CODES").split(",") if c.strip()]
        skip = [c.strip() for c in _env("AGENT_SKIP_CODES").split(",") if c.strip()]

        return cls(
            env_file=env_file,
            base_url=_env("BENCHMARK_BASE_URL").rstrip("/"),
            token=_env("BENCHMARK_TOKEN"),
            api_base=_env("AGENT_API_BASE"),
            api_key=_env("AGENT_API_KEY"),
            models=models,
            llm_timeout=_env_int("AGENT_LLM_TIMEOUT", 120),
            total_minutes=_env_int("AGENT_TOTAL_MINUTES", 350),
            parallel=_env_int("AGENT_PARALLEL", 1),
            max_steps_per_challenge=_env_int("AGENT_MAX_STEPS", 90),
            per_challenge_min=_env_int("AGENT_PER_CHALLENGE_MIN", 20),
            per_challenge_max=_env_int("AGENT_PER_CHALLENGE_MAX", 90),
            second_pass_min=_env_int("AGENT_SECOND_PASS_MIN", 20),
            max_passes=_env_int("AGENT_MAX_PASSES", 12),
            max_attempts_per_challenge=_env_int("AGENT_MAX_ATTEMPTS", 6),
            stall_fraction=_env_float("AGENT_STALL_FRACTION", 0.25),
            first_pass_min=_env_int("AGENT_FIRST_PASS_MIN", 5),
            first_pass_max=_env_int("AGENT_FIRST_PASS_MAX", 10),
            first_pass_multi_min=_env_int("AGENT_FIRST_PASS_MULTI_MIN", 15),
            first_pass_multi_max=_env_int("AGENT_FIRST_PASS_MULTI_MAX", 20),
            max_attempts_zero=_env_int("AGENT_MAX_ATTEMPTS_ZERO", 3),
            no_info_exit_steps=_env_int("AGENT_NO_INFO_EXIT_STEPS", 24),
            partial_recovery_extra=_env_int("AGENT_PARTIAL_RECOVERY_EXTRA", 5),
            partial_budget_mult=_env_float("AGENT_PARTIAL_BUDGET_MULT", 1.5),
            zero_retry_min=_env_int("AGENT_ZERO_RETRY_MIN", 10),
            deep_steps_cap=_env_int("AGENT_DEEP_STEPS_CAP", 150),
            sprint_min=_env_int("AGENT_SPRINT_MIN", 15),
            auto_probe_budget_s=_env_int("AGENT_AUTO_PROBE_BUDGET_S", 40),
            escalate_on_multi=_env("AGENT_ESCALATE_ON_MULTI", "1").lower()
            not in ("0", "false", "no"),
            skip_recovery_on_stall=_env("AGENT_SKIP_RECOVERY_ON_STALL", "")
            .lower() not in ("0", "false", "no"),
            http_verify=_env("AGENT_HTTP_VERIFY", "").lower()
            in ("1", "true", "yes"),
            workdir=_env("AGENT_WORKDIR", "/work"),
            state_dir=_env("AGENT_STATE_DIR", "/work/.state"),
            vpn_config=_env("VPN_CONFIG_PATH"),
            only_codes=only,
            skip_codes=skip,
            use_hint=_env("AGENT_USE_HINT", "").lower() in ("1", "true", "yes"),
            adaptive_hint=_env("AGENT_ADAPTIVE_HINT", "1").lower()
            not in ("0", "false", "no"),
            llm_preflight=_env("AGENT_LLM_PREFLIGHT", "1").lower()
            not in ("0", "false", "no"),
            escalate_model=_env("AGENT_ESCALATE_MODEL", "").strip(),
            escalate_on_hard=_env("AGENT_ESCALATE_ON_HARD", "1").lower()
            not in ("0", "false", "no"),
            cockpit_routes=_env_int("AGENT_COCKPIT_ROUTES", 2),
            scope_specs=[s.strip() for s in
                         (_env("AGENT_SCOPE") or _env("PENTEST_SCOPE")).split(",")
                         if s.strip()],
            smoke=_env("AGENT_SMOKE", "").lower() in ("1", "true", "yes"),
            dry_run=_env("AGENT_DRY_RUN", "").lower() in ("1", "true", "yes"),
        )

    def validate(self) -> list:
        """Return a list of human-readable problems (empty == OK)."""
        problems = []
        if not self.base_url:
            problems.append("BENCHMARK_BASE_URL is not set")
        if not self.token:
            problems.append("BENCHMARK_TOKEN is not set")
        if not self.api_key:
            problems.append("AGENT_API_KEY is not set")
        # 专家 review #6：clamp 不是 problem——写进 problems 会让 driver
        # 看到非空 problems 直接 return 2（启动即死）。静默夹到平台上限 3
        # （run 75495 实证，见 parallel 字段注释）。
        if self.parallel > 3:
            self.parallel = 3
        if self.parallel < 1:
            self.parallel = 1
        # 驾驶舱路线数软夹逼（不报 problem：0/1 是合法的旧版语义）
        self.cockpit_routes = max(0, min(3, self.cockpit_routes))
        # 首轮快扫 / 早停 / partial 专项：同样静默夹逼（不致命）
        if self.first_pass_min < 1:
            self.first_pass_min = 1
        if self.first_pass_max < self.first_pass_min:
            self.first_pass_max = self.first_pass_min
        if self.first_pass_multi_min < 1:
            self.first_pass_multi_min = 1
        if self.first_pass_multi_max < self.first_pass_multi_min:
            self.first_pass_multi_max = self.first_pass_multi_min
        if self.max_attempts_zero < 1:
            self.max_attempts_zero = 1
        if self.no_info_exit_steps < 0:
            self.no_info_exit_steps = 0
        if self.partial_recovery_extra < 0:
            self.partial_recovery_extra = 0
        if self.partial_budget_mult < 1.0:
            self.partial_budget_mult = 1.0
        # 零旗重打下限不该高过深挖上限（否则 lo > hi 会拿到 hi 之前的怪值）
        if self.zero_retry_min < 1:
            self.zero_retry_min = 1
        if self.sprint_min < 0:
            self.sprint_min = 0
        if self.sprint_min > self.total_minutes:
            self.sprint_min = self.total_minutes
        if self.auto_probe_budget_s < 5:
            self.auto_probe_budget_s = 5
        if self.auto_probe_budget_s > 300:
            self.auto_probe_budget_s = 300
        if self.deep_steps_cap < self.max_steps_per_challenge:
            self.deep_steps_cap = self.max_steps_per_challenge
        # 专家 review（二轮）小项 b：AGENT_MODELS 漏配不进 problems——driver
        # 见到非空 problems 直接 return 2，会打挂注入假 llm 的测试（它们不读
        # models）。空链的判死落在 preflight（fail-closed，见 driver 预检段）。
        return problems
