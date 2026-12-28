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
    # --- TSecBench platform ---
    base_url: str = ""
    token: str = ""
    # --- LLM (OpenAI-compatible, e.g. DashScope compatible-mode for Qwen) ---
    api_base: str = "https://dashscope.aliyuncs.com/compatible-mode/v1"
    api_key: str = ""
    models: list = field(default_factory=lambda: ["deepseek-v4.1-flash-1214"])
    llm_timeout: int = 180
    # --- Scheduling / budget ---
    total_minutes: int = 350          # wall-clock budget for the whole run
    parallel: int = 1                 # active challenges（平台上限 3，run 75495 实证）
    max_steps_per_challenge: int = 90
    per_challenge_min: int = 20       # minimum minutes granted to a challenge
    per_challenge_max: int = 90       # cap per challenge when there is slack
    second_pass_min: int = 20         # 剩余时间超过该值时启动二轮扫尾（未解题再攻一轮）
    max_passes: int = 12              # 多轮扫尾上限（run 74815 教训：67min 跑完 460min 预算早退）
    # --- HuntForge 容器纪律移植 ---
    max_attempts_per_challenge: int = 6   # 同题 solver 次数硬上限（主+recovery 合计）
    stall_fraction: float = 0.25          # 失速看门狗：单题吃掉总预算该比例 -> 降权（不杀）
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
    cockpit_routes: int = 2           # 驾驶舱并行路线数（HuntForge 模式 A 移植；
                                      # 0/1 = 旧版单发 recovery，≥2 = 委派 fan-out，上限 3）
    smoke: bool = False               # list challenges and exit
    dry_run: bool = False             # no submits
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
        if not models:
            models = ["deepseek-v4.1-flash-1214"]

        only = [c.strip() for c in _env("AGENT_ONLY_CODES").split(",") if c.strip()]
        skip = [c.strip() for c in _env("AGENT_SKIP_CODES").split(",") if c.strip()]

        return cls(
            env_file=env_file,
            base_url=_env("BENCHMARK_BASE_URL").rstrip("/"),
            token=_env("BENCHMARK_TOKEN"),
            api_base=_env("AGENT_API_BASE", "https://dashscope.aliyuncs.com/compatible-mode/v1"),
            api_key=_env("AGENT_API_KEY") or _env("DASHSCOPE_API_KEY"),
            models=models,
            llm_timeout=_env_int("AGENT_LLM_TIMEOUT", 180),
            total_minutes=_env_int("AGENT_TOTAL_MINUTES", 350),
            parallel=_env_int("AGENT_PARALLEL", 1),
            max_steps_per_challenge=_env_int("AGENT_MAX_STEPS", 90),
            per_challenge_min=_env_int("AGENT_PER_CHALLENGE_MIN", 20),
            per_challenge_max=_env_int("AGENT_PER_CHALLENGE_MAX", 90),
            second_pass_min=_env_int("AGENT_SECOND_PASS_MIN", 20),
            max_passes=_env_int("AGENT_MAX_PASSES", 12),
            max_attempts_per_challenge=_env_int("AGENT_MAX_ATTEMPTS", 6),
            stall_fraction=_env_float("AGENT_STALL_FRACTION", 0.25),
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
            problems.append("AGENT_API_KEY (or DASHSCOPE_API_KEY) is not set")
        if self.parallel > 4:
            problems.append("AGENT_PARALLEL above 4; clamping to 4")
            self.parallel = 4
        if self.parallel < 1:
            self.parallel = 1
        # 驾驶舱路线数软夹逼（不报 problem：0/1 是合法的旧版语义）
        self.cockpit_routes = max(0, min(3, self.cockpit_routes))
        return problems