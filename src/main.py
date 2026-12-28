"""Entry point: `python3 main.py` — auto-starts the solving run.

Environment (all optional except the first two):
  BENCHMARK_BASE_URL   platform API base, e.g. https://tsecbench.zc.tencent.com
  BENCHMARK_TOKEN      task token (UUID)
  AGENT_API_KEY        OpenAI-compatible key
  AGENT_MODELS         comma-separated fallback chain (required; see .env.example)
  AGENT_TOTAL_MINUTES  wall-clock budget (default 350)
  AGENT_PARALLEL       active challenges (default 1, platform cap 3)
  AGENT_ONLY_CODES     restrict to these challenge codes
  AGENT_SKIP_CODES     skip these challenge codes
  AGENT_USE_HINT       1 to consult hints (costs score)
  AGENT_SMOKE          1 = list challenges and exit (connectivity check)
  AGENT_DRY_RUN        1 = solve but never submit
  VPN_CONFIG_PATH      path to the range .ovpn (used by entrypoint.sh)
"""
from __future__ import annotations

import logging
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from config import Config, _load_env_file  # noqa: E402


def setup_logging(state_dir: str):
    os.makedirs(state_dir, exist_ok=True)
    fmt = "%(asctime)s %(levelname)-7s %(name)s | %(message)s"
    logging.basicConfig(level=logging.INFO, format=fmt,
                        handlers=[
                            logging.StreamHandler(sys.stdout),
                            logging.FileHandler(os.path.join(state_dir, "driver.log"),
                                                encoding="utf-8"),
                        ])


def main() -> int:
    # 日志先于配置：from_env 会加载 .env 并记录来源，这些信息要能被看到。
    # 但日志目录本身也受 .env 的 AGENT_STATE_DIR 影响（专家 review 三轮）——
    # 先跑一遍 _load_env_file()（幂等：已存在的环境变量优先）把该键取出来再建
    # logger；from_env 随后重跑同一次加载并照常记录来源，两不耽误。
    _load_env_file()
    setup_logging(os.environ.get("AGENT_STATE_DIR", "").strip() or "/work/.state")
    cfg = Config.from_env()
    log = logging.getLogger("main")

    log.info("qingqiuzi starting | base=%s models=%s budget=%dmin env_file=%s",
             cfg.base_url or "(unset)", cfg.models, cfg.total_minutes,
             cfg.env_file or "-")

    if cfg.smoke:
        from bench_client import TSecClient
        try:
            client = TSecClient(cfg.base_url, cfg.token)
            challenges = client.list_challenges()
            print(f"OK: {len(challenges)} challenges visible")
            for ch in challenges:
                print(f"  {ch.unique_code:32s} done={ch.correct_flag_count}/{ch.flag_count} "
                      f"score={ch.total_score} status={ch.container_status}")
            return 0
        except Exception as e:  # noqa: BLE001
            print(f"SMOKE FAIL: {e}")
            return 1

    if cfg.dry_run:
        log.warning("DRY RUN: flags will not be submitted")

    from driver import Driver
    return Driver(cfg).run()


if __name__ == "__main__":
    sys.exit(main())
