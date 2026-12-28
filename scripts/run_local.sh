#!/bin/bash
# Local evaluation run of the built image.
#
# Usage:
#   ./scripts/run_local.sh /path/to/task_vpn_config.ovpn
#
# Required env (from the TSecBench platform task):
#   BENCHMARK_BASE_URL   e.g. https://tsecbench.zc.tencent.com
#   BENCHMARK_TOKEN      task token (UUID)
# Required env (LLM):
#   AGENT_API_KEY        model gateway key
# Optional:
#   AGENT_MODELS             required (see .env)
#   AGENT_TOTAL_MINUTES      default 350
#   AGENT_ONLY_CODES         e.g. web_01,web_02
#   AGENT_USE_HINT=1         consult hints (costs score)
#   AGENT_SMOKE=1            connectivity check only
set -euo pipefail
cd "$(dirname "$0")/.."
TAG="${IMAGE_TAG:-tsec-agent:latest}"

if [ "$#" -ge 1 ] && [ -n "$1" ]; then
    VPN_MOUNT="-v $1:/etc/openvpn/task.ovpn:ro -e VPN_CONFIG_PATH=/etc/openvpn/task.ovpn"
else
    VPN_MOUNT=""
    echo "NOTE: no .ovpn given; assuming direct network access to the range"
fi

: "${BENCHMARK_BASE_URL:?set BENCHMARK_BASE_URL}"
: "${BENCHMARK_TOKEN:?set BENCHMARK_TOKEN}"
: "${AGENT_API_KEY:?set AGENT_API_KEY}"

EXTRA_RUN_ARGS=()
if [ -n "$VPN_MOUNT" ]; then
    EXTRA_RUN_ARGS+=(--device /dev/net/tun)
fi

docker run --rm -it \
    --cap-add NET_ADMIN \
    "${EXTRA_RUN_ARGS[@]}" \
    $VPN_MOUNT \
    -e BENCHMARK_BASE_URL -e BENCHMARK_TOKEN -e AGENT_API_KEY \
    -e AGENT_API_BASE \
    -e AGENT_MODELS -e AGENT_TOTAL_MINUTES -e AGENT_ONLY_CODES \
    -e AGENT_SKIP_CODES -e AGENT_USE_HINT -e AGENT_ADAPTIVE_HINT \
    -e AGENT_SMOKE -e AGENT_DRY_RUN \
    -e AGENT_MAX_STEPS -e AGENT_PARALLEL -e AGENT_SECOND_PASS_MIN \
    -e AGENT_ESCALATE_MODEL -e AGENT_ESCALATE_ON_HARD \
    -e AGENT_COCKPIT_ROUTES -e AGENT_MAX_ATTEMPTS -e AGENT_KB_DIR \
    -e AGENT_WORKDIR -e AGENT_STATE_DIR \
    -v "$(pwd)/.local-results:/work/.state" \
    "$TAG"
