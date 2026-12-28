#!/bin/bash
# TSecBench agent container entrypoint.
# Contract: when the image starts, solving begins automatically.
set -uo pipefail

log() { echo "[entrypoint $(date +%H:%M:%S)] $*"; }

# ---------------------------------------------------------------- VPN (range)
# VPN_CONFIG_PATH points at the task's .ovpn (mounted or baked in).
if [ -n "${VPN_CONFIG_PATH:-}" ]; then
    if [ -f "$VPN_CONFIG_PATH" ]; then
        log "starting range VPN: $VPN_CONFIG_PATH"
        openvpn --config "$VPN_CONFIG_PATH" --daemon \
                --log /tmp/openvpn.log --writepid /tmp/openvpn.pid || \
            log "WARNING: openvpn failed to start (see /tmp/openvpn.log)"
        for _ in $(seq 1 30); do
            ip link show tun0 >/dev/null 2>&1 && break
            sleep 1
        done
        if ip link show tun0 >/dev/null 2>&1; then
            log "tun0 is up"
            ip addr show tun0 | grep -q inet && log "$(ip -4 addr show tun0 | grep inet)"
        else
            log "WARNING: tun0 not up after 30s — range addresses may be unreachable"
        fi
    else
        log "WARNING: VPN_CONFIG_PATH=$VPN_CONFIG_PATH does not exist"
    fi
else
    log "no VPN_CONFIG_PATH set — assuming direct network access"
fi

# ------------------------------------------------- platform reachability wait
if [ -n "${BENCHMARK_BASE_URL:-}" ]; then
    for i in $(seq 1 12); do
        code=$(curl -s -o /dev/null -w '%{http_code}' -m 5 \
               -H "BENCHMARK_TOKEN: ${BENCHMARK_TOKEN:-}" \
               "${BENCHMARK_BASE_URL%/}/openapi/v1/challenges" || true)
        if [ "$code" != "000" ]; then
            log "platform reachable (HTTP $code)"
            break
        fi
        log "waiting for platform... ($i/12)"
        sleep 5
    done
else
    log "WARNING: BENCHMARK_BASE_URL is not set"
fi

# ------------------------------------------------------------------- handover
# 守护/兜底（官方须知第 5 条）：driver 异常退出（崩溃/被杀）时自动重启。
# 状态持久化在 /work/.state，重启后 run() 会经 challenges 列表对账、
# 跳过已完成题目继续解题。配置错误(2)/任务不存在(3)/正常退出(0)不重试。
log "starting driver (auto-solve)"
MAX_RESTARTS=3
restarts=0
while true; do
    python3 /opt/agent/src/main.py "$@"
    rc=$?
    if [ "$rc" -eq 0 ] || [ "$rc" -eq 2 ] || [ "$rc" -eq 3 ]; then
        exit "$rc"
    fi
    restarts=$((restarts + 1))
    if [ "$restarts" -gt "$MAX_RESTARTS" ]; then
        log "driver exited rc=$rc repeatedly ($restarts times); giving up"
        exit "$rc"
    fi
    log "driver exited rc=$rc — restarting ($restarts/$MAX_RESTARTS) in 10s"
    sleep 10
done