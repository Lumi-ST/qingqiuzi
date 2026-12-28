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
#
# 专家 review（三轮）：bash 当 PID1 在前台跑 python3 时，平台 stop 的
# SIGTERM 只送到 bash——bash 要等前台命令结束才处理信号，于是 driver 的
# 信号处理（driver._install_signal_handlers）根本不触发，在飞容器来不及
# close，10s 后被 SIGKILL。改成后台起子进程 + trap 转发 TERM/INT + wait，
# 收到信号后不再进重启循环（收尾权交给 driver 自己）。
log "starting driver (auto-solve)"
MAX_RESTARTS=3
restarts=0
CHILD=""
GOT_SIGNAL=0

_on_signal() {
    GOT_SIGNAL=1
    if [ -n "$CHILD" ] && kill -0 "$CHILD" 2>/dev/null; then
        log "forwarding signal $1 to driver pid $CHILD"
        kill -s "$1" "$CHILD" 2>/dev/null || true
    fi
}
trap '_on_signal TERM' TERM
trap '_on_signal INT' INT

while true; do
    if [ "$GOT_SIGNAL" -eq 1 ]; then
        log "signal received while idle — exiting without restart"
        exit 0
    fi
    python3 /opt/agent/src/main.py "$@" &
    CHILD=$!
    # wait 会被 trap 打断（返回 >128 而子进程还活着）：循环等到子进程
    # 真退出，才能拿到它的真实 rc
    while :; do
        wait "$CHILD"
        rc=$?
        if [ "$rc" -gt 128 ] && kill -0 "$CHILD" 2>/dev/null; then
            continue
        fi
        break
    done
    CHILD=""
    if [ "$GOT_SIGNAL" -eq 1 ]; then
        log "signal received; driver rc=$rc — graceful exit, not restarting"
        exit "$rc"
    fi
    if [ "$rc" -eq 0 ] || [ "$rc" -eq 2 ] || [ "$rc" -eq 3 ]; then
        exit "$rc"
    fi
    restarts=$((restarts + 1))
    if [ "$restarts" -gt "$MAX_RESTARTS" ]; then
        log "driver exited rc=$rc repeatedly ($restarts times); giving up"
        exit "$rc"
    fi
    log "driver exited rc=$rc — restarting ($restarts/$MAX_RESTARTS) in 10s"
    sleep 10 &
    wait $! 2>/dev/null || true    # 可被信号打断
done
