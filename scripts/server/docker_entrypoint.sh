#!/bin/sh
# 轻云签 · CloudCheck Docker 只读容器轻量 Supervisor（严格 POSIX sh + LF）
# 支持 Web 端一键 OTA 热更新平滑重启与 20 秒内早崩自动回滚，零 docker.sock 依赖。
set -eu

DATA_DIR="${SERVER_DATA_DIR:-/app/data}"
BAKED_DIR="${CLOUDCHECK_BAKED_APP_DIR:-/app}"
RESTART_MARKER="${DATA_DIR}/ota_live/.restart_requested"
MIN_STABLE_SEC=20

STOP_REQUESTED=0
CHILD_PID=""

handle_stop() {
    STOP_REQUESTED=1
    if [ -n "$CHILD_PID" ]; then
        kill -TERM "$CHILD_PID" 2>/dev/null || true
    fi
}

trap handle_stop TERM INT

while :; do
    rm -f "$RESTART_MARKER" 2>/dev/null || true
    START_TS="$(date +%s)"

    python "${BAKED_DIR}/docker_boot.py" --baked-dir "$BAKED_DIR" --data-dir "$DATA_DIR" &
    CHILD_PID=$!

    RC=0
    while :; do
        wait "$CHILD_PID" && RC=0 || RC=$?
        if [ "$STOP_REQUESTED" -eq 1 ] && kill -0 "$CHILD_PID" 2>/dev/null; then
            continue
        fi
        break
    done
    CHILD_PID=""

    END_TS="$(date +%s)"
    ELAPSED=$((END_TS - START_TS))

    if [ "$STOP_REQUESTED" -eq 1 ]; then
        exit 0
    fi

    if [ -f "$RESTART_MARKER" ]; then
        rm -f "$RESTART_MARKER" 2>/dev/null || true
        echo "[docker_entrypoint] 检测到 OTA 平滑重启标记，正在加载新版本…" >&2
        continue
    fi

    if [ "$RC" -ne 0 ] && [ "$ELAPSED" -lt "$MIN_STABLE_SEC" ]; then
        if python "${BAKED_DIR}/docker_boot.py" --baked-dir "$BAKED_DIR" --data-dir "$DATA_DIR" --rollback-on-crash; then
            echo "[docker_entrypoint] 新版本启动 ${ELAPSED}s 内异常退出 (rc=${RC})，已自动回滚并重启。" >&2
            continue
        fi
    fi

    exit "$RC"
done
