#!/usr/bin/env bash
# 轻云签 · CloudCheck Docker Compose 宿主机一键安全升级脚本
# 特点：不覆盖 .env.server -> 升级前 SQLite 在线热备份 -> 拉取/重构容器 -> 探活 /api/health
# 用法：bash scripts/server/docker_ota_upgrade.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

HEALTH_URL="${HEALTH_URL:-http://127.0.0.1:8100/api/health}"
BACKUP_DIR="${BACKUP_DIR:-${REPO_ROOT}/backups}"
DB_FILE="${REPO_ROOT}/data/lynkco_server.db"
ENV_FILE="${REPO_ROOT}/.env.server"
TS="$(date +%Y%m%d_%H%M%S)"

if [[ ! -f "${ENV_FILE}" ]]; then
    echo "错误：未找到 ${ENV_FILE}，请先按 docs/SERVER_DEPLOY.md 创建配置后再升级。" >&2
    exit 1
fi

echo "[1/4] 备份环境配置与 SQLite 主库（不打印任何密钥明文）..."
mkdir -p "${BACKUP_DIR}"
chmod 700 "${BACKUP_DIR}" || true
cp -p "${ENV_FILE}" "${BACKUP_DIR}/env.server.${TS}.bak"
chmod 600 "${BACKUP_DIR}/env.server.${TS}.bak" || true

if [[ -f "${DB_FILE}" ]]; then
    DB_BAK="${BACKUP_DIR}/lynkco_server_pre_docker_${TS}.db"
    if command -v sqlite3 >/dev/null 2>&1; then
        sqlite3 "${DB_FILE}" ".backup '${DB_BAK}'"
    elif command -v python3 >/dev/null 2>&1; then
        python3 - "${DB_FILE}" "${DB_BAK}" <<'PYEOF'
import sqlite3, sys
src = sqlite3.connect(sys.argv[1], timeout=30.0)
dst = sqlite3.connect(sys.argv[2], timeout=30.0)
try:
    src.backup(dst)
finally:
    dst.close()
    src.close()
PYEOF
    else
        echo "警告：未检测到 sqlite3/python3，跳过离线热备；请手动备份 ${DB_FILE}。" >&2
    fi
    if [[ -f "${DB_BAK}" ]]; then
        chmod 600 "${DB_BAK}" || true
        echo "已热备份 SQLite 至：${DB_BAK}"
    fi
fi

echo "[2/4] 更新源码（git pull --ff-only）..."
if [[ -d ".git" && "${SKIP_GIT_PULL:-0}" != "1" ]]; then
    git pull --ff-only
else
    echo "跳过 git pull（非 Git 仓或已设置 SKIP_GIT_PULL=1）。"
fi

echo "[3/4] 刷新文件时间戳（规避 BuildKit mtime=0 传输缓存）并重建 Docker 容器..."
find src server -type f -exec touch {} + 2>/dev/null || true
if [[ -f "requirements-server.txt" ]]; then
    touch requirements-server.txt 2>/dev/null || true
fi
if [[ -f "scripts/server/ota_upgrade.py" ]]; then
    touch scripts/server/ota_upgrade.py 2>/dev/null || true
fi
if [[ -n "${PIP_INDEX_URL:-}" ]]; then
    PIP_INDEX_URL="${PIP_INDEX_URL}" docker compose up -d --build
else
    docker compose up -d --build
fi

echo "[4/4] 等待服务健康检查通过：${HEALTH_URL} ..."
for i in $(seq 1 30); do
    if RESP="$(curl -fsS --max-time 3 "${HEALTH_URL}" 2>/dev/null)"; then
        echo "升级完成！健康检查响应：${RESP}"
        exit 0
    fi
    sleep 1
done

echo "错误：等待 ${HEALTH_URL} 恢复超时，请检查 docker compose logs --tail 50" >&2
exit 1
