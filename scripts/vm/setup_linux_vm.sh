#!/usr/bin/env bash
# 轻云签 CloudCheck · Ubuntu / Debian / WSL2 本地虚拟机一键部署脚本（幂等）
# 用法示例：
#   sudo bash scripts/vm/setup_linux_vm.sh
#   INSTALL_DIR=/opt/cloudcheck SERVICE_USER=user PIP_INDEX_URL=https://mirrors.aliyun.com/pypi/simple/ sudo -E bash scripts/vm/setup_linux_vm.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

INSTALL_DIR="${INSTALL_DIR:-/opt/cloudcheck}"
SOURCE_DIR="${SOURCE_DIR:-${REPO_ROOT}}"
SERVICE_NAME="${SERVICE_NAME:-cloudcheck}"
SERVICE_USER="${SERVICE_USER:-${SUDO_USER:-$(id -un)}}"
SERVICE_GROUP="${SERVICE_GROUP:-$(id -gn "${SERVICE_USER}" 2>/dev/null || echo "${SERVICE_USER}")}"
PORT="${PORT:-8100}"
PIP_INDEX_URL="${PIP_INDEX_URL:-https://pypi.org/simple}"
INIT_SECRETS="${INIT_SECRETS:-1}"
SKIP_APT="${SKIP_APT:-0}"
ENABLE_WEB_OTA="${ENABLE_WEB_OTA:-0}"

if [[ ! -d "${SOURCE_DIR}/server" || ! -d "${SOURCE_DIR}/src/lynkco" || ! -f "${SOURCE_DIR}/requirements-server.txt" ]]; then
    echo "错误：SOURCE_DIR=${SOURCE_DIR} 缺少 server/、src/lynkco/ 或 requirements-server.txt" >&2
    exit 1
fi

run_priv() {
    if [[ "$(id -u)" -eq 0 ]]; then
        "$@"
    elif command -v sudo >/dev/null 2>&1; then
        sudo "$@"
    else
        echo "错误：需要 root 或 sudo 权限执行：$*" >&2
        exit 1
    fi
}

echo "[1/6] 检查系统依赖 (python3-venv, sqlite3, rsync, openssl)..."
if [[ "${SKIP_APT}" != "1" ]] && command -v apt-get >/dev/null 2>&1; then
    run_priv apt-get update -qq
    run_priv apt-get install -y -qq python3-venv sqlite3 rsync openssl curl
fi

echo "[2/6] 同步项目源码到 ${INSTALL_DIR}..."
run_priv mkdir -p "${INSTALL_DIR}/src" "${INSTALL_DIR}/server" "${INSTALL_DIR}/scripts/server" "${INSTALL_DIR}/data/logs"
run_priv chown -R "${SERVICE_USER}:${SERVICE_GROUP}" "${INSTALL_DIR}"

cp -f "${SOURCE_DIR}/src/__init__.py" "${INSTALL_DIR}/src/__init__.py"
cp -f "${SOURCE_DIR}/requirements-server.txt" "${INSTALL_DIR}/requirements-server.txt"
if [[ -f "${SOURCE_DIR}/scripts/server/ota_upgrade.py" ]]; then
    cp -f "${SOURCE_DIR}/scripts/server/ota_upgrade.py" "${INSTALL_DIR}/scripts/server/ota_upgrade.py"
    chmod 755 "${INSTALL_DIR}/scripts/server/ota_upgrade.py"
fi
rsync -a --delete --exclude='__pycache__/' --exclude='*.pyc' --exclude='*.pyo' \
    "${SOURCE_DIR}/src/lynkco/" "${INSTALL_DIR}/src/lynkco/"
rsync -a --delete --exclude='__pycache__/' --exclude='*.pyc' --exclude='*.pyo' --exclude='tests/' \
    "${SOURCE_DIR}/server/" "${INSTALL_DIR}/server/"

echo "[3/6] 创建并更新 Python 虚拟环境..."
if [[ ! -x "${INSTALL_DIR}/.venv/bin/python" ]]; then
    python3 -m venv "${INSTALL_DIR}/.venv"
fi
"${INSTALL_DIR}/.venv/bin/pip" install -q --upgrade pip -i "${PIP_INDEX_URL}"
"${INSTALL_DIR}/.venv/bin/pip" install -q -i "${PIP_INDEX_URL}" -r "${INSTALL_DIR}/requirements-server.txt"

echo "[4/6] 检查或生成 .env.server（不打印任何密钥明文）..."
ENV_FILE="${INSTALL_DIR}/.env.server"
if [[ ! -f "${ENV_FILE}" ]]; then
    MASTER_KEY="$(openssl rand -base64 32 | tr -d '\r\n')"
    ADMIN_TOKEN="$(openssl rand -hex 24 | tr -d '\r\n')"
    cat > "${ENV_FILE}" <<EOF
RUN_MODE=self_hosted
SERVER_MASTER_KEY=${MASTER_KEY}
SERVER_ADMIN_TOKEN=${ADMIN_TOKEN}
PUBLIC_BASE_URL=http://127.0.0.1:${PORT}
COOKIE_SECURE=false
MAX_ACCOUNTS=20
REQUIRE_INVITE_CODE=true
MANUAL_COOLDOWN_SEC=30
MANUAL_DAILY_LIMIT=50
SCHEDULER_POLL_INTERVAL_SEC=30
SERVER_DATA_DIR=${INSTALL_DIR}/data
EOF
    chmod 600 "${ENV_FILE}"
    echo "已生成 ${ENV_FILE}（权限 600）。如需查看管理令牌，请在本机安全环境下查看该文件。"
else
    chmod 600 "${ENV_FILE}"
    echo "检测到已有 ${ENV_FILE}，保持不变。"
fi

echo "[5/6] 写入同步助手脚本并按需初始化 CDN 签名密钥..."
cat > "${INSTALL_DIR}/sync_from_source.sh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
SRC="\${1:-${SOURCE_DIR}}"
cp -f "\${SRC}/src/__init__.py" "${INSTALL_DIR}/src/__init__.py"
cp -f "\${SRC}/requirements-server.txt" "${INSTALL_DIR}/requirements-server.txt"
if [[ -f "\${SRC}/scripts/server/ota_upgrade.py" ]]; then
    mkdir -p "${INSTALL_DIR}/scripts/server"
    cp -f "\${SRC}/scripts/server/ota_upgrade.py" "${INSTALL_DIR}/scripts/server/ota_upgrade.py"
    chmod 755 "${INSTALL_DIR}/scripts/server/ota_upgrade.py"
fi
rsync -a --delete --exclude='__pycache__/' --exclude='*.pyc' --exclude='*.pyo' "\${SRC}/src/lynkco/" "${INSTALL_DIR}/src/lynkco/"
rsync -a --delete --exclude='__pycache__/' --exclude='*.pyc' --exclude='*.pyo' --exclude='tests/' "\${SRC}/server/" "${INSTALL_DIR}/server/"
echo "源码同步完成：\${SRC} -> ${INSTALL_DIR}"
EOF
chmod +x "${INSTALL_DIR}/sync_from_source.sh"

if [[ "${INIT_SECRETS}" == "1" ]]; then
    set -a
    # shellcheck disable=SC1090
    source "${ENV_FILE}"
    set +a
    PYTHONPATH="${INSTALL_DIR}" "${INSTALL_DIR}/.venv/bin/python" - <<'PYEOF' || echo "警告：CDN 密钥初始化失败，稍后可在 /admin 手动一键提取。"
from server.config import load_server_config
from server.crypto import CryptoBox
from server.db import Database
from server.services.app_secrets import AppSecretsService

cfg = load_server_config()
db = Database(cfg.db_path)
db.init_schema()
crypto = CryptoBox(cfg.master_key_bytes)
svc = AppSecretsService(db, crypto)
if svc.get_status().get("configured"):
    print("应用签名密钥已存在，跳过 CDN 拉取。")
else:
    st = svc.refresh_from_cdn()
    print(f"应用签名密钥初始化完成：apk_version={st.get('apk_version', '')}")
PYEOF
fi

echo "[6/6] 配置 systemd 服务..."
PID1_COMM="$(ps -p 1 -o comm= 2>/dev/null || true)"
if [[ "${PID1_COMM}" == "systemd" ]]; then
    UNIT_PATH="/etc/systemd/system/${SERVICE_NAME}.service"
    RW_PATHS="${INSTALL_DIR}/data"
    if [[ "${ENABLE_WEB_OTA}" == "1" ]]; then
        RW_PATHS="${INSTALL_DIR}"
    fi
    TMP_UNIT="$(mktemp)"
    cat > "${TMP_UNIT}" <<EOF
[Unit]
Description=CloudCheck (轻云签) Self-Hosted Web Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_GROUP}
WorkingDirectory=${INSTALL_DIR}
EnvironmentFile=${ENV_FILE}
Environment=CLOUDCHECK_DEPLOY_MODE=linux_systemd
ExecStart=${INSTALL_DIR}/.venv/bin/uvicorn server.main:app --host 0.0.0.0 --port ${PORT} --workers 1 --proxy-headers --forwarded-allow-ips=127.0.0.1,172.16.0.0/12,10.0.0.0/8,192.168.0.0/16 --no-server-header
Restart=always
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=${RW_PATHS}

[Install]
WantedBy=multi-user.target
EOF
    run_priv cp -f "${TMP_UNIT}" "${UNIT_PATH}"
    rm -f "${TMP_UNIT}"
    run_priv chmod 644 "${UNIT_PATH}"
    run_priv systemctl daemon-reload
    run_priv systemctl enable --now "${SERVICE_NAME}.service"
    sleep 2
    run_priv systemctl is-active "${SERVICE_NAME}.service"
    curl -fsS "http://127.0.0.1:${PORT}/api/health" && echo ""
else
    echo "提示：当前环境 PID 1 不是 systemd（${PID1_COMM}）。可使用以下命令前台启动："
    echo "  cd ${INSTALL_DIR} && set -a && source .env.server && set +a && .venv/bin/uvicorn server.main:app --host 0.0.0.0 --port ${PORT} --workers 1 --no-server-header"
fi

echo "完成：http://127.0.0.1:${PORT}/ （管理后台：/admin，OTA 升级：/admin#ota）"
echo "宿主机 CLI OTA 升级命令："
echo "  sudo ${INSTALL_DIR}/.venv/bin/python ${INSTALL_DIR}/scripts/server/ota_upgrade.py --apply --restart-service ${SERVICE_NAME}"
