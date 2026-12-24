# 轻云签 · CloudCheck 个人与家庭组自部署指南

本文档面向希望在自有云服务器、VPS、家庭 NAS 或本地 Linux 虚拟机 / Windows WSL2 上自建 **轻云签 · CloudCheck** 开源云端定时助手的用户，涵盖 **Docker Compose + Nginx HTTPS** 与 **Linux 虚拟机 / WSL2 `systemd` 一键部署** 两套完整方案。

> [!NOTE]
> 本项目为纯开源、**无任何支付或商业化模块**的个人与家庭组自用方案，内置 **20 位 Ed25519 + 秒级时间戳加密邀请码**、**AES-256-GCM 字段级加密**与零明文运维管理后台（`/admin`）。

---

## 快速通道：AI 助手一键部署与配置提示词（复制即用）

> 将下方代码块完整复制给支持终端/SSH 的 AI 编程助手（如 Antigravity、Claude Code、Cursor、Codex 等），先修改「我的部署参数」再发送即可自动完成拉取、配置、初始化与验收。

```markdown
请帮我一键部署并配置开源项目「轻云签 · CloudCheck」（https://github.com/zimiaonei/lynkco-shizuku-auto.git ）的个人/家庭组 Web 服务端，全程遵循安全红线，完成后输出脱敏验收结果。

### 我的部署参数（执行前按需修改）
- 部署方式：`Docker Compose`（可选：`Docker Compose` / `Linux 虚拟机 systemd` / `Windows WSL2 Ubuntu`）
- 目标主机与目录：本机或 SSH 别名 `<host>`，安装目录 `/opt/cloudcheck`（端口 `8100`）
- 对外访问地址：`http://127.0.0.1:8100`（若配置公网域名 HTTPS，改为 `https://your.domain.com` 并注明启用 Nginx + Certbot）
- 运行模式 `RUN_MODE`：`self_hosted`（公网多用户可改为 `public`）
- 邀请码准入 `REQUIRE_INVITE_CODE`：`true`（推荐家庭组保持开启）
- 国内 PyPI 镜像：`https://mirrors.aliyun.com/pypi/simple/`（海外服务器可留空走默认源）
- 可选配置：
  - 是否自动生成首批 20 位 Ed25519 加密邀请码：`是（1 枚永久成员）` / `否`
  - 是否配置管理员运维告警（Bark / 飞书 / 钉钉 / 企微 Webhook）：`否`（若需配置请提示我单独安全填入，勿写进公开记录）

### 执行步骤要求
1. **拉取代码并先读真实模板**：克隆或更新仓库（`git clone https://github.com/zimiaonei/lynkco-shizuku-auto.git` 或 `git pull --ff-only`），先阅读仓内真实配置与脚本：`docker-compose.yml`、`.env.server.example`、`deploy/nginx/lynkco-web.conf.example`、`deploy/systemd/cloudcheck.service.example`、`scripts/vm/setup_linux_vm.sh`、`scripts/vm/setup_wsl_from_windows.ps1` 与 `docs/SERVER_DEPLOY.md`，严禁凭记忆猜参数。
2. **安全生成或保留环境文件 `.env.server`**：
   - 若目录已有 `.env.server`，**严禁覆盖或重置**（`SERVER_MASTER_KEY` 丢失会导致数据库密文永久不可解密）。
   - 若不存在，从 `.env.server.example` 复制创建，使用 `openssl rand -base64 32` 生成 `SERVER_MASTER_KEY`、使用 `openssl rand -hex 24` 生成 `SERVER_ADMIN_TOKEN`，并设置 `chmod 600 .env.server`。
   - 按我的参数设置 `RUN_MODE`、`PUBLIC_BASE_URL`、`REQUIRE_INVITE_CODE`；仅本机明文 HTTP 调试时设 `COOKIE_SECURE=false`，HTTPS 反代场景设 `COOKIE_SECURE=true`。
3. **按所选方式幂等部署**：
   - **Docker Compose**：创建 `data/` 并执行 `chmod 700 data && chown -R 10001:10001 data`；若已有 `data/lynkco_server.db` 须先在线热备份至 `backups/`；执行 `docker compose up -d --build`（国内服务器附带 `PIP_INDEX_URL=https://mirrors.aliyun.com/pypi/simple/`）并等待容器状态变为 `healthy`。
   - **Linux 虚拟机 / Ubuntu `systemd`**：使用 `INSTALL_DIR=/opt/cloudcheck`（国内按需附带 `PIP_INDEX_URL`）运行 `sudo -E bash scripts/vm/setup_linux_vm.sh`，确认 `cloudcheck.service` 处于 `active`。
   - **Windows WSL2 Ubuntu**：先运行 `powershell -ExecutionPolicy Bypass -File .\scripts\vm\setup_wsl_from_windows.ps1 -Preview` 核对参数，再去掉 `-Preview` 执行（该脚本会自动通过 Base64 传输规避 CRLF 换行问题），并在 Windows 宿主机校验 `http://127.0.0.1:8100/api/health`。
4. **初始化应用签名密钥**：确认 `/api/health` 中 `secrets_ready` 为 `true`（若为 `false`，在服务环境内调用 `AppSecretsService.refresh_from_cdn()` 或提醒我登录 `/admin` 点击「一键从官方 CDN 切片提取」）。
5. **按需收尾配置**：
   - 若指定了公网域名与 HTTPS，基于 `deploy/nginx/lynkco-web.conf.example` 配置 Nginx + Certbot 证书（替换所有 `cloudcheck.example.com`），执行 `nginx -t && systemctl reload nginx` 后重启服务使 `COOKIE_SECURE=true` 生效。
   - 若需要首批邀请码或运维告警，优先引导或调用对应 `/api/admin/*` 接口加密写入数据库（不要明文打印在日志里）。
6. **端到端验收**：
   - 验证 `/api/health` 返回 `200` 且包含 `"ok": true`、`"db_ok": true`、`"scheduler_running": true`、`"secrets_ready": true`；
   - 验证 `/`、`/admin` 返回 `200` 且包含「轻云签」与 `favicon.svg`；
   - 验证 `/static/favicon.svg` 返回 `200`（`image/svg+xml`），确认无残余支付路由（`/pricing` 与 `/api/public/plans` 均返回 `404`）。

### 严格安全红线
- **严禁**在回复、终端日志或文件中明文打印 `SERVER_MASTER_KEY`、`SERVER_ADMIN_TOKEN`、用户 Token、`INVITE_ED25519_PRIVATE_KEY`、Bark Key 或 Webhook URL；仅提示我本机查看 `.env.server` 的路径。
- **严禁**把 `.env`、`.env.server`、`data/`、`backups/` 纳入 Git 跟踪或推送至远端仓库。
- **严禁**未经确认删除已有数据库或覆盖现有 `.env.server`；升级前务必先做 SQLite 热备份。
```

---

## 一、使用前必读：单设备互斥登录与隐私架构

> [!WARNING]
> **单设备互斥登录提醒**
> 上游官方同一手机号账号仅允许**单设备在线**。通过 Web 服务端完成极验滑块短信登录或导入迁移凭据后，手机端官方 App 可能会被顶下线（影响远程控车、蓝牙钥匙、数字钥匙）；反之在官方 App 重新登录也会使服务端托管态失效（状态变为 `auth_invalid` 并停止重试）。
> - **主力控车安卓机**：优先选择免互踢的 **Android Shizuku 控屏版**。
> - **备用号 / 家庭组共用主机 / 无需常驻官方 App**：适合使用本 Web 服务端或客户端直连协议方案。

**隐私与加密保护机制**：
- **不存储完整明文手机号**：SQLite 仅保存经 HKDF 派生密钥计算的不可逆 HMAC-SHA256 盲索引（用于登录检索）与脱敏标签（如 `138****5678`）。
- **字段级强加密**：`token`、`refreshToken`、`deviceId`、通知渠道密钥、应用签名密钥及 Ed25519 邀请码私钥全部使用绑定 `table:record_id:column` AAD 的 **AES-256-GCM** 加密存库；站内登录密码采用 `scrypt` 加盐单向哈希。
- **20 位非对称加密邀请码**：基于 Ed25519 私钥 + 秒级时间戳 + 40-bit 签名绑定标签的 SIV 加密编码（Crockford Base32，展示分组 `XXXXX-XXXXX-XXXXX-XXXXX`），支持 `永久成员` / `年度授权` / `月度授权` / `短期体验` / `自定义时长`，防猜测防篡改。
- **物理彻底销毁**：用户随时可在个人面板二次验密后导出迁移 JSON 或一键物理销毁（先覆写清空密文，再删除记录与日志）。
- **容器运行时加固**：`docker-compose.yml` 默认启用 `read_only: true` 只读根文件系统、非 root 用户 `appuser`（UID `10001`）、`cap_drop: ALL`、`no-new-privileges:true`、内存/CPU/PID 配额限制，且仅监听宿主机 `127.0.0.1:8100`。

---

## 二、方案一：云服务器 / VPS / NAS（Docker Compose + Nginx HTTPS）

### 极速通道：10 秒预构建 GHCR 镜像部署（推荐，免现场编译）

适用于小内存 VPS / 家庭 NAS（无需拉取源码现场 `docker build`），继续保留只读根文件系统、非 root `appuser`（UID `10001`）与 `cap_drop: ALL` 全部安全加固：

```bash
mkdir -p /opt/cloudcheck/data && chmod 700 /opt/cloudcheck/data && chown -R 10001:10001 /opt/cloudcheck/data
cd /opt/cloudcheck
curl -fsSL -o docker-compose.yml https://raw.githubusercontent.com/zimiaonei/lynkco-shizuku-auto/master/deploy/docker/docker-compose.ghcr.yml
curl -fsSL -o .env.server https://raw.githubusercontent.com/zimiaonei/lynkco-shizuku-auto/master/.env.server.example
chmod 600 .env.server
# 编辑 .env.server 填入下面两条命令生成的随机密钥（切勿复用他人密钥）
openssl rand -base64 32   # 填入 SERVER_MASTER_KEY
openssl rand -hex 24     # 填入 SERVER_ADMIN_TOKEN
docker compose up -d
```

> 升级预构建镜像：先热备 `data/lynkco_server.db`，再执行 `docker compose pull && docker compose up -d`。如需源码构建（或国内镜像受限），继续使用下方常规步骤。

### 前置条件
- 已安装 Docker Engine 与 Docker Compose v2（`docker compose version` 可正常输出）。
- 已安装 `openssl`（用于生成高熵随机密钥）。

### 第 1 步：获取代码
```bash
git clone https://github.com/zimiaonei/lynkco-shizuku-auto.git
cd lynkco-shizuku-auto
```

### 第 2 步：生成强随机密钥并配置 `.env.server`
```bash
cp .env.server.example .env.server
chmod 600 .env.server

# 1. 生成 SERVER_MASTER_KEY（32 字节 Base64，绝对不可丢失）
openssl rand -base64 32

# 2. 生成 SERVER_ADMIN_TOKEN（管理员控制台 /admin 登录令牌）
openssl rand -hex 24
```

按实际场景调整 `.env.server`：
- **经 HTTPS 域名反代访问（推荐）**：填写 `PUBLIC_BASE_URL=https://cloudcheck.example.com`（替换为你的真实域名）且 `COOKIE_SECURE=true`。
- **仅在本机 `http://127.0.0.1:8100` 纯 HTTP 调试**：设置 `RUN_MODE=self_hosted`、`COOKIE_SECURE=false`、`PUBLIC_BASE_URL=http://127.0.0.1:8100`（或留空）。
- **家庭组私密邀请制**：推荐保持 `REQUIRE_INVITE_CODE=true`（仅持 20 位邀请码的成员可注册）。

### 第 3 步：创建持久化数据目录并授予容器非 root 写权限
```bash
mkdir -p data
chmod 700 data
chown -R 10001:10001 data
```

### 第 4 步：构建并启动容器
```bash
docker compose up -d --build
# 国内云服务器如拉取 PyPI 较慢，可改用国内镜像源加速构建：
# PIP_INDEX_URL=https://mirrors.aliyun.com/pypi/simple/ docker compose up -d --build
```

验证健康状态：
```bash
docker compose ps
curl -s http://127.0.0.1:8100/api/health
```
正常应返回包含 `"ok": true`、`"db_ok": true`、`"scheduler_running": true` 的 JSON。

### 第 5 步：Nginx + Certbot HTTPS 反向代理（可选，公网推荐）
本仓库已提供生产级通用模板 [`deploy/nginx/lynkco-web.conf.example`](../deploy/nginx/lynkco-web.conf.example)：
```bash
sudo apt update && sudo apt install -y nginx certbot python3-certbot-nginx
sudo mkdir -p /var/www/certbot
sudo certbot certonly --nginx -d cloudcheck.example.com

sudo cp deploy/nginx/lynkco-web.conf.example /etc/nginx/sites-available/cloudcheck.conf
sudo sed -i 's/cloudcheck\.example\.com/你的真实域名/g' /etc/nginx/sites-available/cloudcheck.conf
sudo ln -sf /etc/nginx/sites-available/cloudcheck.conf /etc/nginx/sites-enabled/cloudcheck.conf
sudo nginx -t && sudo systemctl reload nginx
```
启用 HTTPS 后确认 `.env.server` 中 `PUBLIC_BASE_URL=https://你的真实域名`、`COOKIE_SECURE=true`，再执行 `docker compose up -d` 生效。

---

## 三、方案二：本地 Linux 虚拟机 / Windows WSL2 Ubuntu（`systemd` 一键部署）

适合不想购买云服务器、希望直接在家里电脑 / Mini PC / WSL2 Ubuntu 或独立 Linux 虚拟机里长期运行个人或家庭组实例的场景。

### 方式 A：Windows 一键部署到本机 WSL2 Ubuntu
```powershell
# 1. 先只读预览即将执行的命令（不改动系统）
powershell -ExecutionPolicy Bypass -File .\scripts\vm\setup_wsl_from_windows.ps1 -Preview

# 2. 实际部署到 Ubuntu 发行版（默认安装到 /opt/cloudcheck，自动通过 Base64 避免 CRLF 问题）
powershell -ExecutionPolicy Bypass -File .\scripts\vm\setup_wsl_from_windows.ps1 -Distro Ubuntu -InstallDir /opt/cloudcheck
```
部署完成后脚本会自动在 WSL2 中创建 `.venv`、生成权限 `600` 的 `.env.server`（不打印任何明文密钥）、拉取 CDN 应用签名密钥、注册并启动 `cloudcheck.service`（当 WSL2 启用 `systemd=true` 时），最后在 Windows 宿主机直接验证 `http://127.0.0.1:8100/api/health`。

### 方式 B：直接在 Ubuntu / Debian 虚拟机内执行
```bash
git clone https://github.com/zimiaonei/lynkco-shizuku-auto.git
cd lynkco-shizuku-auto

# 幂等安装到 /opt/cloudcheck 并注册 systemd 服务（国内网络可附带 PIP_INDEX_URL）
INSTALL_DIR=/opt/cloudcheck PIP_INDEX_URL=https://mirrors.aliyun.com/pypi/simple/ \
  sudo -E bash scripts/vm/setup_linux_vm.sh
```
亦提供独立单元文件模板 [`deploy/systemd/cloudcheck.service.example`](../deploy/systemd/cloudcheck.service.example) 供手动自定义部署。

日常同步更新代码并重启服务：
```bash
bash /opt/cloudcheck/sync_from_source.sh /path/to/repo
sudo systemctl restart cloudcheck.service
sudo systemctl status cloudcheck.service --no-pager
```

---

## 四、方案三：Windows 独立窗口桌面版（`.exe` · Edge WebView2 + 托盘常驻）

无需安装 Docker、Python 或 WSL2，下载 [GitHub Releases](https://github.com/zimiaonei/lynkco-shizuku-auto/releases) 中的 `CloudCheck-win-v1.1.5-win64.exe` 直接双击即可运行：

- **独立桌面窗口**：基于 Windows 原生 Edge WebView2（`pywebview`），`1180×780` 独立应用窗口并持久化登录 Cookie 到便携目录 `data/webview_data`；若本机缺少 WebView2 Runtime 或传入 `--browser`，自动优雅降级为默认浏览器模式。
- **便携数据目录**：优先级为 `--data-dir` > `.exe` 同级目录（若可写） > `%LOCALAPPDATA%\CloudCheck`。
- **零配置初始化**：首次启动自动生成强随机 `.env.server`（绝不覆盖已有文件，新增 `DESKTOP_START_SILENT=false`、`DESKTOP_MINIMIZE_TO_TRAY=true`）并在后台静默从官方 CDN 提取应用签名密钥。
- **开机自启、静默启动与唤醒**：
  - 右键托盘一键开启 **开机自动启动（静默）**，写入免 UAC `HKCU\...\Run` 并自动附带 `--silent`；
  - 勾选 **启动时静默到托盘** 后手动双击也无弹窗后台运行；
  - 勾选 **关闭窗口最小化到托盘** 后点击右上角 `×` 隐藏至托盘继续跑定时任务，再次双击 `.exe` 通过 Win32 命名唤醒事件自动恢复并置顶窗口。
- **托盘菜单功能**：显示主窗口（默认单击/双击）、切换至管理后台（`/admin`）、在系统浏览器中打开、复制管理员令牌、局域网/家庭组访问（`0.0.0.0` 热切换重启）、复制局域网访问地址、开机自动启动（静默）、启动时静默到托盘、关闭窗口最小化到托盘、刷新应用签名密钥、打开配置/日志目录与安全退出。
- **支持 CLI 参数**：`--silent`（兼容别名 `--minimized`）、`--browser`、`--no-browser`、`--headless`、`--lan`、`--port <N>`、`--data-dir <PATH>`、`--check-runtime`、`--version`。
- **源码自行打包与烟测**：
```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\windows\build_exe.ps1 -Version 1.1.5 -TagName win-v1.1.5
# 国内网络加速安装依赖：
powershell -ExecutionPolicy Bypass -File .\scripts\windows\build_exe.ps1 -Version 1.1.5 -TagName win-v1.1.5 -PipIndexUrl https://mirrors.aliyun.com/pypi/simple/
```

---

## 开源自部署安全启用 GRIC 实时车联（Fork + 零明文 X25519）

基础层（签到、分享、售后券巡检、8 个只读车辆档案接口）**零额外密钥、开箱即用**。如需解锁第二层 GRIC 实时车况（电量/油量、续航、里程、胎压、门窗锁态），切勿向他人索要或硬编码 `gricSecret`，请按以下安全流程在自己的 GitHub 仓库内提取：

1. **Fork 本仓库**到自己的 GitHub 账号（免费额度每月 2,000 分钟，单次无头提取约 2–4 分钟，且 `gricSecret` 长期稳定通常只需提取一次）。
2. **推荐默认使用 L1「免 Token 模式」（零 GitHub 凭据存库，最安全）**：
   - 登录 `/admin#gric`，点击 **「免 Token 模式 · 生成一次性公钥」**，点击字段旁「复制」按钮取得 `sealed_pub_key` 与纯十六进制 `job_nonce`（私钥仅留服务端内存 30 分钟）；
   - 打开自己 Fork 仓库的 `Actions → Extract GRIC Telematics Secret (Sealed X25519) → Run workflow`（镜像默认 `31`），填入上述两值运行；
   - 完成后复制 Summary 中的 `CCSEAL1.…` 密文（公开日志全程零明文），回 `/admin#gric` 粘贴解密入库，内存私钥立即销毁。
3. **可选使用 L2「一键后台自动提取模式」（点完即可关网页）**：
   - 创建 GitHub **Fine-grained PAT（细粒度令牌）**，严格最小授权：**仅勾选自己的 Fork 单仓 + 仅给 `Actions: Read and write` + 设置到期时间**；
   - 在 `/admin#gric` 展开配置填写 `<你的用户名>/lynkco-shizuku-auto`、分支、PAT 与镜像 API（默认 `31`），点击加密保存；
   - 点击 **「一键云端提取 GRIC 密钥」** 后即可关闭页面或窗口，后台自动轮询回收密文 Artifact、解密入库、尽力删除远端临时 Artifact 并通过站长告警通道（Bark/Webhook）或 Windows 托盘通知结果。

---

## 五、首次初始化、20 位加密邀请码与运维告警

### 1. 登录 `/admin` 并初始化应用签名密钥
1. 访问 `https://你的域名/admin`（本地虚拟机 / WSL2 为 `http://127.0.0.1:8100/admin`）。
2. 输入 `.env.server` 中的 `SERVER_ADMIN_TOKEN` 登录（支持勾选 **7 天保持登录**；单 IP 连续输错 5 次锁定 15 分钟）。
3. 在 **「系统设置与密钥」** 页点击 **「一键从官方 CDN 切片提取」**（仅拉取解析所需少量切片并在内存中解析加密入库），或手动导入 `LYNKCO_APP_SECRETS`。

### 2. 签发与验签 20 位加密邀请码
- 在 `/admin` 的 **「邀请码管理」** 页可按 `永久成员`（默认 `0` 天）、`年度授权`、`月度授权`、`短期体验` 或 `自定义时长` 批量签发严格 20 位 Crockford Base32 加密邀请码（`XXXXX-XXXXX-XXXXX-XXXXX`）。
- 支持粘贴任意 20 位邀请码执行 **Ed25519 公钥解码与防篡改验签**，查看内嵌签发时间戳、类型、时长与库内使用状态，并可导出公钥 Hex/PEM 指纹。
- 成员注册时填写邀请码即可激活；已登录成员亦可在控制台 **「授权与邀请码」** 标签页输入新邀请码延期。
- 如需跨实例共享同一套签发私钥，可在 `.env.server` 配置 `INVITE_ED25519_PRIVATE_KEY`；留空时系统自动生成并加密存库。

### 3. 管理员运维告警与全局熔断
- 在 `/admin` 的 **「系统设置与密钥 → 管理员运维告警提醒」** 中可直接加密保存 Bark Key（支持点击直达 `/admin#system`）或飞书 / 钉钉 / 企业微信 Webhook，也可通过 `.env.server` 的 `ADMIN_BARK_KEY` / `ADMIN_WEBHOOK_URL` 提供默认值。
- **全局熔断保护**：连续 3 个不同账号上游网关异常，或 10 分钟内 ≥ 5 个不同账号触发 `auth_invalid` 时，自动暂停调度并推送脱敏告警；排查恢复后在 `/admin` 顶部横幅一键恢复调度。

### 4. `self_hosted` 与 `public` 模式边界对比

| 配置项 | `self_hosted`（个人/家庭组默认） | `public`（公网多用户加固） |
| --- | --- | --- |
| `REQUIRE_INVITE_CODE` | 可选（一键脚本默认 `true`） | **强制 `true`**（API 禁止关闭） |
| `COOKIE_SECURE` | 可选（HTTPS 设 `true`，本机调试 `false`） | **强制 `true`** |
| 密钥 / Token 强度 | 允许自测随机值 | **拒绝全零 `SERVER_MASTER_KEY` 与弱/短 `SERVER_ADMIN_TOKEN`** |
| `SELF_HOSTED_BARK_BASE_URL` | 支持自建/内网 Bark 地址 | **强制忽略**（仅走官方 Bark） |
| 账号执行时段 | 成员可自选 4 个错峰窗口 | 统一固定为早间自动错峰窗口 |
| 调度并发与抖动 | 直接串行调度 | 首次 0–30s 抖动 + 账号间 **8–15s** 错峰间隔 |
| `MANUAL_COOLDOWN_SEC` | 默认 `30` 秒（最小 `0`） | 默认 `180` 秒（**强制 ≥ 180 秒**） |
| `MANUAL_DAILY_LIMIT` | 默认 `50` 次（最小 `1`） | 默认 `5` 次（**强制 ≤ 5 次**） |

---

## 六、数据备份、恢复与版本升级

> [!CAUTION]
> **必须同时备份 `.env.server`（含 `SERVER_MASTER_KEY`）与 `data/lynkco_server.db`！**
> 丢失或更换 `SERVER_MASTER_KEY` 将导致库内所有加密凭据与 Ed25519 私钥**永久无法解密**。

```bash
# 在线热备份 SQLite（Docker 可改用 docker exec 调用 sqlite3）
mkdir -p backups
sqlite3 data/lynkco_server.db ".backup 'backups/lynkco_server_$(date +%F).db'"
cp .env.server "backups/env.server.$(date +%F).bak"
chmod 600 backups/*
```

Docker 恢复与升级：
```bash
# 恢复
docker compose down
cp backups/env.server.YYYY-MM-DD.bak .env.server
cp backups/lynkco_server_YYYY-MM-DD.db data/lynkco_server.db
rm -f data/lynkco_server.db-wal data/lynkco_server.db-shm
chown -R 10001:10001 data
docker compose up -d

# 升级（方式 A：推荐宿主机一键安全升级脚本，自动先热备 SQLite）
bash scripts/server/docker_ota_upgrade.sh

# 升级（方式 B：手动拉取并重建）
git pull --ff-only
docker compose up -d --build
```

### 在线 OTA 升级说明（全形态支持）

管理后台 **`/admin#ota`**（及「应用密钥与系统设置」页）已内置 **7 路作者可控多镜像在线 OTA**（腾讯 CNB → GitCode → jsDelivr 4 节点 → GitHub Raw，零第三方 ghproxy），每 24 小时静默检查一次并支持推送新版本通知至管理员告警通道：

- **Windows 独立窗口版（`.exe`）**：右键托盘点击「检查在线更新」或在 `/admin#ota` 点击「一键下载并重启升级」。流式校验 PE 魔数与 SHA-256 后，自动生成无黑框 PowerShell Updater Helper，备份旧版至 `data/ota_backups/` 并原地替换重启（保留快捷方式与开机自启配置）。
- **Linux `systemd` 部署**：
  - 默认只读加固（`ReadWritePaths=.../data`）：可在 `/admin#ota` 一键预下载校验升级包至 `data/ota_cache/`，然后在宿主机执行：
    ```bash
    sudo /opt/cloudcheck/.venv/bin/python /opt/cloudcheck/scripts/server/ota_upgrade.py --apply --restart-service cloudcheck
    ```
    脚本自动执行 SQLite 在线热备份、TarSlip 白名单解压、`compileall` 语法预检、按需 pip 依赖同步、备份旧代码原子切换及健康探活（探活失败自动回滚旧版）。手动回滚命令：附加 `--rollback --restart-service cloudcheck`。
  - 如需允许 Web 端直接一键重启升级，部署时可设置 `ENABLE_WEB_OTA=1 sudo -E bash scripts/vm/setup_linux_vm.sh`。
- **Docker 只读容器（`read_only: true`）**：容器内禁止自改代码以维持安全加固，发现新版后通过管理员告警推送提醒，并在 `/admin#ota` 提供宿主机一键升级命令 `bash scripts/server/docker_ota_upgrade.sh`。
- **自动化发布轨道**：推送 `win-v*` Tag 触发 `.github/workflows/release-windows.yml` 更新 `deploy/windows/update-manifest.json`；推送 `server-v*` Tag 触发 `.github/workflows/release-server.yml` 打包 `cloudcheck-server-<tag>.tar.gz` 并更新 `server/update-manifest.json`。

---

## 七、常见排错 FAQ

- **Q1：本机 `http://127.0.0.1:8100` 登录成功却立即提示未登录 / CSRF 校验失败？**
  - 本地明文 HTTP 调试必须设置 `RUN_MODE=self_hosted` 且 `COOKIE_SECURE=false`。
- **Q2：提交表单报 `csrf_origin_mismatch`（403）？**
  - 核对 `.env.server` 中 `PUBLIC_BASE_URL` 是否与浏览器地址栏协议+域名完全一致，且 Nginx 正确透传 `Host`、`X-Forwarded-Host` 与 `X-Forwarded-Proto`。
- **Q3：Docker 容器反复重启提示 `PermissionError` 或 `readonly database`？**
  - 容器以非 root UID `10001` 运行，请在宿主机执行 `chown -R 10001:10001 data` 后重启。
- **Q4：WSL2 内执行脚本提示 `$'\r': command not found`？**
  - 仓库 `.sh` 脚本均保持 Unix LF 行尾；从 Windows 调用推荐使用 `scripts/vm/setup_wsl_from_windows.ps1`（自动 Base64 传输，规避 CRLF）。
- **Q5：管理员登录 `/admin` 提示锁定 15 分钟？**
  - 单 IP 连续输错 5 次触发内存限流保护。核对 `.env.server` 的 `SERVER_ADMIN_TOKEN` 后等待冷却结束，或重启服务重置。
- **Q6：账号状态变成 `auth_invalid`？**
  - 上游单账号单设备互斥；如在官方 App 重新登录，需在个人面板「重新短信登录」或「更新迁移 JSON」恢复。
