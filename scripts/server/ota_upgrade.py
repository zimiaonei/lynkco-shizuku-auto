#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
轻云签 · CloudCheck 宿主机 Linux 服务端 CLI 在线 OTA 升级与回滚工具：
- --check            走 7 路多镜像检查服务器最新版
- --apply            复用 data/ota_cache/ 缓存或下载校验 -> SQLite 热备 -> 安全解压 ->
                     compileall 预检 -> 按需 pip 更新 -> 原子切换代码 -> 可选重启 systemd 并探活（失败自动回滚）
- --rollback         一键回滚到最近一次 data/ota_backups/code_pre_* 备份
"""
from __future__ import annotations

import argparse
from pathlib import Path
import subprocess
import sys
import time
import urllib.request

_DEFAULT_ROOT = Path(__file__).resolve().parents[2]
if str(_DEFAULT_ROOT) not in sys.path:
    sys.path.insert(0, str(_DEFAULT_ROOT))

from server.config import ServerConfig, load_server_config  # noqa: E402
from server.db import Database  # noqa: E402
from server.services.ota_service import OtaUpdateService, rollback_code_backup  # noqa: E402
from server.version import APP_VERSION  # noqa: E402


def _wait_health(health_url: str, *, timeout_sec: float = 25.0) -> bool:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(health_url, timeout=3) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.5)
    return False


def _latest_code_backup(backup_dir: Path) -> Path | None:
    if not backup_dir.is_dir():
        return None
    backups = sorted(
        (p for p in backup_dir.iterdir() if p.is_dir() and p.name.startswith("code_pre_")),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    return backups[0] if backups else None


def _restart_systemd_service(service_name: str) -> None:
    subprocess.run(["systemctl", "restart", service_name], check=True)


def run_cli(
    argv: list[str] | None = None,
    *,
    service: OtaUpdateService | None = None,
    restart_fn=None,
    health_fn=None,
) -> int:
    parser = argparse.ArgumentParser(description="CloudCheck Linux server OTA upgrader")
    parser.add_argument("--install-dir", default=str(_DEFAULT_ROOT), help="CloudCheck install root directory")
    parser.add_argument("--data-dir", default="", help="Override data directory (default: <install-dir>/data)")
    parser.add_argument("--pip-index-url", default="", help="Optional PyPI mirror index URL")
    parser.add_argument("--restart-service", default="", help="Optional systemd service name to restart after apply/rollback")
    parser.add_argument("--health-url", default="http://127.0.0.1:8100/api/health", help="Health check URL after restart")
    parser.add_argument("--force", action="store_true", help="Allow applying even if current directory has .git")

    action_group = parser.add_mutually_exclusive_group(required=True)
    action_group.add_argument("--check", action="store_true", help="Check latest server version via 7 mirrors")
    action_group.add_argument("--apply", action="store_true", help="Download, backup SQLite & code, and apply update")
    action_group.add_argument("--rollback", action="store_true", help="Rollback to latest code backup")
    args = parser.parse_args(argv)

    install_root = Path(args.install_dir).resolve()
    data_dir = Path(args.data_dir).resolve() if args.data_dir else (install_root / "data")
    if args.pip_index_url:
        import os

        os.environ["PIP_INDEX_URL"] = args.pip_index_url.strip()

    if service is None:
        env = {
            "RUN_MODE": "self_hosted",
            "SERVER_MASTER_KEY": (b"\x01" * 32).hex(),
            "SERVER_ADMIN_TOKEN": "cli-ota-ephemeral-token-placeholder",
            "SERVER_DATA_DIR": str(data_dir),
        }
        cfg: ServerConfig = load_server_config(env)
        db = Database(cfg.db_path)
        db.init_schema()
        service = OtaUpdateService(
            cfg,
            db,
            install_root=install_root,
            runtime_mode="linux_systemd",
            current_version=APP_VERSION,
        )

    restart_cb = restart_fn if restart_fn is not None else _restart_systemd_service
    health_cb = health_fn if health_fn is not None else _wait_health

    if args.rollback:
        latest = _latest_code_backup(service.backup_dir)
        if latest is None:
            print(f"[ERR] 未在 {service.backup_dir} 找到可回滚的代码备份。")
            return 1
        rollback_code_backup(install_root, latest)
        print(f"[OK] 已回滚代码至：{latest}")
        if args.restart_service:
            restart_cb(args.restart_service)
            ok = health_cb(args.health_url)
            print(f"[INFO] 服务重启后健康检查：{'通过' if ok else '未通过'}")
            return 0 if ok else 2
        return 0

    status = service.check_for_update(channel="server", trigger="manual")
    latest_ver = status.get("latest_version") or ""
    if args.check:
        print(f"当前版本：v{status['current_version']} | 最新版本：v{latest_ver} | 来源：{status.get('source_mirror')}")
        if status.get("update_available"):
            notes = (status.get("manifest") or {}).get("releaseNotes") or ""
            print("发现可用更新！")
            if notes:
                print(notes)
            return 0
        print("当前已是最新版本。")
        return 0

    if (install_root / ".git").exists() and not args.force:
        print("[ERR] 检测到 .git 目录，已中止自动覆盖。请改用 git pull --ff-only 或附加 --force。")
        return 1

    if not status.get("update_available"):
        print(f"[OK] 当前已是最新版本（v{status['current_version']}），无需升级。")
        return 0

    manifest = status["manifest"]
    result = service.apply_server_update(manifest, auto_restart=False)
    print(
        f"[OK] 已应用 v{result['target_version']}（SQLite 热备：{result['backup_db_path']}，"
        f"代码备份：{result['backup_code_path']}，来源：{result['mirror_name']}）"
    )

    if args.restart_service:
        restart_cb(args.restart_service)
        if not health_cb(args.health_url):
            print("[WARN] 升级后健康检查未通过，正在自动回滚旧代码…")
            rollback_code_backup(install_root, Path(result["backup_code_path"]))
            restart_cb(args.restart_service)
            print("[ERR] 已自动回滚并重新启动旧版本。")
            return 2
        print(f"[OK] 服务 {args.restart_service} 重启并通过健康检查：{args.health_url}")
    return 0


def main(argv: list[str] | None = None) -> int:
    try:
        return run_cli(argv)
    except Exception as exc:
        print(f"[ERR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
