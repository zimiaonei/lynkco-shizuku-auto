#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
轻云签 · CloudCheck Docker 只读容器零提权热更新启动解析器（纯标准库）。

工作原理：
- 镜像内 `/app` 保持 `read_only: true` 不可变；
- 持久化可写目录 `/app/data/ota_live/releases/<release_id>/` 存放经 SHA-256 与语法/依赖/导入
  校验通过的新版代码覆写层，由 `active.json` 原子切换指针；
- 容器启动时若发现 `active.json` 指向合法且严格高于镜像内置 `/app` 版本的覆写层，
  自动切换至该覆写层启动 `uvicorn`；若镜像已升级至更新版本（`baked >= overlay`），
  自动退役旧覆写层回落镜像内置代码；
- 若新覆写层启动后 20 秒内异常崩溃，由 `docker_entrypoint.sh` 调用 `--rollback-on-crash`
  自动回滚至 `previous_release` 或镜像内置 `/app`。
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sys
from typing import Any, Mapping

DEFAULT_BAKED_APP_DIR = "/app"
DEFAULT_DATA_DIR = "/app/data"
UVICORN_ARGS: list[str] = [
    "uvicorn",
    "server.main:app",
    "--host",
    "0.0.0.0",
    "--port",
    "8100",
    "--workers",
    "1",
    "--proxy-headers",
    "--forwarded-allow-ips=127.0.0.1,172.16.0.0/12,10.0.0.0/8,192.168.0.0/16",
    "--no-server-header",
]

_VERSION_PREFIXES = ("server-v", "win-v", "ios-v", "v", "V")
_APP_VERSION_RE = re.compile(r"""(?m)^\s*APP_VERSION\s*=\s*["']([^"']+)["']""")
_SEMVER_RE = re.compile(
    r"^(?P<major>\d+)\.(?P<minor>\d+)\.(?P<patch>\d+)"
    r"(?:-(?P<pre>[0-9A-Za-z.-]+))?"
    r"(?:\+[0-9A-Za-z.-]+)?$"
)
_SAFE_RELEASE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def _normalize_version(raw: str) -> str:
    cleaned = str(raw or "").strip()
    for prefix in _VERSION_PREFIXES:
        if cleaned.startswith(prefix):
            cleaned = cleaned[len(prefix) :]
            break
    return cleaned.strip()


def _parse_semver(raw: str) -> tuple[tuple[int, int, int], tuple[tuple[int, int | str], ...]]:
    cleaned = _normalize_version(raw)
    match = _SEMVER_RE.fullmatch(cleaned)
    if not match:
        raise ValueError(f"非法版本号：{raw!r}")
    core = (int(match.group("major")), int(match.group("minor")), int(match.group("patch")))
    raw_pre = match.group("pre")
    pre: list[tuple[int, int | str]] = []
    if raw_pre:
        for part in raw_pre.split("."):
            if part.isdigit():
                pre.append((0, int(part)))
            else:
                pre.append((1, part))
    return core, tuple(pre)


def compare_semver(left: str, right: str) -> int:
    """比较两个 SemVer：left > right 返回 1，相等返回 0，小于返回 -1。"""
    lcore, lpre = _parse_semver(left)
    rcore, rpre = _parse_semver(right)
    if lcore != rcore:
        return 1 if lcore > rcore else -1
    if not lpre and not rpre:
        return 0
    if not lpre:
        return 1
    if not rpre:
        return -1
    for lt, rt in zip(lpre, rpre):
        if lt == rt:
            continue
        if lt[0] != rt[0]:
            return -1 if lt[0] < rt[0] else 1
        return -1 if lt[1] < rt[1] else 1  # type: ignore[operator]
    if len(lpre) == len(rpre):
        return 0
    return 1 if len(lpre) > len(rpre) else -1


def extract_app_version(app_root: Path) -> str:
    """从 `<app_root>/server/version.py` 正则提取 `APP_VERSION`。"""
    ver_file = app_root / "server" / "version.py"
    if not ver_file.is_file():
        return ""
    try:
        content = ver_file.read_text(encoding="utf-8")
    except OSError:
        return ""
    match = _APP_VERSION_RE.search(content)
    return _normalize_version(match.group(1)) if match else ""


def _validate_release_id(raw: Any) -> str:
    cleaned = str(raw or "").strip()
    if not cleaned or ".." in cleaned or not _SAFE_RELEASE_ID_RE.fullmatch(cleaned):
        return ""
    return cleaned


def validate_overlay_dir(overlay_dir: Path, data_dir: Path) -> bool:
    """校验覆写层目录严格位于 `<data_dir>/ota_live/releases/` 内且包含核心入口文件。"""
    try:
        releases_root = (data_dir / "ota_live" / "releases").resolve()
        resolved = overlay_dir.resolve()
        if resolved == releases_root or not resolved.is_relative_to(releases_root):
            return False
    except OSError:
        return False
    return (
        resolved.is_dir()
        and (resolved / "server" / "main.py").is_file()
        and (resolved / "server" / "version.py").is_file()
    )


def _atomic_write_json(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.tmp_{os.getpid()}")
    raw = json.dumps(dict(payload), ensure_ascii=False, indent=2) + "\n"
    with tmp_path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(raw)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp_path, path)


def _remove_file_quiet(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


def _read_json_dict(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
        return parsed if isinstance(parsed, dict) else None
    except (OSError, json.JSONDecodeError, ValueError):
        return None


def resolve_boot_target(*, baked_dir: Path, data_dir: Path) -> tuple[Path, str | None, str]:
    """
    解析本次启动使用的代码目录：返回 `(target_dir, active_release_or_None, version)`。
    若无有效覆写层，或镜像内置版本已 >= 覆写层版本，自动清理旧 `active.json` 并回落 `baked_dir`。
    """
    baked_dir = Path(baked_dir).resolve()
    data_dir = Path(data_dir).resolve()
    baked_ver = extract_app_version(baked_dir)
    ota_live_dir = data_dir / "ota_live"
    active_file = ota_live_dir / "active.json"
    releases_dir = ota_live_dir / "releases"

    if not active_file.is_file():
        return baked_dir, None, baked_ver

    data = _read_json_dict(active_file)
    if not data:
        _remove_file_quiet(active_file)
        return baked_dir, None, baked_ver

    active_release = _validate_release_id(data.get("active_release"))
    if not active_release:
        _remove_file_quiet(active_file)
        return baked_dir, None, baked_ver

    overlay_dir = releases_dir / active_release
    if not validate_overlay_dir(overlay_dir, data_dir):
        _remove_file_quiet(active_file)
        return baked_dir, None, baked_ver

    overlay_ver = extract_app_version(overlay_dir)
    if not overlay_ver:
        _remove_file_quiet(active_file)
        return baked_dir, None, baked_ver

    if baked_ver:
        try:
            cmp_val = compare_semver(overlay_ver, baked_ver)
        except ValueError:
            _remove_file_quiet(active_file)
            return baked_dir, None, baked_ver
        if cmp_val <= 0:
            _remove_file_quiet(active_file)
            return baked_dir, None, baked_ver

    return overlay_dir.resolve(), active_release, overlay_ver


def rollback_active_overlay(*, baked_dir: Path, data_dir: Path) -> bool:
    """
    启动崩溃自动回滚：
    - 若当前处于覆写层，尝试切回合法且高于镜像内置版本的 `previous_release`；
    - 否则删除 `active.json` 回落镜像内置 `/app`；
    - 若本已运行于镜像内置 `/app`（无 `active.json`），返回 `False`。
    """
    baked_dir = Path(baked_dir).resolve()
    data_dir = Path(data_dir).resolve()
    baked_ver = extract_app_version(baked_dir)
    ota_live_dir = data_dir / "ota_live"
    active_file = ota_live_dir / "active.json"
    releases_dir = ota_live_dir / "releases"

    if not active_file.is_file():
        return False

    data = _read_json_dict(active_file) or {}
    failed_release = _validate_release_id(data.get("active_release"))
    previous_release = _validate_release_id(data.get("previous_release"))
    now_iso = datetime.now(timezone.utc).isoformat()

    restored_to = "baked"
    restored_version = baked_ver
    restored_prev = False

    if previous_release and previous_release != failed_release:
        prev_dir = releases_dir / previous_release
        if validate_overlay_dir(prev_dir, data_dir):
            prev_ver = extract_app_version(prev_dir)
            newer_than_baked = True
            if baked_ver and prev_ver:
                try:
                    newer_than_baked = compare_semver(prev_ver, baked_ver) > 0
                except ValueError:
                    newer_than_baked = False
            if prev_ver and newer_than_baked:
                _atomic_write_json(
                    active_file,
                    {
                        "active_release": previous_release,
                        "previous_release": "",
                        "version": prev_ver,
                        "rolled_back_from": failed_release,
                        "updated_at": now_iso,
                    },
                )
                restored_to = previous_release
                restored_version = prev_ver
                restored_prev = True

    if not restored_prev:
        _remove_file_quiet(active_file)

    try:
        _atomic_write_json(
            ota_live_dir / "last_rollback.json",
            {
                "rolled_back_at": now_iso,
                "failed_release": failed_release,
                "restored_to": restored_to,
                "restored_version": restored_version,
            },
        )
    except OSError:
        pass
    return True


def build_uvicorn_exec_env(
    target_dir: Path,
    *,
    baked_dir: Path,
    active_release: str | None,
    base_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """构造传递给 `uvicorn` 子进程的环境变量（启用 Docker OTA 覆写层标识并前置 PYTHONPATH）。"""
    env = dict(os.environ if base_env is None else base_env)
    target_str = str(Path(target_dir).resolve())
    existing_pp = env.get("PYTHONPATH", "")
    pp_parts = [p for p in existing_pp.split(os.pathsep) if p and p != target_str]
    env["PYTHONPATH"] = os.pathsep.join([target_str, *pp_parts])
    env["CLOUDCHECK_DOCKER_OTA_OVERLAY"] = "1"
    env["CLOUDCHECK_BAKED_APP_DIR"] = str(Path(baked_dir).resolve())
    env["CLOUDCHECK_ACTIVE_OVERLAY_RELEASE"] = str(active_release or "")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CloudCheck Docker read-only overlay boot resolver")
    parser.add_argument(
        "--baked-dir",
        default=os.environ.get("CLOUDCHECK_BAKED_APP_DIR", DEFAULT_BAKED_APP_DIR),
    )
    parser.add_argument(
        "--data-dir",
        default=os.environ.get("SERVER_DATA_DIR", DEFAULT_DATA_DIR),
    )
    parser.add_argument(
        "--rollback-on-crash",
        action="store_true",
        help="Roll back active overlay after an early crash (exit 0 if rolled back, 1 if already baked)",
    )
    args = parser.parse_args(argv)
    baked_dir = Path(args.baked_dir)
    data_dir = Path(args.data_dir)

    if args.rollback_on_crash:
        rolled = rollback_active_overlay(baked_dir=baked_dir, data_dir=data_dir)
        if rolled:
            print("[docker_boot] 已自动回滚异常覆写层，准备重新启动。", file=sys.stderr, flush=True)
            return 0
        print("[docker_boot] 当前已运行在镜像内置代码，无需回滚。", file=sys.stderr, flush=True)
        return 1

    target_dir, active_release, version = resolve_boot_target(
        baked_dir=baked_dir,
        data_dir=data_dir,
    )
    mode_desc = f"overlay={active_release}" if active_release else "baked"
    print(
        f"[docker_boot] 启动 CloudCheck v{version or 'unknown'} ({mode_desc}, cwd={target_dir})",
        file=sys.stderr,
        flush=True,
    )
    env = build_uvicorn_exec_env(
        target_dir,
        baked_dir=baked_dir,
        active_release=active_release,
    )
    os.chdir(str(target_dir))
    os.execve(
        sys.executable,
        [sys.executable, "-m", *UVICORN_ARGS],
        env,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
