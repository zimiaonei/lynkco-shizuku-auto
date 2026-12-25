# -*- coding: utf-8 -*-
"""
轻云签 · CloudCheck 在线 OTA 服务层（双轨道：Windows 桌面 EXE / Web 服务端 tarball）：
- 7 路作者可控多镜像清单拉取（腾讯 CNB -> GitCode -> jsDelivr 4 节点 -> GitHub Raw）；
- 强制 HTTPS、防降级重定向、阻断云元数据主机、拒绝 HTML 错误页与体量炸弹；
- 流式校验魔数、字节数与 SHA-256，复用已校验本地缓存，支持 cancel_event 秒取消；
- Windows 桌面版：生成 UTF-8-BOM 无黑框 PowerShell Updater Helper，Base64 传参、复验 SHA-256、
  备份旧 EXE、原地替换并自动回滚/重启；
- Linux 服务端：TarSlip/symlink 防护白名单解压、SQLite 在线热备份、`compileall` 语法预检、
  按需 pip 依赖同步、备份旧代码原子切换与失败自动回滚；
- 只读 Docker / 只读 systemd / Git 源码工作区自动降级为提醒 + 一键复制宿主机安全升级命令。
"""
from __future__ import annotations

import ast
import base64
import compileall
from datetime import datetime
import hashlib
from importlib import metadata as importlib_metadata
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from typing import Any, Callable, Mapping
from urllib.parse import urlparse

from loguru import logger
import requests

from server.config import ServerConfig, _check_not_cloud_metadata_host, now_shanghai
from server.db import Database
from server.version import (
    APP_VERSION,
    DESKTOP_MANIFEST_PATH,
    RELEASES_PAGE_URL,
    SERVER_MANIFEST_PATH,
    build_manifest_mirrors,
    detect_runtime_mode,
    is_newer_version,
    normalize_version_str,
)
from src.lynkco.common import redact_text

AUTO_CHECK_INTERVAL_SEC = 24 * 3600.0
MAX_MANIFEST_BYTES = 128 * 1024
MAX_EXE_BYTES = 150 * 1024 * 1024
MAX_SERVER_TAR_BYTES = 30 * 1024 * 1024
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]")
_REQ_LINE_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(.*)$")
_USER_AGENT = "CloudCheck-OTA/1.0"

_ALLOWED_CHANNELS = ("auto", "windows_desktop", "server")
_SETTING_AUTO_CHECK = "ota_auto_check_enabled"
_SETTING_NOTIFY_ADMIN = "ota_notify_admin_on_update"
_SETTING_LAST_CHECK_AT = "ota_last_check_at"
_SETTING_LAST_CHECK_JSON = "ota_last_check_json"
_SETTING_NOTIFIED_VERSION = "ota_notified_version"
_SETTING_LAST_APPLY_RESULT = "ota_last_apply_result"

_CREATE_NO_WINDOW = 0x08000000
_DETACHED_PROCESS = 0x00000008


def _is_truthy(raw: str, default: bool = True) -> bool:
    cleaned = str(raw or "").strip().lower()
    if not cleaned:
        return default
    return cleaned in ("1", "true", "yes", "on")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(64 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest().lower()


def validate_ota_url(url: str, *, allow_insecure_for_test: bool = False) -> str:
    """校验 OTA 源 URL：强制 HTTPS（测试可放宽）并阻断内嵌凭据、控制符与云元数据主机。"""
    cleaned = str(url or "").strip()
    if not cleaned:
        raise ValueError("OTA URL 不能为空")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("OTA URL 包含非法空白或控制字符")
    parsed = urlparse(cleaned)
    scheme = (parsed.scheme or "").lower()
    if scheme != "https" and not (allow_insecure_for_test and scheme == "http"):
        raise ValueError(f"OTA URL 仅允许 HTTPS 协议：{scheme}")
    if parsed.username or parsed.password or "@" in parsed.netloc:
        raise ValueError("OTA URL 不允许携带内嵌凭据")
    if not parsed.hostname:
        raise ValueError("OTA URL 缺少有效主机名")
    _check_not_cloud_metadata_host(parsed.hostname)
    return cleaned


def sanitize_artifact_filename(raw_name: str, *, target: str, version: str) -> str:
    base = str(raw_name or "").replace("\\", "/").rsplit("/", 1)[-1].strip()
    cleaned = _SAFE_FILENAME_RE.sub("_", base).lstrip(".")
    expected_ext = ".exe" if target == "windows_desktop" else ".tar.gz"
    if cleaned.lower().endswith(expected_ext) and len(cleaned) > len(expected_ext):
        return cleaned
    safe_ver = _SAFE_FILENAME_RE.sub("_", normalize_version_str(version)) or "latest"
    if target == "windows_desktop":
        return f"CloudCheck-win-v{safe_ver}-win64.exe"
    return f"cloudcheck-server-server-v{safe_ver}.tar.gz"


def validate_manifest(
    raw: Any,
    *,
    expected_target: str,
    allow_insecure_for_test: bool = False,
) -> dict[str, Any]:
    """严格校验 OTA 清单 Schema 与全部下载镜像 URL。"""
    if not isinstance(raw, dict):
        raise ValueError("更新清单不是 JSON 对象")
    if int(raw.get("schemaVersion") or 0) != 1:
        raise ValueError(f"不支持的更新清单版本：{raw.get('schemaVersion')!r}")
    target = str(raw.get("target") or "").strip().lower()
    if target != expected_target:
        raise ValueError(f"更新清单目标不匹配（期望 {expected_target}，实际 {target!r}）")

    version = normalize_version_str(str(raw.get("version") or ""))
    if not version:
        raise ValueError("更新清单缺少有效版本号")
    # 强制校验为合法 SemVer
    if not is_newer_version(version, "0.0.0") and version != "0.0.0":
        raise ValueError(f"更新清单版本号不是合法 SemVer：{version!r}")

    sha256 = str(raw.get("sha256") or "").strip().lower()
    if not _SHA256_RE.fullmatch(sha256):
        raise ValueError("更新清单 SHA-256 格式无效")

    size_bytes = int(raw.get("bytes") or 0)
    max_limit = MAX_EXE_BYTES if target == "windows_desktop" else MAX_SERVER_TAR_BYTES
    if size_bytes < 0 or size_bytes > max_limit:
        raise ValueError(f"更新清单文件体积超出安全上限：{size_bytes}")

    raw_mirrors = raw.get("mirrors")
    if not isinstance(raw_mirrors, list) or not raw_mirrors:
        raise ValueError("更新清单缺少下载镜像列表")

    valid_mirrors: list[dict[str, str]] = []
    for item in raw_mirrors:
        if not isinstance(item, dict):
            continue
        raw_url = str(item.get("url") or "").strip()
        if not raw_url:
            continue
        try:
            checked_url = validate_ota_url(
                raw_url, allow_insecure_for_test=allow_insecure_for_test
            )
        except ValueError:
            continue
        valid_mirrors.append(
            {
                "id": str(item.get("id") or "mirror").strip(),
                "name": str(item.get("name") or item.get("id") or "镜像源").strip(),
                "region": str(item.get("region") or "global").strip(),
                "url": checked_url,
            }
        )
    if not valid_mirrors:
        raise ValueError("更新清单未提供任何有效的 HTTPS 下载源")

    artifact_raw = str(
        raw.get("artifactFile")
        or raw.get("exeFile")
        or raw.get("packageFile")
        or ""
    )
    artifact_file = sanitize_artifact_filename(artifact_raw, target=target, version=version)

    normalized: dict[str, Any] = {
        "schemaVersion": 1,
        "target": target,
        "version": version,
        "tag": str(raw.get("tag") or "").strip()
        or (f"win-v{version}" if target == "windows_desktop" else f"server-v{version}"),
        "publishedAtIso": str(raw.get("publishedAtIso") or "").strip(),
        "releaseNotes": str(raw.get("releaseNotes") or "").strip(),
        "artifactFile": artifact_file,
        "sha256": sha256,
        "bytes": size_bytes,
        "mirrors": valid_mirrors,
    }
    if target == "windows_desktop":
        normalized["minOs"] = str(raw.get("minOs") or "Windows 10 x64").strip()
        normalized["exeFile"] = artifact_file
    else:
        normalized["minPython"] = str(raw.get("minPython") or "3.12").strip()
        normalized["packageFile"] = artifact_file
        normalized["requirementsSha256"] = str(raw.get("requirementsSha256") or "").strip().lower()
    return normalized


def _is_dir_writable(path: Path) -> bool:
    if not path.is_dir():
        return False
    probe = path / f".cc_ota_probe_{os.getpid()}_{threading.get_ident()}_{int(time.time() * 1000)}"
    try:
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return True
    except OSError:
        try:
            probe.unlink(missing_ok=True)
        except OSError:
            pass
        return False


def _is_allowed_bundle_relpath(raw_name: str) -> str:
    """
    校验 server tarball 内单个文件路径是否安全且位于严格白名单内。
    拒绝绝对路径、反斜杠、`..`、`.env*`、`data/`、`backups/` 与 `server/tests/`。
    """
    if not raw_name or "\x00" in raw_name or "\\" in raw_name:
        raise ValueError(f"压缩包包含非法路径：{raw_name!r}")
    if raw_name.startswith("/") or re.match(r"^[A-Za-z]:", raw_name):
        raise ValueError(f"压缩包包含绝对路径：{raw_name!r}")

    pure = PurePosixPath(raw_name)
    parts = pure.parts
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"压缩包包含路径穿越段：{raw_name!r}")

    norm = "/".join(parts)
    if any(part.startswith(".env") for part in parts):
        raise ValueError(f"禁止覆盖环境配置文件：{norm}")
    if parts[0] in ("data", "backups", ".git"):
        raise ValueError(f"禁止覆盖运行态或版本库目录：{norm}")
    if norm.startswith("server/tests/") or norm == "server/tests":
        raise ValueError(f"禁止写入测试目录：{norm}")

    allowed = (
        norm == "src/__init__.py"
        or norm.startswith("src/lynkco/")
        or norm.startswith("server/")
        or norm == "requirements-server.txt"
        or norm == "scripts/server/ota_upgrade.py"
    )
    if not allowed:
        raise ValueError(f"压缩包包含非白名单路径：{norm}")
    return norm


def backup_sqlite_database(db_path: Path, backup_dir: Path, *, tag: str = "") -> Path:
    """使用 SQLite Online Backup API 对主库做一致性热备份。"""
    if not db_path.is_file():
        raise FileNotFoundError(f"SQLite 数据库不存在：{db_path}")
    backup_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_tag = _SAFE_FILENAME_RE.sub("_", normalize_version_str(tag) or "unknown")
    dest = backup_dir / f"lynkco_server_pre_{safe_tag}_{ts}.db"

    src_conn = sqlite3.connect(str(db_path), timeout=30.0)
    dst_conn = sqlite3.connect(str(dest), timeout=30.0)
    try:
        src_conn.backup(dst_conn)
    finally:
        dst_conn.close()
        src_conn.close()
    return dest


def safe_extract_server_bundle(tar_path: Path, staging_dir: Path) -> list[str]:
    """严格防 TarSlip/symlink/硬链接/非白名单解压 server `.tar.gz` 到临时 staging 目录。"""
    if staging_dir.exists():
        shutil.rmtree(staging_dir)
    staging_dir.mkdir(parents=True, exist_ok=True)
    staging_root = staging_dir.resolve()
    extracted: list[str] = []

    with tarfile.open(str(tar_path), mode="r:gz") as tf:
        for member in tf.getmembers():
            if member.isdir():
                # 仅检查目录名合法性，文件写出时自动建目录
                raw_dir = member.name.rstrip("/")
                if raw_dir in ("src", "src/lynkco", "server", "scripts", "scripts/server"):
                    continue
                _is_allowed_bundle_relpath(raw_dir)
                continue
            if not member.isfile():
                raise ValueError(f"压缩包拒绝非普通文件（symlink/hardlink/device）：{member.name!r}")
            rel_norm = _is_allowed_bundle_relpath(member.name)
            dest = (staging_root / rel_norm).resolve()
            if not str(dest).startswith(str(staging_root) + os.sep):
                raise ValueError(f"压缩包路径逃逸检测失败：{member.name!r}")
            dest.parent.mkdir(parents=True, exist_ok=True)
            src_fh = tf.extractfile(member)
            if src_fh is None:
                raise ValueError(f"无法读取压缩包条目：{member.name!r}")
            with src_fh, dest.open("wb") as out_fh:
                shutil.copyfileobj(src_fh, out_fh, length=64 * 1024)
            extracted.append(rel_norm)

    if not extracted:
        raise ValueError("压缩包为空，未解压出任何有效文件")
    if "server/main.py" not in extracted and not any(p.startswith("server/") for p in extracted):
        raise ValueError("压缩包缺少 server/ 核心文件")
    return extracted


def _backup_and_swap_code(
    install_root: Path,
    staging_dir: Path,
    backup_dir: Path,
    *,
    tag: str = "",
) -> Path:
    """
    先备份当前代码树至 `backup_dir/code_pre_<tag>_<ts>`，再原子级替换白名单目录与文件。
    任一写入步骤失败时自动回滚至备份。
    """
    backup_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_tag = _SAFE_FILENAME_RE.sub("_", normalize_version_str(tag) or "unknown")
    code_backup = backup_dir / f"code_pre_{safe_tag}_{ts}"
    code_backup.mkdir(parents=True, exist_ok=True)

    swapped_dirs: list[str] = []
    swapped_files: list[str] = []
    try:
        # 1. 备份当前存在的目录与文件
        for rel_dir in ("src/lynkco", "server"):
            cur = install_root / rel_dir
            if cur.is_dir():
                dst_bak = code_backup / rel_dir
                dst_bak.parent.mkdir(parents=True, exist_ok=True)
                shutil.copytree(
                    cur,
                    dst_bak,
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
                )
        for rel_file in ("src/__init__.py", "requirements-server.txt", "scripts/server/ota_upgrade.py"):
            cur = install_root / rel_file
            if cur.is_file():
                dst_bak = code_backup / rel_file
                dst_bak.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(cur, dst_bak)

        # 2. 替换目录（保留旧 server/tests 若存在，避免开发环境误删）
        for rel_dir in ("src/lynkco", "server"):
            staged_dir = staging_dir / rel_dir
            if not staged_dir.is_dir():
                continue
            target_dir = install_root / rel_dir
            target_dir.parent.mkdir(parents=True, exist_ok=True)
            old_tests: Path | None = None
            tmp_old = install_root / f".{target_dir.name}.ota_old_{ts}"
            tmp_new = install_root / f".{target_dir.name}.ota_new_{ts}"
            if tmp_new.exists():
                shutil.rmtree(tmp_new)
            shutil.copytree(staged_dir, tmp_new)
            if rel_dir == "server" and (target_dir / "tests").is_dir():
                old_tests = target_dir / "tests"
                shutil.copytree(old_tests, tmp_new / "tests")
            if target_dir.exists():
                if tmp_old.exists():
                    shutil.rmtree(tmp_old)
                os.replace(target_dir, tmp_old)
            os.replace(tmp_new, target_dir)
            swapped_dirs.append(rel_dir)
            if tmp_old.exists():
                shutil.rmtree(tmp_old, ignore_errors=True)

        # 3. 原子替换白名单单文件
        for rel_file in ("src/__init__.py", "requirements-server.txt", "scripts/server/ota_upgrade.py"):
            staged_file = staging_dir / rel_file
            if not staged_file.is_file():
                continue
            target_file = install_root / rel_file
            target_file.parent.mkdir(parents=True, exist_ok=True)
            tmp_file = target_file.with_name(f".{target_file.name}.ota_tmp_{ts}")
            shutil.copy2(staged_file, tmp_file)
            os.replace(tmp_file, target_file)
            swapped_files.append(rel_file)

        return code_backup
    except Exception:
        rollback_code_backup(install_root, code_backup)
        raise


def _parse_loose_version_tuple(raw: str) -> tuple[int, ...] | None:
    cleaned = str(raw or "").strip()
    if not cleaned:
        return None
    parts = cleaned.split(".")
    nums: list[int] = []
    for part in parts:
        match = re.match(r"^(\d+)", part)
        if not match:
            return None
        nums.append(int(match.group(1)))
    return tuple(nums) if nums else None


def _check_docker_overlay_requirements(staged_req: Path, baked_dir: Path) -> list[str]:
    """
    校验 Docker 覆写层 `requirements-server.txt` 是否与镜像内置环境兼容。
    返回不兼容/缺失依赖的可读描述列表；空列表表示可安全热更新。
    """
    if not staged_req.is_file():
        return []
    staged_bytes = staged_req.read_bytes().replace(b"\r\n", b"\n").strip()
    baked_req = baked_dir / "requirements-server.txt"
    if baked_req.is_file():
        baked_bytes = baked_req.read_bytes().replace(b"\r\n", b"\n").strip()
        if staged_bytes == baked_bytes:
            return []

    mismatches: list[str] = []
    for raw_line in staged_bytes.decode("utf-8", errors="replace").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        # 剥离环境标记（如 ; python_version >= "3.12"）
        spec_part = line.split(";", 1)[0].strip()
        match = _REQ_LINE_RE.fullmatch(spec_part)
        if not match:
            mismatches.append(f"无法解析依赖声明：{spec_part}")
            continue
        pkg_name = match.group(1)
        constraints = match.group(2).strip()
        try:
            installed_ver = importlib_metadata.version(pkg_name)
        except importlib_metadata.PackageNotFoundError:
            mismatches.append(f"缺少依赖包 {pkg_name}（需重建镜像）")
            continue

        if not constraints:
            continue
        for clause in (c.strip() for c in constraints.split(",") if c.strip()):
            if clause.startswith("==="):
                req_ver = clause[3:].strip()
                if installed_ver != req_ver:
                    mismatches.append(f"{pkg_name} 版本不匹配（镜像 {installed_ver} != 需要 {req_ver}）")
            elif clause.startswith("=="):
                req_ver = clause[2:].strip()
                if installed_ver != req_ver:
                    mismatches.append(f"{pkg_name} 版本不匹配（镜像 {installed_ver} != 需要 {req_ver}）")
            elif clause.startswith(">="):
                req_t = _parse_loose_version_tuple(clause[2:].strip())
                ins_t = _parse_loose_version_tuple(installed_ver)
                if req_t is not None and ins_t is not None and ins_t < req_t:
                    mismatches.append(f"{pkg_name} 版本过低（镜像 {installed_ver} < 需要 {clause[2:].strip()}）")
            elif clause.startswith(">"):
                req_t = _parse_loose_version_tuple(clause[1:].strip())
                ins_t = _parse_loose_version_tuple(installed_ver)
                if req_t is not None and ins_t is not None and ins_t <= req_t:
                    mismatches.append(f"{pkg_name} 版本不满足（镜像 {installed_ver} <= {clause[1:].strip()}）")
    return mismatches


def _validate_python_syntax_ast(staging_dir: Path) -> None:
    """使用 `ast.parse` 预检全部 `.py` 语法（兼容 `PYTHONDONTWRITEBYTECODE=1`）。"""
    for sub in ("src", "server"):
        target_sub = staging_dir / sub
        if not target_sub.is_dir():
            continue
        for py_file in sorted(target_sub.rglob("*.py")):
            source = py_file.read_text(encoding="utf-8-sig")
            try:
                ast.parse(source, filename=str(py_file))
            except SyntaxError as exc:
                rel = py_file.relative_to(staging_dir).as_posix()
                raise RuntimeError(f"新版代码语法预检失败（{rel}:{exc.lineno}）：{exc.msg}") from None


def _run_overlay_import_check(staging_dir: Path, expected_version: str) -> None:
    """在独立隔离子进程中预检新版代码可被正常导入且版本号一致。"""
    env = dict(os.environ)
    stage_str = str(staging_dir.resolve())
    existing_pp = env.get("PYTHONPATH", "")
    pp_parts = [p for p in existing_pp.split(os.pathsep) if p and p != stage_str]
    env["PYTHONPATH"] = os.pathsep.join([stage_str, *pp_parts])
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    probe_code = (
        "import sys, server.version, server.main; "
        "v = str(server.version.APP_VERSION).strip(); "
        "exp = sys.argv[1].strip(); "
        "assert v == exp, f'version mismatch: {v} != {exp}'"
    )
    proc = subprocess.run(
        [sys.executable, "-c", probe_code, normalize_version_str(expected_version)],
        cwd=stage_str,
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    if proc.returncode != 0:
        err_tail = (proc.stderr or proc.stdout or "").strip().splitlines()
        summary = err_tail[-1][:200] if err_tail else f"exit={proc.returncode}"
        raise RuntimeError(f"新版代码导入预检失败，已中止切换：{redact_text(summary)}")


def _prune_old_overlay_releases(
    releases_dir: Path,
    *,
    keep_ids: set[str],
    keep_recent: int = 3,
) -> None:
    """清理旧覆写层目录，保留最近 `keep_recent` 个以及 `active_release` / `previous_release`。"""
    if not releases_dir.is_dir():
        return
    dirs = [p for p in releases_dir.iterdir() if p.is_dir()]
    dirs.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    preserved = set(keep_ids)
    for item in dirs[: max(0, int(keep_recent))]:
        preserved.add(item.name)
    for item in dirs:
        if item.name not in preserved:
            shutil.rmtree(item, ignore_errors=True)


def rollback_code_backup(install_root: Path, code_backup: Path) -> None:
    """从 `code_backup` 完整恢复代码目录与白名单单文件。"""
    if not code_backup.is_dir():
        raise FileNotFoundError(f"代码备份目录不存在：{code_backup}")
    for rel_dir in ("src/lynkco", "server"):
        bak = code_backup / rel_dir
        if not bak.is_dir():
            continue
        target = install_root / rel_dir
        tmp_restore = install_root / f".{target.name}.ota_restore_{os.getpid()}"
        if tmp_restore.exists():
            shutil.rmtree(tmp_restore)
        shutil.copytree(bak, tmp_restore)
        if rel_dir == "server" and (target / "tests").is_dir() and not (tmp_restore / "tests").is_dir():
            shutil.copytree(target / "tests", tmp_restore / "tests")
        if target.exists():
            shutil.rmtree(target)
        target.parent.mkdir(parents=True, exist_ok=True)
        os.replace(tmp_restore, target)
    for rel_file in ("src/__init__.py", "requirements-server.txt", "scripts/server/ota_upgrade.py"):
        bak_file = code_backup / rel_file
        if bak_file.is_file():
            target_file = install_root / rel_file
            target_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(bak_file, target_file)


def build_windows_updater_script(
    *,
    pid: int,
    staged_exe: Path,
    current_exe: Path,
    backup_dir: Path,
    expected_sha256: str,
    launch_args: list[str] | None = None,
) -> str:
    """
    生成用于原地升级 Windows `.exe` 的 PowerShell 5.1 无黑框 Updater Helper 脚本。
    - 全英文提示与注释，避免 PS 5.1 本地代码页乱码；
    - 启动参数经 Base64 UTF-8 JSON 传递，彻底避免路径含空格/中文/引号注入；
    - 原地替换前复验 SHA-256 并备份旧 EXE，替换失败自动回滚。
    """
    args_json = json.dumps(list(launch_args or []), ensure_ascii=False)
    args_b64 = base64.b64encode(args_json.encode("utf-8")).decode("ascii")

    def _ps_single_quote(val: str) -> str:
        return "'" + val.replace("'", "''") + "'"

    return "\n".join(
        [
            "$ErrorActionPreference = 'Stop'",
            f"$OldPid = {int(pid)}",
            f"$StagedExe = {_ps_single_quote(str(staged_exe))}",
            f"$CurrentExe = {_ps_single_quote(str(current_exe))}",
            f"$BackupDir = {_ps_single_quote(str(backup_dir))}",
            f"$ExpectedSha256 = {_ps_single_quote(expected_sha256.lower())}",
            f"$ArgsB64 = {_ps_single_quote(args_b64)}",
            "$ScriptPath = $MyInvocation.MyCommand.Path",
            "$LogPath = Join-Path $BackupDir 'win_ota_last.log'",
            "function Write-OtaLog([string]$Msg) {",
            "    try {",
            "        New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null",
            "        $Line = ('{0:o} {1}' -f (Get-Date), $Msg)",
            "        Add-Content -Path $LogPath -Value $Line -Encoding utf8",
            "    } catch {}",
            "}",
            "try {",
            "    Write-OtaLog ('Waiting for old PID ' + $OldPid + ' to exit')",
            "    for ($i = 0; $i -lt 120; $i++) {",
            "        $Proc = Get-Process -Id $OldPid -ErrorAction SilentlyContinue",
            "        if (-not $Proc) { break }",
            "        Start-Sleep -Milliseconds 250",
            "    }",
            "    Start-Sleep -Milliseconds 400",
            "    if (-not (Test-Path -LiteralPath $StagedExe)) {",
            "        throw ('Staged EXE not found: ' + $StagedExe)",
            "    }",
            "    $ActualSha = (Get-FileHash -LiteralPath $StagedExe -Algorithm SHA256).Hash.ToLowerInvariant()",
            "    if ($ActualSha -ne $ExpectedSha256) {",
            "        throw ('SHA-256 mismatch: expected ' + $ExpectedSha256 + ', got ' + $ActualSha)",
            "    }",
            "    New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null",
            "    $Ts = (Get-Date).ToString('yyyyMMdd_HHmmss')",
            "    $BackupExe = Join-Path $BackupDir ('CloudCheck_backup_' + $Ts + '.exe')",
            "    if (Test-Path -LiteralPath $CurrentExe) {",
            "        Copy-Item -LiteralPath $CurrentExe -Destination $BackupExe -Force",
            "        Write-OtaLog ('Backed up old EXE to ' + $BackupExe)",
            "    }",
            "    $Replaced = $false",
            "    for ($attempt = 1; $attempt -le 12; $attempt++) {",
            "        try {",
            "            Copy-Item -LiteralPath $StagedExe -Destination $CurrentExe -Force",
            "            $Replaced = $true",
            "            break",
            "        } catch {",
            "            Write-OtaLog ('Replace attempt ' + $attempt + ' failed: ' + $_.Exception.Message)",
            "            Start-Sleep -Milliseconds 500",
            "        }",
            "    }",
            "    if (-not $Replaced) {",
            "        if (Test-Path -LiteralPath $BackupExe) {",
            "            Copy-Item -LiteralPath $BackupExe -Destination $CurrentExe -Force -ErrorAction SilentlyContinue",
            "        }",
            "        throw 'Failed to replace running executable after 12 attempts'",
            "    }",
            "    $LaunchJson = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($ArgsB64))",
            "    $LaunchArgs = @(ConvertFrom-Json $LaunchJson)",
            "    $WorkDir = Split-Path -Parent $CurrentExe",
            "    Write-OtaLog ('Launching updated EXE: ' + $CurrentExe)",
            "    if ($LaunchArgs.Count -gt 0) {",
            "        Start-Process -FilePath $CurrentExe -ArgumentList $LaunchArgs -WorkingDirectory $WorkDir",
            "    } else {",
            "        Start-Process -FilePath $CurrentExe -WorkingDirectory $WorkDir",
            "    }",
            "} catch {",
            "    Write-OtaLog ('OTA FAILED: ' + $_.Exception.Message)",
            "} finally {",
            "    if ($ScriptPath -and (Test-Path -LiteralPath $ScriptPath)) {",
            "        Remove-Item -LiteralPath $ScriptPath -Force -ErrorAction SilentlyContinue",
            "    }",
            "}",
            "",
        ]
    )


class OtaUpdateService:
    """Server & Windows desktop multi-mirror online OTA service."""

    def __init__(
        self,
        config: ServerConfig,
        db: Database,
        *,
        admin_alert: Any | None = None,
        clock: Callable[[], datetime | float | int] | None = None,
        session_factory: Callable[[], Any] | None = None,
        install_root: Path | None = None,
        runtime_mode: str | None = None,
        current_version: str | None = None,
        executable_path: Path | None = None,
        launch_args: list[str] | None = None,
        on_request_restart: Callable[[], None] | None = None,
        manifest_mirrors_override: dict[str, list[dict[str, str]]] | None = None,
        allow_insecure_for_test: bool = False,
        spawn_fn: Callable[..., Any] | None = None,
        pip_runner: Callable[..., Any] | None = None,
        import_checker: Callable[[Path, str], None] | None = None,
    ) -> None:
        self.config = config
        self.db = db
        self.admin_alert = admin_alert
        self.clock = clock
        self._session_factory = session_factory
        self.install_root = (
            Path(install_root).resolve()
            if install_root is not None
            else Path(__file__).resolve().parents[2]
        )
        self.runtime_mode = (
            str(runtime_mode).strip().lower()
            if runtime_mode
            else detect_runtime_mode()
        )
        self.current_version = normalize_version_str(current_version or APP_VERSION)
        self.executable_path = (
            Path(executable_path).resolve()
            if executable_path is not None
            else Path(sys.executable).resolve()
        )
        self.launch_args = list(launch_args or [])
        self._on_request_restart = on_request_restart
        self._manifest_mirrors_override = manifest_mirrors_override or {}
        self.allow_insecure_for_test = bool(allow_insecure_for_test)
        self._spawn_fn = spawn_fn
        self._pip_runner = pip_runner
        self._import_checker = import_checker

        self.cache_dir = self.config.data_dir / "ota_cache"
        self.backup_dir = self.config.data_dir / "ota_backups"

        self._lock = threading.Lock()
        self._active_thread: threading.Thread | None = None
        self._cancel_event: threading.Event | None = None
        self._last_check_monotonic: float = 0.0
        self._last_manifest: dict[str, Any] | None = None
        self._state: dict[str, Any] = {
            "phase": "idle",
            "message": "",
            "mirror_name": "",
            "downloaded_bytes": 0,
            "total_bytes": 0,
            "progress_percent": 0,
            "error": "",
            "target_version": "",
            "staged_path": "",
            "backup_db_path": "",
            "backup_code_path": "",
            "updated_at": "",
        }
        self._restore_cached_check()

    def set_restart_callback(self, callback: Callable[[], None] | None) -> None:
        self._on_request_restart = callback

    def set_launch_args(self, launch_args: list[str]) -> None:
        self.launch_args = list(launch_args)

    def _new_session(self, provided: Any | None = None) -> tuple[Any, bool]:
        if provided is not None:
            return provided, False
        if self._session_factory is not None:
            return self._session_factory(), False
        sess = requests.Session()
        return sess, True

    def _now_iso(self) -> str:
        return now_shanghai(self.clock).isoformat()

    def _restore_cached_check(self) -> None:
        try:
            raw = self.db.get_setting(_SETTING_LAST_CHECK_JSON, "")
            if raw:
                parsed = json.loads(raw)
                if isinstance(parsed, dict) and isinstance(parsed.get("manifest"), dict):
                    self._last_manifest = parsed["manifest"]
        except Exception:
            pass

    def _resolve_channel(self, channel: str = "auto") -> str:
        cleaned = str(channel or "auto").strip().lower()
        if cleaned not in _ALLOWED_CHANNELS:
            raise ValueError(f"不支持的更新通道：{channel!r}")
        if cleaned == "auto":
            return "windows_desktop" if self.runtime_mode == "windows_exe" else "server"
        return cleaned

    def _manifest_mirrors_for_channel(self, channel: str) -> list[dict[str, str]]:
        if channel in self._manifest_mirrors_override:
            return list(self._manifest_mirrors_override[channel])
        path = DESKTOP_MANIFEST_PATH if channel == "windows_desktop" else SERVER_MANIFEST_PATH
        return build_manifest_mirrors(path)

    def get_settings(self) -> dict[str, bool]:
        return {
            "auto_check_enabled": _is_truthy(
                self.db.get_setting(_SETTING_AUTO_CHECK, "1"), default=True
            ),
            "notify_admin_on_update": _is_truthy(
                self.db.get_setting(_SETTING_NOTIFY_ADMIN, "1"), default=True
            ),
        }

    def update_settings(
        self,
        *,
        auto_check_enabled: bool | None = None,
        notify_admin_on_update: bool | None = None,
    ) -> dict[str, bool]:
        now_iso = self._now_iso()
        with self.db.transaction() as conn:
            if auto_check_enabled is not None:
                self.db.set_setting(
                    _SETTING_AUTO_CHECK,
                    "1" if auto_check_enabled else "0",
                    conn=conn,
                    updated_at=now_iso,
                )
            if notify_admin_on_update is not None:
                self.db.set_setting(
                    _SETTING_NOTIFY_ADMIN,
                    "1" if notify_admin_on_update else "0",
                    conn=conn,
                    updated_at=now_iso,
                )
        return self.get_settings()

    def get_capabilities(self) -> dict[str, Any]:
        """探测当前运行形态是否支持 Web 端一键原地升级，并给出只读环境的宿主机安全升级命令。"""
        mode = self.runtime_mode
        if mode == "windows_exe":
            writable = _is_dir_writable(self.executable_path.parent)
            if writable:
                return {
                    "runtime_mode": mode,
                    "channel": "windows_desktop",
                    "can_self_apply": True,
                    "can_predownload": True,
                    "apply_block_reason": "",
                    "apply_guidance": "将从国内直连镜像下载新版 .exe 并校验 SHA-256，备份旧版后无黑框原地替换并自动重启。",
                    "cli_upgrade_command": "",
                }
            return {
                "runtime_mode": mode,
                "channel": "windows_desktop",
                "can_self_apply": False,
                "can_predownload": True,
                "apply_block_reason": "exe_dir_readonly",
                "apply_guidance": "当前 .exe 所在目录不可写（例如位于 Program Files），请先预下载升级包或将程序移至用户可写目录后升级。",
                "cli_upgrade_command": "",
            }

        if mode == "docker":
            overlay_enabled = _is_truthy(
                os.environ.get("CLOUDCHECK_DOCKER_OTA_OVERLAY", "0"), default=False
            ) and _is_dir_writable(self.config.data_dir)
            if overlay_enabled:
                return {
                    "runtime_mode": mode,
                    "channel": "server",
                    "can_self_apply": True,
                    "can_predownload": True,
                    "apply_block_reason": "",
                    "apply_guidance": (
                        "支持在保持 read_only: true 只读加固与零 docker.sock 下直接一键更新："
                        "校验 SHA-256、依赖兼容、语法与导入预检并热备 SQLite 后，原子切换 "
                        "/app/data/ota_live 覆写层并自动平滑重启（启动 20 秒内异常自动回滚）。"
                    ),
                    "cli_upgrade_command": "bash scripts/server/docker_ota_upgrade.sh",
                }
            return {
                "runtime_mode": mode,
                "channel": "server",
                "can_self_apply": False,
                "can_predownload": False,
                "apply_block_reason": "docker_readonly",
                "apply_guidance": (
                    "当前运行在旧版只读 Docker 容器镜像中，暂未启用容器内安全热更新入口。"
                    "请先在宿主机执行下方脚本升级一次镜像，后续即可直接在管理后台一键更新并重启。"
                ),
                "cli_upgrade_command": "bash scripts/server/docker_ota_upgrade.sh",
            }

        git_exists = (self.install_root / ".git").exists()
        allow_git_apply = _is_truthy(
            os.environ.get("CLOUDCHECK_OTA_ALLOW_GIT_APPLY", "0"), default=False
        )
        if mode == "source" and git_exists and not allow_git_apply:
            return {
                "runtime_mode": mode,
                "channel": "server",
                "can_self_apply": False,
                "can_predownload": True,
                "apply_block_reason": "git_workspace",
                "apply_guidance": "检测到当前运行于 Git 开发源码目录，已阻止在线覆写以免覆盖本地修改。请使用 git pull --ff-only 或 CLI 升级。",
                "cli_upgrade_command": "git pull --ff-only",
            }

        dir_writable = _is_dir_writable(self.install_root) and _is_dir_writable(
            self.install_root / "server"
        )
        cli_cmd = (
            f"sudo {self.install_root}/.venv/bin/python "
            f"{self.install_root}/scripts/server/ota_upgrade.py --apply --restart-service cloudcheck"
        )
        if not dir_writable:
            return {
                "runtime_mode": mode,
                "channel": "server",
                "can_self_apply": False,
                "can_predownload": True,
                "apply_block_reason": "systemd_readonly",
                "apply_guidance": "检测到服务端代码目录处于只读保护（如 systemd ProtectSystem=strict）。可在下方先一键预下载校验升级包，再于宿主机执行一行命令完成热备与平滑重启。",
                "cli_upgrade_command": cli_cmd,
            }

        return {
            "runtime_mode": mode,
            "channel": "server",
            "can_self_apply": True,
            "can_predownload": True,
            "apply_block_reason": "",
            "apply_guidance": "支持一键下载校验、SQLite 在线热备份、语法预检、原子替换代码并在完成后自动平滑重启。",
            "cli_upgrade_command": cli_cmd,
        }

    def _update_state(self, **kwargs: Any) -> None:
        with self._lock:
            self._state.update(kwargs)
            self._state["updated_at"] = self._now_iso()

    def _get_last_check_record(self) -> dict[str, Any] | None:
        raw = self.db.get_setting(_SETTING_LAST_CHECK_JSON, "")
        if not raw:
            return None
        try:
            data = json.loads(raw)
            return data if isinstance(data, dict) else None
        except json.JSONDecodeError:
            return None

    def get_status(self) -> dict[str, Any]:
        caps = self.get_capabilities()
        settings = self.get_settings()
        last_check = self._get_last_check_record() or {}
        last_manifest = last_check.get("manifest") if isinstance(last_check.get("manifest"), dict) else None
        latest_ver = str(last_manifest.get("version") or "") if last_manifest else ""
        update_available = bool(latest_ver and is_newer_version(latest_ver, self.current_version))

        with self._lock:
            task_state = dict(self._state)
            busy = self._active_thread is not None and self._active_thread.is_alive()

        last_apply_raw = self.db.get_setting(_SETTING_LAST_APPLY_RESULT, "")
        last_apply: dict[str, Any] | None = None
        if last_apply_raw:
            try:
                parsed = json.loads(last_apply_raw)
                if isinstance(parsed, dict):
                    last_apply = parsed
            except json.JSONDecodeError:
                pass

        return {
            "current_version": self.current_version,
            "runtime_mode": caps["runtime_mode"],
            "channel": caps["channel"],
            "can_self_apply": caps["can_self_apply"],
            "can_predownload": caps["can_predownload"],
            "docker_overlay_active": bool(
                str(os.environ.get("CLOUDCHECK_ACTIVE_OVERLAY_RELEASE") or "").strip()
            ),
            "apply_block_reason": caps["apply_block_reason"],
            "apply_guidance": caps["apply_guidance"],
            "cli_upgrade_command": caps["cli_upgrade_command"],
            "releases_page_url": RELEASES_PAGE_URL,
            "settings": settings,
            "last_check_at": str(last_check.get("checked_at") or self.db.get_setting(_SETTING_LAST_CHECK_AT, "")),
            "source_mirror": str(last_check.get("source_mirror") or ""),
            "last_error": str(last_check.get("error") or ""),
            "update_available": update_available,
            "latest_version": latest_ver,
            "manifest": last_manifest,
            "busy": busy,
            "task": task_state,
            "last_apply_result": last_apply,
        }

    def get_status_summary(self) -> dict[str, Any]:
        full = self.get_status()
        manifest = full.get("manifest") or {}
        return {
            "current_version": full["current_version"],
            "runtime_mode": full["runtime_mode"],
            "channel": full["channel"],
            "can_self_apply": full["can_self_apply"],
            "can_predownload": full["can_predownload"],
            "docker_overlay_active": full["docker_overlay_active"],
            "apply_block_reason": full["apply_block_reason"],
            "apply_guidance": full["apply_guidance"],
            "cli_upgrade_command": full["cli_upgrade_command"],
            "update_available": full["update_available"],
            "latest_version": full["latest_version"],
            "release_notes": str(manifest.get("releaseNotes") or ""),
            "published_at": str(manifest.get("publishedAtIso") or ""),
            "artifact_file": str(manifest.get("artifactFile") or ""),
            "sha256": str(manifest.get("sha256") or ""),
            "bytes": int(manifest.get("bytes") or 0),
            "source_mirror": full["source_mirror"],
            "last_check_at": full["last_check_at"],
            "last_error": full["last_error"],
            "settings": full["settings"],
            "busy": full["busy"],
            "task": full["task"],
            "last_apply_result": full["last_apply_result"],
            "releases_page_url": full["releases_page_url"],
        }

    def _maybe_notify_admin_update(self, manifest: dict[str, Any], *, source_mirror: str) -> None:
        if self.admin_alert is None:
            return
        settings = self.get_settings()
        if not settings.get("notify_admin_on_update", True):
            return
        ver = str(manifest.get("version") or "")
        if not ver:
            return
        notified = self.db.get_setting(_SETTING_NOTIFIED_VERSION, "").strip()
        if notified == ver:
            return

        notes = str(manifest.get("releaseNotes") or "").strip()
        short_notes = notes[:280] + ("…" if len(notes) > 280 else "")
        open_url = (
            f"{self.config.public_base_url.rstrip('/')}/admin#ota"
            if self.config.public_base_url
            else None
        )
        mode_label = {
            "windows_exe": "Windows 桌面版",
            "docker": "Docker 服务端",
            "linux_systemd": "Linux 服务端",
            "source": "源码部署端",
        }.get(self.runtime_mode, self.runtime_mode)
        title = f"轻云签 · 发现新版本 v{ver}"
        body = (
            f"运行形态：{mode_label}（当前 v{self.current_version}）\n"
            f"清单来源：{source_mirror or '多镜像'}\n"
            f"更新摘要：{short_notes or '点击前往管理后台查看详情与升级说明。'}"
        )
        try:
            self.admin_alert.send_alert(title, body, open_url=open_url, level="active")
            self.db.set_setting(_SETTING_NOTIFIED_VERSION, ver, updated_at=self._now_iso())
        except Exception as exc:
            logger.warning("发送新版本告警失败（已忽略）: {}", redact_text(str(exc)))

    def check_for_update(
        self,
        *,
        channel: str = "auto",
        trigger: str = "manual",
        session: Any | None = None,
    ) -> dict[str, Any]:
        """按国内直连优先顺序轮询 7 路清单镜像并持久化结果。"""
        resolved_channel = self._resolve_channel(channel)
        mirrors = self._manifest_mirrors_for_channel(resolved_channel)
        sess, should_close = self._new_session(session)
        errors: list[str] = []
        now_iso = self._now_iso()
        self._last_check_monotonic = time.monotonic()

        try:
            for mirror in mirrors:
                label = str(mirror.get("name") or mirror.get("id") or "mirror")
                raw_url = str(mirror.get("url") or "")
                try:
                    checked_url = validate_ota_url(
                        raw_url, allow_insecure_for_test=self.allow_insecure_for_test
                    )
                except ValueError as exc:
                    errors.append(f"{label}: {exc}")
                    continue

                try:
                    resp = sess.get(
                        checked_url,
                        headers={
                            "Accept": "application/json",
                            "Cache-Control": "no-cache",
                            "User-Agent": _USER_AGENT,
                        },
                        timeout=15,
                        allow_redirects=True,
                    )
                except Exception as exc:
                    errors.append(f"{label}: {redact_text(str(exc) or exc.__class__.__name__)}")
                    continue

                try:
                    final_url = str(getattr(resp, "url", "") or checked_url)
                    try:
                        validate_ota_url(
                            final_url, allow_insecure_for_test=self.allow_insecure_for_test
                        )
                    except ValueError as exc:
                        errors.append(f"{label}: 重定向目标被拒绝（{exc}）")
                        continue

                    status_code = int(getattr(resp, "status_code", 0) or 0)
                    if status_code != 200:
                        errors.append(f"{label}: HTTP {status_code}")
                        continue

                    ct = str((getattr(resp, "headers", None) or {}).get("Content-Type", "")).lower()
                    if "text/html" in ct:
                        errors.append(f"{label}: 返回 HTML 页面而非 JSON")
                        continue

                    raw_bytes = getattr(resp, "content", b"")
                    if not isinstance(raw_bytes, (bytes, bytearray)):
                        raw_bytes = str(getattr(resp, "text", "") or "").encode("utf-8")
                    if len(raw_bytes) > MAX_MANIFEST_BYTES:
                        errors.append(f"{label}: 清单体积超出上限")
                        continue

                    text = bytes(raw_bytes).decode("utf-8", errors="replace").strip()
                    if not text or text.startswith("<"):
                        errors.append(f"{label}: 清单内容为空或非 JSON")
                        continue

                    parsed = json.loads(text)
                    manifest = validate_manifest(
                        parsed,
                        expected_target=resolved_channel,
                        allow_insecure_for_test=self.allow_insecure_for_test,
                    )
                    update_avail = is_newer_version(manifest["version"], self.current_version)
                    record = {
                        "checked_at": now_iso,
                        "channel": resolved_channel,
                        "source_mirror": label,
                        "update_available": update_avail,
                        "error": "",
                        "manifest": manifest,
                    }
                    with self.db.transaction() as conn:
                        self.db.set_setting(_SETTING_LAST_CHECK_AT, now_iso, conn=conn, updated_at=now_iso)
                        self.db.set_setting(
                            _SETTING_LAST_CHECK_JSON,
                            json.dumps(record, ensure_ascii=False),
                            conn=conn,
                            updated_at=now_iso,
                        )
                    self._last_manifest = manifest
                    if update_avail and trigger == "auto":
                        self._maybe_notify_admin_update(manifest, source_mirror=label)
                    return self.get_status()
                except Exception as exc:
                    errors.append(f"{label}: {redact_text(str(exc) or exc.__class__.__name__)}")
                finally:
                    close_fn = getattr(resp, "close", None)
                    if callable(close_fn):
                        try:
                            close_fn()
                        except Exception:
                            pass

            err_msg = "所有更新镜像均拉取失败：" + "；".join(errors[:6])
            record = {
                "checked_at": now_iso,
                "channel": resolved_channel,
                "source_mirror": "",
                "update_available": False,
                "error": err_msg,
                "manifest": self._last_manifest,
            }
            with self.db.transaction() as conn:
                self.db.set_setting(_SETTING_LAST_CHECK_AT, now_iso, conn=conn, updated_at=now_iso)
                self.db.set_setting(
                    _SETTING_LAST_CHECK_JSON,
                    json.dumps(record, ensure_ascii=False),
                    conn=conn,
                    updated_at=now_iso,
                )
            raise RuntimeError(err_msg)
        finally:
            if should_close and hasattr(sess, "close"):
                try:
                    sess.close()
                except Exception:
                    pass

    def maybe_run_scheduled_check(self) -> bool:
        """供 StaggeredScheduler 调用的 24 小时静默检查入口（内部吞掉所有异常）。"""
        try:
            settings = self.get_settings()
            if not settings.get("auto_check_enabled", True):
                return False
            now_mono = time.monotonic()
            if self._last_check_monotonic > 0 and (now_mono - self._last_check_monotonic) < AUTO_CHECK_INTERVAL_SEC:
                return False
            last_iso = self.db.get_setting(_SETTING_LAST_CHECK_AT, "").strip()
            if last_iso:
                try:
                    last_dt = datetime.fromisoformat(last_iso)
                    age_sec = (now_shanghai(self.clock) - last_dt).total_seconds()
                    if age_sec < AUTO_CHECK_INTERVAL_SEC:
                        self._last_check_monotonic = now_mono
                        return False
                except ValueError:
                    pass
            self.check_for_update(channel="auto", trigger="auto")
            return True
        except Exception as exc:
            logger.warning("后台定时检查更新失败（已忽略）: {}", redact_text(str(exc)))
            return False

    def download_verified_artifact(
        self,
        manifest: dict[str, Any],
        *,
        cancel_event: threading.Event | None = None,
        on_progress: Callable[[dict[str, Any]], None] | None = None,
        session: Any | None = None,
    ) -> tuple[Path, str, bool]:
        """
        多镜像流式下载并强校验（魔数 + 体积上限 + 精确字节数 + SHA-256）。
        返回 `(cached_file_path, source_mirror_name, reused_cache)`。
        """
        target = str(manifest["target"])
        expected_magic = b"MZ" if target == "windows_desktop" else b"\x1f\x8b"
        max_bytes = MAX_EXE_BYTES if target == "windows_desktop" else MAX_SERVER_TAR_BYTES
        expected_sha = str(manifest["sha256"]).strip().lower()
        expected_bytes = int(manifest.get("bytes") or 0)
        safe_name = sanitize_artifact_filename(
            str(manifest.get("artifactFile") or ""),
            target=target,
            version=str(manifest.get("version") or ""),
        )

        self.cache_dir.mkdir(parents=True, exist_ok=True)
        final_path = self.cache_dir / safe_name

        # 复用本地已校验缓存
        if final_path.is_file() and final_path.stat().st_size > 0:
            size_ok = expected_bytes <= 0 or final_path.stat().st_size == expected_bytes
            if size_ok and sha256_file(final_path) == expected_sha:
                if on_progress:
                    sz = final_path.stat().st_size
                    on_progress(
                        {
                            "phase": "verified",
                            "message": "复用本地已校验缓存包",
                            "mirror_name": "本地缓存",
                            "downloaded_bytes": sz,
                            "total_bytes": sz,
                            "progress_percent": 100,
                        }
                    )
                return final_path, "本地已校验缓存", True
            final_path.unlink(missing_ok=True)

        mirrors = list(manifest.get("mirrors") or [])
        if not mirrors:
            raise ValueError("更新清单缺少下载镜像")

        sess, should_close = self._new_session(session)
        errors: list[str] = []
        try:
            for mirror in mirrors:
                if cancel_event is not None and cancel_event.is_set():
                    raise InterruptedError("用户已取消下载")
                label = str(mirror.get("name") or mirror.get("id") or "mirror")
                part_path = self.cache_dir / f"{safe_name}.part"
                part_path.unlink(missing_ok=True)
                try:
                    checked_url = validate_ota_url(
                        str(mirror.get("url") or ""),
                        allow_insecure_for_test=self.allow_insecure_for_test,
                    )
                    if on_progress:
                        on_progress(
                            {
                                "phase": "downloading",
                                "message": f"正在连接 {label}…",
                                "mirror_name": label,
                                "downloaded_bytes": 0,
                                "total_bytes": expected_bytes,
                                "progress_percent": 0,
                            }
                        )
                    resp = sess.get(
                        checked_url,
                        headers={"User-Agent": _USER_AGENT},
                        stream=True,
                        timeout=60,
                        allow_redirects=True,
                    )
                    try:
                        final_url = str(getattr(resp, "url", "") or checked_url)
                        validate_ota_url(
                            final_url, allow_insecure_for_test=self.allow_insecure_for_test
                        )
                        status_code = int(getattr(resp, "status_code", 0) or 0)
                        if status_code != 200:
                            raise RuntimeError(f"HTTP {status_code}")
                        headers = getattr(resp, "headers", None) or {}
                        ct = str(headers.get("Content-Type", "")).lower()
                        if "text/html" in ct:
                            raise RuntimeError("返回了 HTML 页面而非二进制更新包")
                        cl_raw = str(headers.get("Content-Length") or "").strip()
                        reported_total = int(cl_raw) if cl_raw.isdigit() and int(cl_raw) > 0 else expected_bytes
                        if reported_total > max_bytes:
                            raise RuntimeError(f"响应体体积超出上限：{reported_total}")

                        digest = hashlib.sha256()
                        downloaded = 0
                        checked_magic = False
                        last_emit = 0.0
                        with part_path.open("wb") as out_fh:
                            for chunk in resp.iter_content(chunk_size=64 * 1024):
                                if cancel_event is not None and cancel_event.is_set():
                                    raise InterruptedError("用户已取消下载")
                                if not chunk:
                                    continue
                                if not checked_magic:
                                    checked_magic = True
                                    if chunk.lstrip().startswith(b"<"):
                                        raise RuntimeError("响应内容疑似 HTML 页面")
                                    if not chunk.startswith(expected_magic):
                                        raise RuntimeError("更新包文件头魔数校验失败")
                                downloaded += len(chunk)
                                if downloaded > max_bytes:
                                    raise RuntimeError("下载体积超出安全上限")
                                digest.update(chunk)
                                out_fh.write(chunk)
                                now_m = time.monotonic()
                                if on_progress and (
                                    now_m - last_emit >= 0.15
                                    or (reported_total > 0 and downloaded >= reported_total)
                                ):
                                    last_emit = now_m
                                    pct = (
                                        min(99, int(downloaded * 100 / reported_total))
                                        if reported_total > 0
                                        else 0
                                    )
                                    on_progress(
                                        {
                                            "phase": "downloading",
                                            "message": f"正在从 {label} 下载…",
                                            "mirror_name": label,
                                            "downloaded_bytes": downloaded,
                                            "total_bytes": reported_total,
                                            "progress_percent": pct,
                                        }
                                    )
                            out_fh.flush()
                            os.fsync(out_fh.fileno())

                        if not checked_magic or downloaded == 0:
                            raise RuntimeError("响应体为空")
                        if expected_bytes > 0 and downloaded != expected_bytes:
                            raise RuntimeError(
                                f"文件大小不匹配（期望 {expected_bytes}，实际 {downloaded}）"
                            )
                        actual_sha = digest.hexdigest().lower()
                        if actual_sha != expected_sha:
                            raise RuntimeError("SHA-256 校验未通过")

                        os.replace(part_path, final_path)
                        if on_progress:
                            on_progress(
                                {
                                    "phase": "verified",
                                    "message": "SHA-256 校验通过",
                                    "mirror_name": label,
                                    "downloaded_bytes": downloaded,
                                    "total_bytes": downloaded,
                                    "progress_percent": 100,
                                }
                            )
                        return final_path, label, False
                    finally:
                        close_fn = getattr(resp, "close", None)
                        if callable(close_fn):
                            try:
                                close_fn()
                            except Exception:
                                pass
                except InterruptedError:
                    part_path.unlink(missing_ok=True)
                    raise
                except Exception as exc:
                    part_path.unlink(missing_ok=True)
                    errors.append(f"{label}: {redact_text(str(exc) or exc.__class__.__name__)}")

            raise RuntimeError("所有下载源均失败：" + "；".join(errors))
        finally:
            if should_close and hasattr(sess, "close"):
                try:
                    sess.close()
                except Exception:
                    pass

    def apply_windows_update(
        self,
        manifest: dict[str, Any],
        *,
        cancel_event: threading.Event | None = None,
        download_only: bool = False,
        session: Any | None = None,
    ) -> dict[str, Any]:
        """下载并校验新版 Windows `.exe`，写入无黑框 Updater Helper 并请求进程优雅退出。"""
        staged_exe, mirror_name, reused = self.download_verified_artifact(
            manifest,
            cancel_event=cancel_event,
            on_progress=lambda info: self._update_state(**info, target_version=manifest["version"]),
            session=session,
        )
        if download_only:
            result = {
                "ok": True,
                "mode": "download_only",
                "target_version": manifest["version"],
                "mirror_name": mirror_name,
                "reused_cache": reused,
                "staged_path": str(staged_exe),
                "finished_at": self._now_iso(),
            }
            self.db.set_setting(_SETTING_LAST_APPLY_RESULT, json.dumps(result, ensure_ascii=False))
            self._update_state(
                phase="downloaded",
                message=f"新版安装包已预下载并校验通过：{staged_exe.name}",
                staged_path=str(staged_exe),
                progress_percent=100,
                error="",
            )
            return result

        self._update_state(
            phase="applying",
            message="正在生成无黑框原地更新器并准备重启…",
            staged_path=str(staged_exe),
            progress_percent=100,
        )
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        script_path = self.cache_dir / "apply_update.ps1"
        script_content = build_windows_updater_script(
            pid=os.getpid(),
            staged_exe=staged_exe,
            current_exe=self.executable_path,
            backup_dir=self.backup_dir,
            expected_sha256=str(manifest["sha256"]),
            launch_args=self.launch_args,
        )
        script_path.write_text(script_content, encoding="utf-8-sig")

        cmd = [
            "powershell.exe",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-WindowStyle",
            "Hidden",
            "-File",
            str(script_path),
        ]
        spawn = self._spawn_fn if self._spawn_fn is not None else subprocess.Popen
        flags = (_CREATE_NO_WINDOW | _DETACHED_PROCESS) if os.name == "nt" else 0
        spawn(
            cmd,
            close_fds=True,
            creationflags=flags,
        )

        result = {
            "ok": True,
            "mode": "windows_inplace",
            "target_version": manifest["version"],
            "mirror_name": mirror_name,
            "reused_cache": reused,
            "staged_path": str(staged_exe),
            "helper_script": str(script_path),
            "finished_at": self._now_iso(),
        }
        self.db.set_setting(_SETTING_LAST_APPLY_RESULT, json.dumps(result, ensure_ascii=False))
        self._update_state(
            phase="restarting",
            message=f"正在退出并原地升级至 v{manifest['version']}，预计 3–6 秒后自动重新启动…",
            error="",
        )
        if self._on_request_restart is not None:
            threading.Timer(0.6, self._on_request_restart).start()
        return result

    def _requirements_changed(self, staged_req: Path) -> bool:
        if not staged_req.is_file():
            return False
        cur_req = self.install_root / "requirements-server.txt"
        if not cur_req.is_file():
            return True
        staged_norm = staged_req.read_bytes().replace(b"\r\n", b"\n").strip()
        cur_norm = cur_req.read_bytes().replace(b"\r\n", b"\n").strip()
        return hashlib.sha256(staged_norm).hexdigest() != hashlib.sha256(cur_norm).hexdigest()

    def apply_server_update(
        self,
        manifest: dict[str, Any],
        *,
        cancel_event: threading.Event | None = None,
        download_only: bool = False,
        auto_restart: bool = True,
        session: Any | None = None,
    ) -> dict[str, Any]:
        """下载并校验 server `.tar.gz`，热备 SQLite、安全解压、`compileall` 预检并原子切换代码。"""
        tar_path, mirror_name, reused = self.download_verified_artifact(
            manifest,
            cancel_event=cancel_event,
            on_progress=lambda info: self._update_state(**info, target_version=manifest["version"]),
            session=session,
        )
        if download_only:
            result = {
                "ok": True,
                "mode": "download_only",
                "target_version": manifest["version"],
                "mirror_name": mirror_name,
                "reused_cache": reused,
                "staged_path": str(tar_path),
                "finished_at": self._now_iso(),
            }
            self.db.set_setting(_SETTING_LAST_APPLY_RESULT, json.dumps(result, ensure_ascii=False))
            self._update_state(
                phase="downloaded",
                message=f"服务端升级包已预下载并校验通过：{tar_path.name}，请在宿主机执行 CLI 命令完成热备与平滑重启。",
                staged_path=str(tar_path),
                progress_percent=100,
                error="",
            )
            return result

        self._update_state(
            phase="applying",
            message="正在对 SQLite 主库执行在线热备份…",
            staged_path=str(tar_path),
        )
        db_bak = backup_sqlite_database(
            self.config.db_path, self.backup_dir, tag=str(manifest["version"])
        )

        staging_dir = Path(tempfile.mkdtemp(prefix="cloudcheck_ota_stage_"))
        try:
            self._update_state(
                phase="applying",
                message="正在执行 TarSlip 安全解压与白名单校验…",
                backup_db_path=str(db_bak),
            )
            safe_extract_server_bundle(tar_path, staging_dir)

            self._update_state(phase="applying", message="正在执行 Python 语法编译预检…")
            compile_ok = True
            for sub in ("src", "server"):
                target_sub = staging_dir / sub
                if target_sub.is_dir():
                    ok = compileall.compile_dir(str(target_sub), quiet=2, force=True)
                    if not ok:
                        compile_ok = False
                        break
            if not compile_ok:
                raise RuntimeError("新版代码语法预检失败（compileall），已中止替换")

            staged_req = staging_dir / "requirements-server.txt"
            pip_updated = False
            if self._requirements_changed(staged_req):
                self._update_state(phase="applying", message="检测到依赖变更，正在同步 pip 依赖…")
                cmd = [sys.executable, "-m", "pip", "install", "--no-input", "-r", str(staged_req)]
                pip_idx = str(os.environ.get("PIP_INDEX_URL") or "").strip()
                if pip_idx:
                    cmd.extend(["-i", pip_idx])
                runner = self._pip_runner if self._pip_runner is not None else subprocess.run
                proc = runner(cmd, capture_output=True, text=True, timeout=300)
                if getattr(proc, "returncode", 1) != 0:
                    raise RuntimeError("依赖同步失败（pip install 返回非零），已中止替换")
                pip_updated = True

            self._update_state(phase="applying", message="正在备份旧代码并原子切换新版…")
            code_bak = _backup_and_swap_code(
                self.install_root,
                staging_dir,
                self.backup_dir,
                tag=str(manifest["version"]),
            )
        finally:
            shutil.rmtree(staging_dir, ignore_errors=True)

        result = {
            "ok": True,
            "mode": "server_inplace",
            "target_version": manifest["version"],
            "mirror_name": mirror_name,
            "reused_cache": reused,
            "pip_updated": pip_updated,
            "staged_path": str(tar_path),
            "backup_db_path": str(db_bak),
            "backup_code_path": str(code_bak),
            "finished_at": self._now_iso(),
        }
        self.db.set_setting(_SETTING_LAST_APPLY_RESULT, json.dumps(result, ensure_ascii=False))
        self._update_state(
            phase="restarting" if auto_restart else "succeeded",
            message=(
                f"升级至 v{manifest['version']} 成功，正在优雅重启服务…"
                if auto_restart
                else f"升级至 v{manifest['version']} 成功（请重启服务生效）"
            ),
            backup_code_path=str(code_bak),
            error="",
        )
        if auto_restart:
            if self._on_request_restart is not None:
                threading.Timer(0.8, self._on_request_restart).start()
            elif os.name != "nt":
                threading.Timer(1.0, lambda: os.kill(os.getpid(), signal.SIGTERM)).start()
        return result

    def apply_docker_overlay_update(
        self,
        manifest: dict[str, Any],
        *,
        cancel_event: threading.Event | None = None,
        download_only: bool = False,
        auto_restart: bool = True,
        session: Any | None = None,
    ) -> dict[str, Any]:
        """
        Docker 只读加固容器专用热更新（零 docker.sock、不改 /app）：
        下载校验 -> TarSlip 安全解压到 `/app/data/ota_live/staging/` -> 校验依赖兼容 ->
        AST 语法与子进程导入预检 -> SQLite 在线热备 -> 原子切换 `active.json` ->
        写入 `.restart_requested` 标记并优雅 `SIGTERM` 交给 `docker_entrypoint.sh` 拉起新版本。
        """
        tar_path, mirror_name, reused = self.download_verified_artifact(
            manifest,
            cancel_event=cancel_event,
            on_progress=lambda info: self._update_state(**info, target_version=manifest["version"]),
            session=session,
        )
        if download_only:
            result = {
                "ok": True,
                "mode": "download_only",
                "target_version": manifest["version"],
                "mirror_name": mirror_name,
                "reused_cache": reused,
                "staged_path": str(tar_path),
                "finished_at": self._now_iso(),
            }
            self.db.set_setting(_SETTING_LAST_APPLY_RESULT, json.dumps(result, ensure_ascii=False))
            self._update_state(
                phase="downloaded",
                message=f"服务端升级包已预下载并校验通过：{tar_path.name}",
                staged_path=str(tar_path),
                progress_percent=100,
                error="",
            )
            return result

        target_ver = normalize_version_str(str(manifest["version"]))
        safe_ver = _SAFE_FILENAME_RE.sub("_", target_ver) or "latest"
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        release_id = f"v{safe_ver}_{ts}"

        ota_live_dir = self.config.data_dir / "ota_live"
        releases_dir = ota_live_dir / "releases"
        staging_root = ota_live_dir / "staging"
        staging_dir = staging_root / f"stage_{os.getpid()}_{int(time.time() * 1000)}"
        release_dir = releases_dir / release_id
        baked_dir = Path(os.environ.get("CLOUDCHECK_BAKED_APP_DIR") or self.install_root)
        active_file = ota_live_dir / "active.json"
        restart_marker = ota_live_dir / ".restart_requested"

        moved = False
        try:
            self._update_state(
                phase="applying",
                message="正在安全解压新版代码至临时区…",
                staged_path=str(tar_path),
            )
            safe_extract_server_bundle(tar_path, staging_dir)

            self._update_state(phase="applying", message="正在校验 Python 依赖兼容性…")
            dep_mismatches = _check_docker_overlay_requirements(
                staging_dir / "requirements-server.txt",
                baked_dir,
            )
            if dep_mismatches:
                detail = "；".join(dep_mismatches[:5])
                raise RuntimeError(
                    f"新版存在依赖变更，无法仅通过热更新应用，请在宿主机重建镜像：{detail}"
                )

            self._update_state(phase="applying", message="正在执行 AST 语法预检…")
            _validate_python_syntax_ast(staging_dir)

            self._update_state(phase="applying", message="正在执行新版代码导入预检…")
            checker = (
                self._import_checker
                if self._import_checker is not None
                else _run_overlay_import_check
            )
            checker(staging_dir, target_ver)

            self._update_state(phase="applying", message="正在对 SQLite 主库执行在线热备份…")
            db_bak = backup_sqlite_database(
                self.config.db_path, self.backup_dir, tag=target_ver
            )

            self._update_state(
                phase="applying",
                message="正在原子切换热更新覆写层…",
                backup_db_path=str(db_bak),
            )
            releases_dir.mkdir(parents=True, exist_ok=True)
            if release_dir.exists():
                release_id = f"v{safe_ver}_{ts}_{int(time.time() * 1000) % 1000}"
                release_dir = releases_dir / release_id
            os.replace(staging_dir, release_dir)
            moved = True

            previous_release = ""
            if active_file.is_file():
                try:
                    prev_data = json.loads(active_file.read_text(encoding="utf-8"))
                    if isinstance(prev_data, dict):
                        previous_release = str(prev_data.get("active_release") or "").strip()
                except (OSError, json.JSONDecodeError, ValueError):
                    previous_release = ""

            active_payload = {
                "active_release": release_id,
                "previous_release": previous_release if previous_release != release_id else "",
                "version": target_ver,
                "updated_at": self._now_iso(),
            }
            tmp_active = active_file.with_name(f".active.json.tmp_{os.getpid()}")
            with tmp_active.open("w", encoding="utf-8", newline="\n") as fh:
                fh.write(json.dumps(active_payload, ensure_ascii=False, indent=2) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_active, active_file)

            keep_ids = {release_id}
            if active_payload["previous_release"]:
                keep_ids.add(active_payload["previous_release"])
            _prune_old_overlay_releases(releases_dir, keep_ids=keep_ids, keep_recent=3)
        finally:
            if not moved and staging_dir.exists():
                shutil.rmtree(staging_dir, ignore_errors=True)

        result = {
            "ok": True,
            "mode": "docker_overlay",
            "target_version": target_ver,
            "release_id": release_id,
            "mirror_name": mirror_name,
            "reused_cache": reused,
            "staged_path": str(tar_path),
            "backup_db_path": str(db_bak),
            "finished_at": self._now_iso(),
        }
        self.db.set_setting(_SETTING_LAST_APPLY_RESULT, json.dumps(result, ensure_ascii=False))
        self._update_state(
            phase="restarting" if auto_restart else "succeeded",
            message=(
                f"已切换至热更新版本 v{target_ver}，正在平滑重启容器服务…"
                if auto_restart
                else f"已切换至热更新版本 v{target_ver}（重启容器后生效）"
            ),
            backup_code_path=str(release_dir),
            error="",
        )
        if auto_restart:
            ota_live_dir.mkdir(parents=True, exist_ok=True)
            restart_marker.write_text(f"{release_id}\n", encoding="utf-8", newline="\n")
            if self._on_request_restart is not None:
                threading.Timer(0.8, self._on_request_restart).start()
            elif os.name != "nt":
                threading.Timer(0.8, lambda: os.kill(os.getpid(), signal.SIGTERM)).start()
        return result

    def start_apply_async(
        self,
        *,
        auto_restart: bool = True,
        download_only: bool = False,
        expected_version: str = "",
        channel: str = "auto",
    ) -> dict[str, Any]:
        """启动后台 OTA 下载与升级任务（互斥防并发）。"""
        caps = self.get_capabilities()
        if not download_only and not caps["can_self_apply"]:
            raise PermissionError(caps["apply_guidance"] or "当前运行形态不支持 Web 端一键原地升级")
        if download_only and not caps["can_predownload"]:
            raise PermissionError(caps["apply_guidance"] or "当前运行形态不支持预下载升级包")

        resolved_channel = self._resolve_channel(channel)
        with self._lock:
            if self._active_thread is not None and self._active_thread.is_alive():
                raise RuntimeError("当前已有正在进行的在线更新任务，请稍候或先取消")
            manifest = self._last_manifest
            if manifest is None or manifest.get("target") != resolved_channel:
                last_rec = self._get_last_check_record() or {}
                candidate = last_rec.get("manifest")
                if isinstance(candidate, dict) and candidate.get("target") == resolved_channel:
                    manifest = candidate
            if manifest is None:
                raise ValueError("尚未检查到可用更新清单，请先点击「检查在线更新」")

            target_ver = str(manifest.get("version") or "")
            if expected_version and normalize_version_str(expected_version) != target_ver:
                raise ValueError(
                    f"目标版本已变化（请求 {expected_version}，当前清单 {target_ver}），请重新检查更新"
                )
            if not is_newer_version(target_ver, self.current_version):
                raise ValueError(f"当前已是最新版本（v{self.current_version}），无需重复升级")

            cancel_event = threading.Event()
            self._cancel_event = cancel_event
            self._state.update(
                {
                    "phase": "downloading",
                    "message": "正在准备下载任务…",
                    "mirror_name": "",
                    "downloaded_bytes": 0,
                    "total_bytes": int(manifest.get("bytes") or 0),
                    "progress_percent": 0,
                    "error": "",
                    "target_version": target_ver,
                    "updated_at": self._now_iso(),
                }
            )
            snapshot_manifest = dict(manifest)

            def _worker() -> None:
                try:
                    if resolved_channel == "windows_desktop":
                        self.apply_windows_update(
                            snapshot_manifest,
                            cancel_event=cancel_event,
                            download_only=download_only,
                        )
                    elif self.runtime_mode == "docker":
                        self.apply_docker_overlay_update(
                            snapshot_manifest,
                            cancel_event=cancel_event,
                            download_only=download_only,
                            auto_restart=auto_restart,
                        )
                    else:
                        self.apply_server_update(
                            snapshot_manifest,
                            cancel_event=cancel_event,
                            download_only=download_only,
                            auto_restart=auto_restart,
                        )
                except InterruptedError:
                    self._update_state(phase="cancelled", message="已取消下载更新包", error="")
                except Exception as exc:
                    safe_err = redact_text(str(exc) or exc.__class__.__name__)
                    logger.warning("在线更新执行失败: {}", safe_err)
                    self._update_state(
                        phase="failed",
                        message=f"更新失败：{safe_err}",
                        error=safe_err,
                    )
                finally:
                    with self._lock:
                        self._cancel_event = None

            thread = threading.Thread(target=_worker, name="cloudcheck-ota-worker", daemon=True)
            self._active_thread = thread
            thread.start()
        return self.get_status()

    def cancel_active_task(self) -> dict[str, Any]:
        with self._lock:
            ev = self._cancel_event
            active = self._active_thread is not None and self._active_thread.is_alive()
        if ev is not None and active:
            ev.set()
            self._update_state(phase="cancelling", message="正在取消下载…")
        return self.get_status()
