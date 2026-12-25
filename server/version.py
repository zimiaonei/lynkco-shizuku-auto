# -*- coding: utf-8 -*-
"""
轻云签 · CloudCheck 统一版本元数据、SemVer 比较、运行形态探测与 7 路多镜像清单注册表。
"""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re
import sys
from typing import Mapping

APP_VERSION = "1.1.10"
SERVER_VERSION = APP_VERSION
DESKTOP_VERSION = APP_VERSION
REPO_SLUG = "zimiaonei/lynkco-shizuku-auto"
SERVER_MANIFEST_PATH = "server/update-manifest.json"
DESKTOP_MANIFEST_PATH = "deploy/windows/update-manifest.json"
RELEASES_PAGE_URL = f"https://github.com/{REPO_SLUG}/releases"

VALID_RUNTIME_MODES = ("windows_exe", "docker", "linux_systemd", "source")

_VERSION_PREFIXES = ("server-v", "win-v", "ios-v", "v", "V")
_SEMVER_RE = re.compile(
    r"^(?P<major>\d+)\.(?P<minor>\d+)\.(?P<patch>\d+)"
    r"(?:-(?P<pre>[0-9A-Za-z.-]+))?"
    r"(?:\+[0-9A-Za-z.-]+)?$"
)


@dataclass(frozen=True)
class SemVer:
    major: int
    minor: int
    patch: int
    prerelease: tuple[tuple[int, int | str], ...] = ()

    @property
    def core(self) -> tuple[int, int, int]:
        return (self.major, self.minor, self.patch)


def normalize_version_str(raw: str) -> str:
    cleaned = str(raw or "").strip()
    for prefix in _VERSION_PREFIXES:
        if cleaned.startswith(prefix):
            cleaned = cleaned[len(prefix) :]
            break
    return cleaned.strip()


def _parse_prerelease(raw_pre: str | None) -> tuple[tuple[int, int | str], ...]:
    if not raw_pre:
        return ()
    tokens: list[tuple[int, int | str]] = []
    for part in raw_pre.split("."):
        if part.isdigit():
            tokens.append((0, int(part)))
        else:
            tokens.append((1, part))
    return tuple(tokens)


def parse_semver(raw: str) -> SemVer:
    """解析 SemVer（兼容 `v1.2.3`、`win-v1.2.3`、`server-v1.2.3`、`1.2.3-beta.1`）。"""
    cleaned = normalize_version_str(raw)
    match = _SEMVER_RE.fullmatch(cleaned)
    if not match:
        raise ValueError(f"非法版本号格式：{raw!r}")
    return SemVer(
        major=int(match.group("major")),
        minor=int(match.group("minor")),
        patch=int(match.group("patch")),
        prerelease=_parse_prerelease(match.group("pre")),
    )


def compare_semver(left: str, right: str) -> int:
    """比较两个 SemVer 字符串：left > right 返回 1，相等返回 0，小于返回 -1。"""
    lv = parse_semver(left)
    rv = parse_semver(right)
    if lv.core != rv.core:
        return 1 if lv.core > rv.core else -1
    if not lv.prerelease and not rv.prerelease:
        return 0
    if not lv.prerelease:
        return 1
    if not rv.prerelease:
        return -1
    for lt, rt in zip(lv.prerelease, rv.prerelease):
        if lt == rt:
            continue
        if lt[0] != rt[0]:
            return -1 if lt[0] < rt[0] else 1
        return -1 if lt[1] < rt[1] else 1  # type: ignore[operator]
    if len(lv.prerelease) == len(rv.prerelease):
        return 0
    return 1 if len(lv.prerelease) > len(rv.prerelease) else -1


def is_newer_version(remote: str, current: str) -> bool:
    """判断 remote 是否严格高于 current；解析失败安全返回 False。"""
    try:
        return compare_semver(remote, current) > 0
    except ValueError:
        return False


def detect_runtime_mode(
    *,
    env: Mapping[str, str] | None = None,
    platform: str | None = None,
    is_frozen: bool | None = None,
    dockerenv_exists: bool | None = None,
) -> str:
    """
    探测当前运行形态，返回四值之一：
    `windows_exe` / `docker` / `linux_systemd` / `source`。
    """
    source_env = os.environ if env is None else env
    override = str(source_env.get("CLOUDCHECK_DEPLOY_MODE") or "").strip().lower()
    if override in VALID_RUNTIME_MODES:
        return override

    plat = platform if platform is not None else sys.platform
    frozen = bool(getattr(sys, "frozen", False)) if is_frozen is None else bool(is_frozen)
    if plat == "win32" and frozen:
        return "windows_exe"

    has_dockerenv = (
        Path("/.dockerenv").exists() if dockerenv_exists is None else bool(dockerenv_exists)
    )
    if has_dockerenv:
        return "docker"

    if plat.startswith("linux") and (
        str(source_env.get("INVOCATION_ID") or "").strip()
        or str(source_env.get("JOURNAL_STREAM") or "").strip()
    ):
        return "linux_systemd"

    return "source"


def build_manifest_mirrors(manifest_path: str, *, repo_slug: str = REPO_SLUG) -> list[dict[str, str]]:
    """
    构造 7 路作者可控多镜像清单源（国内直连优先，零第三方 ghproxy）：
    腾讯 CNB -> GitCode -> jsDelivr 4 节点 -> GitHub Raw。
    """
    rel = manifest_path.strip().lstrip("/")
    return [
        {
            "id": "cnb-cn",
            "name": "腾讯 CNB 镜像（国内骨干直连）",
            "region": "cn",
            "url": f"https://cnb.cool/{repo_slug}/-/git/raw/master/{rel}",
        },
        {
            "id": "gitcode-cn",
            "name": "GitCode 镜像（国内直连）",
            "region": "cn",
            "url": f"https://api.gitcode.com/api/v5/repos/zzziao/lynkco-shizuku-auto/raw/{rel}?ref=master",
        },
        {
            "id": "jsdelivr-cdn",
            "name": "jsDelivr 默认节点",
            "region": "global",
            "url": f"https://cdn.jsdelivr.net/gh/{repo_slug}@master/{rel}",
        },
        {
            "id": "jsdelivr-fastly",
            "name": "jsDelivr Fastly 节点",
            "region": "global",
            "url": f"https://fastly.jsdelivr.net/gh/{repo_slug}@master/{rel}",
        },
        {
            "id": "jsdelivr-testingcf",
            "name": "jsDelivr Cloudflare 节点",
            "region": "global",
            "url": f"https://testingcf.jsdelivr.net/gh/{repo_slug}@master/{rel}",
        },
        {
            "id": "jsdelivr-gcore",
            "name": "jsDelivr Gcore 节点",
            "region": "global",
            "url": f"https://gcore.jsdelivr.net/gh/{repo_slug}@master/{rel}",
        },
        {
            "id": "github-raw",
            "name": "GitHub Raw 官方源",
            "region": "global",
            "url": f"https://raw.githubusercontent.com/{repo_slug}/master/{rel}",
        },
    ]
