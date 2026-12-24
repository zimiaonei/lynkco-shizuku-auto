#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Generate update-manifest.json for Windows desktop EXE or CloudCheck server tarball OTA."""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
from pathlib import Path
import re

SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
VALID_TARGETS = ("windows_desktop", "server")


def compute_sha256(file_path: Path) -> str:
    h = hashlib.sha256()
    with file_path.open("rb") as f:
        while True:
            chunk = f.read(64 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


def _validate_https(url: str, label: str) -> str:
    cleaned = url.strip()
    if not cleaned.lower().startswith("https://"):
        raise ValueError(f"{label} must be an https:// URL, got: {url!r}")
    return cleaned


def normalize_version(raw: str) -> str:
    cleaned = raw.strip()
    for prefix in ("server-v", "win-v", "v", "V"):
        if cleaned.startswith(prefix):
            cleaned = cleaned[len(prefix) :]
            break
    cleaned = cleaned.strip()
    if not cleaned:
        raise ValueError("version must not be empty")
    return cleaned


def build_manifest(
    *,
    target: str,
    version: str,
    tag: str,
    artifact_file: str,
    sha256: str,
    size_bytes: int,
    github_url: str,
    release_notes: str = "",
    cnb_url: str = "",
    extra_cn_url: str = "",
    published_at_iso: str = "",
    min_os: str = "Windows 10 x64",
    min_python: str = "3.12",
    requirements_sha256: str = "",
) -> dict:
    clean_target = target.strip().lower()
    if clean_target not in VALID_TARGETS:
        raise ValueError(f"target must be one of {VALID_TARGETS}, got: {target!r}")
    clean_ver = normalize_version(version)
    clean_tag = tag.strip() or (f"win-v{clean_ver}" if clean_target == "windows_desktop" else f"server-v{clean_ver}")
    clean_artifact = Path(artifact_file.strip()).name
    if not clean_artifact:
        raise ValueError("artifact_file must not be empty")
    clean_sha = sha256.strip().lower()
    if not SHA256_RE.match(clean_sha):
        raise ValueError(f"Invalid sha256: {sha256!r}")
    if int(size_bytes) <= 0:
        raise ValueError(f"size_bytes must be positive, got {size_bytes}")

    mirrors: list[dict] = []
    if cnb_url.strip():
        mirrors.append(
            {
                "id": "cnb-release",
                "name": "腾讯 CNB Release（国内骨干直连）",
                "region": "cn",
                "url": _validate_https(cnb_url, "cnb_url"),
            }
        )
    if extra_cn_url.strip():
        mirrors.append(
            {
                "id": "extra-cn-mirror",
                "name": "国内高速镜像源",
                "region": "cn",
                "url": _validate_https(extra_cn_url, "extra_cn_url"),
            }
        )
    mirrors.append(
        {
            "id": "github-release",
            "name": "GitHub Releases（全球官方源）",
            "region": "global",
            "url": _validate_https(github_url, "github_url"),
        }
    )

    iso_ts = published_at_iso.strip() or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    manifest: dict = {
        "schemaVersion": 1,
        "target": clean_target,
        "version": clean_ver,
        "tag": clean_tag,
        "publishedAtIso": iso_ts,
        "releaseNotes": release_notes.strip(),
        "artifactFile": clean_artifact,
        "sha256": clean_sha,
        "bytes": int(size_bytes),
        "mirrors": mirrors,
    }
    if clean_target == "windows_desktop":
        manifest["minOs"] = min_os.strip() or "Windows 10 x64"
        manifest["exeFile"] = clean_artifact
    else:
        clean_req_sha = requirements_sha256.strip().lower()
        if clean_req_sha and not SHA256_RE.match(clean_req_sha):
            raise ValueError(f"Invalid requirements_sha256: {requirements_sha256!r}")
        manifest["minPython"] = min_python.strip() or "3.12"
        manifest["packageFile"] = clean_artifact
        manifest["requirementsSha256"] = clean_req_sha
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate CloudCheck OTA update-manifest.json")
    parser.add_argument("--target", required=True, choices=VALID_TARGETS)
    parser.add_argument("--artifact", required=True, help="Path to built artifact (.exe or .tar.gz)")
    parser.add_argument("--version", required=True)
    parser.add_argument("--tag", default="")
    parser.add_argument("--release-notes", default="")
    parser.add_argument("--github-url", required=True)
    parser.add_argument("--cnb-url", default="")
    parser.add_argument("--cnb-url-file", default="")
    parser.add_argument("--extra-cn-url", default="")
    parser.add_argument("--published-at", default="")
    parser.add_argument("--min-os", default="Windows 10 x64")
    parser.add_argument("--min-python", default="3.12")
    parser.add_argument("--requirements-file", default="")
    parser.add_argument("--requirements-sha256", default="")
    parser.add_argument("--output", required=True)
    args = parser.parse_args(argv)

    artifact_path = Path(args.artifact)
    if not artifact_path.is_file():
        raise FileNotFoundError(f"Artifact file not found: {artifact_path}")

    cnb_url = args.cnb_url.strip()
    if not cnb_url and args.cnb_url_file:
        p = Path(args.cnb_url_file)
        if p.is_file():
            cnb_url = p.read_text(encoding="utf-8").strip()

    req_sha = args.requirements_sha256.strip()
    if not req_sha and args.requirements_file:
        req_path = Path(args.requirements_file)
        if req_path.is_file():
            req_sha = compute_sha256(req_path)

    manifest = build_manifest(
        target=args.target,
        version=args.version,
        tag=args.tag,
        artifact_file=artifact_path.name,
        sha256=compute_sha256(artifact_path),
        size_bytes=artifact_path.stat().st_size,
        github_url=args.github_url,
        release_notes=args.release_notes,
        cnb_url=cnb_url,
        extra_cn_url=args.extra_cn_url,
        published_at_iso=args.published_at,
        min_os=args.min_os,
        min_python=args.min_python,
        requirements_sha256=req_sha,
    )

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(
        f"[OK] Generated {out_path} (target={manifest['target']}, version={manifest['version']}, "
        f"mirrors={len(manifest['mirrors'])})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
