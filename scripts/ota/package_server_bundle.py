#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Deterministically package CloudCheck server release tarball (cloudcheck-server-<tag>.tar.gz) + SHA256SUMS.txt."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
from pathlib import Path
import re
import tarfile

_SAFE_TAG_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_EXCLUDED_DIR_NAMES = frozenset({"__pycache__", ".pytest_cache", ".mypy_cache"})
_EXCLUDED_SUFFIXES = (".pyc", ".pyo", ".pyd")
_EXCLUDED_FILES = frozenset({"update-manifest.json"})


def compute_sha256(file_path: Path) -> str:
    h = hashlib.sha256()
    with file_path.open("rb") as f:
        while True:
            chunk = f.read(64 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


def _should_skip(rel_posix: str) -> bool:
    parts = rel_posix.split("/")
    if any(part in _EXCLUDED_DIR_NAMES for part in parts):
        return True
    if any(part.startswith(".env") for part in parts):
        return True
    if rel_posix.startswith("server/tests/") or rel_posix == "server/tests":
        return True
    if rel_posix.endswith(_EXCLUDED_SUFFIXES):
        return True
    if rel_posix == "server/update-manifest.json":
        return True
    if parts[-1] in _EXCLUDED_FILES and rel_posix.startswith("server/"):
        return True
    return False


def collect_server_bundle_files(repo_root: Path) -> list[tuple[str, Path]]:
    """Collect deterministic sorted (arcname_posix, absolute_path) pairs allowed inside the server OTA bundle."""
    entries: dict[str, Path] = {}

    single_files = (
        "src/__init__.py",
        "requirements-server.txt",
        "scripts/server/ota_upgrade.py",
    )
    for rel in single_files:
        candidate = repo_root / rel
        if candidate.is_file():
            entries[rel] = candidate

    for rel_dir in ("src/lynkco", "server"):
        root_dir = repo_root / rel_dir
        if not root_dir.is_dir():
            raise FileNotFoundError(f"Required server bundle directory missing: {root_dir}")
        for path in root_dir.rglob("*"):
            if not path.is_file():
                continue
            rel_posix = path.relative_to(repo_root).as_posix()
            if _should_skip(rel_posix):
                continue
            entries[rel_posix] = path

    return sorted(entries.items(), key=lambda kv: kv[0])


def build_server_bundle(
    repo_root: Path,
    *,
    tag: str,
    output_dir: Path,
    write_checksums: bool = True,
) -> tuple[Path, str, int]:
    """Create deterministic gzip tarball and return (bundle_path, sha256_hex, size_bytes)."""
    clean_tag = tag.strip()
    if not clean_tag or not _SAFE_TAG_RE.fullmatch(clean_tag):
        raise ValueError(f"Invalid release tag: {tag!r}")

    output_dir.mkdir(parents=True, exist_ok=True)
    bundle_name = f"cloudcheck-server-{clean_tag}.tar.gz"
    bundle_path = output_dir / bundle_name

    files = collect_server_bundle_files(repo_root)
    if not files:
        raise RuntimeError("No files collected for server bundle")

    with bundle_path.open("wb") as raw_out:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_out, mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tf:
                for arcname, src_path in files:
                    data = src_path.read_bytes()
                    info = tarfile.TarInfo(name=arcname)
                    info.size = len(data)
                    info.mtime = 0
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    info.mode = 0o755 if arcname.endswith(".py") and arcname.startswith("scripts/") else 0o644
                    tf.addfile(info, io.BytesIO(data))

    sha256_hex = compute_sha256(bundle_path)
    size_bytes = bundle_path.stat().st_size
    if write_checksums:
        sum_file = output_dir / "SHA256SUMS.txt"
        sum_file.write_text(f"{sha256_hex}  {bundle_name}\n", encoding="utf-8")
    return bundle_path, sha256_hex, size_bytes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Package CloudCheck server OTA tarball")
    parser.add_argument("--repo-root", default=str(Path(__file__).resolve().parents[2]))
    parser.add_argument("--tag", required=True, help="Release tag (e.g. server-v1.1.1)")
    parser.add_argument("--output-dir", default="dist", help="Output directory for tarball and SHA256SUMS.txt")
    args = parser.parse_args(argv)

    bundle_path, sha256_hex, size_bytes = build_server_bundle(
        Path(args.repo_root).resolve(),
        tag=args.tag,
        output_dir=Path(args.output_dir).resolve(),
    )
    print(f"[OK] Packaged {bundle_path} ({size_bytes} bytes, sha256={sha256_hex})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
