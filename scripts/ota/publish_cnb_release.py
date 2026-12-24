#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Publish a release asset (APK / EXE / tar.gz / ZIP) to Tencent CNB (api.cnb.cool) and verify anonymous download."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import urllib.error
import urllib.parse
import urllib.request

CNB_API_BASE = "https://api.cnb.cool"
CNB_WEB_BASE = "https://cnb.cool"
CNB_ACCEPT = "application/vnd.cnb.api+json"
USER_AGENT = "CloudCheck-Release-CI/1.0"


class CnbPermissionError(RuntimeError):
    """Raised when CNB_TOKEN lacks repo-release:rw permissions."""


def infer_expected_magic(asset_path: Path, expected_magic: str = "auto") -> bytes | None:
    """Resolve expected leading binary magic bytes for anonymous download probing."""
    mode = (expected_magic or "auto").strip().lower()
    if mode in ("none", "any", ""):
        return None
    if mode != "auto":
        return mode.encode("latin-1")
    lower_name = asset_path.name.lower()
    if lower_name.endswith((".apk", ".zip")):
        return b"PK\x03\x04"
    if lower_name.endswith(".exe"):
        return b"MZ"
    if lower_name.endswith((".tar.gz", ".tgz", ".gz")):
        return b"\x1f\x8b"
    return None


def _cnb_json_request(
    method: str,
    url: str,
    token: str,
    payload: dict | None = None,
    timeout: int = 30,
) -> dict:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": CNB_ACCEPT,
        "User-Agent": USER_AGENT,
    }
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace").strip()
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read().decode("utf-8", errors="replace")[:300]
        except Exception:
            pass
        finally:
            try:
                exc.close()
            except Exception:
                pass
        if exc.code in (401, 403):
            raise CnbPermissionError(
                f"CNB API {method} {url} 返回 HTTP {exc.code}（请确认 CNB_TOKEN 已勾选 repo-release:rw 权限）: {body}"
            ) from exc
        raise


def probe_anonymous_download(
    url: str,
    *,
    expected_magic: bytes | None = b"PK\x03\x04",
    timeout: int = 20,
) -> bool:
    """Verify the public download URL serves binary content anonymously via GET Range (works across COS 302)."""
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Range": "bytes=0-31",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            ct = str(resp.headers.get("Content-Type", "")).lower()
            if status not in (200, 206):
                return False
            if "text/html" in ct:
                return False
            prefix = resp.read(32)
            if not prefix or prefix.lstrip().startswith(b"<"):
                return False
            if expected_magic is not None and not prefix.startswith(expected_magic):
                return False
            return True
    except Exception:
        return False


def publish_cnb_release_asset(
    *,
    repo_slug: str,
    token: str,
    tag: str,
    commitish: str,
    title: str,
    body: str,
    asset_path: Path,
    prerelease: bool = False,
    expected_magic: str = "auto",
) -> str:
    if not asset_path.is_file():
        raise FileNotFoundError(f"Asset not found: {asset_path}")
    clean_slug = repo_slug.strip().strip("/")
    if clean_slug.endswith(".git"):
        clean_slug = clean_slug[:-4]

    encoded_tag = urllib.parse.quote(tag, safe="")
    # 1. Reuse existing release by tag or create a new one
    release_id = ""
    try:
        existing = _cnb_json_request(
            "GET",
            f"{CNB_API_BASE}/{clean_slug}/-/releases/tags/{encoded_tag}",
            token,
        )
        release_id = str(existing.get("id", "")).strip()
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            raise

    if not release_id:
        created = _cnb_json_request(
            "POST",
            f"{CNB_API_BASE}/{clean_slug}/-/releases",
            token,
            payload={
                "tag_name": tag,
                "target_commitish": commitish,
                "name": title or tag,
                "body": body or f"Release {tag}",
                "draft": False,
                "prerelease": bool(prerelease),
                "make_latest": "false" if prerelease else "true",
            },
        )
        release_id = str(created.get("id", "")).strip()
        if not release_id:
            raise RuntimeError(f"CNB create release response missing id: {created}")

    # 2. Request pre-signed asset upload URL (ttl=0 means permanent)
    file_size = asset_path.stat().st_size
    upload_meta = _cnb_json_request(
        "POST",
        f"{CNB_API_BASE}/{clean_slug}/-/releases/{release_id}/asset-upload-url",
        token,
        payload={
            "asset_name": asset_path.name,
            "size": file_size,
            "overwrite": True,
            "ttl": 0,
        },
    )
    upload_url = str(upload_meta.get("upload_url", "")).strip()
    verify_url = str(upload_meta.get("verify_url", "")).strip()
    if not upload_url or not verify_url:
        raise RuntimeError(f"CNB asset-upload-url missing upload_url/verify_url: {upload_meta}")

    # 3. PUT raw binary to pre-signed URL (NO Authorization header)
    put_req = urllib.request.Request(
        upload_url,
        data=asset_path.read_bytes(),
        headers={
            "Content-Type": "application/octet-stream",
            "User-Agent": USER_AGENT,
        },
        method="PUT",
    )
    with urllib.request.urlopen(put_req, timeout=180) as put_resp:
        put_status = getattr(put_resp, "status", 200)
        if put_status not in (200, 201, 204):
            raise RuntimeError(f"CNB pre-signed PUT failed with HTTP {put_status}")

    # 4. Confirm upload via verify_url
    full_verify_url = verify_url if verify_url.startswith("http") else f"{CNB_API_BASE}{verify_url}"
    _cnb_json_request("POST", full_verify_url, token, payload={})

    # 5. Probe public anonymous download URL before advertising in OTA manifest
    magic_bytes = infer_expected_magic(asset_path, expected_magic)
    public_url = (
        f"{CNB_WEB_BASE}/{clean_slug}/-/releases/download/"
        f"{encoded_tag}/{urllib.parse.quote(asset_path.name, safe='')}"
    )
    if not probe_anonymous_download(public_url, expected_magic=magic_bytes):
        raise RuntimeError(f"CNB 附件上传成功但匿名直连探活未通过（请确认仓库公开）: {public_url}")
    return public_url


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Publish release asset to Tencent CNB Releases")
    parser.add_argument("--repo", default="zimiaonei/lynkco-shizuku-auto", help="CNB repo slug org/repo")
    parser.add_argument("--tag", required=True)
    parser.add_argument("--commitish", default="master")
    parser.add_argument("--title", default="")
    parser.add_argument("--body", default="")
    asset_group = parser.add_mutually_exclusive_group(required=True)
    asset_group.add_argument("--asset", help="Path to release asset file (.exe / .tar.gz / .apk / .zip)")
    asset_group.add_argument("--apk", help="Backward-compatible alias for --asset")
    parser.add_argument(
        "--expected-magic",
        default="auto",
        help="Magic prefix for anonymous probe ('auto', 'none', or literal latin-1 bytes)",
    )
    parser.add_argument("--prerelease", action="store_true")
    parser.add_argument("--output-url-file", default="", help="Write verified public download URL to this file")
    args = parser.parse_args(argv)

    token = os.environ.get("CNB_TOKEN", "").strip()
    if not token:
        print("[SKIP] CNB_TOKEN is not configured; skipping CNB Release upload.")
        return 0

    raw_asset = args.asset or args.apk
    try:
        public_url = publish_cnb_release_asset(
            repo_slug=args.repo,
            token=token,
            tag=args.tag,
            commitish=args.commitish,
            title=args.title or args.tag,
            body=args.body,
            asset_path=Path(raw_asset),
            prerelease=args.prerelease,
            expected_magic=args.expected_magic,
        )
    except CnbPermissionError as exc:
        print(f"[WARN] {exc}", file=sys.stderr)
        print(
            "[HINT] 请在 https://cnb.cool/profile/token 为 CNB_TOKEN 勾选 repo-release:rw 权限后重试。",
            file=sys.stderr,
        )
        return 0
    except Exception as exc:
        print(f"[WARN] CNB Release upload skipped due to error: {exc}", file=sys.stderr)
        return 0

    if args.output_url_file:
        out = Path(args.output_url_file)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(public_url + "\n", encoding="utf-8")
    print(f"[OK] CNB Release asset verified & published: {public_url}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
