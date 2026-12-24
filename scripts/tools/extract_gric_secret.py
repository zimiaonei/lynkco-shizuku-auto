#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
GRIC `X-SIGNATURE` 密钥零抓包自动提取与端到端加密封包工具（无硬编码密钥、无明文日志）：
- 运行在带 `/dev/kvm` 的 Ubuntu GitHub Actions runner 或本地 Root/模拟器环境；
- 无需登录领克账号、无需抓包 HAR：冷启模拟器安装最新官方领克 APK -> 点隐私协议 ->
  高地址优先抓 `dalvik-main space` 堆快照 -> 设备配置锚点 ±2KB 窗口扫描 32-hex 候选 ->
  用无副作用占位请求对 GRIC 双接口 (`get/token` + `favorite-vehicles`) 交叉验证，
  `00A06` 立即淘汰、双接口穿透网关非 `00A06` 实锤命中；
- 命中后用服务端传入的一次性 X25519 公钥封包为 `CCSEAL1.<b64url>`，绝不向日志输出明文；
- 提供 `--dry-run` 零网络/零 ADB 自检（测试 X25519 封解包与候选扫描）。
"""
from __future__ import annotations

import argparse
import base64
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any, Mapping
from urllib.parse import urlparse
import urllib.request
import zipfile

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import requests

from src.lynkco.common import redact_text, register_secret_value
from src.lynkco.gric_seal import (
    generate_ephemeral_keypair,
    seal_gric_payload,
    unseal_gric_payload,
)
from src.lynkco.vehicle import (
    EP_GRIC_FAVORITE_VEHICLES,
    EP_GRIC_GET_TOKEN,
    GRIC_API_BASE_URL,
    _build_gric_headers,
    build_gric_signature,
)

LYNKCO_PKG = "com.lynkco.customer"
LYNKCO_ACTIVITY = "com.lynkco.customer/com.geely.lynkco.main.activity.LynkCoEntranceActivity"
LYNKCO_VERSION_INFO_URL = "https://app-api-gw-toc.lynkco.com/app/newest/info"
LYNKCO_APK_CDN_PREFIX = "https://app-cdn.lynkco.com/android/lynkco-64-v"

_SDK_MIRRORS = (
    "https://dl.google.com/android/repository/",
    "https://mirrors.cloud.tencent.com/AndroidSDK/",
)
_PINNED_EMULATOR_ZIP = "emulator-linux_x64-8807927.zip"
_PLATFORM_TOOLS_ZIP = "platform-tools-latest-linux.zip"
_SYSIMG_FALLBACKS = {
    "31": "sys-img/google_apis/x86_64-31_r14.zip",
    "30": "sys-img/google_apis/x86_64-30_r16.zip",
    "34": "sys-img/google_apis/x86_64-34_r14.zip",
    "33": "sys-img/google_apis/x86_64-33_r17.zip",
}

STS_ANCHOR = b"accept-language:"
STS_MUST_HAVE = (b"\nauthorization:", b"\nx-api-signature-nonce:", b"\nx-app-id:")
B64_SIG_RE = re.compile(rb"[A-Za-z0-9+/]{43}=")
KEY32_PRINTABLE_RE = re.compile(rb"[!-~]{32}")
HEX32_RE = re.compile(rb"(?<![0-9a-fA-F-])[0-9a-f]{32}(?![0-9a-fA-F-])")
CFG_ANCHORS = (
    b"GEELYCNCH001M0001",
    b"gric-api.geely.com",
    b"gric-hf-api.geely.com",
    b"sdk_gphone64_x86_64",
    b"sdk_gphone_x86_64",
    b"sdk_gphone64_arm64",
    b"sdk_gphone",
    b"emulator64_x86_64_arm64",
    b"generic_x86_64_arm64",
    b"Android 12 (API 31)",
    b"Android 12",
    b"Android 11 (API 30)",
    b"Android 14 (API 34)",
    b"Android 13 (API 33)",
)
CFG_ANCHOR_WINDOW = 2048
SCAN_WINDOW_AFTER_STS = 4096
CONSENT_TEXTS = ("同意", "允许", "确定", "继续", "立即体验", "我知道了", "跳过", "进入应用")
_PROBE_DEVICE_ID = "0123456789abcdef0123456789abcdef"


def _mask(secret: str) -> str:
    s = str(secret or "")
    if len(s) <= 8:
        return "***"
    return f"{s[:4]}***{s[-4:]}"


def _printable_run(data: bytes, off: int) -> tuple[bytes, int]:
    end = off
    n = len(data)
    while end < n and (32 <= data[end] < 127 or data[end] == 10):
        end += 1
    return data[off:end], end


def extract_sts_candidates(blob: bytes) -> list[tuple[bytes, int]]:
    out: list[tuple[bytes, int]] = []
    pos = 0
    while True:
        off = blob.find(STS_ANCHOR, pos)
        if off < 0:
            break
        pos = off + 1
        run, _ = _printable_run(blob, off)
        if all(must in run for must in STS_MUST_HAVE):
            lines = run.split(b"\n")
            if len(lines) >= 6 and lines[-2] in (b"POST", b"GET", b"PUT", b"DELETE"):
                out.append((run, off))
    return out


def _find_after_sts(blob: bytes, end: int) -> tuple[list[bytes], list[bytes]]:
    window = blob[end : end + SCAN_WINDOW_AFTER_STS]
    sigs = [m.group(0) for m in B64_SIG_RE.finditer(window)]
    keys = [
        m.group(0)
        for m in KEY32_PRINTABLE_RE.finditer(window)
        if not m.group(0).startswith(b"x-") and b":" not in m.group(0)
    ]
    return sigs, keys


def verify_sts_self(sts_hits: list[tuple[bytes, bytes, int]]) -> str | None:
    """登录态现场自验证：`(sts_bytes, blob, end_offset)` 中直接用 HMAC-SHA256 配对确认。"""
    cross: dict[bytes, int] = {}
    for sts, blob, end in sts_hits:
        sigs, keys = _find_after_sts(blob, end)
        for sig in sigs:
            for key in keys:
                digest = base64.b64encode(hmac.new(key, sts, hashlib.sha256).digest())
                if digest == sig:
                    cross[key] = cross.get(key, 0) + 1
    if not cross:
        return None
    best = max(cross.items(), key=lambda kv: kv[1])[0].decode("ascii", errors="ignore")
    if best:
        register_secret_value(best)
    return best or None


def collect_cfg_anchor_candidates(blobs: list[bytes], *, extra_anchors: tuple[bytes, ...] = ()) -> list[str]:
    """在设备配置对象锚点 ±2KB 窗口内提取高频 32-hex 候选密钥。"""
    anchors = tuple(dict.fromkeys(CFG_ANCHORS + tuple(a for a in extra_anchors if a)))
    counter: dict[str, int] = {}
    for blob in blobs:
        for anchor in anchors:
            pos = 0
            while True:
                off = blob.find(anchor, pos)
                if off < 0:
                    break
                pos = off + 1
                lo = max(0, off - CFG_ANCHOR_WINDOW)
                hi = min(len(blob), off + CFG_ANCHOR_WINDOW)
                for m in HEX32_RE.finditer(blob, lo, hi):
                    val = m.group(0).decode("ascii")
                    counter[val] = counter.get(val, 0) + 1
    return [k for k, _ in sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))]


def collect_top_hex_candidates(blobs: list[bytes], *, limit: int = 30, exclude: set[str] | None = None) -> list[str]:
    """受限兜底：统计全堆出现频次最高的 32-hex 候选（硬上限 `limit`）。"""
    skip = exclude or set()
    counter: dict[str, int] = {}
    for blob in blobs:
        for m in HEX32_RE.finditer(blob):
            val = m.group(0).decode("ascii")
            if val in skip:
                continue
            counter[val] = counter.get(val, 0) + 1
    ranked = sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))
    return [k for k, _ in ranked[: max(0, int(limit))]]


def _is_sig_rejected(status_code: int, payload: Any) -> bool:
    if isinstance(payload, Mapping):
        code = str(payload.get("code") or "").strip().upper()
        msg = str(payload.get("msg") or payload.get("message") or "").strip().lower()
        if code == "00A06" or "signature verification failed" in msg:
            return True
    return status_code in (400,) and isinstance(payload, Mapping) and str(payload.get("code") or "") == "00A06"


def verify_candidates_online(
    candidates: list[str],
    *,
    session: requests.Session | None = None,
    max_candidates: int = 30,
    delay_sec: float = 0.35,
    timeout: int = 15,
) -> dict[str, Any]:
    """
    免抓包 HAR 双接口在线签名验真：
    - Probe 1：`POST get/token`（占位 `authCode`）；返回 `00A06` 立即淘汰；
    - Probe 2：首个穿透网关（非 `00A06` 且 HTTP < 500）的候选再测 `GET favorite-vehicles`（占位 JWT）；
    - 双接口均通过 API Gateway 签名层才判定命中；遇 HTTP 403/429 或连续 3 次网络故障立即中止防风控。
    """
    own_session = session is None
    sess = session if session is not None else requests.Session()
    if hasattr(sess, "trust_env"):
        sess.trust_env = False

    tested = 0
    consecutive_errors = 0
    risk_stopped = False
    stop_reason = ""
    unique_cands = [c.strip() for c in dict.fromkeys(candidates) if re.fullmatch(r"[0-9a-fA-F]{32}", str(c).strip())]

    try:
        for idx, cand in enumerate(unique_cands[: max(0, int(max_candidates))]):
            if idx > 0 and delay_sec > 0:
                time.sleep(delay_sec)
            tested += 1
            body1 = json.dumps({"authCode": "CLOUDCHECK_PROBE_INVALID", "identityType": "1"}, separators=(",", ":"))
            hdrs1 = _build_gric_headers(device_id=_PROBE_DEVICE_ID)
            hdrs1["x-signature"] = build_gric_signature("POST", EP_GRIC_GET_TOKEN, hdrs1, body=body1, secret=cand)
            hdrs1["accept"] = "application/json"
            hdrs1["content-type"] = "application/json"
            try:
                r1 = sess.post(
                    GRIC_API_BASE_URL + EP_GRIC_GET_TOKEN,
                    headers=hdrs1,
                    data=body1.encode("utf-8"),
                    timeout=timeout,
                )
            except Exception as exc:
                consecutive_errors += 1
                if consecutive_errors >= 3:
                    risk_stopped = True
                    stop_reason = f"连续网络异常中止（{redact_text(str(exc))[:120]}）"
                    break
                continue
            consecutive_errors = 0
            st1 = int(getattr(r1, "status_code", 0))
            if st1 in (403, 429):
                risk_stopped = True
                stop_reason = f"触发网关风控/限流保护（HTTP {st1}），已立即中止"
                break
            if st1 >= 500:
                continue
            try:
                p1 = r1.json()
            except ValueError:
                p1 = None
            if _is_sig_rejected(st1, p1):
                continue

            # Probe 2 交叉验证（favorite-vehicles 占位 JWT）
            if delay_sec > 0:
                time.sleep(delay_sec)
            hdrs2 = _build_gric_headers(authorization="Bearer probe.invalid.jwt", device_id=_PROBE_DEVICE_ID)
            hdrs2["x-signature"] = build_gric_signature("GET", EP_GRIC_FAVORITE_VEHICLES, hdrs2, secret=cand)
            hdrs2["accept"] = "application/json"
            try:
                r2 = sess.get(
                    GRIC_API_BASE_URL + EP_GRIC_FAVORITE_VEHICLES,
                    headers=hdrs2,
                    timeout=timeout,
                )
            except Exception as exc:
                consecutive_errors += 1
                if consecutive_errors >= 3:
                    risk_stopped = True
                    stop_reason = f"交叉验真网络异常中止（{redact_text(str(exc))[:120]}）"
                    break
                continue
            st2 = int(getattr(r2, "status_code", 0))
            if st2 in (403, 429):
                risk_stopped = True
                stop_reason = f"交叉验真触发风控/限流（HTTP {st2}），已立即中止"
                break
            if st2 >= 500:
                continue
            try:
                p2 = r2.json()
            except ValueError:
                p2 = None
            if _is_sig_rejected(st2, p2):
                continue

            register_secret_value(cand)
            return {
                "found": True,
                "secret": cand,
                "tested": tested,
                "verified_by": "online_dual_probe_no_har",
                "risk_stopped": False,
                "stop_reason": "",
            }
        return {
            "found": False,
            "secret": "",
            "tested": tested,
            "verified_by": "",
            "risk_stopped": risk_stopped,
            "stop_reason": stop_reason,
        }
    finally:
        if own_session and hasattr(sess, "close"):
            sess.close()


def _build_sts_from_har(entry: Mapping[str, Any]) -> tuple[str, str] | None:
    req = entry.get("request", {})
    headers = {str(h["name"]).lower(): str(h["value"]) for h in req.get("headers", []) if isinstance(h, Mapping)}
    if "x-signature" not in headers:
        return None
    url = str(req.get("url", ""))
    after_scheme = url.partition("://")[2]
    path_and_q = after_scheme.split("/", 1)[1] if "/" in after_scheme else ""
    path = "/" + path_and_q
    path, _, query = path.partition("?")
    method = str(req.get("method", "GET")).upper()
    lines: list[str] = []
    for name in ("accept-language", "authorization"):
        if headers.get(name):
            lines.append(f"{name}:{headers[name]}")
    for k in sorted(k for k in headers if k.startswith("x-") and k != "x-signature"):
        lines.append(f"{k}:{headers[k]}")
    body = str((req.get("postData") or {}).get("text", "") or "")
    if body:
        lines.append(base64.b64encode(hashlib.md5(body.encode("utf-8")).digest()).decode("ascii"))
    if query:
        lines.append(query)
    lines.append(method)
    lines.append(path)
    return "\n".join(lines), headers["x-signature"]


def verify_candidates_with_har(candidates: list[str], har_path: Path) -> str | None:
    har = json.loads(har_path.read_text(encoding="utf-8"))
    signed = [b for e in har.get("log", {}).get("entries", []) if (b := _build_sts_from_har(e))]
    if not signed:
        return None
    threshold = max(1, int(len(signed) * 0.9))
    for cand in dict.fromkeys(candidates):
        ok = sum(
            1
            for sts, expect in signed
            if base64.b64encode(hmac.new(cand.encode("utf-8"), sts.encode("utf-8"), hashlib.sha256).digest()).decode("ascii")
            == expect
        )
        if ok >= threshold:
            register_secret_value(cand)
            return cand
    return None


# ------------------------------------------------------------------ CI / ADB ----

def _adb(adb_bin: str, *args: str, binary: bool = False, timeout: int = 300) -> bytes | str:
    proc = subprocess.run([adb_bin, *args], capture_output=True, timeout=timeout)
    return proc.stdout if binary else proc.stdout.decode("utf-8", errors="replace")


_CHROME_UA = (
    "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36"
)


def _collect_candidate_ips(host: str) -> list[str]:
    ips: list[str] = []
    seen: set[str] = set()

    def _add(ip_str: str) -> None:
        cleaned = str(ip_str or "").strip()
        if not cleaned or cleaned in seen:
            return
        try:
            socket.inet_pton(socket.AF_INET, cleaned)
            seen.add(cleaned)
            ips.append(cleaned)
        except OSError:
            try:
                socket.inet_pton(socket.AF_INET6, cleaned)
                seen.add(cleaned)
                ips.append(cleaned)
            except OSError:
                pass

    try:
        for info in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM):
            _add(info[4][0])
    except Exception:
        pass

    for doh_url in (
        f"https://dns.google/resolve?name={host}&type=A",
        f"https://223.5.5.5/resolve?name={host}&type=A",
    ):
        try:
            resp = requests.get(doh_url, timeout=5)
            if resp.status_code == 200:
                for ans in resp.json().get("Answer") or []:
                    if ans.get("type") == 1:
                        _add(ans.get("data"))
        except Exception:
            pass

    ipv4 = [ip for ip in ips if ":" not in ip]
    ipv6 = [ip for ip in ips if ":" in ip]
    return (ipv4 + ipv6)[:16]


def _resolve_arg(host: str, port: int, ip: str) -> str:
    return f"{host}:{port}:[{ip}]" if ":" in ip else f"{host}:{port}:{ip}"


def _probe_live_ip_and_size(url: str, host: str, port: int, ips: list[str]) -> tuple[str, int, bool] | None:
    for ip in ips:
        res_spec = _resolve_arg(host, port, ip)
        try:
            proc = subprocess.run(
                [
                    "curl", "-fsI",
                    "--connect-timeout", "6",
                    "--max-time", "10",
                    "--resolve", res_spec,
                    "-A", _CHROME_UA,
                    url,
                ],
                capture_output=True,
                text=True,
                timeout=12,
            )
            if proc.returncode != 0:
                continue
            headers_txt = proc.stdout or ""
            status_ok = any(line.startswith("HTTP/") and " 200" in line for line in headers_txt.splitlines())
            if not status_ok:
                continue
            cl = 0
            supports_ranges = False
            for line in headers_txt.splitlines():
                low = line.lower()
                if low.startswith("content-length:"):
                    val = line.split(":", 1)[1].strip()
                    if val.isdigit():
                        cl = int(val)
                elif low.startswith("accept-ranges:") and "bytes" in low:
                    supports_ranges = True
            print(
                f"    [*] 命中可用边缘节点 {host} -> {ip} (size={cl // 1048576} MB, ranges={supports_ranges})",
                flush=True,
            )
            return ip, cl, supports_ranges
        except Exception:
            continue
    return None


def _download_curl_pinned(
    url: str,
    dest: Path,
    host: str,
    port: int,
    ip: str,
    total_size: int,
    supports_ranges: bool,
    max_total_sec: int,
) -> bool:
    res_spec = _resolve_arg(host, port, ip)
    if supports_ranges and total_size >= 16 * 1048576:
        parts_count = 8
        part_size = total_size // parts_count
        ranges: list[tuple[int, int, Path]] = []
        for idx in range(parts_count):
            start = idx * part_size
            end = (total_size - 1) if idx == parts_count - 1 else (start + part_size - 1)
            ranges.append((start, end, dest.parent / f"{dest.name}.part{idx}"))

        def _fetch_part(item: tuple[int, int, Path]) -> bool:
            start, end, part_path = item
            part_path.unlink(missing_ok=True)
            cmd = [
                "curl", "-fsSL",
                "--connect-timeout", "10",
                "--speed-limit", "10240",
                "--speed-time", "30",
                "--max-time", str(max(30, max_total_sec)),
                "--retry", "2",
                "--resolve", res_spec,
                "-A", _CHROME_UA,
                "-r", f"{start}-{end}",
                "-o", str(part_path),
                url,
            ]
            try:
                proc = subprocess.run(cmd, timeout=max(40, max_total_sec + 10))
                return proc.returncode == 0 and part_path.is_file() and part_path.stat().st_size == (end - start + 1)
            except Exception:
                return False

        try:
            with ThreadPoolExecutor(max_workers=parts_count) as pool:
                results = list(pool.map(_fetch_part, ranges))
            if all(results):
                with dest.open("wb") as out:
                    for _, _, part_path in ranges:
                        out.write(part_path.read_bytes())
                if dest.stat().st_size == total_size:
                    return True
            dest.unlink(missing_ok=True)
            return False
        finally:
            for _, _, part_path in ranges:
                part_path.unlink(missing_ok=True)

    cmd = [
        "curl", "-fSL",
        "--connect-timeout", "10",
        "--speed-limit", "10240",
        "--speed-time", "30",
        "--max-time", str(max(30, max_total_sec)),
        "--retry", "2",
        "--resolve", res_spec,
        "-A", _CHROME_UA,
        "-o", str(dest),
        url,
    ]
    try:
        proc = subprocess.run(cmd, timeout=max(40, max_total_sec + 10))
        ok = proc.returncode == 0 and dest.is_file() and dest.stat().st_size > 0
        if ok and total_size > 0 and dest.stat().st_size != total_size:
            ok = False
        if not ok:
            dest.unlink(missing_ok=True)
        return ok
    except Exception:
        dest.unlink(missing_ok=True)
        return False


def _download_file(url: str, dest: Path, *, timeout: int = 180, max_total_sec: int = 360) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    t0 = time.time()

    if shutil.which("aria2c"):
        print(f"    [aria2c] 16 线程并行下载: {dest.name}", flush=True)
        cmd = [
            "aria2c",
            "-x", "16", "-s", "16", "-k", "4M",
            "--file-allocation=none",
            "--allow-overwrite=true",
            "--auto-file-renaming=false",
            "--console-log-level=notice",
            "--summary-interval=15",
            "--connect-timeout=10",
            "--timeout=15",
            "--lowest-speed-limit=10K",
            "--max-tries=2",
            "--retry-wait=3",
            f"--user-agent={_CHROME_UA}",
            "-d", str(dest.parent),
            "-o", dest.name,
            url,
        ]
        try:
            proc = subprocess.run(cmd, timeout=max_total_sec)
            if proc.returncode == 0 and dest.is_file() and dest.stat().st_size > 0:
                mb = dest.stat().st_size / 1048576.0
                print(f"    [OK] 下载完成: {dest.name} ({mb:.1f} MB, {time.time() - t0:.1f}s)", flush=True)
                return
            print(f"    [回退] aria2c 退出码 {proc.returncode}，尝试多 DNS 边缘探测 + curl ...", flush=True)
        except subprocess.TimeoutExpired:
            print(f"    [回退] aria2c 超过总超时 {max_total_sec}s，尝试多 DNS 边缘探测 + curl ...", flush=True)
        dest.unlink(missing_ok=True)
        Path(str(dest) + ".aria2").unlink(missing_ok=True)

    if shutil.which("curl"):
        parsed = urlparse(url)
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if host:
            cand_ips = _collect_candidate_ips(host)
            print(f"    [dns] {host} 解析到 {len(cand_ips)} 个候选节点 IP", flush=True)
            tried_ips: set[str] = set()
            for attempt in range(3):
                remaining_ips = [ip for ip in cand_ips if ip not in tried_ips]
                if not remaining_ips:
                    break
                hit = _probe_live_ip_and_size(url, host, port, remaining_ips)
                if hit is None:
                    break
                ip, total_size, supports_ranges = hit
                tried_ips.add(ip)
                remaining = max(30, int(max_total_sec - (time.time() - t0)))
                print(
                    f"    [curl-pinned] 第 {attempt + 1}/3 次尝试 ({'8 线程分片' if supports_ranges and total_size >= 16 * 1048576 else '单线程'}) IP={ip}",
                    flush=True,
                )
                if _download_curl_pinned(url, dest, host, port, ip, total_size, supports_ranges, remaining):
                    mb = dest.stat().st_size / 1048576.0
                    print(f"    [OK] 下载完成: {dest.name} ({mb:.1f} MB, {time.time() - t0:.1f}s)", flush=True)
                    return
                print(f"    [回退] 边缘节点 {ip} 下载未完成，尝试下一个可用节点 ...", flush=True)

        remaining = max(30, int(max_total_sec - (time.time() - t0)))
        print(f"    [curl] 尝试常规下载: {dest.name} (限时 {remaining}s)", flush=True)
        curl_cmd = [
            "curl", "-fSL",
            "--connect-timeout", "15",
            "--speed-limit", "10240",
            "--speed-time", "45",
            "--max-time", str(remaining),
            "--retry", "2",
            "-A", _CHROME_UA,
            "-o", str(dest),
            url,
        ]
        try:
            proc = subprocess.run(curl_cmd, timeout=remaining + 10)
            if proc.returncode == 0 and dest.is_file() and dest.stat().st_size > 0:
                mb = dest.stat().st_size / 1048576.0
                print(f"    [OK] 下载完成: {dest.name} ({mb:.1f} MB, {time.time() - t0:.1f}s)", flush=True)
                return
            print(f"    [回退] curl 退出码 {proc.returncode}，尝试 urllib ...", flush=True)
        except subprocess.TimeoutExpired:
            print("    [回退] curl 超时，尝试 urllib ...", flush=True)
        dest.unlink(missing_ok=True)

    req = urllib.request.Request(url, headers={"User-Agent": _CHROME_UA})
    sock_timeout = min(timeout, 15)
    with urllib.request.urlopen(req, timeout=sock_timeout) as resp, dest.open("wb") as out:
        total = int(resp.headers.get("Content-Length") or 0)
        done = 0
        last_log = time.time()
        while True:
            if time.time() - t0 > max_total_sec:
                raise TimeoutError(f"下载 {dest.name} 超过总墙钟超时 {max_total_sec}s")
            chunk = resp.read(32768)
            if not chunk:
                break
            out.write(chunk)
            done += len(chunk)
            if time.time() - last_log >= 10:
                if total > 0:
                    print(f"    下载进度 {done * 100 // total}% ({done // 1048576}/{total // 1048576} MB)", flush=True)
                else:
                    print(f"    已下载 {done // 1048576} MB", flush=True)
                last_log = time.time()
    mb = dest.stat().st_size / 1048576.0 if dest.is_file() else 0.0
    print(f"    [OK] 下载完成: {dest.name} ({mb:.1f} MB, {time.time() - t0:.1f}s)", flush=True)


def _extract_zip(arc: Path, dest_dir: Path) -> None:
    dest_dir.mkdir(parents=True, exist_ok=True)
    if os.name != "nt" and shutil.which("unzip"):
        subprocess.run(["unzip", "-q", "-o", str(arc), "-d", str(dest_dir)], check=True, timeout=300)
        return
    with zipfile.ZipFile(arc) as zf:
        zf.extractall(dest_dir)


def _download_sdk_zip(rel_path: str, dest_dir: Path, tools_dir: Path) -> None:
    arc = tools_dir / Path(rel_path).name
    last_err: Exception | None = None
    for base in _SDK_MIRRORS:
        try:
            print(f"[*] 下载 {base}{rel_path} ...", flush=True)
            _download_file(base + rel_path, arc)
            _extract_zip(arc, dest_dir)
            arc.unlink(missing_ok=True)
            return
        except Exception as exc:
            last_err = exc
            arc.unlink(missing_ok=True)
            Path(str(arc) + ".aria2").unlink(missing_ok=True)
            print(f"    [回退] 下载失败: {exc}", flush=True)
    raise RuntimeError(f"下载 SDK 组件失败 ({rel_path}): {last_err}")


def _chmod_exec(bin_dir: Path) -> None:
    if os.name == "nt":
        return
    for root, _, files in os.walk(bin_dir):
        for fn in files:
            p = Path(root) / fn
            if p.suffix == "" or fn.startswith("qemu-"):
                try:
                    os.chmod(p, 0o755)
                except OSError:
                    pass


def _resolve_sysimg_rel_path(api_level: str) -> str:
    try:
        xml_url = "https://dl.google.com/android/repository/sys-img/google_apis/sys-img2-3.xml"
        text = urllib.request.urlopen(xml_url, timeout=30).read().decode("utf-8", errors="replace")
        pat = re.compile(rf"(x86_64-{re.escape(api_level)}_r\d+\.zip)")
        for block in re.findall(r"<remotePackage[^>]*>.*?</remotePackage>", text, re.S):
            if 'ref="channel-0"' in block:
                hits = pat.findall(block)
                if hits:
                    return f"sys-img/google_apis/{hits[-1]}"
    except Exception:
        pass
    return _SYSIMG_FALLBACKS.get(api_level, _SYSIMG_FALLBACKS["31"])


def _fetch_latest_apk_version() -> str:
    resp = requests.get(LYNKCO_VERSION_INFO_URL, timeout=20)
    resp.raise_for_status()
    ver_raw = str((resp.json().get("data") or {}).get("androidNewestVersion") or "").strip()
    ver = re.sub(r"^v", "", ver_raw, flags=re.IGNORECASE)
    if not re.fullmatch(r"\d+\.\d+\.\d+", ver):
        raise RuntimeError(f"无法识别官方最新 APK 版本号: {ver_raw!r}")
    return ver


def _setup_emulator_and_boot(tools_dir: Path, api_level: str, sysimg_url: str = "") -> tuple[str, subprocess.Popen[bytes]]:
    if not Path("/dev/kvm").exists():
        raise RuntimeError("当前运行环境缺少 /dev/kvm 硬件虚拟化，请在带 KVM 的 Linux 环境或 GitHub Actions runner 运行。")
    sdk_root = tools_dir / "sdk"
    sdk_root.mkdir(parents=True, exist_ok=True)
    emu_bin = sdk_root / "emulator" / "emulator"
    adb_bin = sdk_root / "platform-tools" / "adb"
    sysimg_dir = sdk_root / "system-images" / f"android-{api_level}" / "google_apis" / "x86_64"

    pre_roots = [
        p
        for p in (
            os.environ.get("ANDROID_HOME"),
            os.environ.get("ANDROID_SDK_ROOT"),
            "/usr/local/lib/android/sdk",
        )
        if p
    ]
    for pre_raw in dict.fromkeys(pre_roots):
        pre = Path(pre_raw)
        if not pre.is_dir() or pre.resolve() == sdk_root.resolve():
            continue
        pre_emu = pre / "emulator"
        if (pre_emu / "emulator").is_file() and not (sdk_root / "emulator").exists():
            (sdk_root / "emulator").symlink_to(pre_emu)
            print(f"[*] 复用预装 Android Emulator: {pre_emu}", flush=True)
        pre_pt = pre / "platform-tools"
        if (pre_pt / "adb").is_file() and not (sdk_root / "platform-tools").exists():
            (sdk_root / "platform-tools").symlink_to(pre_pt)
            print(f"[*] 复用预装 platform-tools: {pre_pt}", flush=True)

    if not emu_bin.exists():
        _download_sdk_zip(_PINNED_EMULATOR_ZIP, sdk_root, tools_dir)
        _chmod_exec(sdk_root / "emulator")
    if not adb_bin.exists():
        _download_sdk_zip(_PLATFORM_TOOLS_ZIP, sdk_root, tools_dir)
        _chmod_exec(sdk_root / "platform-tools")
    (sdk_root / "platforms" / f"android-{api_level}").mkdir(parents=True, exist_ok=True)

    if not sysimg_dir.exists():
        if sysimg_url:
            arc = tools_dir / "custom_sysimg.zip"
            _download_file(sysimg_url, arc)
            _extract_zip(arc, sysimg_dir.parent)
            arc.unlink(missing_ok=True)
        else:
            rel = _resolve_sysimg_rel_path(api_level)
            _download_sdk_zip(rel, sysimg_dir.parent, tools_dir)

    avd_name = f"cloudcheck_gric_x64_{api_level}"
    avd_home = Path.home() / ".android" / "avd"
    avd_dir = avd_home / f"{avd_name}.avd"
    avd_dir.mkdir(parents=True, exist_ok=True)
    (avd_home / f"{avd_name}.ini").write_text(
        f"avd.ini.encoding=UTF-8\npath={avd_dir}\npath.rel=avd/{avd_name}.avd\ntarget=android-{api_level}\n",
        encoding="utf-8",
    )
    (avd_dir / "config.ini").write_text(
        "\n".join(
            [
                "avd.ini.encoding=UTF-8",
                f"image.sysdir.1=system-images/android-{api_level}/google_apis/x86_64/",
                "tag.id=google_apis",
                "tag.display=Google APIs",
                "abi.type=x86_64",
                "hw.cpu.arch=x86_64",
                "hw.cpu.ncore=4",
                "hw.ramSize=3072",
                "hw.lcd.width=1080",
                "hw.lcd.height=1920",
                "hw.lcd.density=440",
                "hw.keyboard=yes",
                "hw.gpu.enabled=yes",
                "hw.gpu.mode=auto",
                "disk.dataPartition.size=4294967296",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    emu_env = os.environ.copy()
    emu_env["ANDROID_HOME"] = str(sdk_root)
    emu_env["ANDROID_SDK_ROOT"] = str(sdk_root)
    emu_log = Path("/tmp/gric_emulator.log")
    lf = emu_log.open("wb")
    proc = subprocess.Popen(
        [
            str(emu_bin),
            "-avd",
            avd_name,
            "-no-window",
            "-gpu",
            "swiftshader_indirect",
            "-memory",
            "3072",
            "-cores",
            "4",
            "-no-audio",
            "-no-boot-anim",
            "-no-snapshot-load",
            "-no-snapshot-save",
        ],
        stdout=lf,
        stderr=subprocess.STDOUT,
        env=emu_env,
    )
    print(f"[*] 无头冷启动模拟器 {avd_name} ...", flush=True)
    t_boot = time.time()
    last_boot_log = t_boot
    deadline = t_boot + 240
    while time.time() < deadline:
        if proc.poll() is not None:
            _print_emulator_log_tail(emu_log)
            raise RuntimeError(f"模拟器进程提前退出 (code={proc.returncode})，请查看 /tmp/gric_emulator.log")
        state = str(_adb(str(adb_bin), "get-state")).strip()
        if state == "device":
            booted = str(_adb(str(adb_bin), "shell", "getprop", "sys.boot_completed")).strip()
            if booted == "1":
                break
        if time.time() - last_boot_log >= 15:
            print(f"    等待模拟器启动中 ({int(time.time() - t_boot)}s, adb={state or 'none'}) ...", flush=True)
            last_boot_log = time.time()
        time.sleep(3)
    else:
        proc.terminate()
        _print_emulator_log_tail(emu_log)
        raise RuntimeError("模拟器启动超时（240s）")

    abilist = str(_adb(str(adb_bin), "shell", "getprop", "ro.product.cpu.abilist")).strip()
    print(f"[*] 模拟器启动就绪，ro.product.cpu.abilist={abilist}", flush=True)
    if "arm64-v8a" not in abilist:
        proc.terminate()
        raise RuntimeError(
            f"当前系统镜像 (API {api_level}) 运行期未包含 arm64-v8a 翻译支持 (abilist={abilist})，请切换 sysimg_api 或传入带 libndk 的镜像 URL。"
        )
    return str(adb_bin), proc


def _app_main_pid(adb_bin: str) -> str | None:
    out = str(_adb(adb_bin, "shell", "pidof", LYNKCO_PKG)).strip()
    for pid in out.split():
        cmd = str(_adb(adb_bin, "shell", "cat", f"/proc/{pid}/cmdline")).strip("\r\n\x00")
        if LYNKCO_PKG in cmd and ":" not in cmd:
            return pid
    return None


def _tap_consent(adb_bin: str) -> bool:
    try:
        _adb(adb_bin, "shell", "uiautomator", "dump", "/sdcard/gric_ui.xml", timeout=20)
        xml = str(_adb(adb_bin, "shell", "cat", "/sdcard/gric_ui.xml", timeout=15))
        for text in CONSENT_TEXTS:
            for pat in (
                rf'text="{text}[^"]*"[^>]*bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"',
                rf'bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"[^>]*text="{text}[^"]*"',
            ):
                m = re.search(pat, xml)
                if m:
                    x = (int(m.group(1)) + int(m.group(3))) // 2
                    y = (int(m.group(2)) + int(m.group(4))) // 2
                    _adb(adb_bin, "shell", "input", "tap", str(x), str(y), timeout=10)
                    print(f"    [>] 已自动点击引导按钮 ({x},{y})", flush=True)
                    return True
    except Exception:
        pass
    return False


def _capture_heap_snapshots(adb_bin: str, snap_dir: Path, wait_sec: int = 120) -> list[Path]:
    print(f"[*] 启动领克 App: {LYNKCO_ACTIVITY}", flush=True)
    _adb(adb_bin, "shell", "am", "start", "-n", LYNKCO_ACTIVITY)
    deadline = time.time() + 60
    pid = None
    while time.time() < deadline:
        pid = _app_main_pid(adb_bin)
        if pid:
            break
        time.sleep(3)
    if not pid:
        return []
    print(f"[*] 主进程 PID={pid}，尝试点击隐私协议 ...", flush=True)
    t0 = time.time()
    while time.time() - t0 < min(wait_sec, 60):
        if _app_main_pid(adb_bin) is None:
            break
        if _tap_consent(adb_bin):
            break
        time.sleep(2)

    snaps: list[Path] = []
    seen_pid = _app_main_pid(adb_bin)
    next_tap = time.time() + 20
    seq = 0
    while time.time() - t0 < wait_sec + 45:
        cur_pid = _app_main_pid(adb_bin)
        if cur_pid is None:
            break
        if cur_pid != seen_pid:
            seen_pid = cur_pid
        if time.time() > next_tap:
            next_tap += 20
            _tap_consent(adb_bin)
        maps = str(_adb(adb_bin, "shell", "cat", f"/proc/{cur_pid}/maps"))
        regions: list[tuple[int, int]] = []
        for line in maps.splitlines():
            m = re.match(r"([0-9a-f]+)-([0-9a-f]+) (rw\S*) \S+ \S+ \S+\s*(.*)", line)
            if m and "dalvik-main space" in m.group(4) and m.group(3).startswith("rw"):
                regions.append((int(m.group(1), 16), int(m.group(2), 16)))
        bs = 32 * 1048576
        round_files = 0
        for start, end in regions[:4]:
            hi = end
            while hi > start:
                lo = max(start, hi - bs)
                hi = lo
                skip = lo // 4096
                cnt = (min(end, lo + bs) - lo) // 4096
                try:
                    data = _adb(adb_bin, "exec-out", f"dd if=/proc/{cur_pid}/mem bs=4096 skip={skip} count={cnt}", binary=True, timeout=120)
                except Exception:
                    break
                if isinstance(data, bytes) and data:
                    out_p = snap_dir / f"heap_{seq:03d}_{lo:x}.bin"
                    out_p.write_bytes(data[: cnt * 4096])
                    snaps.append(out_p)
                    round_files += 1
        seq += 1
        if round_files:
            print(f"    [*] 第 {seq} 轮快照完成 (+{round_files} 块，共 {len(snaps)} 块)", flush=True)
        time.sleep(2)
    return snaps


def _print_emulator_log_tail(emu_log: Path, lines: int = 40) -> None:
    if not emu_log.is_file():
        return
    try:
        tail = emu_log.read_text(encoding="utf-8", errors="replace").splitlines()[-lines:]
        print("--- emulator.log tail ---", flush=True)
        for line in tail:
            print(line, flush=True)
        print("--- end emulator.log tail ---", flush=True)
    except Exception:
        pass


def _extract_utf16be_ascii(blob: bytes) -> bytes:
    runs = re.findall(rb"(?:\x00[\x20-\x7e]){8,}", blob)
    if not runs:
        return b""
    return b"\n".join(r[1::2] for r in runs)


def _dump_hprof_fallback(adb_bin: str, pid: str, snap_dir: Path, seq: int) -> Path | None:
    remote = "/data/local/tmp/cc_heap.hprof"
    try:
        _adb(adb_bin, "shell", "rm", "-f", remote, timeout=10)
        _adb(adb_bin, "shell", "am", "dumpheap", pid, remote, timeout=30)
        last_sz = -1
        stable = 0
        for _ in range(8):
            time.sleep(1.5)
            sz_raw = str(_adb(adb_bin, "shell", f"stat -c %s {remote} 2>/dev/null", timeout=10)).strip()
            if sz_raw.isdigit():
                sz = int(sz_raw)
                if sz > 100000:
                    if sz == last_sz:
                        stable += 1
                        if stable >= 1:
                            break
                    else:
                        stable = 0
                    last_sz = sz
        if last_sz <= 100000:
            print(f"    [diag] HPROF 未生成或过小 (size={last_sz})", flush=True)
            return None
        raw = _adb(adb_bin, "exec-out", f"cat {remote} 2>/dev/null", binary=True, timeout=90)
        _adb(adb_bin, "shell", "rm", "-f", remote, timeout=10)
        if not isinstance(raw, bytes) or len(raw) <= 100000:
            return None
        out_p = snap_dir / f"hprof_{seq:03d}.bin"
        out_p.write_bytes(raw)
        print(f"    [*] HPROF 堆快照完成 ({len(raw) / 1048576:.1f} MB)", flush=True)
        return out_p
    except Exception as exc:
        print(f"    [diag] HPROF 回退异常（忽略）: {str(exc)[:160]}", flush=True)
        return None


def _dump_single_round(adb_bin: str, pid: str, snap_dir: Path, seq: int) -> tuple[list[Path], int]:
    maps = str(_adb(adb_bin, "shell", "cat", f"/proc/{pid}/maps"))
    regions: list[tuple[int, int]] = []
    for line in maps.splitlines():
        m = re.match(r"([0-9a-f]+)-([0-9a-f]+) (rw\S*) \S+ \S+ \S+\s*(.*)", line)
        if m and ("dalvik-main space" in m.group(4) or "dalvik-non moving space" in m.group(4)) and m.group(3).startswith("rw"):
            regions.append((int(m.group(1), 16), int(m.group(2), 16)))
    regions.sort(key=lambda r: r[1] - r[0], reverse=True)
    if seq == 1:
        desc = [f"{s:#x}-{e:#x}({(e - s) / 1048576:.1f}MB)" for s, e in regions[:4]]
        print(f"    [*] 首轮 dalvik 堆匹配 {len(regions)} 个区域: {desc}", flush=True)
    bs = 32 * 1048576
    round_cap = 512 * 1048576
    written = 0
    files: list[Path] = []
    diag_done = False
    for start, end in regions[:4]:
        lo = start
        zero_streak = 0
        while lo < end and written < round_cap:
            hi = min(end, lo + bs)
            skip = lo // 4096
            cnt = (hi - lo) // 4096
            cur_lo = lo
            lo = hi
            try:
                data = _adb(
                    adb_bin,
                    "exec-out",
                    f"dd if=/proc/{pid}/mem bs=4096 skip={skip} count={cnt} 2>/dev/null",
                    binary=True,
                    timeout=120,
                )
            except Exception:
                break
            if isinstance(data, bytes) and len(data) >= 4096:
                chunk = data[: cnt * 4096]
                if chunk.count(0) == len(chunk):
                    zero_streak += 1
                    if zero_streak >= 4:
                        break
                    continue
                zero_streak = 0
                out_p = snap_dir / f"heap_{seq:03d}_{cur_lo:x}.bin"
                out_p.write_bytes(chunk)
                files.append(out_p)
                written += len(chunk)
            else:
                if seq == 1 and not diag_done:
                    diag_done = True
                    diag = str(
                        _adb(
                            adb_bin,
                            "shell",
                            f"dd if=/proc/{pid}/mem bs=4096 skip={skip} count=1 2>&1 | head -c 240",
                            timeout=15,
                        )
                    )
                    print(f"    [diag] dd 首块探测 (skip={skip}, len={len(data) if isinstance(data, bytes) else -1}): {diag!r}", flush=True)
                break
    return files, written


def _trim_counter(counter: Counter[str], keep: int = 500) -> Counter[str]:
    if len(counter) <= keep:
        return counter
    return Counter(dict(counter.most_common(keep)))


def _cmd_auto_ci(args: argparse.Namespace) -> int:
    if platform.system() != "Linux":
        raise RuntimeError("auto-ci 模式仅支持带 /dev/kvm 的 Linux 环境")
    if not args.sealed_pub_key or not args.job_nonce:
        raise RuntimeError("必须提供 --sealed-pub-key 和 --job-nonce（拒绝明文输出）")

    tools_dir = Path.home() / ".cloudcheck-gric-tools"
    emu_proc: subprocess.Popen[bytes] | None = None
    try:
        apk_ver = (args.apk_version or "").strip().lstrip("vV") or _fetch_latest_apk_version()
        apk_path = Path(args.apk_path) if args.apk_path else (tools_dir / f"lynkco-64-v{apk_ver}.apk")
        if not apk_path.is_file():
            apk_url = f"{LYNKCO_APK_CDN_PREFIX}{apk_ver}.apk"
            print(f"[*] 从官方 CDN 下载领克 APK v{apk_ver}: {apk_url}", flush=True)
            _download_file(apk_url, apk_path)

        adb_bin, emu_proc = _setup_emulator_and_boot(tools_dir, args.sysimg_api, args.sysimg_url or "")
        runtime_anchor_list: list[bytes] = []
        for prop in ("ro.product.model", "ro.build.product"):
            val = str(_adb(adb_bin, "shell", "getprop", prop)).strip()
            if len(val) >= 5 and val.isascii():
                runtime_anchor_list.append(val.encode("ascii"))
        runtime_anchors = tuple(dict.fromkeys(runtime_anchor_list))
        if runtime_anchors:
            print(f"[*] 运行期动态锚点: {[a.decode('ascii') for a in runtime_anchors]}", flush=True)

        print("[*] 安装领克 APK 并启用 adb root ...", flush=True)
        inst = subprocess.run([adb_bin, "install", "-r", str(apk_path)], capture_output=True, text=True, timeout=180)
        if inst.returncode != 0:
            raise RuntimeError(f"APK 安装失败: {(inst.stderr or inst.stdout)[:300]}")
        _adb(adb_bin, "root")
        time.sleep(2)
        _adb(adb_bin, "wait-for-device")
        try:
            _adb(adb_bin, "shell", "setenforce", "0", timeout=10)
        except Exception:
            pass
        uid_out = str(_adb(adb_bin, "shell", "id", timeout=10)).strip()
        se_out = str(_adb(adb_bin, "shell", "getenforce", timeout=10)).strip()
        print(f"[*] adb 权限校验: id={uid_out} | selinux={se_out}", flush=True)

        found_secret = ""
        verified_by = ""
        seen_tier1: set[str] = set()
        global_hex_counter: Counter[str] = Counter()
        online_budget = 60
        total_chunks = 0
        all_anchors = tuple(dict.fromkeys(CFG_ANCHORS + runtime_anchors))

        print(f"[*] 启动领克 App: {LYNKCO_ACTIVITY}", flush=True)
        _adb(adb_bin, "shell", "am", "start", "-n", LYNKCO_ACTIVITY)
        pid_deadline = time.time() + 60
        pid = None
        while time.time() < pid_deadline:
            pid = _app_main_pid(adb_bin)
            if pid:
                break
            time.sleep(3)
        if not pid:
            try:
                logcat = str(_adb(adb_bin, "shell", "logcat", "-d", "-t", "3000"))
                Path("/tmp/gric_logcat.txt").write_text(logcat, encoding="utf-8", errors="replace")
            except Exception:
                pass
            raise RuntimeError("未能检测到领克主进程启动，请检查 /tmp/gric_logcat.txt")

        seen_pid = pid
        print(f"[*] 主进程 PID={pid}，尝试点击隐私协议（最多 30s）...", flush=True)
        t_consent = time.time()
        while time.time() - t_consent < 30:
            if _app_main_pid(adb_bin) is None:
                break
            if _tap_consent(adb_bin):
                break
            time.sleep(2)

        def _wait_pid_with_restart() -> str | None:
            nonlocal seen_pid
            cur = _app_main_pid(adb_bin)
            if cur is not None:
                if cur != seen_pid:
                    print(f"[*] 主进程 PID 变化 {seen_pid} -> {cur}（崩溃重启），继续采样", flush=True)
                    seen_pid = cur
                return cur
            restarted_activity = False
            for step in range(10):
                if step == 5 and not restarted_activity:
                    restarted_activity = True
                    print("[*] 主进程暂未自动拉起，重新执行 am start ...", flush=True)
                    _adb(adb_bin, "shell", "am", "start", "-n", LYNKCO_ACTIVITY)
                time.sleep(2)
                cur = _app_main_pid(adb_bin)
                if cur is not None:
                    if cur != seen_pid:
                        print(f"[*] 主进程 PID 变化 {seen_pid} -> {cur}（崩溃重启），继续采样", flush=True)
                        seen_pid = cur
                    return cur
            return None

        with tempfile.TemporaryDirectory(prefix="gric_snaps_") as snap_tmp:
            snap_dir = Path(snap_tmp)
            try:
                for round_idx in range(1, 9):
                    if round_idx >= 2:
                        _tap_consent(adb_bin)
                        time.sleep(12)
                    cur_pid = _wait_pid_with_restart()
                    if cur_pid is None:
                        print(f"    [*] 第 {round_idx}/8 轮前主进程无法恢复，结束采样。", flush=True)
                        break
                    round_files, round_bytes = _dump_single_round(adb_bin, cur_pid, snap_dir, round_idx)
                    extra_hprof: Path | None = None
                    if round_bytes < 1048576:
                        extra_hprof = _dump_hprof_fallback(adb_bin, cur_pid, snap_dir, round_idx)
                        if extra_hprof is not None:
                            round_files.append(extra_hprof)
                    total_chunks += len(round_files)
                    round_hex_hits = 0
                    round_anchor_hits: Counter[str] = Counter()
                    new_tier1: list[str] = []
                    for p in round_files:
                        try:
                            raw_blob = p.read_bytes()
                        finally:
                            p.unlink(missing_ok=True)
                        scan_blobs = [raw_blob]
                        if p.name.startswith("hprof_"):
                            utf16_ascii = _extract_utf16be_ascii(raw_blob)
                            if utf16_ascii:
                                scan_blobs.append(utf16_ascii)
                        for blob in scan_blobs:
                            sts_hits = [(sts, blob, off + len(sts)) for sts, off in extract_sts_candidates(blob)]
                            if sts_hits:
                                hit = verify_sts_self(sts_hits)
                                if hit:
                                    found_secret = hit
                                    verified_by = "sts_self_verify"
                                    break
                            for anc in all_anchors:
                                c_anc = blob.count(anc)
                                if c_anc:
                                    round_anchor_hits[anc.decode("ascii", errors="ignore")] += c_anc
                            for cand in collect_cfg_anchor_candidates([blob], extra_anchors=runtime_anchors):
                                if cand not in seen_tier1:
                                    seen_tier1.add(cand)
                                    new_tier1.append(cand)
                            for m in HEX32_RE.finditer(blob):
                                val = m.group(0).decode("ascii")
                                global_hex_counter[val] += 1
                                round_hex_hits += 1
                            if len(global_hex_counter) > 5000:
                                global_hex_counter = _trim_counter(global_hex_counter, keep=500)
                        if found_secret:
                            break
                    for p in round_files:
                        p.unlink(missing_ok=True)
                    print(
                        f"    [*] 第 {round_idx}/8 轮流式快照完成（PID={cur_pid}, {len(round_files)} 块, dd_nz={round_bytes / 1048576:.1f}MB, hex32={round_hex_hits}, 锚点命中={dict(round_anchor_hits)}, 累计Tier1={len(seen_tier1)}, 去重hex32={len(global_hex_counter)}）",
                        flush=True,
                    )
                    if found_secret:
                        break
                    if new_tier1 and online_budget > 0:
                        batch = new_tier1[:online_budget]
                        print(f"    [*] 第 {round_idx} 轮新增 Tier1 锚点候选 {len(batch)} 个（剩余预算 {online_budget}）", flush=True)
                        res1 = verify_candidates_online(batch, max_candidates=len(batch), delay_sec=0.25)
                        online_budget -= int(res1.get("tested") or 0)
                        if res1["found"]:
                            found_secret = res1["secret"]
                            verified_by = res1["verified_by"]
                            break
                        if res1["risk_stopped"]:
                            raise RuntimeError(res1["stop_reason"])
                global_hex_counter = _trim_counter(global_hex_counter, keep=500)
            finally:
                try:
                    logcat = str(_adb(adb_bin, "shell", "logcat", "-d", "-t", "3000"))
                    Path("/tmp/gric_logcat.txt").write_text(logcat, encoding="utf-8", errors="replace")
                except Exception:
                    pass

        if total_chunks == 0:
            raise RuntimeError("未能捕获到领克主进程堆快照，请检查 /tmp/gric_logcat.txt")

        if not found_secret and args.har:
            tier2_har = [k for k, _ in global_hex_counter.most_common(200)]
            har_hit = verify_candidates_with_har(tier2_har, Path(args.har))
            if har_hit:
                found_secret = har_hit
                verified_by = "har_offline_verify"

        if not found_secret:
            tier2 = [k for k, _ in global_hex_counter.most_common(500) if k not in seen_tier1][:30]
            print(f"[*] Tier2 受限兜底候选数：{len(tier2)}", flush=True)
            res2 = verify_candidates_online(tier2, max_candidates=30, delay_sec=0.25)
            if res2["found"]:
                found_secret = res2["secret"]
                verified_by = res2["verified_by"]
            elif res2["risk_stopped"]:
                raise RuntimeError(res2["stop_reason"])

        if not found_secret:
            raise RuntimeError("已完成堆快照扫描与双接口签名校验，未命中有效 gricSecret（无明文泄露）。")

        sealed = seal_gric_payload(
            args.sealed_pub_key,
            {
                "gricSecret": found_secret,
                "apkVersion": apk_ver,
                "verifiedBy": verified_by,
                "createdAt": datetime.now(timezone.utc).isoformat(),
            },
            job_nonce=args.job_nonce,
        )
        out_obj = {
            "sealed_envelope": sealed,
            "job_nonce": args.job_nonce,
            "apk_version": apk_ver,
            "verified_by": verified_by,
        }
        out_path = Path(args.output_sealed_file)
        out_path.write_text(json.dumps(out_obj, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"[OK] gricSecret 验证命中（{verified_by}，掩码={_mask(found_secret)}），已加密封包写入 {out_path}")
        print(f"SEALED_ENVELOPE={sealed}")
        summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary_path:
            with open(summary_path, "a", encoding="utf-8") as sf:
                sf.write("### GRIC 密钥端到端加密信封（不含任何明文）\n\n")
                sf.write(f"- APK 版本：`v{apk_ver}`\n- 校验方式：`{verified_by}`\n")
                sf.write(f"- 会话 Nonce：`{args.job_nonce}`\n\n```text\n{sealed}\n```\n")
        return 0
    finally:
        if emu_proc is not None and emu_proc.poll() is None:
            emu_proc.terminate()
            try:
                emu_proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                emu_proc.kill()


def _run_dry_run() -> int:
    sample_secret = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"
    register_secret_value(sample_secret)
    synthetic_blob = (
        b"junk\x00" + sample_secret.encode("ascii") + b"\x00google\x00sdk_gphone64_x86_64\x00Android 13 (API 33)\x00"
    )
    cands = collect_cfg_anchor_candidates([synthetic_blob])
    assert sample_secret in cands, "anchor candidate scan failed"

    seal_ok = False
    seal_note = "ok"
    try:
        priv, pub = generate_ephemeral_keypair()
        nonce = "dryrun_nonce_01"
        token = seal_gric_payload(pub, {"gricSecret": sample_secret, "apkVersion": "dry-run"}, job_nonce=nonce)
        opened = unseal_gric_payload(priv, token, expected_nonce=nonce)
        assert opened["gricSecret"] == sample_secret
        seal_ok = True
    except ImportError:
        seal_note = "skipped_no_cryptography"

    print(
        json.dumps(
            {
                "mode": "gric_extract_dry_run",
                "networkCalls": 0,
                "adbCalls": 0,
                "anchorCandidateCount": len(cands),
                "sealRoundtripOk": seal_ok,
                "sealNote": seal_note,
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="GRIC 密钥零抓包自动提取与 X25519 封包工具")
    ap.add_argument("--dry-run", action="store_true", help="离线零网络自检")
    sub = ap.add_subparsers(dest="cmd")

    p_ci = sub.add_parser("auto-ci", help="CI 无头模拟器全自动提取并加密封包")
    p_ci.add_argument("--sealed-pub-key", required=True, help="接收方一次性 X25519 公钥 (Base64URL)")
    p_ci.add_argument("--job-nonce", required=True, help="会话一次性 nonce")
    p_ci.add_argument("--sysimg-api", default="31", choices=("31", "30", "34", "33"))
    p_ci.add_argument("--sysimg-url", default="")
    p_ci.add_argument("--apk-version", default="")
    p_ci.add_argument("--apk-path", default="")
    p_ci.add_argument("--har", default="")
    p_ci.add_argument("--wait-sec", type=int, default=120)
    p_ci.add_argument("--output-sealed-file", default="gric-sealed.json")

    args = ap.parse_args(argv)
    if args.dry_run:
        return _run_dry_run()
    if args.cmd == "auto-ci":
        return _cmd_auto_ci(args)
    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
