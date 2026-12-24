# -*- coding: utf-8 -*-
"""
领克车辆档案、账户扩展参数与吉利 GRIC 实时车联（严格只读）模块：

1. 第一阶段（现有 Token + 现有 nativeAppKey/nativeAppSecret 直连，实测 8 个只读接口全 HTTP 200）：
   - GET /auth/user/info                   账号基础资料（剥离 mobile / idCode / email / loginIp）
   - GET /app/member/service/memberInFo    会员等级、勋章、身份标识（剥离 realName / email）
   - GET /app/energy/expire                即将过期 Co客积分与过期日期（上游拼写 expriedDate）
   - GET /app/setUp/all/count              卡券总数、积分、成长值、勋章与社区计数
   - GET /app/setUp/check/car/owner        认证车主布尔值
   - GET /app/car/afterSale/vehicleFile    售后车辆档案列表（内存提取 VIN，对外仅输出脱敏 vin_masked）
   - GET /app/car/vehicleFile?vin=<vin>    车辆外观颜色、配置 SKU 与类目信息
   - GET /app/car/sim/cert/record          车机 SIM 实名状态（严格剥离 ownerInfo / agentInfo）

2. 第二阶段（可选配置 gricSecret 后自动解锁 GRIC 车联实时状态，约 7 天有效 JWT 加密缓存）：
   - GET /auth/oauth2/access-code?scope=openid&state=vehiclenet
   - POST https://gric-api.geely.com/ms-midground-user/api/v1.0/user/auth/get/token
   - GET https://gric-api.geely.com/ms-vehicle-core/api/v1.0/vehicle/favorite-vehicles
   - GET https://gric-hf-api.geely.com/ms-vehicle-account/api/v1.0/vehicle-detail?os=1
   - GET https://gric-hf-api.geely.com/ms-vehicle-status/api/v2.0/vehicle/status/latest
   - GET https://gric-hf-api.geely.com/ms-app-message-center/api/v1.0/car/message/messageCount

隐私与安全红线：
- 严格只读，绝不调用远程控车/锁车/空调/充电等任何写接口；
- 绝不硬编码任何第三方密钥（gricSecret / lynkcoAppsecret 仅由入参/环境变量/加密库提供）；
- 严禁对外输出完整明文 VIN、手机号、身份证号、姓名、邮箱、IP、原始 GPS 经纬度或 JWT 明文；
- 严禁顶层导入 PIL（兼容 Termux 精简环境）。
"""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import ipaddress
import json
import sys
import time
from typing import Any, Mapping
from urllib.parse import urlparse
import uuid

from loguru import logger
import requests

from .common import (
    BASE_URL,
    NATIVE_BASE_URL,
    build_ios_signature,
    env_value,
    get_state_file,
    get_timeout,
    inspect_secrets_status,
    load_project_env,
    redact_text,
    register_secret_value,
    request_with_retry,
    resolve_credentials,
    setup_logging,
)
from .login import _build_client_native_headers, _resolve_secret_pair, load_token

GRIC_BASE_URL = "https://gric-hf-api.geely.com"
GRIC_API_BASE_URL = "https://gric-api.geely.com"
GRIC_DEFAULT_APP_ID = "GEELYCNCH001M0001"
GRIC_DEFAULT_APP_VERSION = "4.2.6"
_ALLOWED_TSP_HOST_SUFFIXES = (".geely.com", ".lynkco.com", ".lynkco.com.cn")


def _resolve_safe_tsp_host(raw_host: Any) -> str:
    """校验车辆下发的 `tspHost` 是否为合法的吉利/领克 HTTPS 网关域名，防 SSRF 回退默认域名。"""
    if not isinstance(raw_host, str):
        return GRIC_BASE_URL
    cleaned = raw_host.strip()
    if not cleaned or any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        return GRIC_BASE_URL
    candidate = cleaned if "://" in cleaned else f"https://{cleaned}"
    try:
        parsed = urlparse(candidate)
    except ValueError:
        return GRIC_BASE_URL
    if (
        parsed.scheme.lower() != "https"
        or parsed.username
        or parsed.password
        or parsed.port not in (None, 443)
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        return GRIC_BASE_URL
    host = (parsed.hostname or "").rstrip(".").lower()
    if not host:
        return GRIC_BASE_URL
    try:
        ipaddress.ip_address(host)
        return GRIC_BASE_URL
    except ValueError:
        pass
    if not any(host.endswith(sfx) and len(host) > len(sfx) for sfx in _ALLOWED_TSP_HOST_SUFFIXES):
        return GRIC_BASE_URL
    return f"https://{host}"

# 车辆头静态加密参数（与参考实现 geely_gric.py 一致，可经 GEELY_VEH_AES_KEY / GEELY_VEH_AES_IV 覆盖）
DEFAULT_VEH_AES_KEY = "2cd8bafdd1c4789a"
DEFAULT_VEH_AES_IV = "765a61ce8a29a2e1"

EP_USER_INFO = "/auth/user/info"
EP_MEMBER_INFO = "/app/member/service/memberInFo"
EP_ENERGY_EXPIRE = "/app/energy/expire"
EP_ALL_COUNT = "/app/setUp/all/count"
EP_CHECK_CAR_OWNER = "/app/setUp/check/car/owner"
EP_AFTERSALE_VEHICLE_FILE = "/app/car/afterSale/vehicleFile"
EP_VEHICLE_FILE = "/app/car/vehicleFile"
EP_SIM_CERT_RECORD = "/app/car/sim/cert/record"
EP_OAUTH2_ACCESS_CODE = "/auth/oauth2/access-code"

EP_GRIC_GET_TOKEN = "/ms-midground-user/api/v1.0/user/auth/get/token"
EP_GRIC_FAVORITE_VEHICLES = "/ms-vehicle-core/api/v1.0/vehicle/favorite-vehicles"
EP_GRIC_VEHICLE_DETAIL = "/ms-vehicle-account/api/v1.0/vehicle-detail"
EP_GRIC_VEHICLE_STATUS_LATEST = "/ms-vehicle-status/api/v2.0/vehicle/status/latest"
EP_GRIC_MESSAGE_COUNT = "/ms-app-message-center/api/v1.0/car/message/messageCount"
EP_GRIC_HEARTBEAT = "/ms-app-online-center/api/v2.0/app/hb"

_SHANGHAI_TZ = timezone(timedelta(hours=8))

_AUTH_CODES = frozenset(
    {
        "user-not-login",
        "user-login-invalid-expired",
        "401",
        "10001",
        "10002",
        "40001",
        "token_invalid",
        "token_expired",
        "unauthorized",
        "auth_invalid",
        "invalid_token",
        "not_login",
        "session_expired",
        "kick_out",
        "relogin",
    }
)

_AUTH_KEYWORDS = (
    "user-not-login",
    "user-login-invalid-expired",
    "未登录",
    "登录状态失效",
    "登录失效",
    "重新登录",
    "token无效",
    "token失效",
    "token过期",
    "unauthorized",
    "token expired",
    "invalid token",
    "not login",
)


# ---------------------------------------------------------------- 纯 Python AES-128-CBC 兜底 ----
_AES_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)
_AES_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(val: int) -> int:
    return ((val << 1) ^ 0x1B) & 0xFF if (val & 0x80) else (val << 1)


def _aes128_expand_key(key: bytes) -> list[list[int]]:
    words = [list(key[i : i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        temp = list(words[i - 1])
        if i % 4 == 0:
            temp = [_AES_SBOX[temp[(j + 1) % 4]] for j in range(4)]
            temp[0] ^= _AES_RCON[i // 4]
        prev = words[i - 4]
        words.append([prev[j] ^ temp[j] for j in range(4)])
    return [words[4 * r] + words[4 * r + 1] + words[4 * r + 2] + words[4 * r + 3] for r in range(11)]


def _aes128_encrypt_block(block: bytes, round_keys: list[list[int]]) -> bytes:
    state = [block[i] ^ round_keys[0][i] for i in range(16)]
    for rnd in range(1, 11):
        # SubBytes
        state = [_AES_SBOX[b] for b in state]
        # ShiftRows (column-major)
        state = [
            state[0], state[5], state[10], state[15],
            state[4], state[9], state[14], state[3],
            state[8], state[13], state[2], state[7],
            state[12], state[1], state[6], state[11],
        ]
        # MixColumns (skip on final round)
        if rnd < 10:
            mixed = [0] * 16
            for c in range(4):
                off = c * 4
                a0, a1, a2, a3 = state[off : off + 4]
                t = a0 ^ a1 ^ a2 ^ a3
                mixed[off] = a0 ^ t ^ _xtime(a0 ^ a1)
                mixed[off + 1] = a1 ^ t ^ _xtime(a1 ^ a2)
                mixed[off + 2] = a2 ^ t ^ _xtime(a2 ^ a3)
                mixed[off + 3] = a3 ^ t ^ _xtime(a3 ^ a0)
            state = mixed
        rk = round_keys[rnd]
        state = [state[i] ^ rk[i] for i in range(16)]
    return bytes(state)


def _aes128_cbc_encrypt_pure_python(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    pad_len = 16 - (len(plaintext) % 16)
    padded = plaintext + bytes([pad_len]) * pad_len
    round_keys = _aes128_expand_key(key)
    prev = iv
    out = bytearray()
    for off in range(0, len(padded), 16):
        block = bytes(padded[off + i] ^ prev[i] for i in range(16))
        enc = _aes128_encrypt_block(block, round_keys)
        out.extend(enc)
        prev = enc
    return bytes(out)


def encrypt_vehicle_identifier(
    vin: str,
    *,
    aes_key: str | None = None,
    aes_iv: str | None = None,
) -> str:
    """将 VIN 明文加密为 `X-VEHICLE-IDENTIFIER`（Base64(AES-128-CBC-PKCS7)）。"""
    cleaned_vin = str(vin or "").strip()
    if not cleaned_vin:
        raise ValueError("VIN 不能为空")
    key_bytes = (aes_key or env_value("GEELY_VEH_AES_KEY") or DEFAULT_VEH_AES_KEY).encode("utf-8")
    iv_bytes = (aes_iv or env_value("GEELY_VEH_AES_IV") or DEFAULT_VEH_AES_IV).encode("utf-8")
    if len(key_bytes) != 16 or len(iv_bytes) != 16:
        raise ValueError(f"VIN 加密 key/iv 必须各为 16 字节（当前 {len(key_bytes)}/{len(iv_bytes)}）")
    raw = cleaned_vin.encode("utf-8")
    try:
        from cryptography.hazmat.primitives import padding as crypto_padding
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        padder = crypto_padding.PKCS7(128).padder()
        padded = padder.update(raw) + padder.finalize()
        encryptor = Cipher(algorithms.AES(key_bytes), modes.CBC(iv_bytes)).encryptor()
        ciphertext = encryptor.update(padded) + encryptor.finalize()
    except ImportError:
        ciphertext = _aes128_cbc_encrypt_pure_python(raw, key_bytes, iv_bytes)
    return base64.b64encode(ciphertext).decode("ascii")


def mask_vin(vin: Any) -> str:
    """脱敏 VIN：仅保留前 4 后 4（如 `L6T7****1234`），短串全掩码。"""
    s = str(vin or "").strip()
    if not s:
        return ""
    if len(s) <= 8:
        return "*" * len(s)
    return f"{s[:4]}{'*' * max(4, len(s) - 8)}{s[-4:]}"


def mask_plate(plate: Any) -> str:
    """脱敏车牌号：保留前 2 后 1（如 `浙A****8`）。"""
    s = str(plate or "").strip()
    if not s:
        return ""
    if len(s) <= 3:
        return s[0] + "*" * (len(s) - 1)
    return f"{s[:2]}{'*' * max(3, len(s) - 3)}{s[-1]}"


def _safe_str(val: Any) -> str:
    if val is None or isinstance(val, bool):
        return ""
    return str(val).strip()


def _safe_float(val: Any) -> float | None:
    if val is None or isinstance(val, bool) or val == "":
        return None
    try:
        num = float(val)
    except (TypeError, ValueError):
        return None
    if num != num or num in (float("inf"), float("-inf")):
        return None
    return round(num, 2)


def _safe_int(val: Any) -> int | None:
    if val is None or isinstance(val, bool) or val == "":
        return None
    try:
        return int(float(val))
    except (TypeError, ValueError):
        return None


def _safe_bool(val: Any) -> bool | None:
    if isinstance(val, bool):
        return val
    if val is None or val == "":
        return None
    text = str(val).strip().lower()
    if text in ("1", "true", "yes", "on", "open", "locked"):
        return True
    if text in ("0", "false", "no", "off", "closed", "unlocked"):
        return False
    return None


def _first_present(mapping: Mapping[str, Any] | None, *keys: str) -> Any:
    if not isinstance(mapping, Mapping):
        return None
    for k in keys:
        if k in mapping and mapping[k] is not None and mapping[k] != "":
            return mapping[k]
    return None


def _extract_code_and_msg(payload: Any) -> tuple[str, str]:
    if not isinstance(payload, Mapping):
        return "", ""
    code = str(payload.get("code") if payload.get("code") is not None else "").strip()
    msg = str(payload.get("message") or payload.get("msg") or "").strip()
    return code, msg


def is_api_ok(payload: Any) -> bool:
    """兼容领克主网关与 GRIC 网关成功响应判定。"""
    if not isinstance(payload, Mapping):
        return False
    code = payload.get("code")
    if isinstance(code, str) and code.strip().lower() in ("success", "ok", "0", "200", "000000"):
        return True
    if isinstance(code, (int, float)) and not isinstance(code, bool) and int(code) in (0, 200):
        return True
    if payload.get("success") is True and code in (None, "", "0", 0, "success"):
        return True
    return False


def is_vehicle_auth_error(payload: Any, *, http_status: int | None = None) -> bool:
    """识别领克/GRIC 鉴权失效或顶下线响应。"""
    if http_status == 401:
        return True
    code, msg = _extract_code_and_msg(payload)
    if code.lower() in _AUTH_CODES:
        return True
    combined = f"{code} {msg}".lower()
    return any(kw in combined for kw in _AUTH_KEYWORDS)


def build_gric_signature(
    method: str,
    path: str,
    headers: Mapping[str, str],
    *,
    body: str = "",
    query: str = "",
    secret: str,
) -> str:
    """计算吉利 GRIC 网关 `X-SIGNATURE v2.1`（HMAC-SHA256 + Base64）。"""
    if not secret:
        raise ValueError("GRIC_SECRET 不能为空")
    register_secret_value(secret)
    lowered = {str(k).lower(): str(v) for k, v in headers.items() if v is not None}
    lines: list[str] = []
    for name in ("accept-language", "authorization"):
        if lowered.get(name):
            lines.append(f"{name}:{lowered[name]}")
    for k in sorted(k for k in lowered if k.startswith("x-") and k != "x-signature" and lowered[k]):
        lines.append(f"{k}:{lowered[k]}")
    if body:
        lines.append(base64.b64encode(hashlib.md5(body.encode("utf-8")).digest()).decode("ascii"))
    if query:
        lines.append(query)
    lines.append(method.upper())
    lines.append(path)
    sts = "\n".join(lines)
    digest = hmac.new(secret.encode("utf-8"), sts.encode("utf-8"), hashlib.sha256).digest()
    return base64.b64encode(digest).decode("ascii")


def decode_jwt_exp(jwt_token: str) -> int:
    """解码 JWT payload 中的 Unix `exp` 秒级时间戳，失败返回 0。"""
    raw = str(jwt_token or "").strip()
    if raw.lower().startswith("bearer "):
        raw = raw[7:].strip()
    parts = raw.split(".")
    if len(parts) < 2:
        return 0
    try:
        payload_b64 = parts[1] + "=" * (-len(parts[1]) % 4)
        payload = json.loads(base64.urlsafe_b64decode(payload_b64).decode("utf-8"))
        exp = int(payload.get("exp") or 0)
        return exp if exp > 0 else 0
    except Exception:
        return 0


def _normalize_gric_device_id(device_id: str) -> str:
    """确保 GRIC `X-DEVICE-ID` 长度满足网关下限（>= 18 字符，避免 `00A02` 校验失败）。"""
    cleaned = str(device_id or "").strip()
    if len(cleaned) >= 18:
        return cleaned
    if cleaned:
        return hashlib.sha256(f"lynkco-gric-device:{cleaned}".encode("utf-8")).hexdigest()[:32]
    return "00000000000000000000000000000000"


def _build_gric_headers(
    *,
    authorization: str = "",
    device_id: str = "",
    vehicle_identifier: str = "",
    vehicle_series: str = "",
    vehicle_brand: str = "LYNKCO",
    tsp_platform: str = "2",
    tenant_id: str = "LYNKCO",
    sales_platform: str = "LYNKCO",
    accept_language: str = "zh_CN",
    app_id: str = GRIC_DEFAULT_APP_ID,
    app_version: str = GRIC_DEFAULT_APP_VERSION,
    ts_ms: int | None = None,
    nonce: str | None = None,
) -> dict[str, str]:
    headers = {
        "accept-language": accept_language,
        "authorization": authorization,
        "x-api-signature-nonce": nonce or str(uuid.uuid4()),
        "x-api-signature-version": "2.1",
        "x-app-id": app_id,
        "x-app-version": app_version,
        "x-device-brand": "Apple",
        "x-device-id": _normalize_gric_device_id(device_id),
        "x-device-model": "iPhone15,3",
        "x-device-os-version": "18.0",
        "x-platform": "iOS",
        "x-sales-platform": str(sales_platform or "LYNKCO").strip() or "LYNKCO",
        "x-tenant-id": str(tenant_id or "LYNKCO").strip() or "LYNKCO",
        "x-timestamp": str(int(ts_ms if ts_ms is not None else time.time() * 1000)),
        "x-tsp-platform": str(tsp_platform or "2").strip() or "2",
        "x-vehicle-brand": vehicle_brand,
        "x-vehicle-identifier": vehicle_identifier,
        "x-vehicle-series": vehicle_series,
    }
    return {k: v for k, v in headers.items() if v}


class LynkCoProfileVehicleClient:
    """使用现有领克 Token 与 nativeAppKey/nativeAppSecret 直连的只读资料/车辆档案客户端。"""

    def __init__(
        self,
        token: str,
        *,
        session: requests.Session | None = None,
        device_id: str | None = None,
        secrets: Mapping[str, str] | None = None,
    ) -> None:
        if not token:
            raise ValueError("token 不能为空")
        self.token = token if token.lower().startswith("bearer") else f"bearer{token}"
        register_secret_value(self.token)
        self.device_id = (device_id or "").strip() or None
        self.secrets = dict(secrets) if secrets is not None else None
        if self.secrets is not None:
            _resolve_secret_pair(self.secrets)
        self.session = session if session is not None else requests.Session()

    def _get_signed(
        self,
        base_url: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        extra_headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        app_key, app_secret = _resolve_secret_pair(self.secrets)
        url = base_url + path

        def _make_headers() -> dict[str, str]:
            hdrs = build_ios_signature(
                "GET",
                path,
                token=self.token,
                query=params,
                accept="application/json",
                content_type="application/json; charset=UTF-8",
                app_key=app_key,
                app_secret=app_secret,
            )
            hdrs.update(
                _build_client_native_headers(
                    device_id=self.device_id,
                    secrets=self.secrets,
                    token=self.token,
                )
            )
            if extra_headers:
                hdrs.update(extra_headers)
            return hdrs

        resp = request_with_retry(
            self.session,
            "GET",
            url,
            build_headers=_make_headers,
            params=params,
        )
        try:
            payload = resp.json()
        except ValueError:
            snippet = redact_text(resp.text[:200])
            raise RuntimeError(
                f"[GET {path}] 接口未返回有效 JSON（HTTP {resp.status_code}）: {snippet!r}"
            )
        return payload if isinstance(payload, dict) else {"data": payload}

    def get_user_info(self) -> dict[str, Any]:
        return self._get_signed(NATIVE_BASE_URL, EP_USER_INFO)

    def get_member_info(self) -> dict[str, Any]:
        return self._get_signed(BASE_URL, EP_MEMBER_INFO)

    def get_energy_expire(self) -> dict[str, Any]:
        return self._get_signed(BASE_URL, EP_ENERGY_EXPIRE)

    def get_account_counts(self) -> dict[str, Any]:
        return self._get_signed(BASE_URL, EP_ALL_COUNT)

    def check_car_owner(self) -> dict[str, Any]:
        return self._get_signed(BASE_URL, EP_CHECK_CAR_OWNER)

    def get_aftersale_vehicle_files(self) -> dict[str, Any]:
        return self._get_signed(BASE_URL, EP_AFTERSALE_VEHICLE_FILE)

    def get_vehicle_file(self, vin: str) -> dict[str, Any]:
        cleaned = str(vin or "").strip()
        if not cleaned:
            raise ValueError("vin 不能为空")
        register_secret_value(cleaned)
        return self._get_signed(BASE_URL, EP_VEHICLE_FILE, params={"vin": cleaned})

    def get_sim_cert_records(self) -> dict[str, Any]:
        return self._get_signed(BASE_URL, EP_SIM_CERT_RECORD)

    def get_oauth2_access_code(self, *, lynkco_appsecret: str = "") -> str:
        extra: dict[str, str] = {}
        cleaned_sec = str(lynkco_appsecret or "").strip()
        if cleaned_sec:
            register_secret_value(cleaned_sec)
            extra["appsecret"] = cleaned_sec
        payload = self._get_signed(
            NATIVE_BASE_URL,
            EP_OAUTH2_ACCESS_CODE,
            params={"scope": "openid", "state": "vehiclenet"},
            extra_headers=extra or None,
        )
        if is_vehicle_auth_error(payload):
            raise PermissionError("access-code 获取失败：领克登录态已失效")
        data = payload.get("data")
        code = str((data or {}).get("accessCode") or "").strip() if isinstance(data, Mapping) else ""
        if not is_api_ok(payload) or not code:
            err_code, err_msg = _extract_code_and_msg(payload)
            raise RuntimeError(f"access-code 获取失败：{redact_text(err_msg or err_code or '响应缺少 accessCode')}")
        register_secret_value(code)
        return code


class GricTelematicsClient:
    """吉利 GRIC 车联只读客户端（`X-SIGNATURE v2.1`）。"""

    def __init__(
        self,
        *,
        authorization: str,
        gric_secret: str,
        device_id: str = "",
        vehicle_identifier: str = "",
        vehicle_series: str = "",
        vehicle_brand: str = "LYNKCO",
        base_url: str = GRIC_BASE_URL,
        tsp_platform: str = "2",
        tenant_id: str = "LYNKCO",
        sales_platform: str = "LYNKCO",
        session: requests.Session | None = None,
    ) -> None:
        if not authorization:
            raise ValueError("GRIC JWT 不能为空")
        if not gric_secret:
            raise ValueError("GRIC_SECRET 不能为空")
        register_secret_value(authorization)
        register_secret_value(gric_secret)
        if vehicle_identifier:
            register_secret_value(vehicle_identifier)
        self.authorization = authorization
        self.gric_secret = gric_secret
        self.device_id = str(device_id or "").strip()
        self.vehicle_identifier = str(vehicle_identifier or "").strip()
        self.vehicle_series = str(vehicle_series or "").strip()
        self.vehicle_brand = str(vehicle_brand or "LYNKCO").strip() or "LYNKCO"
        self.base_url = _resolve_safe_tsp_host(base_url)
        self.tsp_platform = str(tsp_platform or "2").strip() or "2"
        self.tenant_id = str(tenant_id or "LYNKCO").strip() or "LYNKCO"
        self.sales_platform = str(sales_platform or "LYNKCO").strip() or "LYNKCO"
        self.session = session if session is not None else requests.Session()

    @staticmethod
    def exchange_jwt(
        access_code: str,
        *,
        gric_secret: str,
        device_id: str = "",
        session: requests.Session | None = None,
    ) -> tuple[str, int]:
        """用领克 `accessCode` 换取约 7 天有效的 GRIC JWT（返回 `(jwt, exp_ts)`）。"""
        if not access_code:
            raise ValueError("access_code 不能为空")
        if not gric_secret:
            raise ValueError("gric_secret 不能为空")
        register_secret_value(access_code)
        register_secret_value(gric_secret)
        body = json.dumps({"authCode": access_code, "identityType": "1"}, separators=(",", ":"))
        headers = _build_gric_headers(device_id=device_id)
        headers["x-signature"] = build_gric_signature(
            "POST",
            EP_GRIC_GET_TOKEN,
            headers,
            body=body,
            secret=gric_secret,
        )
        headers["accept"] = "application/json"
        headers["content-type"] = "application/json"
        sess = session if session is not None else requests.Session()
        resp = sess.post(
            GRIC_API_BASE_URL + EP_GRIC_GET_TOKEN,
            headers=headers,
            data=body.encode("utf-8"),
            timeout=get_timeout(),
        )
        try:
            payload = resp.json()
        except ValueError:
            raise RuntimeError(f"GRIC get/token 未返回有效 JSON（HTTP {resp.status_code}）")
        if resp.status_code == 401 or is_vehicle_auth_error(payload, http_status=resp.status_code):
            raise PermissionError("GRIC get/token 鉴权失败")
        if resp.status_code != 200 or not is_api_ok(payload):
            err_code, err_msg = _extract_code_and_msg(payload)
            raise RuntimeError(
                f"GRIC get/token 换票失败（HTTP {resp.status_code}）: "
                f"{redact_text(err_msg or err_code or '未知错误')}"
            )
        data = payload.get("data")
        jwt_tok = ""
        if isinstance(data, Mapping):
            jwt_tok = str(
                data.get("token") or data.get("accessToken") or data.get("access_token") or ""
            ).strip()
        if not jwt_tok:
            raise RuntimeError("GRIC get/token 响应中缺少 JWT 字段（请核对 tenantId=LYNKCO 与 gricSecret）")
        register_secret_value(jwt_tok)
        return jwt_tok, decode_jwt_exp(jwt_tok)

    def _request(
        self,
        method: str,
        path: str,
        *,
        base_url: str | None = None,
        query: str = "",
        body: str = "",
    ) -> dict[str, Any]:
        target_base = (base_url or self.base_url or GRIC_BASE_URL).rstrip("/")
        url = target_base + path + (f"?{query}" if query else "")

        def _make_headers() -> dict[str, str]:
            hdrs = _build_gric_headers(
                authorization=self.authorization,
                device_id=self.device_id,
                vehicle_identifier=self.vehicle_identifier,
                vehicle_series=self.vehicle_series,
                vehicle_brand=self.vehicle_brand,
                tsp_platform=self.tsp_platform,
                tenant_id=self.tenant_id,
                sales_platform=self.sales_platform,
            )
            hdrs["x-signature"] = build_gric_signature(
                method,
                path,
                hdrs,
                body=body,
                query=query,
                secret=self.gric_secret,
            )
            hdrs["accept"] = "application/json"
            if body:
                hdrs["content-type"] = "application/json"
            return hdrs

        resp = request_with_retry(
            self.session,
            method,
            url,
            build_headers=_make_headers,
            data=(body.encode("utf-8") if body else None),
        )
        try:
            payload = resp.json()
        except ValueError:
            raise RuntimeError(f"[GRIC {method} {path}] 未返回有效 JSON（HTTP {resp.status_code}）")
        if resp.status_code == 401 or is_vehicle_auth_error(payload, http_status=resp.status_code):
            raise PermissionError(f"GRIC 鉴权失效（HTTP {resp.status_code}）")
        return payload if isinstance(payload, dict) else {"data": payload}

    def get_favorite_vehicles(self) -> dict[str, Any]:
        return self._request("GET", EP_GRIC_FAVORITE_VEHICLES, base_url=GRIC_API_BASE_URL)

    def get_vehicle_detail(self) -> dict[str, Any]:
        return self._request("GET", EP_GRIC_VEHICLE_DETAIL, query="os=1")

    def get_vehicle_status_latest(self) -> dict[str, Any]:
        return self._request("GET", EP_GRIC_VEHICLE_STATUS_LATEST)

    def get_car_message_count(self) -> dict[str, Any]:
        return self._request("GET", EP_GRIC_MESSAGE_COUNT)

    def heartbeat(self) -> dict[str, Any]:
        body = json.dumps(
            {"deviceType": 1, "enableWakeUp": False, "hbType": 3, "ts": int(time.time() * 1000)},
            separators=(",", ":"),
        )
        return self._request("POST", EP_GRIC_HEARTBEAT, body=body)


def _format_ts(val: Any) -> str:
    if val is None or val == "" or isinstance(val, bool):
        return ""
    num: float | None = None
    if isinstance(val, (int, float)):
        num = float(val)
    elif isinstance(val, str):
        cleaned = val.strip()
        if cleaned.isdigit() and len(cleaned) in (10, 13):
            num = float(cleaned)
        else:
            return cleaned
    if num is not None:
        sec = num / 1000.0 if num > 10_000_000_000 else num
        if sec > 0:
            return datetime.fromtimestamp(sec, tz=_SHANGHAI_TZ).isoformat()
        return ""
    return str(val).strip()


def _first_mapping(mapping: Mapping[str, Any] | None, *keys: str) -> Mapping[str, Any]:
    if not isinstance(mapping, Mapping):
        return {}
    for k in keys:
        val = mapping.get(k)
        if isinstance(val, Mapping):
            return val
    return {}


def _extract_tire(mapping: Mapping[str, Any] | None, prefix: str) -> dict[str, Any]:
    if not isinstance(mapping, Mapping):
        return {"pressure_bar": None, "pressure_kpa": None, "temp_c": None, "warning": None}
    raw_pressure = _safe_float(
        _first_present(
            mapping,
            f"tyreStatus{prefix}",
            f"tireStatus{prefix}",
            f"tyrePre{prefix}",
            f"tirePressure{prefix}",
        )
    )
    pressure_bar: float | None = raw_pressure
    pressure_kpa: float | None = None
    if raw_pressure is not None and raw_pressure > 20.0:
        pressure_kpa = round(raw_pressure, 1)
        pressure_bar = round(raw_pressure / 100.0, 2)
    temp = _safe_float(
        _first_present(
            mapping,
            f"tyreTemp{prefix}",
            f"tireTemp{prefix}",
            f"tyreTemperature{prefix}",
        )
    )
    warning = _first_present(
        mapping,
        f"tyrePreWarning{prefix}",
        f"tireWarning{prefix}",
        f"tyreStatusWarning{prefix}",
    )
    return {
        "pressure_bar": pressure_bar,
        "pressure_kpa": pressure_kpa,
        "temp_c": temp,
        "warning": _safe_str(warning) if warning is not None else None,
    }


def parse_gric_vehicle_status(payload: Mapping[str, Any] | None) -> dict[str, Any]:
    """
    防御性解析 GRIC `/ms-vehicle-status/api/v2.0/vehicle/status/latest` 响应。
    同时兼容旧版嵌套结构（`gric-hf-api`）与新版扁平结构（`gric-g-api` / `tspFramework=3`）。
    严禁保留原始 GPS 经纬度坐标（latitude / longitude / altitude / direction）。
    """
    root = payload if isinstance(payload, Mapping) else {}
    data = _first_mapping(root, "data") or root
    vs = _first_mapping(data, "vehicleStatus") or data
    basic = _first_mapping(vs, "basicVehicleStatus", "basic")
    add = _first_mapping(vs, "additionalVehicleStatus")
    ev = _first_mapping(add, "electricVehicleStatus") or _first_mapping(vs, "electricVehicleStatus")
    bigdata = _first_mapping(vs, "bigdataVehicleStatus") or _first_mapping(add, "bigdataVehicleStatus")
    running = _first_mapping(vs, "runningStatus") or _first_mapping(add, "runningStatus")
    safety = _first_mapping(add, "drivingSafetyStatus") or _first_mapping(vs, "drivingSafetyStatus")
    climate = _first_mapping(add, "climateStatus") or _first_mapping(vs, "climateStatus")
    maint = (
        _first_mapping(add, "maintenanceStatus", "additionalMaintenanceStatus")
        or _first_mapping(vs, "additionalMaintenanceStatus", "maintenanceStatus")
    )
    pollution = _first_mapping(vs, "pollutionStatus") or _first_mapping(add, "pollutionStatus")
    pos = (
        _first_mapping(vs, "position")
        or _first_mapping(basic, "position")
        or _first_mapping(data, "position")
    )

    soc_pct = _safe_float(_first_present(ev, "chargeLevel", "soc", "batteryLevel", "evBatteryPct"))
    if soc_pct is None:
        soc_pct = _safe_float(_first_present(bigdata, "meterDisplaySoc", "soc"))
    if soc_pct is None:
        soc_pct = _safe_float(_first_present(basic, "chargeLevel", "soc"))
    ev_range_km = _safe_float(
        _first_present(ev, "distanceToEmptyOnBatteryOnly", "evDistanceToEmpty", "evRange")
    )
    if ev_range_km is None:
        ev_range_km = _safe_float(_first_present(bigdata, "distanceToEmptyOnBatteryOnly"))
    fuel_level_pct = _safe_float(_first_present(running, "fuelLevelPct"))
    if fuel_level_pct is None:
        fuel_level_pct = _safe_float(_first_present(basic, "fuelLevelPct", "fuelLevel"))
    if fuel_level_pct is None:
        fuel_level_pct = _safe_float(_first_present(maint, "fuelLevelPct"))
    fuel_level_l = _safe_float(_first_present(running, "fuelLevel"))
    fuel_range_km = _safe_float(
        _first_present(basic, "distanceToEmptyOnFuelOnly", "distanceToEmpty", "fuelRange")
    )
    total_range_km = _safe_float(_first_present(basic, "combinedDistanceToEmpty"))
    if total_range_km is None:
        total_range_km = _safe_float(_first_present(ev, "distanceToEmptyTotal", "totalRange"))
    if total_range_km is None:
        total_range_km = _safe_float(_first_present(basic, "distanceToEmpty", "totalRange"))
    odometer_km = _safe_float(_first_present(maint, "odometer", "mileage", "totalMileage"))
    if odometer_km is None:
        odometer_km = _safe_float(_first_present(basic, "odometer", "mileage"))
    ev_odometer_km = _safe_float(_first_present(ev, "odometerOnBatteryOnly"))
    avg_power_consumption = _safe_float(_first_present(ev, "averPowerConsumption"))
    battery_12v = _safe_float(_first_present(maint, "voltage"))
    hv_battery_temp_c = _safe_float(_first_present(bigdata, "batteryTemperature"))
    hv_battery_voltage = _safe_float(_first_present(bigdata, "voltage"))

    charge_state = _safe_str(_first_present(ev, "chargerState", "chargeState", "chargingStatus"))
    is_charging = _safe_bool(_first_present(ev, "isCharging"))
    if is_charging is None and charge_state:
        cl = charge_state.lower()
        if cl in ("1", "2", "charging", "fast_charging", "slow_charging"):
            is_charging = True
        elif cl in ("0", "3", "4", "idle", "not_charging", "complete", "completed", "disconnected"):
            is_charging = False

    power_kw = _safe_float(
        _first_present(ev, "chargePower", "chargingPower", "acChargePower", "dcChargePower")
    )
    if power_kw is None and is_charging is True:
        charge_u = _safe_float(_first_present(ev, "chargeUAct"))
        charge_i = _safe_float(_first_present(ev, "chargeIAct"))
        if charge_u is not None and charge_i is not None and charge_u > 0 and charge_i > 0:
            power_kw = round(abs(charge_u * charge_i) / 1000.0, 2)

    time_to_full_min = _safe_int(_first_present(ev, "timeToFullyCharged", "remainChargeTime"))
    if time_to_full_min is not None and (time_to_full_min < 0 or time_to_full_min >= 2000):
        time_to_full_min = None

    doors_map = {
        "driver": _safe_str(_first_present(safety, "doorOpenStatusDriver")),
        "passenger": _safe_str(_first_present(safety, "doorOpenStatusPassenger")),
        "driver_rear": _safe_str(_first_present(safety, "doorOpenStatusDriverRear")),
        "passenger_rear": _safe_str(_first_present(safety, "doorOpenStatusPassengerRear")),
    }
    windows_map = {
        "driver": _safe_str(_first_present(climate, "winStatusDriver", "windowStatusDriver")),
        "passenger": _safe_str(_first_present(climate, "winStatusPassenger", "windowStatusPassenger")),
        "driver_rear": _safe_str(_first_present(climate, "winStatusDriverRear", "windowStatusDriverRear")),
        "passenger_rear": _safe_str(
            _first_present(climate, "winStatusPassengerRear", "windowStatusPassengerRear")
        ),
    }

    def _is_open_state(val: str) -> bool:
        return val.strip().lower() in ("1", "open", "true", "ajar", "vent")

    doors_open_count = sum(1 for v in doors_map.values() if _is_open_state(v))
    windows_open_count = sum(1 for v in windows_map.values() if _is_open_state(v))

    raw_lock = _first_present(safety, "centralLockingStatus", "lockStatus")
    central_locked = None
    if raw_lock is not None:
        ls = str(raw_lock).strip().lower()
        if ls in ("1", "2", "locked", "true"):
            central_locked = True
        elif ls in ("0", "unlocked", "false"):
            central_locked = False

    engine_running = _safe_bool(_first_present(running, "engineEnableRunning"))
    if engine_running is None:
        raw_engine = _first_present(basic, "engineStatus", "ignitionStatus")
        if raw_engine is not None:
            es = str(raw_engine).strip().lower()
            if es in ("1", "2", "running", "on", "true", "engine_running"):
                engine_running = True
            elif es in ("0", "off", "stopped", "false", "engine_off"):
                engine_running = False

    electric_park_brake = _safe_bool(_first_present(safety, "electricParkBrakeStatus"))

    raw_trunk = _first_present(safety, "trunkOpenStatus")
    raw_hood = _first_present(safety, "engineHoodOpenStatus", "hoodOpenStatus")
    raw_sunroof = _first_present(climate, "sunroofOpenStatus")

    has_lat = _first_present(pos, "latitude", "lat") is not None
    has_lng = _first_present(pos, "longitude", "lng", "lon") is not None
    pos_updated = _format_ts(_first_present(pos, "timestamp", "updateTime", "gpsTime"))
    updated_at = _format_ts(
        _first_present(vs, "updateTime", "timestamp")
        or _first_present(basic, "updateTime", "timestamp")
        or _first_present(data, "updateTime", "timestamp")
    )

    return {
        "energy": {
            "soc_pct": soc_pct,
            "ev_range_km": ev_range_km,
            "fuel_level_pct": fuel_level_pct,
            "fuel_level_l": fuel_level_l,
            "fuel_range_km": fuel_range_km,
            "total_range_km": total_range_km,
            "odometer_km": odometer_km,
            "ev_odometer_km": ev_odometer_km,
            "avg_power_consumption": avg_power_consumption,
            "battery_12v": battery_12v,
            "hv_battery_temp_c": hv_battery_temp_c,
            "hv_battery_voltage": hv_battery_voltage,
        },
        "charging": {
            "status": charge_state or None,
            "is_charging": is_charging,
            "power_kw": power_kw,
            "time_to_full_min": time_to_full_min,
        },
        "security": {
            "central_locked": central_locked,
            "engine_running": engine_running,
            "electric_park_brake": electric_park_brake,
            "doors_open_count": doors_open_count,
            "windows_open_count": windows_open_count,
            "trunk_open": _is_open_state(str(raw_trunk)) if raw_trunk is not None else None,
            "hood_open": _is_open_state(str(raw_hood)) if raw_hood is not None else None,
            "sunroof_open": _is_open_state(str(raw_sunroof)) if raw_sunroof is not None else None,
            "doors": {k: (v or None) for k, v in doors_map.items()},
            "windows": {k: (v or None) for k, v in windows_map.items()},
        },
        "tires": {
            "fl": _extract_tire(maint, "Driver"),
            "fr": _extract_tire(maint, "Passenger"),
            "rl": _extract_tire(maint, "DriverRear"),
            "rr": _extract_tire(maint, "PassengerRear"),
        },
        "climate": {
            "interior_temp_c": _safe_float(_first_present(climate, "interiorTemp", "insideTemp")),
            "exterior_temp_c": _safe_float(_first_present(climate, "exteriorTemp", "outsideTemp")),
            "interior_humidity_pct": _safe_float(_first_present(pollution, "relHumSts")),
            "ac_on": _safe_bool(_first_present(climate, "airBlowerActive", "acOn", "climateOn")),
        },
        "maintenance": {
            "distance_to_service_km": _safe_float(
                _first_present(maint, "distanceToService", "serviceRemainMileage")
            ),
            "days_to_service": _safe_int(
                _first_present(maint, "daysToService", "serviceRemainDays")
            ),
            "oil_health_pct": _safe_float(_first_present(maint, "engineOilHealthLevel")),
        },
        "position": {
            "located": bool(has_lat and has_lng),
            "updated_at": pos_updated or None,
        },
        "updated_at": updated_at or None,
    }


def _sanitize_profile(
    *,
    user_info: Mapping[str, Any] | None,
    member_info: Mapping[str, Any] | None,
    energy_expire: Mapping[str, Any] | None,
    all_count: Mapping[str, Any] | None,
    is_owner: Any,
) -> dict[str, Any]:
    ui = user_info if isinstance(user_info, Mapping) else {}
    mi = member_info if isinstance(member_info, Mapping) else {}
    ee = energy_expire if isinstance(energy_expire, Mapping) else {}
    ac = all_count if isinstance(all_count, Mapping) else {}

    level_vo = mi.get("accountLevelVo") if isinstance(mi.get("accountLevelVo"), Mapping) else {}
    raw_medals = mi.get("hasMedals") if isinstance(mi.get("hasMedals"), list) else []
    medals = [
        {
            "name": _safe_str(m.get("medalName")),
            "level_name": _safe_str(m.get("levelName")),
            "expired_date": _safe_str(m.get("expiredDate")),
            "wearing": bool(m.get("wearFlag") == 1),
        }
        for m in raw_medals
        if isinstance(m, Mapping)
    ][:20]

    comm_id = mi.get("communityIdentify")
    community_tags = (
        [_safe_str(x) for x in comm_id if _safe_str(x)][:10]
        if isinstance(comm_id, list)
        else []
    )

    exp_point = _safe_int(ee.get("point"))
    exp_date = _safe_str(ee.get("expriedDate") or ee.get("expiredDate"))

    return {
        "display_name": _safe_str(ui.get("displayName")),
        "brand_code": _safe_str(ui.get("brandCode")),
        "channel_name": _safe_str(ui.get("channelName")),
        "created_at": _format_ts(ui.get("createdAt")),
        "updated_at": _format_ts(ui.get("updatedAt")),
        "is_car_owner": bool(is_owner) if isinstance(is_owner, bool) else None,
        "member_level": _safe_str(level_vo.get("name")),
        "member_level_num": _safe_int(level_vo.get("num")),
        "member_level_expire_at": _safe_str(level_vo.get("expiredAt")),
        "member_growth": _safe_str(level_vo.get("growth")),
        "vehicle_identify": _safe_str(mi.get("vehicleIdentify")),
        "community_identify": community_tags,
        "medals": medals,
        "counts": {
            "point_balance": _safe_str(ac.get("pointBalance") or mi.get("point")),
            "growth": _safe_int(ac.get("growth")),
            "coupon_count": _safe_int(ac.get("couponCount")),
            "medal_count": _safe_int(ac.get("medalCount")),
            "collection_count": _safe_int(ac.get("collectionCount")),
            "focus_count": _safe_int(ac.get("focusCount")),
            "fans_count": _safe_int(ac.get("fansCount")),
            "publish_count": _safe_int(ac.get("publishCount")),
        },
        "expiring_energy": {
            "point": exp_point,
            "expired_date": exp_date or None,
        },
    }


def _sanitize_vehicles(
    *,
    aftersale_list: list[Mapping[str, Any]],
    detail_by_vin: Mapping[str, Mapping[str, Any]],
    sim_by_vin: Mapping[str, Mapping[str, Any]],
) -> list[dict[str, Any]]:
    vehicles: list[dict[str, Any]] = []
    seen_vins: set[str] = set()

    ordered_vins: list[str] = []
    aftersale_by_vin: dict[str, Mapping[str, Any]] = {}
    for item in aftersale_list:
        if not isinstance(item, Mapping):
            continue
        vin = _safe_str(item.get("vin"))
        if vin:
            register_secret_value(vin)
            aftersale_by_vin[vin] = item
            if vin not in seen_vins:
                seen_vins.add(vin)
                ordered_vins.append(vin)
    for vin in sim_by_vin:
        if vin and vin not in seen_vins:
            seen_vins.add(vin)
            ordered_vins.append(vin)

    for vin in ordered_vins:
        af = aftersale_by_vin.get(vin) or {}
        dt = detail_by_vin.get(vin) or {}
        sim = sim_by_vin.get(vin) or {}
        vehicles.append(
            {
                "vin_masked": mask_vin(vin),
                "vehicle_type": _safe_str(af.get("vehicleType")),
                "vehicle_type_name": _safe_str(af.get("vehicleTypeName") or sim.get("vehicleName")),
                "sale_version_name": _safe_str(af.get("saleVersionName")),
                "year_edition_name": _safe_str(af.get("yearEditionName")),
                "engine_name": _safe_str(af.get("engineName")),
                "transmission_name": _safe_str(af.get("transmissionName")),
                "steering_wheel_position": _safe_str(af.get("steeringWheelPositionName")),
                "market_name": _safe_str(af.get("marketName")),
                "color_code": _safe_str(dt.get("colorCode")),
                "color_name": _safe_str(dt.get("colorName") or sim.get("colorName")),
                "appearance_name": _safe_str(dt.get("appearanceName")),
                "item_name": _safe_str(dt.get("itemName")),
                "pno18": _safe_str(dt.get("pno18")),
                "category_path": " / ".join(
                    p
                    for p in (
                        _safe_str(dt.get("firstCategoryName")),
                        _safe_str(dt.get("secondCategoryName")),
                        _safe_str(dt.get("thirdCategoryName")),
                    )
                    if p
                ),
                "sku_img": _safe_str(dt.get("skuImg") or sim.get("vehicleImageUrl")),
                "sim_cert": (
                    {
                        "auth_status": _safe_str(sim.get("authStatus")),
                        "auth_result": _safe_str(sim.get("authResult")),
                        "auth_date": _format_ts(sim.get("authDate")),
                        "owner_type": _safe_str(sim.get("ownerType")),
                        "category_name": _safe_str(sim.get("categoryName")),
                    }
                    if sim
                    else None
                ),
            }
        )
    return vehicles


def fetch_vehicle_and_profile_snapshot(
    *,
    token: str,
    device_id: str = "",
    secrets: Mapping[str, str] | None = None,
    gric_secret: str = "",
    lynkco_appsecret: str = "",
    cached_gric_jwt: str = "",
    cached_gric_jwt_exp: int = 0,
    session: requests.Session | None = None,
    include_gric: bool = True,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """
    统一只读采集入口：
    - 第一阶段调用 8 个已实测 HTTP 200 的领克直连只读接口（严格剥离隐私字段）；
    - 第二阶段在配置 `gric_secret` 且 `include_gric=True` 时换取/复用 JWT 并采集 4 个 GRIC 实时车联只读接口。
    """
    ref_ts = float(now_ts if now_ts is not None else time.time())
    checked_at = datetime.fromtimestamp(ref_ts, tz=_SHANGHAI_TZ).isoformat()
    own_session = session is None
    sess = session if session is not None else requests.Session()
    if own_session:
        sess.trust_env = False

    client = LynkCoProfileVehicleClient(
        token,
        session=sess,
        device_id=device_id or None,
        secrets=secrets,
    )
    endpoint_statuses: dict[str, dict[str, Any]] = {}
    auth_error_msg = ""

    def _safe_direct(key: str, fn) -> Any:
        nonlocal auth_error_msg
        t0 = time.monotonic()
        try:
            payload = fn()
        except Exception as exc:
            ms = int((time.monotonic() - t0) * 1000)
            msg = redact_text(str(exc))[:180]
            if is_vehicle_auth_error(None) or "未登录" in msg or "token" in msg.lower() and "401" in msg:
                auth_error_msg = msg
                endpoint_statuses[key] = {"ok": False, "auth_invalid": True, "ms": ms, "error": msg}
                return None
            endpoint_statuses[key] = {"ok": False, "ms": ms, "error": msg}
            return None
        ms = int((time.monotonic() - t0) * 1000)
        if is_vehicle_auth_error(payload):
            _, em = _extract_code_and_msg(payload)
            auth_error_msg = redact_text(em or "领克登录态已失效")
            endpoint_statuses[key] = {"ok": False, "auth_invalid": True, "ms": ms, "error": auth_error_msg}
            return None
        if not is_api_ok(payload):
            ec, em = _extract_code_and_msg(payload)
            endpoint_statuses[key] = {
                "ok": False,
                "ms": ms,
                "error": redact_text(em or ec or "业务返回非成功")[:160],
            }
            return None
        endpoint_statuses[key] = {"ok": True, "ms": ms}
        return payload.get("data")

    def _auth_abort() -> dict[str, Any]:
        return {
            "ok": False,
            "error_kind": "auth_invalid",
            "error_message": auth_error_msg or "领克登录态已失效",
            "checked_at": checked_at,
            "endpoint_statuses": endpoint_statuses,
            "gric_jwt_updated": False,
            "new_gric_jwt": "",
            "new_gric_jwt_exp": 0,
        }

    # 第一阶段：直连 8 个只读接口
    user_info = _safe_direct("user_info", client.get_user_info)
    if auth_error_msg:
        return _auth_abort()

    member_info = _safe_direct("member_info", client.get_member_info)
    if auth_error_msg:
        return _auth_abort()

    energy_expire = _safe_direct("energy_expire", client.get_energy_expire)
    if auth_error_msg:
        return _auth_abort()

    all_count = _safe_direct("all_count", client.get_account_counts)
    if auth_error_msg:
        return _auth_abort()

    is_owner = _safe_direct("car_owner", client.check_car_owner)
    if auth_error_msg:
        return _auth_abort()

    aftersale_raw = _safe_direct("aftersale_vehicle_file", client.get_aftersale_vehicle_files)
    if auth_error_msg:
        return _auth_abort()
    aftersale_list = [x for x in aftersale_raw if isinstance(x, Mapping)] if isinstance(aftersale_raw, list) else []

    detail_by_vin: dict[str, Mapping[str, Any]] = {}
    for item in aftersale_list:
        vin = _safe_str(item.get("vin"))
        if not vin:
            continue
        register_secret_value(vin)
        vf_raw = _safe_direct("vehicle_file", lambda v=vin: client.get_vehicle_file(v))
        if auth_error_msg:
            return _auth_abort()
        if isinstance(vf_raw, list):
            for rec in vf_raw:
                if isinstance(rec, Mapping):
                    rec_vin = _safe_str(rec.get("vin")) or vin
                    register_secret_value(rec_vin)
                    detail_by_vin[rec_vin] = rec
        elif isinstance(vf_raw, Mapping):
            detail_by_vin[vin] = vf_raw

    sim_raw = _safe_direct("sim_cert_record", client.get_sim_cert_records)
    if auth_error_msg:
        return _auth_abort()
    sim_by_vin: dict[str, Mapping[str, Any]] = {}
    if isinstance(sim_raw, list):
        for rec in sim_raw:
            if isinstance(rec, Mapping):
                rec_vin = _safe_str(rec.get("vin"))
                if rec_vin:
                    register_secret_value(rec_vin)
                    sim_by_vin[rec_vin] = rec

    profile = _sanitize_profile(
        user_info=user_info,
        member_info=member_info,
        energy_expire=energy_expire,
        all_count=all_count,
        is_owner=is_owner,
    )
    vehicles = _sanitize_vehicles(
        aftersale_list=aftersale_list,
        detail_by_vin=detail_by_vin,
        sim_by_vin=sim_by_vin,
    )

    # 第二阶段：GRIC 车联实时状态（可选配置 gric_secret）
    gric_jwt_updated = False
    new_gric_jwt = ""
    new_gric_jwt_exp = 0
    cleaned_gric_secret = str(gric_secret or "").strip()
    if cleaned_gric_secret:
        register_secret_value(cleaned_gric_secret)

    if not include_gric:
        gric_result: dict[str, Any] = {
            "status": "skipped",
            "message": "本次仅采集直连车辆档案与账户扩展参数。",
        }
    elif not cleaned_gric_secret:
        gric_result = {
            "status": "not_configured",
            "message": (
                "未配置 GRIC 车联密钥（gricSecret），已采集现有 Token 直连可获取的车辆档案与账户扩展参数；"
                "配置后可解锁实时电量/油量、续航、里程、胎压与门窗锁态。"
            ),
        }
    else:
        gric_result = {
            "status": "error",
            "message": "",
            "vehicles": [],
            "vehicle_detail": None,
            "vehicle_status": None,
            "unread_car_messages": None,
            "jwt_expires_in_sec": None,
        }
        try:
            active_jwt = str(cached_gric_jwt or "").strip()
            active_exp = int(cached_gric_jwt_exp or 0) or (decode_jwt_exp(active_jwt) if active_jwt else 0)
            if active_jwt:
                register_secret_value(active_jwt)

            def _obtain_fresh_jwt() -> tuple[str, int]:
                access_code = client.get_oauth2_access_code(lynkco_appsecret=lynkco_appsecret)
                return GricTelematicsClient.exchange_jwt(
                    access_code,
                    gric_secret=cleaned_gric_secret,
                    device_id=device_id,
                    session=sess,
                )

            if not active_jwt or active_exp <= int(ref_ts) + 120:
                active_jwt, active_exp = _obtain_fresh_jwt()
                gric_jwt_updated = True
                new_gric_jwt = active_jwt
                new_gric_jwt_exp = active_exp

            fav_resp = None
            for attempt in range(2):
                base_gric = GricTelematicsClient(
                    authorization=active_jwt,
                    gric_secret=cleaned_gric_secret,
                    device_id=device_id,
                    session=sess,
                )
                try:
                    fav_resp = base_gric.get_favorite_vehicles()
                    break
                except PermissionError:
                    if attempt == 0:
                        active_jwt, active_exp = _obtain_fresh_jwt()
                        gric_jwt_updated = True
                        new_gric_jwt = active_jwt
                        new_gric_jwt_exp = active_exp
                        continue
                    raise

            endpoint_statuses["gric_favorite_vehicles"] = {"ok": True}
            fav_items_raw = (fav_resp or {}).get("data")
            fav_items = [x for x in fav_items_raw if isinstance(x, Mapping)] if isinstance(fav_items_raw, list) else []
            sanitized_favs: list[dict[str, Any]] = []
            chosen_car: Mapping[str, Any] | None = None
            for car in fav_items:
                car_vin = _safe_str(car.get("vin"))
                if car_vin:
                    register_secret_value(car_vin)
                if chosen_car is None and car.get("defaultCarFlag"):
                    chosen_car = car
                sanitized_favs.append(
                    {
                        "vin_masked": mask_vin(car_vin),
                        "plate_masked": mask_plate(car.get("plateNo")),
                        "model_name": _safe_str(car.get("modelName")),
                        "series_code": _safe_str(car.get("seriesCode")),
                        "default": bool(car.get("defaultCarFlag")),
                    }
                )
            if chosen_car is None and fav_items:
                chosen_car = fav_items[0]

            gric_result["vehicles"] = sanitized_favs
            gric_result["jwt_expires_in_sec"] = max(0, int(active_exp - ref_ts)) if active_exp > 0 else None

            if chosen_car is None:
                gric_result["status"] = "ok"
                gric_result["message"] = "GRIC 登录成功，但未查询到绑定车辆。"
            else:
                car_vin = _safe_str(chosen_car.get("vin"))
                series_code = _safe_str(chosen_car.get("seriesCode"))
                tsp_host = _resolve_safe_tsp_host(chosen_car.get("tspHost"))
                tsp_platform = _safe_str(chosen_car.get("tspPlatform")) or "2"
                tenant_id = _safe_str(chosen_car.get("tenantId")) or "LYNKCO"
                vehicle_brand = _safe_str(chosen_car.get("brandCode")) or "LYNKCO"
                veh_id_enc = encrypt_vehicle_identifier(car_vin) if car_vin else ""
                veh_series_b64 = (
                    base64.b64encode(series_code.encode("utf-8")).decode("ascii")
                    if series_code
                    else ""
                )
                veh_client = GricTelematicsClient(
                    authorization=active_jwt,
                    gric_secret=cleaned_gric_secret,
                    device_id=device_id,
                    vehicle_identifier=veh_id_enc,
                    vehicle_series=veh_series_b64,
                    vehicle_brand=vehicle_brand,
                    base_url=tsp_host,
                    tsp_platform=tsp_platform,
                    tenant_id=tenant_id,
                    session=sess,
                )

                def _gric_resp_error(resp_payload: Mapping[str, Any] | None) -> str:
                    ec, em = _extract_code_and_msg(resp_payload)
                    if ec and em:
                        return redact_text(f"{ec}: {em}")[:140]
                    return redact_text(em or ec or "业务返回非成功")[:140]

                # vehicle-detail
                try:
                    vd_resp = veh_client.get_vehicle_detail()
                    vd_data = vd_resp.get("data") if isinstance(vd_resp.get("data"), Mapping) else {}
                    for secret_key in ("iccid", "imsi", "msisdn", "tboxId", "vin"):
                        sec_val = _safe_str(vd_data.get(secret_key))
                        if sec_val:
                            register_secret_value(sec_val)
                    if is_api_ok(vd_resp):
                        endpoint_statuses["gric_vehicle_detail"] = {"ok": True}
                        gric_result["vehicle_detail"] = {
                            "model_name": _safe_str(vd_data.get("modelName") or chosen_car.get("modelName")),
                            "item_name": _safe_str(vd_data.get("itemName") or chosen_car.get("itemName")),
                            "series_code": _safe_str(vd_data.get("seriesCode") or series_code),
                            "plate_masked": mask_plate(vd_data.get("plateNo") or chosen_car.get("plateNo")),
                            "color_name": _safe_str(
                                vd_data.get("colorName")
                                or vd_data.get("exteriorColorName")
                                or chosen_car.get("colorName")
                                or chosen_car.get("appearanceName")
                            ),
                            "tsp_platform": tsp_platform,
                            "vin_masked": mask_vin(car_vin),
                        }
                    else:
                        endpoint_statuses["gric_vehicle_detail"] = {
                            "ok": False,
                            "error": _gric_resp_error(vd_resp),
                        }
                except Exception as exc:
                    endpoint_statuses["gric_vehicle_detail"] = {
                        "ok": False,
                        "error": redact_text(str(exc))[:140],
                    }

                # vehicle/status/latest
                try:
                    vs_resp = veh_client.get_vehicle_status_latest()
                    if is_api_ok(vs_resp):
                        endpoint_statuses["gric_vehicle_status"] = {"ok": True}
                        gric_result["vehicle_status"] = parse_gric_vehicle_status(vs_resp)
                    else:
                        endpoint_statuses["gric_vehicle_status"] = {
                            "ok": False,
                            "error": _gric_resp_error(vs_resp),
                        }
                except Exception as exc:
                    endpoint_statuses["gric_vehicle_status"] = {
                        "ok": False,
                        "error": redact_text(str(exc))[:140],
                    }

                # messageCount
                try:
                    mc_resp = veh_client.get_car_message_count()
                    if is_api_ok(mc_resp):
                        endpoint_statuses["gric_message_count"] = {"ok": True}
                        mc_data = mc_resp.get("data")
                        if isinstance(mc_data, Mapping):
                            gric_result["unread_car_messages"] = _safe_int(
                                _first_present(
                                    mc_data,
                                    "unreadCount",
                                    "unReadCount",
                                    "alarmsTotal",
                                    "total",
                                    "count",
                                )
                            )
                        else:
                            gric_result["unread_car_messages"] = _safe_int(mc_data)
                    else:
                        endpoint_statuses["gric_message_count"] = {
                            "ok": False,
                            "error": _gric_resp_error(mc_resp),
                        }
                except Exception as exc:
                    endpoint_statuses["gric_message_count"] = {
                        "ok": False,
                        "error": redact_text(str(exc))[:140],
                    }

                if endpoint_statuses.get("gric_vehicle_status", {}).get("ok"):
                    gric_result["status"] = "ok"
                    gric_result["message"] = "GRIC 实时车况采集完成（已自动剔除原始 GPS 坐标）。"
                else:
                    first_err = ""
                    for ep_key in ("gric_vehicle_status", "gric_vehicle_detail", "gric_message_count"):
                        ep_err = _safe_str((endpoint_statuses.get(ep_key) or {}).get("error"))
                        if ep_err:
                            first_err = ep_err
                            break
                    gric_result["status"] = "error"
                    gric_result["message"] = f"GRIC 车况接口未返回有效数据：{first_err or '未知错误'}"
        except PermissionError as exc:
            msg = redact_text(str(exc))[:180]
            endpoint_statuses["gric_auth"] = {"ok": False, "error": msg}
            gric_result["status"] = "error"
            gric_result["message"] = f"GRIC 鉴权失败：{msg}"
        except Exception as exc:
            msg = redact_text(str(exc))[:180]
            endpoint_statuses["gric_error"] = {"ok": False, "error": msg}
            gric_result["status"] = "error"
            gric_result["message"] = f"GRIC 车联暂不可用：{msg}"

    return {
        "ok": True,
        "checked_at": checked_at,
        "profile": profile,
        "vehicles": vehicles,
        "gric": gric_result,
        "endpoint_statuses": endpoint_statuses,
        "gric_jwt_updated": gric_jwt_updated,
        "new_gric_jwt": new_gric_jwt,
        "new_gric_jwt_exp": new_gric_jwt_exp,
    }


def _run_cli_dry_run() -> int:
    dummy_token = "bearerDRY_RUN_TOKEN_PLACEHOLDER"
    dummy_key = "DRY_RUN_APP_KEY"
    dummy_secret = "DRY_RUN_APP_SECRET_VALUE"
    dummy_gric_secret = "DRY_RUN_GRIC_SECRET_VALUE"
    dummy_vin = "L6T79999X9P000001"
    register_secret_value(dummy_token)
    register_secret_value(dummy_secret)
    register_secret_value(dummy_gric_secret)
    register_secret_value(dummy_vin)

    direct_headers = build_ios_signature(
        "GET",
        EP_AFTERSALE_VEHICLE_FILE,
        token=dummy_token,
        accept="application/json",
        content_type="application/json; charset=UTF-8",
        app_key=dummy_key,
        app_secret=dummy_secret,
    )
    veh_enc = encrypt_vehicle_identifier(dummy_vin)
    gric_headers = _build_gric_headers(
        authorization="Bearer DRY_RUN_JWT",
        device_id="DRY_RUN_DEVICE",
        vehicle_identifier=veh_enc,
        vehicle_series=base64.b64encode(b"DCY11-A2").decode("ascii"),
    )
    gric_sig = build_gric_signature(
        "GET",
        EP_GRIC_VEHICLE_STATUS_LATEST,
        gric_headers,
        secret=dummy_gric_secret,
    )
    payload = {
        "mode": "vehicle_snapshot_dry_run",
        "networkCalls": 0,
        "directEndpoints": [
            EP_USER_INFO,
            EP_MEMBER_INFO,
            EP_ENERGY_EXPIRE,
            EP_ALL_COUNT,
            EP_CHECK_CAR_OWNER,
            EP_AFTERSALE_VEHICLE_FILE,
            EP_VEHICLE_FILE,
            EP_SIM_CERT_RECORD,
        ],
        "gricEndpoints": [
            EP_OAUTH2_ACCESS_CODE,
            EP_GRIC_GET_TOKEN,
            EP_GRIC_FAVORITE_VEHICLES,
            EP_GRIC_VEHICLE_DETAIL,
            EP_GRIC_VEHICLE_STATUS_LATEST,
            EP_GRIC_MESSAGE_COUNT,
        ],
        "directSignatureGenerated": bool(direct_headers.get("x-ca-signature")),
        "gricSignatureGenerated": bool(gric_sig),
        "vinMaskedPreview": mask_vin(dummy_vin),
        "vehicleIdentifierEncryptedLen": len(veh_enc),
        "hasGricSecretEnv": bool(env_value("GEELY_GRIC_SECRET")),
    }
    logger.info("车辆档案与 GRIC 车联离线 Dry-run 完成:\n{}", json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="领克车辆档案、账户扩展与 GRIC 实时车联只读采集 CLI")
    parser.add_argument("--dry-run", action="store_true", help="离线预演签名与 VIN 加密（零外网）")
    parser.add_argument("--no-gric", action="store_true", help="仅采集直连领克网关参数，跳过 GRIC")
    args = parser.parse_args(argv)

    load_project_env()
    setup_logging()
    if args.dry_run:
        return _run_cli_dry_run()

    sec_status = inspect_secrets_status()
    if not sec_status.get("hasNativeAppKey") or not sec_status.get("hasNativeAppSecret"):
        logger.error("缺少 NATIVE_APP_KEY / NATIVE_APP_SECRET（状态文件: {}）。", get_state_file())
        return 1
    try:
        token = load_token()
        creds = resolve_credentials()
    except RuntimeError as exc:
        logger.error("加载凭据失败: {}", redact_text(str(exc)))
        return 1

    res = fetch_vehicle_and_profile_snapshot(
        token=token,
        device_id=creds.get("deviceId") or "",
        gric_secret=env_value("GEELY_GRIC_SECRET"),
        lynkco_appsecret=env_value("GEELY_LYNKCO_APPSECRET"),
        include_gric=not args.no_gric,
    )
    res.pop("new_gric_jwt", None)
    logger.info("采集结果（已脱敏）:\n{}", json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
