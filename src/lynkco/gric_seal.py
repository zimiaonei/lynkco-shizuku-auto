# -*- coding: utf-8 -*-
"""
GRIC 密钥提取一次性 X25519 端到端加密信封（`CCSEAL1.`）：
- 服务端仅在内存中生成一次性 X25519 密钥对与 `job_nonce`，仅将公钥与 nonce 发往 GitHub Actions；
- GitHub Actions 提取并验证 `gricSecret` 后，使用临时发送方 X25519 密钥 + HKDF-SHA256 + AES-256-GCM 封包；
- 即使仓库公开、日志或 Artifact 被第三方看到，无服务端内存私钥亦无法解出 `gricSecret`；
- 复用服务端既有 `cryptography` 依赖，零新增第三方包。
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
from typing import Any, Mapping

from .common import register_secret_value

SEAL_PREFIX = "CCSEAL1."
SEAL_VERSION = 1
SEAL_INFO = b"cloudcheck-gric-seal-v1"
_NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
_MAX_SEALED_LEN = 4096


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64u_decode(text: str) -> bytes:
    cleaned = str(text or "").strip()
    if not cleaned:
        raise ValueError("Base64URL 数据不能为空")
    padding = "=" * (-len(cleaned) % 4)
    return base64.urlsafe_b64decode((cleaned + padding).encode("ascii"))


def _require_crypto() -> tuple[Any, Any, Any, Any, Any]:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey,
        X25519PublicKey,
    )
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    return X25519PrivateKey, X25519PublicKey, serialization, HKDF, hashes, AESGCM  # type: ignore[return-value]


def _validate_nonce(job_nonce: str) -> str:
    cleaned = str(job_nonce or "").strip()
    if not _NONCE_RE.fullmatch(cleaned):
        raise ValueError("job_nonce 格式非法（须为 8-64 位 URL 安全字符）")
    return cleaned


def _derive_aes_key(shared_secret: bytes, job_nonce: str) -> bytes:
    _, _, _, HKDF, hashes, _ = _require_crypto()
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=job_nonce.encode("utf-8"),
        info=SEAL_INFO,
    )
    return hkdf.derive(shared_secret)


def generate_ephemeral_keypair() -> tuple[bytes, str]:
    """生成一次性 X25519 密钥对，返回 `(priv_raw_32b, pub_b64url)`。"""
    X25519PrivateKey, _, serialization, _, _, _ = _require_crypto()
    priv = X25519PrivateKey.generate()
    priv_raw = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return priv_raw, _b64u_encode(pub_raw)


def seal_gric_payload(
    recipient_pub_b64: str,
    payload: Mapping[str, Any],
    *,
    job_nonce: str,
) -> str:
    """使用接收方一次性 X25519 公钥封包 JSON 载荷，返回 `CCSEAL1.<b64url>`。"""
    nonce = _validate_nonce(job_nonce)
    if not isinstance(payload, Mapping):
        raise TypeError("payload 必须为映射类型")
    X25519PrivateKey, X25519PublicKey, serialization, _, _, AESGCM = _require_crypto()

    rec_pub_raw = _b64u_decode(recipient_pub_b64)
    if len(rec_pub_raw) != 32:
        raise ValueError("recipient_pub_b64 必须解码为 32 字节 X25519 公钥")
    recipient_pub = X25519PublicKey.from_public_bytes(rec_pub_raw)

    eph_priv = X25519PrivateKey.generate()
    eph_pub_raw = eph_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    shared = eph_priv.exchange(recipient_pub)
    aes_key = _derive_aes_key(shared, nonce)
    iv = os.urandom(12)
    aad = f"{SEAL_INFO.decode('ascii')}:{nonce}".encode("utf-8")

    inner = dict(payload)
    inner["job_nonce"] = nonce
    if isinstance(inner.get("gricSecret"), str) and inner["gricSecret"].strip():
        register_secret_value(inner["gricSecret"].strip())
    plaintext = json.dumps(inner, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ct = AESGCM(aes_key).encrypt(iv, plaintext, aad)

    envelope = {
        "v": SEAL_VERSION,
        "n": nonce,
        "epk": _b64u_encode(eph_pub_raw),
        "iv": _b64u_encode(iv),
        "ct": _b64u_encode(ct),
    }
    encoded = json.dumps(envelope, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return f"{SEAL_PREFIX}{_b64u_encode(encoded)}"


def unseal_gric_payload(
    priv_raw: bytes,
    sealed_token: str,
    *,
    expected_nonce: str,
) -> dict[str, Any]:
    """使用接收方一次性 X25519 私钥解包并强校验 `job_nonce` 与 GCM AAD。"""
    exp_nonce = _validate_nonce(expected_nonce)
    if not isinstance(priv_raw, (bytes, bytearray)) or len(priv_raw) != 32:
        raise ValueError("priv_raw 必须为 32 字节 X25519 私钥")
    token = str(sealed_token or "").strip()
    if not token or len(token) > _MAX_SEALED_LEN:
        raise ValueError("加密信封长度非法")
    if not token.startswith(SEAL_PREFIX):
        raise ValueError("加密信封前缀非法（须以 CCSEAL1. 开头）")

    X25519PrivateKey, X25519PublicKey, _, _, _, AESGCM = _require_crypto()
    try:
        envelope = json.loads(_b64u_decode(token[len(SEAL_PREFIX) :]).decode("utf-8"))
    except Exception as exc:
        raise ValueError("加密信封格式损坏，无法解析") from exc
    if not isinstance(envelope, dict):
        raise ValueError("加密信封内容非法")
    if envelope.get("v") != SEAL_VERSION:
        raise ValueError("不支持的加密信封版本")

    env_nonce = str(envelope.get("n") or "")
    if not hmac.compare_digest(env_nonce, exp_nonce):
        raise ValueError("加密信封 job_nonce 与当前会话不匹配")

    try:
        eph_pub_raw = _b64u_decode(str(envelope.get("epk") or ""))
        iv = _b64u_decode(str(envelope.get("iv") or ""))
        ct = _b64u_decode(str(envelope.get("ct") or ""))
    except Exception as exc:
        raise ValueError("加密信封 Base64 字段损坏") from exc
    if len(eph_pub_raw) != 32 or len(iv) != 12 or len(ct) < 16:
        raise ValueError("加密信封密文或公钥长度非法")

    priv = X25519PrivateKey.from_private_bytes(bytes(priv_raw))
    eph_pub = X25519PublicKey.from_public_bytes(eph_pub_raw)
    shared = priv.exchange(eph_pub)
    aes_key = _derive_aes_key(shared, exp_nonce)
    aad = f"{SEAL_INFO.decode('ascii')}:{exp_nonce}".encode("utf-8")

    try:
        plaintext = AESGCM(aes_key).decrypt(iv, ct, aad)
        data = json.loads(plaintext.decode("utf-8"))
    except Exception as exc:
        raise ValueError("加密信封解密失败（密钥不匹配或内容已被篡改）") from exc

    if not isinstance(data, dict):
        raise ValueError("解密后的载荷不是 JSON 对象")
    inner_nonce = str(data.get("job_nonce") or "")
    if not hmac.compare_digest(inner_nonce, exp_nonce):
        raise ValueError("解密载荷中的 job_nonce 校验失败")

    gric_secret = data.get("gricSecret")
    if isinstance(gric_secret, str) and gric_secret.strip():
        register_secret_value(gric_secret.strip())
    return data


def fingerprint_public_key(pub_b64: str) -> str:
    """生成公钥前 12 位 SHA-256 指纹用于 UI 核对（无敏感性）。"""
    raw = _b64u_decode(pub_b64)
    return hashlib.sha256(raw).hexdigest()[:12]
