# -*- coding: utf-8 -*-
"""
密码学与会话安全原语模块：
- 主密钥解码（支持 64 位 Hex 与 32 字节标准/URL-safe Base64）；
- HKDF-SHA256 域分离派生（字段加密 / 盲索引 / 会话签名 / CSRF）；
- AES-256-GCM 字段级强加密（12B 随机 Nonce + 表/行/列 AAD 强绑定）；
- scrypt 管理密码哈希与恒定时间校验；
- HMAC-SHA256 会话 Cookie 签发/验签与 Double-Submit CSRF Token。
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import math
import re
import secrets
import threading
import time
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

_HKDF_SALT = b"lynkco-server-hkdf-v1"
_INFO_FIELD_ENC = b"field-encryption-v1"
_INFO_BLIND_IDX = b"blind-index-v1"
_INFO_SESSION_SIGN = b"session-signing-v1"
_INFO_CSRF_TOKEN = b"csrf-token-v1"
_INFO_SESSION_VAULT_COOKIE = b"session-vault-cookie-v1"

USER_VAULT_KEY_PREFIX = "vk1"
USER_VAULT_DATA_PREFIX = "uv1"
_SESSION_VAULT_PREFIX = "sv1"
_USER_VAULT_HKDF_INFO = b"cloudcheck-user-vault-v1"
_X25519_KEY_BYTES = 32

_CIPHERTEXT_PREFIX = "v1"
_NONCE_BYTES = 12
_GCM_TAG_BYTES = 16

_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_SALT_BYTES = 16
_SCRYPT_DK_BYTES = 32
_SCRYPT_MAXMEM = 64 * 1024 * 1024
_SCRYPT_SEMAPHORE = threading.Semaphore(3)

_MAX_SESSION_TOKEN_LEN = 4096
_MAX_CSRF_TOKEN_LEN = 256
_HEX_64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_B64_CHARS_RE = re.compile(r"^[A-Za-z0-9+/_-]+={0,2}$")


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64u_decode(text: str) -> bytes:
    if not isinstance(text, str) or not text:
        raise ValueError("Base64 数据不能为空")
    if not _B64_CHARS_RE.fullmatch(text):
        raise ValueError("非法 Base64 字符")
    normalized = text.replace("-", "+").replace("_", "/")
    padded = normalized + ("=" * (-len(normalized) % 4))
    return base64.b64decode(padded, validate=True)


def decode_master_key(raw: str) -> bytes:
    """
    解码 `SERVER_MASTER_KEY`，支持 64 位 Hex 或 32 字节标准/URL-safe Base64。
    长度必须严格为 32 字节，否则抛出 ValueError 并提示生成命令。
    """
    hint = "请使用 `openssl rand -base64 32`（或 64 位 Hex）生成 32 字节 SERVER_MASTER_KEY"
    if not isinstance(raw, str):
        raise ValueError(f"SERVER_MASTER_KEY 无效：{hint}")
    cleaned = raw.strip()
    if not cleaned:
        raise ValueError(f"SERVER_MASTER_KEY 不能为空：{hint}")

    if _HEX_64_RE.fullmatch(cleaned):
        key_bytes = bytes.fromhex(cleaned)
    else:
        try:
            key_bytes = _b64u_decode(cleaned)
        except (ValueError, binascii.Error) as exc:
            raise ValueError(f"SERVER_MASTER_KEY 格式非法：{hint}") from exc

    if len(key_bytes) != 32:
        raise ValueError(
            f"SERVER_MASTER_KEY 解码长度必须为 32 字节（当前 {len(key_bytes)} 字节）：{hint}"
        )
    return key_bytes


def _hkdf_derive(master_key: bytes, info: bytes) -> bytes:
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_HKDF_SALT,
        info=info,
    )
    return hkdf.derive(master_key)


def _build_aad(table: str, record_id: str, column: str) -> bytes:
    if not table or not record_id or not column:
        raise ValueError("AAD 绑定参数 table / record_id / column 均不能为空")
    return f"{table}:{record_id}:{column}".encode("utf-8")


def generate_user_vault_keypair() -> tuple[bytes, str]:
    """生成用户端 X25519 密钥对，返回 `(32字节原始私钥, URL-safe Base64 公钥)`。"""
    priv = X25519PrivateKey.generate()
    priv_raw = priv.private_bytes(
        encoding=Encoding.Raw,
        format=PrivateFormat.Raw,
        encryption_algorithm=NoEncryption(),
    )
    pub_raw = priv.public_key().public_bytes(
        encoding=Encoding.Raw,
        format=PublicFormat.Raw,
    )
    return priv_raw, _b64u_encode(pub_raw)


def wrap_user_vault_private_key(
    priv_raw: bytes,
    password: str,
    *,
    account_id: str,
) -> str:
    """使用用户密码通过 scrypt 派生 KEK 并以 AES-256-GCM 封装用户 32 字节 X25519 私钥。"""
    if not isinstance(priv_raw, (bytes, bytearray)) or len(priv_raw) != _X25519_KEY_BYTES:
        raise ValueError("用户隐私库私钥必须为 32 字节")
    if not isinstance(password, str) or not password:
        raise ValueError("用户密码不能为空")
    if not isinstance(account_id, str) or not account_id:
        raise ValueError("account_id 不能为空")

    salt = secrets.token_bytes(_SCRYPT_SALT_BYTES)
    with _SCRYPT_SEMAPHORE:
        kek = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=_SCRYPT_N,
            r=_SCRYPT_R,
            p=_SCRYPT_P,
            maxmem=_SCRYPT_MAXMEM,
            dklen=_SCRYPT_DK_BYTES,
        )
    nonce = secrets.token_bytes(_NONCE_BYTES)
    aad = f"user-vault-key:v1:{account_id}".encode("utf-8")
    ct_tag = AESGCM(kek).encrypt(nonce, bytes(priv_raw), aad)
    return (
        f"{USER_VAULT_KEY_PREFIX}:{_b64u_encode(salt)}"
        f":{_b64u_encode(nonce)}:{_b64u_encode(ct_tag)}"
    )


def unwrap_user_vault_private_key(
    wrapped: str,
    password: str,
    *,
    account_id: str,
) -> bytes:
    """使用用户密码解包用户 32 字节 X25519 私钥，校验前缀、长度与账号 AAD。"""
    if not isinstance(wrapped, str) or not wrapped:
        raise ValueError("封装私钥不能为空")
    if not isinstance(password, str) or not password:
        raise ValueError("用户密码不能为空")
    if not isinstance(account_id, str) or not account_id:
        raise ValueError("account_id 不能为空")

    parts = wrapped.split(":")
    if len(parts) != 4 or parts[0] != USER_VAULT_KEY_PREFIX:
        raise ValueError("用户隐私库私钥信封格式非法")

    try:
        salt = _b64u_decode(parts[1])
        nonce = _b64u_decode(parts[2])
        ct_tag = _b64u_decode(parts[3])
    except (ValueError, binascii.Error) as exc:
        raise ValueError("用户隐私库私钥编码非法") from exc

    if (
        len(salt) != _SCRYPT_SALT_BYTES
        or len(nonce) != _NONCE_BYTES
        or len(ct_tag) != _X25519_KEY_BYTES + _GCM_TAG_BYTES
    ):
        raise ValueError("用户隐私库私钥信封长度非法")

    with _SCRYPT_SEMAPHORE:
        kek = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=_SCRYPT_N,
            r=_SCRYPT_R,
            p=_SCRYPT_P,
            maxmem=_SCRYPT_MAXMEM,
            dklen=_SCRYPT_DK_BYTES,
        )
    aad = f"user-vault-key:v1:{account_id}".encode("utf-8")
    try:
        priv_raw = AESGCM(kek).decrypt(nonce, ct_tag, aad)
    except InvalidTag as exc:
        raise ValueError("无法解包用户隐私库私钥（密码错误、账号不匹配或密文被篡改）") from exc

    if len(priv_raw) != _X25519_KEY_BYTES:
        raise ValueError("解包后的用户隐私库私钥长度非法")
    return priv_raw


def seal_user_vault_data(
    pub_b64: str,
    plaintext: str,
    *,
    account_id: str,
    column: str,
) -> str:
    """使用接收方 X25519 公钥离线混合加密敏感文本，空串原样返回空串。"""
    if not isinstance(plaintext, str):
        raise TypeError("seal_user_vault_data 仅支持 str 类型明文")
    if plaintext == "":
        return ""
    if not isinstance(pub_b64, str) or not pub_b64:
        raise ValueError("用户隐私库公钥不能为空")
    if not isinstance(account_id, str) or not account_id:
        raise ValueError("account_id 不能为空")
    if not isinstance(column, str) or not column:
        raise ValueError("column 不能为空")

    try:
        rec_pub_raw = _b64u_decode(pub_b64)
    except (ValueError, binascii.Error) as exc:
        raise ValueError("用户隐私库公钥编码非法") from exc
    if len(rec_pub_raw) != _X25519_KEY_BYTES:
        raise ValueError("用户隐私库公钥长度必须为 32 字节")

    rec_pub = X25519PublicKey.from_public_bytes(rec_pub_raw)
    eph_priv = X25519PrivateKey.generate()
    eph_pub_raw = eph_priv.public_key().public_bytes(
        encoding=Encoding.Raw,
        format=PublicFormat.Raw,
    )
    shared_secret = eph_priv.exchange(rec_pub)
    aes_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=eph_pub_raw + rec_pub_raw,
        info=_USER_VAULT_HKDF_INFO,
    ).derive(shared_secret)
    nonce = secrets.token_bytes(_NONCE_BYTES)
    aad = f"user-vault:v1:{account_id}:{column}".encode("utf-8")
    ct_tag = AESGCM(aes_key).encrypt(nonce, plaintext.encode("utf-8"), aad)
    return (
        f"{USER_VAULT_DATA_PREFIX}:{_b64u_encode(eph_pub_raw)}"
        f":{_b64u_encode(nonce)}:{_b64u_encode(ct_tag)}"
    )


class UserVaultUnsealer:
    """复用单个请求周期内的 X25519 私钥对象与公钥字节，避免多字段解封重复解析密钥。"""

    def __init__(self, priv_raw: bytes) -> None:
        if not isinstance(priv_raw, (bytes, bytearray)) or len(priv_raw) != _X25519_KEY_BYTES:
            raise ValueError("用户隐私库私钥必须为 32 字节")
        try:
            self._priv = X25519PrivateKey.from_private_bytes(bytes(priv_raw))
            self._rec_pub_raw = self._priv.public_key().public_bytes(
                encoding=Encoding.Raw,
                format=PublicFormat.Raw,
            )
        except ValueError as exc:
            raise ValueError("无法解析用户隐私库私钥") from exc

    def unseal(
        self,
        sealed: str,
        *,
        account_id: str,
        column: str,
    ) -> str:
        if not isinstance(sealed, str):
            raise TypeError("unseal_user_vault_data 仅支持 str 类型密文")
        if sealed == "":
            return ""
        if not isinstance(account_id, str) or not account_id:
            raise ValueError("account_id 不能为空")
        if not isinstance(column, str) or not column:
            raise ValueError("column 不能为空")

        parts = sealed.split(":")
        if len(parts) != 4 or parts[0] != USER_VAULT_DATA_PREFIX:
            raise ValueError("用户隐私库密文信封格式非法")

        try:
            eph_pub_raw = _b64u_decode(parts[1])
            nonce = _b64u_decode(parts[2])
            ct_tag = _b64u_decode(parts[3])
        except (ValueError, binascii.Error) as exc:
            raise ValueError("用户隐私库密文编码非法") from exc

        if (
            len(eph_pub_raw) != _X25519_KEY_BYTES
            or len(nonce) != _NONCE_BYTES
            or len(ct_tag) < _GCM_TAG_BYTES
        ):
            raise ValueError("用户隐私库密文长度或 Nonce 长度非法")

        try:
            eph_pub = X25519PublicKey.from_public_bytes(eph_pub_raw)
            shared_secret = self._priv.exchange(eph_pub)
            aes_key = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=eph_pub_raw + self._rec_pub_raw,
                info=_USER_VAULT_HKDF_INFO,
            ).derive(shared_secret)
            aad = f"user-vault:v1:{account_id}:{column}".encode("utf-8")
            plain_bytes = AESGCM(aes_key).decrypt(nonce, ct_tag, aad)
            return plain_bytes.decode("utf-8")
        except (InvalidTag, UnicodeDecodeError, ValueError) as exc:
            raise ValueError("无法解密用户隐私库数据（密钥错误、AAD 不匹配或密文被篡改）") from exc


def unseal_user_vault_data(
    priv_raw: bytes,
    sealed: str,
    *,
    account_id: str,
    column: str,
) -> str:
    """使用用户 32 字节 X25519 私钥解密离线封存的敏感文本并校验 AAD，空串原样返回空串。"""
    if not isinstance(sealed, str):
        raise TypeError("unseal_user_vault_data 仅支持 str 类型密文")
    if sealed == "":
        return ""
    return UserVaultUnsealer(priv_raw).unseal(sealed, account_id=account_id, column=column)


class CryptoBox:
    """基于单一 32 字节主密钥的域分离加密与签名容器。"""

    def __init__(self, master_key_bytes: bytes) -> None:
        if not isinstance(master_key_bytes, (bytes, bytearray)) or len(master_key_bytes) != 32:
            raise ValueError("CryptoBox 主密钥必须为恰好 32 字节")
        root = bytes(master_key_bytes)
        self._k_enc = _hkdf_derive(root, _INFO_FIELD_ENC)
        self._k_idx = _hkdf_derive(root, _INFO_BLIND_IDX)
        self._k_sess = _hkdf_derive(root, _INFO_SESSION_SIGN)
        self._k_csrf = _hkdf_derive(root, _INFO_CSRF_TOKEN)
        self._k_vault_cookie = _hkdf_derive(root, _INFO_SESSION_VAULT_COOKIE)
        self._aesgcm = AESGCM(self._k_enc)
        self._vault_cookie_aesgcm = AESGCM(self._k_vault_cookie)

    def encrypt_field(
        self,
        plaintext: str,
        *,
        table: str,
        record_id: str,
        column: str,
    ) -> str:
        """使用 AES-256-GCM 加密字符串字段，空串原样返回空串。"""
        if not isinstance(plaintext, str):
            raise TypeError("encrypt_field 仅支持 str 类型明文")
        if plaintext == "":
            return ""
        aad = _build_aad(table, record_id, column)
        nonce = secrets.token_bytes(_NONCE_BYTES)
        ct_tag = self._aesgcm.encrypt(nonce, plaintext.encode("utf-8"), aad)
        return f"{_CIPHERTEXT_PREFIX}:{_b64u_encode(nonce)}:{_b64u_encode(ct_tag)}"

    def decrypt_field(
        self,
        ciphertext: str,
        *,
        table: str,
        record_id: str,
        column: str,
    ) -> str:
        """解密 AES-256-GCM 字段并校验 AAD，空串原样返回空串。"""
        if not isinstance(ciphertext, str):
            raise TypeError("decrypt_field 仅支持 str 类型密文")
        if ciphertext == "":
            return ""
        parts = ciphertext.split(":")
        if len(parts) != 3 or parts[0] != _CIPHERTEXT_PREFIX:
            raise ValueError("密文信封格式非法")
        nonce = _b64u_decode(parts[1])
        ct_tag = _b64u_decode(parts[2])
        if len(nonce) != _NONCE_BYTES or len(ct_tag) < _GCM_TAG_BYTES:
            raise ValueError("密文长度或 Nonce 长度非法")
        aad = _build_aad(table, record_id, column)
        plain_bytes = self._aesgcm.decrypt(nonce, ct_tag, aad)
        return plain_bytes.decode("utf-8")

    def blind_index(self, namespace: str, value: str) -> str:
        """生成带命名空间隔离的 HMAC-SHA256 盲索引（64 位小写 Hex）。"""
        if not namespace:
            raise ValueError("blind_index namespace 不能为空")
        msg = f"{namespace}:{value}".encode("utf-8")
        return hmac.new(self._k_idx, msg, hashlib.sha256).hexdigest()

    @staticmethod
    def hash_password(password: str) -> str:
        """使用 scrypt(n=16384, r=8, p=1) 生成带随机盐的可验证密码哈希。"""
        if not isinstance(password, str) or not password:
            raise ValueError("密码不能为空")
        salt = secrets.token_bytes(_SCRYPT_SALT_BYTES)
        with _SCRYPT_SEMAPHORE:
            dk = hashlib.scrypt(
                password.encode("utf-8"),
                salt=salt,
                n=_SCRYPT_N,
                r=_SCRYPT_R,
                p=_SCRYPT_P,
                maxmem=_SCRYPT_MAXMEM,
                dklen=_SCRYPT_DK_BYTES,
            )
        return (
            f"scrypt$n={_SCRYPT_N}$r={_SCRYPT_R}$p={_SCRYPT_P}"
            f"${_b64u_encode(salt)}${_b64u_encode(dk)}"
        )

    @staticmethod
    def verify_password(password: str, stored: str) -> bool:
        """恒定时间比对 scrypt 密码哈希，格式非法时安全返回 False。"""
        if not isinstance(password, str) or not password:
            return False
        if not isinstance(stored, str) or not stored:
            return False
        parts = stored.split("$")
        if len(parts) != 6 or parts[0] != "scrypt":
            return False
        try:
            n_str, r_str, p_str = parts[1], parts[2], parts[3]
            if not (n_str.startswith("n=") and r_str.startswith("r=") and p_str.startswith("p=")):
                return False
            n_val = int(n_str[2:])
            r_val = int(r_str[2:])
            p_val = int(p_str[2:])
            if (
                n_val < 1024
                or n_val > 65536
                or (n_val & (n_val - 1)) != 0
                or not (1 <= r_val <= 16)
                or not (1 <= p_val <= 8)
                or 128 * n_val * r_val > _SCRYPT_MAXMEM
            ):
                return False
            salt = _b64u_decode(parts[4])
            expected_dk = _b64u_decode(parts[5])
            if not (1 <= len(salt) <= 64) or len(expected_dk) != _SCRYPT_DK_BYTES:
                return False
            with _SCRYPT_SEMAPHORE:
                actual_dk = hashlib.scrypt(
                    password.encode("utf-8"),
                    salt=salt,
                    n=n_val,
                    r=r_val,
                    p=p_val,
                    maxmem=_SCRYPT_MAXMEM,
                    dklen=_SCRYPT_DK_BYTES,
                )
            return hmac.compare_digest(expected_dk, actual_dk)
        except (ValueError, TypeError, binascii.Error):
            return False

    def sign_session(self, payload: dict[str, Any]) -> str:
        """签发带 HMAC-SHA256 完整性的会话 Cookie 载荷。"""
        if not isinstance(payload, dict):
            raise TypeError("session payload 必须为 dict")
        raw = json.dumps(
            payload,
            separators=(",", ":"),
            sort_keys=True,
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
        body_b64 = _b64u_encode(raw)
        sig = hmac.new(self._k_sess, body_b64.encode("ascii"), hashlib.sha256).digest()
        return f"{body_b64}.{_b64u_encode(sig)}"

    def verify_session(
        self,
        token: str,
        *,
        now_ts: int | None = None,
    ) -> dict[str, Any] | None:
        """验签并检查过期时间，任何畸形/篡改/过期均静默返回 None。"""
        if not isinstance(token, str) or not token or len(token) > _MAX_SESSION_TOKEN_LEN:
            return None
        if "." not in token:
            return None
        body_b64, sig_b64 = token.split(".", 1)
        if not body_b64 or not sig_b64 or "." in sig_b64:
            return None
        try:
            actual_sig = _b64u_decode(sig_b64)
            if len(actual_sig) != 32:
                return None
            expected_sig = hmac.new(
                self._k_sess,
                body_b64.encode("ascii"),
                hashlib.sha256,
            ).digest()
            if not hmac.compare_digest(expected_sig, actual_sig):
                return None
            body_bytes = _b64u_decode(body_b64)
            data = json.loads(body_bytes.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError, binascii.Error):
            return None

        if not isinstance(data, dict):
            return None

        if "exp" in data:
            exp = data["exp"]
            if isinstance(exp, bool) or not isinstance(exp, (int, float)) or not math.isfinite(exp):
                return None
            current_ts = int(time.time()) if now_ts is None else now_ts
            if current_ts >= exp:
                return None

        return data

    def issue_csrf_token(self) -> str:
        """签发带 K_CSRF HMAC 保护的 Double-Submit CSRF Token。"""
        nonce_b64 = _b64u_encode(secrets.token_bytes(16))
        sig = hmac.new(self._k_csrf, nonce_b64.encode("ascii"), hashlib.sha256).digest()
        return f"{nonce_b64}.{_b64u_encode(sig)}"

    def verify_csrf_token(self, cookie_val: str, header_val: str) -> bool:
        """校验 Cookie 与请求头 CSRF Token 一致性及服务端 HMAC 签名。"""
        if (
            not isinstance(cookie_val, str)
            or not isinstance(header_val, str)
            or not cookie_val
            or not header_val
            or len(cookie_val) > _MAX_CSRF_TOKEN_LEN
            or len(header_val) > _MAX_CSRF_TOKEN_LEN
        ):
            return False
        if not hmac.compare_digest(cookie_val, header_val):
            return False
        if "." not in cookie_val:
            return False
        nonce_b64, sig_b64 = cookie_val.split(".", 1)
        if not nonce_b64 or not sig_b64 or "." in sig_b64:
            return False
        try:
            actual_sig = _b64u_decode(sig_b64)
            if len(actual_sig) != 32:
                return False
            expected_sig = hmac.new(
                self._k_csrf,
                nonce_b64.encode("ascii"),
                hashlib.sha256,
            ).digest()
            return hmac.compare_digest(expected_sig, actual_sig)
        except (ValueError, binascii.Error):
            return False

    def wrap_session_vault_key(
        self,
        priv_raw: bytes,
        *,
        account_id: str,
        token_version: int,
    ) -> str:
        """封装用户 32 字节隐私库私钥以存入 HttpOnly 会话 Cookie，绑定 account_id 与 token_version。"""
        if not isinstance(priv_raw, (bytes, bytearray)) or len(priv_raw) != _X25519_KEY_BYTES:
            raise ValueError("用户隐私库私钥必须为 32 字节")
        if not isinstance(account_id, str) or not account_id:
            raise ValueError("account_id 不能为空")
        if isinstance(token_version, bool) or not isinstance(token_version, int):
            raise ValueError("token_version 必须为整数")

        nonce = secrets.token_bytes(_NONCE_BYTES)
        aad = f"session-vault:v1:{account_id}:{int(token_version)}".encode("utf-8")
        ct_tag = self._vault_cookie_aesgcm.encrypt(nonce, bytes(priv_raw), aad)
        return f"{_SESSION_VAULT_PREFIX}:{_b64u_encode(nonce)}:{_b64u_encode(ct_tag)}"

    def unwrap_session_vault_key(
        self,
        cookie_val: str,
        *,
        account_id: str,
        token_version: int,
    ) -> bytes | None:
        """从会话 Cookie 中解包用户 32 字节隐私库私钥，任何畸形/错配/篡改均安全返回 None。"""
        if (
            not isinstance(cookie_val, str)
            or not cookie_val
            or len(cookie_val) > _MAX_SESSION_TOKEN_LEN
        ):
            return None
        if (
            not isinstance(account_id, str)
            or not account_id
            or isinstance(token_version, bool)
            or not isinstance(token_version, int)
        ):
            return None

        parts = cookie_val.split(":")
        if len(parts) != 3 or parts[0] != _SESSION_VAULT_PREFIX:
            return None
        try:
            nonce = _b64u_decode(parts[1])
            ct_tag = _b64u_decode(parts[2])
            if (
                len(nonce) != _NONCE_BYTES
                or len(ct_tag) != _X25519_KEY_BYTES + _GCM_TAG_BYTES
            ):
                return None
            aad = f"session-vault:v1:{account_id}:{int(token_version)}".encode("utf-8")
            priv_raw = self._vault_cookie_aesgcm.decrypt(nonce, ct_tag, aad)
            if len(priv_raw) != _X25519_KEY_BYTES:
                return None
            return priv_raw
        except (ValueError, TypeError, binascii.Error, InvalidTag):
            return None
