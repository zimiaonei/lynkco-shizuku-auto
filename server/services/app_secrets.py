# -*- coding: utf-8 -*-
"""
领克应用级签名密钥加密存储与 CDN 按需切片刷新服务：
- 从 SQLite `system_secrets`（id=1）读取或写入 AES-256-GCM 密文（AAD: `system_secrets:1:secrets_enc`）；
- 解密时自动向 `src.lynkco.common.register_secret_value` 注册高敏字段防日志泄漏；
- `get_status()` 与写操作仅返回布尔就绪状态与元数据，绝不回传任何明文。
"""
from __future__ import annotations

from datetime import datetime
import json
import sqlite3
import threading
from typing import Any, Callable, Mapping

from server.config import now_shanghai
from server.crypto import CryptoBox
from server.db import Database
from src.lynkco.common import env_value, register_secret_value
from src.lynkco.keyvault import fetch_app_secrets_from_official_apk

_SYSTEM_SECRETS_TABLE = "system_secrets"
_SYSTEM_SECRETS_RECORD_ID = "1"
_SYSTEM_SECRETS_COLUMN = "secrets_enc"
_OPTIONAL_SECRET_KEYS = ("nativeAppCode", "loginAppCode", "gricSecret", "lynkcoAppsecret")
_SENSITIVE_REGISTER_KEYS = ("nativeAppSecret", "nativeAppCode", "loginAppCode", "gricSecret", "lynkcoAppsecret")


def _clean_str(val: Any) -> str:
    if val is None or isinstance(val, bool):
        return ""
    return str(val).strip()


def _parse_json_mapping(raw: Any, *, label: str) -> dict[str, Any]:
    if isinstance(raw, Mapping):
        data = dict(raw)
    elif isinstance(raw, str):
        cleaned = raw.strip()
        if not cleaned:
            return {}
        try:
            parsed = json.loads(cleaned)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{label} 不是合法的 JSON 格式") from exc
        if not isinstance(parsed, dict):
            raise ValueError(f"{label} 必须为 JSON 对象")
        data = parsed
    else:
        raise ValueError(f"{label} 格式非法")

    nested = data.get("LYNKCO_APP_SECRETS")
    if (
        "nativeAppKey" not in data
        and "nativeAppSecret" not in data
        and nested is not None
    ):
        return _parse_json_mapping(nested, label="LYNKCO_APP_SECRETS")
    return data


def _register_secrets(secrets: Mapping[str, str]) -> None:
    for key in _SENSITIVE_REGISTER_KEYS:
        val = secrets.get(key, "")
        if val:
            register_secret_value(val)


class AppSecretsService:
    """应用级签名密钥（`system_secrets`）管理服务。"""

    def __init__(
        self,
        db: Database,
        crypto: CryptoBox,
        *,
        clock: Callable[[], datetime | float | int] | None = None,
    ) -> None:
        self.db = db
        self.crypto = crypto
        self.clock = clock
        self._cache_lock = threading.Lock()
        self._decrypt_cache: tuple[str, dict[str, str] | None] | None = None

    def _read_row(self, *, conn: sqlite3.Connection | None = None) -> sqlite3.Row | None:
        sql = """
            SELECT id, secrets_enc, apk_version, source, updated_at
            FROM system_secrets
            WHERE id = 1
        """
        if conn is not None:
            return conn.execute(sql).fetchone()
        with self.db.connect() as c:
            return c.execute(sql).fetchone()

    def _decrypt_row(self, row: sqlite3.Row | None) -> dict[str, str] | None:
        if row is None:
            return None
        enc = str(row["secrets_enc"] or "")
        if not enc:
            return None
        with self._cache_lock:
            if self._decrypt_cache is not None and self._decrypt_cache[0] == enc:
                cached = self._decrypt_cache[1]
                return dict(cached) if cached is not None else None
        plaintext = self.crypto.decrypt_field(
            enc,
            table=_SYSTEM_SECRETS_TABLE,
            record_id=_SYSTEM_SECRETS_RECORD_ID,
            column=_SYSTEM_SECRETS_COLUMN,
        )
        raw = json.loads(plaintext)
        if not isinstance(raw, dict):
            return None
        normalized = {
            "nativeAppKey": _clean_str(raw.get("nativeAppKey")),
            "nativeAppSecret": _clean_str(raw.get("nativeAppSecret")),
            "nativeAppCode": _clean_str(raw.get("nativeAppCode")),
            "loginAppCode": _clean_str(raw.get("loginAppCode")),
            "gricSecret": _clean_str(raw.get("gricSecret")),
            "lynkcoAppsecret": _clean_str(raw.get("lynkcoAppsecret")),
        }
        _register_secrets(normalized)
        result = (
            normalized
            if normalized["nativeAppKey"] and normalized["nativeAppSecret"]
            else None
        )
        with self._cache_lock:
            self._decrypt_cache = (enc, dict(result) if result is not None else None)
        return dict(result) if result is not None else None

    def _upsert_secrets(
        self,
        secrets: dict[str, str],
        *,
        apk_version: str,
        source: str,
    ) -> None:
        _register_secrets(secrets)
        plaintext = json.dumps(
            secrets,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        )
        enc = self.crypto.encrypt_field(
            plaintext,
            table=_SYSTEM_SECRETS_TABLE,
            record_id=_SYSTEM_SECRETS_RECORD_ID,
            column=_SYSTEM_SECRETS_COLUMN,
        )
        updated_at = now_shanghai(self.clock).isoformat()
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO system_secrets (id, secrets_enc, apk_version, source, updated_at)
                VALUES (1, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    secrets_enc = excluded.secrets_enc,
                    apk_version = excluded.apk_version,
                    source = excluded.source,
                    updated_at = excluded.updated_at
                """,
                (enc, apk_version, source, updated_at),
            )

    def get_secrets(self, *, conn: sqlite3.Connection | None = None) -> dict[str, str] | None:
        """读取并解密 `system_secrets`，回退环境变量补全可选 GRIC 密钥，同时登记脱敏器。"""
        data = self._decrypt_row(self._read_row(conn=conn))
        if data is None:
            return None
        out = dict(data)
        if not out.get("gricSecret"):
            env_gric = env_value("GEELY_GRIC_SECRET")
            if env_gric:
                out["gricSecret"] = env_gric
                register_secret_value(env_gric)
        if not out.get("lynkcoAppsecret"):
            env_as = env_value("GEELY_LYNKCO_APPSECRET")
            if env_as:
                out["lynkcoAppsecret"] = env_as
                register_secret_value(env_as)
        return out

    def get_status(self, *, conn: sqlite3.Connection | None = None) -> dict[str, Any]:
        """返回脱敏后的应用密钥配置状态（绝不返回任何明文）。"""
        row = self._read_row(conn=conn)
        raw_secrets = self._decrypt_row(row) if row is not None else None
        env_gric = bool(env_value("GEELY_GRIC_SECRET"))
        env_as = bool(env_value("GEELY_LYNKCO_APPSECRET"))
        db_gric = bool(raw_secrets and raw_secrets.get("gricSecret"))
        db_as = bool(raw_secrets and raw_secrets.get("lynkcoAppsecret"))
        gric_source = "db" if db_gric else ("env" if env_gric else "")
        if row is None or raw_secrets is None:
            return {
                "configured": False,
                "has_native_app_code": False,
                "has_login_app_code": False,
                "has_gric_secret": db_gric or env_gric,
                "has_lynkco_appsecret": db_as or env_as,
                "gric_source": gric_source,
                "gric_secret_in_db": db_gric,
                "lynkco_appsecret_in_db": db_as,
                "apk_version": str(row["apk_version"] or "") if row is not None else "",
                "source": str(row["source"] or "") if row is not None else "",
                "updated_at": str(row["updated_at"] or "") if row is not None else "",
            }
        return {
            "configured": True,
            "has_native_app_code": bool(raw_secrets.get("nativeAppCode")),
            "has_login_app_code": bool(raw_secrets.get("loginAppCode")),
            "has_gric_secret": db_gric or env_gric,
            "has_lynkco_appsecret": db_as or env_as,
            "gric_source": gric_source,
            "gric_secret_in_db": db_gric,
            "lynkco_appsecret_in_db": db_as,
            "apk_version": str(row["apk_version"] or ""),
            "source": str(row["source"] or ""),
            "updated_at": str(row["updated_at"] or ""),
        }

    def save_manual(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """
        手动保存或导入应用密钥（支持直接字段、`raw_json` 或 `LYNKCO_APP_SECRETS`）。
        当库中已有 `nativeAppKey`/`nativeAppSecret` 时，支持仅提交或清空可选 `gricSecret`/`lynkcoAppsecret`。
        """
        if not isinstance(payload, Mapping):
            raise TypeError("payload 必须为映射类型")

        base_json: dict[str, Any] = {}
        if payload.get("raw_json") is not None:
            base_json.update(_parse_json_mapping(payload.get("raw_json"), label="raw_json"))
        if payload.get("LYNKCO_APP_SECRETS") is not None:
            base_json.update(
                _parse_json_mapping(
                    payload.get("LYNKCO_APP_SECRETS"), label="LYNKCO_APP_SECRETS"
                )
            )

        existing_row = self._read_row()
        existing = self._decrypt_row(existing_row) or {}

        explicit_key = _clean_str(payload.get("nativeAppKey")) or _clean_str(
            base_json.get("nativeAppKey")
        )
        explicit_secret = _clean_str(payload.get("nativeAppSecret")) or _clean_str(
            base_json.get("nativeAppSecret")
        )
        has_only_optional_update = not explicit_key and not explicit_secret and bool(
            existing.get("nativeAppKey") and existing.get("nativeAppSecret")
        )
        native_app_key = explicit_key or _clean_str(existing.get("nativeAppKey"))
        native_app_secret = explicit_secret or _clean_str(existing.get("nativeAppSecret"))
        if not native_app_key or not native_app_secret:
            raise ValueError("nativeAppKey 和 nativeAppSecret 均不能为空")

        resolved: dict[str, str] = {
            "nativeAppKey": native_app_key,
            "nativeAppSecret": native_app_secret,
        }
        clear_flags = {
            "gricSecret": bool(payload.get("clear_gric_secret")),
            "lynkcoAppsecret": bool(payload.get("clear_lynkco_appsecret")),
        }
        for opt_key in _OPTIONAL_SECRET_KEYS:
            if clear_flags.get(opt_key):
                resolved[opt_key] = ""
            elif opt_key in payload and payload.get(opt_key) is not None:
                resolved[opt_key] = _clean_str(payload.get(opt_key))
            elif opt_key in base_json and base_json.get(opt_key) is not None:
                resolved[opt_key] = _clean_str(base_json.get(opt_key))
            else:
                resolved[opt_key] = _clean_str(existing.get(opt_key))

        apk_version = _clean_str(payload.get("apk_version")) or (
            str(existing_row["apk_version"] or "") if has_only_optional_update and existing_row is not None else ""
        )
        source_val = (
            str(existing_row["source"] or "manual")
            if has_only_optional_update and existing_row is not None
            else "manual"
        )
        self._upsert_secrets(resolved, apk_version=apk_version, source=source_val)
        return self.get_status()

    def refresh_from_cdn(self, *, session=None) -> dict[str, Any]:
        """
        调用官方 APK 切片提取最新 `nativeAppKey` / `nativeAppSecret`，
        保留既有可选 `nativeAppCode` / `loginAppCode` / `gricSecret` / `lynkcoAppsecret`，加密入库并返回脱敏状态。
        """
        existing = self._decrypt_row(self._read_row()) or {}
        fetched = fetch_app_secrets_from_official_apk(session=session)
        native_app_key = _clean_str(fetched.get("nativeAppKey"))
        native_app_secret = _clean_str(fetched.get("nativeAppSecret"))
        if not native_app_key or not native_app_secret:
            raise RuntimeError("CDN 提取结果缺少 nativeAppKey 或 nativeAppSecret")

        merged: dict[str, str] = {
            "nativeAppKey": native_app_key,
            "nativeAppSecret": native_app_secret,
            "nativeAppCode": _clean_str(existing.get("nativeAppCode")),
            "loginAppCode": _clean_str(existing.get("loginAppCode")),
            "gricSecret": _clean_str(existing.get("gricSecret")),
            "lynkcoAppsecret": _clean_str(existing.get("lynkcoAppsecret")),
        }
        apk_version = _clean_str(fetched.get("apkVersion"))
        self._upsert_secrets(merged, apk_version=apk_version, source="cdn")

        status = self.get_status()
        status["downloaded_bytes"] = int(fetched.get("downloadedBytes") or 0)
        return status
