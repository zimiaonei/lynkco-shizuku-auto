# -*- coding: utf-8 -*-
"""
用户账号与个人配置管理服务：
- 个人仪表盘脱敏摘要（零推送密钥/Webhook 明文返回，含 `legal_reconsent_required`）；
- 增量配置更新（留空保留原加密密钥，仅 `clear_* = True` 清空对应渠道；`paused` 仅在 `active <-> paused_by_user` 切换）；
- 二次验密改密（递增 `token_version` 使旧 Cookie 失效）、迁移 JSON 重新绑定（核对同 `lynkco_user_id_hash`）；
- 二次验密导出迁移 JSON（严格剔除服务端 `system_secrets`）与一键物理彻底销毁。
"""
from __future__ import annotations

from datetime import datetime, timedelta
import hmac
import json
import math
import random
import sqlite3
from typing import Any, Callable

from server.config import SHANGHAI_TZ, ServerConfig, now_shanghai
from server.crypto import (
    USER_VAULT_DATA_PREFIX,
    CryptoBox,
    UserVaultUnsealer,
    generate_user_vault_keypair,
    seal_user_vault_data,
    unseal_user_vault_data,
    unwrap_user_vault_private_key,
    wrap_user_vault_private_key,
)
from server.db import Database
from server.invite_crypto import (
    PLAN_LABELS,
    InviteCryptoManager,
    format_invite_code,
    normalize_invite_code,
)
from server.legal import (
    LEGAL_VERSION,
    REMOTE_CONTROL_DISCLAIMER_VERSION,
    REMOTE_CONTROL_DISCLAIMER_WAIT_SEC,
    get_remote_control_disclaimer_document,
)
from server.models import (
    AccountSettingsUpdateRequest,
    load_departure_plan,
    validate_bark_icon,
    validate_bark_key,
    validate_password,
    validate_webhook_url,
)
from server.services.app_secrets import AppSecretsService
from server.services.errors import (
    NOTIFY_CONFIG_COLUMN,
    NOTIFY_CONFIG_TABLE,
    ServiceError,
    assign_schedule_minute,
    encrypt_account_credentials,
    parse_migration_json,
    verify_migration_credentials_online,
)
from src.lynkco.common import redact_text, register_secret_value
from src.lynkco.notify import (
    BARK_DEFAULT_GROUP,
    BARK_DEFAULT_METHOD,
    BARK_DEFAULT_TTL,
    send_notifications_for_account,
)
from src.lynkco.vehicle import list_remote_control_actions

_NOTIFY_CHANNELS = ("bark", "feishu", "dingtalk", "wecom")
_NOTIFY_SECRET_KEYS = ("barkKey", "feishuWebhook", "dingtalkWebhook", "wecomWebhook")


def _format_minute_hhmm(minute_of_day: int) -> str:
    clamped = max(0, min(1439, int(minute_of_day)))
    return f"{clamped // 60:02d}:{clamped % 60:02d}"


def _calc_expires_in_sec(raw_ts: Any, now_ts: float) -> int | None:
    if raw_ts is None or isinstance(raw_ts, bool):
        return None
    try:
        val = int(raw_ts)
    except (TypeError, ValueError):
        return None
    if val <= 0:
        return None
    sec = val / 1000.0 if val > 10_000_000_000 else float(val)
    return max(0, int(sec - now_ts))


def _parse_iso_cst(raw: Any) -> datetime | None:
    if not raw:
        return None
    text = str(raw).strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=SHANGHAI_TZ)
    return dt.astimezone(SHANGHAI_TZ)


def _parse_coupon_state_json(raw: Any) -> dict[str, Any]:
    if not raw:
        return {"total_claimed_count": 0, "last_claimed_items": []}
    try:
        parsed = json.loads(str(raw))
    except (ValueError, TypeError):
        return {"total_claimed_count": 0, "last_claimed_items": []}
    if not isinstance(parsed, dict):
        return {"total_claimed_count": 0, "last_claimed_items": []}
    try:
        total = max(0, int(parsed.get("total_claimed_count") or 0))
    except (TypeError, ValueError):
        total = 0
    raw_items = parsed.get("last_claimed_items")
    last_items = [item for item in raw_items if isinstance(item, dict)][:10] if isinstance(raw_items, list) else []
    return {"total_claimed_count": total, "last_claimed_items": last_items}


def _parse_vehicle_snapshot_json(raw: Any) -> dict[str, Any] | None:
    if not raw:
        return None
    try:
        parsed = json.loads(str(raw))
    except (ValueError, TypeError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _parse_remote_control_logs_json(raw: Any) -> list[dict[str, Any]]:
    if not raw:
        return []
    try:
        parsed = json.loads(str(raw))
    except (ValueError, TypeError):
        return []
    if not isinstance(parsed, list):
        return []
    return [item for item in parsed if isinstance(item, dict)][:30]


class AccountService:
    """个人账号管理、增量设置、导出与物理销毁服务。"""

    def __init__(
        self,
        config: ServerConfig,
        db: Database,
        crypto: CryptoBox,
        secrets_svc: AppSecretsService,
        *,
        invite_crypto: InviteCryptoManager | None = None,
        clock: Callable[[], datetime | float | int] | None = None,
        rng: random.Random | None = None,
    ) -> None:
        self.config = config
        self.db = db
        self.crypto = crypto
        self.secrets_svc = secrets_svc
        self.invite_crypto = (
            invite_crypto
            if invite_crypto is not None
            else InviteCryptoManager(
                db,
                crypto,
                env_private_key=getattr(config, "invite_ed25519_private_key", ""),
            )
        )
        self.clock = clock
        self._rng = rng

    def _now_iso(self) -> str:
        return now_shanghai(self.clock).isoformat()

    def get_account_row(
        self,
        account_id: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> dict[str, Any] | None:
        """读取账号完整数据库行（内部服务使用，绝不直接序列化返回前端）。"""
        if not account_id:
            return None
        if conn is not None:
            row = conn.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
            return dict(row) if row is not None else None
        with self.db.connect() as c:
            row = c.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
            return dict(row) if row is not None else None

    def _require_account(
        self,
        account_id: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> dict[str, Any]:
        row = self.get_account_row(account_id, conn=conn)
        if row is None:
            raise ServiceError(404, "account_not_found", "账号不存在或已销毁")
        return row

    def _verify_account_password(self, row: dict[str, Any], password: str) -> None:
        if not isinstance(password, str) or not password:
            raise ServiceError(401, "invalid_password", "管理密码错误")
        if not self.crypto.verify_password(password, str(row.get("password_hash") or "")):
            raise ServiceError(401, "invalid_password", "管理密码错误")

    def _decrypt_notify_config(self, account_id: str, notify_config_enc: str) -> dict[str, Any]:
        if not notify_config_enc:
            return {}
        plaintext = self.crypto.decrypt_field(
            notify_config_enc,
            table=NOTIFY_CONFIG_TABLE,
            record_id=account_id,
            column=NOTIFY_CONFIG_COLUMN,
        )
        if not plaintext:
            return {}
        try:
            data = json.loads(plaintext)
        except json.JSONDecodeError:
            return {}
        if not isinstance(data, dict):
            return {}
        for key in _NOTIFY_SECRET_KEYS:
            val = data.get(key)
            if isinstance(val, str) and val.strip():
                register_secret_value(val)
        return dict(data)

    def _encrypt_notify_config(self, account_id: str, notify_cfg: dict[str, Any]) -> str:
        cleaned: dict[str, Any] = {}
        for key, val in notify_cfg.items():
            if val is None:
                continue
            if isinstance(val, str):
                s = val.strip()
                if s:
                    cleaned[key] = s
            else:
                cleaned[key] = val
        if not cleaned:
            return ""
        raw = json.dumps(cleaned, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
        return self.crypto.encrypt_field(
            raw,
            table=NOTIFY_CONFIG_TABLE,
            record_id=account_id,
            column=NOTIFY_CONFIG_COLUMN,
        )

    def is_remote_control_admin_enabled(
        self,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> bool:
        """查询管理员是否已在系统设置中开启全站远程车控总开关（默认关闭）。"""
        raw = self.db.get_setting("remote_control_enabled", "0", conn=conn)
        return str(raw or "").strip().lower() in ("1", "true", "yes", "on")

    def _migrate_legacy_vault_columns(
        self,
        account_id: str,
        pub_key: str,
        *,
        legacy_snap_json: str,
        existing_snap_enc: str,
        existing_rc_logs_enc: str,
    ) -> tuple[str, str, bool]:
        """将旧版明文或服务端加密（v1:）快照/控车日志迁移为 X25519 用户密钥密文（uv1:）。"""
        uv_prefix = f"{USER_VAULT_DATA_PREFIX}:"
        changed = False

        new_snap_enc = existing_snap_enc
        if existing_snap_enc.startswith(uv_prefix):
            if legacy_snap_json:
                changed = True
        elif existing_snap_enc.startswith("v1:"):
            try:
                plain_snap = self.crypto.decrypt_field(
                    existing_snap_enc,
                    table="accounts",
                    record_id=account_id,
                    column="vehicle_snapshot_enc",
                )
            except Exception:
                plain_snap = ""
            new_snap_enc = (
                seal_user_vault_data(
                    pub_key,
                    plain_snap,
                    account_id=account_id,
                    column="vehicle_snapshot_enc",
                )
                if plain_snap
                else ""
            )
            changed = True
        elif legacy_snap_json:
            new_snap_enc = seal_user_vault_data(
                pub_key,
                legacy_snap_json,
                account_id=account_id,
                column="vehicle_snapshot_enc",
            )
            changed = True
        else:
            new_snap_enc = ""

        new_rc_logs_enc = existing_rc_logs_enc
        if existing_rc_logs_enc.startswith(uv_prefix):
            pass
        elif existing_rc_logs_enc.startswith("v1:"):
            try:
                plain_logs = self.crypto.decrypt_field(
                    existing_rc_logs_enc,
                    table="accounts",
                    record_id=account_id,
                    column="remote_control_logs_enc",
                )
            except Exception:
                plain_logs = ""
            new_rc_logs_enc = (
                seal_user_vault_data(
                    pub_key,
                    plain_logs,
                    account_id=account_id,
                    column="remote_control_logs_enc",
                )
                if plain_logs
                else ""
            )
            changed = True
        else:
            new_rc_logs_enc = ""

        return new_snap_enc, new_rc_logs_enc, changed

    def _build_summary(
        self,
        row: dict[str, Any],
        *,
        vault_priv_raw: bytes | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> dict[str, Any]:
        account_id = str(row["id"])
        notify_cfg = self._decrypt_notify_config(account_id, str(row.get("notify_config_enc") or ""))
        notify_channels = {
            "bark": bool(str(notify_cfg.get("barkKey") or "").strip()),
            "feishu": bool(str(notify_cfg.get("feishuWebhook") or "").strip()),
            "dingtalk": bool(str(notify_cfg.get("dingtalkWebhook") or "").strip()),
            "wecom": bool(str(notify_cfg.get("wecomWebhook") or "").strip()),
        }
        raw_ttl = notify_cfg.get("barkTtl")
        bark_ttl = BARK_DEFAULT_TTL if raw_ttl is None else int(raw_ttl)
        minute_of_day = int(row["assigned_minute_of_day"])
        legal_ver = str(row.get("legal_accepted_version") or "")
        now_dt = now_shanghai(self.clock)
        now_ts = now_dt.timestamp()
        plan_type = str(row.get("plan_type") or "legacy")
        sub_exp_raw = row.get("subscription_expires_at")
        sub_exp_dt = _parse_iso_cst(sub_exp_raw)
        if sub_exp_dt is not None:
            rem_sec = (sub_exp_dt - now_dt).total_seconds()
            sub_expired = rem_sec <= 0
            sub_remaining_days: int | None = 0 if sub_expired else int(math.ceil(rem_sec / 86400.0))
        else:
            sub_expired = False
            sub_remaining_days = None

        status = str(row["status"])
        has_lynkco_creds = bool(
            str(row.get("token_enc") or "").strip()
            or str(row.get("refresh_token_enc") or "").strip()
        )
        lynkco_logged_out = status == "lynkco_logged_out"
        lynkco_connected = has_lynkco_creds and status not in ("lynkco_logged_out", "auth_invalid")
        coupon_state = _parse_coupon_state_json(row.get("aftersale_coupon_state_json"))

        pub_key = str(row.get("user_vault_pub_key") or "").strip()
        snap_enc = str(row.get("vehicle_snapshot_enc") or "").strip()
        snap_legacy = str(row.get("vehicle_snapshot_json") or "").strip()
        rc_logs_enc = str(row.get("remote_control_logs_enc") or "").strip()
        uv_prefix = f"{USER_VAULT_DATA_PREFIX}:"
        has_valid_priv = isinstance(vault_priv_raw, (bytes, bytearray)) and len(vault_priv_raw) == 32
        unseal_failed = False
        unsealer: UserVaultUnsealer | None = None
        if has_valid_priv and (snap_enc.startswith(uv_prefix) or rc_logs_enc.startswith(uv_prefix)):
            try:
                unsealer = UserVaultUnsealer(bytes(vault_priv_raw))
            except ValueError:
                unsealer = None
                unseal_failed = True

        vehicle_snapshot: dict[str, Any] | None = None
        if snap_enc.startswith(uv_prefix):
            if unsealer is not None:
                try:
                    plain_snap = unsealer.unseal(
                        snap_enc,
                        account_id=account_id,
                        column="vehicle_snapshot_enc",
                    )
                    vehicle_snapshot = _parse_vehicle_snapshot_json(plain_snap)
                except ValueError:
                    vehicle_snapshot = None
                    unseal_failed = True
            else:
                vehicle_snapshot = None
        elif snap_enc.startswith("v1:"):
            try:
                plain_snap = self.crypto.decrypt_field(
                    snap_enc,
                    table="accounts",
                    record_id=account_id,
                    column="vehicle_snapshot_enc",
                )
                vehicle_snapshot = _parse_vehicle_snapshot_json(plain_snap)
            except Exception:
                vehicle_snapshot = None
        elif snap_legacy:
            vehicle_snapshot = _parse_vehicle_snapshot_json(snap_legacy)

        remote_control_logs: list[dict[str, Any]] = []
        if rc_logs_enc.startswith(uv_prefix):
            if unsealer is not None:
                try:
                    plain_logs = unsealer.unseal(
                        rc_logs_enc,
                        account_id=account_id,
                        column="remote_control_logs_enc",
                    )
                    remote_control_logs = _parse_remote_control_logs_json(plain_logs)
                except ValueError:
                    remote_control_logs = []
                    unseal_failed = True
            else:
                remote_control_logs = []
        elif rc_logs_enc.startswith("v1:"):
            try:
                plain_logs = self.crypto.decrypt_field(
                    rc_logs_enc,
                    table="accounts",
                    record_id=account_id,
                    column="remote_control_logs_enc",
                )
                remote_control_logs = _parse_remote_control_logs_json(plain_logs)
            except Exception:
                remote_control_logs = []

        vault_enabled = bool(pub_key)
        vault_locked = bool(unseal_failed or not has_valid_priv)

        if conn is not None:
            secrets_status = self.secrets_svc.get_status(conn=conn)
            admin_rc_enabled = self.is_remote_control_admin_enabled(conn=conn)
        else:
            with self.db.connect() as c:
                secrets_status = self.secrets_svc.get_status(conn=c)
                admin_rc_enabled = self.is_remote_control_admin_enabled(conn=c)
        gric_configured = bool(secrets_status.get("has_gric_secret"))
        rc_accepted_ver = str(row.get("remote_control_disclaimer_version") or "").strip()
        rc_disclaimer_accepted = rc_accepted_ver == REMOTE_CONTROL_DISCLAIMER_VERSION
        rc_accepted_at = row.get("remote_control_disclaimer_accepted_at")
        raw_rc_started = row.get("remote_control_disclaimer_started_at")
        rc_started_at = int(raw_rc_started) if raw_rc_started is not None else None
        now_ts_int = int(now_ts)
        if rc_disclaimer_accepted:
            rc_remaining_sec = 0
        elif rc_started_at is not None and 0 <= (now_ts_int - rc_started_at) <= 7200:
            rc_remaining_sec = max(
                0,
                REMOTE_CONTROL_DISCLAIMER_WAIT_SEC - (now_ts_int - rc_started_at),
            )
        else:
            rc_remaining_sec = REMOTE_CONTROL_DISCLAIMER_WAIT_SEC
        rc_user_enabled = bool(int(row.get("remote_control_enabled_by_user") or 0))
        rc_ready = bool(
            admin_rc_enabled
            and rc_disclaimer_accepted
            and rc_user_enabled
            and lynkco_connected
            and gric_configured
        )

        raw_coupon_interval = row.get("aftersale_coupon_interval_hours")
        try:
            coupon_interval = int(raw_coupon_interval) if raw_coupon_interval is not None else 24
        except (TypeError, ValueError):
            coupon_interval = 24

        return {
            "account_id": account_id,
            "login_type": str(row["login_type"]),
            "mobile_verified": bool(row["mobile_verified"]),
            "display_label": str(row["display_label"]),
            "status": status,
            "lynkco_connected": lynkco_connected,
            "lynkco_logged_out": lynkco_logged_out,
            "auth_invalid_reason": str(row.get("auth_invalid_reason") or ""),
            "schedule_window": str(row["schedule_window"]),
            "assigned_minute_of_day": minute_of_day,
            "estimated_run_time": _format_minute_hhmm(minute_of_day),
            "do_share": bool(row["do_share"]),
            "energy_delay_sec": int(row["energy_delay_sec"]),
            "auto_claim_aftersale_coupon": bool(row.get("auto_claim_aftersale_coupon") or 0),
            "aftersale_coupon_interval_hours": coupon_interval,
            "last_coupon_check_at": row.get("last_coupon_check_at"),
            "last_coupon_check_status": row.get("last_coupon_check_status"),
            "last_coupon_check_summary": str(row.get("last_coupon_check_summary") or ""),
            "aftersale_coupon_total_claimed": coupon_state["total_claimed_count"],
            "aftersale_coupon_last_claimed": coupon_state["last_claimed_items"],
            "vault_enabled": vault_enabled,
            "vault_locked": vault_locked,
            "vehicle_snapshot": vehicle_snapshot,
            "remote_control_logs": remote_control_logs,
            "remote_control": {
                "admin_enabled": admin_rc_enabled,
                "disclaimer_version": REMOTE_CONTROL_DISCLAIMER_VERSION,
                "disclaimer_wait_sec": REMOTE_CONTROL_DISCLAIMER_WAIT_SEC,
                "disclaimer_accepted": rc_disclaimer_accepted,
                "disclaimer_accepted_at": rc_accepted_at,
                "disclaimer_started_at": rc_started_at,
                "disclaimer_remaining_sec": rc_remaining_sec,
                "user_enabled": rc_user_enabled,
                "ready": rc_ready,
                "actions": list_remote_control_actions(),
                "departure_plan": load_departure_plan(row.get("departure_plan_json")),
            },
            "gric_configured": gric_configured,
            "auto_refresh_vehicle": bool(row.get("auto_refresh_vehicle") or 0),
            "vehicle_refresh_interval_hours": int(
                row["vehicle_refresh_interval_hours"]
                if row.get("vehicle_refresh_interval_hours") is not None
                else 6
            ),
            "last_vehicle_check_at": row.get("last_vehicle_check_at"),
            "last_vehicle_check_status": row.get("last_vehicle_check_status"),
            "last_success_date": row.get("last_success_date"),
            "last_point": row.get("last_point"),
            "last_growth_level": row.get("last_growth_level"),
            "last_growth_value": row.get("last_growth_value"),
            "last_continue_days": row.get("last_continue_days"),
            "last_run_at": row.get("last_run_at"),
            "last_run_status": row.get("last_run_status"),
            "plan_type": plan_type,
            "plan_label": PLAN_LABELS.get(plan_type, plan_type),
            "subscription_expires_at": sub_exp_raw,
            "subscription_remaining_days": sub_remaining_days,
            "subscription_expired": sub_expired,
            "token_expires_in_sec": _calc_expires_in_sec(row.get("token_expire_at"), now_ts),
            "refresh_expires_in_sec": _calc_expires_in_sec(row.get("refresh_expire_at"), now_ts),
            "server_now_ts": int(now_ts),
            "notify_channels": notify_channels,
            "bark_group": str(notify_cfg.get("barkGroup") or BARK_DEFAULT_GROUP),
            "bark_method": str(notify_cfg.get("barkMethod") or BARK_DEFAULT_METHOD),
            "bark_ttl": bark_ttl,
            "bark_icon": str(notify_cfg.get("barkIcon") or ""),
            "legal_accepted_version": legal_ver,
            "legal_reconsent_required": legal_ver != LEGAL_VERSION,
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def get_account_summary(
        self,
        account_id: str,
        *,
        vault_priv_raw: bytes | None = None,
        preloaded_row: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """返回用户脱敏仪表盘摘要（绝不含任何 Token、密钥或 Webhook 明文）。"""
        row = preloaded_row if preloaded_row is not None else self._require_account(account_id)
        return self._build_summary(row, vault_priv_raw=vault_priv_raw)

    def accept_legal(
        self,
        account_id: str,
        legal_version: str,
        *,
        vault_priv_raw: bytes | None = None,
    ) -> dict[str, Any]:
        """老用户重新确认最新版合规与风险声明。"""
        if str(legal_version or "").strip() != LEGAL_VERSION:
            raise ServiceError(
                400,
                "legal_version_mismatch",
                f"请确认最新合规声明版本（{LEGAL_VERSION}）",
            )
        now_iso = self._now_iso()
        with self.db.transaction() as conn:
            cur = conn.execute(
                """
                UPDATE accounts
                SET legal_accepted_version = ?,
                    legal_accepted_at = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (LEGAL_VERSION, now_iso, now_iso, account_id),
            )
            if cur.rowcount == 0:
                raise ServiceError(404, "account_not_found", "账号不存在或已销毁")
            row = self._require_account(account_id, conn=conn)
        return self._build_summary(row, vault_priv_raw=vault_priv_raw)

    def unlock_vault(self, account_id: str, password: str) -> tuple[bytes, dict[str, Any]]:
        """二次验密解锁或初始化当前账号的 X25519 隐私库，迁移旧版快照并返回 (priv_raw, summary)。"""
        row = self._require_account(account_id)
        self._verify_account_password(row, password)

        pub_key = str(row.get("user_vault_pub_key") or "").strip()
        priv_enc = str(row.get("user_vault_priv_enc") or "").strip()
        legacy_snap_json = str(row.get("vehicle_snapshot_json") or "").strip()
        existing_snap_enc = str(row.get("vehicle_snapshot_enc") or "").strip()
        existing_rc_logs_enc = str(row.get("remote_control_logs_enc") or "").strip()
        now_iso = self._now_iso()

        if pub_key and priv_enc:
            try:
                priv_raw = unwrap_user_vault_private_key(
                    priv_enc,
                    password,
                    account_id=account_id,
                )
            except ValueError as exc:
                raise ServiceError(401, "invalid_password", "管理密码错误") from exc
            new_snap_enc, new_rc_logs_enc, migrated = self._migrate_legacy_vault_columns(
                account_id,
                pub_key,
                legacy_snap_json=legacy_snap_json,
                existing_snap_enc=existing_snap_enc,
                existing_rc_logs_enc=existing_rc_logs_enc,
            )
            if migrated:
                with self.db.transaction() as conn:
                    conn.execute(
                        """
                        UPDATE accounts
                        SET vehicle_snapshot_enc = ?,
                            vehicle_snapshot_json = '',
                            remote_control_logs_enc = ?,
                            updated_at = ?
                        WHERE id = ?
                        """,
                        (new_snap_enc, new_rc_logs_enc, now_iso, account_id),
                    )
                    row = self._require_account(account_id, conn=conn)
            else:
                row = self._require_account(account_id)
        else:
            priv_raw, pub_key = generate_user_vault_keypair()
            priv_enc = wrap_user_vault_private_key(
                priv_raw,
                password,
                account_id=account_id,
            )
            new_snap_enc, new_rc_logs_enc, _ = self._migrate_legacy_vault_columns(
                account_id,
                pub_key,
                legacy_snap_json=legacy_snap_json,
                existing_snap_enc=existing_snap_enc,
                existing_rc_logs_enc=existing_rc_logs_enc,
            )
            with self.db.transaction() as conn:
                conn.execute(
                    """
                    UPDATE accounts
                    SET user_vault_pub_key = ?,
                        user_vault_priv_enc = ?,
                        vehicle_snapshot_enc = ?,
                        vehicle_snapshot_json = '',
                        remote_control_logs_enc = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (pub_key, priv_enc, new_snap_enc, new_rc_logs_enc, now_iso, account_id),
                )
                row = self._require_account(account_id, conn=conn)

        return priv_raw, self._build_summary(row, vault_priv_raw=priv_raw)

    def start_remote_control_disclaimer(self, account_id: str) -> dict[str, Any]:
        """开启或续接远程车控 50 秒强制免责条款阅读计时（服务端严格记录 started_at）。"""
        if not self.is_remote_control_admin_enabled():
            raise ServiceError(
                403,
                "remote_control_disabled_by_admin",
                "管理员已在后台关闭全站远程车控功能，当前仅开放只读数据查询",
            )
        now_dt = now_shanghai(self.clock)
        now_ts = int(now_dt.timestamp())
        now_iso = now_dt.isoformat()
        with self.db.transaction() as conn:
            row = self._require_account(account_id, conn=conn)
            already_accepted = (
                str(row.get("remote_control_disclaimer_version") or "").strip()
                == REMOTE_CONTROL_DISCLAIMER_VERSION
            )
            existing_started = row.get("remote_control_disclaimer_started_at")
            if (
                existing_started is not None
                and 0 <= (now_ts - int(existing_started)) <= 1800
            ):
                started_at = int(existing_started)
            else:
                started_at = now_ts
                conn.execute(
                    """
                    UPDATE accounts
                    SET remote_control_disclaimer_started_at = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (started_at, now_iso, account_id),
                )
        elapsed = max(0, now_ts - started_at)
        remaining_sec = (
            0 if already_accepted else max(0, REMOTE_CONTROL_DISCLAIMER_WAIT_SEC - elapsed)
        )
        doc = get_remote_control_disclaimer_document()
        return {
            "version": doc["version"],
            "wait_sec": doc["wait_sec"],
            "started_at": started_at,
            "remaining_sec": remaining_sec,
            "already_accepted": already_accepted,
            "sections": doc["sections"],
        }

    def accept_remote_control_disclaimer(
        self,
        account_id: str,
        version: str,
        accepted: bool,
        *,
        vault_priv_raw: bytes | None = None,
    ) -> dict[str, Any]:
        """服务端严格校验 50 秒阅读时长与声明版本号后，记录用户免责同意并开启个人车控开关。"""
        if not self.is_remote_control_admin_enabled():
            raise ServiceError(
                403,
                "remote_control_disabled_by_admin",
                "管理员已在后台关闭全站远程车控功能，当前不可启用",
            )
        if not accepted:
            raise ServiceError(
                400,
                "disclaimer_not_accepted",
                "请先勾选同意全部远程车控风险与免责条款",
            )
        if str(version or "").strip() != REMOTE_CONTROL_DISCLAIMER_VERSION:
            raise ServiceError(
                400,
                "disclaimer_version_mismatch",
                f"远程车控免责声明版本不匹配，请刷新阅读最新版本（{REMOTE_CONTROL_DISCLAIMER_VERSION}）",
            )

        now_dt = now_shanghai(self.clock)
        now_ts = int(now_dt.timestamp())
        now_iso = now_dt.isoformat()
        with self.db.transaction() as conn:
            row = self._require_account(account_id, conn=conn)
            raw_started = row.get("remote_control_disclaimer_started_at")
            if raw_started is None:
                raise ServiceError(
                    400,
                    "disclaimer_read_time_insufficient",
                    f"请先打开远程车控免责条款并完整阅读至少 {REMOTE_CONTROL_DISCLAIMER_WAIT_SEC} 秒",
                    detail={
                        "remaining_sec": REMOTE_CONTROL_DISCLAIMER_WAIT_SEC,
                        "wait_sec": REMOTE_CONTROL_DISCLAIMER_WAIT_SEC,
                    },
                )
            started_at = int(raw_started)
            elapsed = now_ts - started_at
            if elapsed < 0 or elapsed > 7200:
                raise ServiceError(
                    400,
                    "disclaimer_read_time_insufficient",
                    "免责条款阅读计时已过期，请重新打开阅读并等待 50 秒",
                    detail={
                        "remaining_sec": REMOTE_CONTROL_DISCLAIMER_WAIT_SEC,
                        "wait_sec": REMOTE_CONTROL_DISCLAIMER_WAIT_SEC,
                    },
                )
            if elapsed < REMOTE_CONTROL_DISCLAIMER_WAIT_SEC:
                remaining = REMOTE_CONTROL_DISCLAIMER_WAIT_SEC - elapsed
                raise ServiceError(
                    400,
                    "disclaimer_read_time_insufficient",
                    f"请仔细阅读全部风险条款，还需等待 {remaining} 秒后才可确认同意",
                    detail={
                        "remaining_sec": remaining,
                        "wait_sec": REMOTE_CONTROL_DISCLAIMER_WAIT_SEC,
                    },
                )
            conn.execute(
                """
                UPDATE accounts
                SET remote_control_disclaimer_version = ?,
                    remote_control_disclaimer_accepted_at = ?,
                    remote_control_enabled_by_user = 1,
                    updated_at = ?
                WHERE id = ?
                """,
                (REMOTE_CONTROL_DISCLAIMER_VERSION, now_iso, now_iso, account_id),
            )
            updated = self._require_account(account_id, conn=conn)

        summary = self._build_summary(updated, vault_priv_raw=vault_priv_raw)
        return {
            "ok": True,
            "remote_control": summary["remote_control"],
            "account": summary,
        }

    def update_settings(
        self,
        account_id: str,
        req: AccountSettingsUpdateRequest,
        *,
        vault_priv_raw: bytes | None = None,
    ) -> dict[str, Any]:
        """
        增量更新用户偏好与通知配置：
        - 推送密钥/Webhook 留空或传空串时完整保留原密文；
        - 仅当显式传入 `clear_* = True` 时擦除对应渠道；
        - `paused` 仅允许在 `active <-> paused_by_user` 间切换，严禁绕过 `auth_invalid` / `disabled_by_admin`；
        - 变更调度窗口时按运行模式重算 `assigned_minute_of_day`。
        """
        now_iso = self._now_iso()
        with self.db.transaction() as conn:
            row = self._require_account(account_id, conn=conn)
            cur_status = str(row["status"])

            new_status = cur_status
            if req.paused is not None:
                if cur_status in ("auth_invalid", "lynkco_logged_out", "disabled_by_admin"):
                    raise ServiceError(
                        409,
                        "status_locked",
                        "账号当前处于领克已登出、登录态失效或管理员禁用状态，无法通过暂停开关恢复",
                    )
                new_status = "paused_by_user" if req.paused else "active"

            new_do_share = int(row["do_share"])
            if req.do_share is not None:
                new_do_share = 1 if req.do_share else 0

            new_delay = int(row["energy_delay_sec"])
            if req.energy_delay_sec is not None:
                new_delay = int(req.energy_delay_sec)

            new_auto_coupon = int(row.get("auto_claim_aftersale_coupon") or 0)
            if req.auto_claim_aftersale_coupon is not None:
                new_auto_coupon = 1 if req.auto_claim_aftersale_coupon else 0

            raw_cur_interval = row.get("aftersale_coupon_interval_hours")
            new_coupon_interval = int(raw_cur_interval) if raw_cur_interval is not None else 24
            if req.aftersale_coupon_interval_hours is not None:
                new_coupon_interval = int(req.aftersale_coupon_interval_hours)

            new_auto_vehicle = int(row.get("auto_refresh_vehicle") or 0)
            if req.auto_refresh_vehicle is not None:
                new_auto_vehicle = 1 if req.auto_refresh_vehicle else 0

            raw_veh_interval = row.get("vehicle_refresh_interval_hours")
            new_vehicle_interval = int(raw_veh_interval) if raw_veh_interval is not None else 6
            if req.vehicle_refresh_interval_hours is not None:
                new_vehicle_interval = int(req.vehicle_refresh_interval_hours)

            new_rc_user = int(row.get("remote_control_enabled_by_user") or 0)
            if req.remote_control_enabled_by_user is True:
                if (
                    str(row.get("remote_control_disclaimer_version") or "").strip()
                    != REMOTE_CONTROL_DISCLAIMER_VERSION
                ):
                    raise ServiceError(
                        403,
                        "remote_control_disclaimer_required",
                        "请先完成 50 秒远程车控风险免责声明阅读与同意后，再开启本账号远程车控开关",
                    )
                new_rc_user = 1
            elif req.remote_control_enabled_by_user is False:
                new_rc_user = 0

            cur_window = str(row["schedule_window"])
            new_window = cur_window
            new_minute = int(row["assigned_minute_of_day"])
            if req.schedule_window is not None:
                if req.schedule_window != cur_window or req.schedule_window == "custom":
                    new_window, new_minute = assign_schedule_minute(
                        self.config.run_mode,
                        req.schedule_window,
                        req.custom_hhmm,
                        rng=self._rng,
                    )
            elif req.custom_hhmm is not None:
                if cur_window != "custom":
                    raise ServiceError(
                        400,
                        "invalid_schedule_window",
                        "仅 custom 调度窗口支持直接修改 custom_hhmm",
                    )
                new_window, new_minute = assign_schedule_minute(
                    self.config.run_mode,
                    "custom",
                    req.custom_hhmm,
                    rng=self._rng,
                )

            notify_cfg = self._decrypt_notify_config(
                account_id,
                str(row.get("notify_config_enc") or ""),
            )

            # 按通道执行留空保留 / 显式 clear_* 擦除
            try:
                if req.clear_bark:
                    for bark_field in ("barkKey", "barkGroup", "barkMethod", "barkTtl", "barkIcon"):
                        notify_cfg.pop(bark_field, None)
                else:
                    if isinstance(req.bark_key, str) and req.bark_key.strip():
                        register_secret_value(req.bark_key.strip())
                        notify_cfg["barkKey"] = validate_bark_key(req.bark_key.strip())
                    if isinstance(req.bark_group, str) and req.bark_group.strip():
                        group_clean = req.bark_group.strip()
                        if len(group_clean) > 64:
                            raise ValueError("bark_group 长度不能超过 64")
                        notify_cfg["barkGroup"] = group_clean
                    if isinstance(req.bark_method, str) and req.bark_method.strip():
                        method_clean = req.bark_method.strip().lower()
                        if method_clean not in ("get", "post"):
                            raise ValueError("bark_method 仅支持 get 或 post")
                        notify_cfg["barkMethod"] = method_clean
                    if req.bark_ttl is not None:
                        if not (0 <= int(req.bark_ttl) <= 86400):
                            raise ValueError("bark_ttl 必须在 0 到 86400 之间")
                        notify_cfg["barkTtl"] = int(req.bark_ttl)
                    if isinstance(req.bark_icon, str) and req.bark_icon.strip():
                        notify_cfg["barkIcon"] = validate_bark_icon(req.bark_icon.strip())

                if req.clear_feishu:
                    notify_cfg.pop("feishuWebhook", None)
                elif isinstance(req.feishu_webhook, str) and req.feishu_webhook.strip():
                    val = req.feishu_webhook.strip()
                    register_secret_value(val)
                    notify_cfg["feishuWebhook"] = validate_webhook_url("feishu", val)

                if req.clear_dingtalk:
                    notify_cfg.pop("dingtalkWebhook", None)
                elif isinstance(req.dingtalk_webhook, str) and req.dingtalk_webhook.strip():
                    val = req.dingtalk_webhook.strip()
                    register_secret_value(val)
                    notify_cfg["dingtalkWebhook"] = validate_webhook_url("dingtalk", val)

                if req.clear_wecom:
                    notify_cfg.pop("wecomWebhook", None)
                elif isinstance(req.wecom_webhook, str) and req.wecom_webhook.strip():
                    val = req.wecom_webhook.strip()
                    register_secret_value(val)
                    notify_cfg["wecomWebhook"] = validate_webhook_url("wecom", val)
            except ValueError as exc:
                raise ServiceError(400, "invalid_notify_config", redact_text(str(exc))) from None

            new_notify_enc = self._encrypt_notify_config(account_id, notify_cfg)
            clear_retry_after = req.paused is False

            conn.execute(
                """
                UPDATE accounts
                SET status = ?,
                    do_share = ?,
                    energy_delay_sec = ?,
                    auto_claim_aftersale_coupon = ?,
                    aftersale_coupon_interval_hours = ?,
                    auto_refresh_vehicle = ?,
                    vehicle_refresh_interval_hours = ?,
                    remote_control_enabled_by_user = ?,
                    schedule_window = ?,
                    assigned_minute_of_day = ?,
                    notify_config_enc = ?,
                    retry_after_ts = CASE WHEN ? THEN NULL ELSE retry_after_ts END,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    new_status,
                    new_do_share,
                    new_delay,
                    new_auto_coupon,
                    new_coupon_interval,
                    new_auto_vehicle,
                    new_vehicle_interval,
                    new_rc_user,
                    new_window,
                    new_minute,
                    new_notify_enc,
                    1 if clear_retry_after else 0,
                    now_iso,
                    account_id,
                ),
            )
            updated_row = self._require_account(account_id, conn=conn)
        return self._build_summary(updated_row, vault_priv_raw=vault_priv_raw)

    def change_password_with_vault(
        self,
        account_id: str,
        old_password: str,
        new_password: str,
    ) -> tuple[int, bytes]:
        """
        二次校验旧管理密码后重封装用户 X25519 隐私库私钥并更新密码哈希：
        - 保留既有 X25519 密钥对（旧密文快照与控车记录 100% 持续可读）；
        - 递增 `token_version` 使全部旧会话 Cookie 与旧 `lky_user_vault` Cookie 立即失效。
        """
        try:
            validated_new = validate_password(new_password)
        except ValueError as exc:
            raise ServiceError(400, "invalid_password", str(exc)) from None

        row = self._require_account(account_id)
        self._verify_account_password(row, old_password)
        old_hash = str(row.get("password_hash") or "")
        new_hash = self.crypto.hash_password(validated_new)
        now_iso = self._now_iso()

        pub_key = str(row.get("user_vault_pub_key") or "").strip()
        priv_enc = str(row.get("user_vault_priv_enc") or "").strip()
        legacy_snap_json = str(row.get("vehicle_snapshot_json") or "").strip()
        existing_snap_enc = str(row.get("vehicle_snapshot_enc") or "").strip()
        existing_rc_logs_enc = str(row.get("remote_control_logs_enc") or "").strip()

        if pub_key and priv_enc:
            try:
                priv_raw = unwrap_user_vault_private_key(
                    priv_enc,
                    old_password,
                    account_id=account_id,
                )
            except ValueError as exc:
                raise ServiceError(401, "invalid_password", "管理密码错误") from exc
            new_priv_enc = wrap_user_vault_private_key(
                priv_raw,
                validated_new,
                account_id=account_id,
            )
            new_snap_enc, new_rc_logs_enc, migrated = self._migrate_legacy_vault_columns(
                account_id,
                pub_key,
                legacy_snap_json=legacy_snap_json,
                existing_snap_enc=existing_snap_enc,
                existing_rc_logs_enc=existing_rc_logs_enc,
            )
        else:
            priv_raw, pub_key = generate_user_vault_keypair()
            new_priv_enc = wrap_user_vault_private_key(
                priv_raw,
                validated_new,
                account_id=account_id,
            )
            new_snap_enc, new_rc_logs_enc, _ = self._migrate_legacy_vault_columns(
                account_id,
                pub_key,
                legacy_snap_json=legacy_snap_json,
                existing_snap_enc=existing_snap_enc,
                existing_rc_logs_enc=existing_rc_logs_enc,
            )
            migrated = True

        with self.db.transaction() as conn:
            if migrated:
                cur = conn.execute(
                    """
                    UPDATE accounts
                    SET password_hash = ?,
                        user_vault_pub_key = ?,
                        user_vault_priv_enc = ?,
                        vehicle_snapshot_enc = ?,
                        vehicle_snapshot_json = '',
                        remote_control_logs_enc = ?,
                        token_version = token_version + 1,
                        updated_at = ?
                    WHERE id = ? AND password_hash = ?
                    """,
                    (
                        new_hash,
                        pub_key,
                        new_priv_enc,
                        new_snap_enc,
                        new_rc_logs_enc,
                        now_iso,
                        account_id,
                        old_hash,
                    ),
                )
            else:
                cur = conn.execute(
                    """
                    UPDATE accounts
                    SET password_hash = ?,
                        user_vault_priv_enc = ?,
                        token_version = token_version + 1,
                        updated_at = ?
                    WHERE id = ? AND password_hash = ?
                    """,
                    (new_hash, new_priv_enc, now_iso, account_id, old_hash),
                )
            if cur.rowcount == 0:
                exists = conn.execute("SELECT 1 FROM accounts WHERE id = ?", (account_id,)).fetchone()
                if exists is None:
                    raise ServiceError(404, "account_not_found", "账号不存在或已销毁")
                raise ServiceError(409, "password_changed_concurrently", "密码状态已变更，请重试")
            tv_row = conn.execute(
                "SELECT token_version FROM accounts WHERE id = ?",
                (account_id,),
            ).fetchone()
            return int(tv_row["token_version"]), priv_raw

    def change_password(self, account_id: str, old_password: str, new_password: str) -> int:
        """二次校验旧管理密码后更新密码哈希并重封装隐私库私钥，返回递增后的 `token_version`。"""
        new_tv, _ = self.change_password_with_vault(account_id, old_password, new_password)
        return new_tv

    def rebind_migration_json(
        self,
        account_id: str,
        raw_json: str,
        *,
        session: Any = None,
        vault_priv_raw: bytes | None = None,
    ) -> dict[str, Any]:
        """重新绑定迁移 JSON：强制校验与当前账号同一 `lynkco_user_id_hash`，更新凭据并恢复活跃状态。"""
        row = self._require_account(account_id)
        parsed = parse_migration_json(raw_json)
        secrets = self.secrets_svc.get_secrets()
        if not secrets:
            raise ServiceError(
                503,
                "system_secrets_not_configured",
                "服务端尚未初始化领克应用签名密钥，请联系管理员配置",
            )

        refreshed, lynkco_uid = verify_migration_credentials_online(
            parsed["refreshToken"],
            parsed["deviceId"],
            secrets=secrets,
            session=session,
        )
        uid_hash = self.crypto.blind_index("uid", lynkco_uid)
        now_iso = self._now_iso()

        with self.db.transaction() as conn:
            cur_row = self._require_account(account_id, conn=conn)
            if not hmac.compare_digest(str(cur_row["lynkco_user_id_hash"]), uid_hash):
                raise ServiceError(
                    409,
                    "lynkco_account_mismatch",
                    "新凭据对应的领克账号与当前登录账号不一致，禁止跨号覆盖",
                )

            new_status = (
                "disabled_by_admin"
                if str(cur_row["status"]) == "disabled_by_admin"
                else "active"
            )
            token_enc, rt_enc, dev_enc = encrypt_account_credentials(
                self.crypto,
                account_id,
                token=str(refreshed["token"]),
                refresh_token=str(refreshed.get("refreshToken") or parsed["refreshToken"]),
                device_id=parsed["deviceId"],
            )
            conn.execute(
                """
                UPDATE accounts
                SET token_enc = ?,
                    refresh_token_enc = ?,
                    device_id_enc = ?,
                    token_expire_at = ?,
                    refresh_expire_at = ?,
                    status = ?,
                    auth_invalid_reason = '',
                    auth_invalid_notified = 0,
                    retry_after_ts = NULL,
                    retry_date = NULL,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    token_enc,
                    rt_enc,
                    dev_enc,
                    refreshed.get("expireAt"),
                    refreshed.get("refreshExpireAt"),
                    new_status,
                    now_iso,
                    account_id,
                ),
            )
            updated = self._require_account(account_id, conn=conn)
        return self._build_summary(updated, vault_priv_raw=vault_priv_raw)

    def logout_lynkco(
        self,
        account_id: str,
        *,
        vault_priv_raw: bytes | None = None,
    ) -> dict[str, Any]:
        """
        手动登出领克 App 托管凭据（保留轻云签平台账号、密码、通知配置、X25519 密钥对、计划与历史日志）：
        - 擦除云端加密保存的 token / refreshToken / deviceId、车辆快照与控车记录密文；
        - 状态置为 `lynkco_logged_out`（管理员已禁用账号维持 `disabled_by_admin`），后台定时自动跳过，
          用户可放心在手机官方领克 App 登录而不被顶号，需恢复托管时再于平台重新登录领克 App。
        """
        now_iso = self._now_iso()
        with self.db.transaction() as conn:
            cur_row = self._require_account(account_id, conn=conn)
            new_status = (
                "disabled_by_admin"
                if str(cur_row["status"]) == "disabled_by_admin"
                else "lynkco_logged_out"
            )
            conn.execute(
                """
                UPDATE accounts
                SET token_enc = '',
                    refresh_token_enc = '',
                    device_id_enc = '',
                    token_expire_at = NULL,
                    refresh_expire_at = NULL,
                    vehicle_jwt_enc = '',
                    vehicle_jwt_expire_at = NULL,
                    vehicle_snapshot_enc = '',
                    vehicle_snapshot_json = '',
                    remote_control_logs_enc = '',
                    departure_plan_json = '',
                    last_vehicle_check_at = NULL,
                    last_vehicle_check_status = NULL,
                    status = ?,
                    auth_invalid_reason = '',
                    auth_invalid_notified = 0,
                    retry_after_ts = NULL,
                    retry_date = NULL,
                    updated_at = ?
                WHERE id = ?
                """,
                (new_status, now_iso, account_id),
            )
            updated = self._require_account(account_id, conn=conn)
        return self._build_summary(updated, vault_priv_raw=vault_priv_raw)

    def export_migration_json(self, account_id: str, password: str) -> dict[str, Any]:
        """二次验密后导出用户自有迁移 JSON，严格不含服务端 `system_secrets`。"""
        row = self._require_account(account_id)
        self._verify_account_password(row, password)

        refresh_token = self.crypto.decrypt_field(
            str(row.get("refresh_token_enc") or ""),
            table="accounts",
            record_id=account_id,
            column="refresh_token_enc",
        )
        device_id = self.crypto.decrypt_field(
            str(row.get("device_id_enc") or ""),
            table="accounts",
            record_id=account_id,
            column="device_id_enc",
        )
        if not refresh_token or not device_id:
            raise ServiceError(
                409,
                "lynkco_logged_out",
                "当前已登出领克 App，暂无可导出的领克凭据，请先重新登录领克 App",
            )
        register_secret_value(refresh_token)

        notify_cfg = self._decrypt_notify_config(
            account_id,
            str(row.get("notify_config_enc") or ""),
        )

        exported: dict[str, Any] = {
            "refreshToken": refresh_token,
            "deviceId": device_id,
            "doShare": bool(row["do_share"]),
            "energyDelaySec": int(row["energy_delay_sec"]),
        }
        for key in (
            "barkKey",
            "barkGroup",
            "barkMethod",
            "barkTtl",
            "barkIcon",
            "feishuWebhook",
            "dingtalkWebhook",
            "wecomWebhook",
        ):
            if key in notify_cfg and notify_cfg[key] not in (None, ""):
                exported[key] = notify_cfg[key]
        return exported

    def destroy_account(self, account_id: str, password: str) -> None:
        """二次验密后在同一事务中覆写密文、清空日志并物理销毁账号。"""
        row = self._require_account(account_id)
        self._verify_account_password(row, password)
        if not self.db.hard_delete_account(account_id):
            raise ServiceError(404, "account_not_found", "账号不存在或已销毁")

    def list_logs(self, account_id: str, limit: int = 30) -> list[dict[str, Any]]:
        """返回该账号最近 N 条脱敏运行历史（含脱敏步骤日志详情）。"""
        self._require_account(account_id)
        safe_limit = max(1, min(100, int(limit)))
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT id, biz_date, trigger_source, status, sign_ok, share_ok,
                       point_before, point_after, continue_days, summary, detail_json, created_at
                FROM run_logs
                WHERE account_id = ?
                ORDER BY id DESC
                LIMIT ?
                """,
                (account_id, safe_limit),
            ).fetchall()

        items: list[dict[str, Any]] = []
        for r in rows:
            detail_obj: dict[str, Any] | None = None
            raw_detail = str(r["detail_json"] or "").strip()
            if raw_detail:
                try:
                    parsed = json.loads(raw_detail)
                    if isinstance(parsed, dict):
                        detail_obj = parsed
                except json.JSONDecodeError:
                    detail_obj = None
            items.append(
                {
                    "id": int(r["id"]),
                    "biz_date": str(r["biz_date"]),
                    "trigger_source": str(r["trigger_source"]),
                    "status": str(r["status"]),
                    "sign_ok": bool(r["sign_ok"]),
                    "share_ok": bool(r["share_ok"]),
                    "point_before": r["point_before"],
                    "point_after": r["point_after"],
                    "continue_days": r["continue_days"],
                    "summary": redact_text(str(r["summary"] or "")),
                    "detail": detail_obj,
                    "created_at": str(r["created_at"]),
                }
            )
        return items

    def redeem_renewal_code(
        self,
        account_id: str,
        raw_code: str,
        *,
        vault_priv_raw: bytes | None = None,
    ) -> dict[str, Any]:
        """已登录用户兑换 20 位加密注册码续费延期（在未到期时间上顺延天数，完整 Ed25519 公钥验签）。"""
        cleaned = normalize_invite_code(raw_code)
        if not cleaned:
            raise ServiceError(400, "invite_required", "请输入有效的 20 位注册码")

        now_dt = now_shanghai(self.clock)
        now_iso = now_dt.isoformat()
        with self.db.transaction() as conn:
            acct = self._require_account(account_id, conn=conn)
            inv = conn.execute(
                """
                SELECT id, code, max_uses, used_count, expires_at, enabled,
                       plan_type, duration_days, signature_b64, key_id, is_encrypted
                FROM invite_codes
                WHERE code = ?
                """,
                (cleaned,),
            ).fetchone()
            if inv is None:
                raise ServiceError(403, "invalid_invite_code", "注册码不存在或无效")
            if int(inv["is_encrypted"] or 0) == 1:
                try:
                    self.invite_crypto.verify_stored_code(
                        str(inv["code"]),
                        signature_b64=str(inv["signature_b64"] or ""),
                        key_id=str(inv["key_id"] or ""),
                        expected_plan_type=str(inv["plan_type"] or "custom"),
                        expected_duration_days=int(inv["duration_days"] or 0),
                        now_dt=now_dt,
                    )
                except ValueError as exc:
                    raise ServiceError(
                        403,
                        "invalid_invite_signature",
                        f"注册码加密验签失败：{exc}",
                    ) from None
            if int(inv["enabled"]) != 1:
                raise ServiceError(403, "invite_disabled", "该注册码已停用")
            exp_dt = _parse_iso_cst(inv["expires_at"])
            if exp_dt is not None and exp_dt <= now_dt:
                raise ServiceError(403, "invite_expired", "该注册码已超过兑换有效期")
            if int(inv["used_count"]) >= int(inv["max_uses"]):
                raise ServiceError(409, "invite_exhausted", "该注册码使用次数已耗尽")

            cur = conn.execute(
                """
                UPDATE invite_codes
                SET used_count = used_count + 1
                WHERE id = ? AND enabled = 1 AND used_count < max_uses
                """,
                (int(inv["id"]),),
            )
            if cur.rowcount != 1:
                raise ServiceError(409, "invite_exhausted", "该注册码使用次数已耗尽")

            inv_plan = str(inv["plan_type"] or "custom")
            inv_days = int(inv["duration_days"] or 0)
            if inv_days <= 0 or inv_plan == "lifetime":
                new_plan = "lifetime"
                new_exp_iso: str | None = None
            else:
                new_plan = inv_plan
                cur_exp = _parse_iso_cst(acct.get("subscription_expires_at"))
                base_dt = cur_exp if (cur_exp is not None and cur_exp > now_dt) else now_dt
                new_exp_iso = (base_dt + timedelta(days=inv_days)).isoformat()

            conn.execute(
                """
                UPDATE accounts
                SET plan_type = ?,
                    subscription_expires_at = ?,
                    invite_code_id = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (new_plan, new_exp_iso, int(inv["id"]), now_iso, account_id),
            )
            updated = self._require_account(account_id, conn=conn)

        return {
            "account": self._build_summary(updated, vault_priv_raw=vault_priv_raw),
            "redeemed": {
                "code": format_invite_code(cleaned),
                "plan_type": new_plan,
                "plan_label": PLAN_LABELS.get(new_plan, new_plan),
                "added_days": inv_days,
                "new_expires_at": new_exp_iso,
            },
        }

    def test_notify(self, account_id: str, *, session: Any = None) -> dict[str, Any]:
        """向用户当前已配置渠道发送脱敏测试推送，返回脱敏后的逐渠道状态。"""
        row = self._require_account(account_id)
        notify_cfg = self._decrypt_notify_config(
            account_id,
            str(row.get("notify_config_enc") or ""),
        )
        extra_secrets = tuple(
            str(notify_cfg.get(k) or "").strip()
            for k in _NOTIFY_SECRET_KEYS
            if str(notify_cfg.get(k) or "").strip()
        )
        raw_results = send_notifications_for_account(
            "轻云签 · 测试推送",
            f"- 账号：{row['display_label']}\n- 这是一条测试通知，说明当前推送渠道配置正常。",
            notify_cfg,
            bark_base_url=self.config.self_hosted_bark_base_url or None,
            session=session,
        )

        channels: dict[str, dict[str, Any]] = {}
        for channel in _NOTIFY_CHANNELS:
            ch_res = raw_results.get(channel) or {"skipped": True}
            skipped = bool(ch_res.get("skipped"))
            entry: dict[str, Any] = {
                "ok": not skipped,
                "skipped": skipped,
            }
            if "error" in ch_res and ch_res["error"]:
                entry["error"] = redact_text(str(ch_res["error"]), extra_secrets=extra_secrets)
            channels[channel] = entry

        return {
            "any_sent": any(item["ok"] for item in channels.values()),
            "channels": channels,
        }

    def clear_today_lock(self, account_id: str) -> None:
        """清除当日完成幂等锁与重试冷却时间戳。"""
        now_iso = self._now_iso()
        with self.db.transaction() as conn:
            cur = conn.execute(
                """
                UPDATE accounts
                SET last_success_date = NULL,
                    retry_after_ts = NULL,
                    retry_date = NULL,
                    updated_at = ?
                WHERE id = ?
                """,
                (now_iso, account_id),
            )
            if cur.rowcount == 0:
                raise ServiceError(404, "account_not_found", "账号不存在或已销毁")
