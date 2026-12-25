# -*- coding: utf-8 -*-
"""
认证与托管准入核心服务：
- 邀请码核验与 `BEGIN IMMEDIATE` 独占事务原子扣减；
- 极验 v4 初始化（强制校验证书白名单域名、5 分钟 TTL、上限 500 条、无明文手机号驻留）；
- 短信发送冷却与 24h 频控；
- 短信注册 / 找回 / 账号安全接管（`lynkco_user_id_hash` 唯一去重、身份切换强制清空 `notify_config_enc` + 递增 `token_version`）；
- 迁移 JSON 导入（16 KB 上限、强制 `refreshToken + deviceId`、在线续期 + `get_user_info` 去重）；
- 账号密码登录（手机号/用户名双盲索引 + 连续 5 次输错锁定 15 分钟）。
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
import hmac
import json
import random
import re
import secrets as std_secrets
import sqlite3
import threading
from typing import Any, Callable
import uuid

from loguru import logger

from server.config import SHANGHAI_TZ, ServerConfig, now_shanghai
from server.crypto import (
    USER_VAULT_DATA_PREFIX,
    CryptoBox,
    generate_user_vault_keypair,
    seal_user_vault_data,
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
from server.legal import LEGAL_VERSION
from server.models import (
    GeetestInitRequest,
    ImportJsonRequest,
    LoginRequest,
    LynkcoGeetestInitRequest,
    LynkcoSmsCompleteRequest,
    SmsCompleteRequest,
    SmsSendRequest,
    validate_geetest_api_server,
)
from server.rate_limit import SlidingWindowLimiter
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
from src.lynkco import login as lynkco_login
from src.lynkco.common import mask_mobile, redact_text, register_secret_value

_GEETEST_TTL_SEC = 300.0
_GEETEST_MAX_SESSIONS = 500
_GEETEST_DEFAULT_API_SERVER = "https://captcha4.geely.com"
_GEETEST_SCENE = "mobileLoginSendsms"

_MOBILE_RE = re.compile(r"^1[3-9]\d{9}$")
_USERNAME_RE = re.compile(r"^[A-Za-z0-9_-]{4,32}$")
_QUERY_AUTH_SECRET_RE = re.compile(
    r"""(["']?(?:mobile|verificationCode|verification_code)["']?\s*[:=]\s*["']?)([^&"',\s{}\[\]]+)""",
    re.IGNORECASE,
)
# 恒定时间密码校验哑哈希（16B 零盐 + 32B 零摘要），避免不存在账号的耗时差异枚举
_DUMMY_SCRYPT_HASH = (
    "scrypt$n=16384$r=8$p=1$"
    "AAAAAAAAAAAAAAAAAAAAAA$"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)


@dataclass
class _GeetestSession:
    session_id: str
    mode: str
    mobile_hash: str
    device_id: str
    invite_code: str
    legal_version: str
    expires_at: float
    account_id: str = ""
    attempts: int = 0
    in_flight: bool = False
    sms_sent: bool = False
    sms_in_flight: bool = False


def _scrub_auth_error_text(
    text: str,
    *,
    mobile: str = "",
    verification_code: str = "",
) -> str:
    """对上游认证异常及响应文案进行全量脱敏（含 URL Query 中的手机号与任意长度短信验证码）。"""
    extras = tuple(v for v in (mobile, verification_code) if v)
    scrubbed = redact_text(str(text or ""), extra_secrets=extras)
    scrubbed = _QUERY_AUTH_SECRET_RE.sub(r"\1***", scrubbed)
    if mobile:
        scrubbed = scrubbed.replace(mobile, "***")
    return scrubbed


def _is_invite_expired(expires_at: Any, now_dt: datetime) -> bool:
    if expires_at is None:
        return False
    raw = str(expires_at).strip()
    if not raw:
        return False
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return False
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=SHANGHAI_TZ)
    return dt <= now_dt


class AuthService:
    """认证、注册、迁移 JSON 导入与防劫持接管服务。"""

    def __init__(
        self,
        config: ServerConfig,
        db: Database,
        crypto: CryptoBox,
        secrets_svc: AppSecretsService,
        limiter: SlidingWindowLimiter,
        *,
        invite_crypto: InviteCryptoManager | None = None,
        clock: Callable[[], datetime | float | int] | None = None,
        rng: random.Random | None = None,
    ) -> None:
        self.config = config
        self.db = db
        self.crypto = crypto
        self.secrets_svc = secrets_svc
        self.limiter = limiter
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
        self._sessions_lock = threading.Lock()
        self._geetest_sessions: dict[str, _GeetestSession] = {}

    def _now_dt(self) -> datetime:
        return now_shanghai(self.clock)

    def _now_ts(self) -> float:
        return self._now_dt().timestamp()

    def _prune_geetest_sessions_locked(self, now_ts: float) -> None:
        expired = [sid for sid, sess in self._geetest_sessions.items() if sess.expires_at <= now_ts]
        for sid in expired:
            del self._geetest_sessions[sid]

    def _enforce_rate_limit(self, bucket: str, limit: int, window_sec: int, *, message: str) -> None:
        allowed, retry_after = self.limiter.check_and_hit(
            bucket,
            limit,
            window_sec,
            now_ts=self._now_ts(),
        )
        if not allowed:
            raise ServiceError(
                429,
                "rate_limited",
                message,
                detail={"retry_after": retry_after},
            )

    @staticmethod
    def _validate_legal(legal_accepted: bool, legal_version: str) -> None:
        if not legal_accepted:
            raise ServiceError(400, "legal_not_accepted", "请先阅读并勾选同意全部合规与风险声明")
        if str(legal_version or "").strip() != LEGAL_VERSION:
            raise ServiceError(
                400,
                "legal_version_mismatch",
                f"合规声明版本已更新，请刷新确认最新版本（{LEGAL_VERSION}）",
            )

    def is_invite_required(self, *, conn: sqlite3.Connection | None = None) -> bool:
        """`public` 模式强制要求邀请码；`self_hosted` 读取系统设置或回退配置默认值。"""
        if self.config.run_mode == "public":
            return True
        raw = self.db.get_setting("require_invite_code", "", conn=conn)
        if not raw:
            return bool(self.config.require_invite_code)
        return raw.strip().lower() in ("1", "true", "yes", "on")

    def get_max_accounts(self, *, conn: sqlite3.Connection | None = None) -> int:
        """读取 `system_settings.max_accounts`，未配置或非法时回退 `config.max_accounts`。"""
        raw = self.db.get_setting("max_accounts", "", conn=conn)
        if raw:
            try:
                parsed = int(raw.strip())
                if parsed >= 1:
                    return parsed
            except ValueError:
                pass
        return int(self.config.max_accounts)

    def assign_window_minute(self, window: str, custom_hhmm: str | None = None) -> int:
        """校验调度窗口并分配北京时间一天中的分钟偏移。"""
        _, minute = assign_schedule_minute(
            self.config.run_mode,
            window,
            custom_hhmm,
            rng=self._rng,
        )
        return minute

    def _validate_invite_row(
        self,
        conn: sqlite3.Connection,
        code: str,
        now_dt: datetime,
    ) -> sqlite3.Row:
        cleaned = normalize_invite_code(code)
        if not cleaned:
            raise ServiceError(403, "invite_required", "当前站点需凭有效注册码注册")
        row = conn.execute(
            """
            SELECT id, code, note, max_uses, used_count, expires_at, enabled,
                   plan_type, duration_days, issued_at, signature_b64, key_id, is_encrypted
            FROM invite_codes
            WHERE code = ?
            """,
            (cleaned,),
        ).fetchone()
        if row is None:
            raise ServiceError(403, "invalid_invite_code", "注册码不存在或无效")
        if int(row["is_encrypted"] or 0) == 1:
            try:
                self.invite_crypto.verify_stored_code(
                    str(row["code"]),
                    signature_b64=str(row["signature_b64"] or ""),
                    key_id=str(row["key_id"] or ""),
                    expected_plan_type=str(row["plan_type"] or "custom"),
                    expected_duration_days=int(row["duration_days"] or 0),
                    now_dt=now_dt,
                )
            except ValueError as exc:
                raise ServiceError(
                    403,
                    "invalid_invite_signature",
                    f"注册码加密验签失败：{exc}",
                ) from None
        if int(row["enabled"]) != 1:
            raise ServiceError(403, "invite_disabled", "该注册码已停用")
        if _is_invite_expired(row["expires_at"], now_dt):
            raise ServiceError(403, "invite_expired", "该注册码已过期")
        if int(row["used_count"]) >= int(row["max_uses"]):
            raise ServiceError(409, "invite_exhausted", "该注册码使用次数已耗尽")
        return row

    def _claim_invite_details_tx(
        self,
        conn: sqlite3.Connection,
        code: str,
        now_dt: datetime,
    ) -> tuple[int, str, int]:
        row = self._validate_invite_row(conn, code, now_dt)
        cur = conn.execute(
            """
            UPDATE invite_codes
            SET used_count = used_count + 1
            WHERE id = ? AND enabled = 1 AND used_count < max_uses
            """,
            (int(row["id"]),),
        )
        if cur.rowcount != 1:
            raise ServiceError(409, "invite_exhausted", "该注册码使用次数已耗尽")
        return (
            int(row["id"]),
            str(row["plan_type"] or "custom"),
            int(row["duration_days"] or 0),
        )

    def _claim_invite_code_tx(
        self,
        conn: sqlite3.Connection,
        code: str,
        now_dt: datetime,
    ) -> int:
        invite_id, _, _ = self._claim_invite_details_tx(conn, code, now_dt)
        return invite_id

    @staticmethod
    def _compute_subscription_fields(
        plan_type: str | None,
        duration_days: int,
        now_dt: datetime,
    ) -> tuple[str, str | None]:
        if not plan_type or duration_days <= 0:
            resolved_plan = plan_type if plan_type in PLAN_LABELS else "lifetime"
            return resolved_plan, None
        expires_iso = (now_dt + timedelta(days=int(duration_days))).isoformat()
        return plan_type, expires_iso

    def _preflight_quota_and_invite(self, invite_code: str) -> None:
        now_dt = self._now_dt()
        cleaned_invite = str(invite_code or "").strip()
        invite_required = self.is_invite_required()
        with self.db.connect() as conn:
            if invite_required or cleaned_invite:
                self._validate_invite_row(conn, cleaned_invite, now_dt)
            max_accounts = self.get_max_accounts(conn=conn)
            current_count = int(conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0])
            if current_count >= max_accounts:
                raise ServiceError(409, "quota_exceeded", "当前托管名额已满，请联系管理员或稍后再试")

    def _migrate_legacy_vault_columns(
        self,
        account_id: str,
        pub_key: str,
        *,
        legacy_snap_json: str,
        existing_snap_enc: str,
        existing_rc_logs_enc: str,
    ) -> tuple[str, str, bool]:
        """将旧版明文或服务端密文（v1:）车辆快照与控车日志无损迁移至用户 X25519 密文（uv1:）。"""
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
            if plain_snap:
                new_snap_enc = seal_user_vault_data(
                    pub_key,
                    plain_snap,
                    account_id=account_id,
                    column="vehicle_snapshot_enc",
                )
            else:
                new_snap_enc = ""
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
            if plain_logs:
                new_rc_logs_enc = seal_user_vault_data(
                    pub_key,
                    plain_logs,
                    account_id=account_id,
                    column="remote_control_logs_enc",
                )
            else:
                new_rc_logs_enc = ""
            changed = True
        else:
            new_rc_logs_enc = ""

        return new_snap_enc, new_rc_logs_enc, changed

    def _require_system_secrets(self) -> dict[str, str]:
        secrets = self.secrets_svc.get_secrets()
        if not secrets:
            raise ServiceError(
                503,
                "system_secrets_not_configured",
                "服务端尚未初始化领克应用签名密钥，请联系管理员在后台完成配置",
            )
        return secrets

    def check_invite(self, code: str, client_ip: str) -> dict[str, Any]:
        """带 IP 限流的 20 位加密注册码 / 邀请码预检与 Ed25519 公钥验签。"""
        self._enforce_rate_limit(
            f"invite_check:ip:{client_ip}",
            limit=30,
            window_sec=3600,
            message="注册码校验过于频繁，请稍后再试",
        )
        cleaned = normalize_invite_code(code)
        if not cleaned:
            return {
                "valid": False,
                "remaining": 0,
                "note": "",
                "expires_at": None,
                "plan_type": "",
                "plan_label": "",
                "duration_days": 0,
                "issued_at": "",
                "formatted_code": "",
                "is_encrypted": False,
                "crypto_verified": False,
                "reason": "请输入注册码",
            }

        now_dt = self._now_dt()
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT code, note, max_uses, used_count, expires_at, enabled,
                       plan_type, duration_days, issued_at, signature_b64, key_id, is_encrypted
                FROM invite_codes
                WHERE code = ?
                """,
                (cleaned,),
            ).fetchone()

        if row is None:
            return {
                "valid": False,
                "remaining": 0,
                "note": "",
                "expires_at": None,
                "plan_type": "",
                "plan_label": "",
                "duration_days": 0,
                "issued_at": "",
                "formatted_code": format_invite_code(cleaned),
                "is_encrypted": False,
                "crypto_verified": False,
                "reason": "注册码不存在或无效",
            }

        is_encrypted = int(row["is_encrypted"] or 0) == 1
        plan_type = str(row["plan_type"] or "custom")
        duration_days = int(row["duration_days"] or 0)
        issued_at = str(row["issued_at"] or "")
        crypto_verified = not is_encrypted
        reason = ""

        if is_encrypted:
            try:
                decoded = self.invite_crypto.verify_stored_code(
                    str(row["code"]),
                    signature_b64=str(row["signature_b64"] or ""),
                    key_id=str(row["key_id"] or ""),
                    expected_plan_type=plan_type,
                    expected_duration_days=duration_days,
                    now_dt=now_dt,
                )
                crypto_verified = True
                issued_at = decoded.issued_at.isoformat()
            except ValueError as exc:
                crypto_verified = False
                reason = f"公私钥加密验签未通过：{exc}"

        remaining = max(0, int(row["max_uses"]) - int(row["used_count"]))
        enabled = int(row["enabled"]) == 1
        expired = _is_invite_expired(row["expires_at"], now_dt)
        if not reason:
            if not enabled:
                reason = "该注册码已停用"
            elif expired:
                reason = "该注册码已超过兑换有效期"
            elif remaining <= 0:
                reason = "该注册码可用次数已耗尽"

        valid = crypto_verified and enabled and not expired and remaining > 0
        return {
            "valid": valid,
            "remaining": remaining if valid else 0,
            "note": str(row["note"] or ""),
            "expires_at": row["expires_at"],
            "plan_type": plan_type,
            "plan_label": PLAN_LABELS.get(plan_type, plan_type),
            "duration_days": duration_days,
            "issued_at": issued_at,
            "formatted_code": format_invite_code(str(row["code"])),
            "is_encrypted": is_encrypted,
            "crypto_verified": crypto_verified,
            "reason": "" if valid else (reason or "注册码无效"),
        }

    def init_geetest(
        self,
        req: GeetestInitRequest,
        client_ip: str,
        *,
        session: Any = None,
    ) -> dict[str, Any]:
        """初始化极验 v4 验证会话，强制校验合规、准入名额、上游 `apiServer` 与内存会话上限。"""
        self._enforce_rate_limit(
            f"geetest_init:ip:{client_ip}",
            limit=15,
            window_sec=3600,
            message="滑块验证初始化过于频繁，请稍后再试",
        )
        mobile_hash = self.crypto.blind_index("mobile", req.mobile)
        self._enforce_rate_limit(
            f"geetest_init:mobile:{mobile_hash}",
            limit=15,
            window_sec=3600,
            message="当前手机号验证请求过于频繁，请稍后再试",
        )

        self._validate_legal(req.legal_accepted, req.legal_version)

        if req.mode == "register":
            self._preflight_quota_and_invite(req.invite_code)
            with self.db.connect() as conn:
                dup = conn.execute(
                    "SELECT id FROM accounts WHERE login_id_hash = ?",
                    (mobile_hash,),
                ).fetchone()
            if dup is not None:
                raise ServiceError(
                    409,
                    "mobile_already_registered",
                    "该手机号已注册托管，请直接密码登录或使用短信找回密码",
                )

        secrets = self._require_system_secrets()
        now_ts = self._now_ts()
        with self._sessions_lock:
            self._prune_geetest_sessions_locked(now_ts)
            if len(self._geetest_sessions) >= _GEETEST_MAX_SESSIONS:
                raise ServiceError(503, "geetest_busy", "当前滑块验证队列繁忙，请稍后重试")

        device_id = std_secrets.token_hex(8)
        try:
            sec_resp = lynkco_login.get_security_config(
                device_id,
                session=session,
                secrets=secrets,
            )
        except Exception as exc:
            logger.warning("获取领克极验配置失败: {}", redact_text(str(exc)))
            raise ServiceError(502, "upstream_geetest_error", "获取极验安全配置失败，请稍后重试") from None

        data = sec_resp.get("data") if isinstance(sec_resp, dict) else None
        if not isinstance(data, dict):
            raise ServiceError(502, "upstream_geetest_error", "领克网关未返回有效的极验配置")

        captcha_id = str(data.get("captchaId") or "").strip()
        if not captcha_id:
            raise ServiceError(502, "upstream_geetest_error", "领克网关返回缺少 captchaId")

        raw_api_server = data.get("apiServer")
        if raw_api_server is None or raw_api_server == "":
            candidate_api_server = _GEETEST_DEFAULT_API_SERVER
        else:
            candidate_api_server = str(raw_api_server)

        try:
            validated_api_server = validate_geetest_api_server(candidate_api_server)
        except ValueError as exc:
            logger.warning("领克网关返回不受信任的 apiServer 已被拦截: {}", redact_text(str(exc)))
            raise ServiceError(
                502,
                "untrusted_geetest_server",
                "极验服务域名未通过安全白名单校验，已拦截",
            ) from None

        gs_id = std_secrets.token_urlsafe(24)
        now_store_ts = self._now_ts()
        with self._sessions_lock:
            self._prune_geetest_sessions_locked(now_store_ts)
            if len(self._geetest_sessions) >= _GEETEST_MAX_SESSIONS:
                raise ServiceError(503, "geetest_busy", "当前滑块验证队列繁忙，请稍后重试")
            self._geetest_sessions[gs_id] = _GeetestSession(
                session_id=gs_id,
                mode=req.mode,
                mobile_hash=mobile_hash,
                device_id=device_id,
                invite_code=req.invite_code.strip(),
                legal_version=req.legal_version.strip(),
                expires_at=now_store_ts + _GEETEST_TTL_SEC,
            )

        return {
            "geetest_session_id": gs_id,
            "captchaId": captcha_id,
            "apiServer": validated_api_server,
            "scene": _GEETEST_SCENE,
        }

    def init_geetest_for_account(
        self,
        account_id: str,
        req: LynkcoGeetestInitRequest,
        client_ip: str,
        *,
        session: Any = None,
    ) -> dict[str, Any]:
        """已登录平台用户发起领克 App 滑块验证（无需邀请码，不改平台密码，绑定当前 account_id）。"""
        self._enforce_rate_limit(
            f"geetest_init:ip:{client_ip}",
            limit=15,
            window_sec=3600,
            message="滑块验证初始化过于频繁，请稍后再试",
        )
        mobile_hash = self.crypto.blind_index("mobile", req.mobile)
        self._enforce_rate_limit(
            f"geetest_init:mobile:{mobile_hash}",
            limit=15,
            window_sec=3600,
            message="当前手机号验证请求过于频繁，请稍后再试",
        )

        with self.db.connect() as conn:
            acct = conn.execute(
                "SELECT id, legal_accepted_version FROM accounts WHERE id = ?",
                (account_id,),
            ).fetchone()
        if acct is None:
            raise ServiceError(404, "account_not_found", "账号不存在或已销毁")

        secrets = self._require_system_secrets()
        now_ts = self._now_ts()
        with self._sessions_lock:
            self._prune_geetest_sessions_locked(now_ts)
            if len(self._geetest_sessions) >= _GEETEST_MAX_SESSIONS:
                raise ServiceError(503, "geetest_busy", "当前滑块验证队列繁忙，请稍后重试")

        device_id = std_secrets.token_hex(8)
        try:
            sec_resp = lynkco_login.get_security_config(
                device_id,
                session=session,
                secrets=secrets,
            )
        except Exception as exc:
            logger.warning("获取领克极验配置失败: {}", redact_text(str(exc)))
            raise ServiceError(502, "upstream_geetest_error", "获取极验安全配置失败，请稍后重试") from None

        data = sec_resp.get("data") if isinstance(sec_resp, dict) else None
        if not isinstance(data, dict):
            raise ServiceError(502, "upstream_geetest_error", "领克网关未返回有效的极验配置")

        captcha_id = str(data.get("captchaId") or "").strip()
        if not captcha_id:
            raise ServiceError(502, "upstream_geetest_error", "领克网关返回缺少 captchaId")

        raw_api_server = data.get("apiServer")
        candidate_api_server = (
            _GEETEST_DEFAULT_API_SERVER
            if raw_api_server is None or raw_api_server == ""
            else str(raw_api_server)
        )
        try:
            validated_api_server = validate_geetest_api_server(candidate_api_server)
        except ValueError as exc:
            logger.warning("领克网关返回不受信任的 apiServer 已被拦截: {}", redact_text(str(exc)))
            raise ServiceError(
                502,
                "untrusted_geetest_server",
                "极验服务域名未通过安全白名单校验，已拦截",
            ) from None

        gs_id = std_secrets.token_urlsafe(24)
        now_store_ts = self._now_ts()
        with self._sessions_lock:
            self._prune_geetest_sessions_locked(now_store_ts)
            if len(self._geetest_sessions) >= _GEETEST_MAX_SESSIONS:
                raise ServiceError(503, "geetest_busy", "当前滑块验证队列繁忙，请稍后重试")
            self._geetest_sessions[gs_id] = _GeetestSession(
                session_id=gs_id,
                mode="relogin",
                mobile_hash=mobile_hash,
                device_id=device_id,
                invite_code="",
                legal_version=str(acct["legal_accepted_version"] or LEGAL_VERSION),
                expires_at=now_store_ts + _GEETEST_TTL_SEC,
                account_id=str(account_id),
            )

        return {
            "geetest_session_id": gs_id,
            "captchaId": captcha_id,
            "apiServer": validated_api_server,
            "scene": _GEETEST_SCENE,
        }

    def _send_sms_internal(
        self,
        req: SmsSendRequest,
        client_ip: str,
        *,
        expected_account_id: str = "",
        session: Any = None,
    ) -> dict[str, Any]:
        """校验极验滑块并向目标手机号发送领克登录短信验证码（内存中不保存明文手机号）。"""
        self._enforce_rate_limit(
            f"sms_send:ip:{client_ip}",
            limit=20,
            window_sec=3600,
            message="短信请求过于频繁，请稍后再试",
        )

        now_ts = self._now_ts()
        mobile_hash = self.crypto.blind_index("mobile", req.mobile)
        with self._sessions_lock:
            self._prune_geetest_sessions_locked(now_ts)
            gs = self._geetest_sessions.get(req.geetest_session_id)
            if gs is None:
                raise ServiceError(
                    400,
                    "invalid_geetest_session",
                    "极验会话已过期或不存在，请重新完成滑块验证",
                )
            if expected_account_id:
                if gs.mode != "relogin" or not hmac.compare_digest(gs.account_id, expected_account_id):
                    raise ServiceError(
                        400,
                        "invalid_geetest_session",
                        "极验会话与当前登录账号不匹配，请重新完成滑块验证",
                    )
            elif gs.account_id:
                raise ServiceError(
                    400,
                    "invalid_geetest_session",
                    "极验会话已过期或不存在，请重新完成滑块验证",
                )
            if not hmac.compare_digest(gs.mobile_hash, mobile_hash):
                raise ServiceError(400, "mobile_mismatch", "手机号与极验会话不一致")
            if gs.sms_sent:
                raise ServiceError(400, "sms_already_sent", "当前极验会话已发送过短信，请重新完成滑块验证")
            if gs.sms_in_flight:
                raise ServiceError(409, "geetest_session_busy", "短信发送请求处理中，请勿重复提交")
            gs.sms_in_flight = True
            device_id = gs.device_id

        sms_succeeded = False
        try:
            # 先检查 60 秒冷却，防止 60 秒内被拦截的重复点击浪费 24h 配额
            self._enforce_rate_limit(
                f"sms_cd:{mobile_hash}",
                limit=1,
                window_sec=60,
                message="短信发送冷却中，请 60 秒后再试",
            )
            self._enforce_rate_limit(
                f"sms_daily:{mobile_hash}",
                limit=5,
                window_sec=86400,
                message="该手机号 24 小时内发送短信次数已达上限",
            )

            secrets = self._require_system_secrets()

            try:
                val_resp = lynkco_login.validate_geetest(
                    device_id,
                    req.lot_number,
                    req.captcha_output,
                    req.pass_token,
                    req.gen_time,
                    req.scene,
                    session=session,
                    secrets=secrets,
                )
            except Exception as exc:
                logger.warning(
                    "极验滑块校验调用失败: {}",
                    _scrub_auth_error_text(str(exc), mobile=req.mobile),
                )
                raise ServiceError(400, "geetest_validate_failed", "极验滑块校验失败，请重新拖动滑块") from None

            certify_id = ""
            if isinstance(val_resp, dict):
                code = val_resp.get("code")
                if code in (None, "success"):
                    certify_id = str((val_resp.get("data") or {}).get("certifyId") or "").strip()
            if not certify_id:
                raise ServiceError(400, "geetest_validate_failed", "极验校验未通过，请重试")

            try:
                sms_resp = lynkco_login.send_login_sms(
                    device_id,
                    req.mobile,
                    certify_id,
                    session=session,
                    secrets=secrets,
                )
            except Exception as exc:
                logger.warning(
                    "发送领克短信验证码失败({}): {}",
                    mask_mobile(req.mobile),
                    _scrub_auth_error_text(str(exc), mobile=req.mobile),
                )
                raise ServiceError(502, "sms_send_failed", "发送短信验证码失败，请稍后重试") from None

            if isinstance(sms_resp, dict) and sms_resp.get("code") not in (None, "success"):
                raise ServiceError(
                    400,
                    "sms_send_failed",
                    _scrub_auth_error_text(
                        str(sms_resp.get("message") or "短信验证码发送失败"),
                        mobile=req.mobile,
                    ),
                )

            sms_succeeded = True
        finally:
            with self._sessions_lock:
                existing_gs = self._geetest_sessions.get(req.geetest_session_id)
                if existing_gs is not None:
                    existing_gs.sms_in_flight = False
                    if sms_succeeded:
                        existing_gs.sms_sent = True

        return {
            "sent": True,
            "geetest_session_id": req.geetest_session_id,
            "mobile_masked": mask_mobile(req.mobile),
        }

    def send_sms(
        self,
        req: SmsSendRequest,
        client_ip: str,
        *,
        session: Any = None,
    ) -> dict[str, Any]:
        """校验极验滑块并向目标手机号发送领克登录短信验证码（公开注册/找回链路）。"""
        return self._send_sms_internal(req, client_ip, expected_account_id="", session=session)

    def send_sms_for_account(
        self,
        account_id: str,
        req: SmsSendRequest,
        client_ip: str,
        *,
        session: Any = None,
    ) -> dict[str, Any]:
        """已登录用户发送领克 App 重登短信验证码（校验极验会话归属当前账号）。"""
        return self._send_sms_internal(
            req,
            client_ip,
            expected_account_id=str(account_id),
            session=session,
        )

    def complete_sms_relogin_for_account(
        self,
        account_id: str,
        req: LynkcoSmsCompleteRequest,
        client_ip: str,
        *,
        session: Any = None,
    ) -> dict[str, Any]:
        """
        已登录平台用户通过短信验证码重新登录领克 App：
        - 严格校验新登录领克 UID 与当前平台账号 `lynkco_user_id_hash` 一致，禁止跨号覆盖；
        - 仅刷新加密领克凭据并恢复 `active` 状态，不修改平台密码、`token_version` 与推送配置。
        """
        self._enforce_rate_limit(
            f"sms_complete:ip:{client_ip}",
            limit=30,
            window_sec=3600,
            message="登录提交过于频繁，请稍后再试",
        )

        mobile_hash = self.crypto.blind_index("mobile", req.mobile)
        now_ts = self._now_ts()
        with self._sessions_lock:
            self._prune_geetest_sessions_locked(now_ts)
            gs = self._geetest_sessions.get(req.geetest_session_id)
            if gs is None:
                raise ServiceError(
                    400,
                    "invalid_geetest_session",
                    "验证会话已过期或不存在，请重新完成滑块验证",
                )
            if gs.mode != "relogin" or not hmac.compare_digest(gs.account_id, str(account_id)):
                raise ServiceError(
                    400,
                    "invalid_geetest_session",
                    "验证会话与当前登录账号不匹配，请重新完成滑块验证",
                )
            if not hmac.compare_digest(gs.mobile_hash, mobile_hash):
                raise ServiceError(400, "mobile_mismatch", "手机号与验证会话不一致")
            if gs.in_flight:
                raise ServiceError(409, "geetest_session_busy", "当前验证会话正在处理中，请勿重复提交")
            gs.in_flight = True

        destroy_session = False
        try:
            secrets = self._require_system_secrets()
            try:
                auth_result = lynkco_login.login_by_mobile_code(
                    gs.device_id,
                    req.mobile,
                    req.verification_code,
                    session=session,
                    secrets=secrets,
                )
            except Exception as exc:
                with self._sessions_lock:
                    gs.attempts += 1
                    if gs.attempts >= 3:
                        destroy_session = True
                logger.warning(
                    "已登录用户领克短信重登失败({}): {}",
                    mask_mobile(req.mobile),
                    _scrub_auth_error_text(
                        str(exc),
                        mobile=req.mobile,
                        verification_code=req.verification_code,
                    ),
                )
                raise ServiceError(401, "sms_login_failed", "短信验证码错误或已失效，请重新验证") from None

            destroy_session = True
            active_token = str(auth_result.get("token") or "").strip()
            active_rt = str(auth_result.get("refreshToken") or "").strip()
            register_secret_value(active_token)
            register_secret_value(active_rt)

            try:
                user_info = lynkco_login.get_user_info(
                    active_token,
                    gs.device_id,
                    session=session,
                    secrets=secrets,
                )
            except Exception as exc:
                logger.warning(
                    "已登录用户查询领克账号信息失败({}): {}",
                    mask_mobile(req.mobile),
                    _scrub_auth_error_text(
                        str(exc),
                        mobile=req.mobile,
                        verification_code=req.verification_code,
                    ),
                )
                raise ServiceError(502, "user_info_failed", "获取领克账号身份信息失败，请稍后重试") from None

            lynkco_uid = str(user_info.get("id") or "").strip()
            if not lynkco_uid:
                raise ServiceError(502, "user_info_failed", "领克接口未返回有效的账号 ID")

            lynkco_uid_hash = self.crypto.blind_index("uid", lynkco_uid)
            now_iso = self._now_dt().isoformat()

            with self.db.transaction() as conn:
                cur_row = conn.execute(
                    "SELECT id, lynkco_user_id_hash, status FROM accounts WHERE id = ?",
                    (account_id,),
                ).fetchone()
                if cur_row is None:
                    raise ServiceError(404, "account_not_found", "账号不存在或已销毁")
                if not hmac.compare_digest(str(cur_row["lynkco_user_id_hash"]), lynkco_uid_hash):
                    raise ServiceError(
                        409,
                        "lynkco_account_mismatch",
                        "该手机号对应的领克账号与当前平台账号不一致，请使用原绑定领克账号的手机号登录",
                    )

                new_status = (
                    "disabled_by_admin"
                    if str(cur_row["status"]) == "disabled_by_admin"
                    else "active"
                )
                token_enc, rt_enc, dev_enc = encrypt_account_credentials(
                    self.crypto,
                    account_id,
                    token=active_token,
                    refresh_token=active_rt,
                    device_id=gs.device_id,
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
                        auth_result.get("expireAt"),
                        auth_result.get("refreshExpireAt"),
                        new_status,
                        now_iso,
                        account_id,
                    ),
                )
            return {"ok": True, "account_id": str(account_id), "status": new_status}
        finally:
            with self._sessions_lock:
                if destroy_session:
                    self._geetest_sessions.pop(req.geetest_session_id, None)
                else:
                    existing_gs = self._geetest_sessions.get(req.geetest_session_id)
                    if existing_gs is not None:
                        existing_gs.in_flight = False

    def complete_sms_login(
        self,
        req: SmsCompleteRequest,
        client_ip: str,
        *,
        session: Any = None,
    ) -> dict[str, Any]:
        """完成短信验证码登录、查重、原子建账或防通知劫持安全接管，并销毁极验会话。"""
        self._enforce_rate_limit(
            f"sms_complete:ip:{client_ip}",
            limit=30,
            window_sec=3600,
            message="登录提交过于频繁，请稍后再试",
        )

        assigned_minute = self.assign_window_minute(req.schedule_window, req.custom_hhmm)
        mobile_hash = self.crypto.blind_index("mobile", req.mobile)

        now_ts = self._now_ts()
        with self._sessions_lock:
            self._prune_geetest_sessions_locked(now_ts)
            gs = self._geetest_sessions.get(req.geetest_session_id)
            if gs is None or gs.account_id:
                raise ServiceError(
                    400,
                    "invalid_geetest_session",
                    "验证会话已过期或不存在，请重新完成滑块验证",
                )
            if not hmac.compare_digest(gs.mobile_hash, mobile_hash):
                raise ServiceError(400, "mobile_mismatch", "手机号与验证会话不一致")
            if gs.in_flight:
                raise ServiceError(409, "geetest_session_busy", "当前验证会话正在处理中，请勿重复提交")
            gs.in_flight = True

        destroy_session = False
        try:
            secrets = self._require_system_secrets()
            try:
                auth_result = lynkco_login.login_by_mobile_code(
                    gs.device_id,
                    req.mobile,
                    req.verification_code,
                    session=session,
                    secrets=secrets,
                )
            except Exception as exc:
                with self._sessions_lock:
                    gs.attempts += 1
                    if gs.attempts >= 3:
                        destroy_session = True
                logger.warning(
                    "领克短信登录失败({}): {}",
                    mask_mobile(req.mobile),
                    _scrub_auth_error_text(
                        str(exc),
                        mobile=req.mobile,
                        verification_code=req.verification_code,
                    ),
                )
                raise ServiceError(401, "sms_login_failed", "短信验证码错误或已失效，请重新验证") from None

            destroy_session = True
            active_token = str(auth_result.get("token") or "").strip()
            active_rt = str(auth_result.get("refreshToken") or "").strip()
            register_secret_value(active_token)
            register_secret_value(active_rt)

            try:
                user_info = lynkco_login.get_user_info(
                    active_token,
                    gs.device_id,
                    session=session,
                    secrets=secrets,
                )
            except Exception as exc:
                logger.warning(
                    "查询领克账号信息失败({}): {}",
                    mask_mobile(req.mobile),
                    _scrub_auth_error_text(
                        str(exc),
                        mobile=req.mobile,
                        verification_code=req.verification_code,
                    ),
                )
                raise ServiceError(502, "user_info_failed", "获取领克账号身份信息失败，请稍后重试") from None

            lynkco_uid = str(user_info.get("id") or "").strip()
            if not lynkco_uid:
                raise ServiceError(502, "user_info_failed", "领克接口未返回有效的账号 ID")

            lynkco_uid_hash = self.crypto.blind_index("uid", lynkco_uid)
            password_hash = self.crypto.hash_password(req.password)
            display_label = mask_mobile(req.mobile)
            now_dt = self._now_dt()
            now_iso = now_dt.isoformat()
            invite_required = self.is_invite_required()

            with self.db.transaction() as conn:
                existing = conn.execute(
                    """
                    SELECT id, login_type, login_id_hash, token_version, status, notify_config_enc
                    FROM accounts
                    WHERE lynkco_user_id_hash = ?
                    """,
                    (lynkco_uid_hash,),
                ).fetchone()

                if existing is not None:
                    account_id = str(existing["id"])
                    if not hmac.compare_digest(str(existing["login_id_hash"]), mobile_hash):
                        conflict_mobile = conn.execute(
                            "SELECT id FROM accounts WHERE login_id_hash = ? AND id != ?",
                            (mobile_hash, account_id),
                        ).fetchone()
                        if conflict_mobile is not None:
                            raise ServiceError(
                                409,
                                "mobile_bound_to_other_account",
                                "该手机号已绑定至其他托管账号，请先处理冲突账号",
                            )

                    identity_changed = (
                        str(existing["login_type"]) != "mobile"
                        or not hmac.compare_digest(str(existing["login_id_hash"]), mobile_hash)
                    )
                    notify_cleared = bool(identity_changed)
                    new_notify_enc = "" if identity_changed else str(existing["notify_config_enc"] or "")
                    new_status = (
                        "disabled_by_admin"
                        if str(existing["status"]) == "disabled_by_admin"
                        else "active"
                    )
                    new_tv = int(existing["token_version"]) + 1
                    vault_priv_raw, vault_pub_key = generate_user_vault_keypair()
                    vault_priv_enc = wrap_user_vault_private_key(
                        vault_priv_raw,
                        req.password,
                        account_id=account_id,
                    )
                    token_enc, rt_enc, dev_enc = encrypt_account_credentials(
                        self.crypto,
                        account_id,
                        token=active_token,
                        refresh_token=active_rt,
                        device_id=gs.device_id,
                    )
                    conn.execute(
                        """
                        UPDATE accounts
                        SET login_type = 'mobile',
                            login_id_hash = ?,
                            mobile_verified = 1,
                            display_label = ?,
                            password_hash = ?,
                            token_version = ?,
                            token_enc = ?,
                            refresh_token_enc = ?,
                            device_id_enc = ?,
                            token_expire_at = ?,
                            refresh_expire_at = ?,
                            notify_config_enc = ?,
                            user_vault_pub_key = ?,
                            user_vault_priv_enc = ?,
                            vehicle_snapshot_enc = '',
                            vehicle_snapshot_json = '',
                            remote_control_logs_enc = '',
                            status = ?,
                            auth_invalid_reason = '',
                            auth_invalid_notified = 0,
                            legal_accepted_version = ?,
                            legal_accepted_at = ?,
                            updated_at = ?
                        WHERE id = ?
                        """,
                        (
                            mobile_hash,
                            display_label,
                            password_hash,
                            new_tv,
                            token_enc,
                            rt_enc,
                            dev_enc,
                            auth_result.get("expireAt"),
                            auth_result.get("refreshExpireAt"),
                            new_notify_enc,
                            vault_pub_key,
                            vault_priv_enc,
                            new_status,
                            LEGAL_VERSION,
                            now_iso,
                            now_iso,
                            account_id,
                        ),
                    )
                    return {
                        "account_id": account_id,
                        "token_version": new_tv,
                        "display_label": display_label,
                        "is_takeover": identity_changed,
                        "notify_cleared": notify_cleared,
                        "vault_priv_raw": vault_priv_raw,
                    }

                # 新建托管账号路径
                if gs.mode == "reset_password":
                    raise ServiceError(
                        404,
                        "account_not_found",
                        "该领克账号尚未在本站托管，请先使用注册流程绑定",
                    )

                dup_mobile = conn.execute(
                    "SELECT id FROM accounts WHERE login_id_hash = ?",
                    (mobile_hash,),
                ).fetchone()
                if dup_mobile is not None:
                    raise ServiceError(409, "mobile_already_registered", "该手机号已注册托管")

                max_accounts = self.get_max_accounts(conn=conn)
                current_count = int(conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0])
                if current_count >= max_accounts:
                    raise ServiceError(409, "quota_exceeded", "当前托管名额已满，请联系管理员或稍后再试")

                invite_id: int | None = None
                inv_plan: str | None = None
                inv_days = 0
                if invite_required or gs.invite_code:
                    invite_id, inv_plan, inv_days = self._claim_invite_details_tx(
                        conn, gs.invite_code, now_dt
                    )
                acct_plan, sub_expires_at = self._compute_subscription_fields(
                    inv_plan, inv_days, now_dt
                )

                account_id = str(uuid.uuid4())
                vault_priv_raw, vault_pub_key = generate_user_vault_keypair()
                vault_priv_enc = wrap_user_vault_private_key(
                    vault_priv_raw,
                    req.password,
                    account_id=account_id,
                )
                token_enc, rt_enc, dev_enc = encrypt_account_credentials(
                    self.crypto,
                    account_id,
                    token=active_token,
                    refresh_token=active_rt,
                    device_id=gs.device_id,
                )
                conn.execute(
                    """
                    INSERT INTO accounts (
                        id, login_type, login_id_hash, lynkco_user_id_hash,
                        mobile_verified, display_label, password_hash, token_version,
                        token_enc, refresh_token_enc, device_id_enc,
                        token_expire_at, refresh_expire_at, notify_config_enc,
                        user_vault_pub_key, user_vault_priv_enc,
                        do_share, energy_delay_sec, schedule_window, assigned_minute_of_day,
                        status, auth_invalid_reason, auth_invalid_notified,
                        invite_code_id, plan_type, subscription_expires_at,
                        legal_accepted_version, legal_accepted_at,
                        created_at, updated_at
                    ) VALUES (?, 'mobile', ?, ?, 1, ?, ?, 1, ?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?, 'active', '', 0, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        account_id,
                        mobile_hash,
                        lynkco_uid_hash,
                        display_label,
                        password_hash,
                        token_enc,
                        rt_enc,
                        dev_enc,
                        auth_result.get("expireAt"),
                        auth_result.get("refreshExpireAt"),
                        vault_pub_key,
                        vault_priv_enc,
                        1 if req.do_share else 0,
                        int(req.energy_delay_sec),
                        req.schedule_window,
                        assigned_minute,
                        invite_id,
                        acct_plan,
                        sub_expires_at,
                        LEGAL_VERSION,
                        now_iso,
                        now_iso,
                        now_iso,
                    ),
                )
                return {
                    "account_id": account_id,
                    "token_version": 1,
                    "display_label": display_label,
                    "is_takeover": False,
                    "notify_cleared": False,
                    "vault_priv_raw": vault_priv_raw,
                }
        finally:
            with self._sessions_lock:
                if destroy_session:
                    self._geetest_sessions.pop(req.geetest_session_id, None)
                else:
                    existing_gs = self._geetest_sessions.get(req.geetest_session_id)
                    if existing_gs is not None:
                        existing_gs.in_flight = False

    def import_migration_json(
        self,
        req: ImportJsonRequest,
        client_ip: str,
        *,
        session: Any = None,
    ) -> dict[str, Any]:
        """通过 iOS/Android 迁移 JSON + 自定义站内用户名注册托管，严防静态 token 占位与重复托管。"""
        self._enforce_rate_limit(
            f"import_json:ip:{client_ip}",
            limit=15,
            window_sec=3600,
            message="迁移 JSON 导入过于频繁，请稍后再试",
        )
        self._validate_legal(req.legal_accepted, req.legal_version)
        if _MOBILE_RE.fullmatch(req.username.strip()):
            raise ServiceError(
                400,
                "invalid_username",
                "用户名不能为 11 位手机号格式，请包含字母或更换其他用户名",
            )
        assigned_minute = self.assign_window_minute(req.schedule_window, req.custom_hhmm)

        parsed = parse_migration_json(req.raw_json)
        self._preflight_quota_and_invite(req.invite_code)

        username_hash = self.crypto.blind_index("user", req.username.lower())
        with self.db.connect() as conn:
            dup_user = conn.execute(
                "SELECT id FROM accounts WHERE login_id_hash = ?",
                (username_hash,),
            ).fetchone()
        if dup_user is not None:
            raise ServiceError(409, "username_taken", "该站内用户名已被占用，请更换一个用户名")

        secrets = self._require_system_secrets()
        refreshed, lynkco_uid = verify_migration_credentials_online(
            parsed["refreshToken"],
            parsed["deviceId"],
            secrets=secrets,
            session=session,
        )

        lynkco_uid_hash = self.crypto.blind_index("uid", lynkco_uid)
        password_hash = self.crypto.hash_password(req.password)
        display_label = f"JSON:{req.username[:2]}***"
        do_share = True if parsed["do_share"] is None else bool(parsed["do_share"])
        energy_delay_sec = 5 if parsed["energy_delay_sec"] is None else int(parsed["energy_delay_sec"])
        notify_cfg = parsed["notify_config"]

        now_dt = self._now_dt()
        now_iso = now_dt.isoformat()
        invite_required = self.is_invite_required()
        cleaned_invite = req.invite_code.strip()

        with self.db.transaction() as conn:
            dup_uid = conn.execute(
                "SELECT id FROM accounts WHERE lynkco_user_id_hash = ?",
                (lynkco_uid_hash,),
            ).fetchone()
            if dup_uid is not None:
                raise ServiceError(
                    409,
                    "duplicate_lynkco_account",
                    "该领克账号已在本站托管，请直接密码登录或使用手机号短信找回",
                )

            dup_user_tx = conn.execute(
                "SELECT id FROM accounts WHERE login_id_hash = ?",
                (username_hash,),
            ).fetchone()
            if dup_user_tx is not None:
                raise ServiceError(409, "username_taken", "该站内用户名已被占用，请更换一个用户名")

            max_accounts = self.get_max_accounts(conn=conn)
            current_count = int(conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0])
            if current_count >= max_accounts:
                raise ServiceError(409, "quota_exceeded", "当前托管名额已满，请联系管理员或稍后再试")

            invite_id: int | None = None
            inv_plan: str | None = None
            inv_days = 0
            if invite_required or cleaned_invite:
                invite_id, inv_plan, inv_days = self._claim_invite_details_tx(
                    conn, cleaned_invite, now_dt
                )
            acct_plan, sub_expires_at = self._compute_subscription_fields(
                inv_plan, inv_days, now_dt
            )

            account_id = str(uuid.uuid4())
            vault_priv_raw, vault_pub_key = generate_user_vault_keypair()
            vault_priv_enc = wrap_user_vault_private_key(
                vault_priv_raw,
                req.password,
                account_id=account_id,
            )
            token_enc, rt_enc, dev_enc = encrypt_account_credentials(
                self.crypto,
                account_id,
                token=str(refreshed["token"]),
                refresh_token=str(refreshed.get("refreshToken") or parsed["refreshToken"]),
                device_id=parsed["deviceId"],
            )
            notify_enc = (
                self.crypto.encrypt_field(
                    json.dumps(notify_cfg, ensure_ascii=False, separators=(",", ":"), sort_keys=True),
                    table=NOTIFY_CONFIG_TABLE,
                    record_id=account_id,
                    column=NOTIFY_CONFIG_COLUMN,
                )
                if notify_cfg
                else ""
            )

            conn.execute(
                """
                INSERT INTO accounts (
                    id, login_type, login_id_hash, lynkco_user_id_hash,
                    mobile_verified, display_label, password_hash, token_version,
                    token_enc, refresh_token_enc, device_id_enc,
                    token_expire_at, refresh_expire_at, notify_config_enc,
                    user_vault_pub_key, user_vault_priv_enc,
                    do_share, energy_delay_sec, schedule_window, assigned_minute_of_day,
                    status, auth_invalid_reason, auth_invalid_notified,
                    invite_code_id, plan_type, subscription_expires_at,
                    legal_accepted_version, legal_accepted_at,
                    created_at, updated_at
                ) VALUES (?, 'username', ?, ?, 0, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', '', 0, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    account_id,
                    username_hash,
                    lynkco_uid_hash,
                    display_label,
                    password_hash,
                    token_enc,
                    rt_enc,
                    dev_enc,
                    refreshed.get("expireAt"),
                    refreshed.get("refreshExpireAt"),
                    notify_enc,
                    vault_pub_key,
                    vault_priv_enc,
                    1 if do_share else 0,
                    energy_delay_sec,
                    req.schedule_window,
                    assigned_minute,
                    invite_id,
                    acct_plan,
                    sub_expires_at,
                    LEGAL_VERSION,
                    now_iso,
                    now_iso,
                    now_iso,
                ),
            )

        return {
            "account_id": account_id,
            "token_version": 1,
            "display_label": display_label,
            "login_type": "username",
            "vault_priv_raw": vault_priv_raw,
        }

    def login_with_password(self, req: LoginRequest, client_ip: str) -> dict[str, Any]:
        """支持手机号或站内用户名密码登录，连续输错 5 次锁定 15 分钟。"""
        self._enforce_rate_limit(
            f"login:ip:{client_ip}",
            limit=60,
            window_sec=900,
            message="登录请求过于频繁，请稍后再试",
        )

        identifier = req.identifier.strip()
        if _MOBILE_RE.fullmatch(identifier):
            login_id_hash = self.crypto.blind_index("mobile", identifier)
        elif _USERNAME_RE.fullmatch(identifier):
            login_id_hash = self.crypto.blind_index("user", identifier.lower())
        else:
            self.crypto.verify_password(req.password, _DUMMY_SCRYPT_HASH)
            raise ServiceError(401, "invalid_credentials", "账号或密码错误")

        now_ts = self._now_ts()
        lock_bucket = f"login_fail:{login_id_hash}"
        locked, retry_after = self.limiter.is_locked(lock_bucket, now_ts=now_ts)
        if locked:
            raise ServiceError(
                429,
                "account_locked",
                f"密码连续错误次数过多，请在 {retry_after} 秒后再试",
                detail={"retry_after": retry_after},
            )

        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT id, token_version, display_label, password_hash, status,
                       legal_accepted_version, user_vault_pub_key, user_vault_priv_enc,
                       vehicle_snapshot_json, vehicle_snapshot_enc, remote_control_logs_enc
                FROM accounts
                WHERE login_id_hash = ?
                """,
                (login_id_hash,),
            ).fetchone()

        stored_hash = str(row["password_hash"] or "") if row is not None else _DUMMY_SCRYPT_HASH
        verified = self.crypto.verify_password(req.password, stored_hash)
        if row is None or not verified:
            locked_now, wait_sec = self.limiter.record_failure(
                lock_bucket,
                max_failures=5,
                window_sec=900,
                lock_sec=900,
                now_ts=now_ts,
            )
            if locked_now:
                raise ServiceError(
                    429,
                    "account_locked",
                    f"密码连续错误 5 次，已锁定 15 分钟，请在 {wait_sec} 秒后再试",
                    detail={"retry_after": wait_sec},
                )
            raise ServiceError(401, "invalid_credentials", "账号或密码错误")

        self.limiter.clear_failures(lock_bucket)
        account_id = str(row["id"])
        pub_key = str(row["user_vault_pub_key"] or "").strip()
        priv_enc = str(row["user_vault_priv_enc"] or "").strip()
        legacy_snap_json = str(row["vehicle_snapshot_json"] or "").strip()
        existing_snap_enc = str(row["vehicle_snapshot_enc"] or "").strip()
        existing_rc_logs_enc = str(row["remote_control_logs_enc"] or "").strip()

        if pub_key and priv_enc:
            vault_priv_raw = unwrap_user_vault_private_key(
                priv_enc,
                req.password,
                account_id=account_id,
            )
            new_snap_enc, new_rc_logs_enc, migrated = self._migrate_legacy_vault_columns(
                account_id,
                pub_key,
                legacy_snap_json=legacy_snap_json,
                existing_snap_enc=existing_snap_enc,
                existing_rc_logs_enc=existing_rc_logs_enc,
            )
            if migrated:
                now_iso = self._now_dt().isoformat()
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
        else:
            vault_priv_raw, pub_key = generate_user_vault_keypair()
            priv_enc = wrap_user_vault_private_key(
                vault_priv_raw,
                req.password,
                account_id=account_id,
            )
            new_snap_enc, new_rc_logs_enc, _ = self._migrate_legacy_vault_columns(
                account_id,
                pub_key,
                legacy_snap_json=legacy_snap_json,
                existing_snap_enc=existing_snap_enc,
                existing_rc_logs_enc=existing_rc_logs_enc,
            )
            now_iso = self._now_dt().isoformat()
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

        return {
            "account_id": account_id,
            "token_version": int(row["token_version"]),
            "display_label": str(row["display_label"]),
            "status": str(row["status"]),
            "legal_reconsent_required": str(row["legal_accepted_version"] or "") != LEGAL_VERSION,
            "vault_priv_raw": vault_priv_raw,
        }
