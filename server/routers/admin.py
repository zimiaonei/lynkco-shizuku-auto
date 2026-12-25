# -*- coding: utf-8 -*-
"""管理员控制台路由：零明文总览、CDN/手动应用密钥管理、邀请码、脱敏账号治理与系统设置。"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta
import hmac
import math
import sqlite3
from typing import Any

from fastapi import APIRouter, Depends, Request, Response

from server.config import SHANGHAI_TZ, now_shanghai, today_shanghai_str
from server.invite_crypto import (
    PLAN_LABELS,
    format_invite_code,
    normalize_invite_code,
)
from server.models import (
    AdminAccountPatchRequest,
    AdminAlertChannelsUpdateRequest,
    AdminGricExtractConfigRequest,
    AdminGricExtractStartRequest,
    AdminGricExtractUnsealRequest,
    AdminInviteCreateRequest,
    AdminInviteInspectRequest,
    AdminInvitePatchRequest,
    AdminLoginRequest,
    AdminOtaApplyRequest,
    AdminOtaCheckRequest,
    AdminOtaSettingsRequest,
    AdminRemoteControlToggleRequest,
    AdminSecretsManualRequest,
    AdminSettingsUpdateRequest,
)
from server.version import APP_VERSION
from server.routers import (
    clear_admin_session_cookie,
    get_http_session,
    require_admin_session,
    resolve_client_ip,
    set_admin_session_cookie,
)
from server.services.errors import ServiceError
from src.lynkco.common import redact_text

router = APIRouter(prefix="/api/admin", tags=["admin"])

_ADMIN_ACCOUNT_COLUMNS = (
    "id, display_label, login_type, mobile_verified, status, "
    "schedule_window, assigned_minute_of_day, last_success_date, "
    "last_run_at, last_run_status, last_point, last_growth_level, last_growth_value, "
    "last_continue_days, plan_type, subscription_expires_at, created_at"
)

_INVITE_SELECT_COLUMNS = (
    "id, code, note, max_uses, used_count, expires_at, enabled, "
    "plan_type, duration_days, issued_at, signature_b64, key_id, is_encrypted, created_at"
)


def _format_minute(minute_of_day: int) -> str:
    clamped = max(0, min(1439, int(minute_of_day)))
    return f"{clamped // 60:02d}:{clamped % 60:02d}"


def _serialize_admin_account(row: sqlite3.Row, *, now_dt: datetime | None = None) -> dict[str, Any]:
    ref_dt = now_dt if now_dt is not None else now_shanghai()
    plan_type = str(row["plan_type"] or "legacy")
    sub_exp = row["subscription_expires_at"]
    sub_expired = False
    sub_remaining_days: int | None = None
    if sub_exp:
        try:
            exp_dt = datetime.fromisoformat(str(sub_exp).strip())
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=SHANGHAI_TZ)
            rem = (exp_dt - ref_dt).total_seconds()
            sub_expired = rem <= 0
            sub_remaining_days = 0 if sub_expired else int(math.ceil(rem / 86400.0))
        except ValueError:
            pass
    return {
        "id": str(row["id"]),
        "display_label": str(row["display_label"]),
        "login_type": str(row["login_type"]),
        "mobile_verified": bool(row["mobile_verified"]),
        "status": str(row["status"]),
        "schedule_window": str(row["schedule_window"]),
        "assigned_time": _format_minute(int(row["assigned_minute_of_day"])),
        "last_success_date": row["last_success_date"],
        "last_run_at": row["last_run_at"],
        "last_run_status": row["last_run_status"],
        "last_point": row["last_point"],
        "last_growth_level": row["last_growth_level"],
        "last_growth_value": row["last_growth_value"],
        "last_continue_days": row["last_continue_days"],
        "plan_type": plan_type,
        "plan_label": PLAN_LABELS.get(plan_type, plan_type),
        "subscription_expires_at": sub_exp,
        "subscription_remaining_days": sub_remaining_days,
        "subscription_expired": sub_expired,
        "created_at": str(row["created_at"]),
    }


def _serialize_invite(row: sqlite3.Row) -> dict[str, Any]:
    max_uses = int(row["max_uses"])
    used_count = int(row["used_count"])
    code_str = str(row["code"])
    plan_type = str(row["plan_type"] or "custom")
    return {
        "id": int(row["id"]),
        "code": code_str,
        "formatted_code": format_invite_code(code_str),
        "note": str(row["note"] or ""),
        "max_uses": max_uses,
        "used_count": used_count,
        "remaining": max(0, max_uses - used_count),
        "expires_at": row["expires_at"],
        "enabled": bool(row["enabled"]),
        "plan_type": plan_type,
        "plan_label": PLAN_LABELS.get(plan_type, plan_type),
        "duration_days": int(row["duration_days"] or 0),
        "issued_at": str(row["issued_at"] or ""),
        "key_id": str(row["key_id"] or ""),
        "is_encrypted": bool(int(row["is_encrypted"] or 0)),
        "created_at": str(row["created_at"]),
    }


@router.post("/login")
def admin_login(
    req: AdminLoginRequest,
    request: Request,
    response: Response,
) -> dict[str, Any]:
    """恒定时间校验管理员令牌 + 单 IP 连续 5 次失败锁定 15 分钟。"""
    st = request.app.state
    client_ip = resolve_client_ip(request)
    now_ts = float(now_shanghai(st.clock).timestamp())
    lock_bucket = f"admin_login_fail:ip:{client_ip}"

    locked, retry_after = st.limiter.is_locked(lock_bucket, now_ts=now_ts)
    if locked:
        raise ServiceError(
            429,
            "admin_locked",
            f"管理员登录失败次数过多，请在 {retry_after} 秒后再试",
            detail={"retry_after": retry_after},
        )

    matched = hmac.compare_digest(
        req.token.encode("utf-8"),
        st.config.admin_token.encode("utf-8"),
    )
    if not matched:
        locked_now, wait_sec = st.limiter.record_failure(
            lock_bucket,
            max_failures=5,
            window_sec=900,
            lock_sec=900,
            now_ts=now_ts,
        )
        if locked_now:
            raise ServiceError(
                429,
                "admin_locked",
                f"管理员令牌连续错误 5 次，已锁定 15 分钟，请在 {wait_sec} 秒后再试",
                detail={"retry_after": wait_sec},
            )
        raise ServiceError(401, "invalid_admin_token", "管理员令牌错误")

    st.limiter.clear_failures(lock_bucket)
    ttl_sec = set_admin_session_cookie(response, st, remember_me=bool(req.remember_me))
    return {"ok": True, "session_ttl_sec": ttl_sec, "remember_me": bool(req.remember_me)}


@router.post("/logout")
def admin_logout(request: Request, response: Response) -> dict[str, Any]:
    """清除管理员会话 Cookie。"""
    clear_admin_session_cookie(response, request.app.state)
    return {"ok": True}


@router.get("/overview")
def admin_overview(
    request: Request,
    _: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    """返回名额、今日执行健康度统计、熔断状态与脱敏应用密钥状态。"""
    st = request.app.state
    today_cst = today_shanghai_str(st.clock)
    today_prefix = f"{today_cst}%"

    with st.db.connect() as conn:
        acct_agg = conn.execute(
            """
            SELECT
                COUNT(*) AS total_accounts,
                SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS st_active,
                SUM(CASE WHEN status = 'paused_by_user' THEN 1 ELSE 0 END) AS st_paused_by_user,
                SUM(CASE WHEN status = 'lynkco_logged_out' THEN 1 ELSE 0 END) AS st_lynkco_logged_out,
                SUM(CASE WHEN status = 'disabled_by_admin' THEN 1 ELSE 0 END) AS st_disabled_by_admin,
                SUM(CASE WHEN status = 'auth_invalid' THEN 1 ELSE 0 END) AS st_auth_invalid,
                SUM(CASE WHEN last_success_date = ? THEN 1 ELSE 0 END) AS today_success,
                SUM(CASE WHEN last_run_at LIKE ? AND last_run_status = 'partial_failed' THEN 1 ELSE 0 END) AS today_partial_failed,
                SUM(CASE WHEN last_run_at LIKE ? AND last_run_status = 'failed' THEN 1 ELSE 0 END) AS today_failed
            FROM accounts
            """,
            (today_cst, today_prefix, today_prefix),
        ).fetchone()
        total_accounts = int(acct_agg["total_accounts"] or 0)
        status_counts = {
            "active": int(acct_agg["st_active"] or 0),
            "paused_by_user": int(acct_agg["st_paused_by_user"] or 0),
            "lynkco_logged_out": int(acct_agg["st_lynkco_logged_out"] or 0),
            "disabled_by_admin": int(acct_agg["st_disabled_by_admin"] or 0),
            "auth_invalid": int(acct_agg["st_auth_invalid"] or 0),
        }
        today_success = int(acct_agg["today_success"] or 0)
        today_partial_failed = int(acct_agg["today_partial_failed"] or 0)
        today_failed = int(acct_agg["today_failed"] or 0)

        inv_agg = conn.execute(
            """
            SELECT
                COUNT(*) AS total_invites,
                SUM(CASE WHEN enabled = 1 AND used_count < max_uses THEN 1 ELSE 0 END) AS active_invites
            FROM invite_codes
            """
        ).fetchone()
        total_invites = int(inv_agg["total_invites"] or 0)
        active_invites = int(inv_agg["active_invites"] or 0)

        smap = st.db.get_settings_map(
            ("max_accounts", "scheduler_paused", "scheduler_pause_reason", "announcement", "remote_control_enabled", "require_invite_code"),
            conn=conn,
        )
        raw_max = smap.get("max_accounts", "")
        try:
            max_accounts = max(1, int(raw_max)) if raw_max else int(st.config.max_accounts)
        except ValueError:
            max_accounts = int(st.config.max_accounts)
        scheduler_paused = smap.get("scheduler_paused", "0").strip().lower() in ("1", "true", "yes", "on")
        pause_reason = redact_text(smap.get("scheduler_pause_reason", ""))
        announcement = smap.get("announcement", "")
        remote_control_enabled = smap.get("remote_control_enabled", "0").strip().lower() in ("1", "true", "yes", "on")
        require_invite_code = (
            True
            if st.config.run_mode == "public"
            else (
                smap["require_invite_code"].strip().lower() in ("1", "true", "yes", "on")
                if "require_invite_code" in smap
                else bool(st.config.require_invite_code)
            )
        )
        secrets_status = st.secrets_svc.get_status(conn=conn)
        admin_alert_status = st.admin_alert.get_status(conn=conn)

    pub_info = st.invite_crypto.get_public_key_info()
    ota_svc = getattr(st, "ota_svc", None)
    ota_summary = ota_svc.get_status_summary() if ota_svc is not None else None
    runtime_mode = ota_svc.runtime_mode if ota_svc is not None else "source"
    return {
        "version": APP_VERSION,
        "runtime_mode": runtime_mode,
        "today_cst": today_cst,
        "quota": {
            "accounts_count": total_accounts,
            "max_accounts": max_accounts,
            "remaining_slots": max(0, max_accounts - total_accounts),
        },
        "stats": {
            "active": status_counts.get("active", 0),
            "paused_by_user": status_counts.get("paused_by_user", 0),
            "lynkco_logged_out": status_counts.get("lynkco_logged_out", 0),
            "disabled_by_admin": status_counts.get("disabled_by_admin", 0),
            "auth_invalid": status_counts.get("auth_invalid", 0),
            "today_success": today_success,
            "today_partial_failed": today_partial_failed,
            "today_failed": today_failed,
            "total_invites": total_invites,
            "active_invites": active_invites,
        },
        "scheduler": {
            "running": st.scheduler.is_running(),
            "paused": scheduler_paused,
            "pause_reason": pause_reason,
        },
        "secrets": secrets_status,
        "gric_extract": st.gric_extract_svc.get_status(poll=False)
        if getattr(st, "gric_extract_svc", None) is not None
        else None,
        "invite_crypto": pub_info,
        "admin_alert": admin_alert_status,
        "ota": ota_summary,
        "settings": {
            "run_mode": st.config.run_mode,
            "max_accounts": max_accounts,
            "require_invite_code": require_invite_code,
            "announcement": announcement,
            "allow_custom_time": st.config.run_mode == "self_hosted",
            "remote_control_enabled": remote_control_enabled,
        },
    }


@router.post("/secrets/refresh-cdn")
async def refresh_secrets_from_cdn(
    request: Request,
    _: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    """一键从领克官方 CDN 按需切片提取最新应用签名密钥并加密入库。"""
    st = request.app.state
    http_sess = get_http_session(request)
    try:
        return await asyncio.to_thread(st.secrets_svc.refresh_from_cdn, session=http_sess)
    except Exception as exc:
        safe_err = redact_text(str(exc))
        raise ServiceError(502, "cdn_refresh_failed", f"CDN 提取应用密钥失败：{safe_err}") from None


@router.put("/secrets/manual")
def save_secrets_manual(
    req: AdminSecretsManualRequest,
    request: Request,
    _: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    """手动导入或覆盖应用级签名密钥（绝不回传明文）。"""
    st = request.app.state
    try:
        return st.secrets_svc.save_manual(req.model_dump())
    except ValueError as exc:
        raise ServiceError(400, "invalid_secrets", redact_text(str(exc))) from None


@router.get("/secrets/gric-extract/status")
async def get_gric_extract_status(
    request: Request,
    poll: int = 0,
    _: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    """查询 GRIC 密钥云端自动提取配置与当前内存会话状态（传 `poll=1` 触发拉取运行进度与密文）。"""
    svc = request.app.state.gric_extract_svc
    http_sess = get_http_session(request)
    if poll:
        return await asyncio.to_thread(svc.get_status, poll=True, session=http_sess)
    return svc.get_status(poll=False)


@router.put("/secrets/gric-extract/config")
def save_gric_extract_config(
    req: AdminGricExtractConfigRequest,
    request: Request,
    _: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    """加密保存或清空用于 L2 一键提取的 GitHub 仓库/分支/细粒度 PAT（绝不回传明文）。"""
    svc = request.app.state.gric_extract_svc
    try:
        cfg = svc.save_github_config(
            github_repo=req.github_repo,
            github_ref=req.github_ref,
            github_pat=req.github_pat,
            clear_pat=req.clear_pat,
        )
        return {"ok": True, "config": cfg}
    except ValueError as exc:
        raise ServiceError(400, "invalid_gric_extract_config", redact_text(str(exc))) from None


@router.post("/secrets/gric-extract/start")
async def start_gric_extract(
    req: AdminGricExtractStartRequest,
    request: Request,
    _: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    """发起一次性 X25519 加密提取会话（`auto` 派发云端工作流，`manual` 仅生成公钥供免 Token 粘贴）。"""
    svc = request.app.state.gric_extract_svc
    try:
        if req.mode == "manual":
            return svc.start_manual_session()
        http_sess = get_http_session(request)
        return await asyncio.to_thread(
            svc.start_auto_extract,
            sysimg_api=req.sysimg_api,
            apk_version=req.apk_version,
            session=http_sess,
        )
    except ValueError as exc:
        raise ServiceError(400, "invalid_gric_extract_request", redact_text(str(exc))) from None
    except RuntimeError as exc:
        raise ServiceError(400, "gric_extract_start_failed", redact_text(str(exc))) from None


@router.post("/secrets/gric-extract/unseal")
def unseal_gric_extract(
    req: AdminGricExtractUnsealRequest,
    request: Request,
    _: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    """用内存中的一次性 X25519 私钥解包 `CCSEAL1.` 密文并加密写入 `system_secrets`。"""
    svc = request.app.state.gric_extract_svc
    try:
        return svc.unseal_and_save(req.sealed_envelope)
    except ValueError as exc:
        raise ServiceError(400, "gric_unseal_failed", redact_text(str(exc))) from None


@router.post("/secrets/gric-extract/cancel")
def cancel_gric_extract(
    request: Request,
    _: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    """取消当前提取会话并销毁内存中的一次性私钥。"""
    return request.app.state.gric_extract_svc.cancel_session()


@router.get("/invites/public-key")
def get_invite_public_key(
    request: Request,
    _: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    """导出注册码系统 Ed25519 公钥（PEM / Hex）与指纹。"""
    return request.app.state.invite_crypto.get_public_key_info()


@router.post("/invites/inspect")
def inspect_invite_code(
    req: AdminInviteInspectRequest,
    request: Request,
    _: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    """解码并验签任意 20 位加密注册码，展示时间戳、套餐、有效天数与库内状态。"""
    st = request.app.state
    now_dt = now_shanghai(st.clock)
    cleaned = normalize_invite_code(req.code)
    result: dict[str, Any] = {
        "input": req.code,
        "normalized_code": cleaned,
        "formatted_code": format_invite_code(cleaned),
        "in_database": False,
        "is_encrypted": False,
        "decoded": None,
        "signature_valid": False,
        "record": None,
        "error": "",
    }
    try:
        dec = st.invite_crypto.decode_code(cleaned, now_dt=now_dt)
        result["is_encrypted"] = True
        result["decoded"] = {
            "version": dec.version,
            "plan_type": dec.plan_type,
            "plan_label": dec.plan_label,
            "issued_at": dec.issued_at.isoformat(),
            "duration_days": dec.duration_days,
            "nonce": dec.nonce,
        }
    except ValueError as exc:
        result["error"] = str(exc)

    with st.db.connect() as conn:
        row = conn.execute(
            f"SELECT {_INVITE_SELECT_COLUMNS} FROM invite_codes WHERE code = ?",
            (cleaned,),
        ).fetchone()
    if row is not None:
        result["in_database"] = True
        result["record"] = _serialize_invite(row)
        if int(row["is_encrypted"] or 0) == 1:
            try:
                st.invite_crypto.verify_stored_code(
                    str(row["code"]),
                    signature_b64=str(row["signature_b64"] or ""),
                    key_id=str(row["key_id"] or ""),
                    expected_plan_type=str(row["plan_type"] or "custom"),
                    expected_duration_days=int(row["duration_days"] or 0),
                    now_dt=now_dt,
                )
                result["signature_valid"] = True
                result["error"] = ""
            except ValueError as exc:
                result["signature_valid"] = False
                result["error"] = str(exc)
        else:
            result["error"] = ""
    return result


@router.get("/invites")
def list_invites(
    request: Request,
    _: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    """列出全部注册码及其套餐、加密标识与使用余量。"""
    with request.app.state.db.connect() as conn:
        rows = conn.execute(
            f"""
            SELECT {_INVITE_SELECT_COLUMNS}
            FROM invite_codes
            ORDER BY id DESC
            """
        ).fetchall()
    return {"invites": [_serialize_invite(r) for r in rows]}


@router.post("/invites")
def create_invite(
    req: AdminInviteCreateRequest,
    request: Request,
    _: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    """签发 20 位 Ed25519 + 时间戳加密注册码（支持批量签发，保留自定义编码兼容）。"""
    st = request.app.state
    now_dt = now_shanghai(st.clock)
    now_iso = now_dt.isoformat()
    expires_at = (
        (now_dt + timedelta(days=int(req.expires_in_days))).isoformat()
        if req.expires_in_days is not None
        else None
    )

    created_items: list[dict[str, Any]] = []
    try:
        with st.db.transaction() as conn:
            if req.code:
                days = int(req.duration_days) if req.duration_days is not None else 0
                cur = conn.execute(
                    """
                    INSERT INTO invite_codes (
                        code, note, max_uses, used_count, expires_at, enabled,
                        plan_type, duration_days, issued_at, signature_b64, key_id, is_encrypted,
                        created_at
                    ) VALUES (?, ?, ?, 0, ?, 1, ?, ?, ?, '', '', 0, ?)
                    """,
                    (
                        req.code,
                        req.note,
                        int(req.max_uses),
                        expires_at,
                        req.plan_type,
                        days,
                        now_iso,
                        now_iso,
                    ),
                )
                row = conn.execute(
                    f"SELECT {_INVITE_SELECT_COLUMNS} FROM invite_codes WHERE id = ?",
                    (cur.lastrowid,),
                ).fetchone()
                assert row is not None
                created_items.append(_serialize_invite(row))
            else:
                for _ in range(int(req.count)):
                    issued = st.invite_crypto.issue_code(
                        plan_type=req.plan_type,
                        duration_days=req.duration_days,
                        issued_at=now_dt,
                    )
                    cur = conn.execute(
                        """
                        INSERT INTO invite_codes (
                            code, note, max_uses, used_count, expires_at, enabled,
                            plan_type, duration_days, issued_at, signature_b64, key_id, is_encrypted,
                            created_at
                        ) VALUES (?, ?, ?, 0, ?, 1, ?, ?, ?, ?, ?, 1, ?)
                        """,
                        (
                            issued.code,
                            req.note,
                            int(req.max_uses),
                            expires_at,
                            issued.plan_type,
                            issued.duration_days,
                            issued.issued_at,
                            issued.signature_b64,
                            issued.key_id,
                            now_iso,
                        ),
                    )
                    row = conn.execute(
                        f"SELECT {_INVITE_SELECT_COLUMNS} FROM invite_codes WHERE id = ?",
                        (cur.lastrowid,),
                    ).fetchone()
                    assert row is not None
                    created_items.append(_serialize_invite(row))
    except sqlite3.IntegrityError:
        raise ServiceError(409, "invite_code_exists", "该注册码已存在，请更换编码或重试") from None

    first = dict(created_items[0])
    first["items"] = created_items
    return first


@router.patch("/invites/{invite_id}")
def patch_invite(
    invite_id: int,
    req: AdminInvitePatchRequest,
    request: Request,
    _: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    """启停邀请码或调整可用次数/备注。"""
    updates: list[str] = []
    params: list[Any] = []
    if req.enabled is not None:
        updates.append("enabled = ?")
        params.append(1 if req.enabled else 0)
    if req.max_uses is not None:
        updates.append("max_uses = ?")
        params.append(int(req.max_uses))
    if req.note is not None:
        updates.append("note = ?")
        params.append(req.note)

    with request.app.state.db.transaction() as conn:
        if updates:
            cur = conn.execute(
                f"UPDATE invite_codes SET {', '.join(updates)} WHERE id = ?",
                (*params, invite_id),
            )
            if cur.rowcount == 0:
                raise ServiceError(404, "invite_not_found", "邀请码不存在")
        row = conn.execute(
            f"SELECT {_INVITE_SELECT_COLUMNS} FROM invite_codes WHERE id = ?",
            (invite_id,),
        ).fetchone()
    if row is None:
        raise ServiceError(404, "invite_not_found", "邀请码不存在")
    return _serialize_invite(row)


@router.delete("/invites/{invite_id}")
def delete_invite(
    invite_id: int,
    request: Request,
    _: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    """删除指定邀请码。"""
    with request.app.state.db.transaction() as conn:
        cur = conn.execute("DELETE FROM invite_codes WHERE id = ?", (invite_id,))
        if cur.rowcount == 0:
            raise ServiceError(404, "invite_not_found", "邀请码不存在")
    return {"ok": True}


@router.get("/accounts")
def list_admin_accounts(
    request: Request,
    _: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    """返回全量脱敏账号列表（绝不读取或返回任何密文、手机号、Token 或推送密钥）。"""
    st = request.app.state
    now_dt = now_shanghai(st.clock)
    with st.db.connect() as conn:
        rows = conn.execute(
            f"""
            SELECT {_ADMIN_ACCOUNT_COLUMNS}
            FROM accounts
            ORDER BY created_at DESC
            """
        ).fetchall()
    return {"accounts": [_serialize_admin_account(r, now_dt=now_dt) for r in rows]}


@router.patch("/accounts/{account_id}")
def patch_admin_account(
    account_id: str,
    req: AdminAccountPatchRequest,
    request: Request,
    _: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    """管理员紧急禁用或恢复托管账号状态。"""
    st = request.app.state
    now_iso = now_shanghai(st.clock).isoformat()
    with st.db.transaction() as conn:
        if req.status == "active":
            cred_row = conn.execute(
                "SELECT token_enc, refresh_token_enc FROM accounts WHERE id = ?",
                (account_id,),
            ).fetchone()
            if cred_row is None:
                raise ServiceError(404, "account_not_found", "账号不存在或已销毁")
            has_creds = bool(
                str(cred_row["token_enc"] or "").strip()
                or str(cred_row["refresh_token_enc"] or "").strip()
            )
            target_status = "active" if has_creds else "lynkco_logged_out"
            cur = conn.execute(
                """
                UPDATE accounts
                SET status = ?,
                    retry_after_ts = NULL,
                    updated_at = ?
                WHERE id = ?
                """,
                (target_status, now_iso, account_id),
            )
        else:
            cur = conn.execute(
                """
                UPDATE accounts
                SET status = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (req.status, now_iso, account_id),
            )
        if cur.rowcount == 0:
            raise ServiceError(404, "account_not_found", "账号不存在或已销毁")
        row = conn.execute(
            f"SELECT {_ADMIN_ACCOUNT_COLUMNS} FROM accounts WHERE id = ?",
            (account_id,),
        ).fetchone()
    assert row is not None
    return _serialize_admin_account(row, now_dt=now_shanghai(st.clock))


@router.put("/alert-channels")
def update_admin_alert_channels(
    req: AdminAlertChannelsUpdateRequest,
    request: Request,
    _: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    """加密保存或清空管理员运维告警通道（Bark / 飞书 / 钉钉 / 企业微信）。"""
    st = request.app.state
    status_now = st.admin_alert.update_channels(
        bark_key=req.bark_key,
        clear_bark=req.clear_bark,
        bark_group=req.bark_group,
        webhook_url=req.webhook_url,
        clear_webhook=req.clear_webhook,
    )
    return {"ok": True, "admin_alert": status_now}


@router.post("/alert-channels/test")
async def test_admin_alert_channels(
    request: Request,
    _: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    """立即向管理员已配置的手机运维告警通道发送一条测试通知。"""
    st = request.app.state
    status_now = st.admin_alert.get_status()
    if not status_now["any_configured"]:
        raise ServiceError(
            400,
            "admin_alert_unconfigured",
            "尚未配置任何管理员告警通道，请先保存 Bark Key 或群机器人 Webhook",
        )
    admin_url = (
        f"{st.config.public_base_url.rstrip('/')}/admin#system"
        if st.config.public_base_url
        else None
    )
    res = await asyncio.to_thread(
        st.admin_alert.send_alert,
        "轻云签 · 运维告警测试",
        "管理员手机运维告警已打通！当后台调度触发全局熔断或异常暂停时，将第一时间向您推送脱敏告警通知，点击通知可直达管理后台查看与一键恢复。",
        open_url=admin_url,
        level="timeSensitive",
        session=get_http_session(request),
    )
    return {"ok": True, "result": res, "admin_alert": status_now}


@router.delete("/accounts/{account_id}")
def delete_admin_account(
    account_id: str,
    request: Request,
    _: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    """管理员强制物理彻底销毁指定账号及其日志。"""
    if not request.app.state.db.hard_delete_account(account_id):
        raise ServiceError(404, "account_not_found", "账号不存在或已销毁")
    return {"ok": True, "destroyed": True}


@router.put("/settings")
def update_admin_settings(
    req: AdminSettingsUpdateRequest,
    request: Request,
    _: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    """更新全局名额、公告、邀请码开关及暂停/恢复调度器（解除熔断）。"""
    st = request.app.state
    if req.require_invite_code is False and st.config.run_mode == "public":
        raise ServiceError(
            400,
            "public_mode_requires_invite",
            "公网模式强制开启邀请码准入，不允许关闭",
        )

    now_iso = now_shanghai(st.clock).isoformat()
    with st.db.transaction() as conn:
        if req.max_accounts is not None:
            st.db.set_setting(
                "max_accounts", str(int(req.max_accounts)), conn=conn, updated_at=now_iso
            )
        if req.announcement is not None:
            st.db.set_setting("announcement", req.announcement, conn=conn, updated_at=now_iso)
        if req.require_invite_code is not None:
            st.db.set_setting(
                "require_invite_code",
                "1" if req.require_invite_code else "0",
                conn=conn,
                updated_at=now_iso,
            )
        if req.remote_control_enabled is not None:
            st.db.set_setting(
                "remote_control_enabled",
                "1" if req.remote_control_enabled else "0",
                conn=conn,
                updated_at=now_iso,
            )
        if req.scheduler_paused is not None:
            if req.scheduler_paused:
                st.db.set_setting("scheduler_paused", "1", conn=conn, updated_at=now_iso)
                if not st.db.get_setting("scheduler_pause_reason", "", conn=conn):
                    st.db.set_setting(
                        "scheduler_pause_reason",
                        "管理员手动暂停后台调度",
                        conn=conn,
                        updated_at=now_iso,
                    )
            else:
                st.db.set_setting("scheduler_paused", "0", conn=conn, updated_at=now_iso)
                st.db.set_setting("scheduler_pause_reason", "", conn=conn, updated_at=now_iso)

        paused_now = (
            st.db.get_setting("scheduler_paused", "0", conn=conn).strip().lower()
            in ("1", "true", "yes", "on")
        )
        pause_reason_now = redact_text(
            st.db.get_setting("scheduler_pause_reason", "", conn=conn)
        )
        announcement_now = st.db.get_setting("announcement", "", conn=conn)
        max_accounts_now = st.auth_svc.get_max_accounts(conn=conn)
        remote_control_enabled_now = (
            st.db.get_setting("remote_control_enabled", "0", conn=conn).strip().lower()
            in ("1", "true", "yes", "on")
        )

    if req.scheduler_paused is False:
        st.scheduler.reset_circuit_breaker()

    return {
        "ok": True,
        "scheduler": {
            "running": st.scheduler.is_running(),
            "paused": paused_now,
            "pause_reason": pause_reason_now,
        },
        "settings": {
            "run_mode": st.config.run_mode,
            "max_accounts": max_accounts_now,
            "require_invite_code": st.auth_svc.is_invite_required(),
            "announcement": announcement_now,
            "allow_custom_time": st.config.run_mode == "self_hosted",
            "remote_control_enabled": remote_control_enabled_now,
        },
    }


@router.put("/remote-control")
def toggle_admin_remote_control(
    req: AdminRemoteControlToggleRequest,
    request: Request,
    _: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    """一键开启或关闭全站远程车控总开关（默认关闭）。"""
    st = request.app.state
    now_iso = now_shanghai(st.clock).isoformat()
    enabled_val = bool(req.enabled)
    st.db.set_setting(
        "remote_control_enabled",
        "1" if enabled_val else "0",
        updated_at=now_iso,
    )
    return {"ok": True, "remote_control_enabled": enabled_val}


@router.get("/ota/status")
def get_ota_status(
    request: Request,
    _: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    """查询当前运行形态、版本、最近一次多镜像更新检查与进行中升级任务进度。"""
    ota_svc = request.app.state.ota_svc
    return ota_svc.get_status()


@router.post("/ota/check")
async def check_ota_update(
    request: Request,
    req: AdminOtaCheckRequest | None = None,
    _: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    """立即按 7 路国内直连优先镜像检查最新可用版本。"""
    ota_svc = request.app.state.ota_svc
    channel = req.channel if req is not None else "auto"
    http_sess = get_http_session(request)
    try:
        return await asyncio.to_thread(
            ota_svc.check_for_update,
            channel=channel,
            trigger="manual",
            session=http_sess,
        )
    except ValueError as exc:
        raise ServiceError(400, "invalid_ota_channel", redact_text(str(exc))) from None
    except Exception as exc:
        raise ServiceError(502, "ota_check_failed", redact_text(str(exc))) from None


@router.post("/ota/apply")
def apply_ota_update(
    req: AdminOtaApplyRequest,
    request: Request,
    _: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    """启动后台下载校验与原地升级（或只读环境预下载校验）。"""
    ota_svc = request.app.state.ota_svc
    try:
        return ota_svc.start_apply_async(
            auto_restart=bool(req.auto_restart),
            download_only=bool(req.download_only),
            expected_version=req.expected_version,
        )
    except PermissionError as exc:
        raise ServiceError(403, "ota_apply_forbidden", redact_text(str(exc))) from None
    except RuntimeError as exc:
        raise ServiceError(409, "ota_busy", redact_text(str(exc))) from None
    except ValueError as exc:
        raise ServiceError(400, "ota_apply_invalid", redact_text(str(exc))) from None


@router.post("/ota/cancel")
def cancel_ota_update(
    request: Request,
    _: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    """取消正在进行的 OTA 下载任务并清理 `.part` 临时文件。"""
    return request.app.state.ota_svc.cancel_active_task()


@router.put("/ota/settings")
def update_ota_settings(
    req: AdminOtaSettingsRequest,
    request: Request,
    _: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    """保存 24 小时自动检查与管理员新版本告警开关。"""
    ota_svc = request.app.state.ota_svc
    updated = ota_svc.update_settings(
        auto_check_enabled=req.auto_check_enabled,
        notify_admin_on_update=req.notify_admin_on_update,
    )
    return {"ok": True, "settings": updated, "ota": ota_svc.get_status_summary()}
