# -*- coding: utf-8 -*-
"""车友个人操作面板路由：配置、状态查验、立即执行（含冷却与日限流）、导出与物理销毁。"""
from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Depends, Query, Request, Response

from server.config import now_shanghai, today_shanghai_str
from server.models import (
    AccountSettingsUpdateRequest,
    ChangePasswordRequest,
    LegalAcceptRequest,
    LynkcoGeetestInitRequest,
    LynkcoSmsCompleteRequest,
    PasswordConfirmRequest,
    RebindJsonRequest,
    RedeemCodeRequest,
    SmsSendRequest,
)
from server.routers import (
    clear_user_session_cookie,
    get_http_session,
    require_user_any_legal,
    require_user_latest_legal,
    resolve_client_ip,
    set_user_session_cookie,
)
from server.services.errors import ServiceError

router = APIRouter(prefix="/api/account", tags=["account"])


def _build_cooldowns(app_state: Any, account_id: str, *, now_ts: float | None = None) -> dict[str, Any]:
    ts = float(now_shanghai(app_state.clock).timestamp()) if now_ts is None else float(now_ts)
    cooldown_sec = int(app_state.config.manual_cooldown_sec)
    today_cst = today_shanghai_str(app_state.clock)
    daily_limit = int(app_state.config.manual_daily_limit)
    daily_used = app_state.limiter.get_hit_count(
        f"manual_daily:run_now:{today_cst}:{account_id}",
        window_sec=86400,
        now_ts=ts,
    )
    return {
        "status_check_retry_after": app_state.limiter.get_retry_after(
            f"manual_cd:status_check:{account_id}",
            limit=1,
            window_sec=cooldown_sec,
            now_ts=ts,
        ),
        "run_now_retry_after": app_state.limiter.get_retry_after(
            f"manual_cd:run_now:{account_id}",
            limit=1,
            window_sec=cooldown_sec,
            now_ts=ts,
        ),
        "test_notify_retry_after": app_state.limiter.get_retry_after(
            f"manual_cd:test_notify:{account_id}",
            limit=1,
            window_sec=cooldown_sec,
            now_ts=ts,
        ),
        "coupon_check_retry_after": app_state.limiter.get_retry_after(
            f"manual_cd:coupon_check:{account_id}",
            limit=1,
            window_sec=cooldown_sec,
            now_ts=ts,
        ),
        "coupon_claim_retry_after": app_state.limiter.get_retry_after(
            f"manual_cd:coupon_claim:{account_id}",
            limit=1,
            window_sec=cooldown_sec,
            now_ts=ts,
        ),
        "vehicle_check_retry_after": app_state.limiter.get_retry_after(
            f"manual_cd:vehicle_check:{account_id}",
            limit=1,
            window_sec=cooldown_sec,
            now_ts=ts,
        ),
        "manual_cooldown_sec": cooldown_sec,
        "manual_daily_used": daily_used,
        "manual_daily_limit": daily_limit,
        "server_now_ts": int(ts),
    }


def _enforce_manual_cooldown(
    app_state: Any,
    *,
    action: str,
    account_id: str,
    message: str,
) -> float:
    now_ts = float(now_shanghai(app_state.clock).timestamp())
    cooldown_sec = int(app_state.config.manual_cooldown_sec)
    if cooldown_sec > 0:
        allowed, retry_after = app_state.limiter.check_and_hit(
            f"manual_cd:{action}:{account_id}",
            limit=1,
            window_sec=cooldown_sec,
            now_ts=now_ts,
        )
        if not allowed:
            raise ServiceError(
                429,
                "manual_cooldown",
                f"{message}（请在 {retry_after} 秒后再试）",
                detail={
                    "retry_after": retry_after,
                    "action": action,
                    "cooldown_sec": cooldown_sec,
                    "server_now_ts": int(now_ts),
                },
            )
    return now_ts


@router.get("/me")
def get_me(
    request: Request,
    account: dict[str, Any] = Depends(require_user_any_legal),
) -> dict[str, Any]:
    """返回当前用户脱敏仪表盘摘要（含实时冷却余量与套餐有效期）。"""
    st = request.app.state
    account_id = str(account["id"])
    summary = st.account_svc.get_account_summary(account_id)
    summary["cooldowns"] = _build_cooldowns(st, account_id)
    return summary


@router.post("/legal/accept")
def accept_legal(
    req: LegalAcceptRequest,
    request: Request,
    account: dict[str, Any] = Depends(require_user_any_legal),
) -> dict[str, Any]:
    """老用户重新确认最新版合规与风险声明以解锁仪表盘操作。"""
    if not req.accepted:
        raise ServiceError(400, "legal_not_accepted", "请先勾选同意全部合规与风险声明")
    return request.app.state.account_svc.accept_legal(str(account["id"]), req.legal_version)


@router.put("/settings")
def update_settings(
    req: AccountSettingsUpdateRequest,
    request: Request,
    account: dict[str, Any] = Depends(require_user_latest_legal),
) -> dict[str, Any]:
    """增量更新偏好设置与通知渠道（留空保留原密文，仅 clear_* 擦除）。"""
    return request.app.state.account_svc.update_settings(str(account["id"]), req)


@router.put("/password")
def update_password(
    req: ChangePasswordRequest,
    request: Request,
    response: Response,
    account: dict[str, Any] = Depends(require_user_latest_legal),
) -> dict[str, Any]:
    """修改站内管理密码并用新 token_version 换发会话 Cookie，旧 Cookie 立即作废。"""
    st = request.app.state
    account_id = str(account["id"])
    new_tv = st.account_svc.change_password(account_id, req.old_password, req.new_password)
    set_user_session_cookie(response, st, account_id, new_tv)
    return {"ok": True, "token_version": new_tv}


@router.post("/rebind-json")
async def rebind_json(
    req: RebindJsonRequest,
    request: Request,
    account: dict[str, Any] = Depends(require_user_latest_legal),
) -> dict[str, Any]:
    """已登录用户粘贴最新迁移 JSON 恢复/更新自身凭据。"""
    st = request.app.state
    http_sess = get_http_session(request)
    return await asyncio.to_thread(
        st.account_svc.rebind_migration_json,
        str(account["id"]),
        req.raw_json,
        session=http_sess,
    )


@router.post("/lynkco/logout")
def lynkco_logout(
    request: Request,
    account: dict[str, Any] = Depends(require_user_any_legal),
) -> dict[str, Any]:
    """手动登出领克 App 托管凭据（保留平台账号、通知配置与历史日志，后台自动暂停）。"""
    st = request.app.state
    account_id = str(account["id"])
    summary = st.account_svc.logout_lynkco(account_id)
    summary["cooldowns"] = _build_cooldowns(st, account_id)
    return {"ok": True, "account": summary}


@router.post("/lynkco/check")
async def lynkco_check(
    request: Request,
    account: dict[str, Any] = Depends(require_user_any_legal),
) -> dict[str, Any]:
    """只读校验当前托管的领克 App 登录态是否仍在线（不签到、不发推送、不写运行日志）。"""
    st = request.app.state
    account_id = str(account["id"])
    now_ts = float(now_shanghai(st.clock).timestamp())
    allowed, retry_after = st.limiter.check_and_hit(
        f"lynkco_probe:{account_id}",
        limit=20,
        window_sec=3600,
        now_ts=now_ts,
    )
    if not allowed:
        raise ServiceError(
            429,
            "rate_limited",
            f"领克登录态检测过于频繁，请在 {retry_after} 秒后再试",
            detail={"retry_after": retry_after, "server_now_ts": int(now_ts)},
        )
    probe = await st.executor.probe_lynkco_session(account_id)
    summary = st.account_svc.get_account_summary(account_id)
    summary["cooldowns"] = _build_cooldowns(st, account_id)
    return {"lynkco_check": probe, "account": summary}


@router.post("/lynkco/geetest/init")
async def lynkco_geetest_init(
    req: LynkcoGeetestInitRequest,
    request: Request,
    account: dict[str, Any] = Depends(require_user_any_legal),
) -> dict[str, Any]:
    """已登录平台用户发起领克 App 极验 v4 滑块初始化（免邀请码、不重置平台密码）。"""
    st = request.app.state
    client_ip = resolve_client_ip(request)
    http_sess = get_http_session(request)
    return await asyncio.to_thread(
        st.auth_svc.init_geetest_for_account,
        str(account["id"]),
        req,
        client_ip,
        session=http_sess,
    )


@router.post("/lynkco/sms/send")
async def lynkco_sms_send(
    req: SmsSendRequest,
    request: Request,
    account: dict[str, Any] = Depends(require_user_any_legal),
) -> dict[str, Any]:
    """已登录平台用户完成滑块并发送领克 App 登录短信验证码。"""
    st = request.app.state
    client_ip = resolve_client_ip(request)
    http_sess = get_http_session(request)
    return await asyncio.to_thread(
        st.auth_svc.send_sms_for_account,
        str(account["id"]),
        req,
        client_ip,
        session=http_sess,
    )


@router.post("/lynkco/sms/complete")
async def lynkco_sms_complete(
    req: LynkcoSmsCompleteRequest,
    request: Request,
    account: dict[str, Any] = Depends(require_user_any_legal),
) -> dict[str, Any]:
    """已登录平台用户提交领克短信验证码并恢复领克 App 托管（强制核对同一领克 UID）。"""
    st = request.app.state
    account_id = str(account["id"])
    client_ip = resolve_client_ip(request)
    http_sess = get_http_session(request)
    await asyncio.to_thread(
        st.auth_svc.complete_sms_relogin_for_account,
        account_id,
        req,
        client_ip,
        session=http_sess,
    )
    summary = st.account_svc.get_account_summary(account_id)
    summary["cooldowns"] = _build_cooldowns(st, account_id)
    return {"ok": True, "account": summary}


@router.post("/lynkco/rebind-json")
async def lynkco_rebind_json(
    req: RebindJsonRequest,
    request: Request,
    account: dict[str, Any] = Depends(require_user_any_legal),
) -> dict[str, Any]:
    """已登录平台用户通过迁移 JSON 恢复领克 App 登录态（登录页弹窗/控制台通用）。"""
    st = request.app.state
    account_id = str(account["id"])
    http_sess = get_http_session(request)
    summary = await asyncio.to_thread(
        st.account_svc.rebind_migration_json,
        account_id,
        req.raw_json,
        session=http_sess,
    )
    summary["cooldowns"] = _build_cooldowns(st, account_id)
    return {"ok": True, "account": summary}


@router.post("/test-notify")
async def test_notify(
    request: Request,
    account: dict[str, Any] = Depends(require_user_latest_legal),
) -> dict[str, Any]:
    """发送脱敏测试推送（受 manual_cooldown_sec 冷却限制）。"""
    st = request.app.state
    account_id = str(account["id"])
    _enforce_manual_cooldown(
        st,
        action="test_notify",
        account_id=account_id,
        message="测试推送冷却中",
    )
    http_sess = get_http_session(request)
    res = await asyncio.to_thread(st.account_svc.test_notify, account_id, session=http_sess)
    cds = _build_cooldowns(st, account_id)
    res["cooldown"] = {
        "action": "test_notify",
        "cooldown_sec": cds["manual_cooldown_sec"],
        "retry_after_sec": cds["test_notify_retry_after"],
        "server_now_ts": cds["server_now_ts"],
    }
    return res


@router.post("/status-check")
async def status_check(
    request: Request,
    account: dict[str, Any] = Depends(require_user_latest_legal),
) -> dict[str, Any]:
    """只读查验线上签到状态、Co客积分、能量体、签到任务与分步诊断日志（不写防重锁、不发推送，受冷却限制）。"""
    st = request.app.state
    account_id = str(account["id"])
    _enforce_manual_cooldown(
        st,
        action="status_check",
        account_id=account_id,
        message="状态查询冷却中",
    )
    res = await st.executor.status_check(account_id)
    cds = _build_cooldowns(st, account_id)
    res["cooldown"] = {
        "action": "status_check",
        "cooldown_sec": cds["manual_cooldown_sec"],
        "retry_after_sec": cds["status_check_retry_after"],
        "server_now_ts": cds["server_now_ts"],
    }
    return res


@router.post("/run-now")
async def run_now(
    request: Request,
    account: dict[str, Any] = Depends(require_user_latest_legal),
) -> dict[str, Any]:
    """手动立即执行一次每日签到与分享（返回全量脱敏参数、步骤日志与冷却余量）。"""
    st = request.app.state
    account_id = str(account["id"])
    acct_status = str(account.get("status") or "")
    if acct_status == "lynkco_logged_out":
        raise ServiceError(
            409,
            "lynkco_logged_out",
            "当前已手动登出领克 App，请先点击「登录领克 App」后再执行手动任务",
        )
    if acct_status in ("auth_invalid", "disabled_by_admin"):
        raise ServiceError(
            409,
            "account_not_active",
            f"账号当前状态为 {acct_status}，无法执行手动任务",
        )

    now_ts = _enforce_manual_cooldown(
        st,
        action="run_now",
        account_id=account_id,
        message="手动执行冷却中",
    )
    today_cst = today_shanghai_str(st.clock)
    daily_limit = int(st.config.manual_daily_limit)
    allowed_daily, retry_after = st.limiter.check_and_hit(
        f"manual_daily:run_now:{today_cst}:{account_id}",
        limit=daily_limit,
        window_sec=86400,
        now_ts=now_ts,
    )
    if not allowed_daily:
        raise ServiceError(
            429,
            "manual_daily_limit_exceeded",
            f"今日手动执行次数已达上限（{daily_limit} 次/天），请明日再试",
            detail={"retry_after": retry_after, "server_now_ts": int(now_ts)},
        )

    outcome = await st.executor.execute_account(
        account_id,
        trigger_source="manual",
        force=True,
    )
    cds = _build_cooldowns(st, account_id)
    return {
        "mode": "run_now",
        "outcome_kind": outcome.outcome_kind,
        "sign_ok": outcome.sign_ok,
        "share_ok": outcome.share_ok,
        "already_signed": outcome.already_signed,
        "point_before": outcome.point_before,
        "point_after": outcome.point_after,
        "point_delta": outcome.point_delta,
        "continue_days": outcome.continue_days,
        "sign_card_number": outcome.sign_card_number,
        "growth_level": outcome.growth_level,
        "growth_value": outcome.growth_value,
        "growth_before_value": outcome.growth_before_value,
        "growth_delta": outcome.growth_delta,
        "summary": outcome.summary,
        "biz_date": outcome.biz_date,
        "executed_at": outcome.executed_at,
        "duration_ms": outcome.duration_ms,
        "energy_delay_sec": outcome.energy_delay_sec,
        "token_status": outcome.token_status,
        "sign_detail": outcome.sign_detail,
        "share_detail": outcome.share_detail,
        "tasks_before": outcome.tasks_before,
        "tasks_after": outcome.tasks_after,
        "steps": outcome.steps or [],
        "report_markdown": outcome.report_markdown,
        "notify_result": outcome.notify_result,
        "cooldown": {
            "action": "run_now",
            "cooldown_sec": cds["manual_cooldown_sec"],
            "retry_after_sec": cds["run_now_retry_after"],
            "daily_used": cds["manual_daily_used"],
            "daily_limit": cds["manual_daily_limit"],
            "server_now_ts": cds["server_now_ts"],
        },
    }


@router.post("/coupons/aftersale/check")
async def check_aftersale_coupons(
    request: Request,
    account: dict[str, Any] = Depends(require_user_latest_legal),
) -> dict[str, Any]:
    """只读巡检领券中心「售后服务」分类在架卡券（零领取写操作、零日志、零推送）。"""
    st = request.app.state
    account_id = str(account["id"])
    _enforce_manual_cooldown(
        st,
        action="coupon_check",
        account_id=account_id,
        message="售后券查询冷却中",
    )
    res = await st.executor.run_aftersale_coupons(
        account_id,
        dry_run=True,
        trigger_source="coupon_manual",
    )
    cds = _build_cooldowns(st, account_id)
    res["cooldown"] = {
        "action": "coupon_check",
        "cooldown_sec": cds["manual_cooldown_sec"],
        "retry_after_sec": cds["coupon_check_retry_after"],
        "server_now_ts": cds["server_now_ts"],
    }
    return res


@router.post("/coupons/aftersale/claim")
async def claim_aftersale_coupons(
    request: Request,
    account: dict[str, Any] = Depends(require_user_latest_legal),
) -> dict[str, Any]:
    """立即扫描并自动领取「售后服务」分类下免费未领新券（严禁消耗积分）。"""
    st = request.app.state
    account_id = str(account["id"])
    acct_status = str(account.get("status") or "")
    if acct_status == "lynkco_logged_out":
        raise ServiceError(
            409,
            "lynkco_logged_out",
            "当前已手动登出领克 App，请先点击「登录领克 App」后再领取售后服务券",
        )
    if acct_status in ("auth_invalid", "disabled_by_admin"):
        raise ServiceError(
            409,
            "account_not_active",
            f"账号当前状态为 {acct_status}，无法执行售后服务券领取",
        )

    now_ts = _enforce_manual_cooldown(
        st,
        action="coupon_claim",
        account_id=account_id,
        message="售后券领取冷却中",
    )
    today_cst = today_shanghai_str(st.clock)
    daily_limit = int(st.config.manual_daily_limit)
    allowed_daily, retry_after = st.limiter.check_and_hit(
        f"manual_daily:coupon_claim:{today_cst}:{account_id}",
        limit=daily_limit,
        window_sec=86400,
        now_ts=now_ts,
    )
    if not allowed_daily:
        raise ServiceError(
            429,
            "manual_daily_limit_exceeded",
            f"今日手动领取售后券次数已达上限（{daily_limit} 次/天），请明日再试",
            detail={"retry_after": retry_after, "server_now_ts": int(now_ts)},
        )

    res = await st.executor.run_aftersale_coupons(
        account_id,
        dry_run=False,
        trigger_source="coupon_manual",
    )
    cds = _build_cooldowns(st, account_id)
    res["cooldown"] = {
        "action": "coupon_claim",
        "cooldown_sec": cds["manual_cooldown_sec"],
        "retry_after_sec": cds["coupon_claim_retry_after"],
        "server_now_ts": cds["server_now_ts"],
    }
    return res


@router.post("/vehicle/snapshot")
async def fetch_vehicle_snapshot(
    request: Request,
    account: dict[str, Any] = Depends(require_user_latest_legal),
) -> dict[str, Any]:
    """只读抓取领克车辆档案、账户扩展参数与可选 GRIC 实时车况（严禁远程写控、不发推送、不写 run_logs）。"""
    st = request.app.state
    account_id = str(account["id"])
    acct_status = str(account.get("status") or "")
    if acct_status == "lynkco_logged_out":
        raise ServiceError(
            409,
            "lynkco_logged_out",
            "当前已手动登出领克 App，请先点击「登录领克 App」后再抓取车辆参数",
        )
    if acct_status in ("auth_invalid", "disabled_by_admin"):
        raise ServiceError(
            409,
            "account_not_active",
            f"账号当前状态为 {acct_status}，无法抓取车辆参数",
        )
    _enforce_manual_cooldown(
        st,
        action="vehicle_check",
        account_id=account_id,
        message="车辆参数查询冷却中",
    )
    res = await st.executor.run_vehicle_snapshot(account_id)
    cds = _build_cooldowns(st, account_id)
    res["cooldown"] = {
        "action": "vehicle_check",
        "cooldown_sec": cds["manual_cooldown_sec"],
        "retry_after_sec": cds["vehicle_check_retry_after"],
        "server_now_ts": cds["server_now_ts"],
    }
    return res


@router.post("/redeem-code")
def redeem_code(
    req: RedeemCodeRequest,
    request: Request,
    account: dict[str, Any] = Depends(require_user_latest_legal),
) -> dict[str, Any]:
    """已登录用户兑换 20 位加密注册码进行套餐续费或顺延。"""
    st = request.app.state
    account_id = str(account["id"])
    now_ts = float(now_shanghai(st.clock).timestamp())
    allowed, retry_after = st.limiter.check_and_hit(
        f"redeem_code:{account_id}",
        limit=15,
        window_sec=3600,
        now_ts=now_ts,
    )
    if not allowed:
        raise ServiceError(
            429,
            "rate_limited",
            f"兑换操作过于频繁，请在 {retry_after} 秒后再试",
            detail={"retry_after": retry_after, "server_now_ts": int(now_ts)},
        )
    res = st.account_svc.redeem_renewal_code(account_id, req.code)
    res["account"]["cooldowns"] = _build_cooldowns(st, account_id)
    return res


@router.post("/clear-today-lock")
def clear_today_lock(
    request: Request,
    account: dict[str, Any] = Depends(require_user_latest_legal),
) -> dict[str, Any]:
    """清除今日完成防重锁与自动重试计时器。"""
    request.app.state.account_svc.clear_today_lock(str(account["id"]))
    return {"ok": True}


@router.get("/logs")
def list_logs(
    request: Request,
    limit: int = Query(default=30, ge=1, le=100),
    account: dict[str, Any] = Depends(require_user_latest_legal),
) -> dict[str, Any]:
    """返回最近 N 条脱敏运行日志。"""
    logs = request.app.state.account_svc.list_logs(str(account["id"]), limit=limit)
    return {"logs": logs}


@router.post("/export-migration")
def export_migration(
    req: PasswordConfirmRequest,
    request: Request,
    account: dict[str, Any] = Depends(require_user_latest_legal),
) -> dict[str, Any]:
    """二次验密后导出用户自有迁移 JSON（绝不含服务端 system_secrets）。"""
    return request.app.state.account_svc.export_migration_json(str(account["id"]), req.password)


@router.delete("/me")
def destroy_me(
    req: PasswordConfirmRequest,
    request: Request,
    response: Response,
    account: dict[str, Any] = Depends(require_user_any_legal),
) -> dict[str, Any]:
    """二次验密后物理彻底销毁账号、日志与全部密文并清除会话 Cookie。"""
    st = request.app.state
    st.account_svc.destroy_account(str(account["id"]), req.password)
    clear_user_session_cookie(response, st)
    return {"ok": True, "destroyed": True}
