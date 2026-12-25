# -*- coding: utf-8 -*-
"""认证接入、极验滑块、短信登录、迁移 JSON 导入与站内登录/登出路由。"""
from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Request, Response

from server.models import (
    GeetestInitRequest,
    ImportJsonRequest,
    InviteCheckRequest,
    LoginRequest,
    SmsCompleteRequest,
    SmsSendRequest,
)
from server.routers import (
    clear_user_session_cookie,
    get_http_session,
    resolve_client_ip,
    set_user_session_cookie,
    set_user_vault_cookie,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])


@router.post("/invite/check")
def check_invite(req: InviteCheckRequest, request: Request) -> dict[str, Any]:
    """预检邀请码有效性与剩余可用次数。"""
    client_ip = resolve_client_ip(request)
    return request.app.state.auth_svc.check_invite(req.code, client_ip)


@router.post("/geetest/init")
async def geetest_init(req: GeetestInitRequest, request: Request) -> dict[str, Any]:
    """初始化极验 v4 验证会话，校验合规版本、邀请码与剩余名额。"""
    st = request.app.state
    client_ip = resolve_client_ip(request)
    http_sess = get_http_session(request)
    return await asyncio.to_thread(
        st.auth_svc.init_geetest,
        req,
        client_ip,
        session=http_sess,
    )


@router.post("/sms/send")
async def sms_send(req: SmsSendRequest, request: Request) -> dict[str, Any]:
    """校验极验滑块凭证并发送领克登录短信验证码。"""
    st = request.app.state
    client_ip = resolve_client_ip(request)
    http_sess = get_http_session(request)
    return await asyncio.to_thread(
        st.auth_svc.send_sms,
        req,
        client_ip,
        session=http_sess,
    )


@router.post("/sms/complete")
async def sms_complete(
    req: SmsCompleteRequest,
    request: Request,
    response: Response,
) -> dict[str, Any]:
    """完成短信验证码登录并签发 lky_user_session Cookie。"""
    st = request.app.state
    client_ip = resolve_client_ip(request)
    http_sess = get_http_session(request)
    res = await asyncio.to_thread(
        st.auth_svc.complete_sms_login,
        req,
        client_ip,
        session=http_sess,
    )
    vault_priv_raw = res.pop("vault_priv_raw", None)
    set_user_session_cookie(response, st, res["account_id"], int(res["token_version"]))
    if isinstance(vault_priv_raw, (bytes, bytearray)) and len(vault_priv_raw) == 32:
        set_user_vault_cookie(
            response, st, res["account_id"], int(res["token_version"]), bytes(vault_priv_raw)
        )
    return res


@router.post("/import-json")
async def import_json(
    req: ImportJsonRequest,
    request: Request,
    response: Response,
) -> dict[str, Any]:
    """通过迁移 JSON + 自定义站内用户名注册托管并签发会话 Cookie。"""
    st = request.app.state
    client_ip = resolve_client_ip(request)
    http_sess = get_http_session(request)
    res = await asyncio.to_thread(
        st.auth_svc.import_migration_json,
        req,
        client_ip,
        session=http_sess,
    )
    vault_priv_raw = res.pop("vault_priv_raw", None)
    set_user_session_cookie(response, st, res["account_id"], int(res["token_version"]))
    if isinstance(vault_priv_raw, (bytes, bytearray)) and len(vault_priv_raw) == 32:
        set_user_vault_cookie(
            response, st, res["account_id"], int(res["token_version"]), bytes(vault_priv_raw)
        )
    return res


@router.post("/login")
async def login_password(
    req: LoginRequest,
    request: Request,
    response: Response,
) -> dict[str, Any]:
    """使用手机号或站内用户名 + 管理密码登录，签发会话 Cookie 并执行一次只读领克登录态校验。"""
    st = request.app.state
    client_ip = resolve_client_ip(request)
    res = st.auth_svc.login_with_password(req, client_ip)
    vault_priv_raw = res.pop("vault_priv_raw", None)
    set_user_session_cookie(response, st, res["account_id"], int(res["token_version"]))
    if isinstance(vault_priv_raw, (bytes, bytearray)) and len(vault_priv_raw) == 32:
        set_user_vault_cookie(
            response, st, res["account_id"], int(res["token_version"]), bytes(vault_priv_raw)
        )
    probe = await st.executor.probe_lynkco_session(res["account_id"])
    if probe.get("status"):
        res["status"] = str(probe["status"])
    res["need_lynkco_login"] = bool(probe.get("need_lynkco_login"))
    res["lynkco_check"] = probe
    return res


@router.post("/logout")
def logout(request: Request, response: Response) -> dict[str, Any]:
    """清除当前用户会话 Cookie。"""
    clear_user_session_cookie(response, request.app.state)
    return {"ok": True}
