# -*- coding: utf-8 -*-
"""服务端路由包与共享认证/Cookie/客户端 IP 解析辅助函数。"""
from __future__ import annotations

import ipaddress
from typing import Any

from fastapi import Depends, Request, Response

from server.config import now_shanghai
from server.legal import LEGAL_VERSION
from server.services.errors import ServiceError

USER_COOKIE_NAME = "lky_user_session"
USER_VAULT_COOKIE_NAME = "lky_user_vault"
ADMIN_COOKIE_NAME = "lky_admin_session"
CSRF_COOKIE_NAME = "lky_csrf"

USER_COOKIE_TTL_SEC = 7 * 24 * 3600
ADMIN_COOKIE_TTL_SEC = 12 * 3600
ADMIN_COOKIE_REMEMBER_TTL_SEC = 7 * 24 * 3600


def is_trusted_proxy_peer(host: str) -> bool:
    """判断直连对端是否为本机测试客户端、回环地址或内网反代节点。"""
    cleaned = (host or "").strip().strip("[]")
    if not cleaned:
        return False
    if cleaned == "testclient":
        return True
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return bool(ip_obj.is_loopback or ip_obj.is_private)


def _parse_valid_ip(raw: str) -> str | None:
    cleaned = (raw or "").strip().strip("[]")
    if not cleaned or any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        return None
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        return None


def resolve_client_ip(request: Request) -> str:
    """安全解析客户端 IP：仅在直连对端为可信反代时采信 X-Real-IP / X-Forwarded-For 首跳。"""
    peer_host = request.client.host if request.client else ""
    if is_trusted_proxy_peer(peer_host):
        real_ip = _parse_valid_ip(request.headers.get("x-real-ip", ""))
        if real_ip:
            return real_ip
        xff = request.headers.get("x-forwarded-for", "")
        if xff:
            first_hop = _parse_valid_ip(xff.split(",", 1)[0])
            if first_hop:
                return first_hop
    return peer_host or "127.0.0.1"


def get_http_session(request: Request) -> Any:
    """从 app.state 获取注入的 HTTP Session（生产返回 None 由底层自建，测试返回 Mock）。"""
    factory = getattr(request.app.state, "session_factory", None)
    return factory() if factory is not None else None


def _set_auth_cookie(
    response: Response,
    *,
    name: str,
    payload: dict[str, Any],
    max_age: int,
    app_state: Any,
) -> None:
    token = app_state.crypto.sign_session(payload)
    response.set_cookie(
        key=name,
        value=token,
        max_age=max_age,
        httponly=True,
        samesite="lax",
        secure=bool(app_state.config.cookie_secure),
        path="/",
    )


def _clear_auth_cookie(response: Response, *, name: str, app_state: Any) -> None:
    response.delete_cookie(
        key=name,
        path="/",
        httponly=True,
        samesite="lax",
        secure=bool(app_state.config.cookie_secure),
    )


def set_user_session_cookie(
    response: Response,
    app_state: Any,
    account_id: str,
    token_version: int,
) -> None:
    """签发用户端 7 天 HttpOnly 会话 Cookie。"""
    now_ts = int(now_shanghai(app_state.clock).timestamp())
    _set_auth_cookie(
        response,
        name=USER_COOKIE_NAME,
        payload={
            "role": "user",
            "sub": account_id,
            "tv": int(token_version),
            "exp": now_ts + USER_COOKIE_TTL_SEC,
        },
        max_age=USER_COOKIE_TTL_SEC,
        app_state=app_state,
    )


def set_user_vault_cookie(
    response: Response,
    app_state: Any,
    account_id: str,
    token_version: int,
    priv_raw: bytes,
) -> None:
    """签发用户隐私库私钥 HttpOnly 会话 Cookie（7 天，与用户登录会话同生命周期）。"""
    wrapped = app_state.crypto.wrap_session_vault_key(
        priv_raw,
        account_id=account_id,
        token_version=int(token_version),
    )
    response.set_cookie(
        key=USER_VAULT_COOKIE_NAME,
        value=wrapped,
        max_age=USER_COOKIE_TTL_SEC,
        httponly=True,
        samesite="lax",
        secure=bool(app_state.config.cookie_secure),
        path="/",
    )


def clear_user_vault_cookie(response: Response, app_state: Any) -> None:
    """清除用户隐私库私钥 Cookie。"""
    _clear_auth_cookie(response, name=USER_VAULT_COOKIE_NAME, app_state=app_state)


def clear_user_session_cookie(response: Response, app_state: Any) -> None:
    """清除用户端会话 Cookie 并同步清除用户隐私库私钥 Cookie。"""
    _clear_auth_cookie(response, name=USER_COOKIE_NAME, app_state=app_state)
    clear_user_vault_cookie(response, app_state)


def get_user_vault_private_key(
    request: Request,
    account: dict[str, Any],
) -> bytes | None:
    """从当前请求 Cookie 解包并校验当前用户的 32 字节隐私库私钥，缺失或失效返回 None。"""
    cookie_val = request.cookies.get(USER_VAULT_COOKIE_NAME) or ""
    if not cookie_val:
        return None
    return request.app.state.crypto.unwrap_session_vault_key(
        cookie_val,
        account_id=str(account["id"]),
        token_version=int(account["token_version"]),
    )


def set_admin_session_cookie(
    response: Response,
    app_state: Any,
    *,
    remember_me: bool = False,
) -> int:
    """签发管理员端 HttpOnly 会话 Cookie（默认 12 小时；勾选保持登录时为 7 天）。"""
    ttl_sec = ADMIN_COOKIE_REMEMBER_TTL_SEC if remember_me else ADMIN_COOKIE_TTL_SEC
    now_ts = int(now_shanghai(app_state.clock).timestamp())
    _set_auth_cookie(
        response,
        name=ADMIN_COOKIE_NAME,
        payload={
            "role": "admin",
            "sub": "admin",
            "tv": 1,
            "exp": now_ts + ttl_sec,
        },
        max_age=ttl_sec,
        app_state=app_state,
    )
    return ttl_sec


def clear_admin_session_cookie(response: Response, app_state: Any) -> None:
    """清除管理员端会话 Cookie。"""
    _clear_auth_cookie(response, name=ADMIN_COOKIE_NAME, app_state=app_state)


def _authenticate_user_cookie(
    request: Request,
    *,
    require_latest_legal: bool,
) -> dict[str, Any]:
    app_state = request.app.state
    cookie_val = request.cookies.get(USER_COOKIE_NAME) or ""
    if not cookie_val:
        raise ServiceError(401, "unauthorized", "请先登录后再访问")

    now_ts = int(now_shanghai(app_state.clock).timestamp())
    payload = app_state.crypto.verify_session(cookie_val, now_ts=now_ts)
    if not isinstance(payload, dict) or payload.get("role") != "user":
        raise ServiceError(401, "unauthorized", "登录态无效或已过期，请重新登录")

    account_id = str(payload.get("sub") or "").strip()
    tv = payload.get("tv")
    if not account_id or isinstance(tv, bool) or not isinstance(tv, int):
        raise ServiceError(401, "unauthorized", "无效的会话凭证")

    row = app_state.account_svc.get_account_row(account_id)
    if row is None or int(row["token_version"]) != tv:
        raise ServiceError(401, "session_revoked", "登录凭证已失效或已修改密码，请重新登录")

    if require_latest_legal and str(row.get("legal_accepted_version") or "") != LEGAL_VERSION:
        raise ServiceError(
            403,
            "legal_reconsent_required",
            f"合规与风险声明已更新至 {LEGAL_VERSION}，请阅读并确认新版条款后继续操作",
        )
    return row


def require_user_any_legal(request: Request) -> dict[str, Any]:
    """鉴权依赖：允许旧版本合规声明账号访问（用于 /me、/legal/accept、DELETE /me）。"""
    return _authenticate_user_cookie(request, require_latest_legal=False)


def require_user_latest_legal(request: Request) -> dict[str, Any]:
    """鉴权依赖：强校验用户已确认最新合规声明版本（决策 2A）。"""
    return _authenticate_user_cookie(request, require_latest_legal=True)


def require_admin_session(request: Request) -> dict[str, Any]:
    """管理员会话鉴权依赖，严格隔离 lky_admin_session Cookie。"""
    app_state = request.app.state
    cookie_val = request.cookies.get(ADMIN_COOKIE_NAME) or ""
    if not cookie_val:
        raise ServiceError(401, "admin_unauthorized", "请先使用管理员令牌登录")

    now_ts = int(now_shanghai(app_state.clock).timestamp())
    payload = app_state.crypto.verify_session(cookie_val, now_ts=now_ts)
    if (
        not isinstance(payload, dict)
        or payload.get("role") != "admin"
        or payload.get("sub") != "admin"
        or payload.get("tv") != 1
    ):
        raise ServiceError(401, "admin_unauthorized", "管理员会话已失效，请重新登录")
    return payload


CurrentAccountAnyLegal = Depends(require_user_any_legal)
CurrentAccountStrict = Depends(require_user_latest_legal)
CurrentAdmin = Depends(require_admin_session)
