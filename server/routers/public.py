# -*- coding: utf-8 -*-
"""公开元信息与容器健康检查路由。"""
from __future__ import annotations

import sqlite3
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from server.legal import (
    REMOTE_CONTROL_DISCLAIMER_VERSION,
    REMOTE_CONTROL_DISCLAIMER_WAIT_SEC,
    get_legal_document,
)
from server.version import APP_VERSION

router = APIRouter(prefix="/api", tags=["public"])


def _is_truthy(raw: str) -> bool:
    return str(raw or "").strip().lower() in ("1", "true", "yes", "on")


@router.get("/public/info")
def get_public_info(request: Request) -> dict[str, Any]:
    """返回站点运行模式、名额余量、密钥就绪态、公告与合规条款全文。"""
    st = request.app.state
    with st.db.connect() as conn:
        accounts_count = int(conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0])
        smap = st.db.get_settings_map(
            ("max_accounts", "scheduler_paused", "announcement", "require_invite_code", "remote_control_enabled"),
            conn=conn,
        )
        secrets_status = st.secrets_svc.get_status(conn=conn)

    raw_max = smap.get("max_accounts", "")
    try:
        max_accounts = max(1, int(raw_max)) if raw_max else int(st.config.max_accounts)
    except ValueError:
        max_accounts = int(st.config.max_accounts)
    if "require_invite_code" in smap:
        require_invite = _is_truthy(smap["require_invite_code"])
    else:
        require_invite = bool(st.config.require_invite_code)
    scheduler_paused = _is_truthy(smap.get("scheduler_paused", "0"))
    announcement = smap.get("announcement", "")
    remote_control_enabled = _is_truthy(smap.get("remote_control_enabled", "0"))

    return {
        "run_mode": st.config.run_mode,
        "require_invite_code": require_invite,
        "accounts_count": accounts_count,
        "max_accounts": max_accounts,
        "remaining_slots": max(0, max_accounts - accounts_count),
        "secrets_ready": bool(secrets_status.get("configured")),
        "scheduler_paused": scheduler_paused,
        "announcement": announcement,
        "legal": get_legal_document(),
        "allow_custom_time": st.config.run_mode == "self_hosted",
        "manual_cooldown_sec": st.config.manual_cooldown_sec,
        "manual_daily_limit": st.config.manual_daily_limit,
        "remote_control_enabled": remote_control_enabled,
        "remote_control_disclaimer_version": REMOTE_CONTROL_DISCLAIMER_VERSION,
        "remote_control_disclaimer_wait_sec": REMOTE_CONTROL_DISCLAIMER_WAIT_SEC,
    }


@router.get("/health")
def get_health(request: Request) -> JSONResponse:
    """检查 SQLite 可读性与后台调度器状态。"""
    st = request.app.state
    try:
        with st.db.connect() as conn:
            conn.execute("SELECT 1").fetchone()
            scheduler_paused = _is_truthy(st.db.get_setting("scheduler_paused", "0", conn=conn))
            secrets_ready = bool(st.secrets_svc.get_status(conn=conn).get("configured"))
    except sqlite3.Error:
        return JSONResponse(
            status_code=503,
            content={"ok": False, "db_ok": False, "error": "database_unavailable"},
        )

    ota_svc = getattr(st, "ota_svc", None)
    runtime_mode = ota_svc.runtime_mode if ota_svc is not None else "source"
    return JSONResponse(
        status_code=200,
        content={
            "ok": True,
            "db_ok": True,
            "version": APP_VERSION,
            "runtime_mode": runtime_mode,
            "run_mode": st.config.run_mode,
            "scheduler_running": st.scheduler.is_running(),
            "scheduler_paused": scheduler_paused,
            "secrets_ready": secrets_ready,
        },
    )
