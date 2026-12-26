# -*- coding: utf-8 -*-
"""
单账号异步任务执行器与协议错误分类模块：
- 内存按 `(event_loop, account_id)` 维护互斥 `asyncio.Lock`，杜绝定时/手动并发双刷 `refreshToken`；
- `refresh_token` 续期成功后立即在 `BEGIN IMMEDIATE` 事务中原子回写加密凭据（AAD: `accounts:<id>:<col>`）；
- 严格区分上游网关/网络异常（`gateway_error`）与单用户 HTTP 200 业务鉴权失效（`per_user_auth_invalid`，且对缓存 token 补试 1 次强刷）；
- 仅当签到与已启用的分享全部成功时才落 `last_success_date = biz_date`；部分失败或网关异常按东八区日期安排单次 30 分钟重试，重试耗尽后推送脱敏报告；
- `run_logs` 每账号滚动保留最近 30 条，所有摘要、`auth_invalid_reason` 与通知文本全量经 `redact_text` 脱敏；
- 所有同步 `requests` 调用经 `asyncio.to_thread(...)` 执行，不阻塞事件循环。
"""
from __future__ import annotations

import ast
import asyncio
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
import json
import sqlite3
import threading
import time
from typing import Any, Callable
import weakref

import requests

from server.config import ServerConfig, now_shanghai, today_shanghai_str
from server.crypto import (
    USER_VAULT_DATA_PREFIX,
    CryptoBox,
    seal_user_vault_data,
    unseal_user_vault_data,
)
from server.db import Database
from server.legal import REMOTE_CONTROL_DISCLAIMER_VERSION
from server.models import (
    DeparturePlanSaveRequest,
    compute_departure_schedule_window,
    default_departure_plan,
    has_departure_cloud_actions,
    is_departure_cloud_enabled,
    load_departure_plan,
)
from server.services.app_secrets import AppSecretsService
from server.services.errors import (
    NOTIFY_CONFIG_COLUMN,
    NOTIFY_CONFIG_TABLE,
    ServiceError,
)
from src.lynkco import login as lynkco_login
from src.lynkco.common import mask_sensitive, redact_text, register_secret_value
from src.lynkco.coupon import (
    DEFAULT_CLAIM_INTERVAL_SEC,
    LynkCoAftersaleCouponClient,
    scan_and_claim_aftersale_coupons,
)
from src.lynkco.daily_tasks import run_daily_tasks, run_status_only
from src.lynkco.vehicle import (
    REMOTE_CONTROL_ACTIONS,
    execute_gric_remote_control,
    fetch_gric_charging_records,
    fetch_gric_driving_trips,
    fetch_gric_trip_trackpoints,
    fetch_vehicle_and_profile_snapshot,
    poll_gric_remote_control_result,
    set_gric_travel_plan,
)
from src.lynkco.notify import (
    _extract_growth,
    _extract_point,
    _extract_tasks,
    build_aftersale_coupon_markdown_report,
    build_markdown_report,
    format_task_progress,
    send_notifications_for_account,
)
from src.lynkco.sign import LynkCoSignClient

_RUN_LOGS_RETENTION = 30
_REMOTE_CONTROL_LOGS_RETENTION = 30


def _build_departure_cloud_actions(plan: Mapping[str, Any]) -> list[tuple[str, dict[str, Any], str]]:
    """根据预约出行配置构造云端定时舒适控制动作序列（空调/极速升/降温、座椅加热/通风、方向盘加热、除霜、座舱通风）。"""
    dur = int(plan.get("duration_min") or 15)
    temp = float(plan.get("temperature") or 22.0)
    actions: list[tuple[str, dict[str, Any], str]] = []
    if plan.get("ac_enabled"):
        ac_mode = str(plan.get("ac_mode") or "normal")
        if ac_mode == "rapid_warm":
            actions.append(("rapid_warm", {"enable": True, "duration_min": dur}, "极速升温"))
        elif ac_mode == "rapid_cool":
            actions.append(("rapid_cool", {"enable": True, "duration_min": dur}, "极速降温"))
        else:
            actions.append(("climate_start", {"temperature": temp, "duration_min": dur}, f"远程空调 {temp:.1f}°C"))
    for col, seat, label in (
        ("seat_heat_driver_level", "driver", "主驾座椅加热"),
        ("seat_heat_passenger_level", "passenger", "副驾座椅加热"),
    ):
        lv = int(plan.get(col) or 0)
        if lv > 0:
            actions.append(("seat_heat", {"seat": seat, "level": lv, "duration_min": dur}, f"{label} {lv}档"))
    for col, seat, label in (
        ("seat_vent_driver_level", "driver", "主驾座椅通风"),
        ("seat_vent_passenger_level", "passenger", "副驾座椅通风"),
    ):
        lv = int(plan.get(col) or 0)
        if lv > 0:
            actions.append(("seat_ventilation", {"seat": seat, "level": lv, "duration_min": dur}, f"{label} {lv}档"))
    if plan.get("steering_heat"):
        actions.append(("steering_heat", {"enable": True, "duration_min": dur}, "方向盘加热"))
    if plan.get("defrost"):
        actions.append(("defrost", {"enable": True, "duration_min": dur}, "前风挡除霜"))
    if plan.get("cabin_ventilation"):
        actions.append(("cabin_ventilation", {"enable": True, "duration_min": dur}, "座舱通风"))
    return actions
_RETRY_DELAY_SEC = 1800
_COUPON_SEEN_LIMIT = 200
_COUPON_LAST_CLAIMED_LIMIT = 10
_NOTIFY_SECRET_KEYS = ("barkKey", "feishuWebhook", "dingtalkWebhook", "wecomWebhook")
_CREDENTIAL_ONLY_KEYS = frozenset(
    {
        "token",
        "accesstoken",
        "access_token",
        "refreshtoken",
        "refresh_token",
        "appsecret",
        "app_secret",
        "nativeappsecret",
        "native_app_secret",
        "nativeappcode",
        "native_app_code",
        "loginappcode",
        "login_app_code",
        "gricsecret",
        "gric_secret",
        "lynkcoappsecret",
        "lynkco_appsecret",
        "gricjwt",
        "gric_jwt",
        "new_gric_jwt",
        "accesscode",
        "access_code",
        "password",
        "pin_code",
        "pincode",
        "pin",
        "authorization",
        "x_signature",
        "x_ca_signature",
    }
)

_GATEWAY_KEYWORDS = (
    "invalidsignature",
    "invalidappkey",
    "invalidappcode",
    "invalidtimestamp",
    "expiredtimestamp",
    "invalid signature",
    "invalid appkey",
    "signature does not match",
    "waf",
    "too many requests",
    "throttl",
    "bad gateway",
    "service unavailable",
    "gateway timeout",
    "gateway error",
    "internal error",
    "internal server error",
    "server error",
    "system error",
    "system busy",
    "forbidden",
    "接口未返回有效 json",
    "not json",
    "expecting value",
    "缺少必需的签名密钥",
    "签名失败",
    "签名错误",
    "签名无效",
    "签名校验",
    "网关错误",
    "网关异常",
    "网关超时",
    "限流",
    "内部错误",
    "系统错误",
    "系统繁忙",
    "系统异常",
    "服务错误",
    "服务异常",
    "服务不可用",
    "服务器错误",
    "服务器繁忙",
)

_AUTH_INVALID_CODES = frozenset(
    {
        "401",
        "10001",
        "10002",
        "40001",
        "user-not-login",
        "user-login-invalid-expired",
        "token_invalid",
        "token_expired",
        "unauthorized",
        "auth_invalid",
        "invalid_token",
        "not_login",
        "session_expired",
        "kick_out",
        "relogin",
    }
)

_AUTH_INVALID_KEYWORDS = (
    "token",
    "refresh",
    "unauthorized",
    "not login",
    "expired",
    "kick",
    "relogin",
    "session",
    "credential",
    "过期",
    "失效",
    "无效",
    "未登录",
    "重新登录",
    "顶下线",
    "其他设备",
    "异地",
    "被踢",
    "下线",
    "鉴权",
    "认证失败",
    "凭据",
)


class _GatewayHttpError(requests.HTTPError):
    """上游 HTTP 状态码异常（403/429/5xx 或 API 网关错误头）。"""


class _AccountDeletedDuringExecution(Exception):
    """账号在异步协议调用期间已被物理销毁。"""


class _ObservedSession:
    """透传 `requests.Session` 并在 HTTP 403/429/5xx、网关错误头或刷新接口服务端错误码时抛出 `_GatewayHttpError`。"""

    def __init__(self, inner: Any) -> None:
        self._inner = inner

    @staticmethod
    def _inspect_response(url: str, resp: Any) -> Any:
        headers = getattr(resp, "headers", None)
        if isinstance(headers, Mapping):
            ca_err = str(
                headers.get("X-Ca-Error-Message") or headers.get("x-ca-error-message") or ""
            ).strip()
            if ca_err and _has_gateway_keyword(ca_err):
                raise _GatewayHttpError(f"网关错误头 X-Ca-Error-Message: {ca_err}", response=resp)

        status = getattr(resp, "status_code", None)
        if isinstance(status, int) and (status in (403, 429) or status >= 500):
            raise _GatewayHttpError(f"上游网关返回 HTTP {status}", response=resp)

        if isinstance(status, int) and status == 200 and "/auth/login/refresh" in str(url):
            raw_text = getattr(resp, "text", None)
            if isinstance(raw_text, str) and raw_text.strip():
                try:
                    payload = json.loads(raw_text)
                except ValueError:
                    payload = None
                if isinstance(payload, Mapping) and payload.get("code") != "success":
                    err_kind, reason = _classify_payload_dict(payload, ())
                    if err_kind == "gateway_error":
                        raise _GatewayHttpError(
                            f"刷新接口 HTTP 200 返回网关/服务端异常: {reason}", response=resp
                        )
        return resp

    def request(self, method: str, url: str, *args: Any, **kwargs: Any) -> Any:
        resp = self._inner.request(method, url, *args, **kwargs)
        return self._inspect_response(url, resp)

    def get(self, url: str, *args: Any, **kwargs: Any) -> Any:
        resp = self._inner.get(url, *args, **kwargs)
        return self._inspect_response(url, resp)

    def post(self, url: str, *args: Any, **kwargs: Any) -> Any:
        resp = self._inner.post(url, *args, **kwargs)
        return self._inspect_response(url, resp)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


@dataclass
class ExecutionOutcome:
    """单账号单次任务执行结果。"""

    outcome_kind: str
    sign_ok: bool
    share_ok: bool | None
    point_before: str
    point_after: str
    continue_days: int | None
    growth_level: str
    growth_value: str
    summary: str
    biz_date: str
    notify_result: dict[str, Any] | None = None
    executed_at: str = ""
    duration_ms: int = 0
    already_signed: bool = False
    point_delta: int | None = None
    growth_before_value: str = "?"
    growth_delta: int | None = None
    sign_card_number: int | None = None
    token_status: dict[str, Any] | None = None
    sign_detail: dict[str, Any] | None = None
    share_detail: dict[str, Any] | None = None
    energy_delay_sec: int = 0
    tasks_before: list[dict[str, Any]] | None = None
    tasks_after: list[dict[str, Any]] | None = None
    steps: list[dict[str, Any]] | None = None
    report_markdown: str = ""


def _has_gateway_keyword(text: str) -> bool:
    lowered = str(text or "").lower()
    return any(kw in lowered for kw in _GATEWAY_KEYWORDS)


def _has_auth_invalid_signal(code_str: str, msg_str: str) -> bool:
    code_lower = code_str.strip().lower()
    if code_lower in _AUTH_INVALID_CODES:
        return True
    msg_lower = msg_str.strip().lower()
    return any(kw in msg_lower for kw in _AUTH_INVALID_KEYWORDS)


def _is_response_ok(payload: Mapping[str, Any]) -> bool:
    if payload.get("success") is True:
        return True
    code = payload.get("code")
    if code is not None and str(code).strip().lower() in ("success", "200", "0"):
        return True
    return False


def _safe_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _mask_device_id(device_id: str) -> str:
    cleaned = str(device_id or "").strip()
    if not cleaned:
        return "--"
    if len(cleaned) <= 8:
        return "****"
    return f"{cleaned[:4]}****{cleaned[-4:]}"


def _expires_in_sec(expire_at: Any, now_ts: float) -> int | None:
    raw = _safe_int(expire_at)
    if raw is None or raw <= 0:
        return None
    exp_sec = raw / 1000.0 if raw > 10_000_000_000 else float(raw)
    return max(0, int(exp_sec - now_ts))


def _compute_point_delta(before: str, after: str) -> int | None:
    b_int = _safe_int(before)
    a_int = _safe_int(after)
    if b_int is None or a_int is None:
        return None
    return a_int - b_int


def _serialize_detail_json(detail: Mapping[str, Any] | None, extra_secrets: tuple[str, ...]) -> str:
    if not detail:
        return ""
    redacted = _redact_obj(dict(detail), extra_secrets)
    text = json.dumps(redacted, ensure_ascii=False, separators=(",", ":"))
    if len(text.encode("utf-8")) > 16000:
        compact = {
            "mode": redacted.get("mode"),
            "duration_ms": redacted.get("duration_ms"),
            "point_delta": redacted.get("point_delta"),
            "token_status": redacted.get("token_status"),
            "sign_detail": redacted.get("sign_detail"),
            "share_detail": redacted.get("share_detail"),
            "counts": redacted.get("counts"),
            "claimed": (redacted.get("claimed") or [])[:10],
            "steps": (redacted.get("steps") or [])[:12],
        }
        text = json.dumps(compact, ensure_ascii=False, separators=(",", ":"))[:15000]
    return text


def _load_coupon_state(raw: Any) -> dict[str, Any]:
    default_state: dict[str, Any] = {
        "seen_ids": {},
        "total_claimed_count": 0,
        "last_claimed_items": [],
        "retry_after_ts": None,
    }
    if not raw:
        return default_state
    try:
        parsed = json.loads(str(raw))
    except (ValueError, TypeError):
        return default_state
    if not isinstance(parsed, dict):
        return default_state
    seen = parsed.get("seen_ids")
    if isinstance(seen, dict):
        default_state["seen_ids"] = {
            str(k): (dict(v) if isinstance(v, Mapping) else {"status": str(v), "ts": 0})
            for k, v in seen.items()
            if str(k).strip()
        }
    total = _safe_int(parsed.get("total_claimed_count"))
    default_state["total_claimed_count"] = max(0, total or 0)
    items = parsed.get("last_claimed_items")
    if isinstance(items, list):
        default_state["last_claimed_items"] = [
            dict(it) for it in items if isinstance(it, Mapping)
        ][:_COUPON_LAST_CLAIMED_LIMIT]
    retry_after = _safe_int(parsed.get("retry_after_ts"))
    default_state["retry_after_ts"] = retry_after if retry_after and retry_after > 0 else None
    return default_state


def _dump_coupon_state(state_obj: Mapping[str, Any]) -> str:
    raw_seen = state_obj.get("seen_ids")
    seen_items: list[tuple[str, dict[str, Any]]] = []
    if isinstance(raw_seen, Mapping):
        for k, v in raw_seen.items():
            key = str(k).strip()
            if not key:
                continue
            entry = dict(v) if isinstance(v, Mapping) else {"status": str(v), "ts": 0}
            seen_items.append((key, entry))
    seen_items.sort(key=lambda kv: _safe_int(kv[1].get("ts")) or 0, reverse=True)
    pruned_seen = dict(seen_items[:_COUPON_SEEN_LIMIT])

    raw_last = state_obj.get("last_claimed_items")
    last_claimed = (
        [dict(it) for it in raw_last if isinstance(it, Mapping)][:_COUPON_LAST_CLAIMED_LIMIT]
        if isinstance(raw_last, list)
        else []
    )
    normalized = {
        "seen_ids": pruned_seen,
        "total_claimed_count": max(0, _safe_int(state_obj.get("total_claimed_count")) or 0),
        "last_claimed_items": last_claimed,
        "retry_after_ts": _safe_int(state_obj.get("retry_after_ts")),
    }
    return json.dumps(normalized, ensure_ascii=False, separators=(",", ":"))


def _redact_obj(value: Any, extra_secrets: tuple[str, ...]) -> Any:
    """递归对 dict/list/tuple 中全部字符串与敏感键执行脱敏。"""
    masked = mask_sensitive(value)
    if isinstance(masked, dict):
        return {k: _redact_obj(v, extra_secrets) for k, v in masked.items()}
    if isinstance(masked, list):
        return [_redact_obj(item, extra_secrets) for item in masked]
    if isinstance(masked, tuple):
        return tuple(_redact_obj(item, extra_secrets) for item in masked)
    if isinstance(masked, str):
        return redact_text(masked, extra_secrets=extra_secrets)
    return masked


def _scrub_credentials_only(value: Any, extra_secrets: tuple[str, ...]) -> Any:
    """
    仅剥离凭据/密钥字段与已知密文字符串，完整保留车主本人的车辆档案、VIN、车牌、GPS、
    行车日志与个人资料等未脱敏业务字段（数据将经用户 X25519 公钥封存，管理员不可见）。
    """
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for k, v in value.items():
            norm_k = str(k).replace("-", "_").lower()
            if norm_k in _CREDENTIAL_ONLY_KEYS:
                continue
            out[str(k)] = _scrub_credentials_only(v, extra_secrets)
        return out
    if isinstance(value, list):
        return [_scrub_credentials_only(item, extra_secrets) for item in value]
    if isinstance(value, tuple):
        return [_scrub_credentials_only(item, extra_secrets) for item in value]
    if isinstance(value, str):
        cleaned = value
        for sec in sorted((s for s in extra_secrets if isinstance(s, str) and len(s) >= 6), key=len, reverse=True):
            if sec in cleaned:
                cleaned = cleaned.replace(sec, "***")
        return cleaned
    return value


def _sanitize_rc_params(params: Mapping[str, Any] | None) -> dict[str, Any]:
    """清洗控车审计日志参数，严禁任何 pin/password/secret/token 字段落库。"""
    if not isinstance(params, Mapping):
        return {}
    cleaned: dict[str, Any] = {}
    for k, v in params.items():
        key_str = str(k)
        lowered = key_str.replace("-", "_").lower()
        if any(bad in lowered for bad in ("pin", "password", "secret", "token")):
            continue
        cleaned[key_str] = v
    return cleaned


def _iter_exception_chain(exc: BaseException) -> list[BaseException]:
    chain: list[BaseException] = []
    seen: set[int] = set()
    stack: list[BaseException] = [exc]
    while stack:
        cur = stack.pop(0)
        if id(cur) in seen:
            continue
        seen.add(id(cur))
        chain.append(cur)
        if cur.__cause__ is not None:
            stack.append(cur.__cause__)
        if cur.__context__ is not None:
            stack.append(cur.__context__)
    return chain


def _extract_embedded_refresh_payload(raw_text: str) -> Mapping[str, Any] | None:
    """从 `login.py` 抛出的 `refreshToken 续期失败，接口返回: {...}` 异常中安全解析响应字典。"""
    marker = "接口返回:"
    idx = raw_text.find(marker)
    if idx < 0:
        return None
    start = raw_text.find("{", idx + len(marker))
    if start < 0:
        return None

    depth = 0
    in_quote: str | None = None
    escaped = False
    end = -1
    limit = min(len(raw_text), start + 8192)
    for pos in range(start, limit):
        ch = raw_text[pos]
        if in_quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in ("'", '"'):
            in_quote = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                end = pos
                break
    if end < 0:
        return None

    try:
        parsed = ast.literal_eval(raw_text[start : end + 1])
    except (ValueError, SyntaxError, TypeError, MemoryError):
        return None
    return parsed if isinstance(parsed, Mapping) else None


def _classify_exception(exc: BaseException, extra_secrets: tuple[str, ...]) -> tuple[str, str]:
    """将协议/网络异常分类为 `gateway_error` 或 `per_user_auth_invalid`，并脱敏返回说明。"""
    chain = _iter_exception_chain(exc)
    raw_combined = " | ".join(str(item) for item in chain if str(item))
    safe_msg = redact_text(raw_combined or exc.__class__.__name__, extra_secrets=extra_secrets)

    for item in chain:
        if isinstance(item, requests.exceptions.RequestException):
            return "gateway_error", safe_msg
        if isinstance(item, (json.JSONDecodeError, ValueError)):
            return "gateway_error", safe_msg

    # 若异常包装了 refreshToken HTTP 200 响应字典，先按精确业务/网关错误码分类
    for item in chain:
        embedded = _extract_embedded_refresh_payload(str(item))
        if embedded is not None:
            payload_kind, _ = _classify_payload_dict(embedded, extra_secrets)
            if payload_kind == "gateway_error":
                return "gateway_error", safe_msg
            if payload_kind == "per_user_auth_invalid":
                return "per_user_auth_invalid", safe_msg
            if payload_kind == "business_error":
                return "per_user_auth_invalid", safe_msg

    if _has_gateway_keyword(raw_combined):
        return "gateway_error", safe_msg

    lowered = raw_combined.lower()
    if any(
        marker in lowered
        for marker in (
            "refreshtoken 续期失败",
            "refreshtoken 已过期",
            "refresh token",
            "已过期",
            "重新登录",
            "失效",
            "顶下线",
            "unauthorized",
            "token",
        )
    ):
        return "per_user_auth_invalid", safe_msg

    return "gateway_error", safe_msg


def _classify_payload_dict(
    payload: Any,
    extra_secrets: tuple[str, ...],
    *,
    allow_already_signed_msg: bool = False,
) -> tuple[str | None, str]:
    """检查 HTTP 200 JSON 业务载荷是否含网关错误或单用户鉴权失效。"""
    if not isinstance(payload, Mapping):
        return "gateway_error", "接口返回非对象 JSON 响应"
    if _is_response_ok(payload):
        return None, ""

    code_raw = payload.get("code") or payload.get("errCode") or payload.get("errorCode") or ""
    msg_raw = (
        payload.get("message")
        or payload.get("msg")
        or payload.get("errMsg")
        or payload.get("error")
        or ""
    )
    code_str = str(code_raw).strip()
    msg_str = str(msg_raw).strip()
    if allow_already_signed_msg and "已签" in msg_str:
        return None, ""

    combined = f"{code_str} {msg_str}".strip()
    safe_reason = redact_text(combined or "业务接口返回失败", extra_secrets=extra_secrets)

    if _has_gateway_keyword(combined) or code_str in ("403", "429", "500", "502", "503", "504"):
        return "gateway_error", safe_reason
    if _has_auth_invalid_signal(code_str, msg_str):
        return "per_user_auth_invalid", safe_reason
    return "business_error", safe_reason


def _collect_account_secrets(
    secrets: Mapping[str, str] | None,
    *,
    token: str = "",
    refresh_token: str = "",
    notify_cfg: Mapping[str, Any] | None = None,
) -> tuple[str, ...]:
    items: list[str] = []
    if secrets:
        for key in (
            "nativeAppSecret",
            "nativeAppCode",
            "loginAppCode",
            "gricSecret",
            "lynkcoAppsecret",
        ):
            val = str(secrets.get(key) or "").strip()
            if val:
                register_secret_value(val)
                items.append(val)
    for val in (token, refresh_token):
        cleaned = str(val or "").strip()
        if cleaned:
            register_secret_value(cleaned)
            items.append(cleaned)
    if notify_cfg:
        for key in _NOTIFY_SECRET_KEYS:
            val = str(notify_cfg.get(key) or "").strip()
            if val:
                register_secret_value(val)
                items.append(val)
    return tuple(dict.fromkeys(items))


class TaskExecutor:
    """单账号协议执行器：互斥锁、防回退原子续期、错误分类、日志修剪与脱敏推送。"""

    def __init__(
        self,
        config: ServerConfig,
        db: Database,
        crypto: CryptoBox,
        secrets_svc: AppSecretsService,
        *,
        clock: Callable[[], datetime | float | int] | None = None,
        session_factory: Callable[[], requests.Session] | None = None,
    ) -> None:
        self.config = config
        self.db = db
        self.crypto = crypto
        self.secrets_svc = secrets_svc
        self.clock = clock
        self._session_factory = session_factory
        self._shared_session: requests.Session | None = None
        self._shared_session_lock = threading.Lock()
        self._locks_guard = threading.Lock()
        self._loop_locks: weakref.WeakKeyDictionary[
            asyncio.AbstractEventLoop, dict[str, asyncio.Lock]
        ] = weakref.WeakKeyDictionary()

    def _get_account_lock(self, account_id: str) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        with self._locks_guard:
            per_loop = self._loop_locks.get(loop)
            if per_loop is None:
                per_loop = {}
                self._loop_locks[loop] = per_loop
            lock = per_loop.get(account_id)
            if lock is None:
                lock = asyncio.Lock()
                per_loop[account_id] = lock
            return lock

    def _now_dt(self) -> datetime:
        return now_shanghai(self.clock)

    def _load_account_row(self, account_id: str) -> dict[str, Any] | None:
        with self.db.connect() as conn:
            row = conn.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
            return dict(row) if row is not None else None

    def _decrypt_account_fields(
        self, account_id: str, row: Mapping[str, Any]
    ) -> tuple[str, str, str, dict[str, Any]]:
        token = self.crypto.decrypt_field(
            str(row.get("token_enc") or ""),
            table="accounts",
            record_id=account_id,
            column="token_enc",
        )
        refresh_tok = self.crypto.decrypt_field(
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
        notify_cfg: dict[str, Any] = {}
        raw_notify_enc = str(row.get("notify_config_enc") or "")
        if raw_notify_enc:
            plaintext = self.crypto.decrypt_field(
                raw_notify_enc,
                table=NOTIFY_CONFIG_TABLE,
                record_id=account_id,
                column=NOTIFY_CONFIG_COLUMN,
            )
            if plaintext:
                try:
                    parsed = json.loads(plaintext)
                    if isinstance(parsed, dict):
                        notify_cfg = dict(parsed)
                except json.JSONDecodeError:
                    notify_cfg = {}
        return token, refresh_tok, device_id, notify_cfg

    def _persist_refreshed_tokens(
        self,
        account_id: str,
        *,
        new_token: str,
        new_refresh_token: str,
        token_expire_at: Any,
        refresh_expire_at: Any,
    ) -> bool:
        """续期成功后立即在独占事务内原子回写加密后的新 Token 与 RefreshToken，账号已删除返回 False。"""
        token_enc = self.crypto.encrypt_field(
            new_token,
            table="accounts",
            record_id=account_id,
            column="token_enc",
        )
        rt_enc = self.crypto.encrypt_field(
            new_refresh_token,
            table="accounts",
            record_id=account_id,
            column="refresh_token_enc",
        )
        now_iso = self._now_dt().isoformat()
        with self.db.transaction() as conn:
            cur = conn.execute(
                """
                UPDATE accounts
                SET token_enc = ?,
                    refresh_token_enc = ?,
                    token_expire_at = ?,
                    refresh_expire_at = COALESCE(?, refresh_expire_at),
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    token_enc,
                    rt_enc,
                    token_expire_at,
                    refresh_expire_at,
                    now_iso,
                    account_id,
                ),
            )
            return cur.rowcount > 0

    def _get_shared_session(self) -> requests.Session:
        with self._shared_session_lock:
            if self._shared_session is None:
                from requests.adapters import HTTPAdapter

                sess = requests.Session()
                sess.trust_env = False
                adapter = HTTPAdapter(pool_connections=16, pool_maxsize=16)
                sess.mount("https://", adapter)
                sess.mount("http://", adapter)
                self._shared_session = sess
            return self._shared_session

    def close(self) -> None:
        """释放复用的上游 HTTP 连接池（优雅停机时调用）。"""
        with self._shared_session_lock:
            sess = self._shared_session
            self._shared_session = None
        if sess is not None:
            try:
                sess.close()
            except Exception:
                pass

    def _call_with_session(self, fn: Callable[[Any], Any], *, observe_gateway: bool) -> Any:
        if self._session_factory is not None:
            raw_sess = self._session_factory()
            sess = _ObservedSession(raw_sess) if observe_gateway else raw_sess
            return fn(sess)
        raw_sess = self._get_shared_session()
        sess = _ObservedSession(raw_sess) if observe_gateway else raw_sess
        return fn(sess)

    async def _refresh_and_persist(
        self,
        account_id: str,
        refresh_tok: str,
        device_id: str,
        *,
        secrets: Mapping[str, str],
    ) -> dict[str, Any]:
        def _worker() -> dict[str, Any]:
            refreshed = self._call_with_session(
                lambda sess: lynkco_login.refresh_token(
                    refresh_tok,
                    device_id,
                    session=sess,
                    secrets=secrets,
                ),
                observe_gateway=True,
            )
            new_token = str(refreshed.get("token") or "").strip()
            new_rt = str(refreshed.get("refreshToken") or refresh_tok).strip()
            if not new_token:
                raise RuntimeError("refreshToken 续期响应异常，未找到 token 字段")
            register_secret_value(new_token)
            register_secret_value(new_rt)
            persisted = self._persist_refreshed_tokens(
                account_id,
                new_token=new_token,
                new_refresh_token=new_rt,
                token_expire_at=refreshed.get("expireAt"),
                refresh_expire_at=refreshed.get("refreshExpireAt"),
            )
            if not persisted:
                raise _AccountDeletedDuringExecution("账号在续期期间已被销毁")
            return {
                "token": new_token,
                "refreshToken": new_rt,
                "expireAt": refreshed.get("expireAt"),
                "refreshExpireAt": refreshed.get("refreshExpireAt"),
            }

        return await asyncio.to_thread(_worker)

    async def _send_account_notify(
        self,
        title: str,
        markdown_body: str,
        notify_cfg: Mapping[str, Any],
        *,
        level: str = "active",
        extra_secrets: tuple[str, ...] = (),
    ) -> dict[str, Any]:
        safe_title = redact_text(title, extra_secrets=extra_secrets)
        safe_body = redact_text(markdown_body, extra_secrets=extra_secrets)
        raw_res = await asyncio.to_thread(
            lambda: self._call_with_session(
                lambda sess: send_notifications_for_account(
                    safe_title,
                    safe_body,
                    notify_cfg,
                    bark_base_url=self.config.self_hosted_bark_base_url or None,
                    level=level,
                    session=sess,
                ),
                observe_gateway=False,
            )
        )
        return _redact_obj(raw_res, extra_secrets)

    def _insert_run_log_and_prune(
        self,
        conn: sqlite3.Connection,
        *,
        account_id: str,
        biz_date: str,
        trigger_source: str,
        db_status: str,
        sign_ok: bool,
        share_ok: bool | None,
        point_before: str,
        point_after: str,
        continue_days: int | None,
        safe_summary: str,
        created_at: str,
        detail_json: str = "",
    ) -> None:
        conn.execute(
            """
            INSERT INTO run_logs (
                account_id, biz_date, trigger_source, status,
                sign_ok, share_ok, point_before, point_after,
                continue_days, summary, detail_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                account_id,
                biz_date,
                trigger_source,
                db_status,
                1 if sign_ok else 0,
                1 if share_ok else 0,
                point_before,
                point_after,
                continue_days,
                safe_summary,
                detail_json,
                created_at,
            ),
        )
        conn.execute(
            """
            DELETE FROM run_logs
            WHERE account_id = ?
              AND id NOT IN (
                  SELECT id FROM run_logs
                  WHERE account_id = ?
                  ORDER BY id DESC
                  LIMIT ?
              )
            """,
            (account_id, account_id, _RUN_LOGS_RETENTION),
        )

    @staticmethod
    def _inspect_daily_payload_error(
        result: Mapping[str, Any], extra_secrets: tuple[str, ...]
    ) -> tuple[str | None, str]:
        for key, allow_signed_msg in (
            ("energy_before", False),
            ("day_info", False),
            ("sign_result", True),
            ("energy_after", False),
        ):
            val = result.get(key)
            if val is None:
                continue
            err_kind, reason = _classify_payload_dict(
                val, extra_secrets, allow_already_signed_msg=allow_signed_msg
            )
            if err_kind in ("gateway_error", "per_user_auth_invalid"):
                return err_kind, reason
        return None, ""

    async def probe_lynkco_session(self, account_id: str) -> dict[str, Any]:
        """
        平台登录后的轻量只读领克登录态校验（单次 GET /sign/day/info，不签到、不分享、不写 run_logs、不发推送）：
        - 若当前已手动登出（`lynkco_logged_out`）或已判定 `auth_invalid`，零外网直返 `need_lynkco_login=True`；
        - 若缓存 token 已被官方 App 顶下线且 refreshToken 同样失效，原子将状态置为 `auth_invalid` 并返回 `need_lynkco_login=True`；
        - 若缓存 token 本地过期但 refreshToken 有效，顺带静默轮换落库并校验通过；
        - 若遇到上游网关/网络瞬时抖动，保持原状态不变并返回 `state="check_failed"`（不误判登出）。
        """
        async with self._get_account_lock(account_id):
            row = self._load_account_row(account_id)
            if row is None:
                return {
                    "state": "account_not_found",
                    "need_lynkco_login": False,
                    "checked": False,
                    "status": "",
                    "message": "账号不存在或已销毁",
                }

            acct_status = str(row.get("status") or "")
            if acct_status == "disabled_by_admin":
                return {
                    "state": "disabled_by_admin",
                    "need_lynkco_login": False,
                    "checked": False,
                    "status": acct_status,
                    "message": "当前账号已被管理员禁用",
                }
            if acct_status == "lynkco_logged_out":
                return {
                    "state": "logged_out",
                    "need_lynkco_login": True,
                    "checked": False,
                    "status": acct_status,
                    "message": "当前已手动登出领克 App，请重新登录领克账号以恢复自动签到",
                }
            if acct_status == "auth_invalid":
                reason = str(row.get("auth_invalid_reason") or "").strip()
                return {
                    "state": "auth_invalid",
                    "need_lynkco_login": True,
                    "checked": False,
                    "status": acct_status,
                    "message": reason or "检测到领克账号登录态已失效，请重新登录领克账号",
                }

            cached_token, refresh_tok, device_id, notify_cfg = self._decrypt_account_fields(
                account_id, row
            )
            if not cached_token and (not refresh_tok or not device_id):
                return {
                    "state": "logged_out",
                    "need_lynkco_login": True,
                    "checked": False,
                    "status": acct_status,
                    "message": "未检测到已保存的领克登录凭据，请登录领克账号以开启自动签到",
                }

            secrets = self.secrets_svc.get_secrets()
            if not secrets:
                return {
                    "state": "skipped",
                    "need_lynkco_login": False,
                    "checked": False,
                    "status": acct_status,
                    "message": "服务端尚未配置领克应用签名密钥，已跳过领克登录态校验",
                }

            extra_secrets = _collect_account_secrets(
                secrets, token=cached_token, refresh_token=refresh_tok, notify_cfg=notify_cfg
            )
            now_dt = self._now_dt()
            now_ts = now_dt.timestamp()
            now_iso = now_dt.isoformat()
            token_expire_at = row.get("token_expire_at")

            def _mark_probe_auth_invalid(raw_detail: str) -> dict[str, Any]:
                detail_clean = redact_text(raw_detail, extra_secrets=extra_secrets)[:180]
                reason = (
                    f"检测到领克账号已在官方 App 登录被顶下线或已登出，请重新登录领克账号"
                    + (f"（{detail_clean}）" if detail_clean else "")
                )[:300]
                with self.db.transaction() as conn:
                    conn.execute(
                        """
                        UPDATE accounts
                        SET status = 'auth_invalid',
                            auth_invalid_reason = ?,
                            retry_after_ts = NULL,
                            updated_at = ?
                        WHERE id = ? AND status != 'disabled_by_admin'
                        """,
                        (reason, now_iso, account_id),
                    )
                return {
                    "state": "auth_invalid",
                    "need_lynkco_login": True,
                    "checked": True,
                    "status": "auth_invalid",
                    "token_refreshed": False,
                    "message": reason,
                }

            async def _probe_day_info(tok: str) -> dict[str, Any]:
                return await asyncio.to_thread(
                    lambda: self._call_with_session(
                        lambda sess: LynkCoSignClient(
                            tok,
                            session=sess,
                            device_id=device_id,
                            secrets=secrets,
                        ).get_sign_day_info(),
                        observe_gateway=True,
                    )
                )

            valid_cached = lynkco_login._cached_token_valid(
                cached_token, token_expire_at, now_ms=now_ts * 1000.0
            )
            used_cached = bool(valid_cached)
            token_refreshed = False
            active_token = valid_cached

            if not active_token:
                if not refresh_tok or not device_id:
                    return _mark_probe_auth_invalid("缺少有效 refreshToken")
                try:
                    refreshed = await self._refresh_and_persist(
                        account_id, refresh_tok, device_id, secrets=secrets
                    )
                except _AccountDeletedDuringExecution:
                    return {
                        "state": "account_not_found",
                        "need_lynkco_login": False,
                        "checked": False,
                        "status": "",
                        "message": "账号不存在或已销毁",
                    }
                except Exception as exc:
                    err_kind, safe_msg = _classify_exception(exc, extra_secrets)
                    if err_kind == "gateway_error":
                        return {
                            "state": "check_failed",
                            "need_lynkco_login": False,
                            "checked": True,
                            "status": acct_status,
                            "token_refreshed": False,
                            "message": f"领克登录态只读校验暂时不可用（{safe_msg}），已保留原状态",
                        }
                    return _mark_probe_auth_invalid(safe_msg)
                active_token = refreshed["token"]
                token_refreshed = True
                extra_secrets = _collect_account_secrets(
                    secrets,
                    token=active_token,
                    refresh_token=refreshed["refreshToken"],
                    notify_cfg=notify_cfg,
                )

            async def _try_probe_or_refresh(tok: str, allow_refresh: bool) -> dict[str, Any]:
                nonlocal token_refreshed, extra_secrets
                need_retry_refresh = False
                auth_err_msg = ""
                try:
                    day_info = await _probe_day_info(tok)
                except Exception as exc:
                    err_kind, safe_msg = _classify_exception(exc, extra_secrets)
                    if err_kind == "gateway_error":
                        return {
                            "state": "check_failed",
                            "need_lynkco_login": False,
                            "checked": True,
                            "status": acct_status,
                            "token_refreshed": token_refreshed,
                            "message": f"领克登录态只读校验暂时不可用（{safe_msg}），已保留原状态",
                        }
                    need_retry_refresh = True
                    auth_err_msg = safe_msg
                else:
                    p_kind, p_msg = _classify_payload_dict(day_info, extra_secrets)
                    if p_kind is None:
                        return {
                            "state": "valid",
                            "need_lynkco_login": False,
                            "checked": True,
                            "status": acct_status,
                            "token_refreshed": token_refreshed,
                            "message": (
                                "领克登录态校验正常（已静默续期凭据）"
                                if token_refreshed
                                else "领克登录态校验正常"
                            ),
                        }
                    if p_kind == "gateway_error":
                        return {
                            "state": "check_failed",
                            "need_lynkco_login": False,
                            "checked": True,
                            "status": acct_status,
                            "token_refreshed": token_refreshed,
                            "message": f"领克登录态只读校验暂时不可用（{p_msg}），已保留原状态",
                        }
                    need_retry_refresh = True
                    auth_err_msg = p_msg

                if need_retry_refresh and allow_refresh and refresh_tok and device_id:
                    try:
                        refreshed2 = await self._refresh_and_persist(
                            account_id, refresh_tok, device_id, secrets=secrets
                        )
                    except _AccountDeletedDuringExecution:
                        return {
                            "state": "account_not_found",
                            "need_lynkco_login": False,
                            "checked": False,
                            "status": "",
                            "message": "账号不存在或已销毁",
                        }
                    except Exception as r_exc:
                        r_kind, r_msg = _classify_exception(r_exc, extra_secrets)
                        if r_kind == "gateway_error":
                            return {
                                "state": "check_failed",
                                "need_lynkco_login": False,
                                "checked": True,
                                "status": acct_status,
                                "token_refreshed": token_refreshed,
                                "message": f"领克登录态只读校验暂时不可用（{r_msg}），已保留原状态",
                            }
                        return _mark_probe_auth_invalid(r_msg)
                    token_refreshed = True
                    new_tok = refreshed2["token"]
                    extra_secrets = _collect_account_secrets(
                        secrets,
                        token=new_tok,
                        refresh_token=refreshed2["refreshToken"],
                        notify_cfg=notify_cfg,
                    )
                    return await _try_probe_or_refresh(new_tok, allow_refresh=False)

                return _mark_probe_auth_invalid(auth_err_msg)

            return await _try_probe_or_refresh(active_token, allow_refresh=used_cached)

    async def status_check(self, account_id: str) -> dict[str, Any]:
        """
        只读查验线上签到状态、Co客积分、能量体与签到任务进度：
        - 同一账号受 `asyncio.Lock` 保护，缓存 token 过期时自动续期并原子回写密文；
        - 绝不写 `last_success_date`，绝不写 `run_logs`，绝不发推送通知。
        """
        async with self._get_account_lock(account_id):
            row = self._load_account_row(account_id)
            if row is None:
                raise ServiceError(404, "account_not_found", "账号不存在或已销毁")
            if str(row.get("status") or "") == "lynkco_logged_out":
                raise ServiceError(
                    409,
                    "lynkco_logged_out",
                    "当前已手动登出领克 App，请先点击「登录领克 App」后再进行只读检查",
                )

            secrets = self.secrets_svc.get_secrets()
            if not secrets:
                raise ServiceError(
                    503,
                    "system_secrets_not_configured",
                    "服务端尚未初始化领克应用签名密钥，请联系管理员配置",
                )

            now_dt = self._now_dt()
            now_ts = now_dt.timestamp()
            biz_date = today_shanghai_str(self.clock)
            started_mono = time.monotonic()
            steps: list[dict[str, Any]] = []

            def _record_step(
                phase: str,
                label: str,
                ok: bool,
                *,
                duration_ms: int,
                summary: str,
                params: dict[str, Any] | None = None,
            ) -> None:
                steps.append(
                    {
                        "step": len(steps) + 1,
                        "phase": phase,
                        "label": label,
                        "ok": ok,
                        "duration_ms": max(0, int(duration_ms)),
                        "timestamp": self._now_dt().strftime("%H:%M:%S"),
                        "summary": redact_text(summary, extra_secrets=extra_secrets),
                        "params": _redact_obj(params or {}, extra_secrets),
                    }
                )

            cached_token, refresh_tok, device_id, notify_cfg = self._decrypt_account_fields(
                account_id, row
            )
            extra_secrets = _collect_account_secrets(
                secrets, token=cached_token, refresh_token=refresh_tok, notify_cfg=notify_cfg
            )

            token_expire_at = row.get("token_expire_at")
            refresh_expire_at = row.get("refresh_expire_at")
            device_masked = _mask_device_id(device_id)
            valid_cached = lynkco_login._cached_token_valid(
                cached_token, token_expire_at, now_ms=now_ts * 1000.0
            )
            used_cached = bool(valid_cached)
            token_refreshed = False
            active_token = valid_cached

            if not active_token:
                if not refresh_tok or not device_id:
                    raise ServiceError(401, "auth_invalid", "缺少有效凭据，请重新登录")
                t_ref = time.monotonic()
                try:
                    refreshed = await self._refresh_and_persist(
                        account_id, refresh_tok, device_id, secrets=secrets
                    )
                except _AccountDeletedDuringExecution:
                    raise ServiceError(404, "account_not_found", "账号不存在或已销毁") from None
                except Exception as exc:
                    err_kind, safe_msg = _classify_exception(exc, extra_secrets)
                    if err_kind == "gateway_error":
                        raise ServiceError(502, "gateway_error", safe_msg) from None
                    raise ServiceError(401, "auth_invalid", safe_msg) from None
                active_token = refreshed["token"]
                token_refreshed = True
                token_expire_at = refreshed.get("expireAt") or token_expire_at
                refresh_expire_at = refreshed.get("refreshExpireAt") or refresh_expire_at
                extra_secrets = _collect_account_secrets(
                    secrets,
                    token=active_token,
                    refresh_token=refreshed["refreshToken"],
                    notify_cfg=notify_cfg,
                )
                _record_step(
                    "AUTH",
                    "Access Token 静默续期并落库",
                    True,
                    duration_ms=int((time.monotonic() - t_ref) * 1000),
                    summary="缓存 Token 已过期，已通过 refreshToken 轮换新凭据并加密保存",
                    params={
                        "token_source": "refreshed",
                        "device_id": device_masked,
                        "token_expires_in_sec": _expires_in_sec(token_expire_at, now_ts),
                    },
                )
            else:
                _record_step(
                    "AUTH",
                    "凭据缓存校验",
                    True,
                    duration_ms=0,
                    summary="命中本地加密缓存 Access Token，跳过刷新请求",
                    params={
                        "token_source": "cache",
                        "device_id": device_masked,
                        "token_expires_in_sec": _expires_in_sec(token_expire_at, now_ts),
                    },
                )

            async def _fetch_status(tok: str) -> dict[str, Any]:
                return await asyncio.to_thread(
                    lambda: self._call_with_session(
                        lambda sess: run_status_only(
                            tok, session=sess, device_id=device_id, secrets=secrets
                        ),
                        observe_gateway=True,
                    )
                )

            t_fetch = time.monotonic()
            try:
                status_res = await _fetch_status(active_token)
            except Exception as exc:
                err_kind, safe_msg = _classify_exception(exc, extra_secrets)
                if err_kind == "gateway_error":
                    raise ServiceError(502, "gateway_error", safe_msg) from None
                raise ServiceError(401, "auth_invalid", safe_msg) from None
            fetch_ms = int((time.monotonic() - t_fetch) * 1000)

            for key in ("energy", "day_info"):
                err_kind, safe_msg = _classify_payload_dict(status_res.get(key), extra_secrets)
                if err_kind == "gateway_error":
                    raise ServiceError(502, "gateway_error", safe_msg)
                if err_kind == "per_user_auth_invalid":
                    if used_cached and refresh_tok and device_id:
                        t_ref2 = time.monotonic()
                        try:
                            refreshed = await self._refresh_and_persist(
                                account_id, refresh_tok, device_id, secrets=secrets
                            )
                        except _AccountDeletedDuringExecution:
                            raise ServiceError(404, "account_not_found", "账号不存在或已销毁") from None
                        except Exception as exc:
                            r_kind, r_msg = _classify_exception(exc, extra_secrets)
                            if r_kind == "gateway_error":
                                raise ServiceError(502, "gateway_error", r_msg) from None
                            raise ServiceError(401, "auth_invalid", r_msg) from None
                        active_token = refreshed["token"]
                        token_refreshed = True
                        token_expire_at = refreshed.get("expireAt") or token_expire_at
                        refresh_expire_at = refreshed.get("refreshExpireAt") or refresh_expire_at
                        extra_secrets = _collect_account_secrets(
                            secrets,
                            token=active_token,
                            refresh_token=refreshed["refreshToken"],
                            notify_cfg=notify_cfg,
                        )
                        _record_step(
                            "AUTH",
                            "缓存 Token 失效，自动强刷重试",
                            True,
                            duration_ms=int((time.monotonic() - t_ref2) * 1000),
                            summary="上游返回鉴权失效，已强制刷新并回写新 Token",
                            params={"token_source": "refreshed_after_retry", "device_id": device_masked},
                        )
                        t_fetch2 = time.monotonic()
                        try:
                            status_res = await _fetch_status(active_token)
                        except Exception as exc:
                            s_kind, s_msg = _classify_exception(exc, extra_secrets)
                            if s_kind == "gateway_error":
                                raise ServiceError(502, "gateway_error", s_msg) from None
                            raise ServiceError(401, "auth_invalid", s_msg) from None
                        fetch_ms = int((time.monotonic() - t_fetch2) * 1000)
                        for recheck_key in ("energy", "day_info"):
                            rk, rm = _classify_payload_dict(
                                status_res.get(recheck_key), extra_secrets
                            )
                            if rk == "gateway_error":
                                raise ServiceError(502, "gateway_error", rm)
                            if rk == "per_user_auth_invalid":
                                raise ServiceError(401, "auth_invalid", rm)
                        break
                    raise ServiceError(401, "auth_invalid", safe_msg)

            safe_status = _redact_obj(status_res, extra_secrets)
            energy_obj = safe_status.get("energy") or {}
            day_obj = safe_status.get("day_info") or {}
            continue_obj = safe_status.get("continue_info") or {}
            growth_obj = safe_status.get("growth") or {}

            point = redact_text(_extract_point(energy_obj), extra_secrets=extra_secrets)
            growth_level, growth_value = _extract_growth(growth_obj)
            growth_level = redact_text(growth_level, extra_secrets=extra_secrets)
            growth_value = redact_text(growth_value, extra_secrets=extra_secrets)
            continue_data = continue_obj.get("data") or {}
            continue_days = _safe_int(continue_data.get("continueDays"))
            sign_card_number = _safe_int(continue_data.get("signCardNumber"))
            tasks = _redact_obj(_extract_tasks(safe_status.get("tasks") or {}), extra_secrets)
            already_signed = bool(safe_status.get("already_signed"))
            day_data = day_obj.get("data") if isinstance(day_obj, Mapping) else {}
            sign_status_raw = (day_data or {}).get("signStatus")

            completed_tasks = sum(
                1
                for t in (tasks or [])
                if isinstance(t, Mapping)
                and format_task_progress(str(t.get("name") or ""), str(t.get("process") or ""))[1]
            )
            _record_step(
                "POINTS",
                "查询当前 Co客积分",
                _is_response_ok(energy_obj) if isinstance(energy_obj, Mapping) else False,
                duration_ms=max(1, fetch_ms // 4),
                summary=f"当前账户 Co客积分：{point}",
                params={"co_points": point, "code": str(energy_obj.get("code") or "")},
            )
            _record_step(
                "SIGN",
                "查询今日签到状态",
                _is_response_ok(day_obj) if isinstance(day_obj, Mapping) else False,
                duration_ms=max(1, fetch_ms // 4),
                summary="今日已完成签到" if already_signed else "今日尚未签到",
                params={
                    "biz_date": biz_date,
                    "already_signed": already_signed,
                    "sign_status": sign_status_raw,
                    "code": str(day_obj.get("code") or ""),
                },
            )
            _record_step(
                "STREAK",
                "查询连续签到与补签卡",
                _is_response_ok(continue_obj) if isinstance(continue_obj, Mapping) else False,
                duration_ms=max(1, fetch_ms // 4),
                summary=f"连续签到 {continue_days if continue_days is not None else '--'} 天，补签卡 {sign_card_number if sign_card_number is not None else '--'} 张",
                params={"continue_days": continue_days, "sign_card_number": sign_card_number},
            )
            _record_step(
                "ENERGY",
                "查询能量体与签到任务进度",
                True,
                duration_ms=max(1, fetch_ms - 3 * (fetch_ms // 4)),
                summary=f"能量体 {growth_value}（{growth_level}），签到任务 {completed_tasks}/{len(tasks or [])} 已达成",
                params={
                    "energy": growth_value,
                    "energy_level": growth_level,
                    "tasks_total": len(tasks or []),
                    "tasks_completed": completed_tasks,
                },
            )

            total_ms = int((time.monotonic() - started_mono) * 1000)
            token_status = {
                "source": "refreshed" if token_refreshed else "cache",
                "refreshed": token_refreshed,
                "token_expires_in_sec": _expires_in_sec(token_expire_at, now_ts),
                "refresh_expires_in_sec": _expires_in_sec(refresh_expire_at, now_ts),
                "device_id_masked": device_masked,
            }

            return {
                "mode": "status_check",
                "account_id": account_id,
                "biz_date": biz_date,
                "checked_at": self._now_dt().isoformat(),
                "duration_ms": total_ms,
                "already_signed": already_signed,
                "point": point,
                "growth_level": growth_level,
                "growth_value": growth_value,
                "continue_days": continue_days,
                "sign_card_number": sign_card_number,
                "tasks": tasks,
                "token_status": token_status,
                "day_info": {
                    "sign_status": sign_status_raw,
                    "code": str(day_obj.get("code") or ""),
                    "message": redact_text(str(day_obj.get("message") or ""), extra_secrets=extra_secrets),
                },
                "steps": steps,
            }

    async def execute_account(
        self,
        account_id: str,
        *,
        trigger_source: str = "scheduled",
        force: bool = False,
    ) -> ExecutionOutcome:
        """执行单账号每日签到/分享编排、错误分类、防回退续期与脱敏持久化/通知。"""
        async with self._get_account_lock(account_id):
            now_dt = self._now_dt()
            now_ts = int(now_dt.timestamp())
            now_iso = now_dt.isoformat()
            biz_date = today_shanghai_str(self.clock)

            def _skipped(reason: str, current_row: Mapping[str, Any] | None = None) -> ExecutionOutcome:
                r = current_row or {}
                return ExecutionOutcome(
                    outcome_kind="skipped",
                    sign_ok=bool(r.get("last_success_date") == biz_date),
                    share_ok=bool(r["do_share"]) if r.get("last_success_date") == biz_date else None,
                    point_before=str(r.get("last_point") or "?"),
                    point_after=str(r.get("last_point") or "?"),
                    continue_days=_safe_int(r.get("last_continue_days")),
                    growth_level=str(r.get("last_growth_level") or "?"),
                    growth_value=str(r.get("last_growth_value") or "?"),
                    summary=redact_text(reason),
                    biz_date=biz_date,
                    notify_result=None,
                )

            row = self._load_account_row(account_id)
            if row is None:
                if trigger_source == "manual":
                    raise ServiceError(404, "account_not_found", "账号不存在或已销毁")
                return _skipped("账号不存在或已销毁")

            acct_status = str(row.get("status") or "")
            if acct_status != "active":
                if trigger_source == "manual":
                    if acct_status == "lynkco_logged_out":
                        raise ServiceError(
                            409,
                            "lynkco_logged_out",
                            "当前已手动登出领克 App，请先点击「登录领克 App」后再执行任务",
                        )
                    if acct_status in ("auth_invalid", "disabled_by_admin") or not force:
                        raise ServiceError(
                            409,
                            "account_not_active",
                            f"账号当前状态为 {acct_status}，无法执行",
                        )
                else:
                    return _skipped(f"账号状态为 {acct_status}，已跳过", row)

            if not force and row.get("last_success_date") == biz_date:
                return _skipped(f"{biz_date} 今日已完成，跳过重复执行", row)

            secrets = self.secrets_svc.get_secrets()
            if not secrets:
                if trigger_source == "manual":
                    raise ServiceError(
                        503,
                        "system_secrets_not_configured",
                        "服务端尚未初始化领克应用签名密钥，请联系管理员配置",
                    )
                return _skipped("系统签名密钥尚未配置，跳过执行", row)

            cached_token, refresh_tok, device_id, notify_cfg = self._decrypt_account_fields(
                account_id, row
            )
            extra_secrets = _collect_account_secrets(
                secrets, token=cached_token, refresh_token=refresh_tok, notify_cfg=notify_cfg
            )

            do_share_enabled = bool(int(row.get("do_share") or 0))
            energy_delay = float(row.get("energy_delay_sec") or 0)
            prev_retry_date = str(row.get("retry_date") or "")
            retries_exhausted = (trigger_source == "retry") or (prev_retry_date == biz_date)

            started_mono = time.monotonic()
            token_expire_at = row.get("token_expire_at")
            refresh_expire_at = row.get("refresh_expire_at")
            device_masked = _mask_device_id(device_id)
            token_refreshed = False
            steps: list[dict[str, Any]] = []

            def _record_exec_step(
                phase: str,
                label: str,
                ok: bool,
                *,
                duration_ms: int,
                summary: str,
                params: dict[str, Any] | None = None,
            ) -> None:
                steps.append(
                    {
                        "step": len(steps) + 1,
                        "phase": phase,
                        "label": label,
                        "ok": ok,
                        "duration_ms": max(0, int(duration_ms)),
                        "timestamp": self._now_dt().strftime("%H:%M:%S"),
                        "summary": redact_text(summary, extra_secrets=extra_secrets),
                        "params": _redact_obj(params or {}, extra_secrets),
                    }
                )

            def _build_token_status() -> dict[str, Any]:
                return {
                    "source": "refreshed" if token_refreshed else "cache",
                    "refreshed": token_refreshed,
                    "token_expires_in_sec": _expires_in_sec(token_expire_at, float(now_ts)),
                    "refresh_expires_in_sec": _expires_in_sec(refresh_expire_at, float(now_ts)),
                    "device_id_masked": device_masked,
                }

            async def _handle_auth_invalid(raw_reason: str) -> ExecutionOutcome:
                safe_reason = redact_text(raw_reason, extra_secrets=extra_secrets)[:300]
                already_notified = int(row.get("auth_invalid_notified") or 0) == 1
                notified_flag = 1
                summary = redact_text(f"登录态失效: {safe_reason}", extra_secrets=extra_secrets)
                _record_exec_step(
                    "ERROR",
                    "鉴权失效拦截",
                    False,
                    duration_ms=int((time.monotonic() - started_mono) * 1000),
                    summary=summary,
                    params={"outcome_kind": "auth_invalid", "reason": safe_reason},
                )
                tok_status = _build_token_status()
                total_ms = int((time.monotonic() - started_mono) * 1000)
                detail_payload = {
                    "mode": "run_now",
                    "trigger_source": trigger_source,
                    "outcome_kind": "auth_invalid",
                    "duration_ms": total_ms,
                    "token_status": tok_status,
                    "steps": steps,
                }
                detail_str = _serialize_detail_json(detail_payload, extra_secrets)

                with self.db.transaction() as conn:
                    cur = conn.execute(
                        """
                        UPDATE accounts
                        SET status = 'auth_invalid',
                            auth_invalid_reason = ?,
                            auth_invalid_notified = ?,
                            retry_after_ts = NULL,
                            last_run_at = ?,
                            last_run_status = 'auth_invalid',
                            updated_at = ?
                        WHERE id = ?
                        """,
                        (safe_reason, notified_flag, now_iso, now_iso, account_id),
                    )
                    if cur.rowcount == 0:
                        return _skipped("账号在执行期间已被销毁")
                    self._insert_run_log_and_prune(
                        conn,
                        account_id=account_id,
                        biz_date=biz_date,
                        trigger_source=trigger_source,
                        db_status="auth_invalid",
                        sign_ok=False,
                        share_ok=False if do_share_enabled else None,
                        point_before=str(row.get("last_point") or "?"),
                        point_after=str(row.get("last_point") or "?"),
                        continue_days=_safe_int(row.get("last_continue_days")),
                        safe_summary=summary,
                        created_at=now_iso,
                        detail_json=detail_str,
                    )

                notify_res: dict[str, Any] | None = None
                if not already_notified:
                    body = (
                        f"### 登录态失效告警\n"
                        f"- 账号：`{row.get('display_label') or account_id}`\n"
                        f"- 日期：{biz_date}\n"
                        f"- 原因：{safe_reason}\n"
                        f"- 处理建议：请访问网页控制台重新完成短信验证或导入最新迁移 JSON。"
                    )
                    notify_res = await self._send_account_notify(
                        "轻云签 · 登录态失效告警",
                        body,
                        notify_cfg,
                        level="timeSensitive",
                        extra_secrets=extra_secrets,
                    )

                return ExecutionOutcome(
                    outcome_kind="auth_invalid",
                    sign_ok=False,
                    share_ok=False if do_share_enabled else None,
                    point_before=str(row.get("last_point") or "?"),
                    point_after=str(row.get("last_point") or "?"),
                    continue_days=_safe_int(row.get("last_continue_days")),
                    growth_level=str(row.get("last_growth_level") or "?"),
                    growth_value=str(row.get("last_growth_value") or "?"),
                    summary=summary,
                    biz_date=biz_date,
                    notify_result=notify_res,
                    executed_at=now_iso,
                    duration_ms=total_ms,
                    token_status=tok_status,
                    energy_delay_sec=int(energy_delay),
                    steps=steps,
                )

            async def _handle_retryable_failure(
                outcome_kind: str,
                *,
                db_status: str,
                sign_ok: bool,
                share_ok: bool | None,
                point_before: str,
                point_after: str,
                continue_days: int | None,
                growth_level: str,
                growth_value: str,
                safe_summary: str,
                report_title: str,
                report_body: str,
                sign_detail: dict[str, Any] | None = None,
                share_detail: dict[str, Any] | None = None,
                sign_card_number: int | None = None,
                tasks_before: list[dict[str, Any]] | None = None,
                tasks_after: list[dict[str, Any]] | None = None,
                already_signed_flag: bool = False,
            ) -> ExecutionOutcome:
                if retries_exhausted:
                    new_retry_after = None
                    new_retry_date = biz_date
                else:
                    new_retry_after = now_ts + _RETRY_DELAY_SEC
                    new_retry_date = biz_date

                tok_status = _build_token_status()
                total_ms = int((time.monotonic() - started_mono) * 1000)
                pt_delta = _compute_point_delta(point_before, point_after)
                detail_payload = {
                    "mode": "run_now",
                    "trigger_source": trigger_source,
                    "outcome_kind": outcome_kind,
                    "duration_ms": total_ms,
                    "already_signed": already_signed_flag,
                    "point_delta": pt_delta,
                    "sign_card_number": sign_card_number,
                    "energy_delay_sec": int(energy_delay),
                    "token_status": tok_status,
                    "sign_detail": sign_detail,
                    "share_detail": share_detail,
                    "tasks_after": tasks_after,
                    "steps": steps,
                }
                detail_str = _serialize_detail_json(detail_payload, extra_secrets)

                with self.db.transaction() as conn:
                    cur = conn.execute(
                        """
                        UPDATE accounts
                        SET retry_after_ts = ?,
                            retry_date = ?,
                            last_point = CASE WHEN ? != '?' THEN ? ELSE last_point END,
                            last_growth_level = CASE WHEN ? != '?' THEN ? ELSE last_growth_level END,
                            last_growth_value = CASE WHEN ? != '?' THEN ? ELSE last_growth_value END,
                            last_continue_days = COALESCE(?, last_continue_days),
                            last_run_at = ?,
                            last_run_status = ?,
                            updated_at = ?
                        WHERE id = ?
                        """,
                        (
                            new_retry_after,
                            new_retry_date,
                            point_after,
                            point_after,
                            growth_level,
                            growth_level,
                            growth_value,
                            growth_value,
                            continue_days,
                            now_iso,
                            db_status,
                            now_iso,
                            account_id,
                        ),
                    )
                    if cur.rowcount == 0:
                        return _skipped("账号在执行期间已被销毁")
                    self._insert_run_log_and_prune(
                        conn,
                        account_id=account_id,
                        biz_date=biz_date,
                        trigger_source=trigger_source,
                        db_status=db_status,
                        sign_ok=sign_ok,
                        share_ok=share_ok,
                        point_before=point_before,
                        point_after=point_after,
                        continue_days=continue_days,
                        safe_summary=safe_summary,
                        created_at=now_iso,
                        detail_json=detail_str,
                    )

                if retries_exhausted:
                    notify_res: dict[str, Any] | None = await self._send_account_notify(
                        report_title,
                        report_body,
                        notify_cfg,
                        level="active",
                        extra_secrets=extra_secrets,
                    )
                else:
                    notify_res = {"skipped": True, "reason": "retry_scheduled"}

                return ExecutionOutcome(
                    outcome_kind=outcome_kind,
                    sign_ok=sign_ok,
                    share_ok=share_ok,
                    point_before=point_before,
                    point_after=point_after,
                    continue_days=continue_days,
                    growth_level=growth_level,
                    growth_value=growth_value,
                    summary=safe_summary,
                    biz_date=biz_date,
                    notify_result=notify_res,
                    executed_at=now_iso,
                    duration_ms=total_ms,
                    already_signed=already_signed_flag,
                    point_delta=pt_delta,
                    sign_card_number=sign_card_number,
                    token_status=tok_status,
                    sign_detail=sign_detail,
                    share_detail=share_detail,
                    energy_delay_sec=int(energy_delay),
                    tasks_before=tasks_before,
                    tasks_after=tasks_after,
                    steps=steps,
                    report_markdown=report_body,
                )

            async def _handle_gateway_error(raw_err: str) -> ExecutionOutcome:
                safe_err = redact_text(raw_err, extra_secrets=extra_secrets)[:300]
                summary = redact_text(f"网关/网络异常: {safe_err}", extra_secrets=extra_secrets)
                _record_exec_step(
                    "ERROR",
                    "上游网关或网络异常",
                    False,
                    duration_ms=int((time.monotonic() - started_mono) * 1000),
                    summary=summary,
                    params={"outcome_kind": "gateway_error", "detail": safe_err},
                )
                body = (
                    f"### 每日任务执行异常\n"
                    f"- 业务日期：{biz_date}\n"
                    f"- 异常类型：网关或网络异常（登录态仍保持有效，明日将自动继续执行）\n"
                    f"- 脱敏详情：{safe_err}"
                )
                return await _handle_retryable_failure(
                    "gateway_error",
                    db_status="failed",
                    sign_ok=False,
                    share_ok=False if do_share_enabled else None,
                    point_before=str(row.get("last_point") or "?"),
                    point_after=str(row.get("last_point") or "?"),
                    continue_days=_safe_int(row.get("last_continue_days")),
                    growth_level=str(row.get("last_growth_level") or "?"),
                    growth_value=str(row.get("last_growth_value") or "?"),
                    safe_summary=summary,
                    report_title="轻云签 · 每日任务异常",
                    report_body=body,
                )

            # 1. 解析可用 token：优先有效缓存（剩余 > 60s），否则先刷新并原子落库
            valid_cached = lynkco_login._cached_token_valid(
                cached_token, token_expire_at, now_ms=now_ts * 1000.0
            )
            used_cached_token = bool(valid_cached)
            active_token = valid_cached

            if not active_token:
                if not refresh_tok or not device_id:
                    return await _handle_auth_invalid("缺少有效的 refreshToken 或 deviceId")
                t_ref = time.monotonic()
                try:
                    refreshed = await self._refresh_and_persist(
                        account_id, refresh_tok, device_id, secrets=secrets
                    )
                except _AccountDeletedDuringExecution:
                    return _skipped("账号在执行期间已被销毁")
                except Exception as exc:
                    err_kind, safe_msg = _classify_exception(exc, extra_secrets)
                    if err_kind == "gateway_error":
                        return await _handle_gateway_error(safe_msg)
                    return await _handle_auth_invalid(safe_msg)
                active_token = refreshed["token"]
                refresh_tok = refreshed["refreshToken"]
                token_refreshed = True
                token_expire_at = refreshed.get("expireAt") or token_expire_at
                refresh_expire_at = refreshed.get("refreshExpireAt") or refresh_expire_at
                extra_secrets = _collect_account_secrets(
                    secrets,
                    token=active_token,
                    refresh_token=refresh_tok,
                    notify_cfg=notify_cfg,
                )
                _record_exec_step(
                    "AUTH",
                    "Access Token 静默续期并落库",
                    True,
                    duration_ms=int((time.monotonic() - t_ref) * 1000),
                    summary="缓存 Token 已过期，已通过 refreshToken 轮换新凭据并加密保存",
                    params={
                        "token_source": "refreshed",
                        "device_id": device_masked,
                        "token_expires_in_sec": _expires_in_sec(token_expire_at, float(now_ts)),
                    },
                )
            else:
                _record_exec_step(
                    "AUTH",
                    "凭据缓存校验",
                    True,
                    duration_ms=0,
                    summary="命中本地加密缓存 Access Token，跳过刷新请求",
                    params={
                        "token_source": "cache",
                        "device_id": device_masked,
                        "token_expires_in_sec": _expires_in_sec(token_expire_at, float(now_ts)),
                    },
                )

            # 2. 在线程中执行同步协议任务
            async def _run_sync_tasks(tok: str) -> dict[str, Any]:
                return await asyncio.to_thread(
                    lambda: self._call_with_session(
                        lambda sess: run_daily_tasks(
                            tok,
                            do_share=do_share_enabled,
                            session=sess,
                            device_id=device_id,
                            secrets=secrets,
                            energy_delay=energy_delay,
                        ),
                        observe_gateway=True,
                    )
                )

            t_run = time.monotonic()
            try:
                raw_result = await _run_sync_tasks(active_token)
            except Exception as exc:
                err_kind, safe_msg = _classify_exception(exc, extra_secrets)
                if err_kind == "per_user_auth_invalid" and used_cached_token and refresh_tok and device_id:
                    t_r2 = time.monotonic()
                    try:
                        refreshed = await self._refresh_and_persist(
                            account_id, refresh_tok, device_id, secrets=secrets
                        )
                    except _AccountDeletedDuringExecution:
                        return _skipped("账号在执行期间已被销毁")
                    except Exception as r_exc:
                        r_kind, r_msg = _classify_exception(r_exc, extra_secrets)
                        if r_kind == "gateway_error":
                            return await _handle_gateway_error(r_msg)
                        return await _handle_auth_invalid(r_msg)
                    active_token = refreshed["token"]
                    refresh_tok = refreshed["refreshToken"]
                    token_refreshed = True
                    token_expire_at = refreshed.get("expireAt") or token_expire_at
                    refresh_expire_at = refreshed.get("refreshExpireAt") or refresh_expire_at
                    extra_secrets = _collect_account_secrets(
                        secrets,
                        token=active_token,
                        refresh_token=refresh_tok,
                        notify_cfg=notify_cfg,
                    )
                    used_cached_token = False
                    _record_exec_step(
                        "AUTH",
                        "缓存 Token 异常，已强刷重试",
                        True,
                        duration_ms=int((time.monotonic() - t_r2) * 1000),
                        summary="首次执行鉴权失效，已完成 refreshToken 强刷",
                        params={"token_source": "refreshed_after_retry", "device_id": device_masked},
                    )
                    t_run = time.monotonic()
                    try:
                        raw_result = await _run_sync_tasks(active_token)
                    except Exception as retry_exc:
                        rk, rm = _classify_exception(retry_exc, extra_secrets)
                        if rk == "gateway_error":
                            return await _handle_gateway_error(rm)
                        return await _handle_auth_invalid(rm)
                elif err_kind == "gateway_error":
                    return await _handle_gateway_error(safe_msg)
                else:
                    return await _handle_auth_invalid(safe_msg)

            # 3. 检查 HTTP 200 JSON 业务鉴权/网关错误（若用缓存 token 遇业务鉴权失败则补试强刷一次）
            payload_err_kind, payload_err_reason = self._inspect_daily_payload_error(
                raw_result, extra_secrets
            )
            if payload_err_kind == "gateway_error":
                return await _handle_gateway_error(payload_err_reason)

            if payload_err_kind == "per_user_auth_invalid":
                if used_cached_token and refresh_tok and device_id:
                    t_r3 = time.monotonic()
                    try:
                        refreshed = await self._refresh_and_persist(
                            account_id, refresh_tok, device_id, secrets=secrets
                        )
                    except _AccountDeletedDuringExecution:
                        return _skipped("账号在执行期间已被销毁")
                    except Exception as r_exc:
                        r_kind, r_msg = _classify_exception(r_exc, extra_secrets)
                        if r_kind == "gateway_error":
                            return await _handle_gateway_error(r_msg)
                        return await _handle_auth_invalid(r_msg)
                    active_token = refreshed["token"]
                    refresh_tok = refreshed["refreshToken"]
                    token_refreshed = True
                    token_expire_at = refreshed.get("expireAt") or token_expire_at
                    refresh_expire_at = refreshed.get("refreshExpireAt") or refresh_expire_at
                    extra_secrets = _collect_account_secrets(
                        secrets,
                        token=active_token,
                        refresh_token=refresh_tok,
                        notify_cfg=notify_cfg,
                    )
                    used_cached_token = False
                    _record_exec_step(
                        "AUTH",
                        "业务鉴权返回失效，强刷重试",
                        True,
                        duration_ms=int((time.monotonic() - t_r3) * 1000),
                        summary="HTTP 200 载荷提示鉴权失效，已刷新 Token 并重试",
                        params={"token_source": "refreshed_after_payload_retry", "device_id": device_masked},
                    )
                    t_run = time.monotonic()
                    try:
                        raw_result = await _run_sync_tasks(active_token)
                    except Exception as retry_exc:
                        rk, rm = _classify_exception(retry_exc, extra_secrets)
                        if rk == "gateway_error":
                            return await _handle_gateway_error(rm)
                        return await _handle_auth_invalid(rm)
                    payload_err_kind, payload_err_reason = self._inspect_daily_payload_error(
                        raw_result, extra_secrets
                    )
                    if payload_err_kind == "gateway_error":
                        return await _handle_gateway_error(payload_err_reason)
                    if payload_err_kind == "per_user_auth_invalid":
                        return await _handle_auth_invalid(payload_err_reason)
                else:
                    return await _handle_auth_invalid(payload_err_reason)

            run_ms = int((time.monotonic() - t_run) * 1000)

            # 4. 全面脱敏结果结构（覆盖 share_result["detail"]["message"] 等任意错误文本）
            safe_result = _redact_obj(raw_result, extra_secrets)
            already_signed = bool(safe_result.get("already_signed"))
            sign_res = safe_result.get("sign_result")
            if already_signed:
                sign_ok = True
            elif isinstance(sign_res, Mapping) and _is_response_ok(sign_res):
                sign_ok = True
            elif isinstance(sign_res, Mapping) and "已签" in str(sign_res.get("message") or ""):
                sign_ok = True
            else:
                sign_ok = False

            share_res = safe_result.get("share_result")
            share_ok: bool | None
            if not do_share_enabled:
                share_ok = None
            else:
                share_ok = bool(isinstance(share_res, Mapping) and share_res.get("ok"))

            point_before = redact_text(
                _extract_point(safe_result.get("energy_before") or {}),
                extra_secrets=extra_secrets,
            )
            point_after = redact_text(
                _extract_point(safe_result.get("energy_after") or {}),
                extra_secrets=extra_secrets,
            )
            point_delta = _compute_point_delta(point_before, point_after)
            continue_data = (safe_result.get("continue_info") or {}).get("data") or {}
            continue_days = _safe_int(continue_data.get("continueDays"))
            sign_card_number = _safe_int(continue_data.get("signCardNumber"))
            growth_before_level, growth_before_value = _extract_growth(
                safe_result.get("growth_before") or {}
            )
            growth_before_level = redact_text(growth_before_level, extra_secrets=extra_secrets)
            growth_before_value = redact_text(growth_before_value, extra_secrets=extra_secrets)
            growth_level, growth_value = _extract_growth(
                safe_result.get("growth_after") or safe_result.get("growth_before") or {}
            )
            growth_level = redact_text(growth_level, extra_secrets=extra_secrets)
            growth_value = redact_text(growth_value, extra_secrets=extra_secrets)
            growth_delta = _compute_point_delta(growth_before_value, growth_value)
            tasks_before = _redact_obj(_extract_tasks(safe_result.get("tasks_before") or {}), extra_secrets)
            tasks_after = _redact_obj(_extract_tasks(safe_result.get("tasks_after") or {}), extra_secrets)

            sign_reward = None
            sign_reward_points = None
            sign_reward_card = None
            sign_code = ""
            sign_msg = ""
            if isinstance(sign_res, Mapping):
                sign_code = str(sign_res.get("code") or "")
                sign_msg = redact_text(str(sign_res.get("message") or sign_res.get("msg") or ""), extra_secrets=extra_secrets)
                s_data = sign_res.get("data")
                if isinstance(s_data, Mapping):
                    sign_reward = s_data.get("rewardEnergyNumber")
                    sign_reward_points = s_data.get("rewardPointNumber")
                    sign_reward_card = s_data.get("rewardSignCardNumber")

            sign_detail = {
                "already_signed": already_signed,
                "ok": sign_ok,
                "code": sign_code or ("already_signed" if already_signed else ""),
                "reward_energy": sign_reward,
                "reward_co_points": sign_reward_points,
                "reward_sign_card": sign_reward_card,
                "message": "今日已完成签到（跳过重复提交）" if already_signed else (sign_msg or ("签到成功" if sign_ok else "签到未成功")),
            }

            share_article_title = ""
            share_article_id = ""
            share_content_type = ""
            share_msg = ""
            if isinstance(share_res, Mapping):
                top_title = str(share_res.get("articleTitle") or "").strip()
                top_id = str(share_res.get("articleId") or "").strip()
                if top_title:
                    share_article_title = redact_text(top_title, extra_secrets=extra_secrets)[:80]
                if top_id:
                    share_article_id = redact_text(top_id, extra_secrets=extra_secrets)[:40]
                article_obj = share_res.get("article")
                if isinstance(article_obj, Mapping):
                    if not share_article_title:
                        share_article_title = redact_text(str(article_obj.get("title") or ""), extra_secrets=extra_secrets)[:80]
                    share_content_type = str(article_obj.get("contentType") or "")
                detail_obj = share_res.get("detail")
                if isinstance(detail_obj, Mapping):
                    share_msg = redact_text(str(detail_obj.get("message") or detail_obj.get("msg") or ""), extra_secrets=extra_secrets)
                if not share_msg:
                    share_msg = "分享上报成功" if share_ok else "分享上报失败"
            share_detail = {
                "enabled": do_share_enabled,
                "ok": share_ok,
                "article_id": share_article_id,
                "article_title": share_article_title,
                "content_type": share_content_type,
                "message": "未开启自动分享任务" if not do_share_enabled else share_msg,
            }

            _record_exec_step(
                "PRECHECK",
                "执行前状态探测",
                True,
                duration_ms=max(1, run_ms // 5),
                summary=f"签到前 Co客积分 {point_before}，能量体 {growth_before_value}（{growth_before_level}），今日状态：{'已签到' if already_signed else '未签到'}",
                params={
                    "biz_date": biz_date,
                    "co_points_before": point_before,
                    "energy_before": growth_before_value,
                    "energy_level_before": growth_before_level,
                    "already_signed": already_signed,
                    "trigger_source": trigger_source,
                },
            )
            _record_exec_step(
                "SIGN",
                "每日签到执行",
                sign_ok,
                duration_ms=max(1, run_ms // 5),
                summary=sign_detail["message"],
                params=sign_detail,
            )
            _record_exec_step(
                "SHARE",
                "广场帖子分享任务",
                True if share_ok is None else bool(share_ok),
                duration_ms=max(1, run_ms // 5),
                summary=(
                    f"已分享「{share_article_title}」" if (share_ok and share_article_title) else share_detail["message"]
                ),
                params=share_detail,
            )
            delta_text = f"（+{point_delta}）" if (point_delta is not None and point_delta > 0) else (f"（{point_delta}）" if point_delta is not None else "")
            energy_delta_text = f"（+{growth_delta}）" if (growth_delta is not None and growth_delta > 0) else (f"（{growth_delta}）" if growth_delta is not None else "")
            _record_exec_step(
                "POSTCHECK",
                f"Co客积分与能量体复查（延迟 {int(energy_delay)}s）",
                True,
                duration_ms=max(1, run_ms - 3 * (run_ms // 5)),
                summary=f"Co客积分 {point_before} → {point_after}{delta_text}，能量体 {growth_before_value} → {growth_value}{energy_delta_text}（{growth_level}），连签 {continue_days if continue_days is not None else '--'} 天",
                params={
                    "co_points_before": point_before,
                    "co_points_after": point_after,
                    "co_points_delta": point_delta,
                    "energy_before": growth_before_value,
                    "energy_after": growth_value,
                    "energy_delta": growth_delta,
                    "energy_level": growth_level,
                    "continue_days": continue_days,
                    "sign_card_number": sign_card_number,
                    "energy_delay_sec": int(energy_delay),
                },
            )

            markdown_body = redact_text(
                build_markdown_report(safe_result), extra_secrets=extra_secrets
            )

            # 5. 判断完全成功 vs 部分失败
            if sign_ok and (not do_share_enabled or bool(share_ok)):
                outcome_kind = "already_done" if already_signed else "success"
                sign_desc = "今日已签" if already_signed else "签到成功"
                share_desc = "未启用分享" if share_ok is None else "分享成功"
                summary = redact_text(
                    f"{sign_desc}，{share_desc}，Co客积分 {point_before}->{point_after}，能量体 {growth_before_value}->{growth_value}",
                    extra_secrets=extra_secrets,
                )

                tok_status = _build_token_status()
                total_ms = int((time.monotonic() - started_mono) * 1000)
                detail_payload = {
                    "mode": "run_now",
                    "trigger_source": trigger_source,
                    "outcome_kind": outcome_kind,
                    "duration_ms": total_ms,
                    "already_signed": already_signed,
                    "point_delta": point_delta,
                    "growth_before_value": growth_before_value,
                    "growth_value": growth_value,
                    "growth_delta": growth_delta,
                    "growth_level": growth_level,
                    "sign_card_number": sign_card_number,
                    "energy_delay_sec": int(energy_delay),
                    "token_status": tok_status,
                    "sign_detail": sign_detail,
                    "share_detail": share_detail,
                    "tasks_after": tasks_after,
                    "steps": steps,
                }
                detail_str = _serialize_detail_json(detail_payload, extra_secrets)
                inserted_log_id: int | None = None

                with self.db.transaction() as conn:
                    cur = conn.execute(
                        """
                        UPDATE accounts
                        SET last_success_date = ?,
                            retry_after_ts = NULL,
                            retry_date = NULL,
                            last_point = CASE WHEN ? != '?' THEN ? ELSE last_point END,
                            last_growth_level = CASE WHEN ? != '?' THEN ? ELSE last_growth_level END,
                            last_growth_value = CASE WHEN ? != '?' THEN ? ELSE last_growth_value END,
                            last_continue_days = COALESCE(?, last_continue_days),
                            last_run_at = ?,
                            last_run_status = ?,
                            auth_invalid_reason = '',
                            auth_invalid_notified = 0,
                            updated_at = ?
                        WHERE id = ?
                        """,
                        (
                            biz_date,
                            point_after,
                            point_after,
                            growth_level,
                            growth_level,
                            growth_value,
                            growth_value,
                            continue_days,
                            now_iso,
                            outcome_kind,
                            now_iso,
                            account_id,
                        ),
                    )
                    if cur.rowcount == 0:
                        return _skipped("账号在执行期间已被销毁")
                    self._insert_run_log_and_prune(
                        conn,
                        account_id=account_id,
                        biz_date=biz_date,
                        trigger_source=trigger_source,
                        db_status=outcome_kind,
                        sign_ok=True,
                        share_ok=share_ok,
                        point_before=point_before,
                        point_after=point_after,
                        continue_days=continue_days,
                        safe_summary=summary,
                        created_at=now_iso,
                        detail_json=detail_str,
                    )
                    last_row = conn.execute(
                        "SELECT id FROM run_logs WHERE account_id = ? ORDER BY id DESC LIMIT 1",
                        (account_id,),
                    ).fetchone()
                    if last_row is not None:
                        inserted_log_id = int(last_row["id"])

                notify_res = await self._send_account_notify(
                    "轻云签 · 每日任务",
                    markdown_body,
                    notify_cfg,
                    level="active",
                    extra_secrets=extra_secrets,
                )
                sent_ch = [
                    ch
                    for ch, info in (notify_res or {}).items()
                    if isinstance(info, Mapping) and not info.get("skipped")
                ]
                _record_exec_step(
                    "NOTIFY",
                    "多渠道结果推送",
                    True,
                    duration_ms=0,
                    summary=f"已发送至：{', '.join(sent_ch)}" if sent_ch else "未配置或跳过通知推送",
                    params={"channels": notify_res or {}},
                )
                total_ms = int((time.monotonic() - started_mono) * 1000)
                detail_payload["duration_ms"] = total_ms
                detail_payload["notify_result"] = notify_res
                detail_payload["steps"] = steps
                if inserted_log_id is not None:
                    updated_detail = _serialize_detail_json(detail_payload, extra_secrets)
                    with self.db.transaction() as conn:
                        conn.execute(
                            "UPDATE run_logs SET detail_json = ? WHERE id = ? AND account_id = ?",
                            (updated_detail, inserted_log_id, account_id),
                        )

                return ExecutionOutcome(
                    outcome_kind=outcome_kind,
                    sign_ok=True,
                    share_ok=share_ok,
                    point_before=point_before,
                    point_after=point_after,
                    continue_days=continue_days,
                    growth_level=growth_level,
                    growth_value=growth_value,
                    summary=summary,
                    biz_date=biz_date,
                    notify_result=notify_res,
                    executed_at=now_iso,
                    duration_ms=total_ms,
                    already_signed=already_signed,
                    point_delta=point_delta,
                    growth_before_value=growth_before_value,
                    growth_delta=growth_delta,
                    sign_card_number=sign_card_number,
                    token_status=tok_status,
                    sign_detail=sign_detail,
                    share_detail=share_detail,
                    energy_delay_sec=int(energy_delay),
                    tasks_before=tasks_before,
                    tasks_after=tasks_after,
                    steps=steps,
                    report_markdown=markdown_body,
                )

            # 部分失败（如签到成功但分享失败，或非鉴权类业务失败）
            sign_label = "签到成功" if sign_ok else "签到失败"
            if share_ok is None:
                share_label = "未启用分享"
            elif share_ok:
                share_label = "分享成功"
            else:
                detail_msg = ""
                if isinstance(share_res, Mapping):
                    detail = share_res.get("detail")
                    if isinstance(detail, Mapping):
                        detail_msg = str(detail.get("message") or "").strip()
                share_label = f"分享失败({detail_msg})" if detail_msg else "分享失败"

            summary = redact_text(
                f"部分失败: {sign_label}，{share_label}",
                extra_secrets=extra_secrets,
            )[:300]
            return await _handle_retryable_failure(
                "partial_failed",
                db_status="partial_failed",
                sign_ok=sign_ok,
                share_ok=share_ok,
                point_before=point_before,
                point_after=point_after,
                continue_days=continue_days,
                growth_level=growth_level,
                growth_value=growth_value,
                safe_summary=summary,
                report_title="轻云签 · 每日任务（部分失败）",
                report_body=markdown_body,
                sign_detail=sign_detail,
                share_detail=share_detail,
                sign_card_number=sign_card_number,
                tasks_before=tasks_before,
                tasks_after=tasks_after,
                already_signed_flag=already_signed,
            )

    async def run_aftersale_coupons(
        self,
        account_id: str,
        *,
        dry_run: bool = False,
        trigger_source: str = "coupon_scheduled",
        force_retry_ineligible: bool = False,
        claim_interval_sec: float | None = None,
    ) -> dict[str, Any]:
        """
        领券中心「售后服务」免费券只读巡检与自动领取：
        - 同一账号受 `asyncio.Lock` 保护，复用防回退静默续期与 1 次缓存失效强刷重试；
        - `dry_run=True` 时纯只读检查（零写 DB / 零 `run_logs` / 零推送）；
        - `dry_run=False` 时先扫描后仅对免费可领新券提交领取，并仅在领到新券（或定时触发风控）时推送通知。
        """
        is_manual = trigger_source == "coupon_manual"
        interval_val = DEFAULT_CLAIM_INTERVAL_SEC if claim_interval_sec is None else float(claim_interval_sec)

        async with self._get_account_lock(account_id):
            now_dt = self._now_dt()
            now_ts = int(now_dt.timestamp())
            now_iso = now_dt.isoformat()
            biz_date = today_shanghai_str(self.clock)
            started_mono = time.monotonic()

            def _skipped_coupon(reason: str) -> dict[str, Any]:
                return {
                    "mode": "coupon_check" if dry_run else "coupon_claim",
                    "outcome_kind": "skipped",
                    "account_id": account_id,
                    "biz_date": biz_date,
                    "executed_at": now_iso,
                    "duration_ms": 0,
                    "summary": redact_text(reason),
                    "write_calls": 0,
                    "claimed": [],
                }

            row = self._load_account_row(account_id)
            if row is None:
                if is_manual or dry_run:
                    raise ServiceError(404, "account_not_found", "账号不存在或已销毁")
                return _skipped_coupon("账号不存在或已销毁")

            acct_status = str(row.get("status") or "")
            if dry_run:
                if acct_status == "lynkco_logged_out":
                    raise ServiceError(
                        409,
                        "lynkco_logged_out",
                        "当前已手动登出领克 App，请先点击「登录领克 App」后再检查售后服务券",
                    )
            elif is_manual:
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
            else:
                if acct_status != "active":
                    return _skipped_coupon(f"账号状态为 {acct_status}，已跳过售后券巡检")

            secrets = self.secrets_svc.get_secrets()
            if not secrets:
                if is_manual or dry_run:
                    raise ServiceError(
                        503,
                        "system_secrets_not_configured",
                        "服务端尚未初始化领克应用签名密钥，请联系管理员配置",
                    )
                return _skipped_coupon("系统签名密钥尚未配置，跳过售后券巡检")

            cached_token, refresh_tok, device_id, notify_cfg = self._decrypt_account_fields(
                account_id, row
            )
            extra_secrets = _collect_account_secrets(
                secrets, token=cached_token, refresh_token=refresh_tok, notify_cfg=notify_cfg
            )
            token_expire_at = row.get("token_expire_at")
            refresh_expire_at = row.get("refresh_expire_at")
            device_masked = _mask_device_id(device_id)
            token_refreshed = False
            steps: list[dict[str, Any]] = []

            def _record_step(
                phase: str,
                label: str,
                ok: bool,
                *,
                duration_ms: int,
                summary: str,
                params: dict[str, Any] | None = None,
            ) -> None:
                steps.append(
                    {
                        "step": len(steps) + 1,
                        "phase": phase,
                        "label": label,
                        "ok": ok,
                        "duration_ms": max(0, int(duration_ms)),
                        "timestamp": self._now_dt().strftime("%H:%M:%S"),
                        "summary": redact_text(summary, extra_secrets=extra_secrets),
                        "params": _redact_obj(params or {}, extra_secrets),
                    }
                )

            def _token_status() -> dict[str, Any]:
                return {
                    "source": "refreshed" if token_refreshed else "cache",
                    "refreshed": token_refreshed,
                    "token_expires_in_sec": _expires_in_sec(token_expire_at, float(now_ts)),
                    "refresh_expires_in_sec": _expires_in_sec(refresh_expire_at, float(now_ts)),
                    "device_id_masked": device_masked,
                }

            coupon_state = _load_coupon_state(row.get("aftersale_coupon_state_json"))

            async def _handle_coupon_gateway_error(raw_err: str) -> dict[str, Any]:
                safe_err = redact_text(raw_err, extra_secrets=extra_secrets)[:300]
                if is_manual or dry_run:
                    raise ServiceError(502, "gateway_error", safe_err)
                safe_summary = redact_text(f"售后券巡检网关/网络异常: {safe_err}", extra_secrets=extra_secrets)[:300]
                coupon_state["retry_after_ts"] = now_ts + _RETRY_DELAY_SEC
                state_json = _dump_coupon_state(coupon_state)
                with self.db.transaction() as conn:
                    conn.execute(
                        """
                        UPDATE accounts
                        SET last_coupon_check_at = ?,
                            last_coupon_check_status = 'failed',
                            last_coupon_check_summary = ?,
                            aftersale_coupon_state_json = ?,
                            updated_at = ?
                        WHERE id = ?
                        """,
                        (now_iso, safe_summary, state_json, now_iso, account_id),
                    )
                return {
                    "mode": "coupon_claim",
                    "outcome_kind": "gateway_error",
                    "account_id": account_id,
                    "biz_date": biz_date,
                    "executed_at": now_iso,
                    "duration_ms": int((time.monotonic() - started_mono) * 1000),
                    "summary": safe_summary,
                    "write_calls": 0,
                    "claimed": [],
                    "steps": steps,
                }

            async def _handle_coupon_auth_invalid(raw_reason: str) -> dict[str, Any]:
                safe_reason = redact_text(raw_reason, extra_secrets=extra_secrets)[:300]
                if is_manual or dry_run:
                    raise ServiceError(401, "auth_invalid", safe_reason)
                already_notified = int(row.get("auth_invalid_notified") or 0) == 1
                safe_summary = redact_text(f"售后券巡检鉴权失效: {safe_reason}", extra_secrets=extra_secrets)[:300]
                total_ms = int((time.monotonic() - started_mono) * 1000)
                _record_step(
                    "ERROR",
                    "鉴权失效拦截",
                    False,
                    duration_ms=total_ms,
                    summary=safe_summary,
                    params={"outcome_kind": "auth_invalid", "reason": safe_reason},
                )
                detail_str = _serialize_detail_json(
                    {
                        "mode": "coupon_claim",
                        "trigger_source": trigger_source,
                        "outcome_kind": "auth_invalid",
                        "duration_ms": total_ms,
                        "token_status": _token_status(),
                        "steps": steps,
                    },
                    extra_secrets,
                )
                with self.db.transaction() as conn:
                    cur = conn.execute(
                        """
                        UPDATE accounts
                        SET status = 'auth_invalid',
                            auth_invalid_reason = ?,
                            auth_invalid_notified = 1,
                            retry_after_ts = NULL,
                            last_coupon_check_at = ?,
                            last_coupon_check_status = 'auth_invalid',
                            last_coupon_check_summary = ?,
                            updated_at = ?
                        WHERE id = ?
                        """,
                        (safe_reason, now_iso, safe_summary, now_iso, account_id),
                    )
                    if cur.rowcount == 0:
                        return _skipped_coupon("账号在执行期间已被销毁")
                    self._insert_run_log_and_prune(
                        conn,
                        account_id=account_id,
                        biz_date=biz_date,
                        trigger_source=trigger_source,
                        db_status="auth_invalid",
                        sign_ok=False,
                        share_ok=False,
                        point_before=str(row.get("last_point") or "?"),
                        point_after=str(row.get("last_point") or "?"),
                        continue_days=_safe_int(row.get("last_continue_days")),
                        safe_summary=safe_summary,
                        created_at=now_iso,
                        detail_json=detail_str,
                    )
                if not already_notified:
                    body = (
                        f"### 登录态失效告警\n"
                        f"- 账号：`{row.get('display_label') or account_id}`\n"
                        f"- 场景：售后服务券定期巡检\n"
                        f"- 原因：{safe_reason}\n"
                        f"- 处理建议：请访问网页控制台重新登录领克账号。"
                    )
                    await self._send_account_notify(
                        "轻云签 · 登录态失效告警",
                        body,
                        notify_cfg,
                        level="timeSensitive",
                        extra_secrets=extra_secrets,
                    )
                return {
                    "mode": "coupon_claim",
                    "outcome_kind": "auth_invalid",
                    "account_id": account_id,
                    "biz_date": biz_date,
                    "executed_at": now_iso,
                    "duration_ms": total_ms,
                    "summary": safe_summary,
                    "write_calls": 0,
                    "claimed": [],
                    "steps": steps,
                }

            # 1. 解析可用 Token（过期先静默续期并落库）
            valid_cached = lynkco_login._cached_token_valid(
                cached_token, token_expire_at, now_ms=float(now_ts) * 1000.0
            )
            used_cached = bool(valid_cached)
            active_token = valid_cached

            if not active_token:
                if not refresh_tok or not device_id:
                    return await _handle_coupon_auth_invalid("缺少有效的 refreshToken 或 deviceId")
                t_ref = time.monotonic()
                try:
                    refreshed = await self._refresh_and_persist(
                        account_id, refresh_tok, device_id, secrets=secrets
                    )
                except _AccountDeletedDuringExecution:
                    if is_manual or dry_run:
                        raise ServiceError(404, "account_not_found", "账号不存在或已销毁") from None
                    return _skipped_coupon("账号在执行期间已被销毁")
                except Exception as exc:
                    err_kind, safe_msg = _classify_exception(exc, extra_secrets)
                    if err_kind == "gateway_error":
                        return await _handle_coupon_gateway_error(safe_msg)
                    return await _handle_coupon_auth_invalid(safe_msg)
                active_token = refreshed["token"]
                refresh_tok = refreshed["refreshToken"]
                token_refreshed = True
                token_expire_at = refreshed.get("expireAt") or token_expire_at
                refresh_expire_at = refreshed.get("refreshExpireAt") or refresh_expire_at
                extra_secrets = _collect_account_secrets(
                    secrets,
                    token=active_token,
                    refresh_token=refresh_tok,
                    notify_cfg=notify_cfg,
                )
                _record_step(
                    "AUTH",
                    "Access Token 静默续期并落库",
                    True,
                    duration_ms=int((time.monotonic() - t_ref) * 1000),
                    summary="缓存 Token 已过期，已通过 refreshToken 轮换新凭据并加密保存",
                    params={
                        "token_source": "refreshed",
                        "device_id": device_masked,
                        "token_expires_in_sec": _expires_in_sec(token_expire_at, float(now_ts)),
                    },
                )
            else:
                _record_step(
                    "AUTH",
                    "凭据缓存校验",
                    True,
                    duration_ms=0,
                    summary="命中本地加密缓存 Access Token，跳过刷新请求",
                    params={
                        "token_source": "cache",
                        "device_id": device_masked,
                        "token_expires_in_sec": _expires_in_sec(token_expire_at, float(now_ts)),
                    },
                )

            async def _invoke_scan(tok: str, seen_override: Mapping[str, Any]) -> dict[str, Any]:
                return await asyncio.to_thread(
                    lambda: self._call_with_session(
                        lambda sess: scan_and_claim_aftersale_coupons(
                            LynkCoAftersaleCouponClient(
                                tok,
                                session=sess,
                                device_id=device_id,
                                secrets=secrets,
                            ),
                            dry_run=dry_run,
                            seen_ids=seen_override,
                            retry_ineligible=force_retry_ineligible,
                            claim_interval_sec=interval_val,
                            now_ts=float(now_ts),
                        ),
                        observe_gateway=True,
                    )
                )

            def _inspect_coupon_result_error(res_obj: Mapping[str, Any]) -> tuple[str | None, str]:
                if res_obj.get("auth_error"):
                    return "per_user_auth_invalid", redact_text(
                        str(res_obj.get("error_message") or "登录态失效"),
                        extra_secrets=extra_secrets,
                    )
                if not res_obj.get("ok") and not res_obj.get("risk_stopped"):
                    raw_err = res_obj.get("raw_error_payload")
                    if raw_err is not None:
                        pk, pm = _classify_payload_dict(raw_err, extra_secrets)
                        if pk in ("gateway_error", "per_user_auth_invalid"):
                            return pk, pm
                    return "gateway_error", redact_text(
                        str(res_obj.get("error_message") or "售后券接口返回失败"),
                        extra_secrets=extra_secrets,
                    )
                return None, ""

            t_scan = time.monotonic()
            current_seen: dict[str, Any] = dict(coupon_state["seen_ids"])
            raw_res: dict[str, Any] | None = None
            need_auth_retry = False
            retry_err_msg = ""
            try:
                raw_res = await _invoke_scan(active_token, current_seen)
            except Exception as exc:
                err_kind, safe_msg = _classify_exception(exc, extra_secrets)
                if err_kind == "gateway_error":
                    return await _handle_coupon_gateway_error(safe_msg)
                need_auth_retry = True
                retry_err_msg = safe_msg
            else:
                res_err_kind, res_err_msg = _inspect_coupon_result_error(raw_res)
                if res_err_kind == "gateway_error":
                    return await _handle_coupon_gateway_error(res_err_msg)
                if res_err_kind == "per_user_auth_invalid":
                    if isinstance(raw_res.get("updated_seen"), Mapping):
                        current_seen = dict(raw_res["updated_seen"])
                    need_auth_retry = True
                    retry_err_msg = res_err_msg

            if need_auth_retry:
                if used_cached and refresh_tok and device_id:
                    t_r2 = time.monotonic()
                    try:
                        refreshed = await self._refresh_and_persist(
                            account_id, refresh_tok, device_id, secrets=secrets
                        )
                    except _AccountDeletedDuringExecution:
                        if is_manual or dry_run:
                            raise ServiceError(404, "account_not_found", "账号不存在或已销毁") from None
                        return _skipped_coupon("账号在执行期间已被销毁")
                    except Exception as r_exc:
                        r_kind, r_msg = _classify_exception(r_exc, extra_secrets)
                        if r_kind == "gateway_error":
                            return await _handle_coupon_gateway_error(r_msg)
                        return await _handle_coupon_auth_invalid(r_msg)
                    active_token = refreshed["token"]
                    refresh_tok = refreshed["refreshToken"]
                    token_refreshed = True
                    token_expire_at = refreshed.get("expireAt") or token_expire_at
                    refresh_expire_at = refreshed.get("refreshExpireAt") or refresh_expire_at
                    extra_secrets = _collect_account_secrets(
                        secrets,
                        token=active_token,
                        refresh_token=refresh_tok,
                        notify_cfg=notify_cfg,
                    )
                    _record_step(
                        "AUTH",
                        "售后券接口鉴权失效，强刷重试",
                        True,
                        duration_ms=int((time.monotonic() - t_r2) * 1000),
                        summary="上游返回登录态失效，已通过 refreshToken 强刷并重试一次",
                        params={"token_source": "refreshed_after_retry", "device_id": device_masked},
                    )
                    t_scan = time.monotonic()
                    try:
                        raw_res = await _invoke_scan(active_token, current_seen)
                    except Exception as retry_exc:
                        rk, rm = _classify_exception(retry_exc, extra_secrets)
                        if rk == "gateway_error":
                            return await _handle_coupon_gateway_error(rm)
                        return await _handle_coupon_auth_invalid(rm)
                    re_kind, re_msg = _inspect_coupon_result_error(raw_res)
                    if re_kind == "gateway_error":
                        return await _handle_coupon_gateway_error(re_msg)
                    if re_kind == "per_user_auth_invalid":
                        return await _handle_coupon_auth_invalid(re_msg)
                else:
                    return await _handle_coupon_auth_invalid(retry_err_msg)

            assert raw_res is not None
            scan_ms = int((time.monotonic() - t_scan) * 1000)
            counts = _redact_obj(dict(raw_res.get("counts") or {}), extra_secrets)
            categories = _redact_obj(list(raw_res.get("categories") or []), extra_secrets)
            items = _redact_obj(list(raw_res.get("items") or []), extra_secrets)
            claimed = _redact_obj(list(raw_res.get("claimed") or []), extra_secrets)
            already_submit = _redact_obj(
                list(raw_res.get("already_claimed_on_submit") or []), extra_secrets
            )
            ineligible = _redact_obj(list(raw_res.get("ineligible") or []), extra_secrets)
            unavailable = _redact_obj(list(raw_res.get("unavailable") or []), extra_secrets)
            failed = _redact_obj(list(raw_res.get("failed") or []), extra_secrets)
            write_calls = int(raw_res.get("write_calls") or 0)
            risk_stopped = bool(raw_res.get("risk_stopped"))

            _record_step(
                "COUPON_SCAN",
                "只读扫描「售后服务」分类卡券",
                True,
                duration_ms=scan_ms if dry_run else max(1, scan_ms // 2),
                summary=(
                    f"共扫描 {int(counts.get('total') or 0)} 张，"
                    f"免费可领 {int(counts.get('claimable_free') or 0)} 张，"
                    f"已领 {int(counts.get('already_claimed') or 0)} 张，"
                    f"非免费跳过 {int(counts.get('skipped_paid') or 0)} 张"
                ),
                params={
                    "categories": categories,
                    "counts": counts,
                },
            )

            if dry_run:
                claimable_cnt = int(counts.get("claimable_free") or 0)
                total_cnt = int(counts.get("total") or 0)
                check_summary = (
                    f"在架 {total_cnt} 张售后券，其中免费可领新券 {claimable_cnt} 张"
                    if total_cnt
                    else "当前「售后服务」分类暂无在架卡券"
                )
                total_ms = int((time.monotonic() - started_mono) * 1000)
                return {
                    "mode": "coupon_check",
                    "account_id": account_id,
                    "biz_date": biz_date,
                    "checked_at": self._now_dt().isoformat(),
                    "duration_ms": total_ms,
                    "categories": categories,
                    "items": items,
                    "counts": counts,
                    "write_calls": 0,
                    "summary": redact_text(check_summary, extra_secrets=extra_secrets),
                    "token_status": _token_status(),
                    "steps": steps,
                }

            # 领取模式：组装状态、落库、按条件记录 run_logs 与推送通知
            if write_calls > 0:
                _record_step(
                    "COUPON_CLAIM",
                    "提交免费售后服务券领取",
                    (not risk_stopped and len(failed) == 0),
                    duration_ms=max(1, scan_ms - max(1, scan_ms // 2)),
                    summary=(
                        f"提交 {write_calls} 次：成功 {len(claimed)}，已领 {len(already_submit)}，"
                        f"资格不符 {len(ineligible)}，失败 {len(failed)}"
                        + ("（触发风控已中止）" if risk_stopped else "")
                    ),
                    params={
                        "write_calls": write_calls,
                        "claimed_count": len(claimed),
                        "already_claimed_on_submit": len(already_submit),
                        "ineligible_count": len(ineligible),
                        "unavailable_count": len(unavailable),
                        "failed_count": len(failed),
                        "risk_stopped": risk_stopped,
                    },
                )
            else:
                _record_step(
                    "COUPON_CLAIM",
                    "跳过写操作",
                    True,
                    duration_ms=0,
                    summary="未发现新的免费可领售后服务券，本次 0 次领取请求",
                    params={"write_calls": 0},
                )

            if claimed:
                outcome_kind = "claimed"
                db_status = "coupon_claimed"
                names_preview = "、".join(str(c.get("name") or "售后券") for c in claimed[:3])
                if len(claimed) > 3:
                    names_preview += f" 等 {len(claimed)} 张"
                summary = f"售后券成功领取 {len(claimed)} 张：{names_preview}"
            elif risk_stopped:
                outcome_kind = "risk_stopped"
                db_status = "coupon_risk_stopped"
                summary = f"售后券领取触发风控/验证码已中止：{raw_res.get('error_message') or '请稍后再试'}"
            elif failed:
                outcome_kind = "partial"
                db_status = "coupon_partial"
                summary = f"售后券扫描 {int(counts.get('total') or 0)} 张，领取失败 {len(failed)} 张"
            else:
                outcome_kind = "no_new"
                db_status = "coupon_no_new"
                summary = (
                    f"售后券巡检完成：在架 {int(counts.get('total') or 0)} 张，暂无新的免费可领券"
                )
                if ineligible:
                    summary += f"（资格不符 {len(ineligible)} 张）"

            safe_summary = redact_text(summary, extra_secrets=extra_secrets)[:300]

            merged_seen = dict(raw_res.get("updated_seen") or current_seen)
            coupon_state["seen_ids"] = merged_seen
            coupon_state["retry_after_ts"] = None
            coupon_state["total_claimed_count"] = int(coupon_state["total_claimed_count"]) + len(claimed)
            if claimed:
                new_records = [
                    {
                        "id": str(c.get("id") or ""),
                        "name": str(c.get("name") or ""),
                        "value": str(c.get("value") or ""),
                        "validity": str(c.get("validity") or ""),
                        "claimed_at": str(c.get("claimed_at") or now_iso),
                    }
                    for c in claimed
                ]
                coupon_state["last_claimed_items"] = (
                    new_records + list(coupon_state["last_claimed_items"])
                )[:_COUPON_LAST_CLAIMED_LIMIT]

            state_json = _dump_coupon_state(coupon_state)
            should_insert_log = (
                is_manual or bool(claimed) or risk_stopped or outcome_kind == "partial"
            )
            should_notify = bool(claimed) or (risk_stopped and not is_manual)

            tok_status = _token_status()
            total_ms = int((time.monotonic() - started_mono) * 1000)
            detail_payload: dict[str, Any] = {
                "mode": "coupon_claim",
                "trigger_source": trigger_source,
                "outcome_kind": outcome_kind,
                "duration_ms": total_ms,
                "categories": categories,
                "counts": counts,
                "claimed": claimed,
                "write_calls": write_calls,
                "risk_stopped": risk_stopped,
                "token_status": tok_status,
                "steps": steps,
            }
            detail_str = _serialize_detail_json(detail_payload, extra_secrets)
            inserted_log_id: int | None = None

            with self.db.transaction() as conn:
                cur = conn.execute(
                    """
                    UPDATE accounts
                    SET last_coupon_check_at = ?,
                        last_coupon_check_status = ?,
                        last_coupon_check_summary = ?,
                        aftersale_coupon_state_json = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (now_iso, outcome_kind, safe_summary, state_json, now_iso, account_id),
                )
                if cur.rowcount == 0:
                    if is_manual:
                        raise ServiceError(404, "account_not_found", "账号不存在或已销毁")
                    return _skipped_coupon("账号在执行期间已被销毁")
                if should_insert_log:
                    self._insert_run_log_and_prune(
                        conn,
                        account_id=account_id,
                        biz_date=biz_date,
                        trigger_source=trigger_source,
                        db_status=db_status,
                        sign_ok=False,
                        share_ok=False,
                        point_before=str(row.get("last_point") or "?"),
                        point_after=str(row.get("last_point") or "?"),
                        continue_days=_safe_int(row.get("last_continue_days")),
                        safe_summary=safe_summary,
                        created_at=now_iso,
                        detail_json=detail_str,
                    )
                    last_row = conn.execute(
                        "SELECT id FROM run_logs WHERE account_id = ? ORDER BY id DESC LIMIT 1",
                        (account_id,),
                    ).fetchone()
                    if last_row is not None:
                        inserted_log_id = int(last_row["id"])

            notify_res: dict[str, Any] = {"skipped": True, "reason": "no_new_claimed"}
            report_md = redact_text(
                build_aftersale_coupon_markdown_report(raw_res), extra_secrets=extra_secrets
            )
            if should_notify:
                notify_res = await self._send_account_notify(
                    "轻云签 · 售后服务券自动领取",
                    report_md,
                    notify_cfg,
                    level="active",
                    extra_secrets=extra_secrets,
                )
                if inserted_log_id is not None:
                    detail_payload["notify_result"] = notify_res
                    updated_detail = _serialize_detail_json(detail_payload, extra_secrets)
                    with self.db.transaction() as conn:
                        conn.execute(
                            "UPDATE run_logs SET detail_json = ? WHERE id = ? AND account_id = ?",
                            (updated_detail, inserted_log_id, account_id),
                        )

            return {
                "mode": "coupon_claim",
                "outcome_kind": outcome_kind,
                "account_id": account_id,
                "biz_date": biz_date,
                "executed_at": now_iso,
                "duration_ms": int((time.monotonic() - started_mono) * 1000),
                "categories": categories,
                "items": items,
                "counts": counts,
                "claimed": claimed,
                "already_claimed_on_submit": already_submit,
                "ineligible": ineligible,
                "unavailable": unavailable,
                "failed": failed,
                "write_calls": write_calls,
                "risk_stopped": risk_stopped,
                "total_claimed_count": int(coupon_state["total_claimed_count"]),
                "summary": safe_summary,
                "token_status": tok_status,
                "notify_result": notify_res,
                "report_markdown": report_md,
                "steps": steps,
            }

    async def run_vehicle_snapshot(
        self,
        account_id: str,
        *,
        trigger_source: str = "manual",
    ) -> dict[str, Any]:
        """
        只读采集领克车辆档案、账户扩展参数与可选 GRIC 实时车况：
        - 走每账号 `asyncio.Lock` 防并发双刷 `refreshToken`；
        - 命中有效缓存 token 直接复用；上游返回鉴权失效且持有 `refreshToken` 时强刷重试 1 次；
        - 严禁发送唤醒/心跳请求（12V 蓄电池安全），不写 `run_logs`、常规刷新不发推送通知；
        - `trigger_source == "vehicle_scheduled"` 时遇网关异常仅落 `failed` 供退避重试，
          确认鉴权失效时标记 `auth_invalid` 并遵循 `auth_invalid_notified` 单次告警。
        """
        is_scheduled = trigger_source == "vehicle_scheduled"
        lock = self._get_account_lock(account_id)
        async with lock:
            started_mono = time.monotonic()
            now_dt = self._now_dt()
            now_ts = now_dt.timestamp()
            now_iso = now_dt.isoformat()
            biz_date = today_shanghai_str(self.clock)

            def _skipped_veh(reason: str) -> dict[str, Any]:
                return {
                    "mode": "vehicle_snapshot",
                    "outcome_kind": "skipped",
                    "account_id": account_id,
                    "biz_date": biz_date,
                    "checked_at": now_iso,
                    "duration_ms": int((time.monotonic() - started_mono) * 1000),
                    "summary": redact_text(reason),
                }

            row = self._load_account_row(account_id)
            if row is None:
                if is_scheduled:
                    return _skipped_veh("账号不存在或已销毁")
                raise ServiceError(404, "account_not_found", "账号不存在或已销毁")
            acct_status = str(row.get("status") or "")
            if is_scheduled and acct_status != "active":
                return _skipped_veh(f"账号状态为 {acct_status}，跳过定时车况刷新")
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

            secrets = self.secrets_svc.get_secrets()
            if not secrets:
                if is_scheduled:
                    return _skipped_veh("服务端尚未配置领克应用签名密钥")
                raise ServiceError(
                    503,
                    "system_secrets_not_configured",
                    "服务端尚未配置领克应用签名密钥，请联系管理员初始化",
                )

            cached_tok, refresh_tok, device_id, notify_cfg = self._decrypt_account_fields(
                account_id, row
            )
            token_expire_at = row.get("token_expire_at")
            refresh_expire_at = row.get("refresh_expire_at")
            device_masked = _mask_device_id(device_id)
            extra_secrets = _collect_account_secrets(
                secrets,
                token=cached_tok,
                refresh_token=refresh_tok,
                notify_cfg=notify_cfg,
            )
            gric_secret = str(secrets.get("gricSecret") or "").strip()
            lynkco_appsecret = str(secrets.get("lynkcoAppsecret") or "").strip()

            cached_gric_jwt = ""
            cached_gric_jwt_exp = 0
            raw_jwt_enc = str(row.get("vehicle_jwt_enc") or "")
            if raw_jwt_enc:
                try:
                    cached_gric_jwt = self.crypto.decrypt_field(
                        raw_jwt_enc,
                        table="accounts",
                        record_id=account_id,
                        column="vehicle_jwt_enc",
                    )
                    if cached_gric_jwt:
                        register_secret_value(cached_gric_jwt)
                        extra_secrets = tuple(dict.fromkeys((*extra_secrets, cached_gric_jwt)))
                except Exception:
                    cached_gric_jwt = ""
            raw_jwt_exp = row.get("vehicle_jwt_expire_at")
            if raw_jwt_exp is not None:
                try:
                    cached_gric_jwt_exp = int(raw_jwt_exp)
                except (TypeError, ValueError):
                    cached_gric_jwt_exp = 0

            steps: list[dict[str, Any]] = []
            token_refreshed = False

            def _record_step(
                phase: str,
                label: str,
                ok: bool,
                *,
                duration_ms: int = 0,
                summary: str = "",
                params: dict[str, Any] | None = None,
            ) -> None:
                steps.append(
                    {
                        "step": len(steps) + 1,
                        "phase": phase,
                        "label": label,
                        "ok": bool(ok),
                        "duration_ms": max(0, int(duration_ms)),
                        "timestamp": self._now_dt().strftime("%H:%M:%S"),
                        "summary": redact_text(summary, extra_secrets=extra_secrets),
                        "params": _redact_obj(params or {}, extra_secrets),
                    }
                )

            def _token_status() -> dict[str, Any]:
                return {
                    "source": "refreshed" if token_refreshed else "cache",
                    "refreshed": token_refreshed,
                    "token_expires_in_sec": _expires_in_sec(token_expire_at, float(now_ts)),
                    "refresh_expires_in_sec": _expires_in_sec(refresh_expire_at, float(now_ts)),
                    "device_id_masked": device_masked,
                }

            async def _handle_veh_gateway_error(raw_msg: str) -> dict[str, Any]:
                safe_err = redact_text(raw_msg, extra_secrets=extra_secrets)[:300]
                if not is_scheduled:
                    raise ServiceError(502, "gateway_error", f"上游网关异常：{safe_err}")
                with self.db.transaction() as conn:
                    conn.execute(
                        """
                        UPDATE accounts
                        SET last_vehicle_check_at = ?,
                            last_vehicle_check_status = 'failed',
                            updated_at = ?
                        WHERE id = ?
                        """,
                        (now_iso, now_iso, account_id),
                    )
                return {
                    "mode": "vehicle_snapshot",
                    "outcome_kind": "gateway_error",
                    "account_id": account_id,
                    "biz_date": biz_date,
                    "checked_at": now_iso,
                    "duration_ms": int((time.monotonic() - started_mono) * 1000),
                    "summary": f"定时车况刷新网关异常: {safe_err}",
                    "steps": steps,
                }

            async def _handle_veh_auth_invalid(raw_msg: str) -> dict[str, Any]:
                safe_err = redact_text(raw_msg, extra_secrets=extra_secrets)[:300]
                if not is_scheduled:
                    raise ServiceError(401, "auth_invalid", f"领克登录态已失效：{safe_err}")
                already_notified = int(row.get("auth_invalid_notified") or 0) == 1
                with self.db.transaction() as conn:
                    conn.execute(
                        """
                        UPDATE accounts
                        SET status = 'auth_invalid',
                            auth_invalid_reason = ?,
                            auth_invalid_notified = 1,
                            retry_after_ts = NULL,
                            last_vehicle_check_at = ?,
                            last_vehicle_check_status = 'auth_invalid',
                            updated_at = ?
                        WHERE id = ?
                        """,
                        (safe_err, now_iso, now_iso, account_id),
                    )
                if not already_notified:
                    body = (
                        f"### 登录态失效告警\n"
                        f"- 账号：`{row.get('display_label') or account_id}`\n"
                        f"- 场景：定时车辆与车联参数刷新\n"
                        f"- 原因：{safe_err}\n"
                        f"- 处理建议：请访问网页控制台重新登录领克账号。"
                    )
                    await self._send_account_notify(
                        "轻云签 · 登录态失效告警",
                        body,
                        notify_cfg,
                        level="timeSensitive",
                        extra_secrets=extra_secrets,
                    )
                return {
                    "mode": "vehicle_snapshot",
                    "outcome_kind": "auth_invalid",
                    "account_id": account_id,
                    "biz_date": biz_date,
                    "checked_at": now_iso,
                    "duration_ms": int((time.monotonic() - started_mono) * 1000),
                    "summary": f"定时车况刷新鉴权失效: {safe_err}",
                    "steps": steps,
                }

            valid_cached = lynkco_login._cached_token_valid(
                cached_tok, token_expire_at, now_ms=float(now_ts) * 1000.0
            )
            used_cached = bool(valid_cached)
            active_token = valid_cached
            t_auth = time.monotonic()
            if active_token:
                _record_step(
                    "AUTH",
                    "复用本地未过期 Token",
                    True,
                    duration_ms=int((time.monotonic() - t_auth) * 1000),
                    summary="命中缓存登录态，跳过续期请求",
                    params={"token_source": "cache", "device_id": device_masked},
                )
            elif refresh_tok and device_id:
                try:
                    refreshed = await self._refresh_and_persist(
                        account_id,
                        refresh_tok,
                        device_id,
                        secrets=secrets,
                    )
                except _AccountDeletedDuringExecution:
                    if is_scheduled:
                        return _skipped_veh("账号在执行期间已被销毁")
                    raise ServiceError(404, "account_not_found", "账号不存在或已销毁") from None
                except Exception as exc:
                    kind, msg = _classify_exception(exc, extra_secrets)
                    if kind == "gateway_error":
                        return await _handle_veh_gateway_error(msg)
                    return await _handle_veh_auth_invalid(msg)
                active_token = refreshed["token"]
                refresh_tok = refreshed["refreshToken"]
                token_refreshed = True
                token_expire_at = refreshed.get("expireAt") or token_expire_at
                refresh_expire_at = refreshed.get("refreshExpireAt") or refresh_expire_at
                extra_secrets = _collect_account_secrets(
                    secrets,
                    token=active_token,
                    refresh_token=refresh_tok,
                    notify_cfg=notify_cfg,
                )
                if cached_gric_jwt:
                    extra_secrets = tuple(dict.fromkeys((*extra_secrets, cached_gric_jwt)))
                _record_step(
                    "AUTH",
                    "自动续期 Token",
                    True,
                    duration_ms=int((time.monotonic() - t_auth) * 1000),
                    summary="已通过 refreshToken 续期并原子回写密文",
                    params={"token_source": "refreshed", "device_id": device_masked},
                )
            else:
                return await _handle_veh_auth_invalid("缺少有效领克登录凭据，请重新登录领克 App")

            def _invoke_fetch(tok: str, jwt_val: str, jwt_exp_val: int) -> dict[str, Any]:
                return self._call_with_session(
                    lambda sess: fetch_vehicle_and_profile_snapshot(
                        token=tok,
                        device_id=device_id,
                        secrets=secrets,
                        gric_secret=gric_secret,
                        lynkco_appsecret=lynkco_appsecret,
                        cached_gric_jwt=jwt_val,
                        cached_gric_jwt_exp=jwt_exp_val,
                        session=sess,
                        include_gric=True,
                        include_extended=True,
                        mask_personal_data=False,
                        now_ts=now_ts,
                    ),
                    observe_gateway=True,
                )

            t_fetch = time.monotonic()
            try:
                raw_snap = await asyncio.to_thread(
                    _invoke_fetch, active_token, cached_gric_jwt, cached_gric_jwt_exp
                )
            except Exception as exc:
                kind, msg = _classify_exception(exc, extra_secrets)
                if kind == "gateway_error":
                    return await _handle_veh_gateway_error(msg)
                if is_scheduled:
                    return await _handle_veh_gateway_error(f"抓取车辆参数失败：{msg}")
                raise ServiceError(502, "vehicle_fetch_failed", f"抓取车辆参数失败：{msg}") from None

            if not raw_snap.get("ok") and raw_snap.get("error_kind") == "auth_invalid":
                if used_cached and not token_refreshed and refresh_tok and device_id:
                    t_r2 = time.monotonic()
                    try:
                        refreshed = await self._refresh_and_persist(
                            account_id,
                            refresh_tok,
                            device_id,
                            secrets=secrets,
                        )
                    except _AccountDeletedDuringExecution:
                        if is_scheduled:
                            return _skipped_veh("账号在执行期间已被销毁")
                        raise ServiceError(404, "account_not_found", "账号不存在或已销毁") from None
                    except Exception as r_exc:
                        rk, rm = _classify_exception(r_exc, extra_secrets)
                        if rk == "gateway_error":
                            return await _handle_veh_gateway_error(rm)
                        return await _handle_veh_auth_invalid(rm)
                    active_token = refreshed["token"]
                    refresh_tok = refreshed["refreshToken"]
                    token_refreshed = True
                    token_expire_at = refreshed.get("expireAt") or token_expire_at
                    refresh_expire_at = refreshed.get("refreshExpireAt") or refresh_expire_at
                    extra_secrets = _collect_account_secrets(
                        secrets, token=active_token, refresh_token=refresh_tok, notify_cfg=notify_cfg
                    )
                    if cached_gric_jwt:
                        extra_secrets = tuple(dict.fromkeys((*extra_secrets, cached_gric_jwt)))
                    _record_step(
                        "AUTH",
                        "接口鉴权失效，强刷重试",
                        True,
                        duration_ms=int((time.monotonic() - t_r2) * 1000),
                        summary="上游返回登录态失效，已强刷并重试一次",
                        params={"token_source": "refreshed_after_retry", "device_id": device_masked},
                    )
                    t_fetch = time.monotonic()
                    try:
                        raw_snap = await asyncio.to_thread(
                            _invoke_fetch, active_token, cached_gric_jwt, cached_gric_jwt_exp
                        )
                    except Exception as exc2:
                        k2, m2 = _classify_exception(exc2, extra_secrets)
                        if k2 == "gateway_error":
                            return await _handle_veh_gateway_error(m2)
                        if is_scheduled:
                            return await _handle_veh_gateway_error(f"抓取车辆参数失败：{m2}")
                        raise ServiceError(502, "vehicle_fetch_failed", f"抓取车辆参数失败：{m2}") from None
                if not raw_snap.get("ok") and raw_snap.get("error_kind") == "auth_invalid":
                    err_msg = str(raw_snap.get("error_message") or "登录态已失效")
                    return await _handle_veh_auth_invalid(err_msg)

            fetch_ms = int((time.monotonic() - t_fetch) * 1000)
            new_gric_jwt = str(raw_snap.pop("new_gric_jwt", "") or "")
            new_gric_jwt_exp = int(raw_snap.pop("new_gric_jwt_exp", 0) or 0)
            gric_jwt_updated = bool(raw_snap.pop("gric_jwt_updated", False))
            if new_gric_jwt:
                register_secret_value(new_gric_jwt)
                extra_secrets = tuple(dict.fromkeys((*extra_secrets, new_gric_jwt)))

            raw_snap.pop("ok", None)
            owner_snapshot = _scrub_credentials_only(raw_snap, extra_secrets)
            ep_statuses = owner_snapshot.get("endpoint_statuses") or {}
            ok_cnt = sum(1 for v in ep_statuses.values() if isinstance(v, Mapping) and v.get("ok"))
            total_ep = len(ep_statuses)
            gric_info = owner_snapshot.get("gric") or {}
            vehicles_list = owner_snapshot.get("vehicles") or []

            _record_step(
                "VEHICLE_DIRECT",
                "直连采集车辆档案与账户扩展",
                ok_cnt > 0,
                duration_ms=fetch_ms,
                summary=f"接口成功 {ok_cnt}/{total_ep}，识别车辆 {len(vehicles_list)} 辆",
                params={"endpoint_statuses": ep_statuses},
            )
            _record_step(
                "GRIC_TELEMATICS",
                "GRIC 实时车联状态",
                gric_info.get("status") in ("ok", "not_configured"),
                duration_ms=0,
                summary=str(gric_info.get("message") or gric_info.get("status") or ""),
                params={"status": gric_info.get("status"), "jwt_updated": gric_jwt_updated},
            )

            gric_st = str(gric_info.get("status") or "")
            veh_check_status = (
                "ok"
                if gric_st == "ok"
                else ("direct_only" if gric_st == "not_configured" else "gric_unavailable")
            )
            snap_json = json.dumps(owner_snapshot, ensure_ascii=False, separators=(",", ":"))
            with self.db.transaction() as conn:
                key_row = conn.execute(
                    "SELECT user_vault_pub_key FROM accounts WHERE id = ?",
                    (account_id,),
                ).fetchone()
                if key_row is None:
                    if is_scheduled:
                        return _skipped_veh("账号在执行期间已被销毁")
                    raise ServiceError(404, "account_not_found", "账号不存在或已销毁")
                vault_pub_key = str(key_row["user_vault_pub_key"] or "").strip()
                if vault_pub_key:
                    snap_enc = seal_user_vault_data(
                        vault_pub_key,
                        snap_json,
                        account_id=account_id,
                        column="vehicle_snapshot_enc",
                    )
                else:
                    snap_enc = self.crypto.encrypt_field(
                        snap_json,
                        table="accounts",
                        record_id=account_id,
                        column="vehicle_snapshot_enc",
                    )

                if gric_jwt_updated and new_gric_jwt:
                    jwt_enc = self.crypto.encrypt_field(
                        new_gric_jwt,
                        table="accounts",
                        record_id=account_id,
                        column="vehicle_jwt_enc",
                    )
                    cur = conn.execute(
                        """
                        UPDATE accounts
                        SET vehicle_jwt_enc = ?,
                            vehicle_jwt_expire_at = ?,
                            vehicle_snapshot_enc = ?,
                            vehicle_snapshot_json = '',
                            last_vehicle_check_at = ?,
                            last_vehicle_check_status = ?,
                            updated_at = ?
                        WHERE id = ?
                        """,
                        (jwt_enc, new_gric_jwt_exp or None, snap_enc, now_iso, veh_check_status, now_iso, account_id),
                    )
                else:
                    cur = conn.execute(
                        """
                        UPDATE accounts
                        SET vehicle_snapshot_enc = ?,
                            vehicle_snapshot_json = '',
                            last_vehicle_check_at = ?,
                            last_vehicle_check_status = ?,
                            updated_at = ?
                        WHERE id = ?
                        """,
                        (snap_enc, now_iso, veh_check_status, now_iso, account_id),
                    )
                if cur.rowcount == 0:
                    if is_scheduled:
                        return _skipped_veh("账号在执行期间已被销毁")
                    raise ServiceError(404, "account_not_found", "账号不存在或已销毁")

            summary_parts = [f"已采集 {len(vehicles_list)} 辆车辆档案（直连 {ok_cnt}/{total_ep} 成功）"]
            if gric_info.get("status") == "ok":
                summary_parts.append("GRIC 实时车况已同步")
            elif gric_info.get("status") == "not_configured":
                summary_parts.append("GRIC 未配置（可于 /admin 补录 gricSecret 解锁实时车况）")
            else:
                summary_parts.append("GRIC 暂不可用")

            return {
                "mode": "vehicle_snapshot",
                "outcome_kind": "success",
                "account_id": account_id,
                "biz_date": biz_date,
                "checked_at": now_iso,
                "duration_ms": int((time.monotonic() - started_mono) * 1000),
                "snapshot": owner_snapshot,
                "gric_configured": bool(gric_secret),
                "summary": redact_text("；".join(summary_parts), extra_secrets=extra_secrets),
                "token_status": _token_status(),
                "steps": steps,
            }

    async def _run_gric_account_operation(
        self,
        account_id: str,
        *,
        action_label: str,
        invoke_fn: Callable[[Any, str, str, Mapping[str, str], str, str, str, int, float], dict[str, Any]],
        extra_error_secrets: tuple[str, ...] = (),
    ) -> tuple[dict[str, Any], dict[str, Any], tuple[str, ...]]:
        """
        通用 GRIC 按需读写操作包装（行程、轨迹、充电记录、远控执行/轮询）：
        - 持有每账号 `asyncio.Lock`；
        - 校验账号活跃、领克凭据与 `gricSecret` 就绪；
        - 自动续期过期 token，持久化更新后的加密 GRIC JWT，绝不向返回体泄露凭据。
        """
        lock = self._get_account_lock(account_id)
        async with lock:
            now_dt = self._now_dt()
            now_ts = now_dt.timestamp()
            now_iso = now_dt.isoformat()

            row = self._load_account_row(account_id)
            if row is None:
                raise ServiceError(404, "account_not_found", "账号不存在或已销毁")
            acct_status = str(row.get("status") or "")
            if acct_status == "lynkco_logged_out":
                raise ServiceError(
                    409,
                    "lynkco_logged_out",
                    f"当前已手动登出领克 App，请先点击「登录领克 App」后再{action_label}",
                )
            if acct_status in ("auth_invalid", "disabled_by_admin"):
                raise ServiceError(
                    409,
                    "account_not_active",
                    f"账号当前状态为 {acct_status}，无法{action_label}",
                )

            secrets = self.secrets_svc.get_secrets()
            if not secrets:
                raise ServiceError(
                    503,
                    "system_secrets_not_configured",
                    "服务端尚未配置领克应用签名密钥，请联系管理员初始化",
                )
            gric_secret = str(secrets.get("gricSecret") or "").strip()
            if not gric_secret:
                raise ServiceError(
                    503,
                    "gric_not_configured",
                    f"服务端尚未配置 gricSecret，无法{action_label}",
                )
            lynkco_appsecret = str(secrets.get("lynkcoAppsecret") or "").strip()

            cached_tok, refresh_tok, device_id, notify_cfg = self._decrypt_account_fields(
                account_id, row
            )
            token_expire_at = row.get("token_expire_at")
            extra_secrets = _collect_account_secrets(
                secrets,
                token=cached_tok,
                refresh_token=refresh_tok,
                notify_cfg=notify_cfg,
            )

            cached_gric_jwt = ""
            cached_gric_jwt_exp = 0
            raw_jwt_enc = str(row.get("vehicle_jwt_enc") or "")
            if raw_jwt_enc:
                try:
                    cached_gric_jwt = self.crypto.decrypt_field(
                        raw_jwt_enc,
                        table="accounts",
                        record_id=account_id,
                        column="vehicle_jwt_enc",
                    )
                    if cached_gric_jwt:
                        register_secret_value(cached_gric_jwt)
                        extra_secrets = tuple(dict.fromkeys((*extra_secrets, cached_gric_jwt)))
                except Exception:
                    cached_gric_jwt = ""
            raw_jwt_exp = row.get("vehicle_jwt_expire_at")
            if raw_jwt_exp is not None:
                try:
                    cached_gric_jwt_exp = int(raw_jwt_exp)
                except (TypeError, ValueError):
                    cached_gric_jwt_exp = 0

            valid_cached = lynkco_login._cached_token_valid(
                cached_tok, token_expire_at, now_ms=float(now_ts) * 1000.0
            )
            active_token = valid_cached
            if not active_token:
                if not refresh_tok or not device_id:
                    raise ServiceError(401, "auth_invalid", "缺少有效领克登录凭据，请重新登录领克 App")
                try:
                    refreshed = await self._refresh_and_persist(
                        account_id,
                        refresh_tok,
                        device_id,
                        secrets=secrets,
                    )
                except _AccountDeletedDuringExecution:
                    raise ServiceError(404, "account_not_found", "账号不存在或已销毁") from None
                except Exception as exc:
                    kind, msg = _classify_exception(exc, extra_secrets)
                    if kind == "gateway_error":
                        raise ServiceError(502, "gateway_error", f"上游网关异常：{msg}") from None
                    raise ServiceError(401, "auth_invalid", f"领克登录态已失效：{msg}") from None
                active_token = refreshed["token"]
                refresh_tok = refreshed["refreshToken"]
                extra_secrets = _collect_account_secrets(
                    secrets,
                    token=active_token,
                    refresh_token=refresh_tok,
                    notify_cfg=notify_cfg,
                )
                if cached_gric_jwt:
                    extra_secrets = tuple(dict.fromkeys((*extra_secrets, cached_gric_jwt)))

            err_secrets = tuple(dict.fromkeys((*extra_secrets, *extra_error_secrets)))

            def _exec_sync() -> dict[str, Any]:
                return self._call_with_session(
                    lambda sess: invoke_fn(
                        sess,
                        active_token,
                        device_id,
                        secrets,
                        gric_secret,
                        lynkco_appsecret,
                        cached_gric_jwt,
                        cached_gric_jwt_exp,
                        now_ts,
                    ),
                    observe_gateway=True,
                )

            try:
                raw_res = await asyncio.to_thread(_exec_sync)
            except ValueError as exc:
                safe_v = redact_text(str(exc), extra_secrets=err_secrets)
                for sec in extra_error_secrets:
                    if sec:
                        safe_v = safe_v.replace(sec, "***")
                raise ServiceError(400, "invalid_request_params", safe_v) from None
            except Exception as exc:
                kind, msg = _classify_exception(exc, err_secrets)
                for sec in extra_error_secrets:
                    if sec:
                        msg = msg.replace(sec, "***")
                if kind == "gateway_error":
                    raise ServiceError(502, "gateway_error", f"上游网关异常：{msg}") from None
                raise ServiceError(502, "gric_operation_failed", f"{action_label}失败：{msg}") from None

            new_gric_jwt = str(raw_res.pop("new_gric_jwt", "") or "")
            new_gric_jwt_exp = int(raw_res.pop("new_gric_jwt_exp", 0) or 0)
            gric_jwt_updated = bool(raw_res.pop("gric_jwt_updated", False))
            if new_gric_jwt:
                register_secret_value(new_gric_jwt)
                extra_secrets = tuple(dict.fromkeys((*extra_secrets, new_gric_jwt)))

            if gric_jwt_updated and new_gric_jwt:
                jwt_enc = self.crypto.encrypt_field(
                    new_gric_jwt,
                    table="accounts",
                    record_id=account_id,
                    column="vehicle_jwt_enc",
                )
                with self.db.transaction() as conn:
                    conn.execute(
                        """
                        UPDATE accounts
                        SET vehicle_jwt_enc = ?,
                            vehicle_jwt_expire_at = ?,
                            updated_at = ?
                        WHERE id = ?
                        """,
                        (jwt_enc, new_gric_jwt_exp or None, now_iso, account_id),
                    )

            clean_res = _scrub_credentials_only(raw_res, tuple(dict.fromkeys((*extra_secrets, *extra_error_secrets))))
            return row, clean_res, extra_secrets

    async def run_vehicle_trips(
        self,
        account_id: str,
        *,
        page_num: int = 1,
        page_size: int = 20,
    ) -> dict[str, Any]:
        """按需只读分页查询 GRIC 行车日志（完整未脱敏，复用/持久化加密 GRIC JWT）。"""
        _, clean_res, _ = await self._run_gric_account_operation(
            account_id,
            action_label="查询行车日志",
            invoke_fn=lambda sess, tok, dev, sec, gs, appsec, jwt, exp, ts: fetch_gric_driving_trips(
                token=tok,
                device_id=dev,
                secrets=sec,
                gric_secret=gs,
                lynkco_appsecret=appsec,
                cached_gric_jwt=jwt,
                cached_gric_jwt_exp=exp,
                page_num=page_num,
                page_size=page_size,
                session=sess,
                now_ts=ts,
            ),
        )
        return clean_res

    async def run_vehicle_trip_trackpoints(
        self,
        account_id: str,
        *,
        trip_id: str,
        trip_report_time: str = "",
    ) -> dict[str, Any]:
        """按需只读查询指定行程的完整 GPS 轨迹点列表。"""
        _, clean_res, _ = await self._run_gric_account_operation(
            account_id,
            action_label="查询行程轨迹",
            invoke_fn=lambda sess, tok, dev, sec, gs, appsec, jwt, exp, ts: fetch_gric_trip_trackpoints(
                token=tok,
                device_id=dev,
                secrets=sec,
                gric_secret=gs,
                trip_id=trip_id,
                trip_report_time=trip_report_time,
                lynkco_appsecret=appsec,
                cached_gric_jwt=jwt,
                cached_gric_jwt_exp=exp,
                session=sess,
                now_ts=ts,
            ),
        )
        return clean_res

    async def run_vehicle_charging_records(
        self,
        account_id: str,
        *,
        page_num: int = 1,
        page_size: int = 20,
    ) -> dict[str, Any]:
        """按需只读分页查询 GRIC 历史充电记录。"""
        _, clean_res, _ = await self._run_gric_account_operation(
            account_id,
            action_label="查询充电记录",
            invoke_fn=lambda sess, tok, dev, sec, gs, appsec, jwt, exp, ts: fetch_gric_charging_records(
                token=tok,
                device_id=dev,
                secrets=sec,
                gric_secret=gs,
                lynkco_appsecret=appsec,
                cached_gric_jwt=jwt,
                cached_gric_jwt_exp=exp,
                page_num=page_num,
                page_size=page_size,
                session=sess,
                now_ts=ts,
            ),
        )
        return clean_res

    async def run_vehicle_remote_control(
        self,
        account_id: str,
        *,
        action: str,
        params: Mapping[str, Any] | None = None,
        pin_code: str = "",
        vault_priv_raw: bytes | None = None,
    ) -> dict[str, Any]:
        """
        执行受控 GRIC 远程车控指令并将脱 PIN 审计记录用用户 X25519 公钥封存至 `remote_control_logs_enc`。
        """
        if action not in REMOTE_CONTROL_ACTIONS:
            raise ServiceError(400, "unknown_remote_control_action", f"不支持的远程车控指令：{action}")
        action_meta = REMOTE_CONTROL_ACTIONS[action]
        cleaned_pin = str(pin_code or "").strip()
        pin_scrub = (cleaned_pin,) if cleaned_pin else ()

        _, clean_res, extra_secrets = await self._run_gric_account_operation(
            account_id,
            action_label="执行远程车控",
            invoke_fn=lambda sess, tok, dev, sec, gs, appsec, jwt, exp, ts: execute_gric_remote_control(
                token=tok,
                device_id=dev,
                secrets=sec,
                gric_secret=gs,
                action=action,
                params=params,
                pin_code=cleaned_pin,
                lynkco_appsecret=appsec,
                cached_gric_jwt=jwt,
                cached_gric_jwt_exp=exp,
                poll_result=True,
                poll_attempts=3,
                poll_interval_sec=2.0,
                session=sess,
                now_ts=ts,
            ),
            extra_error_secrets=pin_scrub,
        )

        # 确保任何返回文本都不包含 pin_code
        msg_text = str(clean_res.get("message") or "")
        if cleaned_pin and cleaned_pin in msg_text:
            msg_text = msg_text.replace(cleaned_pin, "***")
            clean_res["message"] = msg_text

        now_iso = self._now_dt().isoformat()
        audit_entry = {
            "executed_at": str(clean_res.get("executed_at") or now_iso),
            "action": action,
            "action_label": str(clean_res.get("action_label") or action_meta.get("label") or action),
            "risk_level": str(action_meta.get("risk_level") or "medium"),
            "params": _sanitize_rc_params(params),
            "service_id": str(clean_res.get("service_id") or ""),
            "session_id": str(clean_res.get("session_id") or ""),
            "command_status": str(clean_res.get("command_status") or ""),
            "ok": bool(clean_res.get("ok")),
            "message": redact_text(msg_text, extra_secrets=extra_secrets)[:200],
        }

        uv_prefix = f"{USER_VAULT_DATA_PREFIX}:"
        has_valid_priv = isinstance(vault_priv_raw, (bytes, bytearray)) and len(vault_priv_raw) == 32
        with self.db.transaction() as conn:
            rc_row = conn.execute(
                "SELECT user_vault_pub_key, remote_control_logs_enc FROM accounts WHERE id = ?",
                (account_id,),
            ).fetchone()
            if rc_row is not None:
                vault_pub_key = str(rc_row["user_vault_pub_key"] or "").strip()
                existing_enc = str(rc_row["remote_control_logs_enc"] or "").strip()
                existing_logs: list[dict[str, Any]] = []
                can_safely_update_logs = True
                if existing_enc.startswith(uv_prefix):
                    if not has_valid_priv:
                        # 防御性保护：缺少用户解密私钥时绝不盲目覆盖既有 uv1: 密文历史记录
                        can_safely_update_logs = False
                    else:
                        try:
                            plain_logs = unseal_user_vault_data(
                                bytes(vault_priv_raw),
                                existing_enc,
                                account_id=account_id,
                                column="remote_control_logs_enc",
                            )
                            parsed_logs = json.loads(plain_logs)
                            if isinstance(parsed_logs, list):
                                existing_logs = [it for it in parsed_logs if isinstance(it, dict)]
                        except (ValueError, json.JSONDecodeError):
                            can_safely_update_logs = False
                elif existing_enc.startswith("v1:"):
                    try:
                        plain_logs = self.crypto.decrypt_field(
                            existing_enc,
                            table="accounts",
                            record_id=account_id,
                            column="remote_control_logs_enc",
                        )
                        parsed_logs = json.loads(plain_logs)
                        if isinstance(parsed_logs, list):
                            existing_logs = [it for it in parsed_logs if isinstance(it, dict)]
                    except Exception:
                        existing_logs = []

                if can_safely_update_logs:
                    merged_logs = ([audit_entry] + existing_logs)[:_REMOTE_CONTROL_LOGS_RETENTION]
                    logs_json = json.dumps(merged_logs, ensure_ascii=False, separators=(",", ":"))
                    if vault_pub_key:
                        sealed_logs = seal_user_vault_data(
                            vault_pub_key,
                            logs_json,
                            account_id=account_id,
                            column="remote_control_logs_enc",
                        )
                    else:
                        sealed_logs = self.crypto.encrypt_field(
                            logs_json,
                            table="accounts",
                            record_id=account_id,
                            column="remote_control_logs_enc",
                        )
                    conn.execute(
                        """
                        UPDATE accounts
                        SET remote_control_logs_enc = ?,
                            updated_at = ?
                        WHERE id = ?
                        """,
                        (sealed_logs, now_iso, account_id),
                    )

        return clean_res

    async def poll_vehicle_remote_control(
        self,
        account_id: str,
        *,
        session_id: str,
    ) -> dict[str, Any]:
        """按 `session_id` 单次轮询远程车控指令异步执行状态。"""
        _, clean_res, _ = await self._run_gric_account_operation(
            account_id,
            action_label="轮询远程车控状态",
            invoke_fn=lambda sess, tok, dev, sec, gs, appsec, jwt, exp, ts: poll_gric_remote_control_result(
                token=tok,
                device_id=dev,
                secrets=sec,
                gric_secret=gs,
                session_id=session_id,
                lynkco_appsecret=appsec,
                cached_gric_jwt=jwt,
                cached_gric_jwt_exp=exp,
                session=sess,
                now_ts=ts,
            ),
        )
        return clean_res

    async def save_and_sync_departure_plan(
        self,
        account_id: str,
        plan_req: DeparturePlanSaveRequest,
    ) -> dict[str, Any]:
        """保存预约出行计划：优先尝试原车 setTravelPlan 接口，不可用时自动激活云端定时舒适控制冗余。"""
        now_dt = self._now_dt()
        now_iso = now_dt.isoformat()
        with self.db.connect() as conn:
            row = conn.execute(
                "SELECT departure_plan_json FROM accounts WHERE id = ?",
                (account_id,),
            ).fetchone()
        if row is None:
            raise ServiceError(404, "account_not_found", "账号不存在或已销毁")
        prev_plan = load_departure_plan(row["departure_plan_json"])

        plan: dict[str, Any] = {
            **prev_plan,
            "enabled": bool(plan_req.enabled),
            "mode": str(plan_req.mode),
            "time": str(plan_req.time),
            "days": list(plan_req.days),
            "ac_enabled": bool(plan_req.ac_enabled),
            "ac_mode": str(plan_req.ac_mode),
            "temperature": float(plan_req.temperature),
            "duration_min": int(plan_req.duration_min),
            "battery_warm": bool(plan_req.battery_warm),
            "seat_heat_driver_level": int(plan_req.seat_heat_driver_level),
            "seat_heat_passenger_level": int(plan_req.seat_heat_passenger_level),
            "seat_vent_driver_level": int(plan_req.seat_vent_driver_level),
            "seat_vent_passenger_level": int(plan_req.seat_vent_passenger_level),
            "steering_heat": bool(plan_req.steering_heat),
            "defrost": bool(plan_req.defrost),
            "cabin_ventilation": bool(plan_req.cabin_ventilation),
            "notify_on_run": bool(plan_req.notify_on_run),
        }
        if prev_plan.get("time") != plan["time"] or (not prev_plan.get("enabled") and plan["enabled"]):
            plan["last_cloud_run_date"] = ""

        win = compute_departure_schedule_window(plan, now_dt)
        native_synced = False
        try_native_write = (
            (plan["enabled"] and plan["mode"] in ("native_fallback", "native_only"))
            or (
                not plan["enabled"]
                and (
                    prev_plan.get("native_status") == "synced"
                    or plan["mode"] in ("native_fallback", "native_only")
                )
            )
        )

        if not plan["enabled"]:
            plan["cloud_fallback_active"] = False
            if try_native_write:
                try:
                    _, n_res, _ = await self._run_gric_account_operation(
                        account_id,
                        action_label="关闭原车预约出行",
                        invoke_fn=lambda sess, tok, dev, sec, gs, appsec, jwt, exp, ts: set_gric_travel_plan(
                            token=tok,
                            device_id=dev,
                            secrets=sec,
                            gric_secret=gs,
                            enabled=False,
                            departure_time=plan["time"],
                            days=plan["days"] or [1],
                            ac_enabled=False,
                            battery_warm=False,
                            lynkco_appsecret=appsec,
                            cached_gric_jwt=jwt,
                            cached_gric_jwt_exp=exp,
                            session=sess,
                            now_ts=ts,
                        ),
                    )
                    plan["native_synced_at"] = now_iso
                    if n_res.get("ok"):
                        plan["native_status"] = "disabled"
                        plan["native_message"] = redact_text(str(n_res.get("message") or "原车预约出行已关闭"))[:180]
                    else:
                        plan["native_status"] = "failed"
                        plan["native_message"] = redact_text(str(n_res.get("message") or "原车关闭未确认"))[:180]
                except Exception as exc:
                    plan["native_synced_at"] = now_iso
                    plan["native_status"] = "failed"
                    plan["native_message"] = redact_text(str(exc))[:180]
            else:
                plan["native_status"] = "idle"
                plan["native_message"] = "已关闭预约出行"
            summary_msg = "预约出行已关闭"
        elif plan["mode"] == "cloud_only":
            plan["native_status"] = "skipped"
            plan["native_message"] = "已选择云端定时模式，由服务端按时启动空调/加热/通风"
            plan["native_synced_at"] = ""
            plan["cloud_fallback_active"] = True
            summary_msg = (
                f"已启用云端定时出发准备（出发 {plan['time']}，提前 {win['lead_minutes']} 分钟于 {win['trigger_time']} 启动），"
                "不调用原车预约接口"
            )
        else:
            try:
                _, n_res, _ = await self._run_gric_account_operation(
                    account_id,
                    action_label="同步原车预约出行",
                    invoke_fn=lambda sess, tok, dev, sec, gs, appsec, jwt, exp, ts: set_gric_travel_plan(
                        token=tok,
                        device_id=dev,
                        secrets=sec,
                        gric_secret=gs,
                        enabled=True,
                        departure_time=plan["time"],
                        days=plan["days"],
                        ac_enabled=plan["ac_enabled"],
                        battery_warm=plan["battery_warm"],
                        temperature=plan["temperature"],
                        duration_min=plan["duration_min"],
                        seat_heat_driver_level=plan["seat_heat_driver_level"],
                        seat_heat_passenger_level=plan["seat_heat_passenger_level"],
                        seat_vent_driver_level=plan["seat_vent_driver_level"],
                        seat_vent_passenger_level=plan["seat_vent_passenger_level"],
                        steering_heat=plan["steering_heat"],
                        lynkco_appsecret=appsec,
                        cached_gric_jwt=jwt,
                        cached_gric_jwt_exp=exp,
                        session=sess,
                        now_ts=ts,
                    ),
                )
                plan["native_synced_at"] = now_iso
                if n_res.get("ok"):
                    native_synced = True
                    plan["native_status"] = "synced"
                    plan["native_message"] = redact_text(str(n_res.get("message") or "原车预约出行已同步"))[:180]
                    if plan["mode"] == "native_fallback" and has_departure_cloud_actions(plan):
                        plan["cloud_fallback_active"] = True
                        summary_msg = (
                            f"原车预约已同步（出发 {plan['time']}），同时已启用云端双保险于 {win['trigger_time']}"
                            f"（出发前 {win['lead_minutes']} 分钟）定时启动预调"
                        )
                    else:
                        plan["cloud_fallback_active"] = False
                        summary_msg = f"原车预约出行已同步（出发 {plan['time']}），未启用云端触发"
                else:
                    err_txt = redact_text(str(n_res.get("message") or "原车预约出行接口不可用"))[:180]
                    plan["native_status"] = "failed"
                    plan["native_message"] = err_txt
                    if plan["mode"] == "native_fallback":
                        if _build_departure_cloud_actions(plan):
                            plan["cloud_fallback_active"] = True
                            summary_msg = (
                                f"原车接口不可用（{err_txt}），已自动切换为云端于 {win['trigger_time']}"
                                f"（出发前 {win['lead_minutes']} 分钟）定时启动空调/加热/通风冗余"
                            )
                        else:
                            plan["cloud_fallback_active"] = False
                            summary_msg = (
                                f"原车接口不可用（{err_txt}），且当前仅勾选了原车电池预热，"
                                "无云端可执行的空调/加热/通风项，无法启用云端冗余"
                            )
                    else:
                        plan["cloud_fallback_active"] = False
                        summary_msg = f"原车预约出行同步失败：{err_txt}"
            except Exception as exc:
                err_txt = redact_text(str(exc))[:180]
                plan["native_synced_at"] = now_iso
                plan["native_status"] = "failed"
                plan["native_message"] = err_txt
                if plan["mode"] == "native_fallback":
                    if _build_departure_cloud_actions(plan):
                        plan["cloud_fallback_active"] = True
                        summary_msg = (
                            f"原车接口不可用（{err_txt}），已自动切换为云端于 {win['trigger_time']}"
                            f"（出发前 {win['lead_minutes']} 分钟）定时启动空调/加热/通风冗余"
                        )
                    else:
                        plan["cloud_fallback_active"] = False
                        summary_msg = (
                            f"原车接口不可用（{err_txt}），且当前仅勾选了原车电池预热，"
                            "无云端可执行的空调/加热/通风项，无法启用云端冗余"
                        )
                else:
                    plan["cloud_fallback_active"] = False
                    summary_msg = f"原车预约出行同步失败：{err_txt}"

        serialized = json.dumps(plan, ensure_ascii=False, separators=(",", ":"))
        with self.db.transaction() as conn:
            conn.execute(
                """
                UPDATE accounts
                SET departure_plan_json = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (serialized, now_iso, account_id),
            )

        immediate_triggered = False
        immediate_result: dict[str, Any] | None = None
        if (
            is_departure_cloud_enabled(plan)
            and win["in_window"]
            and str(plan.get("last_cloud_run_date") or "") != win["occurrence_date"]
        ):
            immediate_result = await self.run_vehicle_departure_plan(
                account_id,
                trigger_source="departure_immediate",
                occurrence_date=win["occurrence_date"],
            )
            immediate_triggered = True
            if isinstance(immediate_result, dict) and immediate_result.get("departure_plan"):
                plan = immediate_result["departure_plan"]
            summary_msg = (
                f"{summary_msg}；当前已处于出发前 {win['lead_minutes']} 分钟窗口"
                f"（{win['trigger_time']}–{plan['time']}），已立即启动："
                f"{(immediate_result or {}).get('summary') or ''}"
            )

        return {
            "ok": True if (not plan["enabled"] or native_synced or plan["cloud_fallback_active"]) else False,
            "departure_plan": plan,
            "native_synced": native_synced,
            "cloud_fallback_active": bool(plan["cloud_fallback_active"]),
            "trigger_time": win["trigger_time"],
            "immediate_triggered": immediate_triggered,
            "immediate_result": immediate_result,
            "message": summary_msg,
        }

    async def run_vehicle_departure_plan(
        self,
        account_id: str,
        *,
        trigger_source: str = "departure_scheduled",
        occurrence_date: str | None = None,
        inter_action_delay_sec: float = 2.0,
        busy_retries: int = 4,
        busy_retry_delay_sec: float | None = None,
    ) -> dict[str, Any]:
        """执行云端预约出行出发准备舒适控制组合（受全站开关、50s 免责与个人开关实时保护）。"""
        now_dt = self._now_dt()
        now_iso = now_dt.isoformat()
        today_cst = now_dt.strftime("%Y-%m-%d")
        is_scheduled = trigger_source == "departure_scheduled"
        is_immediate = trigger_source == "departure_immediate"
        occupies_slot = is_scheduled or is_immediate
        slot_date = today_cst

        def _skip(msg: str) -> dict[str, Any]:
            return {
                "ok": False,
                "outcome_kind": "skipped",
                "summary": msg,
                "message": msg,
                "executed_at": now_iso,
                "results": [],
                "departure_plan": default_departure_plan(),
            }

        admin_rc = str(self.db.get_setting("remote_control_enabled", "0") or "").strip().lower()
        if admin_rc not in ("1", "true", "yes", "on"):
            return _skip("管理员已关闭全站远程车控，跳过预约出行执行")

        if not self.secrets_svc.get_status().get("has_gric_secret"):
            return _skip("服务端未配置 gricSecret，跳过预约出行执行")

        with self.db.transaction() as conn:
            row_obj = conn.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
            if row_obj is None:
                return _skip("账号不存在或已销毁")
            row = dict(row_obj)
            if str(row.get("status") or "") != "active":
                return _skip("账号非活跃状态，跳过预约出行执行")
            if (
                str(row.get("remote_control_disclaimer_version") or "").strip()
                != REMOTE_CONTROL_DISCLAIMER_VERSION
            ):
                return _skip("未完成 50 秒远程车控免责确认，跳过预约出行执行")
            if int(row.get("remote_control_enabled_by_user") or 0) != 1:
                return _skip("用户已关闭本账号远程车控开关，跳过预约出行执行")
            plan = load_departure_plan(row.get("departure_plan_json"))
            win = compute_departure_schedule_window(plan, now_dt)
            if occupies_slot:
                slot_date = str(occurrence_date or win["occurrence_date"] or today_cst)
                if is_scheduled and not is_departure_cloud_enabled(plan):
                    return _skip("未启用云端预约出行冗余，跳过执行")
                if is_immediate and not is_departure_cloud_enabled(plan):
                    return _skip("未启用云端预约出行冗余，跳过立即启动")
                if str(plan.get("last_cloud_run_date") or "") == slot_date:
                    return _skip("本周期云端预约出行已执行，幂等跳过")
                # 原子占位本周期标记，防止并发重复下发物理控车指令
                plan["last_cloud_run_date"] = slot_date
                plan["last_cloud_run_at"] = now_iso
                plan["last_cloud_run_status"] = "running"
                conn.execute(
                    "UPDATE accounts SET departure_plan_json = ?, updated_at = ? WHERE id = ?",
                    (json.dumps(plan, ensure_ascii=False, separators=(",", ":")), now_iso, account_id),
                )

        actions = _build_departure_cloud_actions(plan)
        if not actions:
            msg = "当前预约出行未勾选任何云端舒适控制动作"
            plan["last_cloud_run_status"] = "skipped"
            plan["last_cloud_run_summary"] = msg
            with self.db.transaction() as conn:
                conn.execute(
                    "UPDATE accounts SET departure_plan_json = ?, updated_at = ? WHERE id = ?",
                    (json.dumps(plan, ensure_ascii=False, separators=(",", ":")), now_iso, account_id),
                )
            return {
                "ok": False,
                "outcome_kind": "skipped",
                "summary": msg,
                "message": msg,
                "executed_at": now_iso,
                "results": [],
                "departure_plan": plan,
            }

        results: list[dict[str, Any]] = []
        ok_count = 0
        fail_count = 0
        auth_failed = False
        gateway_failed = False
        last_ok_service_id = ""
        prev_session_id = ""
        eff_busy_delay = (
            max(0.0, float(busy_retry_delay_sec))
            if busy_retry_delay_sec is not None
            else (3.0 if inter_action_delay_sec > 0 else 0.0)
        )
        for idx, (act_name, act_params, act_label) in enumerate(actions):
            if idx > 0:
                mid_admin_rc = str(self.db.get_setting("remote_control_enabled", "0") or "").strip().lower()
                if mid_admin_rc not in ("1", "true", "yes", "on"):
                    fail_count += 1
                    results.append({
                        "action": act_name,
                        "label": act_label,
                        "ok": False,
                        "service_id": "",
                        "session_id": "",
                        "message": "管理员已关闭全站远程车控，中止后续动作",
                    })
                    break
                if prev_session_id and inter_action_delay_sec > 0:
                    for poll_idx in range(4):
                        try:
                            _, poll_res, _ = await self._run_gric_account_operation(
                                account_id,
                                action_label=f"等待前序指令完成({act_label})",
                                invoke_fn=lambda sess, tok, dev, sec, gs, appsec, jwt, exp, ts, _sid=prev_session_id: poll_gric_remote_control_result(
                                    token=tok,
                                    device_id=dev,
                                    secrets=sec,
                                    gric_secret=gs,
                                    session_id=_sid,
                                    lynkco_appsecret=appsec,
                                    cached_gric_jwt=jwt,
                                    cached_gric_jwt_exp=exp,
                                    session=sess,
                                    now_ts=ts,
                                ),
                            )
                            if str(poll_res.get("command_status") or "") in ("success", "failed", "timeout"):
                                break
                        except Exception:
                            break
                        if poll_idx < 3:
                            await asyncio.sleep(2.0)
                    await asyncio.sleep(min(1.5, inter_action_delay_sec))
                elif inter_action_delay_sec > 0:
                    await asyncio.sleep(inter_action_delay_sec)
            try:
                _, clean_res, _ = await self._run_gric_account_operation(
                    account_id,
                    action_label=f"预约出行·{act_label}",
                    invoke_fn=lambda sess, tok, dev, sec, gs, appsec, jwt, exp, ts, _a=act_name, _p=act_params, _pref=last_ok_service_id: execute_gric_remote_control(
                        token=tok,
                        device_id=dev,
                        secrets=sec,
                        gric_secret=gs,
                        action=_a,
                        params=_p,
                        lynkco_appsecret=appsec,
                        cached_gric_jwt=jwt,
                        cached_gric_jwt_exp=exp,
                        poll_result=False,
                        busy_retries=busy_retries,
                        busy_retry_delay_sec=eff_busy_delay,
                        preferred_service_id=_pref,
                        session=sess,
                        now_ts=ts,
                    ),
                )
                act_ok = bool(clean_res.get("ok"))
                act_msg = redact_text(str(clean_res.get("message") or ("已下发" if act_ok else "失败")))[:120]
                if act_ok:
                    ok_count += 1
                    if clean_res.get("service_id"):
                        last_ok_service_id = str(clean_res["service_id"])
                    prev_session_id = str(clean_res.get("session_id") or "")
                else:
                    fail_count += 1
                    prev_session_id = ""
                results.append({
                    "action": act_name,
                    "label": act_label,
                    "ok": act_ok,
                    "service_id": str(clean_res.get("service_id") or ""),
                    "session_id": str(clean_res.get("session_id") or ""),
                    "message": act_msg,
                })
            except ServiceError as exc:
                fail_count += 1
                safe_err = redact_text(str(exc.message))[:120]
                results.append({
                    "action": act_name,
                    "label": act_label,
                    "ok": False,
                    "service_id": "",
                    "session_id": "",
                    "message": safe_err,
                })
                if exc.code in ("auth_invalid", "lynkco_auth_invalid", "account_not_found"):
                    auth_failed = True
                    break
                if exc.code == "gateway_error":
                    gateway_failed = True
            except Exception as exc:
                fail_count += 1
                results.append({
                    "action": act_name,
                    "label": act_label,
                    "ok": False,
                    "service_id": "",
                    "session_id": "",
                    "message": redact_text(str(exc))[:120],
                })

        if ok_count == len(actions) and fail_count == 0:
            run_status = "success"
            outcome_kind = "success"
        elif ok_count > 0:
            run_status = "partial"
            outcome_kind = "partial"
        else:
            run_status = "failed"
            outcome_kind = "auth_invalid" if auth_failed else ("gateway_error" if gateway_failed else "failed")

        detail_parts = []
        for r in results:
            lbl = r["label"]
            if r["ok"]:
                detail_parts.append(f"{lbl}: ✓")
            else:
                detail_parts.append(f"{lbl}: ✗({r['message']})")
        summary_text = redact_text(
            f"云端出发准备（{ok_count}/{len(actions)} 成功）：" + "；".join(detail_parts)
        )[:280]

        merged_plan = dict(plan)
        with self.db.transaction() as conn:
            latest_row = conn.execute(
                "SELECT departure_plan_json FROM accounts WHERE id = ?",
                (account_id,),
            ).fetchone()
            if latest_row is not None:
                merged_plan = load_departure_plan(latest_row["departure_plan_json"])
                if occupies_slot:
                    merged_plan["last_cloud_run_date"] = slot_date
                merged_plan["last_cloud_run_at"] = now_iso
                merged_plan["last_cloud_run_status"] = run_status
                merged_plan["last_cloud_run_summary"] = summary_text
                conn.execute(
                    """
                    UPDATE accounts
                    SET departure_plan_json = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (json.dumps(merged_plan, ensure_ascii=False, separators=(",", ":")), now_iso, account_id),
                )

        if merged_plan.get("notify_on_run"):
            try:
                _, _, _, notify_cfg = self._decrypt_account_fields(account_id, row)
                if notify_cfg:
                    tag = "完成" if run_status == "success" else ("部分完成" if run_status == "partial" else "未成功")
                    trigger_label = (
                        "定时冗余"
                        if is_scheduled
                        else ("窗口内立即启动" if is_immediate else "手动试跑")
                    )
                    await self._send_account_notify(
                        f"轻云签 · 预约出行云端准备{tag}",
                        f"- 触发方式：{trigger_label}\n"
                        f"- 计划时刻：{merged_plan['time']}\n"
                        f"- 执行汇总：{summary_text}",
                        notify_cfg,
                    )
            except Exception as exc:
                logger.warning("预约出行通知推送异常（已忽略）: {}", redact_text(str(exc)))

        return {
            "ok": ok_count > 0,
            "outcome_kind": outcome_kind,
            "status": run_status,
            "summary": summary_text,
            "message": summary_text,
            "executed_at": now_iso,
            "results": results,
            "departure_plan": merged_plan,
        }
