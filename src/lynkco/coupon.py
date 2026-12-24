# -*- coding: utf-8 -*-
"""
领克 App 领券中心「售后服务」固定入口常驻免费券只读巡检与自动领取模块。

安全护栏：
1. 仅匹配精确分类名（默认仅 `售后服务`，忽略已删除分类及其他非售后分类）；
2. 仅领取免费券（`couponGetType` 为 1/空、`integralNumber <= 0`、按钮文案不含积分/兑换/购买/支付），
   严禁消耗 Co客积分或触发付费下单；
3. 遇鉴权失效（含 `user-not-login` / `user-login-invalid-expired`）或风控/验证码立即中止，
   绝不绕过验证码。
"""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import json
import sys
import time
from typing import Any, Callable, Mapping, Sequence

from loguru import logger
import requests

from .common import (
    BASE_URL,
    build_ios_signature,
    env_value,
    get_secret,
    get_state_file,
    inspect_secrets_status,
    load_project_env,
    mask_sensitive,
    redact_text,
    register_secret_value,
    request_with_retry,
    resolve_credentials,
    setup_logging,
)
from .login import _build_client_native_headers, _resolve_secret_pair, load_token

EP_COUPON_TYPE_LIST = "/app/coupon/type/list"
EP_COUPON_LIST = "/app/coupon/list"
EP_COUPON_DETAIL = "/app/coupon/detail"
EP_COUPON_RECEIVE = "/app/coupon/receive"

DEFAULT_AFTERSALE_CATEGORIES: tuple[str, ...] = ("售后服务",)
ALLOWED_AFTERSALE_INTERVAL_HOURS: tuple[int, ...] = (6, 12, 24, 72, 168)
DEFAULT_AFTERSALE_INTERVAL_HOURS = 24
MAX_COUPON_PAGES = 10
MAX_CLAIMS_PER_RUN = 20
DEFAULT_CLAIM_INTERVAL_SEC = 1.5
INELIGIBLE_CACHE_TTL_SEC = 30 * 86400

_SHANGHAI_TZ = timezone(timedelta(hours=8))

_COUPON_AUTH_CODES = frozenset(
    {
        "user-not-login",
        "user-login-invalid-expired",
        "401",
        "10001",
        "10002",
        "40001",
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

_COUPON_AUTH_KEYWORDS = (
    "user-not-login",
    "user-login-invalid-expired",
    "未登录",
    "登录状态失效",
    "登录失效",
    "重新登录",
    "token无效",
    "token失效",
    "token过期",
    "unauthorized",
    "token expired",
    "invalid token",
    "not login",
)

_COUPON_RISK_CODES = frozenset(
    {
        "need.validate.check",
        "account.exist.risk.error",
        "user.account.risk.control.interception",
        "share.need.validate.check",
    }
)

_COUPON_RISK_KEYWORDS = (
    "need.validate.check",
    "account.exist.risk.error",
    "risk.control",
    "captcha",
    "geetest",
    "验证码",
    "风控",
    "风险",
    "拦截",
    "操作频繁",
    "安全验证",
)

_PAID_BUTTON_KEYWORDS = ("积分", "兑换", "元购", "购买", "支付")

_ALREADY_CLAIMED_KEYWORDS = (
    "已领",
    "领取过",
    "已达上限",
    "超出限领",
    "超过限领",
    "达到领取上限",
    "限领",
    "已拥有",
    "不可重复",
    "重复领取",
)

_UNAVAILABLE_KEYWORDS = (
    "抢光",
    "领完",
    "领光",
    "已结束",
    "未开始",
    "库存不足",
    "已下架",
    "不存在",
    "活动结束",
    "已过期",
)

_INELIGIBLE_KEYWORDS = (
    "不符合",
    "不满足",
    "白名单",
    "黑名单",
    "资格",
    "非车主",
    "仅限",
    "暂不支持",
    "无法领取",
    "无权",
    "车型不符",
    "等级不足",
    "认证",
)


def _safe_int(value: Any, default: int | None = None) -> int | None:
    if value is None or isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    text = str(value).strip()
    if not text:
        return default
    try:
        return int(text)
    except ValueError:
        try:
            return int(float(text))
        except ValueError:
            return default


def _extract_code_and_msg(payload: Any) -> tuple[str, str]:
    if not isinstance(payload, Mapping):
        return "", ""
    code = payload.get("code") or payload.get("errCode") or payload.get("errorCode") or ""
    msg = (
        payload.get("message")
        or payload.get("msg")
        or payload.get("errMsg")
        or payload.get("error")
        or ""
    )
    return str(code).strip(), str(msg).strip()


def is_coupon_api_ok(payload: Any) -> bool:
    """判断领券中心接口业务响应是否成功。"""
    if not isinstance(payload, Mapping):
        return False
    if payload.get("success") is True:
        return True
    code, _ = _extract_code_and_msg(payload)
    return code.lower() in ("success", "200", "0")


def is_coupon_auth_error(payload: Any) -> bool:
    """判断响应是否属于用户登录态失效（兼容 H5 短横线错误码）。"""
    if not isinstance(payload, Mapping) or is_coupon_api_ok(payload):
        return False
    code, msg = _extract_code_and_msg(payload)
    code_lower = code.lower()
    if code_lower in _COUPON_AUTH_CODES:
        return True
    msg_lower = msg.lower()
    return any(kw in msg_lower or kw in code_lower for kw in _COUPON_AUTH_KEYWORDS)


def is_coupon_risk_or_captcha(payload: Any) -> bool:
    """判断响应是否触发风控拦截或滑块验证码。"""
    if not isinstance(payload, Mapping) or is_coupon_api_ok(payload):
        return False
    code, msg = _extract_code_and_msg(payload)
    code_lower = code.lower()
    if code_lower in _COUPON_RISK_CODES:
        return True
    combined_lower = f"{code_lower} {msg.lower()}"
    return any(kw in combined_lower for kw in _COUPON_RISK_KEYWORDS)


def classify_receive_failure(payload: Any) -> str:
    """将领券失败响应归类为稳定状态标签。"""
    if is_coupon_auth_error(payload):
        return "auth_invalid"
    if is_coupon_risk_or_captcha(payload):
        return "risk_stopped"
    code, msg = _extract_code_and_msg(payload)
    combined = f"{code} {msg}".lower()
    if any(kw in combined for kw in _ALREADY_CLAIMED_KEYWORDS):
        return "already_claimed"
    if any(kw in combined for kw in _UNAVAILABLE_KEYWORDS):
        return "unavailable"
    if any(kw in combined for kw in _INELIGIBLE_KEYWORDS):
        return "ineligible"
    return "failed"


def format_coupon_validity(item: Mapping[str, Any]) -> str:
    """将卡券有效期字段格式化为可读文案。"""
    eff_day = _safe_int(item.get("effectiveDay"), 0) or 0
    if eff_day > 0:
        return f"领取{eff_day}天内有效"

    start_ms = _safe_int(item.get("validStartAt"), 0) or 0
    end_ms = _safe_int(item.get("validEndAt"), 0) or 0
    if end_ms > 0:
        end_dt = datetime.fromtimestamp(end_ms / 1000.0, tz=_SHANGHAI_TZ)
        if start_ms > 0:
            start_dt = datetime.fromtimestamp(start_ms / 1000.0, tz=_SHANGHAI_TZ)
            return f"{start_dt.strftime('%Y/%m/%d')}-{end_dt.strftime('%Y/%m/%d')}"
        return f"至 {end_dt.strftime('%Y/%m/%d')}"
    return "长期有效"


def evaluate_coupon_item(
    item: Mapping[str, Any],
    *,
    display_model_switch: bool | None = None,
    seen_ids: Mapping[str, Any] | None = None,
    allow_repeat: bool = False,
    retry_ineligible: bool = False,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """
    评估单张卡券是否属于「免费、未领、当前可领」的售后服务券。
    严格拦截任何 Co客积分兑换或付费券。
    """
    cur_ts = float(time.time() if now_ts is None else now_ts)
    raw_id = item.get("id")
    coupon_id = "" if raw_id is None else str(raw_id).strip()
    coupon_code = str(item.get("couponCode") or "").strip()
    name = str(item.get("couponProductName") or item.get("couponName") or "未命名服务券").strip()
    value_desc = str(item.get("showInterestsDesc") or "").strip()
    validity = format_coupon_validity(item)

    status_model = item.get("couponStatusModel")
    status_m = status_model if isinstance(status_model, Mapping) else {}
    display_model = item.get("couponDisplayModel")
    display_m = display_model if isinstance(display_model, Mapping) else {}

    button_text = str(display_m.get("buttonText") or "").strip()
    get_type = item.get("couponGetType")
    integral_num = _safe_int(item.get("integralNumber"), 0) or 0
    real_rece_flag = item.get("realReceFlag")
    already_rece_count = _safe_int(item.get("alreadyReceCount"), 0) or 0
    flag_already_get = status_m.get("flagOfAlreadyGet") is True
    flag_of_get = status_m.get("flagOfGet")
    status_of_get = _safe_int(status_m.get("statusOfGet"))
    count_of_get = _safe_int(status_m.get("countOfGet"), 0) or 0
    button_type = _safe_int(display_m.get("buttonType"))
    button_enabled = display_m.get("buttonEnabled")
    badge_type = _safe_int(display_m.get("badgeType"), 0) or 0
    display_status = _safe_int(display_m.get("displayStatus"))
    remain_count = _safe_int(display_m.get("remainCount"))

    base: dict[str, Any] = {
        "id": coupon_id,
        "couponCode": coupon_code,
        "name": name,
        "value": value_desc,
        "validity": validity,
        "couponGetType": get_type,
        "integralNumber": integral_num,
        "buttonText": button_text,
        "remainCount": remain_count if remain_count is not None else count_of_get,
    }

    def _finish(decision: str, reason: str) -> dict[str, Any]:
        return {**base, "decision": decision, "reason": reason}

    # 1. 严格仅领免费券（绝不触碰积分兑换/付费券）
    get_type_ok = get_type is None or get_type == 1 or str(get_type).strip() == "1"
    button_looks_paid = any(kw in button_text for kw in _PAID_BUTTON_KEYWORDS)
    if not get_type_ok or integral_num > 0 or button_looks_paid:
        return _finish("skipped_paid", "需积分兑换或非免费券，已安全跳过")

    # 2. 已领防重与本地失败缓存
    if not allow_repeat:
        if flag_already_get or already_rece_count > 0 or button_text == "再次领取":
            return _finish("already_claimed", "账号已领取过该券")
        if seen_ids and coupon_id in seen_ids:
            rec = seen_ids.get(coupon_id)
            rec_status = rec.get("status") if isinstance(rec, Mapping) else str(rec or "")
            rec_ts = _safe_int(rec.get("ts"), 0) if isinstance(rec, Mapping) else 0
            if rec_status == "claimed":
                return _finish("already_claimed", "本地记录已领取")
            if rec_status == "ineligible" and not retry_ineligible:
                if rec_ts is not None and (cur_ts - float(rec_ts)) < INELIGIBLE_CACHE_TTL_SEC:
                    return _finish("ineligible_cached", "此前返回不符合领取条件（缓存期内跳过）")

    # 3. 基本可领字段检查
    if not coupon_id or not coupon_code:
        return _finish("unavailable", "缺少卡券 id 或 couponCode")
    if real_rece_flag is False:
        return _finish("unavailable", "realReceFlag 为 false，当前不可领")

    # 4. 优先基于 couponDisplayModel（新版展示模型）判定
    use_display_model = bool(display_m) and (display_model_switch is not False)
    if use_display_model:
        if badge_type == 2 or button_type == 2:
            return _finish("already_claimed", "已领取")
        if badge_type == 1:
            return _finish("sold_out", "已抢光")
        if badge_type == 3:
            return _finish("ended", "活动已结束")
        if display_status == 1:
            return _finish("not_started", "尚未开始领取")
        if display_status == 3:
            return _finish("ended", "活动已结束")
        if display_status == 4:
            return _finish("sold_out", "已抢光")
        if button_type == 1 and button_enabled is True:
            if remain_count is not None and remain_count < 1:
                return _finish("sold_out", "剩余库存为 0")
            return _finish("claimable_free", "免费可领取")
        return _finish("unavailable", button_text or "当前状态不可领取")

    # 5. 回退兼容旧版 couponStatusModel
    if status_of_get == 1:
        return _finish("not_started", "尚未开始领取")
    if status_of_get == 3:
        return _finish("ended", "活动已结束")
    if status_of_get == 2:
        if count_of_get < 1:
            return _finish("sold_out", "剩余库存为 0")
        if flag_of_get is True:
            return _finish("claimable_free", "免费可领取")
        return _finish("unavailable", "当前账号不可领取")

    return _finish("unavailable", "无法确认领取状态")


class LynkCoAftersaleCouponClient:
    """领券中心「售后服务」券客户端（复用标准 iOS 网关 HMAC-SHA256 签名）。"""

    def __init__(
        self,
        token: str,
        *,
        session: requests.Session | None = None,
        device_id: str | None = None,
        secrets: Mapping[str, str] | None = None,
    ) -> None:
        if not token:
            raise ValueError("token 不能为空")
        self.token = token if token.startswith("bearer") else f"bearer{token}"
        register_secret_value(self.token)
        self.device_id = device_id
        self.secrets = dict(secrets) if secrets is not None else None
        if self.secrets is not None:
            _resolve_secret_pair(self.secrets)
        self.session = session if session is not None else requests.Session()

    def _post_signed(
        self,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        body: bytes = b"{}",
    ) -> dict[str, Any]:
        app_key, app_secret = _resolve_secret_pair(self.secrets)
        url = BASE_URL + path
        resp = request_with_retry(
            self.session,
            "POST",
            url,
            build_headers=lambda: {
                **build_ios_signature(
                    "POST",
                    path,
                    token=self.token,
                    query=params,
                    accept="application/json",
                    content_type="application/json; charset=UTF-8",
                    body=body,
                    app_key=app_key,
                    app_secret=app_secret,
                ),
                "ca_version": "1",
                "x-requiretoken": "false",
                "acl-app": "BUYER",
                "Origin": "https://app.lynkco.com",
                "Referer": "https://app.lynkco.com/",
                **_build_client_native_headers(
                    device_id=self.device_id, secrets=self.secrets, token=self.token
                ),
            },
            params=params,
            data=body,
        )
        try:
            payload = resp.json()
        except ValueError:
            snippet = redact_text(resp.text[:200])
            raise RuntimeError(
                f"[POST {path}] 接口未返回有效 JSON（HTTP {resp.status_code}），"
                f"响应体前200字符: {snippet!r}"
            )
        return payload if isinstance(payload, dict) else {"data": payload}

    def get_coupon_types(self) -> dict[str, Any]:
        """查询领券中心全部分类列表（POST /app/coupon/type/list）。"""
        return self._post_signed(EP_COUPON_TYPE_LIST, body=b"{}")

    def get_coupon_list(
        self,
        coupon_type_id: int | str,
        *,
        page_no: int = 1,
        page_size: int = 20,
        sort_type: int = 1,
        next_cursor: str = "",
    ) -> dict[str, Any]:
        """按分类分页查询卡券列表（POST /app/coupon/list）。"""
        params: dict[str, Any] = {
            "sortType": str(sort_type),
            "couponType": str(coupon_type_id),
            "pageNo": str(page_no),
            "pageSize": str(page_size),
            "backgroundUrlVersion": "2",
        }
        if page_no > 1 and next_cursor:
            params["nextCursor"] = str(next_cursor)
        return self._post_signed(EP_COUPON_LIST, params=params, body=b"{}")

    def get_coupon_detail(self, coupon_id: int | str) -> dict[str, Any]:
        """查询单张卡券详情（POST /app/coupon/detail）。"""
        params = {
            "couponId": str(coupon_id),
            "backgroundUrlVersion": "2",
        }
        return self._post_signed(EP_COUPON_DETAIL, params=params, body=b"{}")

    def receive_coupon(self, coupon_id: int | str, coupon_code: str) -> dict[str, Any]:
        """领取单张免费卡券（POST /app/coupon/receive）。"""
        params = {
            "couponId": str(coupon_id),
            "couponCode": str(coupon_code),
        }
        return self._post_signed(EP_COUPON_RECEIVE, params=params, body=b"{}")


def _empty_counts() -> dict[str, int]:
    return {
        "total": 0,
        "claimable_free": 0,
        "already_claimed": 0,
        "skipped_paid": 0,
        "ineligible_cached": 0,
        "sold_out": 0,
        "not_started": 0,
        "ended": 0,
        "unavailable": 0,
    }


def scan_aftersale_coupons(
    client: LynkCoAftersaleCouponClient,
    *,
    target_categories: Sequence[str] = DEFAULT_AFTERSALE_CATEGORIES,
    seen_ids: Mapping[str, Any] | None = None,
    retry_ineligible: bool = False,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """
    只读扫描领券中心「售后服务」分类卡券，返回分类信息、逐券判定与计数汇总。
    """
    wanted = {str(name or "").strip() for name in target_categories if str(name or "").strip()}
    types_resp = client.get_coupon_types()
    if not is_coupon_api_ok(types_resp):
        code, msg = _extract_code_and_msg(types_resp)
        err_kind = "auth_invalid" if is_coupon_auth_error(types_resp) else (
            "risk_stopped" if is_coupon_risk_or_captcha(types_resp) else "api_error"
        )
        return {
            "ok": False,
            "categories": [],
            "items": [],
            "claimable": [],
            "counts": _empty_counts(),
            "error_kind": err_kind,
            "error_message": redact_text(msg or code or "获取领券分类失败"),
            "raw_error_payload": types_resp,
        }

    raw_cats = types_resp.get("data") or []
    matched_cats: list[dict[str, Any]] = []
    if isinstance(raw_cats, list):
        for cat in raw_cats:
            if not isinstance(cat, Mapping):
                continue
            is_deleted = _safe_int(cat.get("isDelete"), 0) or 0
            if is_deleted == 1:
                continue
            cname = str(cat.get("categoryName") or "").strip()
            if cname not in wanted:
                continue
            cat_id = cat.get("id")
            if cat_id is None or str(cat_id).strip() == "":
                continue
            matched_cats.append(
                {
                    "id": cat_id,
                    "categoryName": cname,
                    "couponCount": _safe_int(cat.get("couponCount"), 0) or 0,
                }
            )

    items_evaluated: list[dict[str, Any]] = []
    claimable: list[dict[str, Any]] = []
    seen_item_ids: set[str] = set()
    counts = _empty_counts()
    page_size = 20

    for cat in matched_cats:
        if cat["couponCount"] <= 0:
            continue
        next_cursor = ""
        for page_no in range(1, MAX_COUPON_PAGES + 1):
            list_resp = client.get_coupon_list(
                cat["id"],
                page_no=page_no,
                page_size=page_size,
                sort_type=1,
                next_cursor=next_cursor,
            )
            if not is_coupon_api_ok(list_resp):
                code, msg = _extract_code_and_msg(list_resp)
                err_kind = "auth_invalid" if is_coupon_auth_error(list_resp) else (
                    "risk_stopped" if is_coupon_risk_or_captcha(list_resp) else "api_error"
                )
                return {
                    "ok": False,
                    "categories": matched_cats,
                    "items": items_evaluated,
                    "claimable": claimable,
                    "counts": counts,
                    "error_kind": err_kind,
                    "error_message": redact_text(msg or code or "获取售后券列表失败"),
                    "raw_error_payload": list_resp,
                }

            data_obj = list_resp.get("data")
            if not isinstance(data_obj, Mapping):
                break
            display_switch = data_obj.get("displayModelSwitch")
            page_items = data_obj.get("data") or []
            if not isinstance(page_items, list) or not page_items:
                break

            for raw_item in page_items:
                if not isinstance(raw_item, Mapping):
                    continue
                evaluated = evaluate_coupon_item(
                    raw_item,
                    display_model_switch=display_switch
                    if isinstance(display_switch, bool)
                    else None,
                    seen_ids=seen_ids,
                    retry_ineligible=retry_ineligible,
                    now_ts=now_ts,
                )
                item_id = evaluated["id"]
                if item_id and item_id in seen_item_ids:
                    continue
                if item_id:
                    seen_item_ids.add(item_id)
                evaluated["categoryName"] = cat["categoryName"]
                items_evaluated.append(evaluated)
                counts["total"] += 1
                dec = evaluated["decision"]
                if dec in counts:
                    counts[dec] += 1
                if dec == "claimable_free":
                    claimable.append(evaluated)

            total_num = _safe_int(data_obj.get("total"))
            raw_cursor = data_obj.get("nextCursor")
            next_cursor = str(raw_cursor).strip() if raw_cursor is not None else ""
            if total_num is not None and page_no * page_size >= total_num:
                break
            if len(page_items) < page_size and not next_cursor:
                break

    return {
        "ok": True,
        "categories": matched_cats,
        "items": items_evaluated,
        "claimable": claimable,
        "counts": counts,
        "error_kind": None,
        "error_message": "",
        "raw_error_payload": None,
    }


def scan_and_claim_aftersale_coupons(
    client: LynkCoAftersaleCouponClient,
    *,
    dry_run: bool = False,
    target_categories: Sequence[str] = DEFAULT_AFTERSALE_CATEGORIES,
    seen_ids: Mapping[str, Any] | None = None,
    retry_ineligible: bool = False,
    claim_interval_sec: float = DEFAULT_CLAIM_INTERVAL_SEC,
    max_claims: int = MAX_CLAIMS_PER_RUN,
    sleep_fn: Callable[[float], Any] = time.sleep,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """
    先只读扫描「售后服务」分类，仅在发现免费可领新券且 `dry_run=False` 时逐张领取。
    """
    cur_ts = int(time.time() if now_ts is None else now_ts)
    updated_seen: dict[str, dict[str, Any]] = {}
    if seen_ids:
        for k, v in seen_ids.items():
            key = str(k).strip()
            if not key:
                continue
            if isinstance(v, Mapping):
                updated_seen[key] = dict(v)
            else:
                updated_seen[key] = {"status": str(v), "ts": cur_ts}

    scan = scan_aftersale_coupons(
        client,
        target_categories=target_categories,
        seen_ids=updated_seen,
        retry_ineligible=retry_ineligible,
        now_ts=float(cur_ts),
    )
    base_result: dict[str, Any] = {
        "ok": scan["ok"],
        "dry_run": bool(dry_run),
        "categories": scan["categories"],
        "items": scan["items"],
        "counts": scan["counts"],
        "claimed": [],
        "already_claimed_on_submit": [],
        "ineligible": [],
        "unavailable": [],
        "failed": [],
        "write_calls": 0,
        "risk_stopped": False,
        "auth_error": False,
        "error_kind": scan["error_kind"],
        "error_message": scan["error_message"],
        "raw_error_payload": scan["raw_error_payload"],
        "updated_seen": updated_seen,
    }

    if not scan["ok"]:
        base_result["auth_error"] = scan["error_kind"] == "auth_invalid"
        base_result["risk_stopped"] = scan["error_kind"] == "risk_stopped"
        return base_result

    claimable = scan["claimable"]
    if dry_run or not claimable:
        return base_result

    limit = max(0, int(max_claims))
    interval = max(0.0, float(claim_interval_sec))
    claimed_at_iso = datetime.fromtimestamp(cur_ts, tz=_SHANGHAI_TZ).isoformat()

    for idx, coupon in enumerate(claimable[:limit]):
        if idx > 0 and interval > 0:
            sleep_fn(interval)
        cid = coupon["id"]
        ccode = coupon["couponCode"]
        base_result["write_calls"] += 1
        resp = client.receive_coupon(cid, ccode)
        code, msg = _extract_code_and_msg(resp)
        safe_msg = redact_text(msg or code or "")
        item_record = {
            "id": cid,
            "couponCode": ccode,
            "name": coupon["name"],
            "value": coupon["value"],
            "validity": coupon["validity"],
            "claimed_at": claimed_at_iso,
            "message": safe_msg,
        }

        if is_coupon_api_ok(resp):
            item_record["status"] = "claimed"
            base_result["claimed"].append(item_record)
            updated_seen[cid] = {
                "status": "claimed",
                "ts": cur_ts,
                "name": coupon["name"],
                "value": coupon["value"],
            }
            continue

        failure_kind = classify_receive_failure(resp)
        if failure_kind == "auth_invalid":
            base_result["ok"] = False
            base_result["auth_error"] = True
            base_result["error_kind"] = "auth_invalid"
            base_result["error_message"] = safe_msg or "领券时登录态已失效"
            base_result["raw_error_payload"] = resp
            break

        if failure_kind == "risk_stopped":
            base_result["risk_stopped"] = True
            base_result["error_kind"] = "risk_stopped"
            base_result["error_message"] = safe_msg or "触发风控或验证码拦截，已立即中止领取"
            base_result["raw_error_payload"] = resp
            item_record["status"] = "risk_stopped"
            base_result["failed"].append(item_record)
            break

        if failure_kind == "already_claimed":
            item_record["status"] = "already_claimed"
            base_result["already_claimed_on_submit"].append(item_record)
            updated_seen[cid] = {
                "status": "claimed",
                "ts": cur_ts,
                "name": coupon["name"],
                "value": coupon["value"],
            }
        elif failure_kind == "ineligible":
            item_record["status"] = "ineligible"
            base_result["ineligible"].append(item_record)
            updated_seen[cid] = {
                "status": "ineligible",
                "ts": cur_ts,
                "name": coupon["name"],
                "value": coupon["value"],
            }
        elif failure_kind == "unavailable":
            item_record["status"] = "unavailable"
            base_result["unavailable"].append(item_record)
        else:
            item_record["status"] = "failed"
            base_result["failed"].append(item_record)

    return base_result


def _run_cli_dry_run() -> dict[str, Any]:
    state_file = get_state_file()
    creds = resolve_credentials(state_path=state_file, persist=False)
    secrets_status = inspect_secrets_status()
    has_sign_secrets = (
        secrets_status["NATIVE_APP_KEY"]["configured"]
        and secrets_status["NATIVE_APP_SECRET"]["configured"]
    )
    if has_sign_secrets:
        preview_key = get_secret("NATIVE_APP_KEY")
        preview_secret = get_secret("NATIVE_APP_SECRET")
        preview_mode = "configured_secrets"
    else:
        preview_key = "DRY_RUN_APP_KEY"
        preview_secret = "DRY_RUN_APP_SECRET"
        preview_mode = "placeholder_secrets"

    preview_token = "bearerDRY_RUN_TOKEN_PLACEHOLDER"

    def _preview_post(path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        sig = build_ios_signature(
            "POST",
            path,
            token=preview_token,
            query=params,
            body=b"{}",
            app_key=preview_key,
            app_secret=preview_secret,
        )
        return {
            "method": "POST",
            "url": BASE_URL + path,
            "params": params or {},
            "signatureGenerated": bool(sig.get("x-ca-signature")),
            "headers": mask_sensitive(sig),
        }

    report = {
        "mode": "aftersale_coupon_dry_run",
        "networkCalls": 0,
        "targetCategories": list(DEFAULT_AFTERSALE_CATEGORIES),
        "signaturePreviewMode": preview_mode,
        "hasCredentials": bool(creds.get("token") or (creds.get("refreshToken") and creds.get("deviceId"))),
        "requestPreviews": [
            _preview_post(EP_COUPON_TYPE_LIST),
            _preview_post(
                EP_COUPON_LIST,
                {"sortType": "1", "couponType": "186", "pageNo": "1", "pageSize": "20", "backgroundUrlVersion": "2"},
            ),
            _preview_post(EP_COUPON_RECEIVE, {"couponId": "0", "couponCode": "PREVIEW"}),
        ],
    }
    logger.info("售后服务券离线 Dry-run 完成:\n{}", json.dumps(mask_sensitive(report), ensure_ascii=False, indent=2))
    return report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m src.lynkco.coupon",
        description="领克 App 领券中心「售后服务」免费券只读巡检与自动领取",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="离线预览请求与签名（零网络请求）")
    mode.add_argument("--check-only", action="store_true", help="仅只读查询可领售后服务券，不执行领取与推送")
    parser.add_argument("--retry-ineligible", action="store_true", help="忽略本地不符合资格缓存重新尝试")
    parser.add_argument("--no-notify", action="store_true", help="跳过推送通知")
    parser.add_argument("--no-file-log", action="store_true", help="仅输出控制台日志")
    return parser


def main(argv: list[str] | None = None) -> int:
    load_project_env()
    parser = build_parser()
    args = parser.parse_args(argv)
    setup_logging(enable_file=not args.no_file_log)

    try:
        if args.dry_run:
            _run_cli_dry_run()
            return 0
        token = load_token()
        client = LynkCoAftersaleCouponClient(token)
        res = scan_and_claim_aftersale_coupons(
            client,
            dry_run=bool(args.check_only),
            retry_ineligible=bool(args.retry_ineligible),
        )
        safe_res = mask_sensitive(
            {k: v for k, v in res.items() if k not in ("raw_error_payload", "updated_seen")}
        )
        logger.info("售后服务券执行摘要:\n{}", json.dumps(safe_res, ensure_ascii=False, indent=2))
        if not args.check_only and not args.no_notify and (res["claimed"] or res["risk_stopped"]):
            from .notify import build_aftersale_coupon_markdown_report, send_notifications

            send_notifications(
                title="领克App · 售后服务券",
                markdown_body=build_aftersale_coupon_markdown_report(res),
                icon=env_value("LYNKCO_BARK_ICON") or None,
            )
        return 0 if res["ok"] else 1
    except RuntimeError as exc:
        logger.error("售后服务券任务中止: {}", exc)
        return 1
    except Exception as exc:
        logger.exception("售后服务券任务异常: {}", exc)
        return 1


if __name__ == "__main__":
    sys.exit(main())
