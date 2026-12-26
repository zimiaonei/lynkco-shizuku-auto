# -*- coding: utf-8 -*-
"""
服务端输入校验与 Pydantic v2 请求模型：
- 严格 SSRF 白名单（Webhook、Bark Icon、Geetest apiServer），阻断内网/元数据/userinfo@/非 443 端口/路径穿越；
- 账号、凭据、合规与管理后台全量请求体 Schema。
"""
from __future__ import annotations

from datetime import datetime, timedelta
import ipaddress
import json
import math
import re
import socket
from typing import Any, Literal, Mapping
from urllib.parse import parse_qs, unquote, urlparse

from pydantic import BaseModel, Field, field_validator, model_validator

_MOBILE_RE = re.compile(r"^1[3-9]\d{9}$")
_USERNAME_RE = re.compile(r"^[A-Za-z0-9_-]{4,32}$")
_BARK_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")
_TOKEN_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_-]{1,256}$")
_INVITE_CODE_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")
_SMS_CODE_RE = re.compile(r"^[A-Za-z0-9]{4,12}$")
_HHMM_RE = re.compile(r"^(\d{2}):(\d{2})$")
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

_GEETEST_ALLOWED_DOMAINS = ("geely.com", "geetest.com", "lynkco.com")
_WEBHOOK_ALLOWED_CHANNELS = ("feishu", "dingtalk", "wecom")
_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "local",
        "internal",
        "metadata",
        "metadata.goog",
        "metadata.google.internal",
        "instance-data",
    }
)
_BLOCKED_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
    ".metadata.google.internal",
)


def _ensure_no_control_chars(value: str, *, field_name: str) -> None:
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError(f"{field_name} 包含非法控制字符")


def _validate_dns_hostname(hostname: str) -> str:
    if not hostname or hostname.endswith(".") or "[" in hostname or "]" in hostname:
        raise ValueError("URL 主机名格式非法")
    lowered = hostname.lower()
    labels = lowered.split(".")
    if any(not _DNS_LABEL_RE.fullmatch(label) for label in labels):
        raise ValueError(f"URL 主机名包含非法标签：{lowered}")
    return lowered


def _is_ip_literal(hostname: str) -> bool:
    candidate = hostname.strip("[]")
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        pass
    try:
        socket.inet_aton(candidate)
        return True
    except OSError:
        return False


def _validate_https_url_common(
    url: str,
    *,
    field_name: str,
    allow_port_443: bool,
) -> tuple[str, str, int | None, object]:
    if not isinstance(url, str):
        raise ValueError(f"{field_name} 必须为字符串")
    _ensure_no_control_chars(url, field_name=field_name)
    cleaned = url.strip()
    if not cleaned:
        raise ValueError(f"{field_name} 不能为空")
    if any(ch.isspace() or ch == "\\" for ch in cleaned):
        raise ValueError(f"{field_name} 不能包含空白或反斜杠")

    parsed = urlparse(cleaned)
    if parsed.scheme.lower() != "https":
        raise ValueError(f"{field_name} 仅允许 https:// 协议")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError(f"{field_name} 不允许包含内嵌凭据 userinfo@")
    if parsed.params or parsed.fragment:
        raise ValueError(f"{field_name} 不允许包含路径参数或片段")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"{field_name} 端口号非法") from exc

    if allow_port_443:
        if port is not None and port != 443:
            raise ValueError(f"{field_name} 仅允许默认 443 端口")
        if ":" in parsed.netloc and port is None:
            raise ValueError(f"{field_name} 端口号格式非法")
    else:
        if port is not None or ":" in parsed.netloc:
            raise ValueError(f"{field_name} 不允许指定端口")

    raw_host = parsed.hostname or ""
    host = _validate_dns_hostname(raw_host)
    if _is_ip_literal(host):
        raise ValueError(f"{field_name} 禁止使用 IP 字面量")

    decoded_path = unquote(parsed.path)
    if (
        ".." in parsed.path
        or ".." in decoded_path
        or "\\" in decoded_path
        or "//" in parsed.path
        or "." in decoded_path.split("/")
    ):
        raise ValueError(f"{field_name} 存在非法路径穿越段")

    return cleaned, host, port, parsed


def validate_mobile(value: str) -> str:
    """校验 11 位中国大陆手机号。"""
    if not isinstance(value, str):
        raise ValueError("手机号必须为字符串")
    _ensure_no_control_chars(value, field_name="手机号")
    cleaned = value.strip()
    if not _MOBILE_RE.fullmatch(cleaned):
        raise ValueError("手机号格式错误，请输入 11 位中国大陆手机号")
    return cleaned


def validate_username(value: str) -> str:
    """校验站内用户名（4-32 位字母/数字/下划线/短横线，且不能为 11 位手机号格式）。"""
    if not isinstance(value, str):
        raise ValueError("用户名必须为字符串")
    _ensure_no_control_chars(value, field_name="用户名")
    cleaned = value.strip()
    if not _USERNAME_RE.fullmatch(cleaned):
        raise ValueError("用户名须为 4-32 位字母、数字、下划线或短横线")
    if _MOBILE_RE.fullmatch(cleaned):
        raise ValueError("用户名不能为 11 位手机号格式，请包含字母或更换其他用户名")
    return cleaned


def validate_password(value: str) -> str:
    """校验站内管理密码（8-64 位，禁止首尾空白与控制符）。"""
    if not isinstance(value, str):
        raise ValueError("密码必须为字符串")
    _ensure_no_control_chars(value, field_name="密码")
    if value != value.strip():
        raise ValueError("密码首尾不能包含空白字符")
    if not (8 <= len(value) <= 64):
        raise ValueError("密码长度须为 8-64 个字符")
    return value


def validate_bark_key(value: str) -> str:
    """校验 Bark Key（8-128 位安全字符，禁止空白/换行/路径分隔）。"""
    if not isinstance(value, str):
        raise ValueError("Bark Key 必须为字符串")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError("Bark Key 不能包含空白或控制字符")
    if not _BARK_KEY_RE.fullmatch(value):
        raise ValueError("Bark Key 格式非法，须为 8-128 位字母、数字、下划线或短横线")
    return value


def validate_bark_icon(value: str) -> str:
    """校验 Bark 图标 URL：允许空串；非空必须为公网可信域名 https:// URL。"""
    if not isinstance(value, str):
        raise ValueError("Bark 图标地址必须为字符串")
    _ensure_no_control_chars(value, field_name="Bark 图标地址")
    if not value.strip():
        return ""
    cleaned, host, _, _ = _validate_https_url_common(
        value,
        field_name="Bark 图标地址",
        allow_port_443=True,
    )
    if (
        "." not in host
        or host in _BLOCKED_HOSTNAMES
        or host.endswith(_BLOCKED_SUFFIXES)
    ):
        raise ValueError("Bark 图标地址禁止使用内网或保留域名")
    return cleaned


def validate_webhook_url(channel: str, url: str) -> str:
    """严格白名单校验飞书/钉钉/企业微信 Webhook URL。"""
    chan = (channel or "").strip().lower()
    if chan not in _WEBHOOK_ALLOWED_CHANNELS:
        raise ValueError(f"不支持的 Webhook 渠道：{channel}")

    cleaned, host, _, parsed = _validate_https_url_common(
        url,
        field_name=f"{chan} Webhook",
        allow_port_443=True,
    )

    if chan == "feishu":
        if host not in ("open.feishu.cn", "open.larksuite.com"):
            raise ValueError("飞书 Webhook 仅允许 open.feishu.cn 或 open.larksuite.com")
        if parsed.query:
            raise ValueError("飞书 Webhook 不允许携带额外查询参数")
        prefix = "/open-apis/bot/v2/hook/"
        if not parsed.path.startswith(prefix):
            raise ValueError("飞书 Webhook 路径必须以 /open-apis/bot/v2/hook/ 开头")
        hook_id = parsed.path[len(prefix) :]
        if not _TOKEN_SEGMENT_RE.fullmatch(hook_id):
            raise ValueError("飞书 Webhook Hook ID 非法")
        return cleaned

    if chan == "dingtalk":
        if host != "oapi.dingtalk.com":
            raise ValueError("钉钉 Webhook 仅允许 oapi.dingtalk.com")
        if parsed.path != "/robot/send":
            raise ValueError("钉钉 Webhook 路径必须为 /robot/send")
        qs = parse_qs(parsed.query, keep_blank_values=True)
        token_vals = qs.get("access_token")
        if set(qs.keys()) != {"access_token"} or not token_vals or len(token_vals) != 1:
            raise ValueError("钉钉 Webhook 必须且仅能包含单个 access_token 参数")
        if not _TOKEN_SEGMENT_RE.fullmatch(token_vals[0]):
            raise ValueError("钉钉 Webhook access_token 非法")
        return cleaned

    # wecom
    if host != "qyapi.weixin.qq.com":
        raise ValueError("企业微信 Webhook 仅允许 qyapi.weixin.qq.com")
    if parsed.path != "/cgi-bin/webhook/send":
        raise ValueError("企业微信 Webhook 路径必须为 /cgi-bin/webhook/send")
    qs = parse_qs(parsed.query, keep_blank_values=True)
    key_vals = qs.get("key")
    if set(qs.keys()) != {"key"} or not key_vals or len(key_vals) != 1:
        raise ValueError("企业微信 Webhook 必须且仅能包含单个 key 参数")
    if not _TOKEN_SEGMENT_RE.fullmatch(key_vals[0]):
        raise ValueError("企业微信 Webhook key 非法")
    return cleaned


def validate_geetest_api_server(url: str) -> str:
    """
    校验极验前端传回的 apiServer 地址，防止凭证/请求劫持：
    仅允许 https:// 且主机属于 geely.com / geetest.com / lynkco.com 或其子域名，
    禁止端口、@、路径与查询参数注入，规范化返回 `https://<host>`。
    """
    _, host, _, parsed = _validate_https_url_common(
        url,
        field_name="apiServer",
        allow_port_443=False,
    )
    if parsed.query or parsed.path not in ("", "/"):
        raise ValueError("apiServer 不允许包含路径或查询参数")
    if not any(
        host == allowed or host.endswith(f".{allowed}")
        for allowed in _GEETEST_ALLOWED_DOMAINS
    ):
        raise ValueError(f"apiServer 主机不在官方白名单内：{host}")
    return f"https://{host}"


def validate_schedule_window(window: str, *, allow_custom: bool = False) -> str:
    """校验每日调度时间窗口。"""
    if not isinstance(window, str):
        raise ValueError("schedule_window 必须为字符串")
    cleaned = window.strip().lower()
    allowed = {"early_morning", "morning", "noon"}
    if allow_custom:
        allowed.add("custom")
    if cleaned not in allowed:
        raise ValueError(f"不支持的调度窗口：{window}")
    return cleaned


def validate_custom_hhmm(hhmm: str) -> tuple[int, int]:
    """校验 HH:MM 格式自定义调度时刻，返回 (hour, minute)。"""
    if not isinstance(hhmm, str):
        raise ValueError("custom_hhmm 必须为字符串")
    _ensure_no_control_chars(hhmm, field_name="custom_hhmm")
    cleaned = hhmm.strip()
    match = _HHMM_RE.fullmatch(cleaned)
    if not match:
        raise ValueError("custom_hhmm 格式须为 HH:MM（例如 07:30）")
    hour, minute = int(match.group(1)), int(match.group(2))
    if not (0 <= hour <= 23 and 0 <= minute <= 59):
        raise ValueError("custom_hhmm 小时须为 00-23，分钟须为 00-59")
    return hour, minute


def validate_aftersale_coupon_interval_hours(value: int) -> int:
    """校验售后服务券定期巡检间隔小时数（仅允许 6 / 12 / 24 / 72 / 168）。"""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("aftersale_coupon_interval_hours 必须为整数")
    if value not in (6, 12, 24, 72, 168):
        raise ValueError("aftersale_coupon_interval_hours 仅支持 6 / 12 / 24 / 72 / 168 小时")
    return value


VALID_VEHICLE_REFRESH_INTERVALS = (2, 6, 12, 24)


def validate_vehicle_refresh_interval_hours(value: int) -> int:
    """校验车辆/车联参数定时自动刷新间隔小时数（仅允许 2 / 6 / 12 / 24）。"""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("vehicle_refresh_interval_hours 必须为整数")
    if value not in VALID_VEHICLE_REFRESH_INTERVALS:
        raise ValueError("vehicle_refresh_interval_hours 仅支持 2 / 6 / 12 / 24 小时")
    return value


def _strip_required_str(value: str, *, field_name: str, max_length: int) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field_name} 必须为字符串")
    _ensure_no_control_chars(value, field_name=field_name)
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_name} 不能为空")
    if len(cleaned) > max_length:
        raise ValueError(f"{field_name} 长度不能超过 {max_length}")
    return cleaned


def _format_hhmm_if_present(value: str | None) -> str | None:
    if value is None:
        return None
    hour, minute = validate_custom_hhmm(value)
    return f"{hour:02d}:{minute:02d}"


class InviteCheckRequest(BaseModel):
    code: str

    @field_validator("code")
    @classmethod
    def _v_code(cls, v: str) -> str:
        return _strip_required_str(v, field_name="邀请码", max_length=64)


class GeetestInitRequest(BaseModel):
    mobile: str
    mode: Literal["register", "reset_password"] = "register"
    invite_code: str = ""
    legal_accepted: bool = False
    legal_version: str = ""

    @field_validator("mobile")
    @classmethod
    def _v_mobile(cls, v: str) -> str:
        return validate_mobile(v)

    @field_validator("invite_code", "legal_version")
    @classmethod
    def _v_optional_str(cls, v: str) -> str:
        _ensure_no_control_chars(v, field_name="字段")
        cleaned = v.strip()
        if len(cleaned) > 64:
            raise ValueError("字段长度不能超过 64")
        return cleaned


class SmsSendRequest(BaseModel):
    geetest_session_id: str
    mobile: str
    lot_number: str
    captcha_output: str
    pass_token: str
    gen_time: str
    scene: str = "mobileLoginSendsms"

    @field_validator("mobile")
    @classmethod
    def _v_mobile(cls, v: str) -> str:
        return validate_mobile(v)

    @field_validator("geetest_session_id")
    @classmethod
    def _v_sid(cls, v: str) -> str:
        return _strip_required_str(v, field_name="geetest_session_id", max_length=128)

    @field_validator("lot_number")
    @classmethod
    def _v_lot(cls, v: str) -> str:
        return _strip_required_str(v, field_name="lot_number", max_length=256)

    @field_validator("captcha_output")
    @classmethod
    def _v_output(cls, v: str) -> str:
        return _strip_required_str(v, field_name="captcha_output", max_length=4096)

    @field_validator("pass_token")
    @classmethod
    def _v_pass(cls, v: str) -> str:
        return _strip_required_str(v, field_name="pass_token", max_length=1024)

    @field_validator("gen_time", "scene")
    @classmethod
    def _v_short(cls, v: str) -> str:
        return _strip_required_str(v, field_name="请求参数", max_length=64)


class SmsCompleteRequest(BaseModel):
    geetest_session_id: str
    mobile: str
    verification_code: str
    password: str
    schedule_window: str = "early_morning"
    custom_hhmm: str | None = None
    do_share: bool = True
    energy_delay_sec: int = Field(default=5, ge=0, le=300)

    @field_validator("geetest_session_id")
    @classmethod
    def _v_sid(cls, v: str) -> str:
        return _strip_required_str(v, field_name="geetest_session_id", max_length=128)

    @field_validator("mobile")
    @classmethod
    def _v_mobile(cls, v: str) -> str:
        return validate_mobile(v)

    @field_validator("verification_code")
    @classmethod
    def _v_sms_code(cls, v: str) -> str:
        cleaned = _strip_required_str(v, field_name="短信验证码", max_length=16)
        if not _SMS_CODE_RE.fullmatch(cleaned):
            raise ValueError("短信验证码格式非法")
        return cleaned

    @field_validator("password")
    @classmethod
    def _v_password(cls, v: str) -> str:
        return validate_password(v)

    @field_validator("schedule_window")
    @classmethod
    def _v_window(cls, v: str) -> str:
        return validate_schedule_window(v, allow_custom=True)

    @field_validator("custom_hhmm")
    @classmethod
    def _v_hhmm(cls, v: str | None) -> str | None:
        return _format_hhmm_if_present(v)

    @model_validator(mode="after")
    def _check_custom_window(self) -> "SmsCompleteRequest":
        if self.schedule_window == "custom" and not self.custom_hhmm:
            raise ValueError("custom 调度窗口必须提供 custom_hhmm")
        return self


class LynkcoGeetestInitRequest(BaseModel):
    mobile: str

    @field_validator("mobile")
    @classmethod
    def _v_mobile(cls, v: str) -> str:
        return validate_mobile(v)


class LynkcoSmsCompleteRequest(BaseModel):
    geetest_session_id: str
    mobile: str
    verification_code: str

    @field_validator("geetest_session_id")
    @classmethod
    def _v_sid(cls, v: str) -> str:
        return _strip_required_str(v, field_name="geetest_session_id", max_length=128)

    @field_validator("mobile")
    @classmethod
    def _v_mobile(cls, v: str) -> str:
        return validate_mobile(v)

    @field_validator("verification_code")
    @classmethod
    def _v_sms_code(cls, v: str) -> str:
        cleaned = _strip_required_str(v, field_name="短信验证码", max_length=16)
        if not _SMS_CODE_RE.fullmatch(cleaned):
            raise ValueError("短信验证码格式非法")
        return cleaned


class ImportJsonRequest(BaseModel):
    username: str
    password: str
    raw_json: str
    invite_code: str = ""
    legal_accepted: bool = False
    legal_version: str = ""
    schedule_window: str = "early_morning"
    custom_hhmm: str | None = None

    @field_validator("username")
    @classmethod
    def _v_username(cls, v: str) -> str:
        return validate_username(v)

    @field_validator("password")
    @classmethod
    def _v_password(cls, v: str) -> str:
        return validate_password(v)

    @field_validator("raw_json")
    @classmethod
    def _v_raw_json(cls, v: str) -> str:
        if not isinstance(v, str) or not v.strip():
            raise ValueError("凭据 JSON 不能为空")
        if len(v) > 32768:
            raise ValueError("凭据 JSON 体积过大")
        return v.strip()

    @field_validator("invite_code", "legal_version")
    @classmethod
    def _v_opt(cls, v: str) -> str:
        _ensure_no_control_chars(v, field_name="字段")
        cleaned = v.strip()
        if len(cleaned) > 64:
            raise ValueError("字段长度不能超过 64")
        return cleaned

    @field_validator("schedule_window")
    @classmethod
    def _v_window(cls, v: str) -> str:
        return validate_schedule_window(v, allow_custom=True)

    @field_validator("custom_hhmm")
    @classmethod
    def _v_hhmm(cls, v: str | None) -> str | None:
        return _format_hhmm_if_present(v)

    @model_validator(mode="after")
    def _check_custom_window(self) -> "ImportJsonRequest":
        if self.schedule_window == "custom" and not self.custom_hhmm:
            raise ValueError("custom 调度窗口必须提供 custom_hhmm")
        return self


class LoginRequest(BaseModel):
    identifier: str
    password: str

    @field_validator("identifier")
    @classmethod
    def _v_identifier(cls, v: str) -> str:
        return _strip_required_str(v, field_name="登录账号", max_length=64)

    @field_validator("password")
    @classmethod
    def _v_password(cls, v: str) -> str:
        if not isinstance(v, str) or not v:
            raise ValueError("密码不能为空")
        _ensure_no_control_chars(v, field_name="密码")
        if len(v) > 128:
            raise ValueError("密码长度过长")
        return v


class LegalAcceptRequest(BaseModel):
    legal_version: str
    accepted: bool = True

    @field_validator("legal_version")
    @classmethod
    def _v_version(cls, v: str) -> str:
        return _strip_required_str(v, field_name="legal_version", max_length=64)


class AccountSettingsUpdateRequest(BaseModel):
    do_share: bool | None = None
    energy_delay_sec: int | None = Field(default=None, ge=0, le=300)
    auto_claim_aftersale_coupon: bool | None = None
    aftersale_coupon_interval_hours: int | None = None
    auto_refresh_vehicle: bool | None = None
    vehicle_refresh_interval_hours: int | None = None
    remote_control_enabled_by_user: bool | None = None
    schedule_window: str | None = None
    custom_hhmm: str | None = None
    paused: bool | None = None
    bark_key: str | None = None
    bark_group: str | None = None
    bark_method: Literal["get", "post"] | None = None
    bark_ttl: int | None = Field(default=None, ge=0, le=86400)
    bark_icon: str | None = None
    feishu_webhook: str | None = None
    dingtalk_webhook: str | None = None
    wecom_webhook: str | None = None
    clear_bark: bool = False
    clear_feishu: bool = False
    clear_dingtalk: bool = False
    clear_wecom: bool = False

    @field_validator("aftersale_coupon_interval_hours")
    @classmethod
    def _v_coupon_interval(cls, v: int | None) -> int | None:
        return validate_aftersale_coupon_interval_hours(v) if v is not None else None

    @field_validator("vehicle_refresh_interval_hours")
    @classmethod
    def _v_vehicle_interval(cls, v: int | None) -> int | None:
        return validate_vehicle_refresh_interval_hours(v) if v is not None else None

    @field_validator("schedule_window")
    @classmethod
    def _v_window(cls, v: str | None) -> str | None:
        return validate_schedule_window(v, allow_custom=True) if v is not None else None

    @field_validator("custom_hhmm")
    @classmethod
    def _v_hhmm(cls, v: str | None) -> str | None:
        return _format_hhmm_if_present(v)

    @field_validator("bark_key")
    @classmethod
    def _v_bark_key(cls, v: str | None) -> str | None:
        return validate_bark_key(v) if v is not None else None

    @field_validator("bark_group")
    @classmethod
    def _v_bark_group(cls, v: str | None) -> str | None:
        if v is None:
            return None
        _ensure_no_control_chars(v, field_name="bark_group")
        cleaned = v.strip()
        if len(cleaned) > 64:
            raise ValueError("bark_group 长度不能超过 64")
        return cleaned

    @field_validator("bark_icon")
    @classmethod
    def _v_bark_icon(cls, v: str | None) -> str | None:
        return validate_bark_icon(v) if v is not None else None

    @field_validator("feishu_webhook")
    @classmethod
    def _v_feishu(cls, v: str | None) -> str | None:
        return validate_webhook_url("feishu", v) if v is not None else None

    @field_validator("dingtalk_webhook")
    @classmethod
    def _v_dingtalk(cls, v: str | None) -> str | None:
        return validate_webhook_url("dingtalk", v) if v is not None else None

    @field_validator("wecom_webhook")
    @classmethod
    def _v_wecom(cls, v: str | None) -> str | None:
        return validate_webhook_url("wecom", v) if v is not None else None

    @model_validator(mode="after")
    def _check_custom_window(self) -> "AccountSettingsUpdateRequest":
        if self.schedule_window == "custom" and not self.custom_hhmm:
            raise ValueError("切换到 custom 调度窗口时必须提供 custom_hhmm")
        return self


class ChangePasswordRequest(BaseModel):
    old_password: str
    new_password: str

    @field_validator("old_password")
    @classmethod
    def _v_old(cls, v: str) -> str:
        if not isinstance(v, str) or not v:
            raise ValueError("旧密码不能为空")
        _ensure_no_control_chars(v, field_name="旧密码")
        if len(v) > 128:
            raise ValueError("旧密码长度过长")
        return v

    @field_validator("new_password")
    @classmethod
    def _v_new(cls, v: str) -> str:
        return validate_password(v)


class RebindJsonRequest(BaseModel):
    raw_json: str

    @field_validator("raw_json")
    @classmethod
    def _v_raw_json(cls, v: str) -> str:
        if not isinstance(v, str) or not v.strip():
            raise ValueError("凭据 JSON 不能为空")
        if len(v) > 32768:
            raise ValueError("凭据 JSON 体积过大")
        return v.strip()


class PasswordConfirmRequest(BaseModel):
    password: str

    @field_validator("password")
    @classmethod
    def _v_password(cls, v: str) -> str:
        if not isinstance(v, str) or not v:
            raise ValueError("密码不能为空")
        _ensure_no_control_chars(v, field_name="密码")
        if len(v) > 128:
            raise ValueError("密码长度过长")
        return v


class AdminLoginRequest(BaseModel):
    token: str
    remember_me: bool = False

    @field_validator("token")
    @classmethod
    def _v_token(cls, v: str) -> str:
        return _strip_required_str(v, field_name="管理员令牌", max_length=512)


class AdminInviteCreateRequest(BaseModel):
    code: str | None = None
    note: str = ""
    max_uses: int = Field(default=1, ge=1, le=10000)
    expires_in_days: int | None = Field(default=None, ge=1, le=3650)
    plan_type: Literal["monthly", "annual", "trial", "custom", "lifetime"] = "lifetime"
    duration_days: int | None = Field(default=None, ge=0, le=2047)
    count: int = Field(default=1, ge=1, le=50)

    @field_validator("code")
    @classmethod
    def _v_code(cls, v: str | None) -> str | None:
        if v is None:
            return None
        _ensure_no_control_chars(v, field_name="邀请码")
        cleaned = v.strip()
        if not cleaned:
            return None
        if not _INVITE_CODE_RE.fullmatch(cleaned):
            raise ValueError("自定义邀请码须为 4-64 位字母、数字、下划线或短横线")
        return cleaned

    @field_validator("note")
    @classmethod
    def _v_note(cls, v: str) -> str:
        _ensure_no_control_chars(v, field_name="备注")
        cleaned = v.strip()
        if len(cleaned) > 200:
            raise ValueError("备注长度不能超过 200")
        return cleaned

    @model_validator(mode="after")
    def _check_custom_count(self) -> "AdminInviteCreateRequest":
        if self.code and self.count > 1:
            raise ValueError("指定自定义编码时数量必须为 1")
        return self


class RedeemCodeRequest(BaseModel):
    code: str

    @field_validator("code")
    @classmethod
    def _v_code(cls, v: str) -> str:
        return _strip_required_str(v, field_name="邀请码", max_length=64)


class AdminInviteInspectRequest(BaseModel):
    code: str

    @field_validator("code")
    @classmethod
    def _v_code(cls, v: str) -> str:
        return _strip_required_str(v, field_name="邀请码", max_length=64)


class AdminInvitePatchRequest(BaseModel):
    enabled: bool | None = None
    max_uses: int | None = Field(default=None, ge=1, le=10000)
    note: str | None = None

    @field_validator("note")
    @classmethod
    def _v_note(cls, v: str | None) -> str | None:
        if v is None:
            return None
        _ensure_no_control_chars(v, field_name="备注")
        cleaned = v.strip()
        if len(cleaned) > 200:
            raise ValueError("备注长度不能超过 200")
        return cleaned


class AdminAccountPatchRequest(BaseModel):
    status: Literal["active", "disabled_by_admin"]


class AdminSettingsUpdateRequest(BaseModel):
    max_accounts: int | None = Field(default=None, ge=1, le=100000)
    scheduler_paused: bool | None = None
    announcement: str | None = None
    require_invite_code: bool | None = None
    remote_control_enabled: bool | None = None

    @field_validator("announcement")
    @classmethod
    def _v_announcement(cls, v: str | None) -> str | None:
        if v is None:
            return None
        cleaned = v.strip()
        if any(ord(ch) < 32 and ch not in ("\n", "\r", "\t") for ch in cleaned):
            raise ValueError("公告包含非法控制字符")
        if len(cleaned) > 2000:
            raise ValueError("公告长度不能超过 2000")
        return cleaned


class AdminAlertChannelsUpdateRequest(BaseModel):
    bark_key: str | None = None
    clear_bark: bool = False
    bark_group: str | None = None
    webhook_url: str | None = None
    clear_webhook: bool = False

    @field_validator("bark_key")
    @classmethod
    def _v_bark_key(cls, v: str | None) -> str | None:
        if v is None:
            return None
        cleaned = v.strip()
        if not cleaned:
            return ""
        return validate_bark_key(cleaned)

    @field_validator("bark_group")
    @classmethod
    def _v_bark_group(cls, v: str | None) -> str | None:
        if v is None:
            return None
        _ensure_no_control_chars(v, field_name="Bark 分组")
        cleaned = v.strip()
        if len(cleaned) > 64:
            raise ValueError("Bark 分组长度不能超过 64")
        return cleaned

    @field_validator("webhook_url")
    @classmethod
    def _v_webhook_url(cls, v: str | None) -> str | None:
        if v is None:
            return None
        cleaned = v.strip()
        if not cleaned:
            return ""
        parsed = urlparse(cleaned)
        host = (parsed.hostname or "").lower()
        if host in ("open.feishu.cn", "open.larksuite.com"):
            return validate_webhook_url("feishu", cleaned)
        if host == "oapi.dingtalk.com":
            return validate_webhook_url("dingtalk", cleaned)
        if host == "qyapi.weixin.qq.com":
            return validate_webhook_url("wecom", cleaned)
        raise ValueError("管理员 Webhook 仅支持飞书、钉钉或企业微信官方域名")


class AdminSecretsManualRequest(BaseModel):
    raw_json: str | None = None
    nativeAppKey: str | None = None
    nativeAppSecret: str | None = None
    nativeAppCode: str | None = None
    loginAppCode: str | None = None
    gricSecret: str | None = None
    lynkcoAppsecret: str | None = None
    clear_gric_secret: bool = False
    clear_lynkco_appsecret: bool = False

    @field_validator("raw_json")
    @classmethod
    def _v_raw_json(cls, v: str | None) -> str | None:
        if v is None:
            return None
        cleaned = v.strip()
        if not cleaned:
            return None
        if len(cleaned) > 32768:
            raise ValueError("raw_json 体积过大")
        return cleaned

    @field_validator(
        "nativeAppKey",
        "nativeAppSecret",
        "nativeAppCode",
        "loginAppCode",
        "gricSecret",
        "lynkcoAppsecret",
    )
    @classmethod
    def _v_secret_field(cls, v: str | None) -> str | None:
        if v is None:
            return None
        _ensure_no_control_chars(v, field_name="应用密钥字段")
        cleaned = v.strip()
        if len(cleaned) > 512:
            raise ValueError("应用密钥字段长度过长")
        return cleaned


class AdminOtaCheckRequest(BaseModel):
    channel: Literal["auto", "windows_desktop", "server"] = "auto"


class AdminOtaApplyRequest(BaseModel):
    auto_restart: bool = True
    download_only: bool = False
    expected_version: str = ""

    @field_validator("expected_version")
    @classmethod
    def _v_expected_version(cls, v: str) -> str:
        _ensure_no_control_chars(v, field_name="expected_version")
        cleaned = v.strip()
        if len(cleaned) > 64:
            raise ValueError("expected_version 长度过长")
        return cleaned


class AdminOtaSettingsRequest(BaseModel):
    auto_check_enabled: bool | None = None
    notify_admin_on_update: bool | None = None


class AdminGricExtractConfigRequest(BaseModel):
    github_repo: str | None = None
    github_ref: str | None = None
    github_pat: str | None = None
    clear_pat: bool = False

    @field_validator("github_repo")
    @classmethod
    def _v_repo(cls, v: str | None) -> str | None:
        if v is None:
            return None
        _ensure_no_control_chars(v, field_name="github_repo")
        cleaned = v.strip()
        if cleaned and not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", cleaned):
            raise ValueError("github_repo 须为 owner/repo 格式")
        return cleaned

    @field_validator("github_ref")
    @classmethod
    def _v_ref(cls, v: str | None) -> str | None:
        if v is None:
            return None
        _ensure_no_control_chars(v, field_name="github_ref")
        cleaned = v.strip()
        if cleaned and not re.fullmatch(r"[A-Za-z0-9_./-]{1,128}", cleaned):
            raise ValueError("github_ref 分支名格式非法")
        return cleaned

    @field_validator("github_pat")
    @classmethod
    def _v_pat(cls, v: str | None) -> str | None:
        if v is None:
            return None
        _ensure_no_control_chars(v, field_name="github_pat")
        cleaned = v.strip()
        if len(cleaned) > 256:
            raise ValueError("github_pat 长度过长")
        return cleaned


class AdminGricExtractStartRequest(BaseModel):
    mode: Literal["auto", "manual"] = "auto"
    sysimg_api: Literal["31", "30", "34", "33"] = "31"
    apk_version: str = ""

    @field_validator("apk_version")
    @classmethod
    def _v_apk_ver(cls, v: str) -> str:
        _ensure_no_control_chars(v, field_name="apk_version")
        cleaned = v.strip()
        if cleaned and not re.fullmatch(r"v?\d+\.\d+\.\d+", cleaned, flags=re.IGNORECASE):
            raise ValueError("apk_version 格式须为 X.Y.Z")
        return cleaned


class AdminGricExtractUnsealRequest(BaseModel):
    sealed_envelope: str

    @field_validator("sealed_envelope")
    @classmethod
    def _v_sealed(cls, v: str) -> str:
        return _strip_required_str(v, field_name="sealed_envelope", max_length=4096)


class AdminRemoteControlToggleRequest(BaseModel):
    enabled: bool


class VehicleTripsRequest(BaseModel):
    page_num: int = Field(default=1, ge=1, le=100)
    page_size: int = Field(default=20, ge=1, le=50)


class VehicleTrackpointsRequest(BaseModel):
    trip_id: str
    trip_report_time: str = ""

    @field_validator("trip_id")
    @classmethod
    def _v_trip_id(cls, v: str) -> str:
        return _strip_required_str(v, field_name="trip_id", max_length=128)

    @field_validator("trip_report_time", mode="before")
    @classmethod
    def _v_trip_report_time(cls, v: Any) -> str:
        if v is None:
            return ""
        if isinstance(v, bool):
            raise ValueError("trip_report_time 不能为布尔值")
        s = str(v)
        _ensure_no_control_chars(s, field_name="trip_report_time")
        cleaned = s.strip()
        if len(cleaned) > 64:
            raise ValueError("trip_report_time 长度不能超过 64")
        return cleaned


class VehicleChargingRecordsRequest(BaseModel):
    page_num: int = Field(default=1, ge=1, le=100)
    page_size: int = Field(default=20, ge=1, le=50)


class RemoteControlDisclaimerAcceptRequest(BaseModel):
    version: str
    accepted: bool = True

    @field_validator("version")
    @classmethod
    def _v_version(cls, v: str) -> str:
        return _strip_required_str(v, field_name="version", max_length=64)


class RemoteControlExecuteRequest(BaseModel):
    action: str
    params: dict[str, Any] = Field(default_factory=dict)
    confirm_ack: bool = False
    pin_code: str = ""

    @field_validator("action")
    @classmethod
    def _v_action(cls, v: str) -> str:
        return _strip_required_str(v, field_name="action", max_length=64)

    @field_validator("pin_code")
    @classmethod
    def _v_pin_code(cls, v: str) -> str:
        if not isinstance(v, str):
            raise ValueError("pin_code 必须为字符串")
        _ensure_no_control_chars(v, field_name="pin_code")
        cleaned = v.strip()
        if len(cleaned) > 32:
            raise ValueError("pin_code 长度不能超过 32")
        return cleaned


class RemoteControlPollRequest(BaseModel):
    session_id: str

    @field_validator("session_id")
    @classmethod
    def _v_session_id(cls, v: str) -> str:
        return _strip_required_str(v, field_name="session_id", max_length=128)


VALID_DEPARTURE_MODES = ("native_fallback", "cloud_only", "native_only")
VALID_DEPARTURE_AC_MODES = ("normal", "rapid_warm", "rapid_cool")


def default_departure_plan() -> dict[str, Any]:
    """返回标准预约出行计划默认结构（支持原车同步 + 云端定时启动空调/加热/通风冗余）。"""
    return {
        "enabled": False,
        "mode": "native_fallback",
        "time": "07:30",
        "days": [1, 2, 3, 4, 5],
        "ac_enabled": True,
        "ac_mode": "normal",
        "temperature": 22.0,
        "duration_min": 15,
        "battery_warm": False,
        "seat_heat_driver_level": 0,
        "seat_heat_passenger_level": 0,
        "seat_vent_driver_level": 0,
        "seat_vent_passenger_level": 0,
        "steering_heat": False,
        "defrost": False,
        "cabin_ventilation": False,
        "notify_on_run": True,
        "native_status": "idle",
        "native_message": "",
        "native_synced_at": "",
        "cloud_fallback_active": False,
        "last_cloud_run_date": "",
        "last_cloud_run_at": "",
        "last_cloud_run_status": "",
        "last_cloud_run_summary": "",
    }


def has_departure_cloud_actions(plan: Mapping[str, Any]) -> bool:
    """判定预约出行计划是否包含至少一项云端可执行的空调/加热/通风/除霜动作。"""
    return bool(
        plan.get("ac_enabled")
        or int(plan.get("seat_heat_driver_level") or 0) > 0
        or int(plan.get("seat_heat_passenger_level") or 0) > 0
        or int(plan.get("seat_vent_driver_level") or 0) > 0
        or int(plan.get("seat_vent_passenger_level") or 0) > 0
        or plan.get("steering_heat")
        or plan.get("defrost")
        or plan.get("cabin_ventilation")
    )


def is_departure_cloud_enabled(plan: Mapping[str, Any]) -> bool:
    """判定计划是否应由云端调度器在出发前预调窗口内触发（`cloud_only` 或 `native_fallback` 双保险）。"""
    return (
        bool(plan.get("enabled"))
        and str(plan.get("mode") or "") in ("cloud_only", "native_fallback")
        and has_departure_cloud_actions(plan)
    )


def load_departure_plan(raw_json: str | None) -> dict[str, Any]:
    """安全反序列化 accounts.departure_plan_json 并与默认值合并。"""
    plan = default_departure_plan()
    if not raw_json or not isinstance(raw_json, str):
        return plan
    try:
        parsed = json.loads(raw_json)
    except (json.JSONDecodeError, TypeError):
        return plan
    if not isinstance(parsed, dict):
        return plan
    for key in plan:
        if key in parsed and parsed[key] is not None:
            plan[key] = parsed[key]
    if not isinstance(plan["days"], list):
        plan["days"] = [1, 2, 3, 4, 5]
    else:
        plan["days"] = sorted(
            {int(d) for d in plan["days"] if isinstance(d, int) and not isinstance(d, bool) and 1 <= d <= 7}
        )
    if plan["mode"] not in VALID_DEPARTURE_MODES:
        plan["mode"] = "native_fallback"
    if plan["ac_mode"] not in VALID_DEPARTURE_AC_MODES:
        plan["ac_mode"] = "normal"
    plan["cloud_fallback_active"] = is_departure_cloud_enabled(plan)
    return plan


def compute_departure_schedule_window(
    plan: Mapping[str, Any],
    now_dt: datetime,
) -> dict[str, Any]:
    """计算出发前预调窗口 `[HH:MM - duration_min, HH:MM)`（支持跨午夜，如 00:05 提前 15 分钟于前一天 23:50 启动）。"""
    try:
        lead_min = max(5, min(30, int(plan.get("duration_min") or 15)))
    except (TypeError, ValueError):
        lead_min = 15

    raw_time = str(plan.get("time") or "").strip()
    parts = raw_time.split(":")
    if (
        len(parts) != 2
        or not (len(parts[0]) == 2 and len(parts[1]) == 2 and parts[0].isdigit() and parts[1].isdigit())
    ):
        return {
            "in_window": False,
            "lead_minutes": lead_min,
            "trigger_time": "",
            "departure_dt": None,
            "trigger_dt": None,
            "occurrence_date": "",
        }
    hh, mm = int(parts[0]), int(parts[1])
    if not (0 <= hh <= 23 and 0 <= mm <= 59):
        return {
            "in_window": False,
            "lead_minutes": lead_min,
            "trigger_time": "",
            "departure_dt": None,
            "trigger_dt": None,
            "occurrence_date": "",
        }

    trigger_total_min = (hh * 60 + mm - lead_min) % 1440
    trigger_time = f"{trigger_total_min // 60:02d}:{trigger_total_min % 60:02d}"
    days = {
        int(d)
        for d in (plan.get("days") or [])
        if isinstance(d, int) and not isinstance(d, bool) and 1 <= d <= 7
    }
    for day_offset in (0, 1):
        cand_date = now_dt.date() + timedelta(days=day_offset)
        if cand_date.isoweekday() not in days:
            continue
        departure_dt = datetime(
            cand_date.year,
            cand_date.month,
            cand_date.day,
            hh,
            mm,
            tzinfo=now_dt.tzinfo,
        )
        trigger_dt = departure_dt - timedelta(minutes=lead_min)
        if trigger_dt <= now_dt < departure_dt:
            return {
                "in_window": True,
                "lead_minutes": lead_min,
                "trigger_time": trigger_time,
                "departure_dt": departure_dt,
                "trigger_dt": trigger_dt,
                "occurrence_date": cand_date.strftime("%Y-%m-%d"),
            }
    return {
        "in_window": False,
        "lead_minutes": lead_min,
        "trigger_time": trigger_time,
        "departure_dt": None,
        "trigger_dt": None,
        "occurrence_date": "",
    }


class DeparturePlanSaveRequest(BaseModel):
    enabled: bool = False
    mode: str = "native_fallback"
    time: str = "07:30"
    days: list[int] = Field(default_factory=lambda: [1, 2, 3, 4, 5])
    ac_enabled: bool = True
    ac_mode: str = "normal"
    temperature: float = 22.0
    duration_min: int = 15
    battery_warm: bool = False
    seat_heat_driver_level: int = 0
    seat_heat_passenger_level: int = 0
    seat_vent_driver_level: int = 0
    seat_vent_passenger_level: int = 0
    steering_heat: bool = False
    defrost: bool = False
    cabin_ventilation: bool = False
    notify_on_run: bool = True
    confirm_ack: bool = False

    @field_validator("mode")
    @classmethod
    def _v_mode(cls, v: str) -> str:
        cleaned = str(v or "").strip().lower()
        if cleaned not in VALID_DEPARTURE_MODES:
            raise ValueError(f"不支持的预约策略模式：{v}")
        return cleaned

    @field_validator("ac_mode")
    @classmethod
    def _v_ac_mode(cls, v: str) -> str:
        cleaned = str(v or "").strip().lower()
        if cleaned not in VALID_DEPARTURE_AC_MODES:
            raise ValueError(f"不支持的空调模式：{v}")
        return cleaned

    @field_validator("time")
    @classmethod
    def _v_time(cls, v: str) -> str:
        h, m = validate_custom_hhmm(v)
        return f"{h:02d}:{m:02d}"

    @field_validator("days")
    @classmethod
    def _v_days(cls, v: list[int]) -> list[int]:
        out: list[int] = []
        for item in v:
            if isinstance(item, bool) or not isinstance(item, int) or not (1 <= item <= 7):
                raise ValueError(f"星期选项须为 1..7 的整数：{item!r}")
            if item not in out:
                out.append(item)
        return sorted(out)

    @field_validator("temperature")
    @classmethod
    def _v_temp(cls, v: float) -> float:
        if isinstance(v, bool) or not math.isfinite(float(v)):
            raise ValueError("temperature 必须为合法数字")
        fv = float(v)
        if not (15.5 <= fv <= 30.0):
            raise ValueError("temperature 须在 15.5 ~ 30.0°C 之间")
        return round(fv, 1)

    @field_validator("duration_min")
    @classmethod
    def _v_dur(cls, v: int) -> int:
        if isinstance(v, bool) or not isinstance(v, int) or not (5 <= v <= 30):
            raise ValueError("duration_min 须为 5 ~ 30 的整数")
        return v

    @field_validator(
        "seat_heat_driver_level",
        "seat_heat_passenger_level",
        "seat_vent_driver_level",
        "seat_vent_passenger_level",
    )
    @classmethod
    def _v_seat_level(cls, v: int) -> int:
        if isinstance(v, bool) or not isinstance(v, int) or not (0 <= v <= 3):
            raise ValueError("座椅加热/通风档位须为 0 ~ 3 的整数")
        return v

    @model_validator(mode="after")
    def _v_cross(self) -> "DeparturePlanSaveRequest":
        if self.seat_heat_driver_level > 0 and self.seat_vent_driver_level > 0:
            raise ValueError("主驾座椅不能同时开启加热和通风")
        if self.seat_heat_passenger_level > 0 and self.seat_vent_passenger_level > 0:
            raise ValueError("副驾座椅不能同时开启加热和通风")
        if self.enabled:
            if not self.days:
                raise ValueError("启用预约出行时至少须选择一个重复星期（周一至周日）")
            has_cloud_comfort = any(
                (
                    self.ac_enabled,
                    self.seat_heat_driver_level > 0,
                    self.seat_heat_passenger_level > 0,
                    self.seat_vent_driver_level > 0,
                    self.seat_vent_passenger_level > 0,
                    self.steering_heat,
                    self.defrost,
                    self.cabin_ventilation,
                )
            )
            has_native_item = bool(self.ac_enabled or self.battery_warm)
            if self.mode == "cloud_only" and not has_cloud_comfort:
                raise ValueError(
                    "仅云端定时模式不支持单独原车电池预热，请至少开启一项空调、座椅加热/通风、方向盘加热、除霜或座舱通风"
                )
            if self.mode in ("native_fallback", "native_only") and not (has_cloud_comfort or has_native_item):
                raise ValueError("启用预约出行时请至少开启一项空调、电池预热、加热、通风或除霜功能")
        return self


class DeparturePlanRunNowRequest(BaseModel):
    confirm_ack: bool = False
