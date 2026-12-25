# -*- coding: utf-8 -*-
"""
公共基础模块：
- `.env` 配置加载（python-dotenv）与环境变量读取；
- `loguru` 统一日志（控制台 + workspace/logs 按日轮转）与全链路脱敏；
- `workspace/state.json` 原子持久化（临时文件 + os.replace）与凭据状态机防回退；
- 阿里云 API 网关 HMAC-SHA256 签名算法与带重试 HTTP 请求封装。
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Iterable
import uuid

from dotenv import load_dotenv
from loguru import logger
import requests
import requests.exceptions

# 项目根目录：src/lynkco/common.py -> parents[2]
PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_ENV_FILE = PROJECT_ROOT / ".env"

BASE_URL = "https://app-api-gw-toc.lynkco.com"
NATIVE_BASE_URL = "https://app-services.lynkco.com.cn"
NATIVE_APP_UA = "CA_iOS_SDK_2.0"

APP_VERSION = "4.2.8"
APP_BUILD = "40208072"
IOS_DEVICE_NAME = "iPhone"
IOS_DEVICE_MODEL = "iPhone 15 Pro"
IOS_OS_VERSION = "27.0.1"
IOS_SIGNATURE_HEADERS = (
    "X-Ca-Key,X-Ca-Nonce,X-Ca-Signature-Method,X-Ca-Timestamp,X-Ca-Version,token"
)

STATE_SCHEMA_VERSION = 1

# 密钥字段名 -> (独立环境变量名, LYNKCO_APP_SECRETS JSON 字段名)
SECRET_SPECS: dict[str, tuple[str, str]] = {
    "NATIVE_APP_KEY": ("LYNKCO_NATIVE_APP_KEY", "nativeAppKey"),
    "NATIVE_APP_SECRET": ("LYNKCO_NATIVE_APP_SECRET", "nativeAppSecret"),
    "NATIVE_APP_CODE": ("LYNKCO_NATIVE_APP_CODE", "nativeAppCode"),
    "LOGIN_APP_CODE": ("LYNKCO_LOGIN_APP_CODE", "loginAppCode"),
    "GRIC_SECRET": ("GEELY_GRIC_SECRET", "gricSecret"),
    "LYNKCO_APPSECRET": ("GEELY_LYNKCO_APPSECRET", "lynkcoAppsecret"),
}

# 日志与结构体脱敏规则
_NON_SENSITIVE_KEYS = {
    "tokenexpireat",
    "token_expire_at",
    "refreshexpireat",
    "refresh_expire_at",
    "expireat",
    "expire_at",
    "lastenvrefreshtokenhash",
    "last_env_refresh_token_hash",
    "token_source",
    "source",
}

_SENSITIVE_EXACT_KEYS = {
    "token",
    "accesstoken",
    "access_token",
    "refreshtoken",
    "refresh_token",
    "ceptoken",
    "cep_token",
    "svctoken",
    "svc_token",
    "svcsid",
    "userid",
    "user_id",
    "accountid",
    "account_id",
    "gl_user_id",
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
    "accesscode",
    "access_code",
    "x_signature",
    "x_vehicle_identifier",
    "password",
    "authorization",
    "x_ca_signature",
    "barkkey",
    "bark_key",
    "feishuwebhook",
    "dingtalkwebhook",
    "wecomwebhook",
    "passtoken",
    "pass_token",
    "captchaoutput",
    "captcha_output",
}

_SENSITIVE_ENV_VARS_FOR_TEXT_SCRUB = (
    "LYNKCO_TOKEN",
    "LYNKCO_REFRESH_TOKEN",
    "LYNKCO_NATIVE_APP_SECRET",
    "LYNKCO_NATIVE_APP_CODE",
    "LYNKCO_LOGIN_APP_CODE",
    "GEELY_GRIC_SECRET",
    "GEELY_LYNKCO_APPSECRET",
    "GEELY_GRIC_JWT",
    "LYNKCO_BARK_KEY",
    "LYNKCO_FEISHU_WEBHOOK",
    "LYNKCO_DINGTALK_WEBHOOK",
    "LYNKCO_WECOM_WEBHOOK",
)

_BEARER_PATTERN = re.compile(r"\bbearer[0-9A-Za-z._-]{6,}", re.IGNORECASE)
_APPCODE_PATTERN = re.compile(r"\bAPPCODE\s+[0-9A-Za-z._-]{6,}", re.IGNORECASE)
_KV_SECRET_PATTERN = re.compile(
    r"""(?<![A-Za-z0-9_])(["']?(?:token|accessToken|access_token|refreshToken|refresh_token|cepToken|svcToken|svcsid|userId|user_id|accountId|account_id|gl_user_id|appSecret|app_secret|nativeAppSecret|native_app_secret|password)["']?\s*[:=]\s*["']?)([^"',\s{}\[\]]+)""",
    re.IGNORECASE,
)

_REGISTERED_SECRETS_LOCK = threading.Lock()
_REGISTERED_SECRETS: set[str] = set()
_REGISTERED_SECRETS_VERSION = 0
_REDACT_CACHE_KEY: tuple[Any, ...] | None = None
_REDACT_COMPILED_RE: re.Pattern[str] | None = None
_LOGGING_CONFIGURED = False


def env_value(name: str, default: str = "") -> str:
    """读取字符串环境变量并裁剪首尾空白，未设置或纯空白返回 default。"""
    value = os.environ.get(name)
    return value.strip() if isinstance(value, str) and value.strip() else default


def env_bool_str(name: str, default: bool = False) -> str:
    """读取布尔环境变量并规范化为 JSON 字符串 'true' 或 'false'。"""
    raw = env_value(name)
    if not raw:
        return "true" if default else "false"
    lowered = raw.lower()
    if lowered in ("1", "true", "yes", "on"):
        return "true"
    if lowered in ("0", "false", "no", "off"):
        return "false"
    return "true" if default else "false"


def get_timeout() -> int:
    raw = env_value("LYNKCO_TIMEOUT", "30")
    try:
        val = int(raw)
        return val if val > 0 else 30
    except ValueError:
        return 30


def get_retries() -> int:
    raw = env_value("LYNKCO_RETRIES", "2")
    try:
        val = int(raw)
        return val if val >= 0 else 2
    except ValueError:
        return 2


def get_energy_delay() -> float:
    raw = env_value("LYNKCO_ENERGY_DELAY", "5")
    try:
        val = float(raw)
        return val if val >= 0 else 5.0
    except ValueError:
        return 5.0


def load_project_env(
    dotenv_path: Path | str | None = None, *, override: bool = False
) -> Path:
    """加载根目录 `.env`（不覆盖进程已显式设置的环境变量）。"""
    path = Path(dotenv_path) if dotenv_path is not None else DEFAULT_ENV_FILE
    if path.is_file():
        load_dotenv(dotenv_path=path, override=override)
    return path


def get_workspace_dir() -> Path:
    """返回工作目录路径（支持 WORKSPACE_DIR 环境变量，相对路径相对项目根解析）。"""
    configured = env_value("WORKSPACE_DIR")
    if configured:
        candidate = Path(configured)
        return candidate if candidate.is_absolute() else (PROJECT_ROOT / candidate).resolve()
    return PROJECT_ROOT / "workspace"


def get_state_file() -> Path:
    """返回运行态状态文件路径（默认 workspace/state.json）。"""
    configured = env_value("LYNKCO_STATE_FILE")
    if configured:
        candidate = Path(configured)
        return candidate if candidate.is_absolute() else (PROJECT_ROOT / candidate).resolve()
    return get_workspace_dir() / "state.json"


def get_log_dir() -> Path:
    """返回日志目录路径（默认 workspace/logs）。"""
    configured = env_value("LYNKCO_LOG_DIR")
    if configured:
        candidate = Path(configured)
        return candidate if candidate.is_absolute() else (PROJECT_ROOT / candidate).resolve()
    return get_workspace_dir() / "logs"


def sha256_hex(value: str) -> str:
    """返回字符串的 SHA-256 十六进制指纹（空字符串返回空串）。"""
    if not value:
        return ""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def register_secret_value(value: Any) -> None:
    """将运行期出现的高敏值登记到日志全局脱敏表中。"""
    global _REGISTERED_SECRETS_VERSION
    if not isinstance(value, str):
        return
    cleaned = value.strip()
    if len(cleaned) < 6:
        return
    with _REGISTERED_SECRETS_LOCK:
        changed = cleaned not in _REGISTERED_SECRETS
        _REGISTERED_SECRETS.add(cleaned)
        if cleaned.lower().startswith("bearer") and len(cleaned) > 12:
            tail = cleaned[6:]
            if tail not in _REGISTERED_SECRETS:
                _REGISTERED_SECRETS.add(tail)
                changed = True
        if changed:
            _REGISTERED_SECRETS_VERSION += 1


def clear_registered_secrets() -> None:
    """仅用于单元测试清理已登记的敏感值缓存。"""
    global _REGISTERED_SECRETS_VERSION, _REDACT_CACHE_KEY, _REDACT_COMPILED_RE
    with _REGISTERED_SECRETS_LOCK:
        _REGISTERED_SECRETS.clear()
        _REGISTERED_SECRETS_VERSION += 1
        _REDACT_CACHE_KEY = None
        _REDACT_COMPILED_RE = None


def _get_compiled_secret_regex() -> re.Pattern[str] | None:
    global _REDACT_CACHE_KEY, _REDACT_COMPILED_RE
    env_fingerprint = tuple(
        os.environ.get(var_name, "") for var_name in _SENSITIVE_ENV_VARS_FOR_TEXT_SCRUB
    ) + (os.environ.get("LYNKCO_APP_SECRETS", ""),)
    with _REGISTERED_SECRETS_LOCK:
        cache_key = (_REGISTERED_SECRETS_VERSION, env_fingerprint)
        if _REDACT_CACHE_KEY == cache_key:
            return _REDACT_COMPILED_RE
        reg_snapshot = tuple(_REGISTERED_SECRETS)

    values: set[str] = set(reg_snapshot)
    for var_name in _SENSITIVE_ENV_VARS_FOR_TEXT_SCRUB:
        val = env_value(var_name)
        if len(val) >= 6:
            values.add(val)
            if val.lower().startswith("bearer") and len(val) > 12:
                values.add(val[6:])
    bundled = _load_bundled_secrets()
    for sec_key in ("nativeAppSecret", "nativeAppCode", "loginAppCode"):
        val = str(bundled.get(sec_key) or "").strip()
        if len(val) >= 6:
            values.add(val)

    # 按长度降序拼接单个正则，避免短子串破坏长串匹配，同时将多次 C 级扫描合并为一次
    compiled = (
        re.compile("|".join(re.escape(s) for s in sorted(values, key=len, reverse=True)))
        if values
        else None
    )
    with _REGISTERED_SECRETS_LOCK:
        if _REGISTERED_SECRETS_VERSION == cache_key[0]:
            _REDACT_CACHE_KEY = cache_key
            _REDACT_COMPILED_RE = compiled
    return compiled


def _collect_live_secrets(extra_secrets: Iterable[str] | None = None) -> list[str]:
    values: set[str] = set()
    with _REGISTERED_SECRETS_LOCK:
        values.update(_REGISTERED_SECRETS)
    for var_name in _SENSITIVE_ENV_VARS_FOR_TEXT_SCRUB:
        val = env_value(var_name)
        if len(val) >= 6:
            values.add(val)
            if val.lower().startswith("bearer") and len(val) > 12:
                values.add(val[6:])
    bundled = _load_bundled_secrets()
    for sec_key in ("nativeAppSecret", "nativeAppCode", "loginAppCode"):
        val = str(bundled.get(sec_key) or "").strip()
        if len(val) >= 6:
            values.add(val)
    if extra_secrets:
        for item in extra_secrets:
            if isinstance(item, str) and len(item.strip()) >= 6:
                values.add(item.strip())
    return sorted(values, key=len, reverse=True)


def _kv_replace(match: re.Match[str]) -> str:
    prefix = match.group(1)
    val = match.group(2)
    if val in ("***", "None", "null", "True", "False", "true", "false"):
        return match.group(0)
    return f"{prefix}***"


def redact_text(text: str, extra_secrets: Iterable[str] | None = None) -> str:
    """对任意日志文本执行全链路脱敏（缓存编译正则 + bearer/APPCODE/键值正则）。"""
    if not isinstance(text, str) or not text:
        return text
    redacted = text
    compiled = _get_compiled_secret_regex()
    if compiled is not None:
        redacted = compiled.sub("***", redacted)
    if extra_secrets:
        extras = sorted(
            {item.strip() for item in extra_secrets if isinstance(item, str) and len(item.strip()) >= 6},
            key=len,
            reverse=True,
        )
        for secret in extras:
            if secret in redacted:
                redacted = redacted.replace(secret, "***")

    lowered = redacted.lower()
    if "bearer" in lowered:
        redacted = _BEARER_PATTERN.sub("bearer***", redacted)
    if "appcode" in lowered:
        redacted = _APPCODE_PATTERN.sub("APPCODE ***", redacted)
    if ":" in redacted or "=" in redacted:
        redacted = _KV_SECRET_PATTERN.sub(_kv_replace, redacted)
    return redacted


def mask_mobile(mobile: str) -> str:
    """手机号脱敏，仅保留前 3 位与后 4 位。"""
    cleaned = str(mobile or "").strip()
    if len(cleaned) >= 7:
        return f"{cleaned[:3]}****{cleaned[-4:]}"
    return "***"


def _is_sensitive_key(key: str) -> bool:
    normalized = key.replace("-", "_").lower()
    if normalized in _NON_SENSITIVE_KEYS:
        return False
    if normalized in _SENSITIVE_EXACT_KEYS:
        return True
    return False


def mask_sensitive(data: Any) -> Any:
    """
    递归脱敏 dict/list/tuple 中的 token、refreshToken、userId、accountId、appSecret 等敏感字段，
    同时对普通字符串执行 bearer/密文模式清洗；不修改原始对象。
    """
    if isinstance(data, dict):
        result: dict[Any, Any] = {}
        for k, v in data.items():
            if (
                isinstance(k, str)
                and _is_sensitive_key(k)
                and v not in (None, "")
                and not isinstance(v, (dict, list, tuple))
            ):
                result[k] = "***"
            else:
                result[k] = mask_sensitive(v)
        return result
    if isinstance(data, list):
        return [mask_sensitive(item) for item in data]
    if isinstance(data, tuple):
        return tuple(mask_sensitive(item) for item in data)
    if isinstance(data, str):
        return redact_text(data)
    return data


def _redact_log_record(record: dict[str, Any]) -> None:
    record["message"] = redact_text(str(record.get("message", "")))


def setup_logging(
    *,
    level: str | None = None,
    log_dir: Path | str | None = None,
    enable_file: bool = True,
    force_reconfigure: bool = False,
) -> list[int]:
    """
    配置 loguru：统一接管控制台输出与 workspace/logs/ 按日轮转落盘，
    并通过 patcher 对所有日志消息强制脱敏。
    """
    global _LOGGING_CONFIGURED
    if _LOGGING_CONFIGURED and not force_reconfigure:
        return []

    resolved_level = (level or env_value("LOG_LEVEL", "INFO")).upper()
    logger.remove()
    logger.configure(patcher=_redact_log_record)

    fmt = "{time:YYYY-MM-DD HH:mm:ss} | {level:<7} | {name}:{function}:{line} | {message}"
    sink_ids: list[int] = [
        logger.add(sys.stdout, level=resolved_level, format=fmt, colorize=False)
    ]

    if enable_file:
        target_dir = Path(log_dir) if log_dir is not None else get_log_dir()
        target_dir.mkdir(parents=True, exist_ok=True)
        file_sink_id = logger.add(
            target_dir / "lynkco_{time:YYYY-MM-DD}.log",
            level=resolved_level,
            format=fmt,
            rotation="00:00",
            retention="14 days",
            encoding="utf-8",
            enqueue=False,
        )
        sink_ids.append(file_sink_id)

    _LOGGING_CONFIGURED = True
    return sink_ids


# ------------------------- 密钥读取 -------------------------

def _load_bundled_secrets() -> dict[str, Any]:
    """解析整合环境变量 LYNKCO_APP_SECRETS，未配置或解析失败时返回空 dict。"""
    raw = env_value("LYNKCO_APP_SECRETS")
    if not raw:
        return {}
    try:
        data = json.loads(raw)
        return data if isinstance(data, dict) else {}
    except (json.JSONDecodeError, TypeError):
        return {}


def inspect_secrets_status() -> dict[str, dict[str, Any]]:
    """检查 4 个应用级签名字段的配置来源与就绪状态（绝不返回明文值）。"""
    bundled = _load_bundled_secrets()
    state_secrets = load_state().get("secrets") or {}
    status: dict[str, dict[str, Any]] = {}
    for spec_name, (env_var, json_key) in SECRET_SPECS.items():
        if env_value(env_var):
            source = f"env:{env_var}"
            configured = True
        elif str(bundled.get(json_key) or "").strip():
            source = f"env:LYNKCO_APP_SECRETS.{json_key}"
            configured = True
        elif str(state_secrets.get(json_key) or "").strip():
            source = f"state:secrets.{json_key}"
            configured = True
        else:
            source = "missing"
            configured = False
        status[spec_name] = {
            "configured": configured,
            "source": source,
            "envVar": env_var,
            "jsonKey": json_key,
        }
    return status


def get_secret(name: str) -> str:
    """按“独立环境变量 > LYNKCO_APP_SECRETS > state.json[secrets]”优先级读取签名密钥。"""
    if name not in SECRET_SPECS:
        raise KeyError(f"未知的密钥名称: {name}")
    env_var, json_key = SECRET_SPECS[name]
    bundled = _load_bundled_secrets()
    state_secrets = load_state().get("secrets") or {}
    value = (
        env_value(env_var)
        or str(bundled.get(json_key) or "").strip()
        or str(state_secrets.get(json_key) or "").strip()
    )
    if not value:
        raise RuntimeError(
            f"缺少必需的签名密钥 {name}，请通过环境变量 {env_var} 或 "
            f"LYNKCO_APP_SECRETS（JSON 中的 {json_key} 字段）配置（参考 .env.example）。"
        )
    if name != "NATIVE_APP_KEY":
        register_secret_value(value)
    return value


def __getattr__(name: str) -> Any:
    if name in SECRET_SPECS:
        return get_secret(name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


# ------------------------- 原子状态持久化与凭据防回退状态机 -------------------------

def _empty_state() -> dict[str, Any]:
    return {
        "schema_version": STATE_SCHEMA_VERSION,
        "user": {
            "token": "",
            "refreshToken": "",
            "deviceId": "",
            "tokenExpireAt": None,
            "refreshExpireAt": None,
        },
        "secrets": {},
        "meta": {
            "source": "",
            "lastEnvRefreshTokenHash": "",
            "updatedAt": "",
        },
    }


def _normalize_state(raw: Any) -> dict[str, Any]:
    base = _empty_state()
    if not isinstance(raw, dict):
        return base
    user = raw.get("user") if isinstance(raw.get("user"), dict) else {}
    secrets = raw.get("secrets") if isinstance(raw.get("secrets"), dict) else {}
    meta = raw.get("meta") if isinstance(raw.get("meta"), dict) else {}

    base["schema_version"] = int(raw.get("schema_version") or STATE_SCHEMA_VERSION)
    base["user"].update({k: v for k, v in user.items() if k in base["user"]})
    base["secrets"] = dict(secrets)
    base["meta"].update({k: v for k, v in meta.items() if k in base["meta"]})
    return base


def load_state(state_path: Path | str | None = None) -> dict[str, Any]:
    """读取 workspace/state.json；文件不存在或损坏时安全回退为空结构。"""
    path = Path(state_path) if state_path is not None else get_state_file()
    if not path.is_file():
        return _empty_state()
    try:
        with path.open("r", encoding="utf-8") as f:
            raw = json.load(f)
        state = _normalize_state(raw)
        user = state.get("user") or {}
        register_secret_value(user.get("token"))
        register_secret_value(user.get("refreshToken"))
        return state
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        logger.warning("读取状态文件 {} 失败，已回退为空状态: {}", path, exc)
        return _empty_state()


def save_state(state: dict[str, Any], state_path: Path | str | None = None) -> Path:
    """采用『同目录临时文件 + flush/fsync + os.replace』原子写入 state.json。"""
    path = Path(state_path) if state_path is not None else get_state_file()
    path.parent.mkdir(parents=True, exist_ok=True)

    normalized = _normalize_state(state)
    normalized["meta"]["updatedAt"] = datetime.now(timezone.utc).astimezone().isoformat()
    payload = json.dumps(normalized, ensure_ascii=False, indent=2) + "\n"

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.write(payload)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_path, path)
        return path
    except Exception:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def resolve_credentials(
    *,
    state_path: Path | str | None = None,
    persist: bool = True,
) -> dict[str, Any]:
    """
    凭据状态机与防回退核心逻辑：
    1. 读取 `workspace/state.json` 与当前环境变量（.env）；
    2. `state.json` 中自动续期/登录产生的最新 refreshToken/token 优先于 `.env` 初始值；
    3. 对比当前 `.env` 的 `LYNKCO_REFRESH_TOKEN` 指纹与 `meta.lastEnvRefreshTokenHash`：
       - 若 `.env` 中提供了非空 `LYNKCO_REFRESH_TOKEN` 且指纹发生变化，说明用户手动更新了
         `.env` 初始凭据，此时用 `.env` 覆盖 `state.json` 的 refreshToken/deviceId 并清空旧
         accessToken 缓存；
       - 若指纹一致（说明 `.env` 未改动），即使 `state.json` 中的 refreshToken 已经轮换为
         新值，也严格保持 `state.json` 优先，绝不回退到 `.env` 旧值；
       - 若 `.env` 未配置 `LYNKCO_REFRESH_TOKEN`，保留 `state.json` 中已有状态。
    """
    path = Path(state_path) if state_path is not None else get_state_file()
    state = load_state(path)
    user = dict(state["user"])
    meta = dict(state["meta"])

    env_rt = env_value("LYNKCO_REFRESH_TOKEN")
    env_dev = env_value("LYNKCO_DEVICE_ID")
    env_tok = env_value("LYNKCO_TOKEN")

    register_secret_value(env_rt)
    register_secret_value(env_tok)

    env_rt_hash = sha256_hex(env_rt)
    last_env_hash = str(meta.get("lastEnvRefreshTokenHash") or "").strip()

    state_rt = str(user.get("refreshToken") or "").strip()
    state_dev = str(user.get("deviceId") or "").strip()
    state_tok = str(user.get("token") or "").strip()

    env_rt_updated = bool(env_rt and env_rt_hash != last_env_hash)
    mutated = False
    decision = "state"

    if env_rt_updated:
        # 用户首次配置或手动更新了 .env 中的初始 refreshToken -> 覆盖状态并清除旧 accessToken
        user["refreshToken"] = env_rt
        if env_dev:
            user["deviceId"] = env_dev
        user["token"] = ""
        user["tokenExpireAt"] = None
        user["refreshExpireAt"] = None
        meta["lastEnvRefreshTokenHash"] = env_rt_hash
        meta["source"] = "env"
        mutated = True
        decision = "env_override"
    else:
        if not state_rt and env_rt:
            # 异常恢复：指纹相同但状态丢失了 refreshToken
            user["refreshToken"] = env_rt
            mutated = True
            decision = "env_recover"
        if not state_dev and env_dev:
            user["deviceId"] = env_dev
            mutated = True
        if not user.get("refreshToken") and not state_tok and env_tok:
            decision = "env_static_token"
        elif not user.get("refreshToken") and not state_tok and not env_tok:
            decision = "missing"
        else:
            decision = "state"

    state["user"] = user
    state["meta"] = meta

    if mutated and persist:
        save_state(state, path)

    effective_static_token = str(user.get("token") or "").strip() or env_tok
    return {
        "state": state,
        "refreshToken": str(user.get("refreshToken") or "").strip(),
        "deviceId": str(user.get("deviceId") or "").strip(),
        "token": effective_static_token,
        "stateToken": str(user.get("token") or "").strip(),
        "tokenExpireAt": user.get("tokenExpireAt"),
        "refreshExpireAt": user.get("refreshExpireAt"),
        "envRefreshTokenUpdated": env_rt_updated,
        "decision": decision,
        "stateFile": str(path),
    }


def save_user_state(
    fields: dict[str, Any],
    *,
    source: str,
    snapshot_env_hash: bool = False,
    state_path: Path | str | None = None,
) -> Path:
    """
    原子更新 `workspace/state.json` 的 `user` 段与 `meta.source`。
    - 自动续期时 `snapshot_env_hash=False`，保留 `lastEnvRefreshTokenHash` 防止下次被旧 `.env` 回退；
    - 交互登录时 `snapshot_env_hash=True`，快照当前 `.env` 的 refreshToken 指纹，防止已过期的旧 `.env`
      在下一次启动时覆盖刚刚交互登录得到的新凭据。
    """
    path = Path(state_path) if state_path is not None else get_state_file()
    state = load_state(path)
    for k, v in fields.items():
        if k in state["user"]:
            state["user"][k] = v
            if k in ("token", "refreshToken"):
                register_secret_value(v)
    state["meta"]["source"] = source
    if snapshot_env_hash:
        env_rt = env_value("LYNKCO_REFRESH_TOKEN")
        if env_rt:
            state["meta"]["lastEnvRefreshTokenHash"] = sha256_hex(env_rt)
    return save_state(state, path)


# ------------------------- 请求头与签名算法 -------------------------

def _resolve_active_device_id(explicit_device_id: str | None = None) -> str:
    if explicit_device_id and explicit_device_id.strip():
        return explicit_device_id.strip()
    creds = resolve_credentials(persist=False)
    return str(creds.get("deviceId") or "").strip()


def _build_native_device_headers(device_id: str | None = None) -> dict[str, str]:
    """构造 App 原生设备请求头。"""
    return {
        "gl_dev_name": IOS_DEVICE_NAME,
        "gl_dev_model": IOS_DEVICE_MODEL,
        "gl_dev_brand": "Apple",
        "gl_dev_platform": "iOS",
        "gl_os_version": IOS_OS_VERSION,
        "gl_app_version": APP_VERSION,
        "gl_app_build": APP_BUILD,
        "gl_dev_id": _resolve_active_device_id(device_id),
    }


def build_native_app_headers(
    device_id: str | None = None,
    token: str | None = None,
    account_id: str | None = None,
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    """构造通用原生 App 请求头集合。"""
    headers = {
        "User-Agent": NATIVE_APP_UA,
        "appVersionCode": APP_VERSION,
        "appVersionName": APP_BUILD,
        "publicPlatform": "iOS",
        **_build_native_device_headers(device_id=device_id),
    }
    if token:
        headers["svcsid"] = token
    if account_id:
        headers["gl_user_id"] = account_id
    if extra:
        headers.update(extra)
    return headers


def build_ios_security_info(device_id: str | None = None) -> str:
    """
    构造分享接口所需的非敏感风控元数据 JSON。
    安全加固：`isUsingVpn` / `isSetProxy` 默认改为 `"false"`，支持通过
    `LYNKCO_IS_USING_VPN` / `LYNKCO_IS_SET_PROXY` 环境变量覆盖。
    """
    resolved_dev_id = _resolve_active_device_id(device_id)
    return json.dumps(
        {
            "osVersion": IOS_OS_VERSION,
            "platform": "ios",
            "os": "iOS",
            "brand": "Apple",
            "model": IOS_DEVICE_MODEL,
            "appVersion": APP_VERSION,
            "isUsingVpn": env_bool_str("LYNKCO_IS_USING_VPN", default=False),
            "isSetProxy": env_bool_str("LYNKCO_IS_SET_PROXY", default=False),
            "isJailbreak": "false",
            "isCharging": "4",
            "battery": "95",
            "networkType": "NETWORK_5G",
            "screenResolution": "1179 * 2556",
            "channel": "ios%E5%AE%98%E6%96%B9",
            "geelyDeviceId": resolved_dev_id,
            "deviceUUID": resolved_dev_id,
            "deviceToken": "",
        },
        ensure_ascii=False,
        separators=(",", ":"),
    )


def _format_gmt_date(now_struct: time.struct_time | None = None) -> str:
    return time.strftime("%a, %d %b %Y %H:%M:%S GMT", now_struct or time.gmtime())


def build_native_signature(
    method: str,
    path: str,
    query: dict[str, Any] | None = None,
    accept: str = "application/json; charset=utf-8",
    content_type: str = "application/x-www-form-urlencoded; charset=utf-8",
    signature_headers_order: str = "x-ca-nonce,x-ca-timestamp,x-ca-key",
    body: bytes | None = None,
    extra_ca_headers: dict[str, str] | None = None,
    signature_header_items: Any = None,
    *,
    app_key: str | None = None,
    app_secret: str | None = None,
    nonce: str | None = None,
    timestamp: str | None = None,
    date_str: str | None = None,
) -> dict[str, str]:
    """
    阿里云 API 网关标准 HMAC-SHA256 请求签名：
        METHOD\\n Accept\\n Content-MD5\\n Content-Type\\n Date\\n
        (参与签名的 header，每行 "name:value\\n") path(?排序后的query)
    """
    resolved_nonce = nonce or str(uuid.uuid4())
    resolved_timestamp = timestamp or str(int(time.time() * 1000))
    resolved_date = date_str or _format_gmt_date()
    resolved_secret = app_secret if app_secret is not None else get_secret("NATIVE_APP_SECRET")

    content_md5 = ""
    if body:
        content_md5 = base64.b64encode(hashlib.md5(body).digest()).decode()

    parts = [
        method.upper(),
        "\n",
        accept,
        "\n",
        content_md5,
        "\n",
        content_type,
        "\n",
        resolved_date,
        "\n",
    ]

    if signature_header_items is not None:
        header_items = (
            signature_header_items(resolved_nonce, resolved_timestamp)
            if callable(signature_header_items)
            else signature_header_items
        )
        result_headers: dict[str, str] = {}
        for header_name, header_val in header_items:
            parts.append(f"{header_name}:{header_val}")
            parts.append("\n")
            result_headers[header_name] = header_val
    else:
        resolved_key = app_key if app_key is not None else get_secret("NATIVE_APP_KEY")
        ca_headers = {
            "x-ca-key": resolved_key,
            "x-ca-nonce": resolved_nonce,
            "x-ca-timestamp": resolved_timestamp,
        }
        if extra_ca_headers:
            ca_headers.update(extra_ca_headers)
        for k in sorted(ca_headers.keys()):
            parts.append(f"{k}:{ca_headers[k]}")
            parts.append("\n")
        result_headers = dict(ca_headers)

    parts.append(path)
    if query:
        sorted_query = "&".join(
            f"{k}={v}" for k, v in sorted(query.items()) if v is not None and v != ""
        )
        if sorted_query:
            parts.append("?")
            parts.append(sorted_query)

    string_to_sign = "".join(parts)
    digest = hmac.new(
        resolved_secret.encode("utf-8"),
        string_to_sign.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    signature = base64.b64encode(digest).decode()

    result = dict(result_headers)
    result["x-ca-signature-headers"] = signature_headers_order
    result["x-ca-signature"] = signature
    result["date"] = resolved_date
    result["accept"] = accept
    result["content-type"] = content_type
    if content_md5:
        result["content-md5"] = content_md5
    result["_nonce"] = resolved_nonce
    result["_timestamp"] = resolved_timestamp
    return result


def build_ios_signature(
    method: str,
    path: str,
    token: str = "",
    query: dict[str, Any] | None = None,
    body: bytes | None = None,
    accept: str = "application/json",
    content_type: str = "application/json; charset=UTF-8",
    *,
    app_key: str | None = None,
    app_secret: str | None = None,
    nonce: str | None = None,
    timestamp: str | None = None,
    date_str: str | None = None,
) -> dict[str, str]:
    """构造领克 App iOS 网关标准签名请求头集合。"""
    normalized_token = token or ""
    resolved_key = app_key if app_key is not None else get_secret("NATIVE_APP_KEY")

    def signature_items(cur_nonce: str, cur_timestamp: str) -> list[tuple[str, str]]:
        return [
            ("X-Ca-Key", resolved_key),
            ("X-Ca-Nonce", cur_nonce),
            ("X-Ca-Signature-Method", "HmacSHA256"),
            ("X-Ca-Timestamp", cur_timestamp),
            ("X-Ca-Version", "1"),
            ("token", normalized_token),
        ]

    headers = build_native_signature(
        method,
        path,
        query=query,
        accept=accept,
        content_type=content_type,
        body=body,
        signature_headers_order=IOS_SIGNATURE_HEADERS,
        signature_header_items=signature_items,
        app_key=resolved_key,
        app_secret=app_secret,
        nonce=nonce,
        timestamp=timestamp,
        date_str=date_str,
    )
    headers.pop("_nonce", None)
    headers.pop("_timestamp", None)
    return headers


def request_with_retry(
    session: requests.Session,
    method: str,
    url: str,
    *,
    build_headers: Callable[[], dict[str, str]],
    retries: int | None = None,
    timeout: int | None = None,
    retry_delay: float = 3.0,
    **kwargs: Any,
) -> requests.Response:
    """
    带超时/断连重试的请求封装：每次重试都会重新调用 `build_headers()` 生成新的
    nonce 与 timestamp 签名头。
    """
    max_retries = get_retries() if retries is None else retries
    req_timeout = get_timeout() if timeout is None else timeout
    last_exc: Exception | None = None

    for attempt in range(max_retries + 1):
        headers = build_headers()
        try:
            return session.request(method, url, headers=headers, timeout=req_timeout, **kwargs)
        except (requests.exceptions.ReadTimeout, requests.exceptions.ConnectionError) as exc:
            last_exc = exc
            if attempt < max_retries:
                logger.warning(
                    "请求超时/断连，{:.1f}s 后重试（第 {}/{} 次）: {}",
                    retry_delay,
                    attempt + 1,
                    max_retries,
                    exc,
                )
                if retry_delay > 0:
                    time.sleep(retry_delay)
            else:
                logger.warning("请求重试 {} 次后仍失败: {}", max_retries, exc)

    assert last_exc is not None
    raise last_exc
