# -*- coding: utf-8 -*-
"""
FastAPI 应用装配入口：
- 暴露 `create_app(...)` 工厂函数，支持离线测试注入配置、Clock 与 Mock Session；
- 通过 PEP 562 `__getattr__('app')` 懒加载 `uvicorn server.main:app`，确保导入零副作用；
- 统一注册安全响应头（CSP/XFO/nosniff/no-referrer）、CSRF Double-Submit + Origin 校验、
  全局脱敏异常处理与后台错峰调度生命周期。
"""
from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
import sys
import threading
from typing import Any, Callable
from urllib.parse import urlparse

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from loguru import logger
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.gzip import GZipMiddleware

from server.config import ServerConfig, load_server_config
from server.crypto import CryptoBox
from server.db import Database
from server.invite_crypto import InviteCryptoManager
from server.rate_limit import SlidingWindowLimiter
from server.routers import CSRF_COOKIE_NAME, is_trusted_proxy_peer
from server.routers import account as account_router
from server.routers import admin as admin_router
from server.routers import auth as auth_router
from server.routers import public as public_router
from server.services.account_service import AccountService
from server.services.admin_alert import AdminAlertService
from server.services.app_secrets import AppSecretsService
from server.services.auth_service import AuthService
from server.services.errors import ServiceError
from server.services.gric_extract import GricExtractService
from server.services.ota_service import OtaUpdateService
from server.services.scheduler import StaggeredScheduler
from server.services.task_executor import TaskExecutor
from server.version import APP_VERSION
from src.lynkco.common import _redact_log_record, redact_text

def _resolve_static_dir() -> Path:
    """兼容源码运行与 PyInstaller `--onefile` 解包目录（`sys._MEIPASS`）。"""
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        bundled = Path(meipass) / "server" / "static"
        if bundled.is_dir():
            return bundled
    return Path(__file__).resolve().parent / "static"


STATIC_DIR = _resolve_static_dir()

_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_GEETEST_DOMAINS = (
    "https://captcha4.geely.com "
    "https://static.geetest.com "
    "https://gcaptcha4.geetest.com "
    "https://*.geetest.com "
    "https://*.geely.com "
    "https://*.lynkco.com"
)
_CONTENT_SECURITY_POLICY = (
    f"default-src 'self'; "
    f"script-src 'self' {_GEETEST_DOMAINS}; "
    f"style-src 'self' 'unsafe-inline' {_GEETEST_DOMAINS}; "
    f"img-src 'self' data: blob: https: {_GEETEST_DOMAINS}; "
    f"connect-src 'self' {_GEETEST_DOMAINS}; "
    f"font-src 'self' data: {_GEETEST_DOMAINS}; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'; "
    "form-action 'self'"
)

_LAZY_APP_LOCK = threading.Lock()
_LAZY_APP: FastAPI | None = None


def _parse_origin_tuple(raw: str) -> tuple[str, str, int] | None:
    cleaned = (raw or "").strip()
    if not cleaned or cleaned.lower() == "null":
        return None
    try:
        parsed = urlparse(cleaned)
    except ValueError:
        return None
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if scheme not in ("http", "https") or not host:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is None:
        port = 443 if scheme == "https" else 80
    return scheme, host, int(port)


def _allowed_origins(request: Request, config: ServerConfig) -> set[tuple[str, str, int]]:
    allowed: set[tuple[str, str, int]] = set()
    req_origin = _parse_origin_tuple(str(request.base_url))
    if req_origin is not None:
        allowed.add(req_origin)

    peer_host = request.client.host if request.client else ""
    trusted_proxy = is_trusted_proxy_peer(peer_host)
    raw_host_hdr = (
        request.headers.get("x-forwarded-host") if trusted_proxy else None
    ) or request.headers.get("host", "")
    host_hdr = raw_host_hdr.split(",", 1)[0].strip()
    if host_hdr:
        proto = (
            request.headers.get("x-forwarded-proto", "").split(",", 1)[0].strip().lower()
            if trusted_proxy
            else ""
        )
        scheme = proto if proto in ("http", "https") else request.url.scheme.lower()
        parsed_host = _parse_origin_tuple(f"{scheme}://{host_hdr}")
        if parsed_host is not None:
            allowed.add(parsed_host)

    if config.public_base_url:
        pub_origin = _parse_origin_tuple(config.public_base_url)
        if pub_origin is not None:
            allowed.add(pub_origin)
    return allowed


def _is_valid_csrf_cookie(crypto: CryptoBox, cookie_val: str) -> bool:
    return bool(cookie_val and crypto.verify_csrf_token(cookie_val, cookie_val))


def _apply_security_headers(response: Any, path: str) -> None:
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Content-Security-Policy", _CONTENT_SECURITY_POLICY)
    response.headers.setdefault("Permissions-Policy", "camera=(), geolocation=(), microphone=()")
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin-allow-popups")
    response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
    if path.startswith("/api/") or path in ("/", "/admin"):
        response.headers.setdefault("Cache-Control", "no-store")
    elif path.startswith("/static/"):
        response.headers.setdefault("Cache-Control", "no-cache")


def create_app(
    config: ServerConfig | None = None,
    *,
    session_factory: Callable[[], Any] | None = None,
    clock: Callable[[], datetime | float | int] | None = None,
    start_scheduler: bool = True,
) -> FastAPI:
    """创建并装配完整的 FastAPI 服务端实例（离线单测可注入配置与时钟）。"""
    cfg = config if config is not None else load_server_config()
    db = Database(cfg.db_path)
    db.init_schema(
        default_settings={
            "max_accounts": str(cfg.max_accounts),
            "scheduler_paused": "0",
            "scheduler_pause_reason": "",
            "announcement": "",
            "require_invite_code": "1" if cfg.require_invite_code else "0",
            "ota_auto_check_enabled": "1",
            "ota_notify_admin_on_update": "1",
            "remote_control_enabled": "0",
        }
    )

    crypto = CryptoBox(cfg.master_key_bytes)
    invite_crypto = InviteCryptoManager(
        db,
        crypto,
        env_private_key=cfg.invite_ed25519_private_key,
    )
    def _ts_clock() -> float:
        assert clock is not None
        val = clock()
        if isinstance(val, datetime):
            return float(val.timestamp())
        return float(val)

    ts_clock = _ts_clock if clock is not None else None
    limiter = SlidingWindowLimiter(clock=ts_clock)
    secrets_svc = AppSecretsService(db, crypto, clock=clock)
    # 预加载已配置的密钥以注册全局脱敏缓存
    secrets_svc.get_secrets()
    admin_alert = AdminAlertService(cfg, db=db, crypto=crypto, clock=clock)
    gric_extract_svc = GricExtractService(
        db,
        crypto,
        secrets_svc,
        admin_alert=admin_alert,
        session_factory=session_factory,
        clock=clock,
    )
    ota_svc = OtaUpdateService(
        cfg,
        db,
        admin_alert=admin_alert,
        clock=clock,
        session_factory=session_factory,
    )
    auth_svc = AuthService(
        cfg,
        db,
        crypto,
        secrets_svc,
        limiter,
        invite_crypto=invite_crypto,
        clock=clock,
    )
    account_svc = AccountService(
        cfg,
        db,
        crypto,
        secrets_svc,
        invite_crypto=invite_crypto,
        clock=clock,
    )
    executor = TaskExecutor(
        cfg,
        db,
        crypto,
        secrets_svc,
        clock=clock,
        session_factory=session_factory,
    )
    scheduler = StaggeredScheduler(
        cfg,
        db,
        executor,
        admin_alert,
        ota_svc=ota_svc,
        clock=clock,
    )

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI):
        logger.configure(patcher=_redact_log_record)
        log_sink_id: int | None = None
        if start_scheduler:
            cfg.log_dir.mkdir(parents=True, exist_ok=True)
            log_sink_id = logger.add(
                cfg.log_dir / "server_{time:YYYY-MM-DD}.log",
                level="INFO",
                format="{time:YYYY-MM-DD HH:mm:ss} | {level:<7} | {name}:{function}:{line} | {message}",
                rotation="00:00",
                retention="14 days",
                encoding="utf-8",
                enqueue=False,
            )
            scheduler.start()
        try:
            yield
        finally:
            await scheduler.stop()
            executor.close()
            gric_extract_svc.stop_background_poller()
            if log_sink_id is not None:
                try:
                    logger.remove(log_sink_id)
                except ValueError:
                    pass

    app_instance = FastAPI(
        title="CloudCheck Auto Task Server",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app_instance.state.config = cfg
    app_instance.state.db = db
    app_instance.state.crypto = crypto
    app_instance.state.invite_crypto = invite_crypto
    app_instance.state.limiter = limiter
    app_instance.state.secrets_svc = secrets_svc
    app_instance.state.gric_extract_svc = gric_extract_svc
    app_instance.state.admin_alert = admin_alert
    app_instance.state.ota_svc = ota_svc
    app_instance.state.version = APP_VERSION
    app_instance.state.auth_svc = auth_svc
    app_instance.state.account_svc = account_svc
    app_instance.state.executor = executor
    app_instance.state.scheduler = scheduler
    app_instance.state.session_factory = session_factory
    app_instance.state.clock = clock

    # 注意 Starlette 中间件按栈顺序包裹：后注册者位于最外层。
    # 注册顺序（内->外）：GZip -> CSRF -> 安全响应头（确保所有 403/4xx/5xx 均带安全头，且 JSON/静态资源启用 gzip）。
    app_instance.add_middleware(GZipMiddleware, minimum_size=512, compresslevel=5)

    @app_instance.middleware("http")
    async def csrf_middleware(request: Request, call_next: Callable[[Request], Any]):
        method = request.method.upper()
        if method in _MUTATING_METHODS:
            origin_hdr = request.headers.get("origin")
            referer_hdr = request.headers.get("referer")
            allowed = _allowed_origins(request, cfg)
            if origin_hdr is not None:
                parsed_origin = _parse_origin_tuple(origin_hdr)
                if parsed_origin is None or parsed_origin not in allowed:
                    return JSONResponse(
                        status_code=403,
                        content={"code": "csrf_origin_mismatch", "message": "请求来源校验失败（Origin 不匹配）"},
                    )
            elif referer_hdr is not None:
                parsed_referer = _parse_origin_tuple(referer_hdr)
                if parsed_referer is None or parsed_referer not in allowed:
                    return JSONResponse(
                        status_code=403,
                        content={"code": "csrf_origin_mismatch", "message": "请求来源校验失败（Referer 不匹配）"},
                    )

            cookie_csrf = request.cookies.get(CSRF_COOKIE_NAME) or ""
            header_csrf = request.headers.get("x-csrf-token") or ""
            if not crypto.verify_csrf_token(cookie_csrf, header_csrf):
                return JSONResponse(
                    status_code=403,
                    content={"code": "csrf_invalid", "message": "CSRF 安全令牌缺失或无效，请刷新页面后重试"},
                )

        response = await call_next(request)
        if method in ("GET", "HEAD") and not request.url.path.startswith("/static/"):
            existing_csrf = request.cookies.get(CSRF_COOKIE_NAME) or ""
            if not _is_valid_csrf_cookie(crypto, existing_csrf):
                response.set_cookie(
                    key=CSRF_COOKIE_NAME,
                    value=crypto.issue_csrf_token(),
                    max_age=7 * 24 * 3600,
                    httponly=False,
                    samesite="lax",
                    secure=cfg.cookie_secure,
                    path="/",
                )
        return response

    @app_instance.middleware("http")
    async def security_headers_middleware(request: Request, call_next: Callable[[Request], Any]):
        try:
            response = await call_next(request)
        except Exception as exc:
            logger.warning(
                "安全中间件捕获未预期异常: {}",
                redact_text(f"{exc.__class__.__name__}: {exc}"),
            )
            response = JSONResponse(
                status_code=500,
                content={"code": "internal_error", "message": "服务内部错误，请稍后重试"},
            )
        _apply_security_headers(response, request.url.path)
        return response

    @app_instance.exception_handler(ServiceError)
    async def handle_service_error(_: Request, exc: ServiceError) -> JSONResponse:
        body: dict[str, Any] = {
            "code": exc.code,
            "message": redact_text(exc.message),
        }
        if exc.detail is not None:
            body["detail"] = exc.detail
        headers: dict[str, str] = {}
        if exc.status_code == 429 and isinstance(exc.detail, dict) and exc.detail.get("retry_after"):
            headers["Retry-After"] = str(int(exc.detail["retry_after"]))
        return JSONResponse(status_code=exc.status_code, content=body, headers=headers)

    @app_instance.exception_handler(RequestValidationError)
    async def handle_validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
        safe_errors: list[dict[str, Any]] = []
        first_msg = "请求参数校验失败"
        for err in exc.errors():
            raw_msg = str(err.get("msg") or "参数非法")
            cleaned_msg = raw_msg.removeprefix("Value error, ").strip()
            safe_msg = redact_text(cleaned_msg)
            loc = [str(part) for part in (err.get("loc") or ()) if str(part) != "body"]
            safe_errors.append(
                {
                    "field": ".".join(loc) if loc else "request",
                    "message": safe_msg,
                    "type": str(err.get("type") or "value_error"),
                }
            )
        if safe_errors:
            first_msg = safe_errors[0]["message"]
        return JSONResponse(
            status_code=422,
            content={
                "code": "validation_error",
                "message": first_msg,
                "errors": safe_errors,
            },
        )

    @app_instance.exception_handler(StarletteHTTPException)
    async def handle_http_exception(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "code": f"http_{exc.status_code}",
                "message": redact_text(str(exc.detail or "请求错误")),
            },
        )

    @app_instance.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        logger.warning("服务端未捕获异常: {}", redact_text(f"{exc.__class__.__name__}: {exc}"))
        resp = JSONResponse(
            status_code=500,
            content={"code": "internal_error", "message": "服务内部错误，请稍后重试"},
        )
        _apply_security_headers(resp, request.url.path)
        return resp

    app_instance.include_router(public_router.router)
    app_instance.include_router(auth_router.router)
    app_instance.include_router(account_router.router)
    app_instance.include_router(admin_router.router)

    @app_instance.get("/", include_in_schema=False)
    def serve_index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html", media_type="text/html; charset=utf-8")

    @app_instance.get("/admin", include_in_schema=False)
    def serve_admin() -> FileResponse:
        return FileResponse(STATIC_DIR / "admin.html", media_type="text/html; charset=utf-8")

    if STATIC_DIR.is_dir():
        app_instance.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    return app_instance


def __getattr__(name: str) -> Any:
    """PEP 562 懒加载 ASGI 入口 `server.main:app`，避免导入时产生 env/DB 副作用。"""
    if name == "app":
        global _LAZY_APP
        with _LAZY_APP_LOCK:
            if _LAZY_APP is None:
                _LAZY_APP = create_app()
            return _LAZY_APP
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
