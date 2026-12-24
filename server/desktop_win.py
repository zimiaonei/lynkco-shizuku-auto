# -*- coding: utf-8 -*-
"""
轻云签 · CloudCheck Windows 64 位独立桌面窗口 + 系统托盘常驻版入口：
- 无黑框（PyInstaller `--noconsole`）安全重定向标准流；
- 原生 Edge WebView2 (`pywebview`) 独立桌面窗口，持久化 Cookie 到便携目录 `data/webview_data`；
- 支持开机自启动（免 UAC HKCU Run，默认静默启动 `--silent`）、启动静默到托盘、关闭窗口最小化到托盘；
- Win32 命名唤醒事件：重复双击 EXE 自动恢复并置顶已隐藏窗口；
- 无 WebView2 Runtime 或传入 `--browser` 时自动优雅降级为系统托盘 + 默认浏览器模式；
- 首次启动自动生成高熵 `.env.server`（绝不覆盖既有配置，绝不打印明文密钥）并在后台静默提取 CDN 应用签名密钥。
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import ctypes
import hashlib
import os
from pathlib import Path
import secrets
import signal
import socket
import sys
import threading
import time
from typing import Any, Callable, Mapping
import webbrowser

from dotenv import dotenv_values
from loguru import logger

from server.version import DESKTOP_VERSION

APP_NAME = "轻云签 · CloudCheck"
DEFAULT_PORT = 8100
PORT_SCAN_SPAN = 20
ENV_FILENAME = ".env.server"
URL_MARKER_NAME = ".desktop_url"
AUTOSTART_REG_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
AUTOSTART_VALUE_NAME = "CloudCheckDesktop"
_ERROR_ALREADY_EXISTS = 183
_EVENT_MODIFY_STATE = 0x0002
_WAIT_OBJECT_0 = 0x00000000
_CF_UNICODETEXT = 13
_GMEM_MOVEABLE = 0x0002


def ensure_stdio_streams() -> None:
    """在 PyInstaller `--noconsole` 下若 stdout/stderr 为 None，重定向至 os.devnull。"""
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")


def _is_dir_writable(path: Path) -> bool:
    try:
        path.mkdir(parents=True, exist_ok=True)
        probe = path / f".cc_write_probe_{os.getpid()}_{secrets.token_hex(4)}"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return True
    except OSError:
        return False


def resolve_base_dir(
    cli_data_dir: str | Path | None = None,
    *,
    is_frozen: bool | None = None,
    executable_path: str | Path | None = None,
    local_app_data: str | None = None,
) -> Path:
    """按优先级解析便携数据目录：--data-dir > exe 同级（可写） > %LOCALAPPDATA%\\CloudCheck。"""
    if cli_data_dir is not None and str(cli_data_dir).strip():
        target = Path(cli_data_dir).expanduser().resolve()
        target.mkdir(parents=True, exist_ok=True)
        return target

    frozen = bool(getattr(sys, "frozen", False)) if is_frozen is None else bool(is_frozen)
    if frozen:
        exe_path = Path(executable_path or sys.executable).resolve()
        candidate = exe_path.parent
    else:
        candidate = Path(__file__).resolve().parents[1]

    if _is_dir_writable(candidate):
        return candidate

    app_data_root = (
        local_app_data if local_app_data is not None else os.environ.get("LOCALAPPDATA", "")
    ).strip()
    if app_data_root:
        fallback = Path(app_data_root) / "CloudCheck"
    else:
        fallback = Path.home() / ".cloudcheck"
    fallback.mkdir(parents=True, exist_ok=True)
    return fallback


def resolve_resource_path(rel_path: str) -> Path:
    """解析静态/图标资源路径，兼容源码运行与 PyInstaller `--onefile`。"""
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        bundled = Path(meipass) / rel_path
        if bundled.exists():
            return bundled
    return Path(__file__).resolve().parents[1] / rel_path


def _parse_bool(raw: str | None, default: bool = False) -> bool:
    if raw is None:
        return default
    cleaned = str(raw).strip().lower()
    if cleaned in ("1", "true", "yes", "on"):
        return True
    if cleaned in ("0", "false", "no", "off"):
        return False
    return default


def _read_env_map(env_path: Path) -> dict[str, str]:
    parsed = dotenv_values(env_path, encoding="utf-8")
    return {str(k): ("" if v is None else str(v)) for k, v in parsed.items() if k}


def ensure_env_file(
    base_dir: Path,
    *,
    port: int = DEFAULT_PORT,
    lan_access: bool = False,
) -> dict[str, str]:
    """
    确保 `base_dir/.env.server` 存在：
    - 已存在时绝不覆盖，仅解析返回键值映射；
    - 首次生成强随机 `SERVER_MASTER_KEY`（32B Base64）与 `SERVER_ADMIN_TOKEN`（24B Hex）。
    """
    base_dir.mkdir(parents=True, exist_ok=True)
    env_path = base_dir / ENV_FILENAME
    data_dir = base_dir / "data"
    data_dir.mkdir(parents=True, exist_ok=True)

    if env_path.is_file():
        return _read_env_map(env_path)

    master_key = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    admin_token = secrets.token_hex(24)
    content = "\n".join(
        [
            "# 轻云签 · CloudCheck Windows 桌面版自动生成的本地配置（请勿泄露或上传公开仓库）",
            "RUN_MODE=self_hosted",
            f"SERVER_MASTER_KEY={master_key}",
            f"SERVER_ADMIN_TOKEN={admin_token}",
            f"PUBLIC_BASE_URL=http://127.0.0.1:{int(port)}",
            "COOKIE_SECURE=false",
            "MAX_ACCOUNTS=20",
            "REQUIRE_INVITE_CODE=false",
            "MANUAL_COOLDOWN_SEC=30",
            "MANUAL_DAILY_LIMIT=50",
            "SCHEDULER_POLL_INTERVAL_SEC=30",
            f"SERVER_DATA_DIR={data_dir}",
            f"DESKTOP_PORT={int(port)}",
            f"DESKTOP_LAN_ACCESS={'true' if lan_access else 'false'}",
            "DESKTOP_START_SILENT=false",
            "DESKTOP_MINIMIZE_TO_TRAY=true",
            "DESKTOP_AUTO_CHECK_UPDATE=true",
            "",
        ]
    )
    env_path.write_text(content, encoding="utf-8")
    return _read_env_map(env_path)


def update_env_keys(env_path: Path, updates: Mapping[str, str]) -> dict[str, str]:
    """安全更新 `.env.server` 指定键，保留其他配置与注释不被覆盖。"""
    existing_lines = (
        env_path.read_text(encoding="utf-8").splitlines() if env_path.is_file() else []
    )
    remaining = dict(updates)
    new_lines: list[str] = []
    for line in existing_lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in line:
            new_lines.append(line)
            continue
        key = line.split("=", 1)[0].strip()
        if key in remaining:
            new_lines.append(f"{key}={remaining.pop(key)}")
        else:
            new_lines.append(line)
    for key, val in remaining.items():
        new_lines.append(f"{key}={val}")
    env_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
    return _read_env_map(env_path)


def is_port_free(port: int, host: str = "127.0.0.1") -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, int(port)))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def find_available_port(
    preferred: int = DEFAULT_PORT,
    *,
    host: str = "127.0.0.1",
    max_span: int = PORT_SCAN_SPAN,
    checker: Callable[[int, str], bool] = is_port_free,
) -> int:
    """优先使用 `preferred`，若被占用则在 `[preferred, preferred + max_span]` 内递增探测。"""
    start = max(1, min(65535, int(preferred)))
    end = min(65535, start + max(0, int(max_span)))
    for candidate in range(start, end + 1):
        if checker(candidate, host):
            return candidate
    raise RuntimeError(f"端口 {start}-{end} 均被占用，请通过 --port 指定可用端口")


def detect_lan_ipv4() -> str:
    """探测本机局域网 IPv4（无外发数据包），失败回退 127.0.0.1。"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("10.255.255.255", 1))
        ip_addr = str(sock.getsockname()[0] or "").strip()
        if ip_addr and not ip_addr.startswith("127."):
            return ip_addr
    except OSError:
        pass
    finally:
        sock.close()
    try:
        hostname_ip = socket.gethostbyname(socket.gethostname())
        if hostname_ip and not hostname_ip.startswith("127."):
            return hostname_ip
    except OSError:
        pass
    return "127.0.0.1"


def build_autostart_command(exe_path: str | Path | None = None) -> str:
    """生成开机自启动命令（统一附带 `--silent` 静默启动到托盘）。"""
    target = Path(exe_path or sys.executable).resolve()
    if getattr(sys, "frozen", False) or exe_path is not None:
        return f'"{target}" --silent'
    script = Path(__file__).resolve()
    return f'"{target}" "{script}" --silent'


def get_autostart_enabled(*, winreg_mod: Any = None) -> bool:
    """检查当前用户 HKCU Run 注册表是否已启用开机自启（免 UAC）。"""
    reg = winreg_mod
    if reg is None:
        if os.name != "nt":
            return False
        import winreg as reg  # type: ignore[no-redef]
    try:
        with reg.OpenKey(reg.HKEY_CURRENT_USER, AUTOSTART_REG_PATH, 0, reg.KEY_READ) as key:
            val, _ = reg.QueryValueEx(key, AUTOSTART_VALUE_NAME)
            return bool(str(val or "").strip())
    except OSError:
        return False


def set_autostart_enabled(
    enabled: bool,
    *,
    exe_path: str | Path | None = None,
    winreg_mod: Any = None,
) -> bool:
    """写入或删除 HKCU Run 开机自启项，返回操作后期望状态。"""
    reg = winreg_mod
    if reg is None:
        if os.name != "nt":
            return False
        import winreg as reg  # type: ignore[no-redef]
    with reg.CreateKey(reg.HKEY_CURRENT_USER, AUTOSTART_REG_PATH) as key:
        if enabled:
            reg.SetValueEx(
                key,
                AUTOSTART_VALUE_NAME,
                0,
                reg.REG_SZ,
                build_autostart_command(exe_path),
            )
            return True
        try:
            reg.DeleteValue(key, AUTOSTART_VALUE_NAME)
        except FileNotFoundError:
            pass
        return False


def copy_to_clipboard(text: str) -> bool:
    """使用 Win32 API 写入 Unicode 文本至系统剪贴板（零子进程黑框闪烁）。"""
    if os.name != "nt":
        return False
    encoded = (str(text) + "\x00").encode("utf-16-le")
    kernel32 = ctypes.windll.kernel32
    user32 = ctypes.windll.user32

    kernel32.GlobalAlloc.argtypes = [ctypes.c_uint, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = ctypes.c_void_p
    kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalUnlock.restype = ctypes.c_int
    kernel32.GlobalFree.argtypes = [ctypes.c_void_p]
    kernel32.GlobalFree.restype = ctypes.c_void_p
    user32.OpenClipboard.argtypes = [ctypes.c_void_p]
    user32.OpenClipboard.restype = ctypes.c_int
    user32.EmptyClipboard.argtypes = []
    user32.EmptyClipboard.restype = ctypes.c_int
    user32.SetClipboardData.argtypes = [ctypes.c_uint, ctypes.c_void_p]
    user32.SetClipboardData.restype = ctypes.c_void_p
    user32.CloseClipboard.argtypes = []
    user32.CloseClipboard.restype = ctypes.c_int

    if not user32.OpenClipboard(None):
        return False
    hmem = None
    try:
        user32.EmptyClipboard()
        hmem = kernel32.GlobalAlloc(_GMEM_MOVEABLE, len(encoded))
        if not hmem:
            return False
        ptr = kernel32.GlobalLock(hmem)
        if not ptr:
            kernel32.GlobalFree(hmem)
            hmem = None
            return False
        try:
            ctypes.memmove(ptr, encoded, len(encoded))
        finally:
            kernel32.GlobalUnlock(hmem)
        if not user32.SetClipboardData(_CF_UNICODETEXT, hmem):
            kernel32.GlobalFree(hmem)
            hmem = None
            return False
        hmem = None  # 所有权已移交剪贴板
        return True
    finally:
        if hmem:
            kernel32.GlobalFree(hmem)
        user32.CloseClipboard()


def _dir_hash16(base_dir: Path) -> str:
    norm = os.path.normcase(str(base_dir.resolve()))
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]


def compute_mutex_name(base_dir: Path) -> str:
    return f"Local\\CloudCheckDesktop_{_dir_hash16(base_dir)}"


def compute_wake_event_name(base_dir: Path) -> str:
    return f"Local\\CloudCheckDesktopWake_{_dir_hash16(base_dir)}"


def signal_existing_instance(base_dir: Path) -> bool:
    """触发已运行实例的 Win32 命名唤醒事件，返回是否成功发送信号。"""
    if os.name != "nt":
        return False
    kernel32 = ctypes.windll.kernel32
    kernel32.OpenEventW.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_wchar_p]
    kernel32.OpenEventW.restype = ctypes.c_void_p
    kernel32.SetEvent.argtypes = [ctypes.c_void_p]
    kernel32.SetEvent.restype = ctypes.c_int
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_int

    handle = kernel32.OpenEventW(_EVENT_MODIFY_STATE, False, compute_wake_event_name(base_dir))
    if not handle:
        return False
    try:
        return bool(kernel32.SetEvent(handle))
    finally:
        kernel32.CloseHandle(handle)


class WakeEventListener:
    """后台监听 Win32 命名唤醒事件，收到重复启动信号时回调恢复窗口。"""

    def __init__(self, base_dir: Path, on_wake: Callable[[], None]) -> None:
        self.name = compute_wake_event_name(base_dir)
        self._on_wake = on_wake
        self._handle: Any = None
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if os.name != "nt":
            return
        if self._thread is not None and self._thread.is_alive():
            return
        kernel32 = ctypes.windll.kernel32
        kernel32.CreateEventW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_wchar_p]
        kernel32.CreateEventW.restype = ctypes.c_void_p
        kernel32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
        kernel32.WaitForSingleObject.restype = ctypes.c_ulong
        kernel32.SetEvent.argtypes = [ctypes.c_void_p]
        kernel32.SetEvent.restype = ctypes.c_int
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_int

        handle = kernel32.CreateEventW(None, False, False, self.name)
        if not handle:
            return
        self._handle = handle
        self._stop_event.clear()

        def _loop() -> None:
            while not self._stop_event.is_set():
                res = kernel32.WaitForSingleObject(handle, 500)
                if self._stop_event.is_set():
                    break
                if res == _WAIT_OBJECT_0:
                    try:
                        self._on_wake()
                    except Exception as exc:
                        logger.warning("唤醒桌面窗口回调异常: {}", exc)

        self._thread = threading.Thread(target=_loop, name="cloudcheck-wake", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        handle = self._handle
        if handle and os.name == "nt":
            kernel32 = ctypes.windll.kernel32
            kernel32.SetEvent.argtypes = [ctypes.c_void_p]
            kernel32.SetEvent.restype = ctypes.c_int
            kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
            kernel32.CloseHandle.restype = ctypes.c_int
            kernel32.SetEvent(handle)
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        if handle and os.name == "nt":
            ctypes.windll.kernel32.CloseHandle(handle)
        self._handle = None
        self._thread = None


class SingleInstanceLock:
    """按数据目录隔离的 Windows 单实例互斥锁。"""

    def __init__(self, base_dir: Path) -> None:
        self.name = compute_mutex_name(base_dir)
        self._handle: Any = None
        self.already_running = False

    def acquire(self) -> bool:
        if os.name != "nt":
            return True
        kernel32 = ctypes.windll.kernel32
        kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
        kernel32.CreateMutexW.restype = ctypes.c_void_p
        kernel32.GetLastError.argtypes = []
        kernel32.GetLastError.restype = ctypes.c_ulong
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_int

        handle = kernel32.CreateMutexW(None, False, self.name)
        if not handle:
            return True
        if kernel32.GetLastError() == _ERROR_ALREADY_EXISTS:
            self.already_running = True
            kernel32.CloseHandle(handle)
            return False
        self._handle = handle
        return True

    def release(self) -> None:
        if self._handle and os.name == "nt":
            kernel32 = ctypes.windll.kernel32
            kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
            kernel32.CloseHandle.restype = ctypes.c_int
            kernel32.CloseHandle(self._handle)
            self._handle = None

    def __enter__(self) -> "SingleInstanceLock":
        self.acquire()
        return self

    def __exit__(self, *_: object) -> None:
        self.release()


def read_running_url(base_dir: Path) -> str:
    marker = base_dir / "data" / URL_MARKER_NAME
    try:
        val = marker.read_text(encoding="utf-8").strip()
        if val.startswith(("http://", "https://")):
            return val
    except OSError:
        pass
    return f"http://127.0.0.1:{DEFAULT_PORT}/"


def _open_path_in_shell(target: Path) -> None:
    target.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        os.startfile(str(target))  # type: ignore[attr-defined]
    else:
        webbrowser.open(target.as_uri())


def _safe_notify(tray_icon: Any, message: str, title: str = APP_NAME) -> None:
    if tray_icon is None:
        return
    try:
        tray_icon.notify(message, title)
    except Exception:
        pass


class EmbeddedServerController:
    """管理内嵌 Uvicorn + FastAPI 实例的启停、桌面偏好持久化、局域网热切换与 CDN 密钥静默初始化。"""

    def __init__(
        self,
        base_dir: Path,
        env_map: dict[str, str],
        *,
        port: int,
        lan_enabled: bool,
        start_silent: bool = False,
        minimize_to_tray: bool = True,
        auto_check_update: bool = True,
        launch_args: list[str] | None = None,
    ) -> None:
        self.base_dir = base_dir
        self.env_path = base_dir / ENV_FILENAME
        self.data_dir = base_dir / "data"
        self.log_dir = self.data_dir / "logs"
        self.env_map = dict(env_map)
        self.port = int(port)
        self.lan_enabled = bool(lan_enabled)
        self.start_silent = bool(start_silent)
        self.minimize_to_tray = bool(minimize_to_tray)
        self.auto_check_update = bool(auto_check_update)
        self.launch_args = list(launch_args or [])

        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._uvicorn_server: Any = None
        self._app: Any = None
        self._last_error: str = ""
        self._started_event = threading.Event()
        self.on_notify: Callable[[str], None] | None = None
        self.on_request_restart: Callable[[], None] | None = None

    @property
    def bind_host(self) -> str:
        return "0.0.0.0" if self.lan_enabled else "127.0.0.1"

    @property
    def local_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/"

    @property
    def admin_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/admin"

    @property
    def lan_url(self) -> str:
        return f"http://{detect_lan_ipv4()}:{self.port}/"

    @property
    def admin_token(self) -> str:
        return str(self.env_map.get("SERVER_ADMIN_TOKEN") or "")

    def _write_url_marker(self) -> None:
        try:
            self.data_dir.mkdir(parents=True, exist_ok=True)
            (self.data_dir / URL_MARKER_NAME).write_text(self.local_url, encoding="utf-8")
        except OSError:
            pass

    def _remove_url_marker(self) -> None:
        try:
            (self.data_dir / URL_MARKER_NAME).unlink(missing_ok=True)
        except OSError:
            pass

    def _build_app(self) -> Any:
        from server.config import load_server_config
        from server.main import create_app

        merged_env = dict(self.env_map)
        merged_env.setdefault("SERVER_DATA_DIR", str(self.data_dir))
        if not merged_env.get("PUBLIC_BASE_URL"):
            merged_env["PUBLIC_BASE_URL"] = f"http://127.0.0.1:{self.port}"
        cfg = load_server_config(merged_env)
        app = create_app(cfg, start_scheduler=True)
        ota_svc = getattr(app.state, "ota_svc", None)
        if ota_svc is not None:
            ota_svc.set_launch_args(self.launch_args)
            if self.on_request_restart is not None:
                ota_svc.set_restart_callback(self.on_request_restart)
        gric_svc = getattr(app.state, "gric_extract_svc", None)
        if gric_svc is not None:
            gric_svc.set_result_callback(
                lambda msg: self.on_notify(msg) if self.on_notify is not None else None
            )
        return app

    def set_restart_callback(self, callback: Callable[[], None] | None) -> None:
        self.on_request_restart = callback
        with self._lock:
            app = self._app
        if app is not None and getattr(app.state, "ota_svc", None) is not None:
            app.state.ota_svc.set_restart_callback(callback)

    def check_ota_update_async(
        self,
        *,
        interactive: bool = False,
        delay_sec: float = 0.0,
        on_update_available: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        def _worker() -> None:
            if delay_sec > 0:
                time.sleep(delay_sec)
            with self._lock:
                app = self._app
            if app is None:
                return
            ota_svc = getattr(app.state, "ota_svc", None)
            if ota_svc is None:
                return
            try:
                if interactive:
                    status = ota_svc.check_for_update(channel="auto", trigger="manual")
                    if status.get("update_available"):
                        ver = status.get("latest_version") or ""
                        if self.on_notify is not None:
                            self.on_notify(f"发现新版本 v{ver}，已打开在线更新页面")
                        if on_update_available is not None:
                            on_update_available(status)
                    else:
                        if self.on_notify is not None:
                            self.on_notify(f"当前已是最新版本（v{DESKTOP_VERSION}）")
                else:
                    if not ota_svc.maybe_run_scheduled_check():
                        return
                    status = ota_svc.get_status()
                    if status.get("update_available") and self.on_notify is not None:
                        ver = status.get("latest_version") or ""
                        self.on_notify(f"发现新版本 v{ver}，右键托盘或前往 /admin#ota 一键升级")
            except Exception as exc:
                if interactive and self.on_notify is not None:
                    self.on_notify(f"检查在线更新失败：{exc}")
                else:
                    logger.warning("桌面端静默检查更新失败（已忽略）: {}", exc)

        threading.Thread(target=_worker, name="cloudcheck-ota-check", daemon=True).start()

    def _serve_thread(self, host: str, port: int) -> None:
        import uvicorn

        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            app = self._build_app()
            config = uvicorn.Config(
                app=app,
                host=host,
                port=port,
                log_config=None,
                access_log=False,
                server_header=False,
                loop="asyncio",
                http="h11",
                ws="none",
                lifespan="on",
            )
            server = uvicorn.Server(config)
            # 在无控制台线程内禁止 Uvicorn 接管进程级信号
            server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
            with self._lock:
                self._app = app
                self._uvicorn_server = server
                self._last_error = ""
            self._write_url_marker()
            self._started_event.set()
            loop.run_until_complete(server.serve())
        except Exception as exc:
            self._last_error = f"{exc.__class__.__name__}: {exc}"
            logger.warning("桌面端内嵌服务异常退出: {}", self._last_error)
            self._started_event.set()
        finally:
            try:
                loop.close()
            except Exception:
                pass
            with self._lock:
                self._uvicorn_server = None

    def start(self, *, wait_ready_sec: float = 15.0) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._started_event.clear()
            host = self.bind_host
            if not is_port_free(self.port, host):
                self.port = find_available_port(self.port, host=host)
            self._thread = threading.Thread(
                target=self._serve_thread,
                args=(host, self.port),
                name="cloudcheck-uvicorn",
                daemon=True,
            )
            thread = self._thread

        thread.start()
        self._started_event.wait(timeout=wait_ready_sec)
        if self._last_error:
            raise RuntimeError(f"启动本地服务失败：{self._last_error}")

        import urllib.request

        deadline = time.monotonic() + wait_ready_sec
        health_url = f"http://127.0.0.1:{self.port}/api/health"
        while time.monotonic() < deadline:
            if not thread.is_alive():
                raise RuntimeError(f"本地服务提前退出：{self._last_error or 'unknown error'}")
            try:
                with urllib.request.urlopen(health_url, timeout=1.5) as resp:
                    if resp.status == 200:
                        break
            except Exception:
                time.sleep(0.15)
        self._write_url_marker()

    def stop(self, *, timeout_sec: float = 8.0) -> None:
        with self._lock:
            server = self._uvicorn_server
            thread = self._thread
        if server is not None:
            server.should_exit = True
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout_sec)
        with self._lock:
            self._thread = None
            self._uvicorn_server = None
        self._remove_url_marker()

    def toggle_lan_access(self) -> bool:
        target_lan = not self.lan_enabled
        self.stop()
        self.lan_enabled = target_lan
        self.env_map = update_env_keys(
            self.env_path,
            {"DESKTOP_LAN_ACCESS": "true" if target_lan else "false"},
        )
        self.start()
        return self.lan_enabled

    def toggle_start_silent(self) -> bool:
        target = not self.start_silent
        self.start_silent = target
        self.env_map = update_env_keys(
            self.env_path,
            {"DESKTOP_START_SILENT": "true" if target else "false"},
        )
        return self.start_silent

    def toggle_minimize_to_tray(self) -> bool:
        target = not self.minimize_to_tray
        self.minimize_to_tray = target
        self.env_map = update_env_keys(
            self.env_path,
            {"DESKTOP_MINIMIZE_TO_TRAY": "true" if target else "false"},
        )
        return self.minimize_to_tray

    def ensure_app_secrets_async(self, *, force: bool = False) -> None:
        def _worker() -> None:
            with self._lock:
                app = self._app
            if app is None:
                return
            try:
                svc = app.state.secrets_svc
                if not force and svc.get_status().get("configured"):
                    return
                st = svc.refresh_from_cdn()
                ver = st.get("apk_version") or "unknown"
                msg = f"应用签名密钥已就绪（version: {ver}）"
                logger.info(msg)
                if force and self.on_notify is not None:
                    self.on_notify(msg)
            except Exception as exc:
                err_msg = f"自动提取应用签名密钥失败（可在 /admin 重试）：{exc.__class__.__name__}"
                logger.warning(err_msg)
                if force and self.on_notify is not None:
                    self.on_notify(err_msg)

        threading.Thread(target=_worker, name="cloudcheck-secrets-init", daemon=True).start()


def _load_tray_image():
    from PIL import Image, ImageDraw

    png_path = resolve_resource_path("deploy/windows/cloudcheck_tray.png")
    if png_path.is_file():
        return Image.open(png_path).convert("RGBA")
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    draw.ellipse((6, 12, 58, 52), outline=(44, 139, 242, 255), width=5)
    draw.line((20, 34, 29, 43, 46, 24), fill=(91, 184, 255, 255), width=5)
    return img


def show_and_focus_window(window: Any, *, url: str | None = None) -> None:
    """恢复、显示并短暂置顶独立桌面窗口（可选切换 URL）。"""
    if url:
        try:
            window.load_url(url)
        except Exception:
            pass
    try:
        window.show()
    except Exception:
        pass
    try:
        window.restore()
    except Exception:
        pass
    try:
        window.on_top = True
        window.on_top = False
    except Exception:
        pass


def create_window_closing_handler(
    window: Any,
    state: dict[str, Any],
    *,
    notify_fn: Callable[[str], None] | None = None,
    hide_async: bool = True,
) -> Callable[[], bool]:
    """
    构建 `pywebview` `window.events.closing` 拦截器：
    - 返回 `False` 会取消销毁并隐藏到托盘；
    - 返回 `True` 放行销毁并退出进程。
    """

    def _on_closing() -> bool:
        if not state.get("exiting") and state.get("minimize_to_tray", True):
            if hide_async:
                threading.Thread(target=window.hide, daemon=True).start()
            else:
                window.hide()
            if not state.get("notified_minimized"):
                state["notified_minimized"] = True
                if notify_fn is not None:
                    notify_fn("已最小化到系统托盘，后台定时任务继续运行")
            return False
        return True

    return _on_closing


def _build_common_tray_items(controller: EmbeddedServerController, pystray_mod: Any, *, is_window_mode: bool):
    def _copy_token(icon, _item=None) -> None:
        if copy_to_clipboard(controller.admin_token):
            _safe_notify(icon, "已复制管理员令牌到剪贴板，请前往 /admin 登录")
        else:
            _safe_notify(icon, f"复制失败，请手动打开 {controller.env_path}")

    def _toggle_lan(icon, _item=None) -> None:
        try:
            enabled = controller.toggle_lan_access()
            icon.update_menu()
            if enabled:
                _safe_notify(icon, f"已开启局域网访问：{controller.lan_url}")
            else:
                _safe_notify(icon, f"已切回仅本机访问：{controller.local_url}")
        except Exception as exc:
            _safe_notify(icon, f"切换局域网模式失败：{exc}")

    def _copy_lan_url(icon, _item=None) -> None:
        if copy_to_clipboard(controller.lan_url):
            _safe_notify(icon, f"已复制局域网地址：{controller.lan_url}")

    def _toggle_autostart(icon, _item=None) -> None:
        try:
            target = not get_autostart_enabled()
            set_autostart_enabled(target)
            icon.update_menu()
            _safe_notify(icon, "已开启开机自动静默启动" if target else "已关闭开机自动启动")
        except Exception as exc:
            _safe_notify(icon, f"修改开机自启失败：{exc}")

    def _toggle_start_silent(icon, _item=None) -> None:
        enabled = controller.toggle_start_silent()
        icon.update_menu()
        _safe_notify(icon, "已设为启动时静默到托盘" if enabled else "已设为启动时直接显示窗口")

    def _toggle_min_to_tray(icon, _item=None, state_ref: dict[str, Any] | None = None) -> None:
        enabled = controller.toggle_minimize_to_tray()
        if state_ref is not None:
            state_ref["minimize_to_tray"] = enabled
        icon.update_menu()
        _safe_notify(icon, "关闭窗口时将最小化到托盘" if enabled else "关闭窗口时将直接退出服务")

    def _refresh_secrets(icon, _item=None) -> None:
        _safe_notify(icon, "正在后台从官方 CDN 提取应用签名密钥…")
        controller.ensure_app_secrets_async(force=True)

    def _check_update(icon, _item=None, on_update_available=None) -> None:
        _safe_notify(icon, f"正在检查在线更新（当前 v{DESKTOP_VERSION}）…")
        controller.check_ota_update_async(
            interactive=True,
            on_update_available=on_update_available,
        )

    def _open_data_dir(_icon=None, _item=None) -> None:
        _open_path_in_shell(controller.base_dir)

    def _open_log_dir(_icon=None, _item=None) -> None:
        _open_path_in_shell(controller.log_dir)

    return {
        "copy_token": _copy_token,
        "toggle_lan": _toggle_lan,
        "copy_lan_url": _copy_lan_url,
        "toggle_autostart": _toggle_autostart,
        "toggle_start_silent": _toggle_start_silent,
        "toggle_min_to_tray": _toggle_min_to_tray,
        "refresh_secrets": _refresh_secrets,
        "check_update": _check_update,
        "open_data_dir": _open_data_dir,
        "open_log_dir": _open_log_dir,
        "is_window_mode": is_window_mode,
        "pystray": pystray_mod,
    }


def run_tray(controller: EmbeddedServerController, *, open_browser: bool = True) -> int:
    """回退模式：系统托盘常驻 + 使用默认浏览器打开控制台。"""
    import pystray

    actions = _build_common_tray_items(controller, pystray, is_window_mode=False)

    def _open_home(_icon=None, _item=None) -> None:
        webbrowser.open(controller.local_url)

    def _open_admin(_icon=None, _item=None) -> None:
        webbrowser.open(controller.admin_url)

    def _open_gric(_icon=None, _item=None) -> None:
        webbrowser.open(f"{controller.admin_url}#gric")

    def _open_ota(_icon=None, _item=None) -> None:
        actions["check_update"](
            _icon,
            _item,
            on_update_available=lambda _st: webbrowser.open(f"{controller.admin_url}#ota"),
        )

    def _quit(icon, _item=None) -> None:
        controller.stop()
        icon.stop()

    menu = pystray.Menu(
        pystray.MenuItem("打开主控制台", _open_home, default=True),
        pystray.MenuItem("打开管理后台 (/admin)", _open_admin),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("复制管理员令牌", actions["copy_token"]),
        pystray.MenuItem(
            "局域网 / 家庭组访问",
            actions["toggle_lan"],
            checked=lambda _item: controller.lan_enabled,
        ),
        pystray.MenuItem(
            "复制局域网访问地址",
            actions["copy_lan_url"],
            enabled=lambda _item: controller.lan_enabled,
        ),
        pystray.MenuItem(
            "开机自动启动（静默）",
            actions["toggle_autostart"],
            checked=lambda _item: get_autostart_enabled(),
        ),
        pystray.MenuItem(
            "启动时静默到托盘",
            actions["toggle_start_silent"],
            checked=lambda _item: controller.start_silent,
        ),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem(f"检查在线更新（v{DESKTOP_VERSION}）", _open_ota),
        pystray.MenuItem("刷新应用签名密钥（官方 CDN）", actions["refresh_secrets"]),
        pystray.MenuItem("GRIC 车联密钥提取 (/admin#gric)", _open_gric),
        pystray.MenuItem("打开数据与配置目录", actions["open_data_dir"]),
        pystray.MenuItem("查看运行日志", actions["open_log_dir"]),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("退出轻云签", _quit),
    )

    icon = pystray.Icon(
        "cloudcheck_desktop",
        _load_tray_image(),
        f"{APP_NAME} ({controller.local_url})",
        menu,
    )
    controller.on_notify = lambda msg: _safe_notify(icon, msg)
    controller.set_restart_callback(lambda: _quit(icon))

    def _setup(tray_obj) -> None:
        tray_obj.visible = True
        controller.ensure_app_secrets_async(force=False)
        if controller.auto_check_update:
            controller.check_ota_update_async(interactive=False, delay_sec=8.0)
        if open_browser:
            webbrowser.open(controller.local_url)
        else:
            _safe_notify(tray_obj, f"已在后台静默启动：{controller.local_url}")

    icon.run(setup=_setup)
    controller.stop()
    return 0


def run_desktop_window(
    controller: EmbeddedServerController,
    *,
    start_silent: bool = False,
) -> int:
    """
    主模式：主线程运行 Edge WebView2 (`pywebview`) 独立桌面窗口 + 后台线程运行 `pystray` 系统托盘。
    若缺少 WebView2 Runtime 或导入/初始化失败，自动优雅降级至 `run_tray`。
    """
    try:
        import pystray
        import webview
    except Exception as exc:
        logger.warning("无法加载 pywebview 独立窗口组件，自动降级为浏览器模式: {}", exc)
        return run_tray(controller, open_browser=not start_silent)

    storage_dir = controller.data_dir / "webview_data"
    storage_dir.mkdir(parents=True, exist_ok=True)
    ico_path = resolve_resource_path("deploy/windows/cloudcheck.ico")
    icon_arg = str(ico_path) if ico_path.is_file() else None

    win_state: dict[str, Any] = {
        "exiting": False,
        "minimize_to_tray": controller.minimize_to_tray,
        "notified_minimized": False,
    }

    try:
        window = webview.create_window(
            title=APP_NAME,
            url=controller.local_url,
            width=1180,
            height=780,
            min_size=(920, 620),
            resizable=True,
            hidden=bool(start_silent),
            background_color="#f4f6f9",
            text_select=True,
            zoomable=True,
        )
    except Exception as exc:
        logger.warning("创建 WebView2 窗口失败，降级为浏览器模式: {}", exc)
        return run_tray(controller, open_browser=not start_silent)

    if window is None:
        logger.warning("pywebview 返回空窗口句柄，降级为浏览器模式")
        return run_tray(controller, open_browser=not start_silent)

    actions = _build_common_tray_items(controller, pystray, is_window_mode=True)
    tray_ref: dict[str, Any] = {"icon": None}

    def _notify(msg: str) -> None:
        _safe_notify(tray_ref.get("icon"), msg)

    def _show_home(_icon=None, _item=None) -> None:
        show_and_focus_window(window, url=controller.local_url)

    def _show_admin(_icon=None, _item=None) -> None:
        show_and_focus_window(window, url=controller.admin_url)

    def _show_gric(_icon=None, _item=None) -> None:
        show_and_focus_window(window, url=f"{controller.admin_url}#gric")

    def _open_in_browser(_icon=None, _item=None) -> None:
        webbrowser.open(controller.local_url)

    def _toggle_min(icon, _item=None) -> None:
        actions["toggle_min_to_tray"](icon, _item, state_ref=win_state)

    def _check_update_win(icon_obj, _item=None) -> None:
        actions["check_update"](
            icon_obj,
            _item,
            on_update_available=lambda _st: show_and_focus_window(
                window, url=f"{controller.admin_url}#ota"
            ),
        )

    def _quit(icon, _item=None) -> None:
        win_state["exiting"] = True
        try:
            window.destroy()
        except Exception:
            pass
        try:
            icon.stop()
        except Exception:
            pass

    menu = pystray.Menu(
        pystray.MenuItem("显示主窗口", _show_home, default=True),
        pystray.MenuItem("切换至管理后台 (/admin)", _show_admin),
        pystray.MenuItem("在系统浏览器中打开", _open_in_browser),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("复制管理员令牌", actions["copy_token"]),
        pystray.MenuItem(
            "局域网 / 家庭组访问",
            actions["toggle_lan"],
            checked=lambda _item: controller.lan_enabled,
        ),
        pystray.MenuItem(
            "复制局域网访问地址",
            actions["copy_lan_url"],
            enabled=lambda _item: controller.lan_enabled,
        ),
        pystray.MenuItem(
            "开机自动启动（静默）",
            actions["toggle_autostart"],
            checked=lambda _item: get_autostart_enabled(),
        ),
        pystray.MenuItem(
            "启动时静默到托盘",
            actions["toggle_start_silent"],
            checked=lambda _item: controller.start_silent,
        ),
        pystray.MenuItem(
            "关闭窗口最小化到托盘",
            _toggle_min,
            checked=lambda _item: bool(win_state["minimize_to_tray"]),
        ),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem(f"检查在线更新（v{DESKTOP_VERSION}）", _check_update_win),
        pystray.MenuItem("刷新应用签名密钥（官方 CDN）", actions["refresh_secrets"]),
        pystray.MenuItem("GRIC 车联密钥提取 (/admin#gric)", _show_gric),
        pystray.MenuItem("打开数据与配置目录", actions["open_data_dir"]),
        pystray.MenuItem("查看运行日志", actions["open_log_dir"]),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("退出轻云签", _quit),
    )

    icon = pystray.Icon(
        "cloudcheck_desktop",
        _load_tray_image(),
        f"{APP_NAME} ({controller.local_url})",
        menu,
    )
    tray_ref["icon"] = icon
    controller.on_notify = _notify
    controller.set_restart_callback(lambda: _quit(icon))

    window.events.closing += create_window_closing_handler(
        window,
        win_state,
        notify_fn=_notify,
        hide_async=True,
    )

    wake_listener = WakeEventListener(
        controller.base_dir,
        on_wake=lambda: show_and_focus_window(window),
    )

    def _setup_tray(tray_obj) -> None:
        tray_obj.visible = True
        if start_silent:
            _safe_notify(tray_obj, f"已在后台静默启动：{controller.local_url}")

    icon.run_detached(setup=_setup_tray)
    wake_listener.start()
    controller.ensure_app_secrets_async(force=False)
    if controller.auto_check_update:
        controller.check_ota_update_async(interactive=False, delay_sec=8.0)

    try:
        webview.start(
            gui="edgechromium",
            private_mode=False,
            storage_path=str(storage_dir),
            icon=icon_arg,
        )
    except Exception as exc:
        logger.warning("Edge WebView2 初始化失败，自动降级为系统浏览器模式: {}", exc)
        wake_listener.stop()
        try:
            icon.stop()
        except Exception:
            pass
        return run_tray(controller, open_browser=not start_silent)
    finally:
        win_state["exiting"] = True
        wake_listener.stop()
        try:
            icon.stop()
        except Exception:
            pass
        controller.stop()
    return 0


def run_headless(controller: EmbeddedServerController) -> int:
    stop_event = threading.Event()

    def _handle_signal(_signum, _frame) -> None:
        stop_event.set()

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _handle_signal)
            except (OSError, ValueError):
                pass

    try:
        while not stop_event.is_set():
            time.sleep(0.25)
    except KeyboardInterrupt:
        pass
    finally:
        controller.stop()
    return 0


def check_runtime_dependencies() -> tuple[bool, list[str]]:
    """自检桌面打包运行时所需的全部依赖模块与静态/图标资源。"""
    import importlib

    issues: list[str] = []
    required_modules = (
        "fastapi",
        "uvicorn",
        "cryptography",
        "pystray",
        "PIL",
        "webview",
        "src.lynkco.coupon",
        "src.lynkco.vehicle",
        "src.lynkco.gric_seal",
        "server.version",
        "server.services.ota_service",
        "server.services.gric_extract",
    )
    if os.name == "nt":
        required_modules = (*required_modules, "clr")
    for mod_name in required_modules:
        try:
            importlib.import_module(mod_name)
        except Exception as exc:
            issues.append(f"module:{mod_name} ({exc.__class__.__name__}: {exc})")

    required_resources = (
        "server/static/index.html",
        "server/static/admin.html",
        "server/static/favicon.svg",
        "deploy/windows/cloudcheck_tray.png",
        "deploy/windows/cloudcheck.ico",
    )
    for rel in required_resources:
        if not resolve_resource_path(rel).is_file():
            issues.append(f"resource:{rel} missing")

    return (len(issues) == 0), issues


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=f"{APP_NAME} Windows 桌面版")
    parser.add_argument(
        "--silent",
        "--minimized",
        dest="silent",
        action="store_true",
        help="后台静默启动到系统托盘，不弹出窗口或浏览器",
    )
    parser.add_argument("--browser", action="store_true", help="强制使用系统浏览器模式而非独立窗口")
    parser.add_argument("--no-browser", action="store_true", help="浏览器模式下启动后不自动打开浏览器")
    parser.add_argument("--headless", action="store_true", help="无窗口无托盘模式运行（用于自动化烟测）")
    parser.add_argument("--lan", action="store_true", help="临时开启局域网 0.0.0.0 监听")
    parser.add_argument("--port", type=int, default=0, help="指定监听端口（默认读取 .env.server 或 8100）")
    parser.add_argument("--data-dir", type=str, default="", help="指定便携配置与数据目录")
    parser.add_argument("--check-runtime", action="store_true", help="自检桌面版运行依赖与打包资源并退出")
    parser.add_argument("--version", action="store_true", help="输出版本号并退出")
    return parser


def main(argv: list[str] | None = None) -> int:
    ensure_stdio_streams()
    args = build_arg_parser().parse_args(argv)
    if args.version:
        print(f"CloudCheck Desktop {DESKTOP_VERSION}")
        return 0
    if args.check_runtime:
        ok, issues = check_runtime_dependencies()
        if ok:
            print("RUNTIME_OK")
            return 0
        for item in issues:
            print(f"MISSING: {item}")
        return 1

    base_dir = resolve_base_dir(args.data_dir or None)
    lock = SingleInstanceLock(base_dir)
    if not lock.acquire():
        if not args.no_browser and not args.headless and not args.silent:
            if not signal_existing_instance(base_dir):
                webbrowser.open(read_running_url(base_dir))
        return 0

    try:
        initial_port = args.port if args.port > 0 else DEFAULT_PORT
        env_map = ensure_env_file(base_dir, port=initial_port, lan_access=bool(args.lan))

        configured_port = initial_port
        if args.port <= 0:
            raw_port = str(env_map.get("DESKTOP_PORT") or DEFAULT_PORT).strip()
            try:
                configured_port = max(1, min(65535, int(raw_port)))
            except ValueError:
                configured_port = DEFAULT_PORT

        lan_enabled = bool(args.lan) or _parse_bool(env_map.get("DESKTOP_LAN_ACCESS"), False)
        start_silent = bool(args.silent) or _parse_bool(env_map.get("DESKTOP_START_SILENT"), False)
        minimize_to_tray = _parse_bool(env_map.get("DESKTOP_MINIMIZE_TO_TRAY"), True)
        auto_check_update = _parse_bool(env_map.get("DESKTOP_AUTO_CHECK_UPDATE"), True)
        bind_host = "0.0.0.0" if lan_enabled else "127.0.0.1"
        actual_port = find_available_port(configured_port, host=bind_host)

        raw_launch_args = list(sys.argv[1:] if argv is None else argv)
        controller = EmbeddedServerController(
            base_dir,
            env_map,
            port=actual_port,
            lan_enabled=lan_enabled,
            start_silent=start_silent,
            minimize_to_tray=minimize_to_tray,
            auto_check_update=auto_check_update,
            launch_args=raw_launch_args,
        )
        controller.start()

        if args.headless:
            return run_headless(controller)
        if args.browser:
            open_browser = not start_silent and not args.no_browser
            return run_tray(controller, open_browser=open_browser)
        return run_desktop_window(controller, start_silent=start_silent)
    finally:
        lock.release()


if __name__ == "__main__":
    raise SystemExit(main())
