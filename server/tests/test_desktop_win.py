# -*- coding: utf-8 -*-
"""Windows 桌面版封装模块（server/desktop_win.py）、图标生成与 PyInstaller 路径兼容性离线单测。"""
from __future__ import annotations

import base64
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import MagicMock, patch

from server import desktop_win, main as server_main


class _FakeRegKey:
    def __init__(self, store: dict[str, str]) -> None:
        self._store = store

    def __enter__(self) -> "_FakeRegKey":
        return self

    def __exit__(self, *_: object) -> None:
        return None


class _FakeWinReg:
    HKEY_CURRENT_USER = object()
    KEY_READ = 1
    REG_SZ = 1

    def __init__(self) -> None:
        self.values: dict[str, str] = {}

    def OpenKey(self, _hive, _path, _reserved, _access):
        return _FakeRegKey(self.values)

    def CreateKey(self, _hive, _path):
        return _FakeRegKey(self.values)

    def QueryValueEx(self, _key, name: str):
        if name not in self.values:
            raise FileNotFoundError(name)
        return self.values[name], self.REG_SZ

    def SetValueEx(self, _key, name: str, _reserved, _type, value: str):
        self.values[name] = value

    def DeleteValue(self, _key, name: str):
        if name not in self.values:
            raise FileNotFoundError(name)
        del self.values[name]


class TestDesktopWin(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmpdir.name)

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_resolve_base_dir_priority_and_fallback(self) -> None:
        cli_dir = self.tmp_path / "custom_data"
        self.assertEqual(desktop_win.resolve_base_dir(cli_dir), cli_dir.resolve())

        frozen_dir = self.tmp_path / "portable"
        frozen_dir.mkdir(parents=True, exist_ok=True)
        resolved = desktop_win.resolve_base_dir(
            is_frozen=True,
            executable_path=frozen_dir / "CloudCheck.exe",
            local_app_data=str(self.tmp_path / "localappdata"),
        )
        self.assertEqual(resolved, frozen_dir.resolve())

        with patch.object(desktop_win, "_is_dir_writable", return_value=False):
            local_root = self.tmp_path / "localappdata"
            fallback = desktop_win.resolve_base_dir(
                is_frozen=True,
                executable_path=r"C:\Program Files\CloudCheck\CloudCheck.exe",
                local_app_data=str(local_root),
            )
            self.assertEqual(fallback, local_root / "CloudCheck")

    def test_ensure_env_file_generates_strong_keys_and_never_overwrites(self) -> None:
        base_dir = self.tmp_path / "inst"
        env1 = desktop_win.ensure_env_file(base_dir, port=8123, lan_access=False)
        env_path = base_dir / ".env.server"
        self.assertTrue(env_path.is_file())
        self.assertEqual(env1["RUN_MODE"], "self_hosted")
        self.assertEqual(env1["COOKIE_SECURE"], "false")
        self.assertEqual(env1["REQUIRE_INVITE_CODE"], "false")
        self.assertEqual(env1["DESKTOP_PORT"], "8123")
        self.assertEqual(env1["DESKTOP_LAN_ACCESS"], "false")
        self.assertEqual(env1["DESKTOP_START_SILENT"], "false")
        self.assertEqual(env1["DESKTOP_MINIMIZE_TO_TRAY"], "true")
        self.assertEqual(env1["DESKTOP_AUTO_CHECK_UPDATE"], "true")
        self.assertEqual(len(base64.b64decode(env1["SERVER_MASTER_KEY"])), 32)
        self.assertGreaterEqual(len(env1["SERVER_ADMIN_TOKEN"]), 48)

        # 第二次调用绝不覆盖既有密钥
        env2 = desktop_win.ensure_env_file(base_dir, port=9999, lan_access=True)
        self.assertEqual(env2["SERVER_MASTER_KEY"], env1["SERVER_MASTER_KEY"])
        self.assertEqual(env2["SERVER_ADMIN_TOKEN"], env1["SERVER_ADMIN_TOKEN"])
        self.assertEqual(env2["DESKTOP_PORT"], "8123")

        # update_env_keys 仅更新目标字段并保留密钥与注释
        updated = desktop_win.update_env_keys(env_path, {"DESKTOP_LAN_ACCESS": "true"})
        self.assertEqual(updated["DESKTOP_LAN_ACCESS"], "true")
        self.assertEqual(updated["SERVER_MASTER_KEY"], env1["SERVER_MASTER_KEY"])
        self.assertIn("自动生成", env_path.read_text(encoding="utf-8"))

    def test_find_available_port_fallback(self) -> None:
        busy = {8100, 8101, 8102}
        chosen = desktop_win.find_available_port(
            8100,
            checker=lambda port, _host: port not in busy,
        )
        self.assertEqual(chosen, 8103)
        with self.assertRaises(RuntimeError):
            desktop_win.find_available_port(8100, max_span=1, checker=lambda _p, _h: False)

    def test_autostart_registry_helpers(self) -> None:
        fake_reg = _FakeWinReg()
        self.assertFalse(desktop_win.get_autostart_enabled(winreg_mod=fake_reg))
        self.assertTrue(
            desktop_win.set_autostart_enabled(
                True,
                exe_path=self.tmp_path / "CloudCheck.exe",
                winreg_mod=fake_reg,
            )
        )
        self.assertTrue(desktop_win.get_autostart_enabled(winreg_mod=fake_reg))
        stored = fake_reg.values[desktop_win.AUTOSTART_VALUE_NAME]
        self.assertIn("--silent", stored)
        self.assertIn("CloudCheck.exe", stored)

        self.assertFalse(desktop_win.set_autostart_enabled(False, winreg_mod=fake_reg))
        self.assertFalse(desktop_win.get_autostart_enabled(winreg_mod=fake_reg))

    def test_mutex_name_isolated_per_directory_and_running_url(self) -> None:
        m1 = desktop_win.compute_mutex_name(self.tmp_path / "dir_a")
        m2 = desktop_win.compute_mutex_name(self.tmp_path / "dir_b")
        self.assertTrue(m1.startswith("Local\\CloudCheckDesktop_"))
        self.assertNotEqual(m1, m2)

        marker = self.tmp_path / "dir_a" / "data" / desktop_win.URL_MARKER_NAME
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text("http://127.0.0.1:8123/", encoding="utf-8")
        self.assertEqual(desktop_win.read_running_url(self.tmp_path / "dir_a"), "http://127.0.0.1:8123/")

    def test_resolve_static_dir_meipass_support(self) -> None:
        bundle_root = self.tmp_path / "meipass"
        bundled_static = bundle_root / "server" / "static"
        bundled_static.mkdir(parents=True, exist_ok=True)
        with patch.object(sys, "_MEIPASS", str(bundle_root), create=True):
            self.assertEqual(server_main._resolve_static_dir(), bundled_static)
        # 无 _MEIPASS 时回退源码静态目录
        self.assertTrue(server_main._resolve_static_dir().is_dir())

    def test_version_flag_and_icon_generator(self) -> None:
        from server.version import DESKTOP_VERSION as VER_DESKTOP

        self.assertEqual(desktop_win.DESKTOP_VERSION, VER_DESKTOP)
        with patch("builtins.print") as mock_print:
            rc = desktop_win.main(["--version"])
        self.assertEqual(rc, 0)
        mock_print.assert_called_once_with(f"CloudCheck Desktop {desktop_win.DESKTOP_VERSION}")

        try:
            import PIL  # noqa: F401
        except ImportError:
            self.skipTest("Pillow 未安装在纯服务端虚拟环境中（桌面打包环境与 CI 会完整覆盖）")

        from scripts.windows.generate_icon import generate_icons

        out_dir = self.tmp_path / "icons"
        ico_path, png_path = generate_icons(out_dir)
        self.assertTrue(ico_path.is_file())
        self.assertGreater(ico_path.stat().st_size, 5000)
        self.assertTrue(png_path.is_file())
        self.assertGreater(png_path.stat().st_size, 5000)

    def test_copy_to_clipboard_non_windows_safe(self) -> None:
        with patch.object(desktop_win.os, "name", "posix"):
            self.assertFalse(desktop_win.copy_to_clipboard("abc"))

    def test_embedded_controller_lan_toggle_persists_env(self) -> None:
        base_dir = self.tmp_path / "ctrl"
        env_map = desktop_win.ensure_env_file(base_dir, port=8100, lan_access=False)
        ctrl = desktop_win.EmbeddedServerController(base_dir, env_map, port=8100, lan_enabled=False)
        with patch.object(ctrl, "stop") as mock_stop, patch.object(ctrl, "start") as mock_start:
            enabled = ctrl.toggle_lan_access()
        self.assertTrue(enabled)
        self.assertEqual(ctrl.bind_host, "0.0.0.0")
        self.assertEqual(ctrl.env_map["DESKTOP_LAN_ACCESS"], "true")
        mock_stop.assert_called_once()
        mock_start.assert_called_once()

        self.assertTrue(ctrl.toggle_start_silent())
        self.assertEqual(ctrl.env_map["DESKTOP_START_SILENT"], "true")
        self.assertFalse(ctrl.toggle_minimize_to_tray())
        self.assertEqual(ctrl.env_map["DESKTOP_MINIMIZE_TO_TRAY"], "false")

    def test_cli_flags_silent_alias_and_browser(self) -> None:
        parser = desktop_win.build_arg_parser()
        a1 = parser.parse_args(["--silent"])
        a2 = parser.parse_args(["--minimized"])
        a3 = parser.parse_args(["--browser", "--check-runtime"])
        self.assertTrue(a1.silent)
        self.assertTrue(a2.silent)
        self.assertTrue(a3.browser)
        self.assertTrue(a3.check_runtime)

    def test_wake_event_isolation_and_roundtrip(self) -> None:
        e1 = desktop_win.compute_wake_event_name(self.tmp_path / "dir_a")
        e2 = desktop_win.compute_wake_event_name(self.tmp_path / "dir_b")
        self.assertTrue(e1.startswith("Local\\CloudCheckDesktopWake_"))
        self.assertNotEqual(e1, e2)
        if os.name != "nt":
            self.skipTest("Win32 WakeEventListener requires Windows")

        woke = threading.Event()
        listener = desktop_win.WakeEventListener(self.tmp_path / "dir_a", on_wake=woke.set)
        listener.start()
        try:
            self.assertTrue(desktop_win.signal_existing_instance(self.tmp_path / "dir_a"))
            self.assertTrue(woke.wait(timeout=3.0))
        finally:
            listener.stop()

    def test_window_closing_handler_minimizes_or_exits(self) -> None:
        fake_win = MagicMock()
        notified: list[str] = []
        state = {"exiting": False, "minimize_to_tray": True, "notified_minimized": False}
        handler = desktop_win.create_window_closing_handler(
            fake_win,
            state,
            notify_fn=notified.append,
            hide_async=False,
        )
        # 第一次点击 X：拦截关闭、隐藏窗口、弹出一次提示
        self.assertFalse(handler())
        fake_win.hide.assert_called_once()
        self.assertEqual(len(notified), 1)
        # 第二次点击 X：仍拦截但不重复打扰通知
        self.assertFalse(handler())
        self.assertEqual(len(notified), 1)
        # 关闭 minimize_to_tray 或正在退出时放行销毁
        state["minimize_to_tray"] = False
        self.assertTrue(handler())
        state["minimize_to_tray"] = True
        state["exiting"] = True
        self.assertTrue(handler())

    def test_run_desktop_window_falls_back_when_webview_missing(self) -> None:
        base_dir = self.tmp_path / "fb"
        env_map = desktop_win.ensure_env_file(base_dir, port=8100, lan_access=False)
        ctrl = desktop_win.EmbeddedServerController(base_dir, env_map, port=8100, lan_enabled=False)
        with patch.dict(sys.modules, {"webview": None}), patch.object(
            desktop_win, "run_tray", return_value=0
        ) as mock_tray:
            rc = desktop_win.run_desktop_window(ctrl, start_silent=True)
        self.assertEqual(rc, 0)
        mock_tray.assert_called_once_with(ctrl, open_browser=False)

    def test_check_runtime_flag_when_full_deps_installed(self) -> None:
        try:
            import PIL  # noqa: F401
            import pystray  # noqa: F401
            import webview  # noqa: F401
        except ImportError:
            self.skipTest("桌面完整依赖未安装在当前纯服务端虚拟环境中（.venv-winbuild 与 CI 会完整覆盖）")
        with patch("builtins.print") as mock_print:
            rc = desktop_win.main(["--check-runtime"])
        self.assertEqual(rc, 0)
        mock_print.assert_called_once_with("RUNTIME_OK")


if __name__ == "__main__":
    unittest.main()
