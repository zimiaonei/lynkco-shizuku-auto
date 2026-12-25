# -*- coding: utf-8 -*-
"""CloudCheck 服务器版与 Windows 桌面版在线 OTA 核心服务、安全性与管理 API 全离线单元测试。"""
from __future__ import annotations

import base64
from datetime import datetime, timedelta
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import tarfile
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from server.config import SHANGHAI_TZ, ServerConfig, load_server_config
from server.db import Database
from server.main import create_app
from server.services.ota_service import (
    OtaUpdateService,
    backup_sqlite_database,
    build_windows_updater_script,
    rollback_code_backup,
    safe_extract_server_bundle,
    validate_ota_url,
)
from server.version import (
    APP_VERSION,
    compare_semver,
    detect_runtime_mode,
    is_newer_version,
    parse_semver,
)


def _make_config(tmp_path: Path, **overrides: str) -> ServerConfig:
    env = {
        "RUN_MODE": "self_hosted",
        "SERVER_MASTER_KEY": (bytes([0x33]) * 32).hex(),
        "SERVER_ADMIN_TOKEN": "AdminToken_OTA_Test_Entropy_123456",
        "SERVER_DATA_DIR": str(tmp_path / "data"),
        "PUBLIC_BASE_URL": "http://127.0.0.1:8100",
        "COOKIE_SECURE": "false",
        "MANUAL_COOLDOWN_SEC": "0",
        "MANUAL_DAILY_LIMIT": "50",
    }
    env.update(overrides)
    return load_server_config(env)


def _make_tarball(dest: Path, files: dict[str, bytes], *, symlinks: list[tuple[str, str]] | None = None) -> tuple[str, int]:
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("wb") as raw_out:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_out, mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tf:
                for name, data in files.items():
                    info = tarfile.TarInfo(name=name)
                    info.size = len(data)
                    info.mtime = 0
                    tf.addfile(info, io.BytesIO(data))
                for link_name, target in (symlinks or []):
                    info = tarfile.TarInfo(name=link_name)
                    info.type = tarfile.SYMTYPE
                    info.linkname = target
                    tf.addfile(info)
    raw = dest.read_bytes()
    return hashlib.sha256(raw).hexdigest().lower(), len(raw)


class _FakeStreamResponse:
    def __init__(
        self,
        body: bytes,
        *,
        status_code: int = 200,
        headers: dict[str, str] | None = None,
        url: str = "https://mirror.example.test/file",
    ) -> None:
        self._body = body
        self.content = body
        self.text = body.decode("utf-8", errors="replace")
        self.status_code = status_code
        self.headers = headers or {"Content-Type": "application/octet-stream", "Content-Length": str(len(body))}
        self.url = url

    def iter_content(self, chunk_size: int = 65536):
        for idx in range(0, len(self._body), chunk_size):
            yield self._body[idx : idx + chunk_size]

    def close(self) -> None:
        return None


class _FakeClock:
    def __init__(self, dt: datetime) -> None:
        self._dt = dt.astimezone(SHANGHAI_TZ)

    def __call__(self) -> datetime:
        return self._dt

    def advance(self, seconds: float) -> None:
        self._dt = self._dt + timedelta(seconds=float(seconds))


class TestVersionAndHelpers(unittest.TestCase):
    def test_semver_parsing_and_comparison(self) -> None:
        self.assertEqual(parse_semver("win-v1.2.3").core, (1, 2, 3))
        self.assertEqual(parse_semver("server-v2.0.0").core, (2, 0, 0))
        self.assertEqual(compare_semver("1.2.0", "1.1.9"), 1)
        self.assertEqual(compare_semver("1.2.0", "1.2.0"), 0)
        self.assertEqual(compare_semver("1.2.0-beta.1", "1.2.0"), -1)
        self.assertEqual(compare_semver("1.2.0-beta.2", "1.2.0-beta.1"), 1)
        self.assertTrue(is_newer_version("win-v1.2.0", "1.1.1"))
        self.assertFalse(is_newer_version("1.1.1", "1.1.1"))
        self.assertFalse(is_newer_version("not-a-ver", "1.1.1"))

    def test_detect_runtime_mode(self) -> None:
        self.assertEqual(detect_runtime_mode(env={"CLOUDCHECK_DEPLOY_MODE": "docker"}), "docker")
        self.assertEqual(
            detect_runtime_mode(env={}, platform="win32", is_frozen=True, dockerenv_exists=False),
            "windows_exe",
        )
        self.assertEqual(
            detect_runtime_mode(env={}, platform="linux", is_frozen=False, dockerenv_exists=True),
            "docker",
        )
        self.assertEqual(
            detect_runtime_mode(
                env={"INVOCATION_ID": "abc123"},
                platform="linux",
                is_frozen=False,
                dockerenv_exists=False,
            ),
            "linux_systemd",
        )
        self.assertEqual(
            detect_runtime_mode(env={}, platform="win32", is_frozen=False, dockerenv_exists=False),
            "source",
        )

    def test_validate_ota_url_security(self) -> None:
        self.assertEqual(
            validate_ota_url("https://cnb.cool/org/repo/file.json"),
            "https://cnb.cool/org/repo/file.json",
        )
        with self.assertRaises(ValueError):
            validate_ota_url("http://example.test/file.json")
        with self.assertRaises(ValueError):
            validate_ota_url("https://169.254.169.254/latest/meta-data/")
        with self.assertRaises(ValueError):
            validate_ota_url("https://user:pass@example.test/file.json")
        self.assertEqual(
            validate_ota_url("http://127.0.0.1:9000/m.json", allow_insecure_for_test=True),
            "http://127.0.0.1:9000/m.json",
        )


class TestOtaServiceCore(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmpdir.name)
        self.cfg = _make_config(self.tmp)
        self.db = Database(self.cfg.db_path)
        self.db.init_schema()

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def _seed_install_root(self, root: Path, marker: str = "old") -> None:
        (root / "src" / "lynkco").mkdir(parents=True, exist_ok=True)
        (root / "server").mkdir(parents=True, exist_ok=True)
        (root / "scripts" / "server").mkdir(parents=True, exist_ok=True)
        (root / "src" / "__init__.py").write_text(f"# {marker}\n", encoding="utf-8")
        (root / "src" / "lynkco" / "common.py").write_text(f"VAL = '{marker}'\n", encoding="utf-8")
        (root / "server" / "main.py").write_text(f"VER = '{marker}'\n", encoding="utf-8")
        (root / "requirements-server.txt").write_text("fastapi==0.168.1\n", encoding="utf-8")
        (root / "scripts" / "server" / "ota_upgrade.py").write_text("# cli\n", encoding="utf-8")

    def test_capabilities_across_runtime_modes(self) -> None:
        install_root = self.tmp / "install"
        self._seed_install_root(install_root)

        docker_svc = OtaUpdateService(self.cfg, self.db, install_root=install_root, runtime_mode="docker")
        d_caps = docker_svc.get_capabilities()
        self.assertFalse(d_caps["can_self_apply"])
        self.assertFalse(d_caps["can_predownload"])
        self.assertEqual(d_caps["apply_block_reason"], "docker_readonly")
        self.assertIn("docker_ota_upgrade.sh", d_caps["cli_upgrade_command"])

        win_exe = self.tmp / "CloudCheck.exe"
        win_exe.write_bytes(b"MZstub")
        win_svc = OtaUpdateService(
            self.cfg, self.db, install_root=install_root, runtime_mode="windows_exe", executable_path=win_exe
        )
        self.assertTrue(win_svc.get_capabilities()["can_self_apply"])

        (install_root / ".git").mkdir()
        git_svc = OtaUpdateService(self.cfg, self.db, install_root=install_root, runtime_mode="source")
        self.assertFalse(git_svc.get_capabilities()["can_self_apply"])
        self.assertEqual(git_svc.get_capabilities()["apply_block_reason"], "git_workspace")

        with patch("server.services.ota_service._is_dir_writable", return_value=False):
            ro_svc = OtaUpdateService(
                self.cfg, self.db, install_root=install_root, runtime_mode="linux_systemd"
            )
            ro_caps = ro_svc.get_capabilities()
            self.assertFalse(ro_caps["can_self_apply"])
            self.assertTrue(ro_caps["can_predownload"])
            self.assertEqual(ro_caps["apply_block_reason"], "systemd_readonly")

    def test_manifest_fallback_and_reject_insecure_redirect_and_html(self) -> None:
        manifest_payload = {
            "schemaVersion": 1,
            "target": "server",
            "version": "1.2.0",
            "tag": "server-v1.2.0",
            "publishedAtIso": "2026-12-24T12:00:00Z",
            "releaseNotes": "测试升级日志",
            "artifactFile": "cloudcheck-server-server-v1.2.0.tar.gz",
            "sha256": "a" * 64,
            "bytes": 1234,
            "mirrors": [
                {"id": "gh", "name": "GitHub", "region": "global", "url": "https://example.test/pkg.tar.gz"}
            ],
        }
        sess = MagicMock()
        def fake_get(url, **kwargs):
            if "m1" in url:
                return _FakeStreamResponse(b"err", status_code=500, url=url)
            if "m2" in url:
                return _FakeStreamResponse(
                    b"<html>login</html>",
                    status_code=200,
                    headers={"Content-Type": "text/html"},
                    url=url,
                )
            if "m3" in url:
                # 模拟 HTTPS -> HTTP 降级重定向
                return _FakeStreamResponse(
                    json.dumps(manifest_payload).encode("utf-8"),
                    status_code=200,
                    headers={"Content-Type": "application/json"},
                    url="http://evil.example.test/m3.json",
                )
            return _FakeStreamResponse(
                json.dumps(manifest_payload).encode("utf-8"),
                status_code=200,
                headers={"Content-Type": "application/json"},
                url=url,
            )

        sess.get.side_effect = fake_get
        mirrors = [
            {"id": "m1", "name": "M1", "url": "https://m1.example.test/u.json"},
            {"id": "m2", "name": "M2", "url": "https://m2.example.test/u.json"},
            {"id": "m3", "name": "M3", "url": "https://m3.example.test/u.json"},
            {"id": "m4", "name": "M4", "url": "https://m4.example.test/u.json"},
        ]
        alert = MagicMock()
        svc = OtaUpdateService(
            self.cfg,
            self.db,
            admin_alert=alert,
            runtime_mode="linux_systemd",
            current_version="1.1.1",
            manifest_mirrors_override={"server": mirrors},
        )
        st = svc.check_for_update(channel="server", trigger="auto", session=sess)
        self.assertTrue(st["update_available"])
        self.assertEqual(st["latest_version"], "1.2.0")
        self.assertEqual(st["source_mirror"], "M4")
        alert.send_alert.assert_called_once()

        # 同版本再次 auto 检查不应重复发送告警
        svc.check_for_update(channel="server", trigger="auto", session=sess)
        self.assertEqual(alert.send_alert.call_count, 1)

    def test_download_checksum_fallback_cache_reuse_and_cancel(self) -> None:
        good_bytes = b"MZ" + b"windows-exe-payload-" * 500
        good_sha = hashlib.sha256(good_bytes).hexdigest().lower()
        bad_bytes = b"MZ" + b"corrupted-" * 100
        manifest = {
            "schemaVersion": 1,
            "target": "windows_desktop",
            "version": "1.2.0",
            "artifactFile": "CloudCheck-win-v1.2.0-win64.exe",
            "sha256": good_sha,
            "bytes": len(good_bytes),
            "mirrors": [
                {"id": "bad-magic", "name": "BadMagic", "url": "https://m1.example.test/a.exe"},
                {"id": "bad-sha", "name": "BadSha", "url": "https://m2.example.test/a.exe"},
                {"id": "good", "name": "GoodMirror", "url": "https://m3.example.test/a.exe"},
            ],
        }
        sess = MagicMock()
        sess.get.side_effect = [
            _FakeStreamResponse(b"not-pe-header", url="https://m1.example.test/a.exe"),
            _FakeStreamResponse(bad_bytes, url="https://m2.example.test/a.exe"),
            _FakeStreamResponse(good_bytes, url="https://m3.example.test/a.exe"),
        ]
        svc = OtaUpdateService(self.cfg, self.db, runtime_mode="windows_exe")
        path1, mirror1, reused1 = svc.download_verified_artifact(manifest, session=sess)
        self.assertEqual(mirror1, "GoodMirror")
        self.assertFalse(reused1)
        self.assertEqual(path1.read_bytes(), good_bytes)
        self.assertFalse((svc.cache_dir / f"{manifest['artifactFile']}.part").exists())

        # 二次下载直接命中本地缓存（零网络请求）
        sess2 = MagicMock()
        path2, _, reused2 = svc.download_verified_artifact(manifest, session=sess2)
        self.assertTrue(reused2)
        self.assertEqual(path2, path1)
        sess2.get.assert_not_called()

        # 取消事件立即中止且清理 .part
        path1.unlink()
        ev = threading.Event()
        ev.set()
        with self.assertRaises(InterruptedError):
            svc.download_verified_artifact(manifest, cancel_event=ev, session=sess2)
        self.assertFalse((svc.cache_dir / f"{manifest['artifactFile']}.part").exists())

    def test_tarslip_and_forbidden_paths_rejected(self) -> None:
        cases = [
            ({"../escape.py": b"x"}, None),
            ({"/etc/passwd": b"x"}, None),
            ({".env.server": b"SECRET=1"}, None),
            ({"data/lynkco_server.db": b"bad"}, None),
            ({"server/tests/test_evil.py": b"bad"}, None),
            ({"server/main.py": b"ok"}, [("server/link", "/etc/passwd")]),
        ]
        for idx, (files, syms) in enumerate(cases):
            tar_path = self.tmp / f"evil_{idx}.tar.gz"
            _make_tarball(tar_path, files, symlinks=syms)
            stage = self.tmp / f"stage_{idx}"
            with self.assertRaises(ValueError, msg=f"case {idx} should fail"):
                safe_extract_server_bundle(tar_path, stage)

    def test_apply_server_update_hot_backup_swap_and_rollback(self) -> None:
        install_root = self.tmp / "srv_install"
        self._seed_install_root(install_root, marker="v1.1.1")
        with self.db.transaction() as conn:
            self.db.set_setting("announcement", "keep-me", conn=conn)

        tar_path = self.tmp / "server-v1.2.0.tar.gz"
        sha, sz = _make_tarball(
            tar_path,
            {
                "src/__init__.py": b"# v1.2.0\n",
                "src/lynkco/common.py": b"VAL = 'v1.2.0'\n",
                "server/main.py": b"VER = 'v1.2.0'\n",
                "requirements-server.txt": b"fastapi==0.168.1\n",
                "scripts/server/ota_upgrade.py": b"# v1.2.0 cli\n",
            },
        )
        manifest = {
            "schemaVersion": 1,
            "target": "server",
            "version": "1.2.0",
            "artifactFile": tar_path.name,
            "sha256": sha,
            "bytes": sz,
            "mirrors": [{"id": "m1", "name": "M1", "url": "https://m1.example.test/pkg.tar.gz"}],
        }
        sess = MagicMock()
        sess.get.return_value = _FakeStreamResponse(tar_path.read_bytes(), url="https://m1.example.test/pkg.tar.gz")

        restart_called = threading.Event()
        svc = OtaUpdateService(
            self.cfg,
            self.db,
            install_root=install_root,
            runtime_mode="linux_systemd",
            current_version="1.1.1",
            on_request_restart=restart_called.set,
        )
        res = svc.apply_server_update(manifest, auto_restart=False, session=sess)
        self.assertTrue(res["ok"])
        self.assertIn("v1.2.0", (install_root / "server" / "main.py").read_text(encoding="utf-8"))
        # 校验 SQLite 热备完整可读
        bak_db = Path(res["backup_db_path"])
        self.assertTrue(bak_db.is_file())
        with sqlite3.connect(str(bak_db)) as conn:
            val = conn.execute("SELECT value FROM system_settings WHERE key='announcement'").fetchone()[0]
        conn.close()
        self.assertEqual(val, "keep-me")

        # 校验代码回滚
        rollback_code_backup(install_root, Path(res["backup_code_path"]))
        self.assertIn("v1.1.1", (install_root / "server" / "main.py").read_text(encoding="utf-8"))

        # 校验语法错误包被 compileall 预检拦截且不破坏现有代码
        bad_tar = self.tmp / "server-v1.3.0-bad.tar.gz"
        bsha, bsz = _make_tarball(
            bad_tar,
            {
                "server/main.py": b"def broken(:\n",
            },
        )
        bad_manifest = {
            "schemaVersion": 1,
            "target": "server",
            "version": "1.3.0",
            "artifactFile": bad_tar.name,
            "sha256": bsha,
            "bytes": bsz,
            "mirrors": [{"id": "m1", "name": "M1", "url": "https://m1.example.test/bad.tar.gz"}],
        }
        sess.get.return_value = _FakeStreamResponse(bad_tar.read_bytes(), url="https://m1.example.test/bad.tar.gz")
        with self.assertRaises(RuntimeError):
            svc.apply_server_update(bad_manifest, auto_restart=False, session=sess)
        self.assertIn("v1.1.1", (install_root / "server" / "main.py").read_text(encoding="utf-8"))

    def test_windows_updater_helper_generation_and_spawn(self) -> None:
        cur_exe = self.tmp / "CloudCheck dir" / "CloudCheck.exe"
        cur_exe.parent.mkdir(parents=True, exist_ok=True)
        cur_exe.write_bytes(b"MZold-exe")
        new_bytes = b"MZnew-exe-bytes-123456"
        new_sha = hashlib.sha256(new_bytes).hexdigest().lower()

        script = build_windows_updater_script(
            pid=4321,
            staged_exe=self.tmp / "staged.exe",
            current_exe=cur_exe,
            backup_dir=self.tmp / "bak",
            expected_sha256=new_sha,
            launch_args=["--silent", "--data-dir", r"D:\My CloudCheck\data"],
        )
        self.assertIn("$OldPid = 4321", script)
        self.assertIn(new_sha, script)
        self.assertIn("Copy-Item", script)
        self.assertIn("Start-Process", script)
        b64_line = [ln for ln in script.splitlines() if ln.startswith("$ArgsB64 = ")][0]
        b64_val = b64_line.split("'", 2)[1]
        decoded_args = json.loads(base64.b64decode(b64_val).decode("utf-8"))
        self.assertEqual(decoded_args, ["--silent", "--data-dir", r"D:\My CloudCheck\data"])

        spawn_mock = MagicMock()
        restarted = threading.Event()
        svc = OtaUpdateService(
            self.cfg,
            self.db,
            runtime_mode="windows_exe",
            current_version="1.1.1",
            executable_path=cur_exe,
            launch_args=["--silent"],
            on_request_restart=restarted.set,
            spawn_fn=spawn_mock,
        )
        manifest = {
            "schemaVersion": 1,
            "target": "windows_desktop",
            "version": "1.2.0",
            "artifactFile": "CloudCheck-win-v1.2.0-win64.exe",
            "sha256": new_sha,
            "bytes": len(new_bytes),
            "mirrors": [{"id": "cnb", "name": "CNB", "url": "https://cnb.example.test/app.exe"}],
        }
        sess = MagicMock()
        sess.get.return_value = _FakeStreamResponse(new_bytes, url="https://cnb.example.test/app.exe")
        res = svc.apply_windows_update(manifest, session=sess)
        self.assertTrue(res["ok"])
        spawn_mock.assert_called_once()
        helper_path = Path(res["helper_script"])
        self.assertTrue(helper_path.read_bytes().startswith(b"\xef\xbb\xbf"))
        self.assertTrue(restarted.wait(timeout=3.0))

    def test_scheduled_check_respects_24h_interval_and_setting(self) -> None:
        clock = _FakeClock(datetime(2026, 12, 24, 10, 0, tzinfo=SHANGHAI_TZ))
        svc = OtaUpdateService(
            self.cfg,
            self.db,
            clock=clock,
            runtime_mode="linux_systemd",
            manifest_mirrors_override={
                "server": [{"id": "m", "name": "M", "url": "https://m.example.test/m.json"}]
            },
        )
        svc.update_settings(auto_check_enabled=False)
        self.assertFalse(svc.maybe_run_scheduled_check())

        svc.update_settings(auto_check_enabled=True)
        sess = MagicMock()
        sess.get.return_value = _FakeStreamResponse(
            json.dumps(
                {
                    "schemaVersion": 1,
                    "target": "server",
                    "version": APP_VERSION,
                    "artifactFile": "pkg.tar.gz",
                    "sha256": "b" * 64,
                    "bytes": 100,
                    "mirrors": [{"id": "m", "name": "M", "url": "https://m.example.test/p.tar.gz"}],
                }
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            url="https://m.example.test/m.json",
        )
        svc._session_factory = lambda: sess
        self.assertTrue(svc.maybe_run_scheduled_check())
        # 立即再调用：24h 内跳过
        self.assertFalse(svc.maybe_run_scheduled_check())
        self.assertEqual(sess.get.call_count, 1)


class TestOtaAdminApi(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmpdir.name)
        self.cfg = _make_config(self.tmp)
        self.sess = MagicMock()
        self.app = create_app(
            self.cfg,
            session_factory=lambda: self.sess,
            start_scheduler=False,
        )
        self.app.state.ota_svc.runtime_mode = "docker"
        self.app.state.ota_svc._manifest_mirrors_override = {
            "server": [{"id": "m1", "name": "CNB Mock", "url": "https://m1.example.test/manifest.json"}]
        }
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def _admin_login(self) -> dict[str, str]:
        self.client.get("/admin")
        csrf = self.client.cookies.get("lky_csrf") or ""
        headers = {"X-CSRF-Token": csrf, "Origin": "http://testserver"}
        resp = self.client.post(
            "/api/admin/login",
            json={"token": self.cfg.admin_token},
            headers=headers,
        )
        self.assertEqual(resp.status_code, 200, resp.text)
        return headers

    def test_health_and_admin_ota_routes_end_to_end(self) -> None:
        health = self.client.get("/api/health")
        self.assertEqual(health.status_code, 200)
        hdata = health.json()
        self.assertEqual(hdata["version"], APP_VERSION)
        self.assertEqual(hdata["runtime_mode"], "docker")

        # 未登录访问受保护路由 -> 401
        self.assertEqual(self.client.get("/api/admin/ota/status").status_code, 401)

        headers = self._admin_login()

        # Overview 包含 version / runtime_mode / ota
        ov = self.client.get("/api/admin/overview")
        self.assertEqual(ov.status_code, 200)
        ov_data = ov.json()
        self.assertEqual(ov_data["version"], APP_VERSION)
        self.assertEqual(ov_data["ota"]["runtime_mode"], "docker")

        # CSRF 缺失 -> 403
        bad = self.client.put(
            "/api/admin/ota/settings",
            json={"auto_check_enabled": False},
            headers={"Origin": "http://testserver"},
        )
        self.assertEqual(bad.status_code, 403)

        # 更新偏好
        put_res = self.client.put(
            "/api/admin/ota/settings",
            json={"auto_check_enabled": False, "notify_admin_on_update": True},
            headers=headers,
        )
        self.assertEqual(put_res.status_code, 200)
        self.assertFalse(put_res.json()["settings"]["auto_check_enabled"])

        # 检查更新
        self.sess.get.return_value = _FakeStreamResponse(
            json.dumps(
                {
                    "schemaVersion": 1,
                    "target": "server",
                    "version": "1.9.0",
                    "tag": "server-v1.9.0",
                    "releaseNotes": "新版本测试",
                    "artifactFile": "cloudcheck-server-server-v1.9.0.tar.gz",
                    "sha256": "c" * 64,
                    "bytes": 2048,
                    "mirrors": [{"id": "cnb", "name": "CNB", "url": "https://cnb.example.test/p.tar.gz"}],
                }
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            url="https://m1.example.test/manifest.json",
        )
        chk = self.client.post("/api/admin/ota/check", json={"channel": "auto"}, headers=headers)
        self.assertEqual(chk.status_code, 200, chk.text)
        self.assertTrue(chk.json()["update_available"])
        self.assertEqual(chk.json()["latest_version"], "1.9.0")

        # Docker 只读容器阻止原地 apply -> 403
        denied = self.client.post(
            "/api/admin/ota/apply",
            json={"auto_restart": True, "expected_version": "1.9.0"},
            headers=headers,
        )
        self.assertEqual(denied.status_code, 403)

        # cancel 幂等返回 200
        canc = self.client.post("/api/admin/ota/cancel", headers=headers)
        self.assertEqual(canc.status_code, 200)

    def test_docker_overlay_api_apply_allowed_when_enabled(self) -> None:
        headers = self._admin_login()
        tar_path = self.tmp / "docker-api-v1.9.1.tar.gz"
        sha, sz = _make_tarball(
            tar_path,
            {
                "src/__init__.py": b"",
                "src/lynkco/common.py": b"VAL = '1.9.1'\n",
                "server/main.py": b"VER = '1.9.1'\n",
                "server/version.py": b'APP_VERSION = "1.9.1"\n',
                "requirements-server.txt": b"fastapi==0.168.1\n",
            },
        )
        baked_dir = self.tmp / "baked_app"
        baked_dir.mkdir(parents=True, exist_ok=True)
        (baked_dir / "requirements-server.txt").write_text("fastapi==0.168.1\n", encoding="utf-8")

        self.app.state.ota_svc._import_checker = lambda _stage, _ver: None
        self.app.state.ota_svc.set_restart_callback(lambda: None)
        self.sess.get.side_effect = [
            _FakeStreamResponse(
                json.dumps(
                    {
                        "schemaVersion": 1,
                        "target": "server",
                        "version": "1.9.1",
                        "tag": "server-v1.9.1",
                        "releaseNotes": "Docker 热更新测试",
                        "artifactFile": tar_path.name,
                        "sha256": sha,
                        "bytes": sz,
                        "mirrors": [{"id": "cnb", "name": "CNB", "url": "https://cnb.example.test/p.tar.gz"}],
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                url="https://m1.example.test/manifest.json",
            ),
            _FakeStreamResponse(tar_path.read_bytes(), url="https://cnb.example.test/p.tar.gz"),
        ]

        with patch.dict(
            os.environ,
            {
                "CLOUDCHECK_DOCKER_OTA_OVERLAY": "1",
                "CLOUDCHECK_BAKED_APP_DIR": str(baked_dir),
            },
        ):
            chk = self.client.post("/api/admin/ota/check", json={"channel": "auto"}, headers=headers)
            self.assertEqual(chk.status_code, 200, chk.text)
            self.assertTrue(chk.json()["can_self_apply"])
            self.assertTrue(chk.json()["update_available"])

            apply_res = self.client.post(
                "/api/admin/ota/apply",
                json={"auto_restart": True, "expected_version": "1.9.1"},
                headers=headers,
            )
            self.assertEqual(apply_res.status_code, 200, apply_res.text)
            worker = self.app.state.ota_svc._active_thread
            if worker is not None:
                worker.join(timeout=5.0)
            st = self.client.get("/api/admin/ota/status").json()
            self.assertEqual(st["task"]["phase"], "restarting", st)
            self.assertTrue((self.cfg.data_dir / "ota_live" / "active.json").is_file())
            self.assertTrue((self.cfg.data_dir / "ota_live" / ".restart_requested").is_file())


class TestDockerBootAndOverlayOta(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmpdir.name)
        self.cfg = _make_config(self.tmp)
        self.db = Database(self.cfg.db_path)
        self.db.init_schema()

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def _seed_app_tree(self, root: Path, version: str, req_text: str = "fastapi==0.168.1\n") -> None:
        (root / "server").mkdir(parents=True, exist_ok=True)
        (root / "src" / "lynkco").mkdir(parents=True, exist_ok=True)
        (root / "server" / "main.py").write_text(f"VER = '{version}'\n", encoding="utf-8")
        (root / "server" / "version.py").write_text(f'APP_VERSION = "{version}"\n', encoding="utf-8")
        (root / "requirements-server.txt").write_text(req_text, encoding="utf-8")

    def test_docker_boot_resolve_retire_traversal_rollback_and_env(self) -> None:
        from scripts.server import docker_boot

        baked = self.tmp / "baked"
        data_dir = self.cfg.data_dir
        releases = data_dir / "ota_live" / "releases"
        active_file = data_dir / "ota_live" / "active.json"
        self._seed_app_tree(baked, "1.1.5")

        self.assertEqual(docker_boot.extract_app_version(baked), "1.1.5")
        target, rel, ver = docker_boot.resolve_boot_target(baked_dir=baked, data_dir=data_dir)
        self.assertEqual((target, rel, ver), (baked.resolve(), None, "1.1.5"))

        # 合法新覆写层 -> 选中 overlay
        self._seed_app_tree(releases / "v1.1.6_a", "1.1.6")
        self._seed_app_tree(releases / "v1.1.7_b", "1.1.7")
        active_file.write_text(
            json.dumps({"active_release": "v1.1.7_b", "previous_release": "v1.1.6_a"}),
            encoding="utf-8",
        )
        target, rel, ver = docker_boot.resolve_boot_target(baked_dir=baked, data_dir=data_dir)
        self.assertEqual((target, rel, ver), ((releases / "v1.1.7_b").resolve(), "v1.1.7_b", "1.1.7"))

        env = docker_boot.build_uvicorn_exec_env(
            target,
            baked_dir=baked,
            active_release=rel,
            base_env={"PYTHONPATH": "/existing/path"},
        )
        self.assertEqual(env["CLOUDCHECK_DOCKER_OTA_OVERLAY"], "1")
        self.assertEqual(env["CLOUDCHECK_ACTIVE_OVERLAY_RELEASE"], "v1.1.7_b")
        self.assertEqual(env["PYTHONDONTWRITEBYTECODE"], "1")
        self.assertTrue(env["PYTHONPATH"].startswith(str(target.resolve())))

        # 首次崩溃回滚 -> 退回 previous_release (1.1.6)
        self.assertTrue(docker_boot.rollback_active_overlay(baked_dir=baked, data_dir=data_dir))
        target, rel, ver = docker_boot.resolve_boot_target(baked_dir=baked, data_dir=data_dir)
        self.assertEqual((target, rel, ver), ((releases / "v1.1.6_a").resolve(), "v1.1.6_a", "1.1.6"))

        # 再次崩溃回滚 -> 删除 active.json 回落 baked (1.1.5)
        self.assertTrue(docker_boot.rollback_active_overlay(baked_dir=baked, data_dir=data_dir))
        self.assertFalse(active_file.exists())
        target, rel, ver = docker_boot.resolve_boot_target(baked_dir=baked, data_dir=data_dir)
        self.assertEqual((target, rel, ver), (baked.resolve(), None, "1.1.5"))
        # 已在 baked 上再调回滚 -> 返回 False
        self.assertFalse(docker_boot.rollback_active_overlay(baked_dir=baked, data_dir=data_dir))

        # 路径穿越防护 -> 清理 active.json 并回落 baked
        active_file.write_text(json.dumps({"active_release": "../baked"}), encoding="utf-8")
        target, rel, ver = docker_boot.resolve_boot_target(baked_dir=baked, data_dir=data_dir)
        self.assertEqual((target, rel, ver), (baked.resolve(), None, "1.1.5"))
        self.assertFalse(active_file.exists())

        # 镜像升级到 >= overlay 版本时自动退役旧 overlay
        self._seed_app_tree(baked, "1.2.0")
        active_file.write_text(json.dumps({"active_release": "v1.1.7_b"}), encoding="utf-8")
        target, rel, ver = docker_boot.resolve_boot_target(baked_dir=baked, data_dir=data_dir)
        self.assertEqual((target, rel, ver), (baked.resolve(), None, "1.2.0"))
        self.assertFalse(active_file.exists())

    def test_docker_entrypoint_sh_is_lf_posix_supervisor(self) -> None:
        script_path = Path(__file__).resolve().parents[2] / "scripts" / "server" / "docker_entrypoint.sh"
        raw = script_path.read_bytes()
        self.assertNotIn(b"\r", raw, "docker_entrypoint.sh must use LF line endings only")
        text = raw.decode("utf-8")
        self.assertTrue(text.startswith("#!/bin/sh\n"))
        for marker in ("RESTART_MARKER", "--rollback-on-crash", "MIN_STABLE_SEC", "STOP_REQUESTED", "trap handle_stop TERM INT"):
            self.assertIn(marker, text)
        self.assertNotIn("[[", text)

    def test_apply_docker_overlay_happy_path_pruning_and_guards(self) -> None:
        baked = self.tmp / "baked"
        self._seed_app_tree(baked, "1.1.5", req_text="fastapi==0.168.1\n")
        releases = self.cfg.data_dir / "ota_live" / "releases"
        active_file = self.cfg.data_dir / "ota_live" / "active.json"

        # 预置 4 个历史旧版本以验证裁剪
        for idx in range(4):
            old_dir = releases / f"v1.0.{idx}_old"
            self._seed_app_tree(old_dir, f"1.0.{idx}")
            ts = 1_700_000_000 + idx * 10
            os.utime(old_dir, (ts, ts))
        active_file.parent.mkdir(parents=True, exist_ok=True)
        active_file.write_text(
            json.dumps({"active_release": "v1.0.3_old", "previous_release": ""}),
            encoding="utf-8",
        )

        tar_ok = self.tmp / "server-v1.1.6.tar.gz"
        sha_ok, sz_ok = _make_tarball(
            tar_ok,
            {
                "src/__init__.py": b"",
                "src/lynkco/common.py": b"VAL = '1.1.6'\n",
                "server/main.py": b"VER = '1.1.6'\n",
                "server/version.py": b'APP_VERSION = "1.1.6"\n',
                "requirements-server.txt": b"fastapi==0.168.1\n",
            },
        )
        manifest_ok = {
            "schemaVersion": 1,
            "target": "server",
            "version": "1.1.6",
            "artifactFile": tar_ok.name,
            "sha256": sha_ok,
            "bytes": sz_ok,
            "mirrors": [{"id": "cnb", "name": "CNB", "url": "https://cnb.example.test/ok.tar.gz"}],
        }

        restarted = threading.Event()
        svc = OtaUpdateService(
            self.cfg,
            self.db,
            install_root=baked,
            runtime_mode="docker",
            current_version="1.1.5",
            on_request_restart=restarted.set,
            import_checker=lambda _stage, _ver: None,
        )
        sess = MagicMock()
        sess.get.return_value = _FakeStreamResponse(tar_ok.read_bytes(), url="https://cnb.example.test/ok.tar.gz")

        with patch.dict(
            os.environ,
            {
                "CLOUDCHECK_DOCKER_OTA_OVERLAY": "1",
                "CLOUDCHECK_BAKED_APP_DIR": str(baked),
            },
        ):
            caps = svc.get_capabilities()
            self.assertTrue(caps["can_self_apply"])
            self.assertTrue(caps["can_predownload"])

            res = svc.apply_docker_overlay_update(manifest_ok, auto_restart=True, session=sess)
            self.assertTrue(res["ok"])
            self.assertEqual(res["mode"], "docker_overlay")
            self.assertTrue(Path(res["backup_db_path"]).is_file())
            self.assertTrue((self.cfg.data_dir / "ota_live" / ".restart_requested").is_file())
            self.assertTrue(restarted.wait(timeout=3.0))

            active_data = json.loads(active_file.read_text(encoding="utf-8"))
            self.assertEqual(active_data["active_release"], res["release_id"])
            self.assertEqual(active_data["previous_release"], "v1.0.3_old")
            self.assertEqual(active_data["version"], "1.1.6")
            remaining_dirs = {p.name for p in releases.iterdir() if p.is_dir()}
            self.assertIn(res["release_id"], remaining_dirs)
            self.assertIn("v1.0.3_old", remaining_dirs)
            self.assertLessEqual(len(remaining_dirs), 4)

            # 依赖不兼容 -> 拦截且不修改 active.json
            tar_dep = self.tmp / "server-v1.1.7-dep.tar.gz"
            sha_dep, sz_dep = _make_tarball(
                tar_dep,
                {
                    "server/main.py": b"VER = '1.1.7'\n",
                    "server/version.py": b'APP_VERSION = "1.1.7"\n',
                    "requirements-server.txt": b"nonexistent-cloudcheck-pkg-xyz==9.9.9\n",
                },
            )
            sess.get.return_value = _FakeStreamResponse(tar_dep.read_bytes(), url="https://cnb.example.test/dep.tar.gz")
            with self.assertRaisesRegex(RuntimeError, "依赖变更"):
                svc.apply_docker_overlay_update(
                    {
                        "schemaVersion": 1,
                        "target": "server",
                        "version": "1.1.7",
                        "artifactFile": tar_dep.name,
                        "sha256": sha_dep,
                        "bytes": sz_dep,
                        "mirrors": [{"id": "cnb", "name": "CNB", "url": "https://cnb.example.test/dep.tar.gz"}],
                    },
                    auto_restart=False,
                    session=sess,
                )
            self.assertEqual(
                json.loads(active_file.read_text(encoding="utf-8"))["active_release"],
                res["release_id"],
            )

            # AST 语法错误 -> 拦截且不修改 active.json
            tar_syn = self.tmp / "server-v1.1.8-syn.tar.gz"
            sha_syn, sz_syn = _make_tarball(
                tar_syn,
                {
                    "server/main.py": b"def broken(:\n",
                    "server/version.py": b'APP_VERSION = "1.1.8"\n',
                    "requirements-server.txt": b"fastapi==0.168.1\n",
                },
            )
            sess.get.return_value = _FakeStreamResponse(tar_syn.read_bytes(), url="https://cnb.example.test/syn.tar.gz")
            with self.assertRaisesRegex(RuntimeError, "语法预检失败"):
                svc.apply_docker_overlay_update(
                    {
                        "schemaVersion": 1,
                        "target": "server",
                        "version": "1.1.8",
                        "artifactFile": tar_syn.name,
                        "sha256": sha_syn,
                        "bytes": sz_syn,
                        "mirrors": [{"id": "cnb", "name": "CNB", "url": "https://cnb.example.test/syn.tar.gz"}],
                    },
                    auto_restart=False,
                    session=sess,
                )
            self.assertEqual(
                json.loads(active_file.read_text(encoding="utf-8"))["active_release"],
                res["release_id"],
            )


if __name__ == "__main__":
    unittest.main()
