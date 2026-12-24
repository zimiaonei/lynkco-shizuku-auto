import hashlib
import io
import json
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "scripts" / "android"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))


class _FakeHttpResponse:
    def __init__(self, status: int, body: bytes = b"", headers: dict | None = None, url: str = "https://example.test"):
        self.status = status
        self._body = body
        self.headers = headers or {}
        self._url = url

    def read(self, n: int = -1) -> bytes:
        return self._body if n < 0 else self._body[:n]

    def geturl(self) -> str:
        return self._url

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class TestAndroidOtaScripts(unittest.TestCase):
    def test_generate_ota_manifest_computes_sha256_and_orders_mirrors(self):
        import generate_ota_manifest as gen

        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "lynkco-shizuku-auto-v1.1.0-arm64.apk"
            payload = b"PK\x03\x04synthetic-release-apk-bytes-123456"
            apk.write_bytes(payload)
            expected_sha = hashlib.sha256(payload).hexdigest()
            cert_sha = "9770133efb966225605ee1e4f6f17b8c6a1ca9cfac6b2a2f0bf444d71cc17da1"

            manifest = gen.build_manifest(
                apk_path=apk,
                version_code=6,
                version_name="1.1.0",
                min_sdk=29,
                release_notes="双模式 + 在线 OTA",
                github_url="https://github.com/zimiaonei/lynkco-shizuku-auto/releases/download/v1.1.0/lynkco-shizuku-auto-v1.1.0-arm64.apk",
                cnb_url="https://cnb.cool/zimiaonei/lynkco-shizuku-auto/-/releases/download/v1.1.0/lynkco-shizuku-auto-v1.1.0-arm64.apk",
                cert_sha256=cert_sha,
                published_at_iso="2026-12-16T14:30:00Z",
            )

            self.assertEqual(manifest["schemaVersion"], 1)
            self.assertEqual(manifest["versionCode"], 6)
            self.assertEqual(manifest["versionName"], "1.1.0")
            self.assertEqual(manifest["minSdk"], 29)
            self.assertEqual(manifest["apkFile"], apk.name)
            self.assertEqual(manifest["sha256"], expected_sha)
            self.assertEqual(manifest["bytes"], len(payload))
            self.assertEqual(manifest["certSha256"], cert_sha)
            self.assertEqual([m["id"] for m in manifest["mirrors"]], ["cnb-release", "github-release"])

            # Without CNB mirror, GitHub Release alone is still valid
            manifest_gh_only = gen.build_manifest(
                apk_path=apk,
                version_code=6,
                version_name="1.1.0",
                min_sdk=29,
                release_notes="",
                github_url="https://github.com/zimiaonei/lynkco-shizuku-auto/releases/download/v1.1.0/lynkco-shizuku-auto-v1.1.0-arm64.apk",
                cnb_url="",
                cert_sha256=cert_sha,
                published_at_iso="2026-12-16T14:30:00Z",
            )
            self.assertEqual([m["id"] for m in manifest_gh_only["mirrors"]], ["github-release"])

    def test_publish_cnb_release_creates_uploads_confirms_and_probes_anonymously(self):
        import publish_cnb_release as pub

        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "lynkco-shizuku-auto-v1.1.0-arm64.apk"
            apk.write_bytes(b"PK\x03\x04release-apk-data")

            calls: list[tuple[str, str, dict]] = []

            def fake_urlopen(req, timeout=30):
                method = req.get_method()
                url = req.full_url
                hdrs = {k.lower(): v for k, v in req.header_items()}
                calls.append((method, url, hdrs))

                if method == "GET" and url.endswith("/-/releases/tags/v1.1.0"):
                    raise urllib.error.HTTPError(url, 404, "Not Found", {}, io.BytesIO(b"{}"))
                if method == "POST" and url.endswith("/-/releases"):
                    return _FakeHttpResponse(201, json.dumps({"id": "rel_123"}).encode("utf-8"))
                if method == "POST" and url.endswith("/-/releases/rel_123/asset-upload-url"):
                    return _FakeHttpResponse(
                        200,
                        json.dumps(
                            {
                                "upload_url": "https://cos.example.test/presigned-put",
                                "verify_url": "https://api.cnb.cool/zimiaonei/lynkco-shizuku-auto/-/releases/rel_123/asset-upload-confirmation/tok1/path1",
                            }
                        ).encode("utf-8"),
                    )
                if method == "PUT" and url == "https://cos.example.test/presigned-put":
                    # Pre-signed COS upload must NOT send CNB Bearer Authorization header
                    self.assertNotIn("authorization", hdrs)
                    return _FakeHttpResponse(200, b"")
                if method == "POST" and "/asset-upload-confirmation/" in url:
                    self.assertIn("authorization", hdrs)
                    return _FakeHttpResponse(200, b"{}")
                if method == "GET" and "/-/releases/download/v1.1.0/" in url:
                    self.assertNotIn("authorization", hdrs)
                    self.assertEqual(hdrs.get("range"), "bytes=0-31")
                    return _FakeHttpResponse(
                        206,
                        b"PK\x03\x04\x14\x00\x00\x00\x08\x00synthetic-apk-hdr",
                        headers={"Content-Type": "application/vnd.android.package-archive"},
                    )
                raise AssertionError(f"Unexpected request: {method} {url}")

            with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
                url = pub.publish_cnb_release_asset(
                    repo_slug="zimiaonei/lynkco-shizuku-auto",
                    token="SYNTHETIC_CNB_TOKEN",
                    tag="v1.1.0",
                    commitish="master",
                    title="v1.1.0",
                    body="Release notes",
                    apk_path=apk,
                    prerelease=False,
                )

            self.assertEqual(
                url,
                "https://cnb.cool/zimiaonei/lynkco-shizuku-auto/-/releases/download/v1.1.0/lynkco-shizuku-auto-v1.1.0-arm64.apk",
            )
            self.assertEqual([c[0] for c in calls], ["GET", "POST", "POST", "PUT", "POST", "GET"])

    def test_publish_cnb_release_rejects_html_anonymous_probe_and_403_token(self):
        import publish_cnb_release as pub

        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "app.apk"
            apk.write_bytes(b"PK\x03\x04abc")

            def fake_403(req, timeout=30):
                raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", {}, io.BytesIO(b"missing repo-release:rw"))

            with mock.patch("urllib.request.urlopen", side_effect=fake_403):
                with self.assertRaises(pub.CnbPermissionError):
                    pub.publish_cnb_release_asset(
                        repo_slug="zimiaonei/lynkco-shizuku-auto",
                        token="SYNTHETIC_TOKEN",
                        tag="v1.1.0",
                        commitish="master",
                        title="v1.1.0",
                        body="",
                        apk_path=apk,
                    )

            def fake_html_probe(req, timeout=30):
                return _FakeHttpResponse(200, b"<html>login</html>", headers={"Content-Type": "application/octet-stream"})

            with mock.patch("urllib.request.urlopen", side_effect=fake_html_probe):
                self.assertFalse(pub.probe_anonymous_download("https://cnb.cool/org/repo/-/releases/download/v1/a.apk"))

    def test_package_server_bundle_and_generate_manifests(self):
        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))
        from scripts.ota import generate_ota_manifest as gen
        from scripts.ota import package_server_bundle as pkg
        import tarfile

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            # Verify whitelist & exclusion rules on a synthetic repo
            fake_repo = tmp_path / "repo"
            (fake_repo / "src" / "lynkco").mkdir(parents=True)
            (fake_repo / "server" / "tests").mkdir(parents=True)
            (fake_repo / "scripts" / "server").mkdir(parents=True)
            (fake_repo / "src" / "__init__.py").write_text("", encoding="utf-8")
            (fake_repo / "src" / "lynkco" / "common.py").write_text("X = 1\n", encoding="utf-8")
            (fake_repo / "server" / "main.py").write_text("APP = 1\n", encoding="utf-8")
            (fake_repo / "server" / "tests" / "test_x.py").write_text("# skip\n", encoding="utf-8")
            (fake_repo / "server" / ".env.server").write_text("SECRET=skip\n", encoding="utf-8")
            (fake_repo / "server" / "update-manifest.json").write_text("{}", encoding="utf-8")
            (fake_repo / "requirements-server.txt").write_text("fastapi==0.168.1\n", encoding="utf-8")
            (fake_repo / "scripts" / "server" / "ota_upgrade.py").write_text("# cli\n", encoding="utf-8")

            bundle_path, sha, sz = pkg.build_server_bundle(
                fake_repo, tag="server-v1.2.0", output_dir=tmp_path / "dist"
            )
            self.assertTrue(bundle_path.is_file())
            self.assertGreater(sz, 0)
            self.assertTrue((tmp_path / "dist" / "SHA256SUMS.txt").is_file())
            with tarfile.open(bundle_path, "r:gz") as tf:
                names = set(tf.getnames())
            self.assertIn("server/main.py", names)
            self.assertIn("src/lynkco/common.py", names)
            self.assertIn("requirements-server.txt", names)
            self.assertNotIn("server/tests/test_x.py", names)
            self.assertNotIn("server/.env.server", names)
            self.assertNotIn("server/update-manifest.json", names)

            req_sha = gen.compute_sha256(fake_repo / "requirements-server.txt")
            srv_manifest = gen.build_manifest(
                target="server",
                version="server-v1.2.0",
                tag="server-v1.2.0",
                artifact_file=bundle_path.name,
                sha256=sha,
                size_bytes=sz,
                github_url="https://github.com/zimiaonei/lynkco-shizuku-auto/releases/download/server-v1.2.0/pkg.tar.gz",
                cnb_url="https://cnb.cool/zimiaonei/lynkco-shizuku-auto/-/releases/download/server-v1.2.0/pkg.tar.gz",
                requirements_sha256=req_sha,
            )
            self.assertEqual(srv_manifest["version"], "1.2.0")
            self.assertEqual(srv_manifest["requirementsSha256"], req_sha)
            self.assertEqual([m["id"] for m in srv_manifest["mirrors"]], ["cnb-release", "github-release"])

            win_manifest = gen.build_manifest(
                target="windows_desktop",
                version="win-v1.2.0",
                tag="win-v1.2.0",
                artifact_file="CloudCheck-win-v1.2.0-win64.exe",
                sha256="d" * 64,
                size_bytes=1024,
                github_url="https://github.com/zimiaonei/lynkco-shizuku-auto/releases/download/win-v1.2.0/app.exe",
            )
            self.assertEqual(win_manifest["exeFile"], "CloudCheck-win-v1.2.0-win64.exe")
            self.assertEqual(win_manifest["minOs"], "Windows 10 x64")

    def test_generic_publish_cnb_release_magic_inference(self):
        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))
        from scripts.ota import publish_cnb_release as pub

        self.assertEqual(pub.infer_expected_magic(Path("CloudCheck.exe")), b"MZ")
        self.assertEqual(pub.infer_expected_magic(Path("server.tar.gz")), b"\x1f\x8b")
        self.assertEqual(pub.infer_expected_magic(Path("app.apk")), b"PK\x03\x04")
        with mock.patch(
            "urllib.request.urlopen",
            return_value=_FakeHttpResponse(206, b"MZ\x90\x00exe-bytes"),
        ):
            self.assertTrue(
                pub.probe_anonymous_download(
                    "https://cnb.cool/org/repo/-/releases/download/win-v1/app.exe",
                    expected_magic=b"MZ",
                )
            )
        with mock.patch(
            "urllib.request.urlopen",
            return_value=_FakeHttpResponse(206, b"\x1f\x8b\x08\x00gzip-bytes"),
        ):
            self.assertTrue(
                pub.probe_anonymous_download(
                    "https://cnb.cool/org/repo/-/releases/download/server-v1/s.tar.gz",
                    expected_magic=b"\x1f\x8b",
                )
            )
        with mock.patch(
            "urllib.request.urlopen",
            return_value=_FakeHttpResponse(206, b"PK\x03\x04wrong-magic"),
        ):
            self.assertFalse(
                pub.probe_anonymous_download(
                    "https://cnb.cool/org/repo/-/releases/download/win-v1/app.exe",
                    expected_magic=b"MZ",
                )
            )

    def test_server_ota_upgrade_cli_check_apply_and_auto_rollback(self):
        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))
        try:
            import fastapi  # noqa: F401
        except ImportError:
            self.skipTest("服务端依赖（fastapi/cryptography）在纯根 .venv 中未安装，已在 server/tests 覆盖")
        from scripts.server import ota_upgrade as cli
        from server.config import load_server_config
        from server.db import Database
        from server.services.ota_service import OtaUpdateService

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            install = root / "install"
            (install / "src" / "lynkco").mkdir(parents=True)
            (install / "server").mkdir(parents=True)
            (install / "server" / "main.py").write_text("VER = '1.1.1'\n", encoding="utf-8")
            cfg = load_server_config(
                {
                    "RUN_MODE": "self_hosted",
                    "SERVER_MASTER_KEY": (b"\x22" * 32).hex(),
                    "SERVER_ADMIN_TOKEN": "cli-test-token-entropy-123456",
                    "SERVER_DATA_DIR": str(root / "data"),
                }
            )
            db = Database(cfg.db_path)
            db.init_schema()
            svc = OtaUpdateService(cfg, db, install_root=install, runtime_mode="linux_systemd", current_version="1.1.1")
            fake_manifest = {
                "schemaVersion": 1,
                "target": "server",
                "version": "1.2.0",
                "releaseNotes": "升级测试",
                "artifactFile": "pkg.tar.gz",
                "sha256": "a" * 64,
                "bytes": 100,
                "mirrors": [{"id": "cnb", "name": "CNB", "url": "https://cnb.example.test/p.tar.gz"}],
            }
            with mock.patch.object(
                svc,
                "check_for_update",
                return_value={
                    "current_version": "1.1.1",
                    "latest_version": "1.2.0",
                    "update_available": True,
                    "source_mirror": "CNB",
                    "manifest": fake_manifest,
                },
            ):
                rc_chk = cli.run_cli(["--install-dir", str(install), "--check"], service=svc)
                self.assertEqual(rc_chk, 0)

                bak_dir = cfg.data_dir / "ota_backups" / "code_pre_1.2.0"
                (bak_dir / "server").mkdir(parents=True)
                (bak_dir / "server" / "main.py").write_text("VER = '1.1.1'\n", encoding="utf-8")

                def fake_apply(manifest, auto_restart=False):
                    (install / "server" / "main.py").write_text("VER = '1.2.0'\n", encoding="utf-8")
                    return {
                        "target_version": "1.2.0",
                        "backup_db_path": str(cfg.db_path),
                        "backup_code_path": str(bak_dir),
                        "mirror_name": "CNB",
                    }

                restarts = []
                with mock.patch.object(svc, "apply_server_update", side_effect=fake_apply):
                    rc_fail = cli.run_cli(
                        ["--install-dir", str(install), "--apply", "--restart-service", "cloudcheck"],
                        service=svc,
                        restart_fn=restarts.append,
                        health_fn=lambda _url: False,
                    )
                self.assertEqual(rc_fail, 2)
                self.assertEqual(restarts, ["cloudcheck", "cloudcheck"])
                self.assertIn("1.1.1", (install / "server" / "main.py").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
