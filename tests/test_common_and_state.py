# -*- coding: utf-8 -*-
"""
离线单元测试（一）：
覆盖配置加载与优先级、凭据防回退状态机与原子替换、全链路日志/结构体脱敏、
安全加固项（isUsingVpn/isSetProxy 默认 false 及可覆盖）、阿里云网关 HMAC-SHA256 签名构造。
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from loguru import logger

from src.lynkco import common, login


class TestConfigAndSecrets(unittest.TestCase):
    def setUp(self) -> None:
        common.clear_registered_secrets()

    def tearDown(self) -> None:
        common.clear_registered_secrets()

    def test_dotenv_loading_and_secret_priority(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            env_file = tmp_path / ".env"
            state_file = tmp_path / "state.json"
            env_file.write_text(
                'LYNKCO_APP_SECRETS={"nativeAppKey":"bundled_key","nativeAppSecret":"bundled_secret_val","nativeAppCode":"bundled_code_val"}\n'
                "LYNKCO_NATIVE_APP_KEY=override_key\n",
                encoding="utf-8",
            )
            with mock.patch.dict(
                os.environ,
                {"LYNKCO_STATE_FILE": str(state_file)},
                clear=True,
            ):
                common.load_project_env(env_file, override=False)
                # 独立环境变量优先于 LYNKCO_APP_SECRETS
                self.assertEqual(common.get_secret("NATIVE_APP_KEY"), "override_key")
                self.assertEqual(common.get_secret("NATIVE_APP_SECRET"), "bundled_secret_val")
                self.assertEqual(common.get_secret("NATIVE_APP_CODE"), "bundled_code_val")
                with self.assertRaises(RuntimeError):
                    common.get_secret("LOGIN_APP_CODE")

    def test_ios_security_info_defaults_and_env_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "state.json"
            with mock.patch.dict(
                os.environ, {"LYNKCO_STATE_FILE": str(state_file)}, clear=True
            ):
                info = json.loads(common.build_ios_security_info(device_id="dev-abc"))
                self.assertEqual(info["isUsingVpn"], "false")
                self.assertEqual(info["isSetProxy"], "false")
                self.assertEqual(info["geelyDeviceId"], "dev-abc")

            with mock.patch.dict(
                os.environ,
                {
                    "LYNKCO_STATE_FILE": str(state_file),
                    "LYNKCO_IS_USING_VPN": "true",
                    "LYNKCO_IS_SET_PROXY": "1",
                },
                clear=True,
            ):
                info_overridden = json.loads(common.build_ios_security_info(device_id="dev-abc"))
                self.assertEqual(info_overridden["isUsingVpn"], "true")
                self.assertEqual(info_overridden["isSetProxy"], "true")


class TestCredentialStateMachineAndAtomicWrite(unittest.TestCase):
    def setUp(self) -> None:
        common.clear_registered_secrets()

    def tearDown(self) -> None:
        common.clear_registered_secrets()

    def test_state_priority_anti_rollback_and_manual_env_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "state.json"

            # 1) 首次仅在 .env 中提供 RT1 + DEV1 -> 写入 state.json 并记录 env 指纹
            with mock.patch.dict(
                os.environ,
                {
                    "LYNKCO_STATE_FILE": str(state_file),
                    "LYNKCO_REFRESH_TOKEN": "bearerRT1-initial-111111",
                    "LYNKCO_DEVICE_ID": "dev-001",
                },
                clear=True,
            ):
                creds1 = common.resolve_credentials(state_path=state_file, persist=True)
                self.assertEqual(creds1["decision"], "env_override")
                self.assertEqual(creds1["refreshToken"], "bearerRT1-initial-111111")
                self.assertEqual(creds1["deviceId"], "dev-001")
                self.assertTrue(state_file.is_file())

                # 2) 模拟自动续期将 RT1 轮换为 RT2 并写入新 accessToken AT2
                common.save_user_state(
                    {
                        "token": "bearerAT2-refreshed-222222",
                        "refreshToken": "bearerRT2-rotated-222222",
                        "deviceId": "dev-001",
                        "tokenExpireAt": 9999999999000,
                    },
                    source="refresh",
                    snapshot_env_hash=False,
                    state_path=state_file,
                )

                # 3) 下次运行：.env 仍为旧 RT1（未改动），绝不可回退，应继续使用 state.json 的 RT2/AT2
                creds2 = common.resolve_credentials(state_path=state_file, persist=True)
                self.assertEqual(creds2["decision"], "state")
                self.assertFalse(creds2["envRefreshTokenUpdated"])
                self.assertEqual(creds2["refreshToken"], "bearerRT2-rotated-222222")
                self.assertEqual(creds2["stateToken"], "bearerAT2-refreshed-222222")

            # 4) 用户手动修改 .env 为新 RT3 + DEV3 -> 检测到指纹变化，覆盖 state.json 并清空旧 AT2
            with mock.patch.dict(
                os.environ,
                {
                    "LYNKCO_STATE_FILE": str(state_file),
                    "LYNKCO_REFRESH_TOKEN": "bearerRT3-manual-333333",
                    "LYNKCO_DEVICE_ID": "dev-003",
                },
                clear=True,
            ):
                creds3 = common.resolve_credentials(state_path=state_file, persist=True)
                self.assertEqual(creds3["decision"], "env_override")
                self.assertTrue(creds3["envRefreshTokenUpdated"])
                self.assertEqual(creds3["refreshToken"], "bearerRT3-manual-333333")
                self.assertEqual(creds3["deviceId"], "dev-003")
                self.assertEqual(creds3["stateToken"], "")
                self.assertIsNone(creds3["tokenExpireAt"])

                persisted = common.load_state(state_file)
                self.assertEqual(
                    persisted["meta"]["lastEnvRefreshTokenHash"],
                    common.sha256_hex("bearerRT3-manual-333333"),
                )

    def test_interactive_login_snapshots_env_hash_to_prevent_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "state.json"
            with mock.patch.dict(
                os.environ,
                {
                    "LYNKCO_STATE_FILE": str(state_file),
                    "LYNKCO_REFRESH_TOKEN": "bearerOLD-EXPIRED-ENV-RT",
                    "LYNKCO_DEVICE_ID": "old-dev",
                    "LYNKCO_NATIVE_APP_KEY": "k",
                    "LYNKCO_NATIVE_APP_SECRET": "secret_for_login_test",
                },
                clear=True,
            ):
                mock_resp = mock.MagicMock()
                mock_resp.raise_for_status.return_value = None
                mock_resp.json.return_value = {
                    "code": "success",
                    "data": {
                        "centerTokenDto": {
                            "token": "bearerFRESH-LOGIN-TOKEN",
                            "refreshToken": "bearerFRESH-LOGIN-RT",
                            "expireAt": 9999999999000,
                            "refreshExpireAt": 9999999999999,
                        }
                    },
                }
                mock_session = mock.MagicMock()
                mock_session.post.return_value = mock_resp

                login.login_with_geetest_and_sms(
                    "13800138000",
                    "123456",
                    device_id="login-dev-99",
                    session=mock_session,
                    state_path=state_file,
                )

                # 下次运行时 .env 仍是旧的 bearerOLD-EXPIRED-ENV-RT，不应覆盖刚交互登录的结果
                creds = common.resolve_credentials(state_path=state_file, persist=True)
                self.assertEqual(creds["refreshToken"], "bearerFRESH-LOGIN-RT")
                self.assertEqual(creds["stateToken"], "bearerFRESH-LOGIN-TOKEN")
                self.assertEqual(creds["deviceId"], "login-dev-99")

    def test_atomic_save_uses_os_replace_and_leaves_no_tmp_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            state_file = tmp_dir / "state.json"
            original_replace = os.replace
            replace_calls: list[tuple[Path, Path]] = []

            def spy_replace(src: Path | str, dst: Path | str) -> None:
                replace_calls.append((Path(src), Path(dst)))
                original_replace(src, dst)

            with mock.patch("src.lynkco.common.os.replace", side_effect=spy_replace):
                common.save_state(
                    {"user": {"refreshToken": "bearerATOMIC-RT-12345"}},
                    state_path=state_file,
                )

            self.assertEqual(len(replace_calls), 1)
            src_tmp, dst_target = replace_calls[0]
            self.assertEqual(src_tmp.parent, state_file.parent)
            self.assertEqual(dst_target, state_file)
            self.assertEqual(list(tmp_dir.glob("*.tmp")), [])
            self.assertEqual(
                common.load_state(state_file)["user"]["refreshToken"],
                "bearerATOMIC-RT-12345",
            )

    def test_corrupted_state_file_recovers_gracefully(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "state.json"
            state_file.write_text("{corrupted-json", encoding="utf-8")
            loaded = common.load_state(state_file)
            self.assertEqual(loaded["user"]["refreshToken"], "")
            self.assertEqual(loaded["schema_version"], common.STATE_SCHEMA_VERSION)


class TestRedactionAndLogging(unittest.TestCase):
    def tearDown(self) -> None:
        logger.remove()
        common._LOGGING_CONFIGURED = False
        common.clear_registered_secrets()

    def test_mask_sensitive_and_login_summary_redact_all_secrets(self) -> None:
        payload = {
            "token": "bearerAAA111222333",
            "refreshToken": "bearerBBB444555666",
            "userId": "987654321",
            "account_id": 123456789,
            "nativeAppSecret": "SUPER_SECRET_XYZ",
            "tokenExpireAt": 1790000000000,
            "nested": {
                "user_id": "u-999",
                "appSecret": "INNER_SECRET_999",
                "safeField": "ok",
            },
            "secrets": {
                "NATIVE_APP_SECRET": {"configured": False, "source": "missing"},
            },
        }
        masked = common.mask_sensitive(payload)
        self.assertEqual(masked["token"], "***")
        self.assertEqual(masked["refreshToken"], "***")
        self.assertEqual(masked["userId"], "***")
        self.assertEqual(masked["account_id"], "***")
        self.assertEqual(masked["nativeAppSecret"], "***")
        self.assertEqual(masked["tokenExpireAt"], 1790000000000)
        self.assertEqual(masked["nested"]["user_id"], "***")
        self.assertEqual(masked["nested"]["appSecret"], "***")
        self.assertEqual(masked["nested"]["safeField"], "ok")
        # 结构体状态对象保留不被整体覆盖，且经 redact_text 序列化后仍为合法 JSON
        self.assertEqual(masked["secrets"]["NATIVE_APP_SECRET"]["source"], "missing")
        reparsed = json.loads(common.redact_text(json.dumps(masked, ensure_ascii=False)))
        self.assertEqual(reparsed["secrets"]["NATIVE_APP_SECRET"]["source"], "missing")

        summary = login.format_safe_login_summary(
            {
                "token": "bearerTOK12345678",
                "refreshToken": "bearerREF12345678",
                "deviceId": "dev-1234",
            }
        )
        self.assertEqual(summary["token"], "***")
        self.assertEqual(summary["refreshToken"], "***")
        self.assertEqual(summary["deviceId"], "dev-1234")

    def test_loguru_file_sink_redacts_secrets_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_dir = Path(tmp) / "logs"
            with mock.patch.dict(
                os.environ,
                {"LYNKCO_NATIVE_APP_SECRET": "MyUltraSecretAppKey999"},
                clear=True,
            ):
                common.setup_logging(
                    level="DEBUG",
                    log_dir=log_dir,
                    enable_file=True,
                    force_reconfigure=True,
                )
                common.register_secret_value("bearerLIVE-REFRESH-99887766")
                logger.info(
                    "debug dump token=bearerLIVE-ACCESS-112233 refreshToken=bearerLIVE-REFRESH-99887766 "
                    "userId=88776655 accountId=55443322 secret=MyUltraSecretAppKey999"
                )
                logger.remove()
                common._LOGGING_CONFIGURED = False

            log_files = list(log_dir.glob("lynkco_*.log"))
            self.assertEqual(len(log_files), 1)
            content = log_files[0].read_text(encoding="utf-8")
            for forbidden in (
                "bearerLIVE-ACCESS-112233",
                "bearerLIVE-REFRESH-99887766",
                "88776655",
                "55443322",
                "MyUltraSecretAppKey999",
            ):
                self.assertNotIn(forbidden, content)
            self.assertIn("***", content)


class TestSignatureConstruction(unittest.TestCase):
    def test_build_ios_signature_exact_hmac_and_content_md5(self) -> None:
        method = "POST"
        path = "/up/api/v1/user/sign/upgrade"
        query = {"b": "2", "a": "1"}
        body = b"{}"
        nonce = "00000000-0000-4000-8000-000000000001"
        timestamp = "1700000000000"
        date_str = "Tue, 14 Nov 2023 22:13:20 GMT"
        app_key = "TEST_KEY"
        app_secret = "TEST_SECRET_VALUE"
        token = "bearerTESTTOKEN"

        headers = common.build_ios_signature(
            method,
            path,
            token=token,
            query=query,
            body=body,
            app_key=app_key,
            app_secret=app_secret,
            nonce=nonce,
            timestamp=timestamp,
            date_str=date_str,
        )

        expected_md5 = base64.b64encode(hashlib.md5(body).digest()).decode()
        self.assertEqual(headers["content-md5"], expected_md5)
        self.assertEqual(headers["X-Ca-Key"], app_key)
        self.assertEqual(headers["X-Ca-Nonce"], nonce)
        self.assertEqual(headers["X-Ca-Timestamp"], timestamp)
        self.assertEqual(headers["X-Ca-Signature-Method"], "HmacSHA256")
        self.assertEqual(headers["X-Ca-Version"], "1")
        self.assertEqual(headers["x-ca-signature-headers"], common.IOS_SIGNATURE_HEADERS)

        expected_sts = (
            f"POST\n"
            f"application/json\n"
            f"{expected_md5}\n"
            f"application/json; charset=UTF-8\n"
            f"{date_str}\n"
            f"X-Ca-Key:{app_key}\n"
            f"X-Ca-Nonce:{nonce}\n"
            f"X-Ca-Signature-Method:HmacSHA256\n"
            f"X-Ca-Timestamp:{timestamp}\n"
            f"X-Ca-Version:1\n"
            f"token:{token}\n"
            f"{path}?a=1&b=2"
        )
        expected_sig = base64.b64encode(
            hmac.new(app_secret.encode("utf-8"), expected_sts.encode("utf-8"), hashlib.sha256).digest()
        ).decode()
        self.assertEqual(headers["x-ca-signature"], expected_sig)

    def test_redact_text_cache_invalidates_on_register_clear_and_env(self) -> None:
        common.clear_registered_secrets()
        self.addCleanup(common.clear_registered_secrets)

        s1 = "DYNAMIC_SECRET_ALPHA_111"
        s2 = "DYNAMIC_SECRET_BETA_222"
        self.assertEqual(common.redact_text(f"v={s1}"), f"v={s1}")

        common.register_secret_value(s1)
        self.assertEqual(common.redact_text(f"v={s1}"), "v=***")

        common.register_secret_value(s2)
        self.assertEqual(common.redact_text(f"a={s1} b={s2}"), "a=*** b=***")

        with mock.patch.dict(os.environ, {"LYNKCO_TOKEN": "bearerENVSECRET987654"}):
            # Full registered/env secret is matched before _BEARER_PATTERN, redacting the whole value.
            self.assertEqual(common.redact_text("tok=bearerENVSECRET987654"), "tok=***")
            self.assertEqual(common.redact_text("raw=ENVSECRET987654"), "raw=***")

        common.clear_registered_secrets()
        self.assertEqual(common.redact_text(f"v={s1}"), f"v={s1}")


if __name__ == "__main__":
    unittest.main()
