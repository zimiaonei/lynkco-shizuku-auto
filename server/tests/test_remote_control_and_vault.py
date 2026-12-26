# -*- coding: utf-8 -*-
"""
端到端用户 X25519 隐私库、全量只读车联/行程/轨迹/充电接口、
管理员全站远程车控总开关与 50 秒强制免责声明 + 远程控车安全综合测试套件。
"""
from __future__ import annotations

import asyncio
import base64
from datetime import datetime, timedelta
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock

from fastapi.testclient import TestClient

from server.config import SHANGHAI_TZ, ServerConfig, load_server_config
from server.crypto import (
    USER_VAULT_DATA_PREFIX,
    CryptoBox,
    generate_user_vault_keypair,
    seal_user_vault_data,
    unseal_user_vault_data,
    wrap_user_vault_private_key,
)
from server.db import Database
from server.legal import (
    LEGAL_VERSION,
    REMOTE_CONTROL_DISCLAIMER_VERSION,
    REMOTE_CONTROL_DISCLAIMER_WAIT_SEC,
)
from server.main import create_app
from server.routers import (
    ADMIN_COOKIE_NAME,
    CSRF_COOKIE_NAME,
    USER_COOKIE_NAME,
    USER_VAULT_COOKIE_NAME,
)
from server.services.admin_alert import AdminAlertService
from server.services.app_secrets import AppSecretsService
from server.services.errors import ServiceError, encrypt_account_credentials
from server.services.scheduler import StaggeredScheduler
from server.services.task_executor import TaskExecutor
from src.lynkco import common


class _FakeClock:
    def __init__(self, dt: datetime) -> None:
        self._dt = dt.astimezone(SHANGHAI_TZ)

    def __call__(self) -> datetime:
        return self._dt

    def advance(self, seconds: float) -> None:
        self._dt = self._dt + timedelta(seconds=float(seconds))


def _make_fake_jwt(exp: int) -> str:
    hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    pld = base64.urlsafe_b64encode(
        json.dumps({"exp": exp, "sub": "gric-owner"}).encode("utf-8")
    ).decode().rstrip("=")
    return f"{hdr}.{pld}.sig_gric_test"


def _mock_resp(payload: dict, status_code: int = 200) -> MagicMock:
    r = MagicMock()
    r.status_code = status_code
    r.headers = {}
    r.json.return_value = payload
    r.text = json.dumps(payload, ensure_ascii=False)
    r.raise_for_status.return_value = None
    return r


def _make_config(tmp_path: Path, **overrides: str) -> ServerConfig:
    env = {
        "RUN_MODE": "self_hosted",
        "SERVER_MASTER_KEY": (bytes([0x5A]) * 32).hex(),
        "SERVER_ADMIN_TOKEN": "AdminToken_Vault_RemoteCtrl_Test_9999",
        "SERVER_DATA_DIR": str(tmp_path / "data"),
        "MAX_ACCOUNTS": "10",
        "COOKIE_SECURE": "true",
        "MANUAL_COOLDOWN_SEC": "30",
        "MANUAL_DAILY_LIMIT": "50",
        "REQUIRE_INVITE_CODE": "false",
    }
    env.update(overrides)
    return load_server_config(env)


def _admin_cookies(
    crypto: CryptoBox,
    clock: _FakeClock,
) -> tuple[dict[str, str], dict[str, str]]:
    sess_tok = crypto.sign_session(
        {"role": "admin", "sub": "admin", "tv": 1, "exp": int(clock().timestamp()) + 3600}
    )
    csrf_tok = crypto.issue_csrf_token()
    return {ADMIN_COOKIE_NAME: sess_tok, CSRF_COOKIE_NAME: csrf_tok}, {"X-CSRF-Token": csrf_tok}


def _user_cookies(
    crypto: CryptoBox,
    clock: _FakeClock,
    account_id: str,
    *,
    tv: int = 1,
    vault_priv_raw: bytes | None = None,
) -> tuple[dict[str, str], dict[str, str]]:
    sess_tok = crypto.sign_session(
        {"role": "user", "sub": account_id, "tv": tv, "exp": int(clock().timestamp()) + 3600}
    )
    csrf_tok = crypto.issue_csrf_token()
    cookies = {USER_COOKIE_NAME: sess_tok, CSRF_COOKIE_NAME: csrf_tok}
    if vault_priv_raw is not None:
        cookies[USER_VAULT_COOKIE_NAME] = crypto.wrap_session_vault_key(
            vault_priv_raw,
            account_id=account_id,
            token_version=tv,
        )
    return cookies, {"X-CSRF-Token": csrf_tok}


def _seed_account(
    db: Database,
    crypto: CryptoBox,
    clock: _FakeClock,
    *,
    account_id: str = "vault-acc-1",
    mobile: str = "13800138999",
    password: str = "OwnerPass#2026",
    lynkco_uid: str | None = None,
    with_vault: bool = True,
    legacy_snapshot_json: str = "",
) -> bytes | None:
    now_iso = clock().isoformat()
    exp_ms = int((clock().timestamp() + 3600) * 1000)
    rexp_ms = int((clock().timestamp() + 86400 * 20) * 1000)
    tok_enc, rtok_enc, dev_enc = encrypt_account_credentials(
        crypto,
        account_id,
        token="bearerVAULT_ACCESS_TOKEN_SECRET_001",
        refresh_token="bearerVAULT_REFRESH_TOKEN_SECRET_002",
        device_id="VAULT_DEV_ID_01",
    )
    priv_raw: bytes | None = None
    pub_key = ""
    priv_enc = ""
    if with_vault:
        priv_raw, pub_key = generate_user_vault_keypair()
        priv_enc = wrap_user_vault_private_key(priv_raw, password, account_id=account_id)

    with db.transaction() as conn:
        conn.execute(
            """
            INSERT INTO accounts (
                id, login_type, login_id_hash, lynkco_user_id_hash, mobile_verified,
                display_label, password_hash, token_version,
                token_enc, refresh_token_enc, device_id_enc,
                token_expire_at, refresh_expire_at, notify_config_enc,
                user_vault_pub_key, user_vault_priv_enc, vehicle_snapshot_json,
                do_share, energy_delay_sec, schedule_window, assigned_minute_of_day,
                status, auth_invalid_reason, auth_invalid_notified,
                legal_accepted_version, legal_accepted_at, created_at, updated_at
            ) VALUES (?, 'mobile', ?, ?, 1, '138****8999', ?, 1, ?, ?, ?, ?, ?, '', ?, ?, ?, 1, 5, 'early_morning', 420, 'active', '', 0, ?, ?, ?, ?)
            """,
            (
                account_id,
                crypto.blind_index("mobile", mobile),
                crypto.blind_index("uid", lynkco_uid or f"900{abs(hash(account_id)) % 1000000:06d}"),
                crypto.hash_password(password),
                tok_enc,
                rtok_enc,
                dev_enc,
                exp_ms,
                rexp_ms,
                pub_key,
                priv_enc,
                legacy_snapshot_json,
                LEGAL_VERSION,
                now_iso,
                now_iso,
                now_iso,
            ),
        )
    return priv_raw


def _build_full_vehicle_mock_session(
    clock: _FakeClock,
    *,
    raw_vin: str = "L6T79999X9P888777",
    raw_plate: str = "浙A88888",
    raw_mobile: str = "13800138999",
    raw_real_name: str = "张三丰",
    raw_lat: float = 30.274151,
    raw_lng: float = 120.155152,
    lynkco_uid: str = "900001",
    fake_jwt: str | None = None,
    control_poll_status: str = "CMD_SUCCESS",
    control_session_id: str = "RC-SESS-9001",
    captured_requests: list[tuple[str, str, dict]] | None = None,
) -> tuple[MagicMock, str]:
    jwt_val = fake_jwt or _make_fake_jwt(int(clock().timestamp()) + 86400 * 6)
    http_sess = MagicMock()

    def _req(method: str, url: str, **kwargs):
        if captured_requests is not None:
            captured_requests.append((method, url, dict(kwargs)))
        if url.endswith("/auth/user/info"):
            return _mock_resp(
                {
                    "code": "success",
                    "data": {
                        "id": lynkco_uid,
                        "displayName": "领克车主测试",
                        "realName": raw_real_name,
                        "mobile": raw_mobile,
                        "email": "owner@example.com",
                        "idCode": "330106199001011234",
                    },
                }
            )
        if url.endswith("/app/member/service/memberInFo"):
            return _mock_resp(
                {
                    "code": "success",
                    "data": {
                        "realName": raw_real_name,
                        "accountLevelVo": {"name": "V5"},
                    },
                }
            )
        if url.endswith("/app/energy/expire"):
            return _mock_resp({"code": "success", "data": {"point": 88, "expriedDate": "2027-01-31"}})
        if url.endswith("/app/setUp/all/count"):
            return _mock_resp({"code": "success", "data": {"couponCount": "3", "medalCount": 2}})
        if url.endswith("/app/setUp/check/car/owner"):
            return _mock_resp({"code": "success", "data": True})
        if url.endswith("/app/car/afterSale/vehicleFile"):
            return _mock_resp(
                {
                    "code": "success",
                    "data": [{"vin": raw_vin, "plateNo": raw_plate, "vehicleTypeName": "领克08 EM-P"}],
                }
            )
        if url.endswith("/app/car/vehicleFile"):
            return _mock_resp({"code": "success", "data": [{"vin": raw_vin, "colorName": "晨曦蓝"}]})
        if url.endswith("/app/car/sim/cert/record"):
            return _mock_resp(
                {
                    "code": "success",
                    "data": [{"status": "1", "ownerInfo": {"name": raw_real_name}}],
                }
            )
        if url.endswith("/auth/oauth2/access-code"):
            return _mock_resp({"code": "success", "data": {"accessCode": "AC_OAUTH_SECRET_XYZ"}})
        if "/sign/day/info" in url:
            return _mock_resp({"code": "success", "data": {"signStatus": 1}})
        if "/ms-vehicle-core/api/v1.0/vehicle/favorite-vehicles" in url:
            return _mock_resp(
                {
                    "code": "0",
                    "data": [
                        {
                            "vin": raw_vin,
                            "plateNo": raw_plate,
                            "seriesCode": "DCY11",
                            "modelName": "领克08 EM-P",
                            "defaultCarFlag": True,
                            "tspPlatform": "G",
                        }
                    ],
                }
            )
        if "/ms-vehicle-account/api/v1.0/vehicle-detail" in url:
            return _mock_resp(
                {
                    "code": "0",
                    "data": {
                        "modelName": "领克08 EM-P",
                        "iccid": "89860499990000111122",
                        "imsi": "460001234567890",
                        "msisdn": "1440012345678",
                        "tboxId": "TBOX-998877",
                    },
                }
            )
        if "/ms-vehicle-status/api/v2.0/vehicle/status/latest" in url:
            return _mock_resp(
                {
                    "code": "0",
                    "data": {
                        "vehicleStatus": {
                            "additionalVehicleStatus": {
                                "electricVehicleStatus": {"chargeLevel": 82, "distanceToEmptyOnBatteryOnly": 165},
                            },
                            "position": {
                                "latitude": raw_lat,
                                "longitude": raw_lng,
                                "altitude": 28,
                                "direction": 180,
                            },
                        }
                    },
                }
            )
        if "/journalLog/trip/listForPage" in url:
            return _mock_resp(
                {
                    "code": "0",
                    "data": {
                        "total": 1,
                        "list": [
                            {
                                "tripId": "TRIP-20261225-01",
                                "distance": 18.6,
                                "startAddress": "杭州市西湖区文三路",
                                "endAddress": "杭州市滨江区江南大道",
                                "startLat": raw_lat,
                                "startLng": raw_lng,
                            }
                        ],
                    },
                }
            )
        if "/journalLog/trackpoint/list" in url:
            return _mock_resp(
                {
                    "code": "0",
                    "data": {
                        "trackpoints": [
                            {"lat": raw_lat, "lng": raw_lng, "speed": 42},
                            {"lat": raw_lat + 0.01, "lng": raw_lng + 0.01, "speed": 55},
                        ]
                    },
                }
            )
        if "/charge/record/query" in url:
            return _mock_resp(
                {
                    "code": "0",
                    "data": {
                        "total": 1,
                        "list": [
                            {
                                "recordId": "CHG-001",
                                "chargeEnergy": 24.5,
                                "startSoc": 30,
                                "endSoc": 85,
                            }
                        ],
                    },
                }
            )
        if "/remoteControl/control" in url or "/charge/control" in url:
            return _mock_resp({"code": "0", "data": {"sessionId": control_session_id}})
        if "/remoteControl/queryProcessResult" in url:
            return _mock_resp(
                {
                    "code": "0",
                    "data": {
                        "status": control_poll_status,
                        "desc": "车控指令已执行完成",
                    },
                }
            )
        if "/security/config" in url:
            return _mock_resp(
                {
                    "code": "success",
                    "data": {"captchaId": "cap_test_1", "apiServer": "https://captcha4.geely.com"},
                }
            )
        if "/security/validate" in url:
            return _mock_resp({"code": "success", "data": {"certifyId": "cert_test_1"}})
        if "/sms/send" in url:
            return _mock_resp({"code": "success", "data": {}})
        if "/auth/login/mobileCodeLogin" in url or "/auth/login/refresh" in url:
            return _mock_resp(
                {
                    "code": "success",
                    "data": {
                        "centerTokenDto": {
                            "token": "bearerNEW_RESET_TOKEN_999",
                            "refreshToken": "bearerNEW_RESET_RT_999",
                            "expireAt": int((clock().timestamp() + 3600) * 1000),
                            "refreshExpireAt": int((clock().timestamp() + 86400 * 30) * 1000),
                        }
                    },
                }
            )
        # 其余扩展只读接口统一返回空成功对象，不影响主流程
        return _mock_resp({"code": "0", "data": {}})

    http_sess.request.side_effect = _req
    http_sess.post.side_effect = lambda url, **kwargs: (
        _mock_resp({"code": "0", "data": {"accessToken": jwt_val}})
        if "/user/auth/get/token" in url
        else _req("POST", url, **kwargs)
    )
    http_sess.get.side_effect = lambda url, **kwargs: _req("GET", url, **kwargs)
    return http_sess, jwt_val


class TestRemoteControlAndUserVault(unittest.TestCase):
    def setUp(self) -> None:
        common.clear_registered_secrets()
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)
        self.clock = _FakeClock(datetime(2026, 12, 25, 10, 0, 0, tzinfo=SHANGHAI_TZ))
        self.cfg = _make_config(self.tmp_path)
        self.db = Database(self.cfg.db_path)
        self.db.init_schema(
            default_settings={
                "max_accounts": "10",
                "scheduler_paused": "0",
                "scheduler_pause_reason": "",
                "announcement": "",
                "require_invite_code": "0",
                "remote_control_enabled": "0",
            }
        )
        self.crypto = CryptoBox(self.cfg.master_key_bytes)
        self.secrets_svc = AppSecretsService(self.db, self.crypto, clock=self.clock)
        self.gric_secret = "11223344556677889900aabbccddeeff"
        self.secrets_svc.save_manual(
            {
                "nativeAppKey": "123456789",
                "nativeAppSecret": "TestNativeSecret_VaultRC_001",
                "gricSecret": self.gric_secret,
            }
        )

    def tearDown(self) -> None:
        common.clear_registered_secrets()
        self.tmp.cleanup()

    def _make_client(self, http_sess: MagicMock) -> tuple[TestClient, object]:
        app = create_app(
            self.cfg,
            clock=self.clock,
            session_factory=lambda: http_sess,
            start_scheduler=False,
        )
        return TestClient(app, base_url="https://testserver"), app

    def test_zero_plaintext_in_sqlite_master_key_cannot_decrypt_and_admin_zero_visibility(self) -> None:
        raw_vin = "L6T79999X9P888777"
        raw_plate = "浙A88888"
        raw_mobile = "13800138999"
        raw_real_name = "张三丰"
        raw_lat = 30.274151
        raw_lng = 120.155152

        priv_raw = _seed_account(self.db, self.crypto, self.clock, account_id="vault-acc-1")
        assert priv_raw is not None
        http_sess, fake_jwt = _build_full_vehicle_mock_session(
            self.clock,
            raw_vin=raw_vin,
            raw_plate=raw_plate,
            raw_mobile=raw_mobile,
            raw_real_name=raw_real_name,
            raw_lat=raw_lat,
            raw_lng=raw_lng,
        )
        client, _ = self._make_client(http_sess)
        u_cookies, u_csrf = _user_cookies(self.crypto, self.clock, "vault-acc-1", vault_priv_raw=priv_raw)
        a_cookies, a_csrf = _admin_cookies(self.crypto, self.clock)

        # 1. 抓取完整只读快照：车主本人返回完整未脱敏 VIN/车牌/GPS/实名，但绝不泄露 Token/GRIC 密钥/JWT
        r_snap = client.post("/api/account/vehicle/snapshot", cookies=u_cookies, headers=u_csrf)
        self.assertEqual(r_snap.status_code, 200, r_snap.text)
        snap = r_snap.json()["snapshot"]
        self.assertEqual(snap["vehicles"][0]["vin"], raw_vin)
        self.assertEqual(snap["vehicles"][0]["plate_no"], raw_plate)
        self.assertEqual(snap["profile"]["mobile"], raw_mobile)
        self.assertEqual(snap["profile"]["real_name"], raw_real_name)
        self.assertAlmostEqual(snap["gric"]["vehicle_status"]["position"]["latitude"], raw_lat, places=5)
        self.assertAlmostEqual(snap["gric"]["vehicle_status"]["position"]["longitude"], raw_lng, places=5)
        self.assertNotIn(fake_jwt, r_snap.text)
        self.assertNotIn(self.gric_secret, r_snap.text)
        self.assertNotIn("AC_OAUTH_SECRET_XYZ", r_snap.text)

        # 2. 开启全站车控 + 完成 50s 免责 + 执行控车写审计日志
        r_on = client.put("/api/admin/remote-control", cookies=a_cookies, headers=a_csrf, json={"enabled": True})
        self.assertEqual(r_on.status_code, 200, r_on.text)
        r_st = client.post("/api/account/vehicle/control/disclaimer/start", cookies=u_cookies, headers=u_csrf)
        self.assertEqual(r_st.status_code, 200, r_st.text)
        self.clock.advance(50)
        r_acc = client.post(
            "/api/account/vehicle/control/disclaimer/accept",
            cookies=u_cookies,
            headers=u_csrf,
            json={"version": REMOTE_CONTROL_DISCLAIMER_VERSION, "accepted": True},
        )
        self.assertEqual(r_acc.status_code, 200, r_acc.text)

        secret_pin = "654321"
        r_exec = client.post(
            "/api/account/vehicle/control/execute",
            cookies=u_cookies,
            headers=u_csrf,
            json={"action": "lock_doors", "params": {}, "confirm_ack": True, "pin_code": secret_pin},
        )
        self.assertEqual(r_exec.status_code, 200, r_exec.text)
        self.assertNotIn(secret_pin, r_exec.text)

        # 3. 检查 SQLite 数据库：vehicle_snapshot_json 必须为空，vehicle_snapshot_enc & remote_control_logs_enc 均为 uv1:
        with self.db.connect() as conn:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            row = conn.execute(
                """
                SELECT vehicle_snapshot_json, vehicle_snapshot_enc, remote_control_logs_enc,
                       user_vault_pub_key, user_vault_priv_enc
                FROM accounts WHERE id = 'vault-acc-1'
                """
            ).fetchone()
        self.assertEqual(row["vehicle_snapshot_json"], "")
        self.assertTrue(row["vehicle_snapshot_enc"].startswith(f"{USER_VAULT_DATA_PREFIX}:"))
        self.assertTrue(row["remote_control_logs_enc"].startswith(f"{USER_VAULT_DATA_PREFIX}:"))

        # 4. 校验磁盘 SQLite 原始字节绝不包含 VIN、车牌、GPS、实名、控车动作名或 PIN
        raw_db_bytes = self.cfg.db_path.read_bytes()
        for sensitive in (
            raw_vin,
            raw_plate,
            raw_real_name,
            str(raw_lat),
            str(raw_lng),
            "lock_doors",
            secret_pin,
            "RC-SESS-9001",
            "89860499990000111122",
        ):
            self.assertNotIn(sensitive.encode("utf-8"), raw_db_bytes)

        # 5. 证明 SERVER_MASTER_KEY / CryptoBox 绝对无法解密 uv1: 密文
        with self.assertRaises(ValueError):
            self.crypto.decrypt_field(
                row["vehicle_snapshot_enc"],
                table="accounts",
                record_id="vault-acc-1",
                column="vehicle_snapshot_enc",
            )
        with self.assertRaises(ValueError):
            self.crypto.decrypt_field(
                row["remote_control_logs_enc"],
                table="accounts",
                record_id="vault-acc-1",
                column="remote_control_logs_enc",
            )
        # 仅用户私钥可成功解封，且控车日志中绝不含 pin_code
        plain_logs = json.loads(
            unseal_user_vault_data(
                priv_raw,
                row["remote_control_logs_enc"],
                account_id="vault-acc-1",
                column="remote_control_logs_enc",
            )
        )
        self.assertEqual(len(plain_logs), 1)
        self.assertEqual(plain_logs[0]["action"], "lock_doors")
        self.assertNotIn(secret_pin, json.dumps(plain_logs, ensure_ascii=False))

        # 6. 审计全部 /api/admin/* 端点零用户车辆/GPS/控车/隐私库字段泄露
        admin_endpoints = [
            client.get("/api/admin/overview", cookies=a_cookies),
            client.get("/api/admin/accounts", cookies=a_cookies),
            client.get("/api/admin/invites", cookies=a_cookies),
            client.put("/api/admin/settings", cookies=a_cookies, headers=a_csrf, json={"announcement": "ok"}),
            client.patch("/api/admin/accounts/vault-acc-1", cookies=a_cookies, headers=a_csrf, json={"status": "active"}),
        ]
        forbidden_admin_strings = (
            "vehicle_snapshot_enc",
            "vehicle_snapshot_json",
            "user_vault_pub_key",
            "user_vault_priv_enc",
            "remote_control_logs_enc",
            raw_vin,
            raw_plate,
            raw_real_name,
            str(raw_lat),
            str(raw_lng),
            "lock_doors",
            secret_pin,
            "TBOX-998877",
        )
        for resp in admin_endpoints:
            self.assertEqual(resp.status_code, 200, resp.text)
            for forbidden in forbidden_admin_strings:
                self.assertNotIn(forbidden, resp.text)

    def test_password_change_rewraps_vault_and_invalidates_old_vault_cookie(self) -> None:
        priv_raw = _seed_account(
            self.db,
            self.crypto,
            self.clock,
            account_id="pw-acc-1",
            password="OldPassword#123",
        )
        assert priv_raw is not None
        http_sess, _ = _build_full_vehicle_mock_session(self.clock)
        client, _ = self._make_client(http_sess)
        old_cookies, csrf_hdr = _user_cookies(self.crypto, self.clock, "pw-acc-1", tv=1, vault_priv_raw=priv_raw)

        # 写入加密快照
        r_snap = client.post("/api/account/vehicle/snapshot", cookies=old_cookies, headers=csrf_hdr)
        self.assertEqual(r_snap.status_code, 200, r_snap.text)

        # 修改密码：必须重封装 user_vault_priv_enc、保留可读性、换发新 lky_user_vault Cookie
        r_pw = client.put(
            "/api/account/password",
            cookies=old_cookies,
            headers=csrf_hdr,
            json={"old_password": "OldPassword#123", "new_password": "NewPassword#456"},
        )
        self.assertEqual(r_pw.status_code, 200, r_pw.text)
        self.assertEqual(r_pw.json()["token_version"], 2)
        new_sess_cookie = r_pw.cookies.get(USER_COOKIE_NAME)
        new_vault_cookie = r_pw.cookies.get(USER_VAULT_COOKIE_NAME)
        self.assertTrue(new_sess_cookie)
        self.assertTrue(new_vault_cookie)

        # 旧 session + 旧 vault Cookie 失效 (401)
        r_old = client.get("/api/account/me", cookies=old_cookies)
        self.assertEqual(r_old.status_code, 401)

        # 新 session + 旧 vault Cookie：旧 lky_user_vault AAD 绑定 tv=1，不能解包 -> vault_locked=True!
        mixed_cookies = {
            USER_COOKIE_NAME: new_sess_cookie,
            USER_VAULT_COOKIE_NAME: old_cookies[USER_VAULT_COOKIE_NAME],
            CSRF_COOKIE_NAME: old_cookies[CSRF_COOKIE_NAME],
        }
        r_mixed = client.get("/api/account/me", cookies=mixed_cookies)
        self.assertEqual(r_mixed.status_code, 200, r_mixed.text)
        self.assertTrue(r_mixed.json()["vault_locked"])
        self.assertIsNone(r_mixed.json()["vehicle_snapshot"])

        # 新 session + 新 vault Cookie：改密前加密的快照 100% 持续可读！
        new_cookies = {
            USER_COOKIE_NAME: new_sess_cookie,
            USER_VAULT_COOKIE_NAME: new_vault_cookie,
            CSRF_COOKIE_NAME: old_cookies[CSRF_COOKIE_NAME],
        }
        r_new = client.get("/api/account/me", cookies=new_cookies)
        self.assertEqual(r_new.status_code, 200, r_new.text)
        self.assertFalse(r_new.json()["vault_locked"])
        self.assertEqual(r_new.json()["vehicle_snapshot"]["vehicles"][0]["vin"], "L6T79999X9P888777")

    def test_forgot_password_sms_reset_rotates_keypair_and_clears_old_vault_cache(self) -> None:
        mobile = "13800138999"
        old_priv = _seed_account(
            self.db,
            self.crypto,
            self.clock,
            account_id="vault-acc-1",
            mobile=mobile,
            password="InitialPass#123",
            lynkco_uid="900001",
        )
        assert old_priv is not None
        with self.db.connect() as conn:
            old_pub = conn.execute("SELECT user_vault_pub_key FROM accounts WHERE id='vault-acc-1'").fetchone()[0]
        # 写入旧密文
        with self.db.transaction() as conn:
            conn.execute(
                """
                UPDATE accounts
                SET vehicle_snapshot_enc = ?,
                    remote_control_logs_enc = ?
                WHERE id = 'vault-acc-1'
                """,
                (
                    seal_user_vault_data(old_pub, '{"old":1}', account_id="vault-acc-1", column="vehicle_snapshot_enc"),
                    seal_user_vault_data(old_pub, '[{"action":"lock_doors"}]', account_id="vault-acc-1", column="remote_control_logs_enc"),
                ),
            )

        http_sess, _ = _build_full_vehicle_mock_session(self.clock, raw_mobile=mobile)
        client, _ = self._make_client(http_sess)
        csrf_tok = self.crypto.issue_csrf_token()
        c_csrf = {CSRF_COOKIE_NAME: csrf_tok}
        h_csrf = {"X-CSRF-Token": csrf_tok}

        r_init = client.post(
            "/api/auth/geetest/init",
            cookies=c_csrf,
            headers=h_csrf,
            json={
                "mobile": mobile,
                "mode": "reset_password",
                "legal_accepted": True,
                "legal_version": LEGAL_VERSION,
            },
        )
        self.assertEqual(r_init.status_code, 200, r_init.text)
        gs_id = r_init.json()["geetest_session_id"]

        r_comp = client.post(
            "/api/auth/sms/complete",
            cookies=c_csrf,
            headers=h_csrf,
            json={
                "geetest_session_id": gs_id,
                "mobile": mobile,
                "verification_code": "123456",
                "password": "ResetNewPass#999",
            },
        )
        self.assertEqual(r_comp.status_code, 200, r_comp.text)
        # vault_priv_raw 绝不能出现在 HTTP JSON 中
        self.assertNotIn("vault_priv_raw", r_comp.json())
        self.assertTrue(r_comp.cookies.get(USER_VAULT_COOKIE_NAME))

        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT user_vault_pub_key, vehicle_snapshot_enc, vehicle_snapshot_json, remote_control_logs_enc
                FROM accounts WHERE id='vault-acc-1'
                """
            ).fetchone()
        self.assertNotEqual(row["user_vault_pub_key"], old_pub)
        self.assertEqual(row["vehicle_snapshot_enc"], "")
        self.assertEqual(row["vehicle_snapshot_json"], "")
        self.assertEqual(row["remote_control_logs_enc"], "")

    def test_new_account_import_json_initializes_vault_and_strips_priv_raw_from_json(self) -> None:
        http_sess, _ = _build_full_vehicle_mock_session(self.clock)
        client, _ = self._make_client(http_sess)
        csrf_tok = self.crypto.issue_csrf_token()
        r_imp = client.post(
            "/api/auth/import-json",
            cookies={CSRF_COOKIE_NAME: csrf_tok},
            headers={"X-CSRF-Token": csrf_tok},
            json={
                "username": "new_vault_owner",
                "password": "ImportVaultPass#1",
                "raw_json": json.dumps({"refreshToken": "bearerIMP_RT_001", "deviceId": "DEV_IMP_01"}),
                "legal_accepted": True,
                "legal_version": LEGAL_VERSION,
            },
        )
        self.assertEqual(r_imp.status_code, 200, r_imp.text)
        body = r_imp.json()
        self.assertNotIn("vault_priv_raw", body)
        self.assertTrue(r_imp.cookies.get(USER_VAULT_COOKIE_NAME))
        acc_id = body["account_id"]
        with self.db.connect() as conn:
            row = conn.execute(
                "SELECT user_vault_pub_key, user_vault_priv_enc FROM accounts WHERE id = ?",
                (acc_id,),
            ).fetchone()
        self.assertTrue(bool(row["user_vault_pub_key"]))
        self.assertTrue(row["user_vault_priv_enc"].startswith("vk1:"))

    def test_legacy_session_vault_locked_and_unlock_endpoint(self) -> None:
        # 场景 A：已有 X25519 加密数据但旧会话不含 lky_user_vault Cookie
        priv_raw = _seed_account(self.db, self.crypto, self.clock, account_id="lock-acc-1", password="MyVaultPass#1")
        assert priv_raw is not None
        http_sess, _ = _build_full_vehicle_mock_session(self.clock)
        client, _ = self._make_client(http_sess)
        full_cookies, csrf_hdr = _user_cookies(self.crypto, self.clock, "lock-acc-1", vault_priv_raw=priv_raw)

        r_snap = client.post("/api/account/vehicle/snapshot", cookies=full_cookies, headers=csrf_hdr)
        self.assertEqual(r_snap.status_code, 200)

        # 移除 lky_user_vault 模拟旧会话
        legacy_cookies, legacy_csrf = _user_cookies(self.crypto, self.clock, "lock-acc-1", vault_priv_raw=None)
        r_me_locked = client.get("/api/account/me", cookies=legacy_cookies)
        self.assertEqual(r_me_locked.status_code, 200, r_me_locked.text)
        body_locked = r_me_locked.json()
        self.assertTrue(body_locked["vault_enabled"])
        self.assertTrue(body_locked["vault_locked"])
        self.assertIsNone(body_locked["vehicle_snapshot"])
        self.assertEqual(body_locked["remote_control_logs"], [])

        # 错误密码拒绝 401
        r_bad = client.post(
            "/api/account/vault/unlock",
            cookies=legacy_cookies,
            headers=legacy_csrf,
            json={"password": "WrongPassword!"},
        )
        self.assertEqual(r_bad.status_code, 401)

        # 正确密码解锁：签发 lky_user_vault 并返回完整快照 + cooldowns
        r_unlock = client.post(
            "/api/account/vault/unlock",
            cookies=legacy_cookies,
            headers=legacy_csrf,
            json={"password": "MyVaultPass#1"},
        )
        self.assertEqual(r_unlock.status_code, 200, r_unlock.text)
        unlocked = r_unlock.json()
        self.assertFalse(unlocked["vault_locked"])
        self.assertTrue(unlocked["vault_enabled"])
        self.assertEqual(unlocked["vehicle_snapshot"]["vehicles"][0]["vin"], "L6T79999X9P888777")
        self.assertIn("cooldowns", unlocked)
        self.assertTrue(r_unlock.cookies.get(USER_VAULT_COOKIE_NAME))

        # 场景 B：升级前遗留的明文 vehicle_snapshot_json 旧账号，通过 /vault/unlock 无损迁移至 uv1:
        legacy_plain = json.dumps({"vehicles": [{"vin": "LEGACY_VIN_0001"}]}, ensure_ascii=False)
        _seed_account(
            self.db,
            self.crypto,
            self.clock,
            account_id="legacy-plain-1",
            mobile="13800138777",
            password="LegacyPass#123",
            with_vault=False,
            legacy_snapshot_json=legacy_plain,
        )
        leg_cookies, leg_csrf = _user_cookies(self.crypto, self.clock, "legacy-plain-1", vault_priv_raw=None)
        r_leg_unlock = client.post(
            "/api/account/vault/unlock",
            cookies=leg_cookies,
            headers=leg_csrf,
            json={"password": "LegacyPass#123"},
        )
        self.assertEqual(r_leg_unlock.status_code, 200, r_leg_unlock.text)
        self.assertFalse(r_leg_unlock.json()["vault_locked"])
        self.assertEqual(r_leg_unlock.json()["vehicle_snapshot"]["vehicles"][0]["vin"], "LEGACY_VIN_0001")
        with self.db.connect() as conn:
            row = conn.execute(
                "SELECT vehicle_snapshot_json, vehicle_snapshot_enc, user_vault_pub_key FROM accounts WHERE id='legacy-plain-1'"
            ).fetchone()
        self.assertEqual(row["vehicle_snapshot_json"], "")
        self.assertTrue(row["vehicle_snapshot_enc"].startswith(f"{USER_VAULT_DATA_PREFIX}:"))
        self.assertTrue(bool(row["user_vault_pub_key"]))

    def test_background_silent_refresh_seals_with_pubkey_and_login_decrypts(self) -> None:
        mobile = "13800138555"
        password = "SilentRefresh#123"
        _seed_account(
            self.db,
            self.crypto,
            self.clock,
            account_id="bg-acc-1",
            mobile=mobile,
            password=password,
            with_vault=True,
        )
        # 开启后台自动车况刷新，跳过今日签到避免干扰
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE accounts SET auto_refresh_vehicle = 1, last_success_date = ? WHERE id = 'bg-acc-1'",
                (self.clock().strftime("%Y-%m-%d"),),
            )

        http_sess, _ = _build_full_vehicle_mock_session(self.clock, raw_mobile=mobile)
        executor = TaskExecutor(
            self.cfg,
            self.db,
            self.crypto,
            self.secrets_svc,
            clock=self.clock,
            session_factory=lambda: http_sess,
        )
        sched = StaggeredScheduler(
            self.cfg,
            self.db,
            executor,
            AdminAlertService(self.cfg, db=self.db, crypto=self.crypto, clock=self.clock),
            clock=self.clock,
        )

        # 后台静默刷新无需用户密码或 Cookie，直接使用 user_vault_pub_key 封存为 uv1:
        tick = asyncio.run(sched.run_tick())
        self.assertEqual(tick["vehicle_executed"], 1)
        with self.db.connect() as conn:
            row = conn.execute(
                "SELECT vehicle_snapshot_json, vehicle_snapshot_enc FROM accounts WHERE id='bg-acc-1'"
            ).fetchone()
        self.assertEqual(row["vehicle_snapshot_json"], "")
        self.assertTrue(row["vehicle_snapshot_enc"].startswith(f"{USER_VAULT_DATA_PREFIX}:"))

        # 用户下次通过密码登录，自动拿到 lky_user_vault Cookie 且成功解密后台封存的快照
        client, _ = self._make_client(http_sess)
        csrf_tok = self.crypto.issue_csrf_token()
        r_login = client.post(
            "/api/auth/login",
            cookies={CSRF_COOKIE_NAME: csrf_tok},
            headers={"X-CSRF-Token": csrf_tok},
            json={"identifier": mobile, "password": password},
        )
        self.assertEqual(r_login.status_code, 200, r_login.text)
        self.assertNotIn("vault_priv_raw", r_login.json())
        self.assertTrue(r_login.cookies.get(USER_VAULT_COOKIE_NAME))

        login_cookies = {
            USER_COOKIE_NAME: r_login.cookies.get(USER_COOKIE_NAME),
            USER_VAULT_COOKIE_NAME: r_login.cookies.get(USER_VAULT_COOKIE_NAME),
            CSRF_COOKIE_NAME: csrf_tok,
        }
        r_me = client.get("/api/account/me", cookies=login_cookies)
        self.assertEqual(r_me.status_code, 200, r_me.text)
        self.assertFalse(r_me.json()["vault_locked"])
        self.assertEqual(r_me.json()["vehicle_snapshot"]["vehicles"][0]["vin"], "L6T79999X9P888777")

        # 测试无 vault 公钥的旧账号在后台刷新时落 v1:（绝不写明文），下次登录自动升级至 uv1:
        leg_mobile = "13800138666"
        _seed_account(
            self.db,
            self.crypto,
            self.clock,
            account_id="bg-legacy-1",
            mobile=leg_mobile,
            password=password,
            with_vault=False,
        )
        res_bg_leg = asyncio.run(executor.run_vehicle_snapshot("bg-legacy-1", trigger_source="vehicle_scheduled"))
        self.assertEqual(res_bg_leg["outcome_kind"], "success")
        with self.db.connect() as conn:
            r_leg = conn.execute(
                "SELECT vehicle_snapshot_json, vehicle_snapshot_enc FROM accounts WHERE id='bg-legacy-1'"
            ).fetchone()
        self.assertEqual(r_leg["vehicle_snapshot_json"], "")
        self.assertTrue(r_leg["vehicle_snapshot_enc"].startswith("v1:"))

        r_leg_login = client.post(
            "/api/auth/login",
            cookies={CSRF_COOKIE_NAME: csrf_tok},
            headers={"X-CSRF-Token": csrf_tok},
            json={"identifier": leg_mobile, "password": password},
        )
        self.assertEqual(r_leg_login.status_code, 200, r_leg_login.text)
        with self.db.connect() as conn:
            r_leg2 = conn.execute(
                "SELECT vehicle_snapshot_json, vehicle_snapshot_enc, user_vault_pub_key FROM accounts WHERE id='bg-legacy-1'"
            ).fetchone()
        self.assertEqual(r_leg2["vehicle_snapshot_json"], "")
        self.assertTrue(r_leg2["vehicle_snapshot_enc"].startswith(f"{USER_VAULT_DATA_PREFIX}:"))
        self.assertTrue(bool(r_leg2["user_vault_pub_key"]))

    def test_admin_kill_switch_and_50_second_disclaimer_strict_enforcement(self) -> None:
        priv_raw = _seed_account(self.db, self.crypto, self.clock, account_id="rc-acc-1")
        assert priv_raw is not None
        http_sess, _ = _build_full_vehicle_mock_session(self.clock)
        client, _ = self._make_client(http_sess)
        u_cookies, u_csrf = _user_cookies(self.crypto, self.clock, "rc-acc-1", vault_priv_raw=priv_raw)
        a_cookies, a_csrf = _admin_cookies(self.crypto, self.clock)

        # 1. 默认关闭校验：public/info、admin/overview 与 account/me 均为 False
        r_pub = client.get("/api/public/info")
        self.assertEqual(r_pub.status_code, 200)
        self.assertFalse(r_pub.json()["remote_control_enabled"])
        self.assertEqual(r_pub.json()["remote_control_disclaimer_version"], REMOTE_CONTROL_DISCLAIMER_VERSION)
        self.assertEqual(r_pub.json()["remote_control_disclaimer_wait_sec"], REMOTE_CONTROL_DISCLAIMER_WAIT_SEC)

        r_ov = client.get("/api/admin/overview", cookies=a_cookies)
        self.assertEqual(r_ov.status_code, 200)
        self.assertFalse(r_ov.json()["settings"]["remote_control_enabled"])

        # 关闭态下：disclaimer start/accept、execute、poll 全部 403 remote_control_disabled_by_admin
        self.assertEqual(
            client.post("/api/account/vehicle/control/disclaimer/start", cookies=u_cookies, headers=u_csrf).status_code,
            403,
        )
        self.assertEqual(
            client.post(
                "/api/account/vehicle/control/disclaimer/accept",
                cookies=u_cookies,
                headers=u_csrf,
                json={"version": REMOTE_CONTROL_DISCLAIMER_VERSION, "accepted": True},
            ).status_code,
            403,
        )
        self.assertEqual(
            client.post(
                "/api/account/vehicle/control/execute",
                cookies=u_cookies,
                headers=u_csrf,
                json={"action": "lock_doors", "confirm_ack": True},
            ).status_code,
            403,
        )
        self.assertEqual(
            client.post(
                "/api/account/vehicle/control/poll",
                cookies=u_cookies,
                headers=u_csrf,
                json={"session_id": "RC-SESS-9001"},
            ).status_code,
            403,
        )

        # 2. 管理员通过 PUT /api/admin/remote-control 一键开启
        r_toggle = client.put(
            "/api/admin/remote-control",
            cookies=a_cookies,
            headers=a_csrf,
            json={"enabled": True},
        )
        self.assertEqual(r_toggle.status_code, 200)
        self.assertTrue(r_toggle.json()["remote_control_enabled"])
        self.assertTrue(client.get("/api/public/info").json()["remote_control_enabled"])

        # 未同意免责前尝试直接开启个人开关或控车必须 403 remote_control_disclaimer_required
        r_set_early = client.put(
            "/api/account/settings",
            cookies=u_cookies,
            headers=u_csrf,
            json={"remote_control_enabled_by_user": True},
        )
        self.assertEqual(r_set_early.status_code, 403)
        self.assertEqual(r_set_early.json()["code"], "remote_control_disclaimer_required")

        r_exec_early = client.post(
            "/api/account/vehicle/control/execute",
            cookies=u_cookies,
            headers=u_csrf,
            json={"action": "lock_doors", "confirm_ack": True},
        )
        self.assertEqual(r_exec_early.status_code, 403)
        self.assertEqual(r_exec_early.json()["code"], "remote_control_disclaimer_required")

        # 3. 启动 50 秒免责声明计时
        r_start = client.post("/api/account/vehicle/control/disclaimer/start", cookies=u_cookies, headers=u_csrf)
        self.assertEqual(r_start.status_code, 200, r_start.text)
        start_body = r_start.json()
        self.assertEqual(start_body["version"], REMOTE_CONTROL_DISCLAIMER_VERSION)
        self.assertEqual(start_body["wait_sec"], 50)
        self.assertEqual(start_body["remaining_sec"], 50)
        self.assertEqual(len(start_body["sections"]), 5)
        t0 = start_body["started_at"]

        # t+0s 立即提交必须被拒 (400, remaining_sec=50)
        r_acc_0 = client.post(
            "/api/account/vehicle/control/disclaimer/accept",
            cookies=u_cookies,
            headers=u_csrf,
            json={"version": REMOTE_CONTROL_DISCLAIMER_VERSION, "accepted": True},
        )
        self.assertEqual(r_acc_0.status_code, 400)
        self.assertEqual(r_acc_0.json()["code"], "disclaimer_read_time_insufficient")
        self.assertEqual(r_acc_0.json()["detail"]["remaining_sec"], 50)

        # t+20s 刷新 start 保留原 started_at（不重置进度）
        self.clock.advance(20)
        r_start_2 = client.post("/api/account/vehicle/control/disclaimer/start", cookies=u_cookies, headers=u_csrf)
        self.assertEqual(r_start_2.json()["started_at"], t0)
        self.assertEqual(r_start_2.json()["remaining_sec"], 30)

        # t+49s 提交必须严格被拒 (400, remaining_sec=1)
        self.clock.advance(29)
        r_acc_49 = client.post(
            "/api/account/vehicle/control/disclaimer/accept",
            cookies=u_cookies,
            headers=u_csrf,
            json={"version": REMOTE_CONTROL_DISCLAIMER_VERSION, "accepted": True},
        )
        self.assertEqual(r_acc_49.status_code, 400)
        self.assertEqual(r_acc_49.json()["code"], "disclaimer_read_time_insufficient")
        self.assertEqual(r_acc_49.json()["detail"]["remaining_sec"], 1)

        # t+50s 满 50 秒成功同意！
        self.clock.advance(1)
        r_acc_50 = client.post(
            "/api/account/vehicle/control/disclaimer/accept",
            cookies=u_cookies,
            headers=u_csrf,
            json={"version": REMOTE_CONTROL_DISCLAIMER_VERSION, "accepted": True},
        )
        self.assertEqual(r_acc_50.status_code, 200, r_acc_50.text)
        self.assertTrue(r_acc_50.json()["remote_control"]["disclaimer_accepted"])
        self.assertTrue(r_acc_50.json()["remote_control"]["user_enabled"])
        self.assertTrue(r_acc_50.json()["remote_control"]["ready"])

        # 4. 管理员通过 PUT /api/admin/settings 一键关闭后，已同意免责的老用户也被立即阻断！
        r_off = client.put(
            "/api/admin/settings",
            cookies=a_cookies,
            headers=a_csrf,
            json={"remote_control_enabled": False},
        )
        self.assertEqual(r_off.status_code, 200)
        self.assertFalse(r_off.json()["settings"]["remote_control_enabled"])

        r_blocked = client.post(
            "/api/account/vehicle/control/execute",
            cookies=u_cookies,
            headers=u_csrf,
            json={"action": "lock_doors", "confirm_ack": True},
        )
        self.assertEqual(r_blocked.status_code, 403)
        self.assertEqual(r_blocked.json()["code"], "remote_control_disabled_by_admin")

    def test_remote_control_gates_rate_limit_pin_safety_poll_and_readonly_extended_apis(self) -> None:
        priv_raw = _seed_account(self.db, self.crypto, self.clock, account_id="ops-acc-1")
        assert priv_raw is not None
        captured: list[tuple[str, str, dict]] = []
        http_sess, fake_jwt = _build_full_vehicle_mock_session(
            self.clock,
            captured_requests=captured,
        )
        client, _ = self._make_client(http_sess)
        u_cookies, u_csrf = _user_cookies(self.crypto, self.clock, "ops-acc-1", vault_priv_raw=priv_raw)
        a_cookies, a_csrf = _admin_cookies(self.crypto, self.clock)

        # 开启管理员总开关 + 走完 50s 免责
        client.put("/api/admin/remote-control", cookies=a_cookies, headers=a_csrf, json={"enabled": True})
        client.post("/api/account/vehicle/control/disclaimer/start", cookies=u_cookies, headers=u_csrf)
        self.clock.advance(50)
        client.post(
            "/api/account/vehicle/control/disclaimer/accept",
            cookies=u_cookies,
            headers=u_csrf,
            json={"version": REMOTE_CONTROL_DISCLAIMER_VERSION, "accepted": True},
        )

        # 1. confirm_ack=False 拒绝 400
        r_no_ack = client.post(
            "/api/account/vehicle/control/execute",
            cookies=u_cookies,
            headers=u_csrf,
            json={"action": "lock_doors", "confirm_ack": False},
        )
        self.assertEqual(r_no_ack.status_code, 400)
        self.assertEqual(r_no_ack.json()["code"], "remote_control_confirm_required")

        # 2. 未知 action 拒绝 400
        r_bad_act = client.post(
            "/api/account/vehicle/control/execute",
            cookies=u_cookies,
            headers=u_csrf,
            json={"action": "self_destruct", "confirm_ack": True},
        )
        self.assertEqual(r_bad_act.status_code, 400)
        self.assertEqual(r_bad_act.json()["code"], "unknown_remote_control_action")

        # 2b. 回归测试：非法参数（如 temperature=99）必须返回 400 invalid_request_params 且绝不消耗冷却/日限额
        r_bad_param = client.post(
            "/api/account/vehicle/control/execute",
            cookies=u_cookies,
            headers=u_csrf,
            json={"action": "climate_start", "params": {"temperature": 99}, "confirm_ack": True},
        )
        self.assertEqual(r_bad_param.status_code, 400, r_bad_param.text)
        self.assertEqual(r_bad_param.json()["code"], "invalid_request_params")

        # 3. 紧接着执行合法控车必须成功（证明上面非法参数未消耗 10s 冷却或日配额）+ pin_code 绝不存储/返回
        r_ok = client.post(
            "/api/account/vehicle/control/execute",
            cookies=u_cookies,
            headers=u_csrf,
            json={
                "action": "climate_start",
                "params": {"temperature": 22, "duration": 15},
                "confirm_ack": True,
                "pin_code": "889900",
            },
        )
        self.assertEqual(r_ok.status_code, 200, r_ok.text)
        self.assertTrue(r_ok.json()["ok"])
        self.assertEqual(r_ok.json()["session_id"], "RC-SESS-9001")
        self.assertNotIn("889900", r_ok.text)
        self.assertNotIn(fake_jwt, r_ok.text)

        # 3b. 回归测试：缺少 lky_user_vault（vault_locked）时调用 execute 必须被拒 403 vault_locked，
        #     且绝不擦除已加密的历史控车记录，也不消耗冷却/日配额；同时验证 task_executor 底层防御性保护
        self.clock.advance(11)
        locked_cookies, locked_csrf = _user_cookies(self.crypto, self.clock, "ops-acc-1", vault_priv_raw=None)
        r_vault_locked = client.post(
            "/api/account/vehicle/control/execute",
            cookies=locked_cookies,
            headers=locked_csrf,
            json={"action": "lock_doors", "confirm_ack": True},
        )
        self.assertEqual(r_vault_locked.status_code, 403, r_vault_locked.text)
        self.assertEqual(r_vault_locked.json()["code"], "vault_locked")

        # 直接调用 executor 且不传 vault_priv_raw 也不得覆写既有 uv1: 控车日志
        direct_exec = TaskExecutor(
            self.cfg,
            self.db,
            self.crypto,
            self.secrets_svc,
            clock=self.clock,
            session_factory=lambda: http_sess,
        )
        asyncio.run(
            direct_exec.run_vehicle_remote_control(
                "ops-acc-1",
                action="lock_doors",
                params={},
                vault_priv_raw=None,
            )
        )
        r_me_check = client.get("/api/account/me", cookies=u_cookies)
        self.assertEqual(r_me_check.status_code, 200)
        logs_after_locked = r_me_check.json()["remote_control_logs"]
        self.assertEqual(len(logs_after_locked), 1)
        self.assertEqual(logs_after_locked[0]["action"], "climate_start")

        # 因为 r_vault_locked 被 403 拦截未消耗冷却，此时发送一次合法控车后再立即连发应触发 10s 冷却 429
        r_ok2 = client.post(
            "/api/account/vehicle/control/execute",
            cookies=u_cookies,
            headers=u_csrf,
            json={"action": "lock_doors", "confirm_ack": True},
        )
        self.assertEqual(r_ok2.status_code, 200, r_ok2.text)
        r_me_check2 = client.get("/api/account/me", cookies=u_cookies)
        self.assertEqual(
            [it["action"] for it in r_me_check2.json()["remote_control_logs"]],
            ["lock_doors", "climate_start"],
        )

        # 10 秒冷却期内二次执行必须 429 remote_control_rate_limited
        r_cd = client.post(
            "/api/account/vehicle/control/execute",
            cookies=u_cookies,
            headers=u_csrf,
            json={"action": "lock_doors", "confirm_ack": True},
        )
        self.assertEqual(r_cd.status_code, 429)
        self.assertEqual(r_cd.json()["code"], "remote_control_rate_limited")

        # 4. 手动轮询 poll 接口端到端可用
        r_poll = client.post(
            "/api/account/vehicle/control/poll",
            cookies=u_cookies,
            headers=u_csrf,
            json={"session_id": "RC-SESS-9001"},
        )
        self.assertEqual(r_poll.status_code, 200, r_poll.text)
        self.assertTrue(r_poll.json()["ok"])
        self.assertEqual(r_poll.json()["command_status"], "success")

        # 5. 用户可随时关闭个人车控开关 -> 再次 execute 被拒 403 remote_control_disabled_by_user
        r_user_off = client.put(
            "/api/account/settings",
            cookies=u_cookies,
            headers=u_csrf,
            json={"remote_control_enabled_by_user": False},
        )
        self.assertEqual(r_user_off.status_code, 200)
        self.assertFalse(r_user_off.json()["remote_control"]["user_enabled"])
        self.clock.advance(12)
        r_exec_uoff = client.post(
            "/api/account/vehicle/control/execute",
            cookies=u_cookies,
            headers=u_csrf,
            json={"action": "lock_doors", "confirm_ack": True},
        )
        self.assertEqual(r_exec_uoff.status_code, 403)
        self.assertEqual(r_exec_uoff.json()["code"], "remote_control_disabled_by_user")

        # 6. 验证每日 30 次硬限流（前面已成功执行 2 次，剩余 28 次后第 31 次触发 429）
        client.put(
            "/api/account/settings",
            cookies=u_cookies,
            headers=u_csrf,
            json={"remote_control_enabled_by_user": True},
        )
        for _ in range(28):
            self.clock.advance(11)
            r_step = client.post(
                "/api/account/vehicle/control/execute",
                cookies=u_cookies,
                headers=u_csrf,
                json={"action": "find_car_flash", "confirm_ack": True},
            )
            self.assertEqual(r_step.status_code, 200, r_step.text)
        self.clock.advance(11)
        r_daily_cap = client.post(
            "/api/account/vehicle/control/execute",
            cookies=u_cookies,
            headers=u_csrf,
            json={"action": "find_car_flash", "confirm_ack": True},
        )
        self.assertEqual(r_daily_cap.status_code, 429)
        self.assertEqual(r_daily_cap.json()["code"], "remote_control_rate_limited")

        # 7. 验证只读扩展接口：trips / trackpoints / charging-records（复用缓存 GRIC JWT + 冷却）
        r_trips = client.post(
            "/api/account/vehicle/trips",
            cookies=u_cookies,
            headers=u_csrf,
            json={"page_num": 1, "page_size": 10},
        )
        self.assertEqual(r_trips.status_code, 200, r_trips.text)
        self.assertTrue(r_trips.json()["ok"])
        self.assertEqual(r_trips.json()["trips"][0]["tripId"], "TRIP-20261225-01")
        self.assertNotIn(fake_jwt, r_trips.text)
        # 冷却期拦截
        self.assertEqual(
            client.post(
                "/api/account/vehicle/trips",
                cookies=u_cookies,
                headers=u_csrf,
                json={"page_num": 1, "page_size": 10},
            ).status_code,
            429,
        )

        r_tp = client.post(
            "/api/account/vehicle/trips/trackpoints",
            cookies=u_cookies,
            headers=u_csrf,
            json={"trip_id": "TRIP-20261225-01"},
        )
        self.assertEqual(r_tp.status_code, 200, r_tp.text)
        self.assertTrue(r_tp.json()["ok"])
        self.assertEqual(len(r_tp.json()["trackpoints"]), 2)

        r_chg = client.post(
            "/api/account/vehicle/charging-records",
            cookies=u_cookies,
            headers=u_csrf,
            json={"page_num": 1, "page_size": 20},
        )
        self.assertEqual(r_chg.status_code, 200, r_chg.text)
        self.assertTrue(r_chg.json()["ok"])
        self.assertEqual(r_chg.json()["records"][0]["recordId"], "CHG-001")

        # 确认整个流程只调用了 1 次 GRIC get/token（加密缓存 JWT 跨控车/行程/轨迹/充电全程复用）
        gric_token_posts = [
            call for call in http_sess.post.call_args_list if "/user/auth/get/token" in str(call.args[0])
        ]
        self.assertEqual(len(gric_token_posts), 1)

    def test_departure_plan_native_fallback_scheduler_and_guards(self) -> None:
        from server.services.scheduler import StaggeredScheduler

        priv_raw = _seed_account(self.db, self.crypto, self.clock, account_id="dep-acc-1")
        assert priv_raw is not None
        http_sess, _ = _build_full_vehicle_mock_session(self.clock)
        base_req = http_sess.request.side_effect
        travel_mode = {"fail": False}
        seen_rc_bodies: list[dict] = []

        def _req(method, url, **kwargs):
            if "/charge/setTravelPlan" in url:
                if travel_mode["fail"]:
                    return _mock_resp({"code": "00A01", "message": "404 Not Found"}, status_code=404)
                return _mock_resp({"code": "0", "data": {"ok": True}})
            if "/remoteControl/control" in url:
                body = json.loads((kwargs.get("data") or b"{}").decode("utf-8"))
                seen_rc_bodies.append(body)
                return _mock_resp({"code": "0", "data": {"sessionId": f"DEP-SID-{len(seen_rc_bodies)}"}})
            return base_req(method, url, **kwargs)

        http_sess.request.side_effect = _req
        client, app = self._make_client(http_sess)
        u_cookies, u_csrf = _user_cookies(self.crypto, self.clock, "dep-acc-1", vault_priv_raw=priv_raw)
        a_cookies, a_csrf = _admin_cookies(self.crypto, self.clock)

        now_dt = self.clock()
        hhmm = f"{now_dt.hour:02d}:{now_dt.minute:02d}"
        weekday = now_dt.isoweekday()
        valid_plan = {
            "enabled": True,
            "mode": "native_fallback",
            "time": hhmm,
            "days": [weekday],
            "ac_enabled": True,
            "ac_mode": "normal",
            "temperature": 22.0,
            "duration_min": 15,
            "seat_heat_driver_level": 2,
            "seat_vent_driver_level": 0,
            "steering_heat": True,
            "notify_on_run": False,
            "confirm_ack": True,
        }

        # 1. 管理员总开关关闭 -> 403
        r_blocked = client.post(
            "/api/account/vehicle/departure-plan",
            cookies=u_cookies,
            headers=u_csrf,
            json=valid_plan,
        )
        self.assertEqual(r_blocked.status_code, 403)

        # 开启管理员总开关
        self.assertEqual(
            client.put(
                "/api/admin/remote-control",
                cookies=a_cookies,
                headers=a_csrf,
                json={"enabled": True},
            ).status_code,
            200,
        )

        # 2. 未完成 50s 免责 -> 403
        r_no_disc = client.post(
            "/api/account/vehicle/departure-plan",
            cookies=u_cookies,
            headers=u_csrf,
            json=valid_plan,
        )
        self.assertEqual(r_no_disc.status_code, 403)
        self.assertEqual(r_no_disc.json()["code"], "remote_control_disclaimer_required")

        # 走完 50s 免责同意
        self.assertEqual(
            client.post("/api/account/vehicle/control/disclaimer/start", cookies=u_cookies, headers=u_csrf).status_code,
            200,
        )
        self.clock.advance(50)
        self.assertEqual(
            client.post(
                "/api/account/vehicle/control/disclaimer/accept",
                cookies=u_cookies,
                headers=u_csrf,
                json={"version": REMOTE_CONTROL_DISCLAIMER_VERSION, "accepted": True},
            ).status_code,
            200,
        )

        # 3. 同侧座椅加热+通风互斥校验 -> 400/422
        bad_plan = {**valid_plan, "seat_heat_driver_level": 2, "seat_vent_driver_level": 1}
        r_bad = client.post(
            "/api/account/vehicle/departure-plan",
            cookies=u_cookies,
            headers=u_csrf,
            json=bad_plan,
        )
        self.assertIn(r_bad.status_code, (400, 422))

        # 4. 缺 confirm_ack -> 400
        r_no_ack = client.post(
            "/api/account/vehicle/departure-plan",
            cookies=u_cookies,
            headers=u_csrf,
            json={**valid_plan, "confirm_ack": False},
        )
        self.assertEqual(r_no_ack.status_code, 400)

        # 5. mode="native_only" 且原车 v1 成功 -> 不启用云端触发（cloud_fallback_active=False）
        cur_dt = self.clock()
        future_dt = cur_dt + timedelta(minutes=25)
        hhmm_future = f"{future_dt.hour:02d}:{future_dt.minute:02d}"
        weekday_future = future_dt.isoweekday()
        plan_ac_only = {
            **valid_plan,
            "mode": "native_only",
            "time": hhmm_future,
            "days": [weekday_future],
            "seat_heat_driver_level": 0,
            "seat_heat_passenger_level": 0,
            "steering_heat": False,
        }
        r_ok = client.post(
            "/api/account/vehicle/departure-plan",
            cookies=u_cookies,
            headers=u_csrf,
            json=plan_ac_only,
        )
        self.assertEqual(r_ok.status_code, 200, r_ok.text)
        self.assertEqual(r_ok.json()["departure_plan"]["native_status"], "synced")
        self.assertFalse(r_ok.json()["cloud_fallback_active"])
        self.assertFalse(r_ok.json()["immediate_triggered"])

        # mode="native_fallback" 且原车 v1 成功 -> 启用原车同步 + 云端双保险（cloud_fallback_active=True）
        self.clock.advance(4)
        r_dual = client.post(
            "/api/account/vehicle/departure-plan",
            cookies=u_cookies,
            headers=u_csrf,
            json={**plan_ac_only, "mode": "native_fallback"},
        )
        self.assertEqual(r_dual.status_code, 200, r_dual.text)
        self.assertEqual(r_dual.json()["departure_plan"]["native_status"], "synced")
        self.assertTrue(r_dual.json()["cloud_fallback_active"])
        self.assertFalse(r_dual.json()["immediate_triggered"])

        scheduler = StaggeredScheduler(
            app.state.config,
            app.state.db,
            app.state.executor,
            app.state.admin_alert,
            clock=self.clock,
            sleep_fn=lambda _: None,
        )
        tick_synced = asyncio.run(scheduler.run_tick())
        self.assertEqual(tick_synced["departure_due_count"], 0)
        self.assertEqual(len(seen_rc_bodies), 0)

        # 先记录一条个人加密控车记录，验证后续预约出行执行绝不破坏 remote_control_logs_enc
        self.clock.advance(11)
        r_rc = client.post(
            "/api/account/vehicle/control/execute",
            cookies=u_cookies,
            headers=u_csrf,
            json={"action": "lock_doors", "confirm_ack": True},
        )
        self.assertEqual(r_rc.status_code, 200, r_rc.text)
        with self.db.connect() as conn:
            logs_enc_before = conn.execute(
                "SELECT remote_control_logs_enc FROM accounts WHERE id='dep-acc-1'"
            ).fetchone()["remote_control_logs_enc"]
        self.assertTrue(logs_enc_before.startswith(f"{USER_VAULT_DATA_PREFIX}:"))
        seen_rc_bodies.clear()

        # 6. 原车 setTravelPlan 返回 404 -> 自动激活 cloud_fallback_active=True（设在 +25 分钟后，尚未进入提前 15 分钟窗口）
        travel_mode["fail"] = True
        self.clock.advance(11)
        cur_dt2 = self.clock()
        fb_dt = cur_dt2 + timedelta(minutes=25)
        plan_fb = {**valid_plan, "time": f"{fb_dt.hour:02d}:{fb_dt.minute:02d}", "days": [fb_dt.isoweekday()]}
        r_fb = client.post(
            "/api/account/vehicle/departure-plan",
            cookies=u_cookies,
            headers=u_csrf,
            json=plan_fb,
        )
        self.assertEqual(r_fb.status_code, 200, r_fb.text)
        self.assertTrue(r_fb.json()["ok"])
        self.assertEqual(r_fb.json()["departure_plan"]["native_status"], "failed")
        self.assertTrue(r_fb.json()["cloud_fallback_active"])
        self.assertFalse(r_fb.json()["immediate_triggered"])

        # 6b. 保存后立即点击 run-now 不得触发 429，且手动试跑不得占用今日 last_cloud_run_date
        r_run_imm = client.post(
            "/api/account/vehicle/departure-plan/run-now",
            cookies=u_cookies,
            headers=u_csrf,
            json={"confirm_ack": True},
        )
        self.assertEqual(r_run_imm.status_code, 200, r_run_imm.text)
        self.assertTrue(r_run_imm.json()["ok"])
        self.assertEqual(len(r_run_imm.json()["results"]), 3)
        self.assertEqual(r_run_imm.json()["departure_plan"]["last_cloud_run_date"], "")
        seen_rc_bodies.clear()

        # 6c. cloud_only 仅勾选 battery_warm 必须被拒绝 (422)
        bw_only_base = {
            **plan_fb,
            "ac_enabled": False,
            "battery_warm": True,
            "seat_heat_driver_level": 0,
            "seat_heat_passenger_level": 0,
            "seat_vent_driver_level": 0,
            "seat_vent_passenger_level": 0,
            "steering_heat": False,
            "defrost": False,
            "cabin_ventilation": False,
        }
        r_bw_cloud = client.post(
            "/api/account/vehicle/departure-plan",
            cookies=u_cookies,
            headers=u_csrf,
            json={**bw_only_base, "mode": "cloud_only"},
        )
        self.assertEqual(r_bw_cloud.status_code, 422)

        # native_fallback 仅勾选 battery_warm 且原车失败 -> cloud_fallback_active=False & ok=False
        self.clock.advance(4)
        r_bw_fb = client.post(
            "/api/account/vehicle/departure-plan",
            cookies=u_cookies,
            headers=u_csrf,
            json={**bw_only_base, "mode": "native_fallback"},
        )
        self.assertEqual(r_bw_fb.status_code, 200, r_bw_fb.text)
        self.assertFalse(r_bw_fb.json()["ok"])
        self.assertFalse(r_bw_fb.json()["cloud_fallback_active"])

        # 恢复有效兜底计划
        self.clock.advance(4)
        r_fb = client.post(
            "/api/account/vehicle/departure-plan",
            cookies=u_cookies,
            headers=u_csrf,
            json=plan_fb,
        )
        self.assertEqual(r_fb.status_code, 200, r_fb.text)
        self.assertTrue(r_fb.json()["cloud_fallback_active"])

        # 7. 手动试跑后，未到出发前 15 分钟窗口不触发；推进到提前 10 分钟窗口内自动执行空调 + 座椅加热 + 方向盘加热，且同周期幂等
        # 将 daily_done 预置以防测试时钟误跑签到干扰，直接验证 departure_executed
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE accounts SET last_success_date = ? WHERE id='dep-acc-1'",
                (cur_dt2.strftime("%Y-%m-%d"),),
            )
        self.assertEqual(asyncio.run(scheduler.run_tick())["departure_due_count"], 0)
        self.clock.advance(15 * 60)
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE accounts SET last_success_date = ? WHERE id='dep-acc-1'",
                (self.clock().strftime("%Y-%m-%d"),),
            )
        tick_1 = asyncio.run(scheduler.run_tick())
        self.assertEqual(tick_1["departure_due_count"], 1)
        self.assertEqual(tick_1["departure_executed"], 1)
        self.assertEqual(len(seen_rc_bodies), 3)

        # 同日第二次 tick 幂等跳过
        tick_2 = asyncio.run(scheduler.run_tick())
        self.assertEqual(tick_2["departure_due_count"], 0)
        self.assertEqual(len(seen_rc_bodies), 3)

        # 确认原加密控车记录完好无损
        with self.db.connect() as conn:
            logs_enc_after = conn.execute(
                "SELECT remote_control_logs_enc FROM accounts WHERE id='dep-acc-1'"
            ).fetchone()["remote_control_logs_enc"]
        self.assertEqual(logs_enc_before, logs_enc_after)

        # 8. 到达/超过出发时刻 -> 不再触发（预调窗口为 [departure - duration, departure)）
        with self.db.transaction() as conn:
            old_p = json.loads(
                conn.execute("SELECT departure_plan_json FROM accounts WHERE id='dep-acc-1'").fetchone()[0]
            )
            old_p["last_cloud_run_date"] = ""
            conn.execute(
                "UPDATE accounts SET departure_plan_json = ? WHERE id='dep-acc-1'",
                (json.dumps(old_p),),
            )
        self.clock.advance(15 * 60)
        self.assertEqual(asyncio.run(scheduler.run_tick())["departure_due_count"], 0)

        # 8b. 并发修改保护：执行期间更新 time/temperature，回写汇总不得覆盖新字段
        orig_req_fn = http_sess.request.side_effect
        mutated_once = {"done": False}

        def _req_with_concurrent_edit(method, url, **kwargs):
            if "/remoteControl/control" in url and not mutated_once["done"]:
                mutated_once["done"] = True
                with self.db.transaction() as conn:
                    cur_p = json.loads(
                        conn.execute("SELECT departure_plan_json FROM accounts WHERE id='dep-acc-1'").fetchone()[0]
                    )
                    cur_p["temperature"] = 25.5
                    conn.execute(
                        "UPDATE accounts SET departure_plan_json = ? WHERE id='dep-acc-1'",
                        (json.dumps(cur_p),),
                    )
            return orig_req_fn(method, url, **kwargs)

        http_sess.request.side_effect = _req_with_concurrent_edit
        conc_res = asyncio.run(
            app.state.executor.run_vehicle_departure_plan(
                "dep-acc-1",
                trigger_source="departure_manual",
                inter_action_delay_sec=0.0,
            )
        )
        self.assertTrue(conc_res["ok"])
        self.assertEqual(conc_res["departure_plan"]["temperature"], 25.5)

        # 8c. 网关异常分类应返回 outcome_kind == "gateway_error"
        orig_exec_fn = app.state.executor._run_gric_account_operation

        async def _raise_gw(*args, **kwargs):
            raise ServiceError(502, "gateway_error", "上游超时")

        app.state.executor._run_gric_account_operation = _raise_gw  # type: ignore[assignment]
        try:
            gw_res = asyncio.run(
                app.state.executor.run_vehicle_departure_plan(
                    "dep-acc-1",
                    trigger_source="departure_manual",
                    inter_action_delay_sec=0.0,
                )
            )
            self.assertFalse(gw_res["ok"])
            self.assertEqual(gw_res["outcome_kind"], "gateway_error")
        finally:
            app.state.executor._run_gric_account_operation = orig_exec_fn  # type: ignore[assignment]
            http_sess.request.side_effect = orig_req_fn

        # 8d. 管理员接口绝不泄露 departure_plan_json 或 departure_plan
        r_adm_ov = client.get("/api/admin/overview", cookies=a_cookies)
        self.assertEqual(r_adm_ov.status_code, 200)
        self.assertNotIn("departure_plan", r_adm_ov.text)
        r_adm_accts = client.get("/api/admin/accounts", cookies=a_cookies)
        self.assertEqual(r_adm_accts.status_code, 200)
        self.assertNotIn("departure_plan", r_adm_accts.text)

        # 9. 手动 run-now 试跑成功
        r_run = client.post(
            "/api/account/vehicle/departure-plan/run-now",
            cookies=u_cookies,
            headers=u_csrf,
            json={"confirm_ack": True},
        )
        self.assertEqual(r_run.status_code, 200, r_run.text)
        self.assertTrue(r_run.json()["ok"])
        self.assertEqual(len(r_run.json()["results"]), 3)

        # 10. 解绑领克账号清空 departure_plan_json
        r_logout = client.post(
            "/api/account/lynkco/logout",
            cookies=u_cookies,
            headers=u_csrf,
        )
        self.assertEqual(r_logout.status_code, 200, r_logout.text)
        with self.db.connect() as conn:
            dep_after = conn.execute(
                "SELECT departure_plan_json FROM accounts WHERE id='dep-acc-1'"
            ).fetchone()["departure_plan_json"]
        self.assertEqual(dep_after, "")

    def test_departure_preconditioning_window_immediate_midnight_and_busy_retry(self) -> None:
        from server.services.scheduler import StaggeredScheduler

        self.clock = _FakeClock(datetime(2026, 12, 26, 7, 15, 0, tzinfo=SHANGHAI_TZ))
        priv_raw = _seed_account(self.db, self.crypto, self.clock, account_id="dep-win-1")
        assert priv_raw is not None
        http_sess, _ = _build_full_vehicle_mock_session(self.clock)
        base_req = http_sess.request.side_effect
        travel_mode = {"fail": False}
        seat_busy_left = {"n": 0, "reject_zaf": False}
        rc_events: list[tuple[str, str]] = []

        def _req(method, url, **kwargs):
            if "/charge/setTravelPlan" in url:
                if travel_mode["fail"]:
                    return _mock_resp({"code": "00A01", "message": "404 Not Found"}, status_code=404)
                return _mock_resp({"code": "0", "data": {"ok": True}})
            if "/remoteControl/control" in url:
                body = json.loads((kwargs.get("data") or b"{}").decode("utf-8"))
                sid = str(body.get("serviceId") or "")
                sp = (body.get("setting") or {}).get("serviceParameters") or []
                is_seat = any(
                    str(p.get("key") or "").startswith(("SH.11", "SH.19", "rce.heat.11", "rce.heat.19", "rsh."))
                    or (p.get("key") == "rce.heat" and p.get("value") in ("front-left", "front-right"))
                    for p in sp
                )
                tag = "seat" if is_seat else "climate"
                rc_events.append((tag, sid))
                if seat_busy_left["reject_zaf"] and sid == "ZAF":
                    return _mock_resp({"code": "1000N001", "message": "内部错误"})
                if is_seat and seat_busy_left["n"] > 0:
                    seat_busy_left["n"] -= 1
                    return _mock_resp({"code": "1000B081", "message": "当前已有指令在执行，请稍后再试"})
                return _mock_resp({"code": "0", "data": {"sessionId": f"WIN-SID-{len(rc_events)}"}})
            return base_req(method, url, **kwargs)

        http_sess.request.side_effect = _req
        client, app = self._make_client(http_sess)
        app.state.clock = self.clock
        u_cookies, u_csrf = _user_cookies(self.crypto, self.clock, "dep-win-1", vault_priv_raw=priv_raw)
        a_cookies, a_csrf = _admin_cookies(self.crypto, self.clock)

        # 开启总开关与 50s 免责
        self.assertEqual(
            client.put("/api/admin/remote-control", cookies=a_cookies, headers=a_csrf, json={"enabled": True}).status_code,
            200,
        )
        self.assertEqual(
            client.post("/api/account/vehicle/control/disclaimer/start", cookies=u_cookies, headers=u_csrf).status_code,
            200,
        )
        self.clock.advance(50)
        self.assertEqual(
            client.post(
                "/api/account/vehicle/control/disclaimer/accept",
                cookies=u_cookies,
                headers=u_csrf,
                json={"version": REMOTE_CONTROL_DISCLAIMER_VERSION, "accepted": True},
            ).status_code,
            200,
        )
        # 对齐到 07:15:00
        self.clock._dt = datetime(2026, 12, 26, 7, 15, 0, tzinfo=SHANGHAI_TZ)
        sat = self.clock().isoweekday()

        scheduler = StaggeredScheduler(
            app.state.config,
            app.state.db,
            app.state.executor,
            app.state.admin_alert,
            clock=self.clock,
            sleep_fn=lambda _: None,
        )

        # 1. 07:15 设置 08:00（mode="native_only"，纯空调，v1 原车成功）-> 不启用云端触发
        base_plan = {
            "enabled": True,
            "mode": "native_fallback",
            "time": "08:00",
            "days": [sat],
            "ac_enabled": True,
            "ac_mode": "normal",
            "temperature": 22.0,
            "duration_min": 15,
            "seat_heat_driver_level": 0,
            "steering_heat": False,
            "notify_on_run": False,
            "confirm_ack": True,
        }
        r1 = client.post(
            "/api/account/vehicle/departure-plan",
            cookies=u_cookies,
            headers=u_csrf,
            json={**base_plan, "mode": "native_only"},
        )
        self.assertEqual(r1.status_code, 200, r1.text)
        self.assertEqual(r1.json()["trigger_time"], "07:45")
        self.assertFalse(r1.json()["cloud_fallback_active"])
        self.assertFalse(r1.json()["immediate_triggered"])

        # 2. 07:15:10 设置 08:00（含座椅加热+方向盘加热，v1 原车成功）-> 启用云端双保险，07:44 不触发，07:45 触发，07:46 幂等跳过
        self.clock._dt = datetime(2026, 12, 26, 7, 15, 10, tzinfo=SHANGHAI_TZ)
        comfort_plan = {**base_plan, "seat_heat_driver_level": 1, "steering_heat": True}
        r2 = client.post("/api/account/vehicle/departure-plan", cookies=u_cookies, headers=u_csrf, json=comfort_plan)
        self.assertEqual(r2.status_code, 200, r2.text)
        self.assertTrue(r2.json()["native_synced"])
        self.assertTrue(r2.json()["cloud_fallback_active"])
        self.assertFalse(r2.json()["immediate_triggered"])
        self.assertEqual(len(rc_events), 0)

        with self.db.transaction() as conn:
            conn.execute("UPDATE accounts SET last_success_date = '2026-12-26' WHERE id='dep-win-1'")
        self.clock._dt = datetime(2026, 12, 26, 7, 44, 59, tzinfo=SHANGHAI_TZ)
        self.assertEqual(asyncio.run(scheduler.run_tick())["departure_due_count"], 0)

        # 2b. 确认 mode="native_only" 在 07:45 不会触发云端
        self.clock._dt = datetime(2026, 12, 26, 7, 45, 0, tzinfo=SHANGHAI_TZ)
        with self.db.transaction() as conn:
            only_row = {**base_plan, "mode": "native_only", "native_status": "synced", "cloud_fallback_active": False}
            conn.execute(
                "UPDATE accounts SET departure_plan_json = ? WHERE id='dep-win-1'",
                (json.dumps(only_row),),
            )
        self.assertEqual(asyncio.run(scheduler.run_tick())["departure_due_count"], 0)

        # 2c. 兼容旧版 v1.1.15 SQLite 数据：native_fallback + native_status="synced" + cloud_fallback_active=false -> 无需重存，07:45 自动双保险触发
        with self.db.transaction() as conn:
            legacy_row = {
                "enabled": True,
                "mode": "native_fallback",
                "time": "08:00",
                "days": [sat],
                "ac_enabled": True,
                "duration_min": 15,
                "native_status": "synced",
                "cloud_fallback_active": False,
                "notify_on_run": False,
            }
            conn.execute(
                "UPDATE accounts SET departure_plan_json = ? WHERE id='dep-win-1'",
                (json.dumps(legacy_row),),
            )
        t_legacy = asyncio.run(scheduler.run_tick())
        self.assertEqual(t_legacy["departure_due_count"], 1)
        self.assertEqual(t_legacy["departure_executed"], 1)
        self.assertEqual(len(rc_events), 1)
        rc_events.clear()

        # 2d. 恢复完整舒适计划验证 07:45 触发与 07:46 幂等跳过
        with self.db.transaction() as conn:
            full_row = {
                **comfort_plan,
                "native_status": "synced",
                "cloud_fallback_active": True,
                "last_cloud_run_date": "",
            }
            conn.execute(
                "UPDATE accounts SET departure_plan_json = ? WHERE id='dep-win-1'",
                (json.dumps(full_row),),
            )
        t_745 = asyncio.run(scheduler.run_tick())
        self.assertEqual(t_745["departure_due_count"], 1)
        self.assertEqual(t_745["departure_executed"], 1)
        self.assertEqual(len(rc_events), 3)

        self.clock._dt = datetime(2026, 12, 26, 7, 46, 0, tzinfo=SHANGHAI_TZ)
        self.assertEqual(asyncio.run(scheduler.run_tick())["departure_due_count"], 0)

        # 3. 07:50 验证 native_only 保存不触发云端，随后 native_fallback 保存即刻启动，且 07:51 不重复触发
        rc_events.clear()
        travel_mode["fail"] = True
        with self.db.transaction() as conn:
            cur_p3 = json.loads(conn.execute("SELECT departure_plan_json FROM accounts WHERE id='dep-win-1'").fetchone()[0])
            cur_p3["last_cloud_run_date"] = ""
            conn.execute("UPDATE accounts SET departure_plan_json = ? WHERE id='dep-win-1'", (json.dumps(cur_p3),))
        self.clock._dt = datetime(2026, 12, 26, 7, 50, 0, tzinfo=SHANGHAI_TZ)
        r1_imm = client.post(
            "/api/account/vehicle/departure-plan",
            cookies=u_cookies,
            headers=u_csrf,
            json={**base_plan, "mode": "native_only"},
        )
        self.assertEqual(r1_imm.status_code, 200, r1_imm.text)
        self.assertFalse(r1_imm.json()["immediate_triggered"])
        self.assertEqual(len(rc_events), 0)

        self.clock.advance(5)
        r3 = client.post("/api/account/vehicle/departure-plan", cookies=u_cookies, headers=u_csrf, json={**comfort_plan, "time": "08:00"})
        self.assertEqual(r3.status_code, 200, r3.text)
        self.assertTrue(r3.json()["immediate_triggered"])
        self.assertEqual(r3.json()["departure_plan"]["last_cloud_run_date"], "2026-12-26")
        self.assertEqual(len(rc_events), 3)

        self.clock._dt = datetime(2026, 12, 26, 7, 51, 0, tzinfo=SHANGHAI_TZ)
        self.assertEqual(asyncio.run(scheduler.run_tick())["departure_due_count"], 0)

        # 4. 到达 08:00 与 08:05 不在预调窗口内
        with self.db.transaction() as conn:
            cur_p = json.loads(conn.execute("SELECT departure_plan_json FROM accounts WHERE id='dep-win-1'").fetchone()[0])
            cur_p["last_cloud_run_date"] = ""
            conn.execute("UPDATE accounts SET departure_plan_json = ? WHERE id='dep-win-1'", (json.dumps(cur_p),))
        for hh, mm in ((8, 0), (8, 5)):
            self.clock._dt = datetime(2026, 12, 26, hh, mm, 0, tzinfo=SHANGHAI_TZ)
            self.assertEqual(asyncio.run(scheduler.run_tick())["departure_due_count"], 0)

        # 5. 跨午夜：周日 00:05（duration=15）在周六 23:50 触发一次，occurrence_date=2026-12-27，00:01 不重复
        self.clock._dt = datetime(2026, 12, 26, 20, 0, 0, tzinfo=SHANGHAI_TZ)
        u_cookies, u_csrf = _user_cookies(self.crypto, self.clock, "dep-win-1", vault_priv_raw=priv_raw)
        sun = 7
        r_mid = client.post(
            "/api/account/vehicle/departure-plan",
            cookies=u_cookies,
            headers=u_csrf,
            json={**comfort_plan, "time": "00:05", "days": [sun], "mode": "cloud_only"},
        )
        self.assertEqual(r_mid.status_code, 200, r_mid.text)
        self.assertEqual(r_mid.json()["trigger_time"], "23:50")
        self.assertFalse(r_mid.json()["immediate_triggered"])

        rc_events.clear()
        self.clock._dt = datetime(2026, 12, 26, 23, 50, 0, tzinfo=SHANGHAI_TZ)
        t_mid = asyncio.run(scheduler.run_tick())
        self.assertEqual(t_mid["departure_due_count"], 1)
        self.assertEqual(t_mid["departure_executed"], 1)
        with self.db.connect() as conn:
            mid_p = json.loads(conn.execute("SELECT departure_plan_json FROM accounts WHERE id='dep-win-1'").fetchone()[0])
        self.assertEqual(mid_p["last_cloud_run_date"], "2026-12-27")

        self.clock._dt = datetime(2026, 12, 27, 0, 1, 0, tzinfo=SHANGHAI_TZ)
        with self.db.transaction() as conn:
            conn.execute("UPDATE accounts SET last_success_date = '2026-12-27' WHERE id='dep-win-1'")
        self.assertEqual(asyncio.run(scheduler.run_tick())["departure_due_count"], 0)

        # 6. 连续执行时前序 ZAF 拒绝回落 RCE，座椅加热复用前序 RCE 协议并自动重试 1000B081 后全部成功
        rc_events.clear()
        seat_busy_left["reject_zaf"] = True
        seat_busy_left["n"] = 2
        res_retry = asyncio.run(
            app.state.executor.run_vehicle_departure_plan(
                "dep-win-1",
                trigger_source="departure_manual",
                inter_action_delay_sec=0.0,
                busy_retries=3,
                busy_retry_delay_sec=0.0,
            )
        )
        self.assertTrue(res_retry["ok"])
        self.assertEqual(res_retry["status"], "success")
        self.assertTrue(all(item["ok"] for item in res_retry["results"]))
        seat_sids = [sid for tag, sid in rc_events if tag == "seat"]
        self.assertEqual(seat_sids, ["RCE", "RCE", "RCE"])


if __name__ == "__main__":
    unittest.main()
