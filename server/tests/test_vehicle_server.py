# -*- coding: utf-8 -*-
"""车辆档案与 GRIC 车联参数服务端迁移、密钥服务、API、脱敏与静态 CSP 离线测试。"""
from __future__ import annotations

import base64
from datetime import datetime, timedelta
import json
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from server.config import SHANGHAI_TZ, ServerConfig, load_server_config
from server.crypto import CryptoBox
from server.db import Database
from server.legal import LEGAL_VERSION
from server.main import create_app
from server.routers import CSRF_COOKIE_NAME, USER_COOKIE_NAME
from server.services.app_secrets import AppSecretsService
from server.services.errors import encrypt_account_credentials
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
    pld = base64.urlsafe_b64encode(json.dumps({"exp": exp, "sub": "veh"}).encode()).decode().rstrip("=")
    return f"{hdr}.{pld}.sig_xyz"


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
        "SERVER_MASTER_KEY": (bytes([0x77]) * 32).hex(),
        "SERVER_ADMIN_TOKEN": "AdminToken_Vehicle_Test_Entropy_9999",
        "SERVER_DATA_DIR": str(tmp_path / "data"),
        "MAX_ACCOUNTS": "10",
        "COOKIE_SECURE": "true",
        "MANUAL_COOLDOWN_SEC": "60",
        "MANUAL_DAILY_LIMIT": "5",
        "REQUIRE_INVITE_CODE": "false",
    }
    env.update(overrides)
    return load_server_config(env)


def _seed_account(db: Database, crypto: CryptoBox, clock: _FakeClock, account_id: str = "veh-acc-1") -> None:
    now_iso = clock().isoformat()
    exp_ms = int((clock().timestamp() + 3600) * 1000)
    rexp_ms = int((clock().timestamp() + 86400 * 20) * 1000)
    tok_enc, rtok_enc, dev_enc = encrypt_account_credentials(
        crypto,
        account_id,
        token="bearerVEH_TEST_ACCESS_TOKEN_111",
        refresh_token="bearerVEH_TEST_REFRESH_TOKEN_222",
        device_id="VEH_DEV_ID_01",
    )
    with db.transaction() as conn:
        conn.execute(
            """
            INSERT INTO accounts (
                id, login_type, login_id_hash, lynkco_user_id_hash, mobile_verified,
                display_label, password_hash, token_version,
                token_enc, refresh_token_enc, device_id_enc,
                token_expire_at, refresh_expire_at, notify_config_enc,
                do_share, energy_delay_sec, schedule_window, assigned_minute_of_day,
                status, auth_invalid_reason, auth_invalid_notified,
                legal_accepted_version, legal_accepted_at, created_at, updated_at
            ) VALUES (?, 'mobile', ?, ?, 1, '138****0001', ?, 1, ?, ?, ?, ?, ?, '', 1, 5, 'early_morning', 420, 'active', '', 0, ?, ?, ?, ?)
            """,
            (
                account_id,
                crypto.blind_index("login", f"mobile:{account_id}"),
                crypto.blind_index("uid", f"uid:{account_id}"),
                crypto.hash_password("Passw0rd123!"),
                tok_enc,
                rtok_enc,
                dev_enc,
                exp_ms,
                rexp_ms,
                LEGAL_VERSION,
                now_iso,
                now_iso,
                now_iso,
            ),
        )


def _user_cookies(crypto: CryptoBox, clock: _FakeClock, account_id: str = "veh-acc-1") -> tuple[dict[str, str], dict[str, str]]:
    sess_tok = crypto.sign_session(
        {"role": "user", "sub": account_id, "tv": 1, "exp": int(clock().timestamp()) + 3600}
    )
    csrf_tok = crypto.issue_csrf_token()
    return {USER_COOKIE_NAME: sess_tok, CSRF_COOKIE_NAME: csrf_tok}, {"X-CSRF-Token": csrf_tok}


class TestVehicleServerIntegration(unittest.TestCase):
    def setUp(self) -> None:
        common.clear_registered_secrets()
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)
        self.clock = _FakeClock(datetime(2026, 12, 24, 10, 0, 0, tzinfo=SHANGHAI_TZ))
        self.cfg = _make_config(self.tmp_path)
        self.db = Database(self.cfg.db_path)
        self.db.init_schema()
        self.crypto = CryptoBox(self.cfg.master_key_bytes)
        self.secrets_svc = AppSecretsService(self.db, self.crypto, clock=self.clock)
        self.secrets_svc.save_manual(
            {
                "nativeAppKey": "123456789",
                "nativeAppSecret": "TestNativeSecret_ServerVeh_001",
            }
        )

    def tearDown(self) -> None:
        common.clear_registered_secrets()
        self.tmp.cleanup()

    def test_legacy_db_migration_adds_vehicle_columns_and_hard_delete_clears(self) -> None:
        legacy_db = self.tmp_path / "legacy.db"
        conn = sqlite3.connect(str(legacy_db))
        conn.execute(
            """
            CREATE TABLE accounts (
                id TEXT PRIMARY KEY,
                login_type TEXT NOT NULL,
                login_id_hash TEXT NOT NULL UNIQUE,
                lynkco_user_id_hash TEXT NOT NULL UNIQUE,
                mobile_verified INTEGER NOT NULL DEFAULT 0,
                display_label TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                token_version INTEGER NOT NULL DEFAULT 1,
                token_enc TEXT NOT NULL DEFAULT '',
                refresh_token_enc TEXT NOT NULL DEFAULT '',
                device_id_enc TEXT NOT NULL DEFAULT '',
                notify_config_enc TEXT NOT NULL DEFAULT '',
                schedule_window TEXT NOT NULL DEFAULT 'early_morning',
                assigned_minute_of_day INTEGER NOT NULL,
                status TEXT NOT NULL DEFAULT 'active',
                legal_accepted_version TEXT NOT NULL,
                legal_accepted_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute("CREATE TABLE invite_codes (id INTEGER PRIMARY KEY AUTOINCREMENT, code TEXT NOT NULL UNIQUE)")
        conn.execute("CREATE TABLE run_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, account_id TEXT NOT NULL)")
        conn.execute(
            "INSERT INTO accounts VALUES ('old1','mobile','h1','u1',1,'139****0001','ph',1,'t','r','d','n','early_morning',420,'active','v1','2026-01-01','2026-01-01','2026-01-01')"
        )
        conn.commit()
        conn.close()

        db = Database(legacy_db)
        db.init_schema()
        with db.connect() as c:
            cols = {r["name"] for r in c.execute("PRAGMA table_info(accounts)").fetchall()}
            for needed in ("vehicle_jwt_enc", "vehicle_jwt_expire_at", "vehicle_snapshot_json"):
                self.assertIn(needed, cols)
            cnt = c.execute("SELECT COUNT(*) FROM accounts WHERE id='old1'").fetchone()[0]
            self.assertEqual(cnt, 1)
            c.execute("UPDATE accounts SET vehicle_jwt_enc='enc_jwt', vehicle_snapshot_json='{\"x\":1}' WHERE id='old1'")
            c.commit()
        self.assertTrue(db.hard_delete_account("old1"))
        with db.connect() as c:
            self.assertEqual(c.execute("SELECT COUNT(*) FROM accounts").fetchone()[0], 0)

    def test_app_secrets_gric_incremental_save_clear_env_fallback_and_cdn_preserve(self) -> None:
        gric_val = "abcdef0123456789abcdef0123456789"
        # 1. 不传 nativeAppKey/nativeAppSecret 单独补录 gricSecret
        st = self.secrets_svc.save_manual({"gricSecret": gric_val, "lynkcoAppsecret": "appsec_val"})
        self.assertTrue(st["configured"])
        self.assertTrue(st["has_gric_secret"])
        self.assertTrue(st["has_lynkco_appsecret"])
        self.assertEqual(st["gric_source"], "db")
        self.assertTrue(st["gric_secret_in_db"])
        self.assertNotIn(gric_val, json.dumps(st))

        # 2. CDN 刷新保留既有 gricSecret 与 lynkcoAppsecret
        with patch(
            "server.services.app_secrets.fetch_app_secrets_from_official_apk",
            return_value={"nativeAppKey": "987654321", "nativeAppSecret": "NewCdnSecret_123", "apkVersion": "4.3.3", "downloadedBytes": 1234},
        ):
            st_cdn = self.secrets_svc.refresh_from_cdn()
        self.assertTrue(st_cdn["has_gric_secret"])
        self.assertEqual(self.secrets_svc.get_secrets()["gricSecret"], gric_val)
        self.assertEqual(self.secrets_svc.get_secrets()["lynkcoAppsecret"], "appsec_val")

        # 3. 清空库内 gricSecret 后自动回退环境变量
        st_cleared = self.secrets_svc.save_manual({"clear_gric_secret": True, "clear_lynkco_appsecret": True})
        self.assertFalse(st_cleared["gric_secret_in_db"])
        with patch.dict("os.environ", {"GEELY_GRIC_SECRET": "env_gric_secret_1234567890abcdef"}):
            st_env = self.secrets_svc.get_status()
            self.assertTrue(st_env["has_gric_secret"])
            self.assertEqual(st_env["gric_source"], "env")
            self.assertEqual(self.secrets_svc.get_secrets()["gricSecret"], "env_gric_secret_1234567890abcdef")

    def test_vehicle_snapshot_api_gric_cache_cooldown_csrf_and_logout_cleanup(self) -> None:
        _seed_account(self.db, self.crypto, self.clock)
        gric_val = "11112222333344445555666677778888"
        self.secrets_svc.save_manual({"gricSecret": gric_val})
        raw_vin = "L6T79999X9P999999"
        future_exp = int(self.clock().timestamp()) + 86400 * 6
        fake_jwt = _make_fake_jwt(future_exp)

        http_sess = MagicMock()

        def _req(method, url, **kwargs):
            if url.endswith("/auth/user/info"):
                return _mock_resp({"code": "success", "data": {"displayName": "LynkUser", "mobile": "13800001111"}})
            if url.endswith("/app/member/service/memberInFo"):
                return _mock_resp({"code": "success", "data": {"accountLevelVo": {"name": "V4"}}})
            if url.endswith("/app/energy/expire"):
                return _mock_resp({"code": "success", "data": {"point": 50, "expriedDate": "2026-12-31"}})
            if url.endswith("/app/setUp/all/count"):
                return _mock_resp({"code": "success", "data": {"couponCount": "4", "medalCount": 1}})
            if url.endswith("/app/setUp/check/car/owner"):
                return _mock_resp({"code": "success", "data": True})
            if url.endswith("/app/car/afterSale/vehicleFile"):
                return _mock_resp({"code": "success", "data": [{"vin": raw_vin, "vehicleTypeName": "领克08"}]})
            if url.endswith("/app/car/vehicleFile"):
                return _mock_resp({"code": "success", "data": [{"vin": raw_vin, "colorName": "银灰"}]})
            if url.endswith("/app/car/sim/cert/record"):
                return _mock_resp({"code": "success", "data": []})
            if url.endswith("/auth/oauth2/access-code"):
                return _mock_resp({"code": "success", "data": {"accessCode": "AC_SECRET_001"}})
            if url.endswith("/ms-vehicle-core/api/v1.0/vehicle/favorite-vehicles"):
                return _mock_resp({"code": "0", "data": [{"vin": raw_vin, "plateNo": "沪A12345", "seriesCode": "DCY11", "modelName": "领克08", "defaultCarFlag": True}]})
            if "/ms-vehicle-account/api/v1.0/vehicle-detail" in url:
                return _mock_resp({"code": "0", "data": {"modelName": "领克08"}})
            if url.endswith("/ms-vehicle-status/api/v2.0/vehicle/status/latest"):
                return _mock_resp({"code": "0", "data": {"vehicleStatus": {"additionalVehicleStatus": {"electricVehicleStatus": {"chargeLevel": 90}}, "position": {"latitude": 31.2, "longitude": 121.4}}}})
            if url.endswith("/ms-app-message-center/api/v1.0/car/message/messageCount"):
                return _mock_resp({"code": "0", "data": {"unreadCount": 1}})
            raise AssertionError(f"Unexpected HTTP call: {method} {url}")

        http_sess.request.side_effect = _req
        http_sess.post.side_effect = lambda url, **kwargs: _mock_resp({"code": "0", "data": {"accessToken": fake_jwt}})

        app = create_app(
            self.cfg,
            clock=self.clock,
            session_factory=lambda: http_sess,
            start_scheduler=False,
        )
        client = TestClient(app, base_url="https://testserver")
        cookies, csrf_hdr = _user_cookies(self.crypto, self.clock)

        # 缺 CSRF 拒绝
        r_no_csrf = client.post("/api/account/vehicle/snapshot", cookies=cookies)
        self.assertEqual(r_no_csrf.status_code, 403)

        # 首次抓取：换票 + 落密文 JWT + 返回脱敏快照（不含 JWT/VIN/GPS/手机号）
        r1 = client.post("/api/account/vehicle/snapshot", cookies=cookies, headers=csrf_hdr)
        self.assertEqual(r1.status_code, 200, r1.text)
        body1 = r1.json()
        self.assertEqual(body1["snapshot"]["gric"]["status"], "ok")
        self.assertEqual(body1["snapshot"]["gric"]["vehicle_status"]["energy"]["soc_pct"], 90.0)
        dumped = json.dumps(body1, ensure_ascii=False)
        for leak in (fake_jwt, raw_vin, "13800001111", "31.2", "121.4", "沪A12345", "AC_SECRET_001", gric_val):
            self.assertNotIn(leak, dumped)
        self.assertEqual(http_sess.post.call_count, 1)

        # GET /api/account/me 返回缓存快照与 gric_configured 且零敏感泄露
        r_me = client.get("/api/account/me", cookies=cookies)
        self.assertEqual(r_me.status_code, 200, r_me.text)
        me_body = r_me.json()
        self.assertTrue(me_body["gric_configured"])
        self.assertIsInstance(me_body["vehicle_snapshot"], dict)
        self.assertEqual(me_body["vehicle_snapshot"]["gric"]["status"], "ok")
        me_dumped = json.dumps(me_body, ensure_ascii=False)
        for leak in (fake_jwt, raw_vin, "13800001111", "31.2", "121.4", "沪A12345", "AC_SECRET_001", gric_val):
            self.assertNotIn(leak, me_dumped)

        # 冷却期内二次调用返回 429
        r_cd = client.post("/api/account/vehicle/snapshot", cookies=cookies, headers=csrf_hdr)
        self.assertEqual(r_cd.status_code, 429)

        # 冷却过期后再次调用复用数据库加密缓存的 JWT（不再 post get/token）
        self.clock.advance(65)
        r2 = client.post("/api/account/vehicle/snapshot", cookies=cookies, headers=csrf_hdr)
        self.assertEqual(r2.status_code, 200, r2.text)
        self.assertEqual(http_sess.post.call_count, 1)

        # 确认手动登出领克后同时清空 vehicle_jwt_enc / vehicle_snapshot_json
        r_out = client.post("/api/account/lynkco/logout", cookies=cookies, headers=csrf_hdr)
        self.assertEqual(r_out.status_code, 200)
        with self.db.connect() as c:
            row = c.execute("SELECT vehicle_jwt_enc, vehicle_jwt_expire_at, vehicle_snapshot_json FROM accounts WHERE id='veh-acc-1'").fetchone()
            self.assertEqual(row["vehicle_jwt_enc"], "")
            self.assertIsNone(row["vehicle_jwt_expire_at"])
            self.assertEqual(row["vehicle_snapshot_json"], "")

    def test_static_html_js_csp_clean(self) -> None:
        idx_html = Path("server/static/index.html").read_text(encoding="utf-8")
        adm_html = Path("server/static/admin.html").read_text(encoding="utf-8")
        app_js = Path("server/static/app.js").read_text(encoding="utf-8")
        adm_js = Path("server/static/admin.js").read_text(encoding="utf-8")
        self.assertIn("btn-vehicle-refresh", idx_html)
        self.assertIn("sec-gric-secret", adm_html)
        self.assertNotIn("onclick=", idx_html.lower())
        self.assertNotIn("onclick=", adm_html.lower())
        self.assertNotIn(".innerHTML", app_js)
        self.assertNotIn(".innerHTML", adm_js)


if __name__ == "__main__":
    unittest.main()
