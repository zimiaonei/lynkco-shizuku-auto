# -*- coding: utf-8 -*-
"""车辆档案与 GRIC 车联参数服务端迁移、密钥服务、API、脱敏与静态 CSP 离线测试。"""
from __future__ import annotations

import base64
from datetime import datetime, timedelta
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch
import zipfile

from fastapi.testclient import TestClient

from server.config import SHANGHAI_TZ, ServerConfig, load_server_config
from server.crypto import (
    USER_VAULT_DATA_PREFIX,
    CryptoBox,
    generate_user_vault_keypair,
    wrap_user_vault_private_key,
)
from server.db import Database
from server.legal import LEGAL_VERSION
from server.main import create_app
from server.routers import (
    ADMIN_COOKIE_NAME,
    CSRF_COOKIE_NAME,
    USER_COOKIE_NAME,
    USER_VAULT_COOKIE_NAME,
)
from server.services.admin_alert import AdminAlertService
from server.services.app_secrets import AppSecretsService
from server.services.errors import encrypt_account_credentials
from server.services.scheduler import StaggeredScheduler
from server.services.task_executor import TaskExecutor
from src.lynkco import common
from src.lynkco.gric_seal import seal_gric_payload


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


def _seed_account(db: Database, crypto: CryptoBox, clock: _FakeClock, account_id: str = "veh-acc-1") -> bytes:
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
    priv_raw, pub_key = generate_user_vault_keypair()
    priv_enc = wrap_user_vault_private_key(priv_raw, "Passw0rd123!", account_id=account_id)
    with db.transaction() as conn:
        conn.execute(
            """
            INSERT INTO accounts (
                id, login_type, login_id_hash, lynkco_user_id_hash, mobile_verified,
                display_label, password_hash, token_version,
                token_enc, refresh_token_enc, device_id_enc,
                token_expire_at, refresh_expire_at, notify_config_enc,
                user_vault_pub_key, user_vault_priv_enc,
                do_share, energy_delay_sec, schedule_window, assigned_minute_of_day,
                status, auth_invalid_reason, auth_invalid_notified,
                legal_accepted_version, legal_accepted_at, created_at, updated_at
            ) VALUES (?, 'mobile', ?, ?, 1, '138****0001', ?, 1, ?, ?, ?, ?, ?, '', ?, ?, 1, 5, 'early_morning', 420, 'active', '', 0, ?, ?, ?, ?)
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
                pub_key,
                priv_enc,
                LEGAL_VERSION,
                now_iso,
                now_iso,
                now_iso,
            ),
        )
    return priv_raw


def _user_cookies(
    crypto: CryptoBox,
    clock: _FakeClock,
    account_id: str = "veh-acc-1",
    *,
    vault_priv_raw: bytes | None = None,
) -> tuple[dict[str, str], dict[str, str]]:
    sess_tok = crypto.sign_session(
        {"role": "user", "sub": account_id, "tv": 1, "exp": int(clock().timestamp()) + 3600}
    )
    csrf_tok = crypto.issue_csrf_token()
    cookies = {USER_COOKIE_NAME: sess_tok, CSRF_COOKIE_NAME: csrf_tok}
    if vault_priv_raw is not None:
        cookies[USER_VAULT_COOKIE_NAME] = crypto.wrap_session_vault_key(
            vault_priv_raw,
            account_id=account_id,
            token_version=1,
        )
    return cookies, {"X-CSRF-Token": csrf_tok}


def _admin_cookies(crypto: CryptoBox, clock: _FakeClock) -> tuple[dict[str, str], dict[str, str]]:
    sess_tok = crypto.sign_session(
        {"role": "admin", "sub": "admin", "tv": 1, "exp": int(clock().timestamp()) + 3600}
    )
    csrf_tok = crypto.issue_csrf_token()
    return {ADMIN_COOKIE_NAME: sess_tok, CSRF_COOKIE_NAME: csrf_tok}, {"X-CSRF-Token": csrf_tok}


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
            for needed in (
                "vehicle_jwt_enc",
                "vehicle_jwt_expire_at",
                "vehicle_snapshot_json",
                "auto_refresh_vehicle",
                "vehicle_refresh_interval_hours",
                "last_vehicle_check_at",
                "last_vehicle_check_status",
            ):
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
        priv_raw = _seed_account(self.db, self.crypto, self.clock)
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
            if "messageCount" in url:
                return _mock_resp({"code": "0", "data": {"unreadCount": 1}})
            return _mock_resp({"code": "0", "data": {}})

        http_sess.request.side_effect = _req
        http_sess.post.side_effect = lambda url, **kwargs: (
            _mock_resp({"code": "0", "data": {"accessToken": fake_jwt}})
            if "/user/auth/get/token" in url
            else _req("POST", url, **kwargs)
        )

        app = create_app(
            self.cfg,
            clock=self.clock,
            session_factory=lambda: http_sess,
            start_scheduler=False,
        )
        client = TestClient(app, base_url="https://testserver")
        cookies, csrf_hdr = _user_cookies(self.crypto, self.clock, vault_priv_raw=priv_raw)

        # 缺 CSRF 拒绝
        r_no_csrf = client.post("/api/account/vehicle/snapshot", cookies=cookies)
        self.assertEqual(r_no_csrf.status_code, 403)

        # 首次抓取：换票 + 落密文 JWT + 落用户 X25519 密文快照（车主本人可见完整参数，绝不泄露 JWT/密钥）
        r1 = client.post("/api/account/vehicle/snapshot", cookies=cookies, headers=csrf_hdr)
        self.assertEqual(r1.status_code, 200, r1.text)
        body1 = r1.json()
        self.assertEqual(body1["snapshot"]["gric"]["status"], "ok")
        self.assertEqual(body1["snapshot"]["gric"]["vehicle_status"]["energy"]["soc_pct"], 90.0)
        self.assertEqual(body1["snapshot"]["vehicles"][0]["vin"], raw_vin)
        self.assertEqual(body1["snapshot"]["gric"]["vehicle_status"]["position"]["latitude"], 31.2)
        dumped = json.dumps(body1, ensure_ascii=False)
        for leak in (fake_jwt, "AC_SECRET_001", gric_val):
            self.assertNotIn(leak, dumped)
        gric_token_calls = [c for c in http_sess.post.call_args_list if "/user/auth/get/token" in str(c.args[0])]
        self.assertEqual(len(gric_token_calls), 1)

        # 数据库中 vehicle_snapshot_json 必须为空，vehicle_snapshot_enc 为 uv1: 密文
        with self.db.connect() as c:
            db_row = c.execute("SELECT vehicle_snapshot_json, vehicle_snapshot_enc FROM accounts WHERE id='veh-acc-1'").fetchone()
            self.assertEqual(db_row["vehicle_snapshot_json"], "")
            self.assertTrue(db_row["vehicle_snapshot_enc"].startswith(f"{USER_VAULT_DATA_PREFIX}:"))

        # GET /api/account/me 携带 lky_user_vault Cookie 返回解密快照且零凭据泄露
        r_me = client.get("/api/account/me", cookies=cookies)
        self.assertEqual(r_me.status_code, 200, r_me.text)
        me_body = r_me.json()
        self.assertTrue(me_body["gric_configured"])
        self.assertFalse(me_body["vault_locked"])
        self.assertIsInstance(me_body["vehicle_snapshot"], dict)
        self.assertEqual(me_body["vehicle_snapshot"]["gric"]["status"], "ok")
        self.assertEqual(me_body["vehicle_snapshot"]["vehicles"][0]["vin"], raw_vin)
        me_dumped = json.dumps(me_body, ensure_ascii=False)
        for leak in (fake_jwt, "AC_SECRET_001", gric_val):
            self.assertNotIn(leak, me_dumped)

        # 冷却期内二次调用返回 429
        r_cd = client.post("/api/account/vehicle/snapshot", cookies=cookies, headers=csrf_hdr)
        self.assertEqual(r_cd.status_code, 429)

        # 冷却过期后再次调用复用数据库加密缓存的 JWT（不再 post get/token）
        self.clock.advance(65)
        r2 = client.post("/api/account/vehicle/snapshot", cookies=cookies, headers=csrf_hdr)
        self.assertEqual(r2.status_code, 200, r2.text)
        gric_token_calls2 = [c for c in http_sess.post.call_args_list if "/user/auth/get/token" in str(c.args[0])]
        self.assertEqual(len(gric_token_calls2), 1)

        # 确认手动登出领克后清空 vehicle_jwt_enc / vehicle_snapshot_enc / vehicle_snapshot_json / remote_control_logs_enc 但保留密钥对
        r_out = client.post("/api/account/lynkco/logout", cookies=cookies, headers=csrf_hdr)
        self.assertEqual(r_out.status_code, 200)
        with self.db.connect() as c:
            row = c.execute(
                "SELECT vehicle_jwt_enc, vehicle_jwt_expire_at, vehicle_snapshot_enc, vehicle_snapshot_json, remote_control_logs_enc, user_vault_pub_key FROM accounts WHERE id='veh-acc-1'"
            ).fetchone()
            self.assertEqual(row["vehicle_jwt_enc"], "")
            self.assertIsNone(row["vehicle_jwt_expire_at"])
            self.assertEqual(row["vehicle_snapshot_enc"], "")
            self.assertEqual(row["vehicle_snapshot_json"], "")
            self.assertEqual(row["remote_control_logs_enc"], "")
            self.assertTrue(bool(row["user_vault_pub_key"]))

    def test_static_html_js_csp_clean(self) -> None:
        idx_html = Path("server/static/index.html").read_text(encoding="utf-8")
        adm_html = Path("server/static/admin.html").read_text(encoding="utf-8")
        app_js = Path("server/static/app.js").read_text(encoding="utf-8")
        adm_js = Path("server/static/admin.js").read_text(encoding="utf-8")
        self.assertIn("btn-vehicle-refresh", idx_html)
        self.assertIn("set-auto-vehicle", idx_html)
        self.assertIn('id="tab-rc-quick"', idx_html)
        self.assertIn('id="tab-rc-climate"', idx_html)
        self.assertIn('id="tab-rc-departure"', idx_html)
        self.assertIn('id="rc-logs-viewport"', idx_html)
        self.assertIn('id="btn-rc-logs-refresh"', idx_html)
        self.assertIn('id="trips-analytics-card"', idx_html)
        self.assertIn('id="trips-chart-svg-wrap"', idx_html)
        self.assertIn("sec-gric-secret", adm_html)
        self.assertIn("btn-gric-auto-extract", adm_html)
        self.assertIn("gric-unseal-form", adm_html)
        self.assertIn('id="gric-extract-section"', adm_html)
        self.assertIn('id="gric-sysimg-api"', adm_html)
        self.assertIn('command="--copy"', adm_html)
        self.assertIn('commandfor="gric-pub-key-out"', adm_html)
        self.assertIn('commandfor="gric-nonce-out"', adm_html)
        self.assertIn('"#gric"', adm_js)
        self.assertIn("CommandEvent", adm_js)
        self.assertIn('"31"', adm_js)
        self.assertNotIn("onclick=", idx_html.lower())
        self.assertNotIn("onclick=", adm_html.lower())
        self.assertNotIn(".innerHTML", app_js)
        self.assertNotIn(".innerHTML", adm_js)

    def test_vehicle_periodic_scheduler_and_settings_validation(self) -> None:
        import asyncio

        _seed_account(self.db, self.crypto, self.clock)
        http_sess = MagicMock()

        def _req(method, url, **kwargs):
            if url.endswith("/app/car/afterSale/vehicleFile"):
                return _mock_resp({"code": "success", "data": [{"vin": "L6T79999X9P999999", "vehicleTypeName": "领克08"}]})
            return _mock_resp({"code": "success", "data": {}})

        http_sess.request.side_effect = _req
        app = create_app(
            self.cfg,
            clock=self.clock,
            session_factory=lambda: http_sess,
            start_scheduler=False,
        )
        client = TestClient(app, base_url="https://testserver")
        cookies, csrf_hdr = _user_cookies(self.crypto, self.clock)

        # 非法周期（1 小时）被 Pydantic 拒绝
        r_bad = client.put(
            "/api/account/settings",
            cookies=cookies,
            headers=csrf_hdr,
            json={"auto_refresh_vehicle": True, "vehicle_refresh_interval_hours": 1},
        )
        self.assertEqual(r_bad.status_code, 422)

        # 合法开启 6 小时定时刷新
        r_ok = client.put(
            "/api/account/settings",
            cookies=cookies,
            headers=csrf_hdr,
            json={"auto_refresh_vehicle": True, "vehicle_refresh_interval_hours": 6},
        )
        self.assertEqual(r_ok.status_code, 200, r_ok.text)
        self.assertTrue(r_ok.json()["auto_refresh_vehicle"])
        self.assertEqual(r_ok.json()["vehicle_refresh_interval_hours"], 6)

        # 避免 daily_tasks 到点干扰本次只测车辆刷新
        with self.db.transaction() as c:
            c.execute(
                "UPDATE accounts SET last_success_date = ? WHERE id = 'veh-acc-1'",
                (self.clock().strftime("%Y-%m-%d"),),
            )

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

        # 首次 tick 触发车辆刷新（零 run_logs）
        t1 = asyncio.run(sched.run_tick())
        self.assertEqual(t1["vehicle_due_count"], 1)
        self.assertEqual(t1["vehicle_executed"], 1)
        with self.db.connect() as c:
            self.assertEqual(c.execute("SELECT COUNT(*) FROM run_logs").fetchone()[0], 0)
            row = c.execute("SELECT last_vehicle_check_status FROM accounts WHERE id='veh-acc-1'").fetchone()
            self.assertEqual(row["last_vehicle_check_status"], "direct_only")

        # 1 小时后尚未满 6 小时间隔，跳过
        self.clock.advance(3600)
        t2 = asyncio.run(sched.run_tick())
        self.assertEqual(t2["vehicle_due_count"], 0)
        self.assertEqual(t2["vehicle_executed"], 0)

        # 再推进 5 小时 1 分钟后再次触发
        self.clock.advance(5 * 3600 + 60)
        t3 = asyncio.run(sched.run_tick())
        self.assertEqual(t3["vehicle_due_count"], 1)
        self.assertEqual(t3["vehicle_executed"], 1)

    def test_admin_gric_extract_l1_manual_and_l2_auto_poll(self) -> None:
        gh_pat = "github_pat_TEST_ENTROPY_0123456789ABCDEF"
        extracted_secret = "abcdef01234567899876543210fedcba"
        http_sess = MagicMock()
        app = create_app(
            self.cfg,
            clock=self.clock,
            session_factory=lambda: http_sess,
            start_scheduler=False,
        )
        client = TestClient(app, base_url="https://testserver")
        cookies, csrf_hdr = _admin_cookies(self.crypto, self.clock)

        # --- L1 免 Token 模式：生成公钥 -> 外部封包 -> 解密入库 ---
        r_m = client.post(
            "/api/admin/secrets/gric-extract/start",
            cookies=cookies,
            headers=csrf_hdr,
            json={"mode": "manual"},
        )
        self.assertEqual(r_m.status_code, 200, r_m.text)
        m_sess = r_m.json()["session"]
        self.assertEqual(m_sess["state"], "awaiting_paste")
        self.assertRegex(m_sess["job_nonce"], r"^[0-9a-f]{16}$")
        self.assertEqual(m_sess["sysimg_api"], "31")
        sealed_l1 = seal_gric_payload(
            m_sess["sealed_pub_key"],
            {"gricSecret": extracted_secret, "apkVersion": "4.3.3", "verifiedBy": "online_dual_probe_no_har"},
            job_nonce=m_sess["job_nonce"],
        )
        r_unseal = client.post(
            "/api/admin/secrets/gric-extract/unseal",
            cookies=cookies,
            headers=csrf_hdr,
            json={"sealed_envelope": sealed_l1},
        )
        self.assertEqual(r_unseal.status_code, 200, r_unseal.text)
        self.assertTrue(r_unseal.json()["secrets"]["has_gric_secret"])
        self.assertNotIn(extracted_secret, json.dumps(r_unseal.json()))
        self.assertEqual(self.secrets_svc.get_secrets()["gricSecret"], extracted_secret)

        # 重复解包应失败（内存私钥已销毁）
        r_replay = client.post(
            "/api/admin/secrets/gric-extract/unseal",
            cookies=cookies,
            headers=csrf_hdr,
            json={"sealed_envelope": sealed_l1},
        )
        self.assertEqual(r_replay.status_code, 400)

        # --- L2 一键云端模式：保存 PAT -> 派发 -> 轮询拉取加密 Artifact 自动入库 ---
        self.secrets_svc.save_manual({"clear_gric_secret": True})
        r_cfg = client.put(
            "/api/admin/secrets/gric-extract/config",
            cookies=cookies,
            headers=csrf_hdr,
            json={"github_repo": "zimiaonei/lynkco-shizuku-auto", "github_ref": "master", "github_pat": gh_pat},
        )
        self.assertEqual(r_cfg.status_code, 200, r_cfg.text)
        self.assertTrue(r_cfg.json()["config"]["has_github_pat"])
        self.assertNotIn(gh_pat, r_cfg.text)

        http_sess.post.return_value = _mock_resp({}, 204)
        r_auto = client.post(
            "/api/admin/secrets/gric-extract/start",
            cookies=cookies,
            headers=csrf_hdr,
            json={"mode": "auto"},
        )
        self.assertEqual(r_auto.status_code, 200, r_auto.text)
        a_sess = r_auto.json()["session"]
        self.assertEqual(a_sess["state"], "queued")
        self.assertEqual(a_sess["sysimg_api"], "31")
        self.assertRegex(a_sess["job_nonce"], r"^[0-9a-f]{16}$")
        self.assertTrue(a_sess["bg_polling"])

        secret_l2 = "1234567890abcdefabcdef0123456789"
        sealed_l2 = seal_gric_payload(
            a_sess["sealed_pub_key"],
            {"gricSecret": secret_l2, "apkVersion": "4.3.3", "verifiedBy": "online_dual_probe_no_har"},
            job_nonce=a_sess["job_nonce"],
        )
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w") as zf:
            zf.writestr(
                f"gric-sealed-{a_sess['job_nonce']}.json",
                json.dumps({"sealed_envelope": sealed_l2}),
            )
        zip_bytes = zbuf.getvalue()
        art_name = f"gric-sealed-{a_sess['job_nonce']}"
        created_iso = self.clock().isoformat()

        def _gh_get(url, **kwargs):
            if url.endswith("/runs"):
                return _mock_resp(
                    {
                        "workflow_runs": [
                            {
                                "id": 99001,
                                "created_at": created_iso,
                                "status": "completed",
                                "conclusion": "success",
                                "html_url": "https://github.com/zimiaonei/lynkco-shizuku-auto/actions/runs/99001",
                            }
                        ]
                    }
                )
            if url.endswith("/99001/artifacts"):
                return _mock_resp({"artifacts": [{"id": 771, "name": art_name, "size_in_bytes": len(zip_bytes)}]})
            if url.endswith("/artifacts/771/zip"):
                zr = MagicMock()
                zr.status_code = 200
                zr.content = zip_bytes
                return zr
            raise AssertionError(f"Unexpected GH GET: {url}")

        http_sess.get.side_effect = _gh_get
        http_sess.delete.return_value = _mock_resp({}, 204)

        r_poll = client.get("/api/admin/secrets/gric-extract/status?poll=1", cookies=cookies)
        self.assertEqual(r_poll.status_code, 200, r_poll.text)
        self.assertEqual(r_poll.json()["session"]["state"], "completed")
        self.assertNotIn(secret_l2, r_poll.text)
        self.assertNotIn(gh_pat, r_poll.text)
        self.assertEqual(self.secrets_svc.get_secrets()["gricSecret"], secret_l2)
        self.assertEqual(http_sess.delete.call_count, 1)
        app.state.gric_extract_svc.stop_background_poller()

    def test_admin_gric_extract_background_poller_and_single_sanitized_alert(self) -> None:
        gh_pat = "github_pat_BG_POLL_TEST_0123456789ABCDEF"
        secret_bg = "fedcba98765432100123456789abcdef"
        http_sess = MagicMock()
        app = create_app(
            self.cfg,
            clock=self.clock,
            session_factory=lambda: http_sess,
            start_scheduler=False,
        )
        svc = app.state.gric_extract_svc
        svc._bg_poll_interval_sec = 0.05
        tray_events: list[str] = []
        svc.set_result_callback(tray_events.append)
        alert_mock = MagicMock()
        svc.admin_alert = alert_mock

        client = TestClient(app, base_url="https://testserver")
        cookies, csrf_hdr = _admin_cookies(self.crypto, self.clock)
        r_cfg = client.put(
            "/api/admin/secrets/gric-extract/config",
            cookies=cookies,
            headers=csrf_hdr,
            json={"github_repo": "zimiaonei/lynkco-shizuku-auto", "github_ref": "master", "github_pat": gh_pat},
        )
        self.assertEqual(r_cfg.status_code, 200, r_cfg.text)

        created_iso = self.clock().isoformat()
        state_holder: dict[str, str] = {"pub": "", "nonce": "", "zip": ""}
        zip_holder: dict[str, bytes] = {}

        def _gh_get(url, **kwargs):
            if url.endswith("/runs"):
                return _mock_resp(
                    {
                        "workflow_runs": [
                            {
                                "id": 99002,
                                "created_at": created_iso,
                                "status": "completed",
                                "conclusion": "success",
                                "html_url": "https://github.com/zimiaonei/lynkco-shizuku-auto/actions/runs/99002",
                            }
                        ]
                    }
                )
            if url.endswith("/99002/artifacts"):
                art_name = f"gric-sealed-{state_holder['nonce']}"
                zb = zip_holder.get("bytes", b"")
                return _mock_resp({"artifacts": [{"id": 882, "name": art_name, "size_in_bytes": len(zb)}]})
            if url.endswith("/artifacts/882/zip"):
                zr = MagicMock()
                zr.status_code = 200
                zr.content = zip_holder.get("bytes", b"")
                return zr
            raise AssertionError(f"Unexpected GH GET: {url}")

        http_sess.post.return_value = _mock_resp({}, 204)
        http_sess.get.side_effect = _gh_get
        http_sess.delete.return_value = _mock_resp({}, 204)

        try:
            # 预先将默认返回设为空；先启动会话获得 pub/nonce 再构建密文包
            r_start = client.post(
                "/api/admin/secrets/gric-extract/start",
                cookies=cookies,
                headers=csrf_hdr,
                json={"mode": "auto", "sysimg_api": "34"},
            )
            self.assertEqual(r_start.status_code, 200, r_start.text)
            sess = r_start.json()["session"]
            self.assertEqual(sess["sysimg_api"], "34")
            self.assertRegex(sess["job_nonce"], r"^[0-9a-f]{16}$")
            state_holder["pub"] = sess["sealed_pub_key"]
            state_holder["nonce"] = sess["job_nonce"]
            sealed_bg = seal_gric_payload(
                sess["sealed_pub_key"],
                {"gricSecret": secret_bg, "apkVersion": "4.3.3", "verifiedBy": "online_dual_probe_no_har"},
                job_nonce=sess["job_nonce"],
            )
            zbuf = io.BytesIO()
            with zipfile.ZipFile(zbuf, "w") as zf:
                zf.writestr(
                    f"gric-sealed-{sess['job_nonce']}.json",
                    json.dumps({"sealed_envelope": sealed_bg}),
                )
            zip_holder["bytes"] = zbuf.getvalue()

            # 不手动调用 /status?poll=1，等待后台线程自动回收与告警
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                if alert_mock.send_alert.call_count >= 1 and tray_events:
                    break
                time.sleep(0.03)

            st = svc.get_status(poll=False)
            self.assertEqual(st["session"]["state"], "completed")
            self.assertFalse(st["session"]["bg_polling"])
            self.assertEqual(self.secrets_svc.get_secrets()["gricSecret"], secret_bg)
            self.assertEqual(http_sess.delete.call_count, 1)
            self.assertEqual(alert_mock.send_alert.call_count, 1)
            call_args = alert_mock.send_alert.call_args.args
            combined_alert = f"{call_args[0]} {call_args[1]}"
            self.assertNotIn(secret_bg, combined_alert)
            self.assertNotIn(gh_pat, combined_alert)
            self.assertEqual(len(tray_events), 1)
            self.assertNotIn(secret_bg, tray_events[0])
        finally:
            svc.stop_background_poller()

    def test_gzip_static_assets_and_secrets_cache_and_vault_unsealer_parity(self) -> None:
        from server.crypto import (
            UserVaultUnsealer,
            generate_user_vault_keypair,
            seal_user_vault_data,
            unseal_user_vault_data,
        )

        app = create_app(self.cfg, clock=self.clock, start_scheduler=False)
        with TestClient(app, base_url="https://lynkco.example.com") as client:
            resp = client.get("/static/app.js", headers={"Accept-Encoding": "gzip"})
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.headers.get("Content-Encoding"), "gzip")
            self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(resp.headers.get("Cache-Control"), "no-cache")
            self.assertIn("Content-Security-Policy", resp.headers)

        # AppSecretsService cache invalidates immediately on direct DB overwrite
        self.secrets_svc.save_manual({"nativeAppKey": "k_old", "nativeAppSecret": "s_old"})
        self.assertEqual(self.secrets_svc.get_secrets()["nativeAppKey"], "k_old")
        new_enc = self.crypto.encrypt_field(
            json.dumps({"nativeAppKey": "k_new", "nativeAppSecret": "s_new"}),
            table="system_secrets",
            record_id="1",
            column="secrets_enc",
        )
        with self.db.transaction() as conn:
            conn.execute("UPDATE system_secrets SET secrets_enc = ? WHERE id = 1", (new_enc,))
        self.assertEqual(self.secrets_svc.get_secrets()["nativeAppKey"], "k_new")

        # UserVaultUnsealer produces exact parity with unseal_user_vault_data
        priv_raw, pub_b64 = generate_user_vault_keypair()
        c1 = seal_user_vault_data(pub_b64, '{"snap":1}', account_id="acc-p", column="vehicle_snapshot_enc")
        c2 = seal_user_vault_data(pub_b64, '[{"a":1}]', account_id="acc-p", column="remote_control_logs_enc")
        unsealer = UserVaultUnsealer(priv_raw)
        self.assertEqual(
            unsealer.unseal(c1, account_id="acc-p", column="vehicle_snapshot_enc"),
            unseal_user_vault_data(priv_raw, c1, account_id="acc-p", column="vehicle_snapshot_enc"),
        )
        self.assertEqual(
            unsealer.unseal(c2, account_id="acc-p", column="remote_control_logs_enc"),
            unseal_user_vault_data(priv_raw, c2, account_id="acc-p", column="remote_control_logs_enc"),
        )


if __name__ == "__main__":
    unittest.main()
