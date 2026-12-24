# -*- coding: utf-8 -*-
"""售后服务券服务端数据库迁移、API、执行器、调度器与静态安全离线测试。"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import MagicMock

from fastapi.testclient import TestClient

from server.config import SHANGHAI_TZ, ServerConfig, load_server_config
from server.crypto import CryptoBox
from server.db import Database
from server.legal import LEGAL_VERSION
from server.main import create_app
from server.routers import CSRF_COOKIE_NAME, USER_COOKIE_NAME
from server.services.admin_alert import AdminAlertService
from server.services.app_secrets import AppSecretsService
from server.services.errors import encrypt_account_credentials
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


def _mock_resp(payload: dict, status_code: int = 200) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = {}
    resp.json.return_value = payload
    resp.text = json.dumps(payload, ensure_ascii=False)
    resp.raise_for_status.return_value = None
    return resp


def _make_config(tmp_path: Path, **overrides: str) -> ServerConfig:
    env = {
        "RUN_MODE": "self_hosted",
        "SERVER_MASTER_KEY": (bytes([0x66]) * 32).hex(),
        "SERVER_ADMIN_TOKEN": "AdminToken_Coupon_Test_Entropy_1234",
        "SERVER_DATA_DIR": str(tmp_path / "data"),
        "MAX_ACCOUNTS": "10",
        "COOKIE_SECURE": "true",
        "MANUAL_COOLDOWN_SEC": "60",
        "MANUAL_DAILY_LIMIT": "5",
        "REQUIRE_INVITE_CODE": "false",
    }
    env.update(overrides)
    return load_server_config(env)


def _coupon_item(cid: int, code: str, name: str, *, get_type: int = 1, integral: int = 0, btn: str = "立即领取") -> dict:
    return {
        "id": cid,
        "couponCode": code,
        "couponProductName": name,
        "showInterestsDesc": "100元",
        "couponGetType": get_type,
        "integralNumber": integral,
        "realReceFlag": True,
        "validStartAt": 1798732800000,
        "validEndAt": 1830268799000,
        "couponStatusModel": {"flagOfAlreadyGet": False, "flagOfGet": True, "statusOfGet": 2, "countOfGet": 100},
        "couponDisplayModel": {
            "buttonType": 1,
            "buttonEnabled": True,
            "buttonText": btn,
            "badgeType": 0,
            "displayStatus": 2,
            "remainCount": 100,
        },
    }


def _seed_account(
    db: Database,
    crypto: CryptoBox,
    *,
    account_id: str,
    login_label: str = "user_coupon",
    password: str = "StrongPass123",
    token: str = "bearerCACHED_TOK_001",
    refresh_token: str = "bearerRT_001",
    device_id: str = "DEV-COUPON-001",
    token_expire_at: int = 1900000000000,
    bark_key: str = "bark_test_key_coupon_12345",
    auto_coupon: int = 0,
    interval_hours: int = 24,
    last_coupon_check_at: str | None = None,
    last_success_date: str | None = "2026-12-24",
    assigned_minute: int = 1380,
) -> str:
    now_iso = "2026-12-24T10:00:00+08:00"
    tok_enc, rt_enc, dev_enc = encrypt_account_credentials(
        crypto,
        account_id,
        token=token,
        refresh_token=refresh_token,
        device_id=device_id,
    )
    notify_enc = ""
    if bark_key:
        notify_enc = crypto.encrypt_field(
            json.dumps({"barkKey": bark_key}, separators=(",", ":")),
            table="accounts",
            record_id=account_id,
            column="notify_config_enc",
        )
    pw_hash = crypto.hash_password(password)
    with db.transaction() as conn:
        conn.execute(
            """
            INSERT INTO accounts (
                id, login_type, login_id_hash, lynkco_user_id_hash, mobile_verified,
                display_label, password_hash, token_version,
                token_enc, refresh_token_enc, device_id_enc, token_expire_at, refresh_expire_at,
                notify_config_enc, do_share, energy_delay_sec,
                auto_claim_aftersale_coupon, aftersale_coupon_interval_hours, last_coupon_check_at,
                schedule_window, assigned_minute_of_day, status,
                last_success_date, legal_accepted_version, legal_accepted_at, created_at, updated_at
            ) VALUES (?, 'json', ?, ?, 0, ?, ?, 1, ?, ?, ?, ?, 1902000000000, ?, 1, 0, ?, ?, ?, 'early_morning', ?, 'active', ?, ?, ?, ?, ?)
            """,
            (
                account_id,
                crypto.blind_index("login", login_label),
                crypto.blind_index("uid", account_id),
                login_label,
                pw_hash,
                tok_enc,
                rt_enc,
                dev_enc,
                token_expire_at,
                notify_enc,
                auto_coupon,
                interval_hours,
                last_coupon_check_at,
                assigned_minute,
                last_success_date,
                LEGAL_VERSION,
                now_iso,
                now_iso,
                now_iso,
            ),
        )
    return account_id


class TestAftersaleCouponServerIntegration(unittest.TestCase):
    def setUp(self) -> None:
        common.clear_registered_secrets()
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmpdir.name)
        self.clock = _FakeClock(datetime(2026, 12, 24, 10, 0, 0, tzinfo=SHANGHAI_TZ))

    def tearDown(self) -> None:
        common.clear_registered_secrets()
        self._tmpdir.cleanup()

    def test_legacy_db_migration_adds_coupon_columns(self) -> None:
        db_path = self.tmp_path / "legacy.db"
        conn = sqlite3.connect(str(db_path))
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
                token_expire_at INTEGER,
                refresh_expire_at INTEGER,
                notify_config_enc TEXT NOT NULL DEFAULT '',
                do_share INTEGER NOT NULL DEFAULT 1,
                energy_delay_sec INTEGER NOT NULL DEFAULT 5,
                schedule_window TEXT NOT NULL DEFAULT 'early_morning',
                assigned_minute_of_day INTEGER NOT NULL,
                status TEXT NOT NULL DEFAULT 'active',
                auth_invalid_reason TEXT NOT NULL DEFAULT '',
                auth_invalid_notified INTEGER NOT NULL DEFAULT 0,
                last_success_date TEXT,
                retry_after_ts INTEGER,
                retry_date TEXT,
                last_point TEXT,
                last_growth_level TEXT,
                last_growth_value TEXT,
                last_continue_days INTEGER,
                last_run_at TEXT,
                last_run_status TEXT,
                invite_code_id INTEGER,
                legal_accepted_version TEXT NOT NULL,
                legal_accepted_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.commit()
        conn.close()

        db = Database(db_path)
        db.init_schema()
        with db.connect() as c:
            cols = {str(r["name"]) for r in c.execute("PRAGMA table_info(accounts)").fetchall()}
        self.assertTrue(
            {
                "auto_claim_aftersale_coupon",
                "aftersale_coupon_interval_hours",
                "last_coupon_check_at",
                "last_coupon_check_status",
                "last_coupon_check_summary",
                "aftersale_coupon_state_json",
            }.issubset(cols)
        )

    def test_api_settings_check_claim_and_refresh_retry(self) -> None:
        calls: dict[str, list[str]] = {"receive": [], "bark": [], "refresh": []}
        state = {"expire_first_token": True, "catalog_count": 2}

        def make_session() -> MagicMock:
            sess = MagicMock()

            def fake_request(method: str, url: str, params=None, headers=None, **kwargs):
                tok = str((headers or {}).get("token") or "")
                if "/auth/login/refresh" in url:
                    calls["refresh"].append(url)
                    return _mock_resp(
                        {
                            "code": "success",
                            "data": {
                                "centerTokenDto": {
                                    "token": "bearerNEW_ROTATED_TOK",
                                    "refreshToken": "bearerNEW_ROTATED_RT",
                                    "expireAt": 1900000000000,
                                    "refreshExpireAt": 1902000000000,
                                }
                            },
                        }
                    )
                if state["expire_first_token"] and tok == "bearerCACHED_TOK_001":
                    state["expire_first_token"] = False
                    return _mock_resp({"code": "user-login-invalid-expired", "message": "登录已过期"})
                if url.endswith("/app/coupon/type/list"):
                    return _mock_resp(
                        {
                            "code": "success",
                            "data": [{"id": 186, "categoryName": "售后服务", "couponCount": state["catalog_count"], "isDelete": 0}],
                        }
                    )
                if url.endswith("/app/coupon/list"):
                    items = [
                        _coupon_item(1001, "C1001", "27年雨刮免费券"),
                        _coupon_item(1002, "C1002", "积分兑换保养券", get_type=2, integral=500, btn="500Co积分兑换"),
                    ]
                    return _mock_resp(
                        {"code": "success", "data": {"total": "2", "displayModelSwitch": True, "data": items}}
                    )
                if url.endswith("/app/coupon/receive"):
                    calls["receive"].append(str((params or {}).get("couponId")))
                    return _mock_resp({"code": "success", "message": "OK"})
                raise AssertionError(f"Unexpected request: {method} {url}")

            def fake_get(url: str, **kwargs):
                if "api.day.app" in url:
                    calls["bark"].append(url)
                    return _mock_resp({"code": 200, "message": "success"})
                return fake_request("GET", url, **kwargs)

            sess.request.side_effect = fake_request
            sess.get.side_effect = fake_get
            return sess

        cfg = _make_config(self.tmp_path)
        app = create_app(cfg, session_factory=make_session, clock=self.clock, start_scheduler=False)
        app.state.secrets_svc.save_manual(
            {"nativeAppKey": "204644386", "nativeAppSecret": "TestSecret_Server_Coupon_0001"}
        )
        aid = _seed_account(app.state.db, app.state.crypto, account_id="acc-coupon-api-1")

        client = TestClient(app, base_url="https://testserver")
        r_home = client.get("/")
        self.assertEqual(r_home.status_code, 200)
        csrf = r_home.cookies.get(CSRF_COOKIE_NAME)
        self.assertTrue(csrf)
        headers = {"Origin": "https://testserver", "X-CSRF-Token": csrf}

        # 登录平台账号（跳过在线 probe 以独立测售后券接口）
        user_cookie = app.state.crypto.sign_session(
            {
                "role": "user",
                "sub": aid,
                "tv": 1,
                "exp": int(self.clock().timestamp()) + 3600,
            }
        )
        client.cookies.set(USER_COOKIE_NAME, user_cookie)

        # 未带 CSRF 应 403
        r_no_csrf = client.post("/api/account/coupons/aftersale/check")
        self.assertEqual(r_no_csrf.status_code, 403)

        # 非法巡检周期应 422
        r_bad_interval = client.put(
            "/api/account/settings",
            json={"aftersale_coupon_interval_hours": 10},
            headers=headers,
        )
        self.assertEqual(r_bad_interval.status_code, 422)

        # 合法开启售后券自动领取 + 12h 周期
        r_set = client.put(
            "/api/account/settings",
            json={"auto_claim_aftersale_coupon": True, "aftersale_coupon_interval_hours": 12},
            headers=headers,
        )
        self.assertEqual(r_set.status_code, 200)
        me = r_set.json()
        self.assertTrue(me["auto_claim_aftersale_coupon"])
        self.assertEqual(me["aftersale_coupon_interval_hours"], 12)
        self.assertNotIn("bark_test_key_coupon_12345", json.dumps(me))

        # 只读检查：遇 user-login-invalid-expired 自动强刷并原子回写新 token，零领取、零推送、零日志
        r_check = client.post("/api/account/coupons/aftersale/check", headers=headers)
        self.assertEqual(r_check.status_code, 200, r_check.text)
        chk = r_check.json()
        self.assertEqual(chk["mode"], "coupon_check")
        self.assertEqual(chk["write_calls"], 0)
        self.assertEqual(chk["counts"]["claimable_free"], 1)
        self.assertEqual(chk["counts"]["skipped_paid"], 1)
        self.assertEqual(len(calls["refresh"]), 1)
        self.assertEqual(len(calls["receive"]), 0)
        self.assertEqual(len(calls["bark"]), 0)
        self.assertGreater(chk["cooldown"]["retry_after_sec"], 0)
        self.assertEqual(client.get("/api/account/logs").json()["logs"], [])

        # 验证 DB 中 Token 已轮换
        with app.state.db.connect() as conn:
            row = conn.execute("SELECT token_enc FROM accounts WHERE id = ?", (aid,)).fetchone()
        rotated = app.state.crypto.decrypt_field(
            row["token_enc"], table="accounts", record_id=aid, column="token_enc"
        )
        self.assertEqual(rotated, "bearerNEW_ROTATED_TOK")

        # 冷却期内重复检查应 429
        self.assertEqual(client.post("/api/account/coupons/aftersale/check", headers=headers).status_code, 429)

        # 立即检查并领取：只领免费券 1001，不领积分券 1002，发送 1 次 Bark 通知，写入 1 条 run_logs
        r_claim = client.post("/api/account/coupons/aftersale/claim", headers=headers)
        self.assertEqual(r_claim.status_code, 200, r_claim.text)
        clm = r_claim.json()
        self.assertEqual(clm["outcome_kind"], "claimed")
        self.assertEqual(calls["receive"], ["1001"])
        self.assertEqual(len(calls["bark"]), 1)
        self.assertEqual(clm["total_claimed_count"], 1)
        logs = client.get("/api/account/logs").json()["logs"]
        self.assertEqual(len(logs), 1)
        self.assertEqual(logs[0]["status"], "coupon_claimed")

        # 冷却结束后再次领取：seen_ids 记住 1001，0 次 receive，0 次新 Bark
        self.clock.advance(65)
        r_claim2 = client.post("/api/account/coupons/aftersale/claim", headers=headers)
        self.assertEqual(r_claim2.status_code, 200)
        self.assertEqual(r_claim2.json()["outcome_kind"], "no_new")
        self.assertEqual(calls["receive"], ["1001"])
        self.assertEqual(len(calls["bark"]), 1)

    def test_scheduler_periodic_coupon_quiet_no_new_claim_and_gateway_backoff(self) -> None:
        env = {"receive": [], "bark": [], "mode": "no_new"}

        def make_session() -> MagicMock:
            sess = MagicMock()

            def fake_request(method: str, url: str, params=None, **kwargs):
                if env["mode"] == "gateway_502":
                    return _mock_resp({"code": "error", "message": "Bad Gateway"}, status_code=502)
                if url.endswith("/app/coupon/type/list"):
                    cnt = 1 if env["mode"] == "new_voucher" else 0
                    return _mock_resp(
                        {"code": "success", "data": [{"id": 186, "categoryName": "售后服务", "couponCount": cnt, "isDelete": 0}]}
                    )
                if url.endswith("/app/coupon/list"):
                    return _mock_resp(
                        {"code": "success", "data": {"total": "1", "displayModelSwitch": True, "data": [_coupon_item(2001, "C2001", "新上架售后雨刮券")]}}
                    )
                if url.endswith("/app/coupon/receive"):
                    env["receive"].append(str((params or {}).get("couponId")))
                    return _mock_resp({"code": "success", "message": "OK"})
                raise AssertionError(f"Unexpected call: {url}")

            def fake_get(url: str, **kwargs):
                if "api.day.app" in url:
                    env["bark"].append(url)
                    return _mock_resp({"code": 200, "message": "success"})
                return fake_request("GET", url, **kwargs)

            sess.request.side_effect = fake_request
            sess.get.side_effect = fake_get
            return sess

        cfg = _make_config(self.tmp_path, RUN_MODE="self_hosted")
        db = Database(cfg.db_path)
        db.init_schema(default_settings={"scheduler_paused": "0"})
        crypto = CryptoBox(cfg.master_key_bytes)
        secrets_svc = AppSecretsService(db, crypto, clock=self.clock)
        secrets_svc.save_manual({"nativeAppKey": "204644386", "nativeAppSecret": "TestSecret_Sched_0001"})
        admin_alert = AdminAlertService(cfg)
        executor = TaskExecutor(cfg, db, crypto, secrets_svc, clock=self.clock, session_factory=make_session)
        scheduler = StaggeredScheduler(cfg, db, executor, admin_alert, clock=self.clock)

        _seed_account(db, crypto, account_id="acc-off", login_label="user_off", auto_coupon=0, interval_hours=6)
        _seed_account(db, crypto, account_id="acc-on", login_label="user_on", auto_coupon=1, interval_hours=6)

        # 1. 初次巡检：只跑开启的账号；无新券时 0 receive / 0 bark / 0 run_logs
        t1 = asyncio.run(scheduler.run_tick())
        self.assertEqual(t1["coupon_due_count"], 1)
        self.assertEqual(t1["coupon_executed"], 1)
        self.assertEqual(env["receive"], [])
        self.assertEqual(env["bark"], [])
        with db.connect() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM run_logs").fetchone()[0], 0)

        # 2. 未满 6 小时不重复触发
        self.clock.advance(5 * 3600)
        t2 = asyncio.run(scheduler.run_tick())
        self.assertEqual(t2["coupon_due_count"], 0)

        # 3. 满 6 小时且新券上架：自动领取并通知 + 写 run_logs
        self.clock.advance(3600 + 5)
        env["mode"] = "new_voucher"
        t3 = asyncio.run(scheduler.run_tick())
        self.assertEqual(t3["coupon_due_count"], 1)
        self.assertEqual(t3["coupon_executed"], 1)
        self.assertEqual(env["receive"], ["2001"])
        self.assertEqual(len(env["bark"]), 1)
        with db.connect() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM run_logs").fetchone()[0], 1)

        # 4. 满 6 小时遇网关 502：账号保持 active，写入 30 分钟退避（retry_after_ts）
        self.clock.advance(6 * 3600 + 5)
        env["mode"] = "gateway_502"
        t4 = asyncio.run(scheduler.run_tick())
        self.assertEqual(t4["coupon_executed"], 1)
        with db.connect() as conn:
            row = conn.execute("SELECT status, last_coupon_check_status, aftersale_coupon_state_json FROM accounts WHERE id = 'acc-on'").fetchone()
        self.assertEqual(row["status"], "active")
        self.assertEqual(row["last_coupon_check_status"], "failed")
        st_obj = json.loads(row["aftersale_coupon_state_json"])
        self.assertIsNotNone(st_obj["retry_after_ts"])

        # 退避期间不重跑；满 30 分钟恢复重试
        self.clock.advance(10 * 60)
        self.assertEqual(asyncio.run(scheduler.run_tick())["coupon_due_count"], 0)
        self.clock.advance(21 * 60)
        env["mode"] = "no_new"
        t5 = asyncio.run(scheduler.run_tick())
        self.assertEqual(t5["coupon_due_count"], 1)
        self.assertEqual(t5["coupon_executed"], 1)

    def test_static_html_js_csp_and_ids(self) -> None:
        html_path = Path(__file__).resolve().parents[1] / "static" / "index.html"
        js_path = Path(__file__).resolve().parents[1] / "static" / "app.js"
        html = html_path.read_text(encoding="utf-8")
        js = js_path.read_text(encoding="utf-8")

        for dom_id in (
            "coupon-auto-pill",
            "coupon-total-claimed",
            "coupon-last-summary",
            "btn-coupon-check",
            "btn-coupon-claim",
            "set-auto-coupon",
            "set-coupon-interval",
        ):
            self.assertIn(dom_id, html)
            self.assertIn(dom_id, js)

        self.assertNotIn("onclick=", html.lower())
        self.assertNotIn("innerHTML", js)
        self.assertIn("<fieldset", html)
        self.assertIn("<legend>", html)
