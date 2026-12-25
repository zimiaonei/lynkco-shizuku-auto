# -*- coding: utf-8 -*-
"""用户私钥加密隐私库（X25519 + scrypt + AES-256-GCM）、DB 迁移、远控 50 秒免责声明与会话 Cookie 离线单测。"""
from __future__ import annotations

import base64
import json
from pathlib import Path
import sqlite3
import tempfile
from types import SimpleNamespace
import unittest

from fastapi import Response

from src.lynkco import common


def _make_b64_key(seed_byte: int = 0x3A) -> str:
    return base64.b64encode(bytes([seed_byte]) * 32).decode("ascii")


def _flip_b64_char(segment: str) -> str:
    # 翻转首字符以破坏编码字节但保持合法 URL-safe Base64 字符集
    replacement = "B" if segment[0] != "B" else "C"
    return replacement + segment[1:]


class TestUserVaultCryptoAndStorage(unittest.TestCase):
    def setUp(self) -> None:
        common.clear_registered_secrets()
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmpdir.name)

    def tearDown(self) -> None:
        common.clear_registered_secrets()
        self._tmpdir.cleanup()

    def test_keypair_and_password_wrap_unwrap_with_aad_protection(self) -> None:
        from server.crypto import (
            USER_VAULT_KEY_PREFIX,
            generate_user_vault_keypair,
            unwrap_user_vault_private_key,
            wrap_user_vault_private_key,
        )

        priv1, pub1 = generate_user_vault_keypair()
        priv2, pub2 = generate_user_vault_keypair()
        self.assertEqual(len(priv1), 32)
        self.assertEqual(len(priv2), 32)
        self.assertNotEqual(priv1, priv2)
        self.assertNotEqual(pub1, pub2)
        self.assertIsInstance(pub1, str)

        wrapped_a = wrap_user_vault_private_key(priv1, "UserPass_Strong#2026", account_id="acc-001")
        wrapped_b = wrap_user_vault_private_key(priv1, "UserPass_Strong#2026", account_id="acc-001")
        self.assertTrue(wrapped_a.startswith(f"{USER_VAULT_KEY_PREFIX}:"))
        self.assertEqual(len(wrapped_a.split(":")), 4)
        self.assertNotEqual(wrapped_a, wrapped_b)  # 随机盐与随机 Nonce

        recovered = unwrap_user_vault_private_key(
            wrapped_a,
            "UserPass_Strong#2026",
            account_id="acc-001",
        )
        self.assertEqual(recovered, priv1)

        # 错误密码必须抛 ValueError
        with self.assertRaises(ValueError):
            unwrap_user_vault_private_key(wrapped_a, "WrongPassword#2026", account_id="acc-001")

        # 跨账号 AAD 篡改必须抛 ValueError
        with self.assertRaises(ValueError):
            unwrap_user_vault_private_key(wrapped_a, "UserPass_Strong#2026", account_id="acc-002")

        # 篡改密文、Nonce、盐或前缀均必须抛 ValueError
        prefix, salt_b64, nonce_b64, ct_b64 = wrapped_a.split(":")
        for tampered in (
            f"vk2:{salt_b64}:{nonce_b64}:{ct_b64}",
            f"{prefix}:{_flip_b64_char(salt_b64)}:{nonce_b64}:{ct_b64}",
            f"{prefix}:{salt_b64}:{_flip_b64_char(nonce_b64)}:{ct_b64}",
            f"{prefix}:{salt_b64}:{nonce_b64}:{_flip_b64_char(ct_b64)}",
            f"{prefix}:{salt_b64}:{nonce_b64}",
            "",
        ):
            with self.assertRaises(ValueError):
                unwrap_user_vault_private_key(tampered, "UserPass_Strong#2026", account_id="acc-001")

        # 非法入参长度校验
        with self.assertRaises(ValueError):
            wrap_user_vault_private_key(b"too-short", "UserPass_Strong#2026", account_id="acc-001")
        with self.assertRaises(ValueError):
            wrap_user_vault_private_key(priv1, "", account_id="acc-001")
        with self.assertRaises(ValueError):
            wrap_user_vault_private_key(priv1, "UserPass_Strong#2026", account_id="")

    def test_seal_unseal_unicode_large_json_and_admin_master_key_cannot_decrypt(self) -> None:
        from server.crypto import (
            CryptoBox,
            USER_VAULT_DATA_PREFIX,
            decode_master_key,
            generate_user_vault_keypair,
            seal_user_vault_data,
            unseal_user_vault_data,
            wrap_user_vault_private_key,
        )

        priv_user, pub_user = generate_user_vault_keypair()
        priv_other, _ = generate_user_vault_keypair()

        # 空串保持空串
        self.assertEqual(
            seal_user_vault_data(pub_user, "", account_id="acc-1", column="vehicle_snapshot_enc"),
            "",
        )
        self.assertEqual(
            unseal_user_vault_data(priv_user, "", account_id="acc-1", column="vehicle_snapshot_enc"),
            "",
        )

        large_payload = json.dumps(
            {
                "vin": "L6T79T2E5NL000001",
                "plate": "沪A·领克08",
                "gps": {"lat": 31.230416, "lng": 121.473701, "address": "上海市黄浦区人民大道200号🚗"},
                "driving_logs": [
                    {
                        "trip_id": f"trip-{i:04d}",
                        "origin": "浦东新区张江科学城",
                        "dest": "徐汇滨江绿地中心",
                        "distance_km": round(12.3 + i * 0.1, 2),
                        "energy_kwh": 2.45,
                    }
                    for i in range(120)
                ],
            },
            ensure_ascii=False,
        )
        self.assertGreater(len(large_payload.encode("utf-8")), 16 * 1024)

        sealed_a = seal_user_vault_data(
            pub_user,
            large_payload,
            account_id="acc-1",
            column="vehicle_snapshot_enc",
        )
        sealed_b = seal_user_vault_data(
            pub_user,
            large_payload,
            account_id="acc-1",
            column="vehicle_snapshot_enc",
        )
        self.assertTrue(sealed_a.startswith(f"{USER_VAULT_DATA_PREFIX}:"))
        self.assertEqual(len(sealed_a.split(":")), 4)
        self.assertNotEqual(sealed_a, sealed_b)  # 每次随机临时密钥对与 Nonce

        self.assertEqual(
            unseal_user_vault_data(
                priv_user,
                sealed_a,
                account_id="acc-1",
                column="vehicle_snapshot_enc",
            ),
            large_payload,
        )

        # 错误私钥、跨账号 AAD、跨列 AAD 均必须失败
        with self.assertRaises(ValueError):
            unseal_user_vault_data(
                priv_other,
                sealed_a,
                account_id="acc-1",
                column="vehicle_snapshot_enc",
            )
        with self.assertRaises(ValueError):
            unseal_user_vault_data(
                priv_user,
                sealed_a,
                account_id="acc-2",
                column="vehicle_snapshot_enc",
            )
        with self.assertRaises(ValueError):
            unseal_user_vault_data(
                priv_user,
                sealed_a,
                account_id="acc-1",
                column="remote_control_logs_enc",
            )

        # 篡改临时公钥、Nonce、密文或前缀均必须失败
        prefix, epk_b64, nonce_b64, ct_b64 = sealed_a.split(":")
        for tampered in (
            f"uv2:{epk_b64}:{nonce_b64}:{ct_b64}",
            f"{prefix}:{_flip_b64_char(epk_b64)}:{nonce_b64}:{ct_b64}",
            f"{prefix}:{epk_b64}:{_flip_b64_char(nonce_b64)}:{ct_b64}",
            f"{prefix}:{epk_b64}:{nonce_b64}:{_flip_b64_char(ct_b64)}",
            f"{prefix}:{epk_b64}:{nonce_b64}",
        ):
            with self.assertRaises(ValueError):
                unseal_user_vault_data(
                    priv_user,
                    tampered,
                    account_id="acc-1",
                    column="vehicle_snapshot_enc",
                )

        # 证明持有 SERVER_MASTER_KEY 的管理员与 CryptoBox 无法解密 uv1 密文
        master_key_bytes = decode_master_key(_make_b64_key(0x99))
        admin_box = CryptoBox(master_key_bytes)
        with self.assertRaises(ValueError):
            admin_box.decrypt_field(
                sealed_a,
                table="accounts",
                record_id="acc-1",
                column="vehicle_snapshot_enc",
            )
        # 即便尝试把 SERVER_MASTER_KEY 当作用户 X25519 私钥也绝无法解密
        with self.assertRaises(ValueError):
            unseal_user_vault_data(
                master_key_bytes,
                sealed_a,
                account_id="acc-1",
                column="vehicle_snapshot_enc",
            )
        # 即使尝试把 SERVER_MASTER_KEY 的 Base64 文本当作用户密码，也无法解包 vk1 私钥
        wrapped_priv = wrap_user_vault_private_key(priv_user, "OnlyUserKnowsThis!", account_id="acc-1")
        with self.assertRaises(ValueError):
            from server.crypto import unwrap_user_vault_private_key

            unwrap_user_vault_private_key(wrapped_priv, _make_b64_key(0x99), account_id="acc-1")

    def test_session_vault_cookie_wrap_unwrap_and_token_version_rotation(self) -> None:
        from server.crypto import CryptoBox, decode_master_key, generate_user_vault_keypair
        from server.routers import (
            USER_COOKIE_NAME,
            USER_VAULT_COOKIE_NAME,
            clear_user_session_cookie,
            clear_user_vault_cookie,
            get_user_vault_private_key,
            set_user_vault_cookie,
        )

        box1 = CryptoBox(decode_master_key(_make_b64_key(0x41)))
        box2 = CryptoBox(decode_master_key(_make_b64_key(0x42)))
        priv_raw, _ = generate_user_vault_keypair()

        cookie_val = box1.wrap_session_vault_key(priv_raw, account_id="acc-42", token_version=3)
        self.assertTrue(cookie_val.startswith("sv1:"))
        self.assertEqual(
            box1.unwrap_session_vault_key(cookie_val, account_id="acc-42", token_version=3),
            priv_raw,
        )

        # token_version 轮换（例如修改密码/吊销会话）立即失效
        self.assertIsNone(
            box1.unwrap_session_vault_key(cookie_val, account_id="acc-42", token_version=4)
        )
        # 跨账号、跨主密钥、篡改、空串/非法格式均安全返回 None
        self.assertIsNone(
            box1.unwrap_session_vault_key(cookie_val, account_id="acc-99", token_version=3)
        )
        self.assertIsNone(
            box2.unwrap_session_vault_key(cookie_val, account_id="acc-42", token_version=3)
        )
        prefix, nonce_b64, ct_b64 = cookie_val.split(":")
        self.assertIsNone(
            box1.unwrap_session_vault_key(
                f"{prefix}:{nonce_b64}:{_flip_b64_char(ct_b64)}",
                account_id="acc-42",
                token_version=3,
            )
        )
        self.assertIsNone(box1.unwrap_session_vault_key("", account_id="acc-42", token_version=3))
        self.assertIsNone(
            box1.unwrap_session_vault_key("not-valid", account_id="acc-42", token_version=3)
        )

        # 测试路由 Cookie 辅助函数：签发、读取、清除及登出联动清除
        app_state = SimpleNamespace(
            crypto=box1,
            config=SimpleNamespace(cookie_secure=True),
        )
        resp = Response()
        set_user_vault_cookie(resp, app_state, "acc-42", 3, priv_raw)
        set_cookie_headers = resp.headers.getlist("set-cookie")
        self.assertEqual(len(set_cookie_headers), 1)
        vault_hdr = set_cookie_headers[0]
        self.assertIn(f"{USER_VAULT_COOKIE_NAME}=sv1:", vault_hdr)
        self.assertIn("HttpOnly", vault_hdr)
        self.assertIn("SameSite=lax", vault_hdr)
        self.assertIn("Secure", vault_hdr)
        self.assertIn("Path=/", vault_hdr)

        # 提取 Cookie 值并通过 get_user_vault_private_key 验证解包
        extracted_val = vault_hdr.split(";", 1)[0].split("=", 1)[1]
        fake_req = SimpleNamespace(
            cookies={USER_VAULT_COOKIE_NAME: extracted_val},
            app=SimpleNamespace(state=app_state),
        )
        self.assertEqual(
            get_user_vault_private_key(fake_req, {"id": "acc-42", "token_version": 3}),
            priv_raw,
        )
        self.assertIsNone(
            get_user_vault_private_key(fake_req, {"id": "acc-42", "token_version": 4})
        )
        empty_req = SimpleNamespace(cookies={}, app=SimpleNamespace(state=app_state))
        self.assertIsNone(
            get_user_vault_private_key(empty_req, {"id": "acc-42", "token_version": 3})
        )

        # clear_user_vault_cookie 单独清除
        clear_only_resp = Response()
        clear_user_vault_cookie(clear_only_resp, app_state)
        self.assertTrue(
            any(h.startswith(f"{USER_VAULT_COOKIE_NAME}=") for h in clear_only_resp.headers.getlist("set-cookie"))
        )

        # clear_user_session_cookie 必须同时清除 lky_user_session 与 lky_user_vault
        logout_resp = Response()
        clear_user_session_cookie(logout_resp, app_state)
        logout_headers = logout_resp.headers.getlist("set-cookie")
        self.assertTrue(any(h.startswith(f"{USER_COOKIE_NAME}=") for h in logout_headers))
        self.assertTrue(any(h.startswith(f"{USER_VAULT_COOKIE_NAME}=") for h in logout_headers))

    def test_db_schema_idempotent_migration_and_hard_delete_wipes_vault_columns(self) -> None:
        from server.crypto import (
            CryptoBox,
            decode_master_key,
            generate_user_vault_keypair,
            seal_user_vault_data,
            wrap_user_vault_private_key,
        )
        from server.db import Database

        new_cols = {
            "user_vault_pub_key",
            "user_vault_priv_enc",
            "vehicle_snapshot_enc",
            "remote_control_logs_enc",
            "remote_control_disclaimer_started_at",
            "remote_control_disclaimer_version",
            "remote_control_disclaimer_accepted_at",
            "remote_control_enabled_by_user",
        }

        # 1) 构造缺少全部 8 个新列的旧库，验证幂等迁移
        legacy_db_path = self.tmp_path / "legacy" / "server.db"
        legacy_db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(legacy_db_path))
        try:
            conn.executescript(
                """
                CREATE TABLE system_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE system_secrets (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    secrets_enc TEXT NOT NULL,
                    apk_version TEXT NOT NULL DEFAULT '',
                    source TEXT NOT NULL DEFAULT 'manual',
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE invite_codes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    code TEXT NOT NULL UNIQUE,
                    note TEXT NOT NULL DEFAULT '',
                    max_uses INTEGER NOT NULL DEFAULT 1,
                    used_count INTEGER NOT NULL DEFAULT 0,
                    expires_at TEXT,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                );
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
                );
                CREATE TABLE run_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    account_id TEXT NOT NULL,
                    biz_date TEXT NOT NULL,
                    trigger_source TEXT NOT NULL,
                    status TEXT NOT NULL,
                    sign_ok INTEGER NOT NULL DEFAULT 0,
                    share_ok INTEGER NOT NULL DEFAULT 0,
                    point_before TEXT,
                    point_after TEXT,
                    continue_days INTEGER,
                    summary TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                """
            )
            conn.commit()
        finally:
            conn.close()

        legacy_db = Database(legacy_db_path)
        legacy_db.init_schema(default_settings={"remote_control_enabled": "0"})
        # 二次重入迁移必须幂等无异常
        legacy_db.init_schema(default_settings={"remote_control_enabled": "0"})
        with legacy_db.connect() as c:
            migrated_cols = {row["name"] for row in c.execute("PRAGMA table_info(accounts)").fetchall()}
        self.assertTrue(new_cols.issubset(migrated_cols))
        self.assertIn("vehicle_snapshot_json", migrated_cols)
        self.assertEqual(legacy_db.get_setting("remote_control_enabled"), "0")

        # 2) 全新库建表 + 写入全部新列 + hard_delete_account 彻底擦除校验
        fresh_db_path = self.tmp_path / "fresh" / "server.db"
        db = Database(fresh_db_path)
        db.init_schema(default_settings={"remote_control_enabled": "0"})
        with db.connect() as c:
            fresh_cols = {row["name"] for row in c.execute("PRAGMA table_info(accounts)").fetchall()}
        self.assertTrue(new_cols.issubset(fresh_cols))
        self.assertIn("vehicle_snapshot_json", fresh_cols)

        box = CryptoBox(decode_master_key(_make_b64_key(0x5B)))
        acc_id = "acc-vault-wipe-001"
        priv_raw, pub_b64 = generate_user_vault_keypair()
        priv_enc = wrap_user_vault_private_key(priv_raw, "VaultWipePass#1", account_id=acc_id)
        snap_enc = seal_user_vault_data(
            pub_b64,
            json.dumps({"gps": "31.23,121.47", "vin": "VIN_WIPE_TEST"}),
            account_id=acc_id,
            column="vehicle_snapshot_enc",
        )
        rc_logs_enc = seal_user_vault_data(
            pub_b64,
            json.dumps([{"action": "lock", "ts": 1766660000}]),
            account_id=acc_id,
            column="remote_control_logs_enc",
        )
        disclaimer_ver = "2026-12-25-rc-v1-wipe-marker"
        disclaimer_at = "2026-12-25T19:30:00+08:00"
        now_iso = "2026-12-25T19:00:00+08:00"

        with db.transaction() as c:
            c.execute(
                """
                INSERT INTO accounts (
                    id, login_type, login_id_hash, lynkco_user_id_hash,
                    mobile_verified, display_label, password_hash,
                    token_enc, refresh_token_enc, device_id_enc, notify_config_enc,
                    vehicle_snapshot_json, user_vault_pub_key, user_vault_priv_enc,
                    vehicle_snapshot_enc, remote_control_logs_enc,
                    remote_control_disclaimer_started_at, remote_control_disclaimer_version,
                    remote_control_disclaimer_accepted_at, remote_control_enabled_by_user,
                    assigned_minute_of_day, legal_accepted_version, legal_accepted_at,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    acc_id,
                    "mobile",
                    box.blind_index("mobile", "13900001111"),
                    box.blind_index("uid", "uid-wipe-1"),
                    1,
                    "139****1111",
                    box.hash_password("VaultWipePass#1"),
                    box.encrypt_field("tok-wipe", table="accounts", record_id=acc_id, column="token_enc"),
                    box.encrypt_field("ref-wipe", table="accounts", record_id=acc_id, column="refresh_token_enc"),
                    box.encrypt_field("dev-wipe", table="accounts", record_id=acc_id, column="device_id_enc"),
                    box.encrypt_field("{}", table="accounts", record_id=acc_id, column="notify_config_enc"),
                    '{"legacy_marker":"SHOULD_BE_WIPED"}',
                    pub_b64,
                    priv_enc,
                    snap_enc,
                    rc_logs_enc,
                    1766659950,
                    disclaimer_ver,
                    disclaimer_at,
                    1,
                    480,
                    "2026-12-17-v1",
                    now_iso,
                    now_iso,
                    now_iso,
                ),
            )

        self.assertTrue(db.hard_delete_account(acc_id))
        post_bytes = fresh_db_path.read_bytes()
        wal_path = fresh_db_path.with_name(fresh_db_path.name + "-wal")
        if wal_path.exists():
            post_bytes += wal_path.read_bytes()

        for marker in (
            pub_b64,
            priv_enc,
            snap_enc,
            rc_logs_enc,
            disclaimer_ver,
            disclaimer_at,
            "SHOULD_BE_WIPED",
        ):
            self.assertNotIn(marker.encode("utf-8"), post_bytes)

    def test_remote_control_disclaimer_document_structure_and_50s_wait(self) -> None:
        from server.legal import (
            REMOTE_CONTROL_DISCLAIMER_SECTIONS,
            REMOTE_CONTROL_DISCLAIMER_VERSION,
            REMOTE_CONTROL_DISCLAIMER_WAIT_SEC,
            get_remote_control_disclaimer_document,
        )

        self.assertEqual(REMOTE_CONTROL_DISCLAIMER_VERSION, "2026-12-25-rc-v1")
        self.assertEqual(REMOTE_CONTROL_DISCLAIMER_WAIT_SEC, 50)
        self.assertEqual(len(REMOTE_CONTROL_DISCLAIMER_SECTIONS), 5)

        doc = get_remote_control_disclaimer_document()
        self.assertEqual(doc["version"], "2026-12-25-rc-v1")
        self.assertEqual(doc["wait_sec"], 50)
        self.assertEqual(len(doc["sections"]), 5)

        for section in doc["sections"]:
            self.assertTrue(section.get("id"))
            self.assertTrue(section.get("title"))
            self.assertTrue(section.get("summary"))
            self.assertTrue(section.get("required"))
            self.assertIsInstance(section.get("items"), list)
            self.assertGreaterEqual(len(section["items"]), 2)

        # 深拷贝防外部篡改
        doc["sections"][0]["title"] = "mutated"
        self.assertNotEqual(REMOTE_CONTROL_DISCLAIMER_SECTIONS[0]["title"], "mutated")

        flattened = json.dumps(REMOTE_CONTROL_DISCLAIMER_SECTIONS, ensure_ascii=False)
        for keyword in ("物理安全", "12V", "延迟", "蓝牙钥匙", "自行承担"):
            self.assertIn(keyword, flattened)

    def test_create_app_initializes_remote_control_disabled_by_default(self) -> None:
        from server.config import load_server_config
        from server.main import create_app

        cfg = load_server_config(
            {
                "RUN_MODE": "self_hosted",
                "SERVER_MASTER_KEY": _make_b64_key(0x7E),
                "SERVER_ADMIN_TOKEN": "AdminToken_VaultTest_2026!",
                "SERVER_DATA_DIR": str(self.tmp_path / "app_data"),
            }
        )
        app = create_app(cfg, start_scheduler=False)
        self.assertEqual(app.state.db.get_setting("remote_control_enabled"), "0")


if __name__ == "__main__":
    unittest.main()
