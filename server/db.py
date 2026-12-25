# -*- coding: utf-8 -*-
"""
SQLite WAL 持久化基础设施：
- 开启 WAL、synchronous=NORMAL、foreign_keys=ON、busy_timeout=5000；
- 提供显式连接生命周期与 `BEGIN IMMEDIATE` 独占写事务上下文管理器；
- 建表 5 张核心表并严格对齐 Spec 5.3.3 列清单；
- 提供先覆写密文再物理删除的 `hard_delete_account`。
"""
from __future__ import annotations

from contextlib import contextmanager
import os
from pathlib import Path
import sqlite3
from typing import Iterable, Iterator, Mapping

from server.config import now_shanghai

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS system_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS system_secrets (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    secrets_enc TEXT NOT NULL,
    apk_version TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'manual',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS invite_codes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    code TEXT NOT NULL UNIQUE,
    note TEXT NOT NULL DEFAULT '',
    max_uses INTEGER NOT NULL DEFAULT 1,
    used_count INTEGER NOT NULL DEFAULT 0,
    expires_at TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    plan_type TEXT NOT NULL DEFAULT 'custom',
    duration_days INTEGER NOT NULL DEFAULT 0,
    issued_at TEXT NOT NULL DEFAULT '',
    signature_b64 TEXT NOT NULL DEFAULT '',
    key_id TEXT NOT NULL DEFAULT '',
    is_encrypted INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS accounts (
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
    auto_claim_aftersale_coupon INTEGER NOT NULL DEFAULT 0,
    aftersale_coupon_interval_hours INTEGER NOT NULL DEFAULT 24,
    last_coupon_check_at TEXT,
    last_coupon_check_status TEXT,
    last_coupon_check_summary TEXT NOT NULL DEFAULT '',
    aftersale_coupon_state_json TEXT NOT NULL DEFAULT '',
    vehicle_jwt_enc TEXT NOT NULL DEFAULT '',
    vehicle_jwt_expire_at INTEGER,
    vehicle_snapshot_json TEXT NOT NULL DEFAULT '',
    user_vault_pub_key TEXT NOT NULL DEFAULT '',
    user_vault_priv_enc TEXT NOT NULL DEFAULT '',
    vehicle_snapshot_enc TEXT NOT NULL DEFAULT '',
    remote_control_logs_enc TEXT NOT NULL DEFAULT '',
    remote_control_disclaimer_started_at INTEGER,
    remote_control_disclaimer_version TEXT NOT NULL DEFAULT '',
    remote_control_disclaimer_accepted_at TEXT,
    remote_control_enabled_by_user INTEGER NOT NULL DEFAULT 0,
    departure_plan_json TEXT NOT NULL DEFAULT '',
    auto_refresh_vehicle INTEGER NOT NULL DEFAULT 0,
    vehicle_refresh_interval_hours INTEGER NOT NULL DEFAULT 6,
    last_vehicle_check_at TEXT,
    last_vehicle_check_status TEXT,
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
    invite_code_id INTEGER REFERENCES invite_codes(id) ON DELETE SET NULL,
    plan_type TEXT NOT NULL DEFAULT 'legacy',
    subscription_expires_at TEXT,
    legal_accepted_version TEXT NOT NULL,
    legal_accepted_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_accounts_status_minute
    ON accounts(status, assigned_minute_of_day);

CREATE TABLE IF NOT EXISTS run_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    biz_date TEXT NOT NULL,
    trigger_source TEXT NOT NULL,
    status TEXT NOT NULL,
    sign_ok INTEGER NOT NULL DEFAULT 0,
    share_ok INTEGER NOT NULL DEFAULT 0,
    point_before TEXT,
    point_after TEXT,
    continue_days INTEGER,
    summary TEXT NOT NULL DEFAULT '',
    detail_json TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_run_logs_account_id
    ON run_logs(account_id, id DESC);
"""

_MIGRATION_COLUMNS: tuple[tuple[str, str, str], ...] = (
    ("invite_codes", "plan_type", "TEXT NOT NULL DEFAULT 'custom'"),
    ("invite_codes", "duration_days", "INTEGER NOT NULL DEFAULT 0"),
    ("invite_codes", "issued_at", "TEXT NOT NULL DEFAULT ''"),
    ("invite_codes", "signature_b64", "TEXT NOT NULL DEFAULT ''"),
    ("invite_codes", "key_id", "TEXT NOT NULL DEFAULT ''"),
    ("invite_codes", "is_encrypted", "INTEGER NOT NULL DEFAULT 0"),
    ("accounts", "plan_type", "TEXT NOT NULL DEFAULT 'legacy'"),
    ("accounts", "subscription_expires_at", "TEXT"),
    ("accounts", "auto_claim_aftersale_coupon", "INTEGER NOT NULL DEFAULT 0"),
    ("accounts", "aftersale_coupon_interval_hours", "INTEGER NOT NULL DEFAULT 24"),
    ("accounts", "last_coupon_check_at", "TEXT"),
    ("accounts", "last_coupon_check_status", "TEXT"),
    ("accounts", "last_coupon_check_summary", "TEXT NOT NULL DEFAULT ''"),
    ("accounts", "aftersale_coupon_state_json", "TEXT NOT NULL DEFAULT ''"),
    ("accounts", "vehicle_jwt_enc", "TEXT NOT NULL DEFAULT ''"),
    ("accounts", "vehicle_jwt_expire_at", "INTEGER"),
    ("accounts", "vehicle_snapshot_json", "TEXT NOT NULL DEFAULT ''"),
    ("accounts", "user_vault_pub_key", "TEXT NOT NULL DEFAULT ''"),
    ("accounts", "user_vault_priv_enc", "TEXT NOT NULL DEFAULT ''"),
    ("accounts", "vehicle_snapshot_enc", "TEXT NOT NULL DEFAULT ''"),
    ("accounts", "remote_control_logs_enc", "TEXT NOT NULL DEFAULT ''"),
    ("accounts", "remote_control_disclaimer_started_at", "INTEGER"),
    ("accounts", "remote_control_disclaimer_version", "TEXT NOT NULL DEFAULT ''"),
    ("accounts", "remote_control_disclaimer_accepted_at", "TEXT"),
    ("accounts", "remote_control_enabled_by_user", "INTEGER NOT NULL DEFAULT 0"),
    ("accounts", "departure_plan_json", "TEXT NOT NULL DEFAULT ''"),
    ("accounts", "auto_refresh_vehicle", "INTEGER NOT NULL DEFAULT 0"),
    ("accounts", "vehicle_refresh_interval_hours", "INTEGER NOT NULL DEFAULT 6"),
    ("accounts", "last_vehicle_check_at", "TEXT"),
    ("accounts", "last_vehicle_check_status", "TEXT"),
    ("run_logs", "detail_json", "TEXT NOT NULL DEFAULT ''"),
)


class Database:
    """SQLite WAL 轻量持久化封装。"""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self._dir_ensured = False

    def _open_connection(self, *, isolation_level: str | None) -> sqlite3.Connection:
        if not self._dir_ensured:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self._dir_ensured = True
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=30.0,
            isolation_level=isolation_level,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 5000")
        conn.execute("PRAGMA cache_size = -8000")
        conn.execute("PRAGMA temp_store = MEMORY")
        return conn

    def _tighten_permissions(self) -> None:
        if os.name != "posix":
            return
        for suffix in ("", "-wal", "-shm"):
            target = self.db_path if not suffix else self.db_path.with_name(self.db_path.name + suffix)
            if target.exists():
                os.chmod(target, 0o600)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        """普通读写连接上下文，退出时自动提交/回滚并关闭句柄。"""
        conn = self._open_connection(isolation_level="")
        try:
            yield conn
            if conn.in_transaction:
                conn.commit()
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise
        finally:
            conn.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """`BEGIN IMMEDIATE` 独占写事务上下文，确保并发原子性并在异常时回滚。"""
        conn = self._open_connection(isolation_level=None)
        started = False
        try:
            conn.execute("BEGIN IMMEDIATE")
            started = True
            yield conn
            conn.execute("COMMIT")
            started = False
        except Exception:
            if started:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
            raise
        finally:
            conn.close()

    def init_schema(self, default_settings: Mapping[str, str] | None = None) -> None:
        """初始化数据库 Schema、WAL 模式、默认配置并收紧 POSIX 文件权限。"""
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = self._open_connection(isolation_level=None)
        try:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")
            conn.executescript(_SCHEMA_SQL)
            self._apply_migrations(conn)
            if default_settings:
                now_iso = now_shanghai().isoformat()
                conn.execute("BEGIN IMMEDIATE")
                try:
                    for key, value in default_settings.items():
                        conn.execute(
                            """
                            INSERT OR IGNORE INTO system_settings (key, value, updated_at)
                            VALUES (?, ?, ?)
                            """,
                            (str(key), str(value), now_iso),
                        )
                    conn.execute("COMMIT")
                except Exception:
                    conn.execute("ROLLBACK")
                    raise
        finally:
            conn.close()
        self._tighten_permissions()

    @staticmethod
    def _apply_migrations(conn: sqlite3.Connection) -> None:
        """幂等补齐增量列，确保线上已有 SQLite 数据库无损平滑升级。"""
        table_cols_cache: dict[str, set[str]] = {}
        for table, column, col_ddl in _MIGRATION_COLUMNS:
            cols = table_cols_cache.get(table)
            if cols is None:
                rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
                cols = {str(r["name"]) for r in rows}
                table_cols_cache[table] = cols
            if column not in cols:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {col_ddl}")
                cols.add(column)
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_accounts_auto_coupon "
            "ON accounts(status, auto_claim_aftersale_coupon) "
            "WHERE auto_claim_aftersale_coupon = 1"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_accounts_auto_vehicle "
            "ON accounts(status, auto_refresh_vehicle) "
            "WHERE auto_refresh_vehicle = 1"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_accounts_rc_departure "
            "ON accounts(status, remote_control_enabled_by_user) "
            "WHERE remote_control_enabled_by_user = 1"
        )
        if {"enabled", "used_count", "max_uses"}.issubset(table_cols_cache.get("invite_codes", set())):
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_invite_codes_active "
                "ON invite_codes(enabled, used_count, max_uses)"
            )

    def get_settings_map(
        self,
        keys: Iterable[str],
        *,
        conn: sqlite3.Connection | None = None,
    ) -> dict[str, str]:
        """单条 SQL 批量读取多个 `system_settings` 配置键。"""
        unique_keys = [str(k) for k in dict.fromkeys(keys) if k]
        if not unique_keys:
            return {}
        placeholders = ",".join("?" for _ in unique_keys)
        sql = f"SELECT key, value FROM system_settings WHERE key IN ({placeholders})"
        if conn is not None:
            rows = conn.execute(sql, tuple(unique_keys)).fetchall()
            return {str(r["key"]): str(r["value"]) for r in rows}
        with self.connect() as c:
            rows = c.execute(sql, tuple(unique_keys)).fetchall()
            return {str(r["key"]): str(r["value"]) for r in rows}

    def get_setting(
        self,
        key: str,
        default: str = "",
        *,
        conn: sqlite3.Connection | None = None,
    ) -> str:
        """读取 `system_settings` 配置值，缺失返回 default。"""
        if conn is not None:
            row = conn.execute(
                "SELECT value FROM system_settings WHERE key = ?",
                (key,),
            ).fetchone()
            return str(row["value"]) if row is not None else default

        with self.connect() as c:
            row = c.execute(
                "SELECT value FROM system_settings WHERE key = ?",
                (key,),
            ).fetchone()
            return str(row["value"]) if row is not None else default

    def set_setting(
        self,
        key: str,
        value: str,
        *,
        conn: sqlite3.Connection | None = None,
        updated_at: str | None = None,
    ) -> None:
        """写入或更新 `system_settings` 配置项。"""
        ts = updated_at or now_shanghai().isoformat()
        sql = """
            INSERT INTO system_settings (key, value, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET
                value = excluded.value,
                updated_at = excluded.updated_at
        """
        if conn is not None:
            conn.execute(sql, (key, str(value), ts))
            return

        with self.transaction() as c:
            c.execute(sql, (key, str(value), ts))

    def hard_delete_account(self, account_id: str) -> bool:
        """
        同一独占事务内物理彻底销毁账号：
        开启 SQLite secure_delete 覆写空闲页，先清空密文与密码哈希再删除关联日志与账号，
        提交后执行 WAL 截断检查点确保主文件与 WAL 均不残留已删数据。
        """
        if not account_id:
            return False
        deleted = False
        with self.transaction() as conn:
            conn.execute("PRAGMA secure_delete = ON")
            cur = conn.execute(
                """
                UPDATE accounts
                SET token_enc = '',
                    refresh_token_enc = '',
                    device_id_enc = '',
                    notify_config_enc = '',
                    aftersale_coupon_state_json = '',
                    vehicle_jwt_enc = '',
                    vehicle_jwt_expire_at = NULL,
                    vehicle_snapshot_json = '',
                    user_vault_pub_key = '',
                    user_vault_priv_enc = '',
                    vehicle_snapshot_enc = '',
                    remote_control_logs_enc = '',
                    remote_control_disclaimer_started_at = NULL,
                    remote_control_disclaimer_version = '',
                    remote_control_disclaimer_accepted_at = NULL,
                    remote_control_enabled_by_user = 0,
                    departure_plan_json = '',
                    password_hash = ''
                WHERE id = ?
                """,
                (account_id,),
            )
            if cur.rowcount == 0:
                return False
            conn.execute("DELETE FROM run_logs WHERE account_id = ?", (account_id,))
            conn.execute("DELETE FROM accounts WHERE id = ?", (account_id,))
            deleted = True

        if deleted:
            with self.connect() as conn:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        return deleted
