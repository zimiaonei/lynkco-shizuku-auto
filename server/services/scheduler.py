# -*- coding: utf-8 -*-
"""
东八区错峰后台调度器与全局熔断状态机：
- 统一按北京时间（Asia/Shanghai）自然日与分钟偏移触发待执行账号；
- 遵循合规升级决策 2A：绝不因 `legal_accepted_version` 落后而跳过老用户后台定时签到；
- 严格区分 30 分钟单次自动重试窗口与当日额度耗尽状态，避免跨午夜错乱或提前重跑；
- 公网模式（`RUN_MODE=public`）串行执行并注入首次 0–30s 抖动与账号间 8–15s 间隔；
- 全局熔断护栏：
  1. 连续 3 个不同账号触发 `gateway_error` -> 自动暂停调度并告警站长（不误标账号）；
  2. 滑动 10 分钟窗口内累计 >= 5 个不同账号触发 `auth_invalid` -> 自动暂停调度、安全回滚该窗口内刚被标 `auth_invalid` 的账号为 `active` 并告警站长。
"""
from __future__ import annotations

import asyncio
from datetime import datetime
import inspect
import json
import random
import secrets as std_secrets
import sqlite3
from typing import Any, Awaitable, Callable
import weakref

from loguru import logger

from server.config import SHANGHAI_TZ, ServerConfig, now_shanghai
from server.db import Database
from server.legal import REMOTE_CONTROL_DISCLAIMER_VERSION
from server.models import load_departure_plan
from server.services.admin_alert import AdminAlertService
from server.services.task_executor import ExecutionOutcome, TaskExecutor
from src.lynkco.common import redact_text

_GATEWAY_CIRCUIT_THRESHOLD = 3
_MASS_AUTH_CIRCUIT_THRESHOLD = 5
_MASS_AUTH_WINDOW_SEC = 600.0
_PUBLIC_INITIAL_JITTER_RANGE = (0.0, 30.0)
_PUBLIC_ACCOUNT_GAP_RANGE = (8.0, 15.0)


def _is_truthy_setting(raw: str) -> bool:
    return str(raw or "").strip().lower() in ("1", "true", "yes", "on")


class StaggeredScheduler:
    """东八区错峰串行调度器与全局熔断控制器。"""

    def __init__(
        self,
        config: ServerConfig,
        db: Database,
        executor: TaskExecutor,
        admin_alert: AdminAlertService,
        *,
        ota_svc: Any | None = None,
        clock: Callable[[], datetime | float | int] | None = None,
        sleep_fn: Callable[[float], Awaitable[None] | None] | None = None,
        rng: random.Random | None = None,
    ) -> None:
        self.config = config
        self.db = db
        self.executor = executor
        self.admin_alert = admin_alert
        self.ota_svc = ota_svc
        self.clock = clock
        self._sleep_fn = sleep_fn
        self._rng = rng if rng is not None else std_secrets.SystemRandom()

        self._consecutive_gateway_accounts: list[str] = []
        self._mass_auth_invalid_window: list[tuple[float, str]] = []

        self._task: asyncio.Task[None] | None = None
        self._stop_event: asyncio.Event | None = None
        self._tick_locks: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = (
            weakref.WeakKeyDictionary()
        )

    def _get_tick_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        lock = self._tick_locks.get(loop)
        if lock is None:
            lock = asyncio.Lock()
            self._tick_locks[loop] = lock
        return lock

    async def _sleep(self, seconds: float) -> None:
        delay = max(0.0, float(seconds))
        if self._sleep_fn is not None:
            res = self._sleep_fn(delay)
            if inspect.isawaitable(res):
                await res
            return
        await asyncio.sleep(delay)

    def reset_circuit_breaker(self) -> None:
        """管理员恢复调度时清空连续网关异常计数与 10 分钟群体失活窗口。"""
        self._consecutive_gateway_accounts.clear()
        self._mass_auth_invalid_window.clear()

    def is_running(self) -> bool:
        """返回后台调度循环协程是否处于活跃运行态。"""
        return self._task is not None and not self._task.done()

    def start(self) -> None:
        """启动后台 `asyncio.Task` 调度循环（幂等）。"""
        if self.is_running():
            return
        self._stop_event = asyncio.Event()
        self._task = asyncio.create_task(self._run_loop(), name="lynkco-staggered-scheduler")

    async def stop(self, *, stop_timeout_sec: float = 5.0) -> None:
        """停止后台调度循环并等待任务退出（先短时宽限在途任务，超时再取消）。"""
        if self._stop_event is not None:
            self._stop_event.set()
        task = self._task
        self._task = None
        if task is None:
            return
        if not task.done():
            try:
                await asyncio.wait_for(
                    asyncio.shield(task),
                    timeout=max(0.0, float(stop_timeout_sec)),
                )
            except (TimeoutError, asyncio.TimeoutError):
                task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass

    async def _wait_next_poll(self, interval_sec: float) -> None:
        if self._sleep_fn is not None:
            await self._sleep(interval_sec)
            await asyncio.sleep(0)
            return
        if self._stop_event is None:
            await asyncio.sleep(interval_sec)
            return
        try:
            await asyncio.wait_for(self._stop_event.wait(), timeout=interval_sec)
        except TimeoutError:
            pass

    async def _run_loop(self) -> None:
        interval_sec = float(self.config.scheduler_poll_interval_sec)
        while self._stop_event is None or not self._stop_event.is_set():
            try:
                await self.run_tick()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("后台调度轮询单次执行异常（将在下周期重试）: {}", redact_text(str(exc)))
            if self.ota_svc is not None:
                try:
                    await asyncio.to_thread(self.ota_svc.maybe_run_scheduled_check)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    logger.warning("后台 OTA 检查异常（已忽略）: {}", redact_text(str(exc)))
            if self._stop_event is not None and self._stop_event.is_set():
                break
            await self._wait_next_poll(interval_sec)

    def _is_paused(self, *, conn: sqlite3.Connection | None = None) -> bool:
        return _is_truthy_setting(self.db.get_setting("scheduler_paused", "0", conn=conn))

    def _find_due_accounts(
        self,
        *,
        today_cst: str,
        now_ts: int,
        now_minute_cst: int,
        conn: sqlite3.Connection | None = None,
    ) -> list[tuple[str, str]]:
        """
        查询当前北京时间下待执行账号 `(account_id, trigger_source)`：
        - 仅限 `status == 'active'` 且 `last_success_date IS NULL OR last_success_date < today_cst`；
        - 故意忽略 `legal_accepted_version`，确保老用户后台定时不中断（决策 2A）；
        - 当日已安排重试但未到 `retry_after_ts` 时严禁提前重跑；当日重试已耗尽（`retry_date == today_cst` 且 `retry_after_ts IS NULL`）时不再死循环重跑。
        """
        sql = """
            SELECT id, assigned_minute_of_day, last_success_date, retry_after_ts, retry_date,
                   subscription_expires_at
            FROM accounts
            WHERE status = 'active'
              AND (last_success_date IS NULL OR last_success_date < ?)
            ORDER BY assigned_minute_of_day ASC, created_at ASC
        """
        if conn is not None:
            rows = conn.execute(sql, (today_cst,)).fetchall()
        else:
            with self.db.connect() as c:
                rows = c.execute(sql, (today_cst,)).fetchall()

        due_items: list[tuple[str, str]] = []
        enforce_sub = self.config.run_mode == "public"
        for row in rows:
            if enforce_sub:
                raw_sub_exp = row["subscription_expires_at"]
                if raw_sub_exp:
                    try:
                        exp_dt = datetime.fromisoformat(str(raw_sub_exp).strip())
                        if exp_dt.tzinfo is None:
                            exp_dt = exp_dt.replace(tzinfo=SHANGHAI_TZ)
                        if exp_dt.timestamp() <= float(now_ts):
                            continue
                    except ValueError:
                        pass
            account_id = str(row["id"])
            assigned_minute = int(row["assigned_minute_of_day"])
            raw_retry_after = row["retry_after_ts"]
            retry_date = str(row["retry_date"] or "")

            if raw_retry_after is not None:
                retry_after_ts = int(raw_retry_after)
                if retry_date == today_cst or (now_ts - retry_after_ts) <= 7200:
                    if now_ts >= retry_after_ts:
                        due_items.append((account_id, "retry"))
                    continue

            if retry_date == today_cst:
                continue

            if now_minute_cst >= assigned_minute:
                due_items.append((account_id, "scheduled"))

        return due_items

    def _find_due_coupon_accounts(
        self,
        *,
        now_ts: int,
        conn: sqlite3.Connection | None = None,
    ) -> list[str]:
        """查询到达售后服务券定期巡检时间的活跃账号 ID 列表。"""
        sql = """
            SELECT id, aftersale_coupon_interval_hours, last_coupon_check_at,
                   aftersale_coupon_state_json, subscription_expires_at
            FROM accounts
            WHERE status = 'active'
              AND auto_claim_aftersale_coupon = 1
            ORDER BY created_at ASC
        """
        if conn is not None:
            rows = conn.execute(sql).fetchall()
        else:
            with self.db.connect() as c:
                rows = c.execute(sql).fetchall()

        due_ids: list[str] = []
        enforce_sub = self.config.run_mode == "public"
        for row in rows:
            if enforce_sub:
                raw_sub_exp = row["subscription_expires_at"]
                if raw_sub_exp:
                    try:
                        exp_dt = datetime.fromisoformat(str(raw_sub_exp).strip())
                        if exp_dt.tzinfo is None:
                            exp_dt = exp_dt.replace(tzinfo=SHANGHAI_TZ)
                        if exp_dt.timestamp() <= float(now_ts):
                            continue
                    except ValueError:
                        pass

            raw_state = row["aftersale_coupon_state_json"]
            retry_after_ts: int | None = None
            if raw_state:
                try:
                    parsed = json.loads(str(raw_state))
                    if isinstance(parsed, dict) and parsed.get("retry_after_ts") is not None:
                        retry_after_ts = int(parsed["retry_after_ts"])
                except (TypeError, ValueError):
                    retry_after_ts = None

            if retry_after_ts is not None and retry_after_ts > 0:
                if now_ts >= retry_after_ts:
                    due_ids.append(str(row["id"]))
                continue

            raw_last = str(row["last_coupon_check_at"] or "").strip()
            if not raw_last:
                due_ids.append(str(row["id"]))
                continue
            try:
                last_dt = datetime.fromisoformat(raw_last)
                if last_dt.tzinfo is None:
                    last_dt = last_dt.replace(tzinfo=SHANGHAI_TZ)
            except ValueError:
                due_ids.append(str(row["id"]))
                continue

            raw_interval = row["aftersale_coupon_interval_hours"]
            try:
                interval_hours = max(6, int(raw_interval)) if raw_interval is not None else 24
            except (TypeError, ValueError):
                interval_hours = 24
            if (float(now_ts) - last_dt.timestamp()) >= float(interval_hours * 3600):
                due_ids.append(str(row["id"]))

        return due_ids

    def _find_due_vehicle_accounts(
        self,
        *,
        now_ts: int,
        conn: sqlite3.Connection | None = None,
    ) -> list[str]:
        """查询到达车辆与 GRIC 车联参数定时只读刷新时间的活跃账号 ID 列表（零唤醒）。"""
        sql = """
            SELECT id, vehicle_refresh_interval_hours, last_vehicle_check_at,
                   last_vehicle_check_status, subscription_expires_at
            FROM accounts
            WHERE status = 'active'
              AND auto_refresh_vehicle = 1
            ORDER BY created_at ASC
        """
        if conn is not None:
            rows = conn.execute(sql).fetchall()
        else:
            with self.db.connect() as c:
                rows = c.execute(sql).fetchall()

        due_ids: list[str] = []
        enforce_sub = self.config.run_mode == "public"
        for row in rows:
            if enforce_sub:
                raw_sub_exp = row["subscription_expires_at"]
                if raw_sub_exp:
                    try:
                        exp_dt = datetime.fromisoformat(str(raw_sub_exp).strip())
                        if exp_dt.tzinfo is None:
                            exp_dt = exp_dt.replace(tzinfo=SHANGHAI_TZ)
                        if exp_dt.timestamp() <= float(now_ts):
                            continue
                    except ValueError:
                        pass

            raw_last = str(row["last_vehicle_check_at"] or "").strip()
            if not raw_last:
                due_ids.append(str(row["id"]))
                continue
            try:
                last_dt = datetime.fromisoformat(raw_last)
                if last_dt.tzinfo is None:
                    last_dt = last_dt.replace(tzinfo=SHANGHAI_TZ)
            except ValueError:
                due_ids.append(str(row["id"]))
                continue

            last_status = str(row["last_vehicle_check_status"] or "")
            if last_status == "failed":
                if (float(now_ts) - last_dt.timestamp()) >= 1800.0:
                    due_ids.append(str(row["id"]))
                continue

            raw_interval = row["vehicle_refresh_interval_hours"]
            try:
                interval_hours = max(2, int(raw_interval)) if raw_interval is not None else 6
            except (TypeError, ValueError):
                interval_hours = 6
            if (float(now_ts) - last_dt.timestamp()) >= float(interval_hours * 3600):
                due_ids.append(str(row["id"]))

        return due_ids

    def _find_due_departure_accounts(
        self,
        *,
        today_cst: str,
        now_dt: datetime,
        now_ts: int,
        conn: sqlite3.Connection | None = None,
        rc_enabled: bool | None = None,
    ) -> list[str]:
        """查询到达云端预约出行冗余执行窗口 [HH:MM, HH:MM+15min] 的活跃账号 ID 列表。"""
        enabled_flag = (
            rc_enabled
            if rc_enabled is not None
            else _is_truthy_setting(self.db.get_setting("remote_control_enabled", "0", conn=conn))
        )
        if not enabled_flag:
            return []
        sql = """
            SELECT id, departure_plan_json, remote_control_disclaimer_version,
                   subscription_expires_at
            FROM accounts
            WHERE status = 'active'
              AND remote_control_enabled_by_user = 1
              AND departure_plan_json != ''
            ORDER BY created_at ASC
        """
        if conn is not None:
            rows = conn.execute(sql).fetchall()
        else:
            with self.db.connect() as c:
                rows = c.execute(sql).fetchall()

        due_ids: list[str] = []
        enforce_sub = self.config.run_mode == "public"
        now_weekday = now_dt.isoweekday()
        now_min = now_dt.hour * 60 + now_dt.minute
        for row in rows:
            if (
                str(row["remote_control_disclaimer_version"] or "").strip()
                != REMOTE_CONTROL_DISCLAIMER_VERSION
            ):
                continue
            if enforce_sub:
                raw_sub_exp = row["subscription_expires_at"]
                if raw_sub_exp:
                    try:
                        exp_dt = datetime.fromisoformat(str(raw_sub_exp).strip())
                        if exp_dt.tzinfo is None:
                            exp_dt = exp_dt.replace(tzinfo=SHANGHAI_TZ)
                        if exp_dt.timestamp() <= float(now_ts):
                            continue
                    except ValueError:
                        pass

            plan = load_departure_plan(row["departure_plan_json"])
            if not plan["enabled"] or not plan["cloud_fallback_active"]:
                continue
            if str(plan.get("last_cloud_run_date") or "") == today_cst:
                continue
            if now_weekday not in plan["days"]:
                continue
            try:
                hh, mm = str(plan["time"]).split(":")
                target_min = int(hh) * 60 + int(mm)
            except (ValueError, AttributeError):
                continue
            if target_min <= now_min <= target_min + 15:
                due_ids.append(str(row["id"]))

        return due_ids

    async def _trip_circuit_breaker(
        self,
        *,
        pause_reason: str,
        alert_title: str,
        alert_body: str,
        rollback_account_ids: list[str] | None = None,
    ) -> list[str]:
        now_iso = now_shanghai(self.clock).isoformat()
        safe_reason = redact_text(pause_reason)
        rolled_back: list[str] = []

        with self.db.transaction() as conn:
            self.db.set_setting("scheduler_paused", "1", conn=conn, updated_at=now_iso)
            self.db.set_setting("scheduler_pause_reason", safe_reason, conn=conn, updated_at=now_iso)
            if rollback_account_ids:
                unique_ids = list(dict.fromkeys(rollback_account_ids))
                placeholders = ",".join("?" for _ in unique_ids)
                existing = conn.execute(
                    f"""
                    SELECT id FROM accounts
                    WHERE id IN ({placeholders}) AND status = 'auth_invalid'
                    """,
                    tuple(unique_ids),
                ).fetchall()
                rolled_back = [str(r["id"]) for r in existing]
                if rolled_back:
                    rb_placeholders = ",".join("?" for _ in rolled_back)
                    conn.execute(
                        f"""
                        UPDATE accounts
                        SET status = 'active',
                            auth_invalid_reason = '',
                            auth_invalid_notified = 0,
                            updated_at = ?
                        WHERE id IN ({rb_placeholders}) AND status = 'auth_invalid'
                        """,
                        (now_iso, *rolled_back),
                    )

        safe_title = redact_text(alert_title)
        safe_body = redact_text(alert_body)
        try:
            await asyncio.to_thread(self.admin_alert.send_alert, safe_title, safe_body)
        except Exception as exc:
            logger.warning("全局熔断告警发送异常（已忽略）: {}", redact_text(str(exc)))

        return rolled_back

    async def run_tick(self) -> dict[str, Any]:
        """执行单次东八区错峰扫描、串行调度与全局熔断检测。"""
        async with self._get_tick_lock():
            now_dt = now_shanghai(self.clock)
            today_cst = now_dt.strftime("%Y-%m-%d")
            now_ts = int(now_dt.timestamp())
            now_minute_cst = now_dt.hour * 60 + now_dt.minute

            with self.db.connect() as conn:
                smap = self.db.get_settings_map(
                    ("scheduler_paused", "scheduler_pause_reason", "remote_control_enabled"),
                    conn=conn,
                )
                if _is_truthy_setting(smap.get("scheduler_paused", "0")):
                    return {
                        "paused": True,
                        "pause_reason": smap.get("scheduler_pause_reason", ""),
                        "biz_date": today_cst,
                        "due_count": 0,
                        "executed": 0,
                        "coupon_due_count": 0,
                        "coupon_executed": 0,
                        "vehicle_due_count": 0,
                        "vehicle_executed": 0,
                        "departure_due_count": 0,
                        "departure_executed": 0,
                        "error_count": 0,
                        "circuit_breaker_tripped": False,
                        "circuit_breaker_reason": "",
                        "rolled_back_accounts": [],
                        "outcomes": [],
                    }

                due_items = self._find_due_accounts(
                    today_cst=today_cst,
                    now_ts=now_ts,
                    now_minute_cst=now_minute_cst,
                    conn=conn,
                )
                due_coupon_ids = self._find_due_coupon_accounts(now_ts=now_ts, conn=conn)
                due_vehicle_ids = self._find_due_vehicle_accounts(now_ts=now_ts, conn=conn)
                due_departure_ids = self._find_due_departure_accounts(
                    today_cst=today_cst,
                    now_dt=now_dt,
                    now_ts=now_ts,
                    conn=conn,
                    rc_enabled=_is_truthy_setting(smap.get("remote_control_enabled", "0")),
                )
            if not due_items and not due_coupon_ids and not due_vehicle_ids and not due_departure_ids:
                return {
                    "paused": False,
                    "biz_date": today_cst,
                    "due_count": 0,
                    "executed": 0,
                    "coupon_due_count": 0,
                    "coupon_executed": 0,
                    "vehicle_due_count": 0,
                    "vehicle_executed": 0,
                    "departure_due_count": 0,
                    "departure_executed": 0,
                    "error_count": 0,
                    "circuit_breaker_tripped": False,
                    "circuit_breaker_reason": "",
                    "rolled_back_accounts": [],
                    "outcomes": [],
                }

            is_public = self.config.run_mode == "public"
            if is_public:
                await self._sleep(self._rng.uniform(*_PUBLIC_INITIAL_JITTER_RANGE))

            outcomes: list[ExecutionOutcome] = []
            error_count = 0
            tripped = False
            trip_reason = ""
            rolled_back_accounts: list[str] = []
            coupon_executed = 0
            vehicle_executed = 0
            departure_executed = 0

            for idx, (account_id, trigger_source) in enumerate(due_items):
                if self._is_paused() or (
                    self._stop_event is not None and self._stop_event.is_set()
                ):
                    break
                if is_public and idx > 0:
                    await self._sleep(self._rng.uniform(*_PUBLIC_ACCOUNT_GAP_RANGE))
                    if self._is_paused() or (
                        self._stop_event is not None and self._stop_event.is_set()
                    ):
                        break

                try:
                    outcome = await self.executor.execute_account(
                        account_id, trigger_source=trigger_source
                    )
                except Exception as exc:
                    safe_err = redact_text(str(exc) or exc.__class__.__name__)
                    logger.warning(
                        "调度执行账号 {} 发生未预期异常（已隔离，继续处理其余账号）: {}",
                        account_id,
                        safe_err,
                    )
                    error_count += 1
                    continue

                outcomes.append(outcome)

                if outcome.outcome_kind == "skipped":
                    continue

                if outcome.outcome_kind == "gateway_error":
                    if account_id not in self._consecutive_gateway_accounts:
                        self._consecutive_gateway_accounts.append(account_id)
                    if len(self._consecutive_gateway_accounts) >= _GATEWAY_CIRCUIT_THRESHOLD:
                        tripped = True
                        trip_reason = (
                            f"全局熔断：连续 {_GATEWAY_CIRCUIT_THRESHOLD} 个不同账号遭遇上游网关/网络异常，"
                            "已自动暂停后台调度等待管理员排查"
                        )
                        await self._trip_circuit_breaker(
                            pause_reason=trip_reason,
                            alert_title="轻云签 · 全局熔断告警（网关异常）",
                            alert_body=(
                                f"### 调度器已自动暂停\n"
                                f"- 触发原因：{trip_reason}\n"
                                f"- 业务日期：{today_cst}\n"
                                f"- 最近异常摘要：{outcome.summary}\n"
                                f"- 账号处理：涉及账号均保持 `active`，未被误标失效。"
                            ),
                        )
                        break
                    continue

                # 网关正常（HTTP 200 业务响应），清零连续网关错误计数
                self._consecutive_gateway_accounts.clear()

                if outcome.outcome_kind == "auth_invalid":
                    cur_ts = float(now_shanghai(self.clock).timestamp())
                    cutoff = cur_ts - _MASS_AUTH_WINDOW_SEC
                    self._mass_auth_invalid_window = [
                        (ts, aid) for ts, aid in self._mass_auth_invalid_window if ts >= cutoff
                    ]
                    self._mass_auth_invalid_window.append((cur_ts, account_id))
                    distinct_ids = list(
                        dict.fromkeys(aid for _, aid in self._mass_auth_invalid_window)
                    )
                    if len(distinct_ids) >= _MASS_AUTH_CIRCUIT_THRESHOLD:
                        tripped = True
                        trip_reason = (
                            f"全局熔断：10 分钟内累计 {len(distinct_ids)} 个不同账号返回登录态失效，"
                            "疑似应用签名密钥更新或网关风控，已暂停调度并回滚误标账号"
                        )
                        rolled_back_accounts = await self._trip_circuit_breaker(
                            pause_reason=trip_reason,
                            alert_title="轻云签 · 全局熔断告警（群体鉴权失效）",
                            alert_body=(
                                f"### 调度器已自动暂停并回滚\n"
                                f"- 触发原因：{trip_reason}\n"
                                f"- 业务日期：{today_cst}\n"
                                f"- 已安全回滚账号数：{len(distinct_ids)}\n"
                                f"- 建议操作：登录 `/admin` 检查应用签名密钥（必要时一键 CDN 刷新）后恢复调度。"
                            ),
                            rollback_account_ids=distinct_ids,
                        )
                        break

            # 售后服务券定期只读巡检 + 免费券自动领取（与每日签到共享熔断保护）
            if not tripped and due_coupon_ids:
                for c_idx, account_id in enumerate(due_coupon_ids):
                    if self._is_paused() or (
                        self._stop_event is not None and self._stop_event.is_set()
                    ):
                        break
                    if is_public and (outcomes or c_idx > 0):
                        await self._sleep(self._rng.uniform(*_PUBLIC_ACCOUNT_GAP_RANGE))
                        if self._is_paused() or (
                            self._stop_event is not None and self._stop_event.is_set()
                        ):
                            break
                    try:
                        c_res = await self.executor.run_aftersale_coupons(
                            account_id,
                            dry_run=False,
                            trigger_source="coupon_scheduled",
                        )
                    except Exception as exc:
                        safe_err = redact_text(str(exc) or exc.__class__.__name__)
                        logger.warning(
                            "调度巡检账号 {} 售后服务券异常（已隔离）: {}",
                            account_id,
                            safe_err,
                        )
                        error_count += 1
                        continue

                    c_kind = str((c_res or {}).get("outcome_kind") or "")
                    c_summary = str((c_res or {}).get("summary") or "")
                    if c_kind == "skipped":
                        continue
                    coupon_executed += 1

                    if c_kind == "gateway_error":
                        if account_id not in self._consecutive_gateway_accounts:
                            self._consecutive_gateway_accounts.append(account_id)
                        if len(self._consecutive_gateway_accounts) >= _GATEWAY_CIRCUIT_THRESHOLD:
                            tripped = True
                            trip_reason = (
                                f"全局熔断：连续 {_GATEWAY_CIRCUIT_THRESHOLD} 个不同账号遭遇上游网关/网络异常，"
                                "已自动暂停后台调度等待管理员排查"
                            )
                            await self._trip_circuit_breaker(
                                pause_reason=trip_reason,
                                alert_title="轻云签 · 全局熔断告警（网关异常）",
                                alert_body=(
                                    f"### 调度器已自动暂停\n"
                                    f"- 触发原因：{trip_reason}\n"
                                    f"- 业务日期：{today_cst}\n"
                                    f"- 最近异常摘要：{c_summary}\n"
                                    f"- 账号处理：涉及账号均保持 `active`，未被误标失效。"
                                ),
                            )
                            break
                        continue

                    self._consecutive_gateway_accounts.clear()

                    if c_kind == "auth_invalid":
                        cur_ts = float(now_shanghai(self.clock).timestamp())
                        cutoff = cur_ts - _MASS_AUTH_WINDOW_SEC
                        self._mass_auth_invalid_window = [
                            (ts, aid) for ts, aid in self._mass_auth_invalid_window if ts >= cutoff
                        ]
                        self._mass_auth_invalid_window.append((cur_ts, account_id))
                        distinct_ids = list(
                            dict.fromkeys(aid for _, aid in self._mass_auth_invalid_window)
                        )
                        if len(distinct_ids) >= _MASS_AUTH_CIRCUIT_THRESHOLD:
                            tripped = True
                            trip_reason = (
                                f"全局熔断：10 分钟内累计 {len(distinct_ids)} 个不同账号返回登录态失效，"
                                "疑似应用签名密钥更新或网关风控，已暂停调度并回滚误标账号"
                            )
                            rolled_back_accounts = await self._trip_circuit_breaker(
                                pause_reason=trip_reason,
                                alert_title="轻云签 · 全局熔断告警（群体鉴权失效）",
                                alert_body=(
                                    f"### 调度器已自动暂停并回滚\n"
                                    f"- 触发原因：{trip_reason}\n"
                                    f"- 业务日期：{today_cst}\n"
                                    f"- 已安全回滚账号数：{len(distinct_ids)}\n"
                                    f"- 建议操作：登录 `/admin` 检查应用签名密钥（必要时一键 CDN 刷新）后恢复调度。"
                                ),
                                rollback_account_ids=distinct_ids,
                            )
                            break

            # 车辆与 GRIC 车联参数定期只读刷新（零唤醒、不写 run_logs、常规不发推送，共享熔断）
            if not tripped and due_vehicle_ids:
                for v_idx, account_id in enumerate(due_vehicle_ids):
                    if self._is_paused() or (
                        self._stop_event is not None and self._stop_event.is_set()
                    ):
                        break
                    if is_public and (outcomes or coupon_executed > 0 or v_idx > 0):
                        await self._sleep(self._rng.uniform(*_PUBLIC_ACCOUNT_GAP_RANGE))
                        if self._is_paused() or (
                            self._stop_event is not None and self._stop_event.is_set()
                        ):
                            break
                    try:
                        v_res = await self.executor.run_vehicle_snapshot(
                            account_id,
                            trigger_source="vehicle_scheduled",
                        )
                    except Exception as exc:
                        safe_err = redact_text(str(exc) or exc.__class__.__name__)
                        logger.warning(
                            "调度刷新账号 {} 车辆参数异常（已隔离）: {}",
                            account_id,
                            safe_err,
                        )
                        error_count += 1
                        continue

                    v_kind = str((v_res or {}).get("outcome_kind") or "")
                    v_summary = str((v_res or {}).get("summary") or "")
                    if v_kind == "skipped":
                        continue
                    vehicle_executed += 1

                    if v_kind == "gateway_error":
                        if account_id not in self._consecutive_gateway_accounts:
                            self._consecutive_gateway_accounts.append(account_id)
                        if len(self._consecutive_gateway_accounts) >= _GATEWAY_CIRCUIT_THRESHOLD:
                            tripped = True
                            trip_reason = (
                                f"全局熔断：连续 {_GATEWAY_CIRCUIT_THRESHOLD} 个不同账号遭遇上游网关/网络异常，"
                                "已自动暂停后台调度等待管理员排查"
                            )
                            await self._trip_circuit_breaker(
                                pause_reason=trip_reason,
                                alert_title="轻云签 · 全局熔断告警（网关异常）",
                                alert_body=(
                                    f"### 调度器已自动暂停\n"
                                    f"- 触发原因：{trip_reason}\n"
                                    f"- 业务日期：{today_cst}\n"
                                    f"- 最近异常摘要：{v_summary}\n"
                                    f"- 账号处理：涉及账号均保持 `active`，未被误标失效。"
                                ),
                            )
                            break
                        continue

                    self._consecutive_gateway_accounts.clear()

                    if v_kind == "auth_invalid":
                        cur_ts = float(now_shanghai(self.clock).timestamp())
                        cutoff = cur_ts - _MASS_AUTH_WINDOW_SEC
                        self._mass_auth_invalid_window = [
                            (ts, aid) for ts, aid in self._mass_auth_invalid_window if ts >= cutoff
                        ]
                        self._mass_auth_invalid_window.append((cur_ts, account_id))
                        distinct_ids = list(
                            dict.fromkeys(aid for _, aid in self._mass_auth_invalid_window)
                        )
                        if len(distinct_ids) >= _MASS_AUTH_CIRCUIT_THRESHOLD:
                            tripped = True
                            trip_reason = (
                                f"全局熔断：10 分钟内累计 {len(distinct_ids)} 个不同账号返回登录态失效，"
                                "疑似应用签名密钥更新或网关风控，已暂停调度并回滚误标账号"
                            )
                            rolled_back_accounts = await self._trip_circuit_breaker(
                                pause_reason=trip_reason,
                                alert_title="轻云签 · 全局熔断告警（群体鉴权失效）",
                                alert_body=(
                                    f"### 调度器已自动暂停并回滚\n"
                                    f"- 触发原因：{trip_reason}\n"
                                    f"- 业务日期：{today_cst}\n"
                                    f"- 已安全回滚账号数：{len(distinct_ids)}\n"
                                    f"- 建议操作：登录 `/admin` 检查应用签名密钥（必要时一键 CDN 刷新）后恢复调度。"
                                ),
                                rollback_account_ids=distinct_ids,
                            )
                            break

            # 云端预约出行冗余（仅在原车不可用或用户选择纯云端模式时执行，受全站与个人双重车控开关约束）
            if not tripped and due_departure_ids:
                for d_idx, account_id in enumerate(due_departure_ids):
                    if (
                        self._is_paused()
                        or not _is_truthy_setting(self.db.get_setting("remote_control_enabled", "0"))
                        or (self._stop_event is not None and self._stop_event.is_set())
                    ):
                        break
                    if is_public and (outcomes or coupon_executed > 0 or vehicle_executed > 0 or d_idx > 0):
                        await self._sleep(self._rng.uniform(*_PUBLIC_ACCOUNT_GAP_RANGE))
                        if (
                            self._is_paused()
                            or not _is_truthy_setting(self.db.get_setting("remote_control_enabled", "0"))
                            or (self._stop_event is not None and self._stop_event.is_set())
                        ):
                            break
                    try:
                        d_res = await self.executor.run_vehicle_departure_plan(
                            account_id,
                            trigger_source="departure_scheduled",
                        )
                    except Exception as exc:
                        safe_err = redact_text(str(exc) or exc.__class__.__name__)
                        logger.warning(
                            "调度执行账号 {} 预约出行冗余异常（已隔离）: {}",
                            account_id,
                            safe_err,
                        )
                        error_count += 1
                        continue

                    d_kind = str((d_res or {}).get("outcome_kind") or "")
                    d_summary = str((d_res or {}).get("summary") or "")
                    if d_kind == "skipped":
                        continue
                    departure_executed += 1

                    if d_kind == "gateway_error":
                        if account_id not in self._consecutive_gateway_accounts:
                            self._consecutive_gateway_accounts.append(account_id)
                        if len(self._consecutive_gateway_accounts) >= _GATEWAY_CIRCUIT_THRESHOLD:
                            tripped = True
                            trip_reason = (
                                f"全局熔断：连续 {_GATEWAY_CIRCUIT_THRESHOLD} 个不同账号遭遇上游网关/网络异常，"
                                "已自动暂停后台调度等待管理员排查"
                            )
                            await self._trip_circuit_breaker(
                                pause_reason=trip_reason,
                                alert_title="轻云签 · 全局熔断告警（网关异常）",
                                alert_body=(
                                    f"### 调度器已自动暂停\n"
                                    f"- 触发原因：{trip_reason}\n"
                                    f"- 业务日期：{today_cst}\n"
                                    f"- 最近异常摘要：{d_summary}\n"
                                    f"- 账号处理：涉及账号均保持 `active`，未被误标失效。"
                                ),
                            )
                            break
                        continue

                    self._consecutive_gateway_accounts.clear()

            return {
                "paused": False,
                "biz_date": today_cst,
                "due_count": len(due_items),
                "executed": len(outcomes),
                "coupon_due_count": len(due_coupon_ids),
                "coupon_executed": coupon_executed,
                "vehicle_due_count": len(due_vehicle_ids),
                "vehicle_executed": vehicle_executed,
                "departure_due_count": len(due_departure_ids),
                "departure_executed": departure_executed,
                "error_count": error_count,
                "circuit_breaker_tripped": tripped,
                "circuit_breaker_reason": trip_reason,
                "rolled_back_accounts": rolled_back_accounts,
                "outcomes": outcomes,
            }
