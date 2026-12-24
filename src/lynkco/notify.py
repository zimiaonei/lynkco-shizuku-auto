# -*- coding: utf-8 -*-
"""
多渠道通知模块：保留 Bark、飞书、钉钉、企业微信 4 个渠道，显式禁用桌面代理继承，
单个渠道推送失败不影响主任务结果。
Bark 默认使用 GET 模式对齐 `https://api.day.app/<key>/<title>/<body>?group=...&ttl=...`，
并支持通过 `LYNKCO_BARK_METHOD=post` 切换为 JSON POST 模式。
"""
from __future__ import annotations

import re
from typing import Any, Callable, Mapping
from urllib.parse import quote

from loguru import logger
import requests

from .common import env_value, redact_text, register_secret_value

BARK_DEFAULT_BASE = "https://api.day.app"
BARK_DEFAULT_GROUP = "example"
BARK_DEFAULT_TTL = 600
BARK_DEFAULT_METHOD = "get"
BARK_CONNECT_TIMEOUT = 5
BARK_READ_TIMEOUT = 15

_NOTIFY_ENV_SPECS: dict[str, tuple[str, ...]] = {
    "bark": ("LYNKCO_BARK_KEY",),
    "feishu": ("LYNKCO_FEISHU_WEBHOOK", "PUSH_FEI_SHU_WEBHOOK"),
    "dingtalk": ("LYNKCO_DINGTALK_WEBHOOK", "PUSH_DING_TALK_WEBHOOK"),
    "wecom": ("LYNKCO_WECOM_WEBHOOK", "PUSH_WE_COM_WEBHOOK"),
}


def _notify_value(env_names: tuple[str, ...]) -> str:
    for env_name in env_names:
        val = env_value(env_name)
        if val:
            register_secret_value(val)
            return val
    return ""


def _resolve_bark_group(group: str | None) -> str:
    if isinstance(group, str) and group.strip():
        return group.strip()
    return env_value("LYNKCO_BARK_GROUP", BARK_DEFAULT_GROUP)


def _resolve_bark_ttl(ttl: int | str | None) -> int | None:
    raw = ttl if ttl is not None else env_value("LYNKCO_BARK_TTL")
    if raw in (None, ""):
        return BARK_DEFAULT_TTL
    raw_str = str(raw).strip().lower()
    if raw_str in ("0", "none", "off", "false"):
        return None
    try:
        parsed = int(raw_str)
        return parsed if parsed > 0 else None
    except ValueError:
        logger.warning("LYNKCO_BARK_TTL 配置值非法（{}），已回退默认值 {}", raw, BARK_DEFAULT_TTL)
        return BARK_DEFAULT_TTL


def _resolve_bark_method(method: str | None) -> str:
    raw = (method or env_value("LYNKCO_BARK_METHOD", BARK_DEFAULT_METHOD)).strip().lower()
    return "post" if raw == "post" else "get"


def get_configured_notify_channels() -> dict[str, bool]:
    """返回 4 个推送渠道的配置就绪状态（绝不返回明文 Key/Webhook）。"""
    return {
        channel: bool(_notify_value(env_names))
        for channel, env_names in _NOTIFY_ENV_SPECS.items()
    }


def _get_json(
    url: str,
    *,
    params: dict[str, Any] | None = None,
    session: requests.Session | None = None,
) -> dict[str, Any]:
    created_session = session is None
    sess = session if session is not None else requests.Session()
    try:
        sess.trust_env = False
        response = sess.get(
            url,
            params=params,
            timeout=(BARK_CONNECT_TIMEOUT, BARK_READ_TIMEOUT),
            allow_redirects=False,
        )
        if isinstance(response.status_code, int) and 300 <= response.status_code < 400:
            raise RuntimeError(f"通知请求遭遇重定向拦截（HTTP {response.status_code}）")
        response.raise_for_status()
        try:
            return response.json()
        except ValueError:
            return {"status_code": response.status_code}
    finally:
        if created_session:
            sess.close()


def _post_json(
    url: str,
    payload: dict[str, Any],
    *,
    params: dict[str, Any] | None = None,
    session: requests.Session | None = None,
) -> dict[str, Any]:
    created_session = session is None
    sess = session if session is not None else requests.Session()
    try:
        sess.trust_env = False
        response = sess.post(
            url,
            params=params,
            json=payload,
            headers={"Content-Type": "application/json; charset=utf-8"},
            timeout=(BARK_CONNECT_TIMEOUT, BARK_READ_TIMEOUT),
            allow_redirects=False,
        )
        if isinstance(response.status_code, int) and 300 <= response.status_code < 400:
            raise RuntimeError(f"通知请求遭遇重定向拦截（HTTP {response.status_code}）")
        response.raise_for_status()
        try:
            return response.json()
        except ValueError:
            return {"status_code": response.status_code}
    finally:
        if created_session:
            sess.close()


_TASK_TOTAL_DAYS_RE = re.compile(r"(\d+)\s*天")


def format_task_progress(name: str, process: str) -> tuple[str, bool]:
    """
    解析并格式化领克签到任务进度：
    - `getTaskList` 的 `taskProcess` 为「距离完成还差的天数」（0 表示已完成）；
    - 同时兼容形如 `X/Y` 的分数格式（如单元测试或扩展任务）。
    返回 `(可读进度文案, 是否已完成)`。
    """
    proc = str(process or "").strip()
    if not proc or proc == "?":
        return "未知", False
    if "/" in proc:
        left, right = [part.strip() for part in proc.split("/", 1)]
        done = bool(left and right and left == right and right != "0")
        return proc, done
    if re.fullmatch(r"\d+", proc):
        remaining = int(proc)
        if remaining == 0:
            return "已完成", True
        match = _TASK_TOTAL_DAYS_RE.search(str(name or ""))
        if match:
            total = int(match.group(1))
            if 0 < remaining <= total:
                completed = total - remaining
                return f"{completed}/{total} 天（还差 {remaining} 天）", False
        return f"还差 {remaining} 天", False
    return proc, False


def _extract_point(energy_resp: dict[str, Any]) -> str:
    """从 /app/energy/myEnergy 响应中提取 Co客积分（data.point）。"""
    raw = (energy_resp.get("data") or {}).get("point")
    return "?" if raw in (None, "") else str(raw)


def _extract_growth(growth_resp: dict[str, Any]) -> tuple[str, str]:
    """从 /app/energy/my/growth 响应中提取能量体等级（name）与能量体数值（growth）。"""
    data = growth_resp.get("data") or {}
    level = data.get("accountLevelVo") or data
    raw_name = level.get("name")
    raw_growth = level.get("growth")
    return (
        "?" if raw_name in (None, "") else str(raw_name),
        "?" if raw_growth in (None, "") else str(raw_growth),
    )


def _extract_tasks(tasks_resp: dict[str, Any]) -> list[dict[str, str]]:
    raw_tasks = tasks_resp.get("data") or []
    if not isinstance(raw_tasks, list):
        return []
    tasks: list[dict[str, str]] = []
    for task in raw_tasks:
        if not isinstance(task, dict):
            continue
        rewards = task.get("rewardContent") or []
        reward = (
            ", ".join(str(item) for item in rewards)
            if isinstance(rewards, list)
            else str(rewards)
        )
        raw_proc = task.get("taskProcess")
        proc_str = "?" if raw_proc in (None, "") else str(raw_proc)
        tasks.append(
            {
                "name": str(task.get("taskName") or "?"),
                "process": proc_str,
                "reward": reward or "无奖励字段",
            }
        )
    return tasks


def _format_numeric_delta(before: str, after: str) -> str:
    try:
        delta = int(after) - int(before)
        if delta > 0:
            return f"（+{delta}）"
        if delta < 0:
            return f"（{delta}）"
        return "（无变化）"
    except (ValueError, TypeError):
        return ""


def build_markdown_report(result: dict[str, Any]) -> str:
    """将每日任务结果组装为统一 Markdown 推送正文（术语对齐领克官方 App：Co客积分 / 能量体 / 补签卡）。"""
    lines: list[str] = []

    if result.get("already_signed"):
        lines.append("### 签到")
        lines.append("- 今日已签到，无需重复签到")
    else:
        sign_result = result.get("sign_result") or {}
        sign_ok = bool(sign_result.get("success"))
        sign_data = sign_result.get("data") or {}
        if sign_ok:
            lines.append("### 签到成功")
            reward_parts: list[str] = []
            reward_energy = sign_data.get("rewardEnergyNumber")
            reward_points = sign_data.get("rewardPointNumber")
            reward_card = sign_data.get("rewardSignCardNumber")
            if reward_energy not in (None, "", 0, "0"):
                reward_parts.append(f"能量体 +{reward_energy}")
            if reward_points not in (None, "", 0, "0"):
                reward_parts.append(f"Co客积分 +{reward_points}")
            if reward_card not in (None, "", 0, "0"):
                reward_parts.append(f"补签卡 +{reward_card} 张")
            if reward_parts:
                lines.append(f"- 本次签到奖励：**{'、'.join(reward_parts)}**")
        else:
            lines.append("### 签到失败")
            lines.append(f"- {sign_result.get('message', '未知错误')}")

    continue_data = (result.get("continue_info") or {}).get("data") or {}
    continue_days = continue_data.get("continueDays")
    sign_card = continue_data.get("signCardNumber")
    if continue_days is not None:
        lines.append(f"- 连续签到：**{continue_days} 天**")
    if sign_card is not None:
        lines.append(f"- 补签卡剩余：**{sign_card} 张**")

    share_result = result.get("share_result")
    if share_result is not None:
        lines.append("\n### 分享任务")
        if share_result.get("ok"):
            lines.append("- 状态：**上报成功**")
            article_title = share_result.get("articleTitle")
            if article_title:
                lines.append(f"- 分享文章：{article_title}")
        else:
            detail = share_result.get("detail") or {}
            lines.append(f"- 状态：**失败**（{detail.get('message', '详情见日志')}）")

    point_before = _extract_point(result.get("energy_before") or {})
    point_after = _extract_point(result.get("energy_after") or {})
    lines.append("\n### Co客积分变化")
    point_delta_str = _format_numeric_delta(point_before, point_after)
    lines.append(f"- {point_before} -> **{point_after}** {point_delta_str}".rstrip())

    level_before, energy_before = _extract_growth(result.get("growth_before") or {})
    level_after, energy_after = _extract_growth(result.get("growth_after") or {})
    lines.append("\n### 能量体与等级")
    energy_delta_str = _format_numeric_delta(energy_before, energy_after)
    lines.append(f"- 能量体：{energy_before} -> **{energy_after}** {energy_delta_str}".rstrip())
    if level_before != "?" and level_after != "?" and level_before != level_after:
        lines.append(f"- 能量体等级：{level_before} -> **{level_after}**")
    else:
        shown_level = level_after if level_after != "?" else level_before
        lines.append(f"- 能量体等级：**{shown_level}**")

    tasks = _extract_tasks(result.get("tasks_after") or result.get("tasks_before") or {})
    if tasks:
        lines.append("\n### 签到任务进度")
        for task in tasks:
            proc_display, _ = format_task_progress(task["name"], task["process"])
            lines.append(f"- {task['name']}：`{proc_display}`（{task['reward']}）")

    return "\n".join(lines)


def send_bark_notification(
    title: str,
    markdown_body: str,
    group: str | None = None,
    icon: str | None = None,
    level: str = "active",
    bark_key: str | None = None,
    open_url: str | None = None,
    *,
    ttl: int | str | None = None,
    method: str | None = None,
    base_url: str | None = None,
    session: requests.Session | None = None,
) -> dict[str, Any]:
    """
    发送 Bark 推送通知：
    - 默认 `GET` 模式：`https://api.day.app/<key>/<quote(title)>/<quote(body)>?group=...&ttl=...`
    - 可选 `POST` 模式（`LYNKCO_BARK_METHOD=post`）：`POST https://api.day.app/<key>` 携带 JSON 体与 `group`/`ttl`。
    """
    key = bark_key or _notify_value(_NOTIFY_ENV_SPECS["bark"])
    if not key:
        return {"skipped": True}
    register_secret_value(key)

    resolved_group = _resolve_bark_group(group)
    resolved_ttl = _resolve_bark_ttl(ttl)
    resolved_method = _resolve_bark_method(method)
    resolved_base = (
        base_url.strip() if isinstance(base_url, str) and base_url.strip() else BARK_DEFAULT_BASE
    ).rstrip("/")
    encoded_key = quote(str(key), safe="")

    if resolved_method == "get":
        encoded_title = quote(str(title), safe="")
        encoded_body = quote(str(markdown_body), safe="")
        url = f"{resolved_base}/{encoded_key}/{encoded_title}/{encoded_body}"
        params: dict[str, Any] = {"group": resolved_group}
        if resolved_ttl is not None:
            params["ttl"] = str(resolved_ttl)
        if icon:
            params["icon"] = icon
        if open_url:
            params["url"] = open_url
        if level and level != "active":
            params["level"] = level
        return _get_json(url, params=params, session=session)

    url = f"{resolved_base}/{encoded_key}"
    payload: dict[str, Any] = {
        "title": title,
        "markdown": markdown_body,
        "group": resolved_group,
        "level": level,
    }
    if resolved_ttl is not None:
        payload["ttl"] = resolved_ttl
    if icon:
        payload["icon"] = icon
    if open_url:
        payload["url"] = open_url
    return _post_json(url, payload, session=session)


def send_wecom_notification(
    title: str,
    markdown_body: str,
    webhook: str | None = None,
    open_url: str | None = None,
    *,
    session: requests.Session | None = None,
) -> dict[str, Any]:
    url = webhook or _notify_value(_NOTIFY_ENV_SPECS["wecom"])
    if not url:
        return {"skipped": True}
    register_secret_value(url)
    body = f"# {title}\n\n{markdown_body}"
    if open_url:
        body += f"\n\n[打开详情]({open_url})"
    return _post_json(url, {"msgtype": "markdown", "markdown": {"content": body}}, session=session)


def send_dingtalk_notification(
    title: str,
    markdown_body: str,
    webhook: str | None = None,
    open_url: str | None = None,
    *,
    session: requests.Session | None = None,
) -> dict[str, Any]:
    url = webhook or _notify_value(_NOTIFY_ENV_SPECS["dingtalk"])
    if not url:
        return {"skipped": True}
    register_secret_value(url)
    body = f"# {title}\n\n{markdown_body}"
    if open_url:
        body += f"\n\n[打开详情]({open_url})"
    return _post_json(
        url,
        {"msgtype": "markdown", "markdown": {"title": title, "text": body}},
        session=session,
    )


def send_feishu_notification(
    title: str,
    markdown_body: str,
    webhook: str | None = None,
    open_url: str | None = None,
    *,
    session: requests.Session | None = None,
) -> dict[str, Any]:
    url = webhook or _notify_value(_NOTIFY_ENV_SPECS["feishu"])
    if not url:
        return {"skipped": True}
    register_secret_value(url)
    body = markdown_body
    if open_url:
        body += f"\n\n打开详情：{open_url}"
    payload = {
        "msg_type": "post",
        "content": {
            "post": {
                "zh_cn": {
                    "title": title,
                    "content": [[{"tag": "text", "text": body}]],
                }
            }
        },
    }
    return _post_json(url, payload, session=session)


def _dispatch_channels(
    senders: Mapping[str, Callable[[], dict[str, Any]]],
    *,
    extra_secrets: tuple[str, ...] = (),
) -> dict[str, dict[str, Any]]:
    results: dict[str, dict[str, Any]] = {}
    for channel, sender in senders.items():
        try:
            results[channel] = sender()
        except Exception as exc:
            safe_err = redact_text(str(exc), extra_secrets=extra_secrets)
            logger.warning("{} 推送失败（不影响任务结果）: {}", channel, safe_err)
            results[channel] = {"skipped": True, "error": safe_err}

    if all(item.get("skipped") for item in results.values()):
        logger.info("未配置任何通知渠道，已跳过推送。")
    return results


def _clean_cfg_str(value: Any) -> str:
    if value is None or isinstance(value, bool):
        return ""
    return str(value).strip()


def send_notifications_for_account(
    title: str,
    markdown_body: str,
    notify_config: Mapping[str, Any],
    *,
    bark_base_url: str | None = None,
    level: str = "active",
    open_url: str | None = None,
    session: requests.Session | None = None,
) -> dict[str, dict[str, Any]]:
    """
    多账号隔离推送入口：仅读取 `notify_config` 显式配置，绝不读取环境变量兜底；
    强制设置 `trust_env=False` 与 `allow_redirects=False`，单渠道失败互不影响。
    """
    if session is not None:
        session.trust_env = False

    cfg = notify_config if isinstance(notify_config, Mapping) else {}
    bark_key = _clean_cfg_str(cfg.get("barkKey"))
    feishu_webhook = _clean_cfg_str(cfg.get("feishuWebhook"))
    dingtalk_webhook = _clean_cfg_str(cfg.get("dingtalkWebhook"))
    wecom_webhook = _clean_cfg_str(cfg.get("wecomWebhook"))

    extra_secrets = tuple(
        val for val in (bark_key, feishu_webhook, dingtalk_webhook, wecom_webhook) if val
    )
    for secret_val in extra_secrets:
        register_secret_value(secret_val)

    def _send_bark() -> dict[str, Any]:
        if not bark_key:
            return {"skipped": True}
        bark_group = _clean_cfg_str(cfg.get("barkGroup")) or BARK_DEFAULT_GROUP
        bark_icon = _clean_cfg_str(cfg.get("barkIcon")) or None
        bark_method = _clean_cfg_str(cfg.get("barkMethod")) or BARK_DEFAULT_METHOD
        raw_ttl = cfg.get("barkTtl")
        is_blank_ttl = raw_ttl is None or (isinstance(raw_ttl, str) and not raw_ttl.strip())
        bark_ttl: int | str = BARK_DEFAULT_TTL if is_blank_ttl else raw_ttl
        return send_bark_notification(
            title,
            markdown_body,
            group=bark_group,
            icon=bark_icon,
            level=level,
            bark_key=bark_key,
            open_url=open_url,
            ttl=bark_ttl,
            method=bark_method,
            base_url=bark_base_url,
            session=session,
        )

    senders: dict[str, Callable[[], dict[str, Any]]] = {
        "bark": _send_bark,
        "feishu": (
            (
                lambda: send_feishu_notification(
                    title,
                    markdown_body,
                    webhook=feishu_webhook,
                    open_url=open_url,
                    session=session,
                )
            )
            if feishu_webhook
            else (lambda: {"skipped": True})
        ),
        "dingtalk": (
            (
                lambda: send_dingtalk_notification(
                    title,
                    markdown_body,
                    webhook=dingtalk_webhook,
                    open_url=open_url,
                    session=session,
                )
            )
            if dingtalk_webhook
            else (lambda: {"skipped": True})
        ),
        "wecom": (
            (
                lambda: send_wecom_notification(
                    title,
                    markdown_body,
                    webhook=wecom_webhook,
                    open_url=open_url,
                    session=session,
                )
            )
            if wecom_webhook
            else (lambda: {"skipped": True})
        ),
    }
    return _dispatch_channels(senders, extra_secrets=extra_secrets)


def send_notifications(
    title: str,
    markdown_body: str,
    *,
    group: str | None = None,
    ttl: int | str | None = None,
    icon: str | None = None,
    open_url: str | None = None,
    session: requests.Session | None = None,
) -> dict[str, dict[str, Any]]:
    """按配置推送至已启用的渠道（Bark / 飞书 / 钉钉 / 企业微信）。"""
    senders = {
        "bark": lambda: send_bark_notification(
            title,
            markdown_body,
            group=group,
            ttl=ttl,
            icon=icon,
            open_url=open_url,
            session=session,
        ),
        "feishu": lambda: send_feishu_notification(
            title, markdown_body, open_url=open_url, session=session
        ),
        "dingtalk": lambda: send_dingtalk_notification(
            title, markdown_body, open_url=open_url, session=session
        ),
        "wecom": lambda: send_wecom_notification(
            title, markdown_body, open_url=open_url, session=session
        ),
    }
    return _dispatch_channels(senders)


def build_aftersale_coupon_markdown_report(result: Mapping[str, Any]) -> str:
    """将售后服务券巡检/领取结果组装为 Markdown 推送正文。"""
    counts = result.get("counts") or {}
    claimed = result.get("claimed") or []
    already_submit = result.get("already_claimed_on_submit") or []
    ineligible = result.get("ineligible") or []
    unavailable = result.get("unavailable") or []
    failed = result.get("failed") or []
    risk_stopped = bool(result.get("risk_stopped"))

    lines: list[str] = []
    if claimed:
        lines.append(f"### 成功领取 {len(claimed)} 张售后服务券")
        for item in claimed:
            if not isinstance(item, Mapping):
                continue
            name = str(item.get("name") or "售后服务券")
            val = str(item.get("value") or "").strip()
            validity = str(item.get("validity") or "").strip()
            label = f"{name}（{val}）" if val else name
            if validity:
                lines.append(f"- **{label}** · {validity}")
            else:
                lines.append(f"- **{label}**")
    elif risk_stopped:
        lines.append("### 售后服务券巡检已中止（风控/验证码）")
    else:
        lines.append("### 售后服务券巡检结果")
        lines.append("- 本次未新增领取售后服务券")

    if risk_stopped:
        err_msg = redact_text(str(result.get("error_message") or "触发风控或验证码拦截"))
        lines.append(f"\n> ⚠️ 已立即中止后续领取：{err_msg}（本工具不绕过验证码，请稍后或手动前往 App 查看）")

    lines.append("\n### 巡检统计")
    lines.append(f"- 在架售后券总数：**{int(counts.get('total') or 0)}**")
    skipped_paid = int(counts.get("skipped_paid") or 0)
    already_cnt = int(counts.get("already_claimed") or 0) + len(already_submit)
    inelig_cnt = int(counts.get("ineligible_cached") or 0) + len(ineligible)
    if already_cnt:
        lines.append(f"- 已领跳过：{already_cnt}")
    if skipped_paid:
        lines.append(f"- 非免费/积分券跳过：{skipped_paid}")
    if inelig_cnt:
        lines.append(f"- 不符合资格跳过：{inelig_cnt}")
    if unavailable:
        lines.append(f"- 暂不可领：{len(unavailable)}")
    if failed:
        lines.append(f"- 领取失败：{len(failed)}")

    return "\n".join(lines)

