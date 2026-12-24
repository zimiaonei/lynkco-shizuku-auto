# -*- coding: utf-8 -*-
"""
GRIC 密钥云端自动提取编排服务（统一支持 L2 一键 GitHub Actions 闭环 + L1 免 Token 加密信封粘贴）：
- 服务端仅在内存中持有一次性 X25519 私钥与 `job_nonce`（默认 30 分钟过期），绝不落盘；
- 可选 GitHub 细粒度 PAT（仅需本仓库 `actions:write`）经 `AES-256-GCM` 绑定 AAD 加密存储在 `settings` 表；
- L2 一键模式：派发 `extract-gric-secret.yml` -> 轮询运行状态 -> 下载加密 Artifact ZIP（上限 256 KB）->
  内存私钥解密 `CCSEAL1.` -> 加密写入 `system_secrets` -> 尽量删除远端临时 Artifact；
- L1 免 Token 模式：管理员无需配置任何 PAT，点生成公钥与 nonce 去 GitHub Actions 触发后粘贴密文一键解包入库。
"""
from __future__ import annotations

from datetime import datetime, timezone
import io
import json
import re
import secrets as std_secrets
import threading
import time
from typing import Any, Callable, Mapping
import zipfile

import requests

from server.config import now_shanghai
from server.crypto import CryptoBox
from server.db import Database
from server.services.app_secrets import AppSecretsService
from src.lynkco.common import env_value, redact_text, register_secret_value
from src.lynkco.gric_seal import (
    fingerprint_public_key,
    generate_ephemeral_keypair,
    unseal_gric_payload,
)

DEFAULT_GITHUB_REPO = "zimiaonei/lynkco-shizuku-auto"
DEFAULT_GITHUB_REF = "master"
WORKFLOW_FILENAME = "extract-gric-secret.yml"
SESSION_TTL_SEC = 1800
_SETTINGS_KEY = "gric_extract_gh_config_enc"
_MAX_ARTIFACT_ZIP_BYTES = 256 * 1024
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_REF_RE = re.compile(r"^[A-Za-z0-9_./-]{1,128}$")
_VALID_SYSIMG_APIS = frozenset({"31", "30", "34", "33"})
DEFAULT_SYSIMG_API = "31"


def _parse_iso_ts(raw: Any) -> float:
    text = str(raw or "").strip()
    if not text:
        return 0.0
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return float(dt.timestamp())
    except ValueError:
        return 0.0


def _validate_gric_secret_value(raw: Any) -> str:
    cleaned = str(raw or "").strip()
    if not (8 <= len(cleaned) <= 128):
        raise ValueError("解包得到的 gricSecret 长度非法")
    if any(ch.isspace() or ord(ch) < 33 or ord(ch) > 126 for ch in cleaned):
        raise ValueError("解包得到的 gricSecret 包含非法字符")
    return cleaned


class GricExtractService:
    """管理员 GRIC 密钥云端自动提取（L2）与免 Token 一次性信封（L1）服务。"""

    def __init__(
        self,
        db: Database,
        crypto: CryptoBox,
        secrets_svc: AppSecretsService,
        *,
        admin_alert: Any = None,
        session_factory: Callable[[], Any] | None = None,
        bg_poll_interval_sec: float = 15.0,
        clock: Callable[[], datetime | float | int] | None = None,
    ) -> None:
        self.db = db
        self.crypto = crypto
        self.secrets_svc = secrets_svc
        self.admin_alert = admin_alert
        self._session_factory = session_factory
        self._bg_poll_interval_sec = max(0.02, float(bg_poll_interval_sec))
        self._result_callback: Callable[[str], None] | None = None
        self._bg_stop_event = threading.Event()
        self._bg_thread: threading.Thread | None = None
        self.clock = clock
        self._lock = threading.Lock()
        self._session: dict[str, Any] | None = None

    def set_result_callback(self, callback: Callable[[str], None] | None) -> None:
        """注册桌面托盘/本地通知回调，在后台自动提取结束时推送脱敏状态。"""
        with self._lock:
            self._result_callback = callback

    def _build_http_session(self) -> Any:
        return self._session_factory() if self._session_factory is not None else None

    def stop_background_poller(self) -> None:
        """停止后台轮询线程（用于优雅退出与单测清理）。"""
        with self._lock:
            evt = self._bg_stop_event
            th = self._bg_thread
        evt.set()
        if th is not None and th.is_alive() and th is not threading.current_thread():
            th.join(timeout=0.5)

    def _start_bg_poller(self, job_nonce: str) -> None:
        with self._lock:
            self._bg_stop_event.set()
            stop_evt = threading.Event()
            self._bg_stop_event = stop_evt

            def _loop() -> None:
                while not stop_evt.wait(self._bg_poll_interval_sec):
                    with self._lock:
                        now_ts = self._now_ts()
                        self._clear_expired_locked(now_ts)
                        s = self._session
                        if (
                            s is None
                            or s.get("job_nonce") != job_nonce
                            or s.get("mode") != "auto"
                            or s.get("state") not in ("queued", "in_progress")
                        ):
                            if s is not None and s.get("job_nonce") == job_nonce and s.get("state") == "expired":
                                expired_msg = str(s.get("message") or "")
                                run_url = str(s.get("run_url") or "")
                            else:
                                return
                            should_notify_expired = True
                        else:
                            expired_msg = ""
                            run_url = ""
                            should_notify_expired = False
                    if should_notify_expired:
                        self._emit_terminal_notice(
                            job_nonce=job_nonce,
                            ok=False,
                            message=expired_msg,
                            run_url=run_url,
                        )
                        return

                    self._poll_auto_session(session=self._build_http_session())
                    with self._lock:
                        s_after = self._session
                        if (
                            s_after is None
                            or s_after.get("job_nonce") != job_nonce
                            or s_after.get("state") not in ("queued", "in_progress")
                        ):
                            return

            th = threading.Thread(
                target=_loop,
                name=f"cloudcheck-gric-poll-{job_nonce[:6]}",
                daemon=True,
            )
            self._bg_thread = th
            th.start()

    def _emit_terminal_notice(
        self,
        *,
        job_nonce: str,
        ok: bool,
        apk_version: str = "",
        verified_by: str = "",
        message: str = "",
        run_url: str = "",
    ) -> None:
        with self._lock:
            s = self._session
            if s is None or s.get("job_nonce") != job_nonce or s.get("notified"):
                return
            s["notified"] = True
            cb = self._result_callback

        if ok:
            title = "【轻云签】GRIC 车联密钥提取成功"
            body = (
                f"已通过 X25519 端到端解密校验并加密入库"
                f"（APK v{apk_version or 'latest'}，校验：{verified_by or 'online_dual_probe_no_har'}），"
                f"一次性私钥已销毁，第二层实时车况已解锁。"
            )
            tray_msg = "GRIC 车联密钥已自动提取并加密入库，第二层实时车况已解锁"
        else:
            title = "【轻云签】GRIC 车联密钥提取未成功"
            safe_msg = redact_text(message or "云端提取未成功，请前往管理后台查看运行日志。")
            body = safe_msg
            tray_msg = f"GRIC 云端提取未成功：{safe_msg[:80]}"

        if self.admin_alert is not None:
            try:
                self.admin_alert.send_alert(
                    title,
                    body,
                    open_url=run_url or None,
                    session=self._build_http_session(),
                )
            except Exception:
                pass
        if cb is not None:
            try:
                cb(tray_msg)
            except Exception:
                pass

    def _now_ts(self) -> float:
        return float(now_shanghai(self.clock).timestamp())

    def _load_gh_config_raw(self) -> dict[str, str]:
        enc = self.db.get_setting(_SETTINGS_KEY, "")
        data: dict[str, str] = {
            "github_repo": DEFAULT_GITHUB_REPO,
            "github_ref": DEFAULT_GITHUB_REF,
            "github_pat": "",
        }
        if enc:
            try:
                plain = self.crypto.decrypt_field(
                    enc,
                    table="settings",
                    record_id=_SETTINGS_KEY,
                    column="value",
                )
                parsed = json.loads(plain)
                if isinstance(parsed, dict):
                    repo = str(parsed.get("github_repo") or "").strip()
                    ref = str(parsed.get("github_ref") or "").strip()
                    pat = str(parsed.get("github_pat") or "").strip()
                    if repo and _REPO_RE.fullmatch(repo):
                        data["github_repo"] = repo
                    if ref and _REF_RE.fullmatch(ref):
                        data["github_ref"] = ref
                    if pat:
                        register_secret_value(pat)
                        data["github_pat"] = pat
            except Exception:
                pass
        return data

    def _effective_gh_config(self) -> tuple[dict[str, str], str]:
        cfg = self._load_gh_config_raw()
        if cfg["github_pat"]:
            return cfg, "db"
        env_pat = env_value("GITHUB_GRIC_WORKFLOW_TOKEN")
        if env_pat:
            register_secret_value(env_pat)
            merged = dict(cfg)
            merged["github_pat"] = env_pat
            return merged, "env"
        return cfg, ""

    def _workflow_url(self, repo: str) -> str:
        safe_repo = repo if _REPO_RE.fullmatch(repo) else DEFAULT_GITHUB_REPO
        return f"https://github.com/{safe_repo}/actions/workflows/{WORKFLOW_FILENAME}"

    def get_config_status(self) -> dict[str, Any]:
        cfg, pat_source = self._effective_gh_config()
        db_cfg = self._load_gh_config_raw()
        return {
            "github_repo": cfg["github_repo"],
            "github_ref": cfg["github_ref"],
            "has_github_pat": bool(cfg["github_pat"]),
            "pat_in_db": bool(db_cfg["github_pat"]),
            "pat_source": pat_source,
            "workflow_url": self._workflow_url(cfg["github_repo"]),
        }

    def save_github_config(
        self,
        *,
        github_repo: str | None = None,
        github_ref: str | None = None,
        github_pat: str | None = None,
        clear_pat: bool = False,
    ) -> dict[str, Any]:
        current = self._load_gh_config_raw()
        repo = current["github_repo"]
        if github_repo is not None:
            cleaned_repo = github_repo.strip()
            if not _REPO_RE.fullmatch(cleaned_repo):
                raise ValueError("github_repo 格式非法（须为 owner/repo）")
            repo = cleaned_repo
        ref = current["github_ref"]
        if github_ref is not None:
            cleaned_ref = github_ref.strip()
            if not _REF_RE.fullmatch(cleaned_ref):
                raise ValueError("github_ref 分支名格式非法")
            ref = cleaned_ref
        pat = current["github_pat"]
        if clear_pat:
            pat = ""
        elif github_pat is not None and github_pat.strip():
            cleaned_pat = github_pat.strip()
            if len(cleaned_pat) < 12 or len(cleaned_pat) > 256:
                raise ValueError("GitHub PAT 长度非法")
            register_secret_value(cleaned_pat)
            pat = cleaned_pat

        payload = json.dumps(
            {"github_repo": repo, "github_ref": ref, "github_pat": pat},
            ensure_ascii=False,
            separators=(",", ":"),
        )
        enc = self.crypto.encrypt_field(
            payload,
            table="settings",
            record_id=_SETTINGS_KEY,
            column="value",
        )
        now_iso = now_shanghai(self.clock).isoformat()
        with self.db.transaction() as conn:
            self.db.set_setting(_SETTINGS_KEY, enc, conn=conn, updated_at=now_iso)
        return self.get_config_status()

    def _clear_expired_locked(self, now_ts: float) -> None:
        if self._session is None:
            return
        if self._session.get("state") in ("awaiting_paste", "queued", "in_progress"):
            if now_ts >= float(self._session.get("expires_at") or 0):
                self._session["priv_raw"] = b""
                self._session["state"] = "expired"
                self._session["message"] = "提取会话已超过 30 分钟有效期，已自动销毁内存私钥，请重新发起。"

    def _public_session_dict_locked(self, now_ts: float) -> dict[str, Any] | None:
        if self._session is None:
            return None
        s = self._session
        rem = max(0, int(float(s.get("expires_at") or 0) - now_ts))
        return {
            "state": str(s.get("state") or "idle"),
            "mode": str(s.get("mode") or ""),
            "job_nonce": str(s.get("job_nonce") or ""),
            "sealed_pub_key": str(s.get("sealed_pub_key") or ""),
            "pub_key_fingerprint": str(s.get("pub_key_fingerprint") or ""),
            "sysimg_api": str(s.get("sysimg_api") or DEFAULT_SYSIMG_API),
            "apk_version": str(s.get("apk_version") or ""),
            "verified_by": str(s.get("verified_by") or ""),
            "run_id": s.get("run_id"),
            "run_url": str(s.get("run_url") or ""),
            "workflow_url": str(s.get("workflow_url") or ""),
            "expires_in_sec": rem,
            "bg_polling": bool(s.get("mode") == "auto" and s.get("state") in ("queued", "in_progress")),
            "message": str(s.get("message") or ""),
        }

    def start_manual_session(self) -> dict[str, Any]:
        """L1 免 Token 模式：生成一次性 X25519 密钥对与纯十六进制 nonce（私钥仅存内存）。"""
        priv_raw, pub_b64 = generate_ephemeral_keypair()
        job_nonce = std_secrets.token_hex(8)
        now_ts = self._now_ts()
        cfg, _ = self._effective_gh_config()
        wf_url = self._workflow_url(cfg["github_repo"])
        with self._lock:
            self._bg_stop_event.set()
            self._session = {
                "state": "awaiting_paste",
                "mode": "manual",
                "priv_raw": priv_raw,
                "sealed_pub_key": pub_b64,
                "pub_key_fingerprint": fingerprint_public_key(pub_b64),
                "job_nonce": job_nonce,
                "sysimg_api": DEFAULT_SYSIMG_API,
                "apk_version": "",
                "verified_by": "",
                "run_id": None,
                "run_url": "",
                "workflow_url": wf_url,
                "github_repo": cfg["github_repo"],
                "github_ref": cfg["github_ref"],
                "created_ts": now_ts,
                "expires_at": now_ts + SESSION_TTL_SEC,
                "notified": False,
                "message": "请前往 GitHub Actions 填入下方公钥与 Nonce 运行提取，完成后粘贴 CCSEAL1. 密文。",
            }
            return {
                "ok": True,
                "config": self.get_config_status(),
                "session": self._public_session_dict_locked(now_ts),
            }

    def start_auto_extract(
        self,
        *,
        sysimg_api: str = DEFAULT_SYSIMG_API,
        apk_version: str = "",
        session: Any = None,
    ) -> dict[str, Any]:
        """L2 一键模式：派发 GitHub Actions 提取工作流并启动后台自动轮询回收。"""
        api_val = str(sysimg_api or DEFAULT_SYSIMG_API).strip()
        if api_val not in _VALID_SYSIMG_APIS:
            raise ValueError("sysimg_api 仅支持 31 / 30 / 34 / 33")
        ver_val = str(apk_version or "").strip()
        if ver_val and not re.fullmatch(r"v?\d+\.\d+\.\d+", ver_val, flags=re.IGNORECASE):
            raise ValueError("apk_version 格式非法（示例：4.3.3）")

        cfg, _ = self._effective_gh_config()
        pat = cfg["github_pat"]
        if not pat:
            raise RuntimeError("尚未配置 GitHub PAT，请先展开配置填入仅含 actions:write 权限的令牌，或使用「免 Token 模式」。")

        priv_raw, pub_b64 = generate_ephemeral_keypair()
        job_nonce = std_secrets.token_hex(8)
        repo = cfg["github_repo"]
        ref = cfg["github_ref"]
        wf_url = self._workflow_url(repo)

        own_sess = session is None
        sess = session if session is not None else requests.Session()
        if hasattr(sess, "trust_env"):
            sess.trust_env = False
        try:
            resp = sess.post(
                f"https://api.github.com/repos/{repo}/actions/workflows/{WORKFLOW_FILENAME}/dispatches",
                headers={
                    "Authorization": f"Bearer {pat}",
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": "2022-11-28",
                },
                json={
                    "ref": ref,
                    "inputs": {
                        "sealed_pub_key": pub_b64,
                        "job_nonce": job_nonce,
                        "sysimg_api": api_val,
                        "apk_version": ver_val,
                    },
                },
                timeout=20,
            )
            if int(getattr(resp, "status_code", 0)) not in (200, 204):
                snippet = redact_text(str(getattr(resp, "text", ""))[:180], extra_secrets=(pat,))
                raise RuntimeError(f"派发 GitHub Actions 失败（HTTP {resp.status_code}）: {snippet}")
        finally:
            if own_sess and hasattr(sess, "close"):
                sess.close()

        now_ts = self._now_ts()
        with self._lock:
            self._session = {
                "state": "queued",
                "mode": "auto",
                "priv_raw": priv_raw,
                "sealed_pub_key": pub_b64,
                "pub_key_fingerprint": fingerprint_public_key(pub_b64),
                "job_nonce": job_nonce,
                "sysimg_api": api_val,
                "apk_version": ver_val,
                "verified_by": "",
                "run_id": None,
                "run_url": "",
                "workflow_url": wf_url,
                "github_repo": repo,
                "github_ref": ref,
                "created_ts": now_ts,
                "expires_at": now_ts + SESSION_TTL_SEC,
                "notified": False,
                "message": "已派发 GitHub Actions 无头模拟器提取任务（预计 2–4 分钟；可关闭本页，后台将自动轮询回收密文并加密入库）。",
            }
            pub_sess = self._public_session_dict_locked(now_ts)
        self._start_bg_poller(job_nonce)
        return {
            "ok": True,
            "config": self.get_config_status(),
            "session": pub_sess,
        }

    def unseal_and_save(self, sealed_envelope: str) -> dict[str, Any]:
        """用内存中的一次性私钥解密 `CCSEAL1.` 信封并加密写入 `system_secrets`。"""
        now_ts = self._now_ts()
        with self._lock:
            self._clear_expired_locked(now_ts)
            sess = self._session
            if sess is None or not sess.get("priv_raw"):
                raise ValueError("当前没有有效的一次性提取会话，请先点击启动或生成公钥。")
            priv_raw = bytes(sess["priv_raw"])
            job_nonce = str(sess["job_nonce"])

        opened = unseal_gric_payload(priv_raw, sealed_envelope, expected_nonce=job_nonce)
        gric_secret = _validate_gric_secret_value(opened.get("gricSecret"))
        register_secret_value(gric_secret)
        sec_status = self.secrets_svc.save_manual({"gricSecret": gric_secret})
        apk_ver = str(opened.get("apkVersion") or "").strip()
        verified_by = str(opened.get("verifiedBy") or "").strip()

        auto_completed = False
        run_url_val = ""
        with self._lock:
            if self._session and self._session.get("job_nonce") == job_nonce:
                self._bg_stop_event.set()
                self._session["priv_raw"] = b""
                self._session["state"] = "completed"
                self._session["apk_version"] = apk_ver
                self._session["verified_by"] = verified_by
                self._session["message"] = "gricSecret 已通过端到端解密校验并加密入库，内存私钥已销毁。"
                auto_completed = self._session.get("mode") == "auto"
                run_url_val = str(self._session.get("run_url") or "")
                pub_sess = self._public_session_dict_locked(now_ts)
            else:
                pub_sess = None
        if auto_completed:
            self._emit_terminal_notice(
                job_nonce=job_nonce,
                ok=True,
                apk_version=apk_ver,
                verified_by=verified_by,
                run_url=run_url_val,
            )
        return {
            "ok": True,
            "secrets": sec_status,
            "apk_version": apk_ver,
            "verified_by": verified_by,
            "session": pub_sess,
            "config": self.get_config_status(),
        }

    def cancel_session(self) -> dict[str, Any]:
        """清空内存中的临时会话与私钥。"""
        with self._lock:
            self._bg_stop_event.set()
            if self._session is not None:
                self._session["priv_raw"] = b""
            self._session = None
        return {"ok": True, "config": self.get_config_status(), "session": None}

    def _poll_auto_session(self, session: Any = None) -> None:
        now_ts = self._now_ts()
        with self._lock:
            self._clear_expired_locked(now_ts)
            s = self._session
            if s is None or s.get("mode") != "auto" or s.get("state") not in ("queued", "in_progress"):
                return
            repo = str(s["github_repo"])
            created_ts = float(s["created_ts"])
            job_nonce = str(s["job_nonce"])
            run_id = s.get("run_id")

        cfg, _ = self._effective_gh_config()
        pat = cfg["github_pat"]
        if not pat:
            return
        headers = {
            "Authorization": f"Bearer {pat}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        own_sess = session is None
        sess = session if session is not None else requests.Session()
        if hasattr(sess, "trust_env"):
            sess.trust_env = False
        try:
            if run_id is None:
                r = sess.get(
                    f"https://api.github.com/repos/{repo}/actions/workflows/{WORKFLOW_FILENAME}/runs",
                    params={"event": "workflow_dispatch", "per_page": 10},
                    headers=headers,
                    timeout=15,
                )
                if int(getattr(r, "status_code", 0)) != 200:
                    return
                runs = (r.json() or {}).get("workflow_runs") or []
                for item in runs:
                    if not isinstance(item, Mapping):
                        continue
                    rts = _parse_iso_ts(item.get("created_at"))
                    if rts >= created_ts - 90.0:
                        run_id = item.get("id")
                        run_url = str(item.get("html_url") or "")
                        run_status = str(item.get("status") or "")
                        conclusion = str(item.get("conclusion") or "")
                        failed_msg = ""
                        with self._lock:
                            if self._session and self._session.get("job_nonce") == job_nonce:
                                self._session["run_id"] = run_id
                                self._session["run_url"] = run_url
                                if run_status == "completed":
                                    self._session["state"] = "in_progress" if conclusion == "success" else "failed"
                                    if conclusion != "success":
                                        self._session["priv_raw"] = b""
                                        failed_msg = f"云端提取任务结束（{conclusion or 'failed'}），请查看运行日志。"
                                        self._session["message"] = failed_msg
                                else:
                                    self._session["state"] = "in_progress" if run_status == "in_progress" else "queued"
                                    self._session["message"] = (
                                        "云端无头模拟器正在提取并验证 gricSecret（可关闭本页等待自动完成）..."
                                        if run_status == "in_progress"
                                        else "云端任务排队中，等待 runner 分配（可关闭本页等待自动完成）..."
                                    )
                        if failed_msg:
                            self._emit_terminal_notice(
                                job_nonce=job_nonce,
                                ok=False,
                                message=failed_msg,
                                run_url=run_url,
                            )
                            return
                        if run_status != "completed" or conclusion != "success":
                            return
                        break
                else:
                    return
            else:
                rr = sess.get(
                    f"https://api.github.com/repos/{repo}/actions/runs/{run_id}",
                    headers=headers,
                    timeout=15,
                )
                if int(getattr(rr, "status_code", 0)) != 200:
                    return
                item = rr.json() or {}
                run_status = str(item.get("status") or "")
                conclusion = str(item.get("conclusion") or "")
                failed_msg = ""
                run_url_val = ""
                with self._lock:
                    if self._session and self._session.get("job_nonce") == job_nonce:
                        run_url_val = str(item.get("html_url") or self._session.get("run_url") or "")
                        self._session["run_url"] = run_url_val
                        if run_status == "completed" and conclusion != "success":
                            self._session["priv_raw"] = b""
                            self._session["state"] = "failed"
                            failed_msg = f"云端提取任务失败（{conclusion or 'failed'}），请点击链接查看诊断日志。"
                            self._session["message"] = failed_msg
                        elif run_status != "completed":
                            self._session["state"] = "in_progress" if run_status == "in_progress" else "queued"
                            self._session["message"] = (
                                "云端无头模拟器正在提取并验证 gricSecret（可关闭本页等待自动完成）..."
                                if run_status == "in_progress"
                                else "云端任务排队中，等待 runner 分配（可关闭本页等待自动完成）..."
                            )
                            return
                if failed_msg:
                    self._emit_terminal_notice(
                        job_nonce=job_nonce,
                        ok=False,
                        message=failed_msg,
                        run_url=run_url_val,
                    )
                    return

            # 运行成功：拉取加密 Artifact 并自动解密入库
            art_name = f"gric-sealed-{job_nonce}"
            ar = sess.get(
                f"https://api.github.com/repos/{repo}/actions/runs/{run_id}/artifacts",
                headers=headers,
                timeout=15,
            )
            if int(getattr(ar, "status_code", 0)) != 200:
                return
            artifacts = (ar.json() or {}).get("artifacts") or []
            matched = next(
                (a for a in artifacts if isinstance(a, Mapping) and str(a.get("name") or "") == art_name),
                None,
            )
            if matched is None:
                return
            artifact_id = matched.get("id")
            size_in_bytes = int(matched.get("size_in_bytes") or 0)
            if size_in_bytes > _MAX_ARTIFACT_ZIP_BYTES:
                err_msg = "远端密文 Artifact 体积超出安全上限，已拒绝读取。"
                run_url_val = ""
                with self._lock:
                    if self._session and self._session.get("job_nonce") == job_nonce:
                        self._session["priv_raw"] = b""
                        self._session["state"] = "failed"
                        self._session["message"] = err_msg
                        run_url_val = str(self._session.get("run_url") or "")
                self._emit_terminal_notice(
                    job_nonce=job_nonce,
                    ok=False,
                    message=err_msg,
                    run_url=run_url_val,
                )
                return

            dl = sess.get(
                f"https://api.github.com/repos/{repo}/actions/artifacts/{artifact_id}/zip",
                headers=headers,
                timeout=30,
            )
            if int(getattr(dl, "status_code", 0)) != 200:
                return
            zip_bytes = bytes(getattr(dl, "content", b""))
            if len(zip_bytes) > _MAX_ARTIFACT_ZIP_BYTES:
                return
            with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
                json_names = [n for n in zf.namelist() if n.endswith(".json")]
                if not json_names:
                    return
                obj = json.loads(zf.read(json_names[0]).decode("utf-8"))
            sealed = str((obj or {}).get("sealed_envelope") or "").strip()
            if not sealed:
                return
            self.unseal_and_save(sealed)

            # 尽力删除临时密文 Artifact（失败不影响入库结果）
            try:
                sess.delete(
                    f"https://api.github.com/repos/{repo}/actions/artifacts/{artifact_id}",
                    headers=headers,
                    timeout=10,
                )
            except Exception:
                pass
        except Exception as exc:
            safe_err = redact_text(str(exc), extra_secrets=(pat,))[:160]
            with self._lock:
                if self._session and self._session.get("job_nonce") == job_nonce:
                    if self._session.get("state") in ("queued", "in_progress"):
                        self._session["message"] = f"轮询云端状态暂遇波动：{safe_err}"
        finally:
            if own_sess and hasattr(sess, "close"):
                sess.close()

    def get_status(self, *, poll: bool = False, session: Any = None) -> dict[str, Any]:
        if poll:
            self._poll_auto_session(session=session)
        now_ts = self._now_ts()
        with self._lock:
            self._clear_expired_locked(now_ts)
            pub_sess = self._public_session_dict_locked(now_ts)
        return {
            "config": self.get_config_status(),
            "session": pub_sess,
        }
