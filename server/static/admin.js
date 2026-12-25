(() => {
  "use strict";

  let pendingConfirmAction = null;
  let latestPublicKeyPem = "";
  let allAdminAccounts = [];
  let accountFilter = "all";
  let currentOtaState = null;
  let otaPollTimer = null;
  let otaRestartTimer = null;
  let gricPollTimer = null;
  let currentRemoteControlEnabled = false;

  const PLAN_DEFAULT_DAYS = {
    monthly: 31,
    annual: 365,
    trial: 7,
    custom: 30,
    lifetime: 0,
  };

  function getCookie(name) {
    const prefix = `${name}=`;
    const parts = document.cookie ? document.cookie.split(";") : [];
    for (const part of parts) {
      const trimmed = part.trim();
      if (trimmed.startsWith(prefix)) {
        return decodeURIComponent(trimmed.slice(prefix.length));
      }
    }
    return "";
  }

  function showToast(message, level = "info") {
    const toast = document.getElementById("admin-toast");
    const announcer = document.getElementById("admin-live-announcer");
    toast.className = "toast";
    if (level === "danger") toast.classList.add("alert-danger");
    else if (level === "warning") toast.classList.add("alert-warning");
    else if (level === "success") toast.classList.add("alert-success");
    toast.textContent = message;
    toast.hidden = false;
    announcer.textContent = message;
  }

  async function apiFetch(url, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    const headers = Object.assign({}, options.headers || {});
    if (options.body !== undefined && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    if (!["GET", "HEAD", "OPTIONS"].includes(method)) {
      const csrf = getCookie("lky_csrf");
      if (csrf) headers["X-CSRF-Token"] = csrf;
    }
    const resp = await fetch(url, {
      ...options,
      method,
      headers,
      credentials: "same-origin",
    });
    const text = await resp.text();
    let data = {};
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = { message: "服务端返回了非 JSON 响应" };
      }
    }
    if (!resp.ok) {
      const err = new Error(data.message || `请求失败（HTTP ${resp.status}）`);
      err.status = resp.status;
      err.code = data.code || "";
      throw err;
    }
    return data;
  }

  function bindPasswordToggles() {
    document.querySelectorAll(".toggle-pw-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const input = document.getElementById(btn.dataset.target || "");
        if (!input) return;
        const show = input.type === "password";
        input.type = show ? "text" : "password";
        btn.setAttribute("aria-pressed", show ? "true" : "false");
        btn.setAttribute("aria-label", show ? "隐藏令牌" : "显示令牌");
        btn.classList.toggle("is-visible", show);
      });
    });
  }

  const HASH_TO_TAB = {
    "#invites": "tab-adm-invites",
    "#accounts": "tab-adm-accounts",
    "#system": "tab-adm-system",
    "#ota": "tab-adm-system",
    "#gric": "tab-adm-system",
  };
  const TAB_TO_HASH = {
    "tab-adm-invites": "#invites",
    "tab-adm-accounts": "#accounts",
    "tab-adm-system": "#system",
  };

  function activateAdminTab(tabId, { syncHash = true } = {}) {
    const tabs = Array.from(document.querySelectorAll(".workspace-tab"));
    for (const tab of tabs) {
      const selected = tab.id === tabId;
      tab.setAttribute("aria-selected", selected ? "true" : "false");
      const panel = document.getElementById(tab.getAttribute("aria-controls") || "");
      if (panel) panel.hidden = !selected;
    }
    if (syncHash && TAB_TO_HASH[tabId] && window.location.hash !== TAB_TO_HASH[tabId]) {
      try {
        window.history.replaceState(null, "", TAB_TO_HASH[tabId]);
      } catch {
        // Ignore history restrictions
      }
    }
  }

  function syncTabFromHash() {
    const h = (window.location.hash || "").trim().toLowerCase();
    const targetTab = HASH_TO_TAB[h];
    if (targetTab) {
      activateAdminTab(targetTab, { syncHash: false });
      if (h === "#ota") {
        const card = document.getElementById("ota-update-card");
        if (card) card.scrollIntoView({ behavior: "smooth", block: "start" });
      } else if (h === "#gric") {
        const sec = document.getElementById("gric-extract-section");
        if (sec) sec.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    }
  }

  function openConfirm(title, desc, onConfirm, { confirmLabel = "确认执行", danger = true } = {}) {
    pendingConfirmAction = onConfirm;
    document.getElementById("admin-confirm-title").textContent = title;
    document.getElementById("admin-confirm-desc").textContent = desc;
    const btn = document.getElementById("btn-adm-confirm");
    btn.textContent = confirmLabel;
    btn.className = danger ? "btn-danger" : "btn-primary";
    const dialog = document.getElementById("admin-confirm-dialog");
    if (!dialog.open) dialog.showModal();
  }

  function renderOverview(ov) {
    document.getElementById("admin-login-section").hidden = true;
    document.getElementById("admin-dashboard-section").hidden = false;
    document.getElementById("btn-admin-logout").hidden = false;

    document.getElementById("ov-date").textContent = ov.today_cst || "--";
    const quota = ov.quota || {};
    document.getElementById("ov-quota").textContent = `${quota.accounts_count ?? 0} / ${quota.max_accounts ?? 0}`;

    const stats = ov.stats || {};
    document.getElementById("ov-today-ok").textContent = `${stats.today_success ?? 0} 成功`;
    document.getElementById("ov-today-fail").textContent = `部分失败 ${stats.today_partial_failed ?? 0} · 失败 ${stats.today_failed ?? 0}`;
    document.getElementById("ov-auth-invalid").textContent = String(stats.auth_invalid ?? 0);

    const sched = ov.scheduler || {};
    document.getElementById("ov-scheduler").textContent = `调度器：${
      sched.paused ? "已暂停/熔断" : sched.running ? "运行中" : "待命"
    }`;

    document.getElementById("ov-invites-summary").textContent = `${stats.active_invites ?? 0} / ${stats.total_invites ?? stats.active_invites ?? 0}`;

    const circuitBanner = document.getElementById("circuit-banner");
    circuitBanner.hidden = !sched.paused;
    document.getElementById("circuit-reason-text").textContent =
      sched.pause_reason || "管理员已手动暂停后台任务调度。";

    const sec = ov.secrets || {};
    document.getElementById("ov-secrets").textContent = `签名密钥：${sec.configured ? "已就绪" : "未配置"}`;
    const gricLabel = sec.has_gric_secret
      ? `已配置（${sec.gric_source === "db" ? "后台" : "环境变量"}）`
      : "未配置";
    document.getElementById("secrets-meta-line").textContent = sec.configured
      ? `来源：${sec.source || "--"} · APK 版本：${sec.apk_version || "未知"} · nativeAppCode：${sec.has_native_app_code ? "有" : "无"} · loginAppCode：${sec.has_login_app_code ? "有" : "无"} · GRIC 车联密钥：${gricLabel} · 更新：${sec.updated_at || "--"}`
      : `当前尚未配置应用签名密钥，请点击上方按钮从官方 CDN 提取或手动导入（GRIC 车联密钥：${gricLabel}）。`;
    const clearGricBtn = document.getElementById("btn-clear-gric-secret");
    if (clearGricBtn) clearGricBtn.hidden = !sec.gric_secret_in_db;
    const clearAppSecBtn = document.getElementById("btn-clear-lynkco-appsecret");
    if (clearAppSecBtn) clearAppSecBtn.hidden = !sec.lynkco_appsecret_in_db;

    // Ed25519 公钥元信息
    const pub = ov.invite_crypto || {};
    latestPublicKeyPem = pub.public_key_pem || "";
    document.getElementById("pubkey-meta-line").textContent =
      `算法：${pub.algorithm || "Ed25519"} · Key ID：${pub.key_id || "--"} · 公钥前 16B：${(pub.public_key_hex || "").slice(0, 32)}…`;

    // 站点设置表单
    const settings = ov.settings || {};
    document.getElementById("adm-max-accounts").value = String(settings.max_accounts ?? 20);
    document.getElementById("adm-announcement").value = settings.announcement || "";
    document.getElementById("adm-scheduler-paused").checked = Boolean(sched.paused);

    const reqInviteBox = document.getElementById("adm-require-invite");
    reqInviteBox.checked = Boolean(settings.require_invite_code);
    const isPublic = settings.run_mode === "public";
    reqInviteBox.disabled = isPublic;
    document.getElementById("adm-invite-lock-label").textContent = isPublic
      ? "注册强制要求邀请码（公网模式已锁定开启）"
      : "注册要求邀请码";

    renderAdminRemoteControlState(Boolean(settings.remote_control_enabled));

    renderAdminAlertStatus(ov.admin_alert || {});
    if (ov.gric_extract) {
      renderGricExtractState(ov.gric_extract);
    }
    if (ov.ota) {
      renderOtaState(ov.ota);
    }
  }

  function renderAdminRemoteControlState(enabled) {
    currentRemoteControlEnabled = Boolean(enabled);
    const pillText = currentRemoteControlEnabled ? "已开启" : "已关闭（默认安全状态）";
    const pillCls = currentRemoteControlEnabled ? "pill pill-warning" : "pill";
    const btnText = currentRemoteControlEnabled ? "一键关闭全站车控" : "一键开启全站车控";
    const btnCls = currentRemoteControlEnabled ? "btn-sm btn-danger" : "btn-sm btn-primary";

    const ovPill = document.getElementById("adm-rc-ov-pill");
    const ovBtn = document.getElementById("btn-adm-rc-ov-toggle");
    const ovBar = ovBtn ? ovBtn.closest(".admin-rc-overview-bar") : null;
    if (ovPill) {
      ovPill.textContent = pillText;
      ovPill.className = pillCls;
    }
    if (ovBtn) {
      ovBtn.textContent = btnText;
      ovBtn.className = btnCls;
    }
    if (ovBar) ovBar.classList.toggle("is-enabled", currentRemoteControlEnabled);

    const cardPill = document.getElementById("adm-rc-pill");
    const cardBtn = document.getElementById("btn-adm-rc-toggle");
    const cardEl = document.getElementById("adm-rc-control-card");
    if (cardPill) {
      cardPill.textContent = pillText;
      cardPill.className = pillCls;
    }
    if (cardBtn) {
      cardBtn.textContent = btnText;
      cardBtn.className = btnCls;
    }
    if (cardEl) cardEl.classList.toggle("is-enabled", currentRemoteControlEnabled);

    const rcCheckbox = document.getElementById("adm-remote-control-enabled");
    if (rcCheckbox) rcCheckbox.checked = currentRemoteControlEnabled;
  }

  function bindAdminRemoteControlToggle() {
    const doToggle = async (targetEnabled) => {
      try {
        const res = await apiFetch("/api/admin/remote-control", {
          method: "PUT",
          body: JSON.stringify({ enabled: Boolean(targetEnabled) }),
        });
        renderAdminRemoteControlState(Boolean(res.remote_control_enabled));
        showToast(
          res.remote_control_enabled
            ? "已开启全站远程车控（用户仍须完成 50 秒风险免责确认）"
            : "已关闭全站远程车控，所有车控请求已即时阻断",
          res.remote_control_enabled ? "warning" : "success"
        );
      } catch (err) {
        showToast(err.message, "danger");
      }
    };

    const handleClick = () => {
      const next = !currentRemoteControlEnabled;
      if (next) {
        openConfirm(
          "开启全站远程车控总开关",
          "开启后，托管车主将看到远程车控入口。每位用户仍须亲自完整阅读 50 秒风险免责条款并开启个人开关后才能发送指令；管理后台始终不可查看任何车辆、GPS、轨迹或控车记录。确定开启吗？",
          () => doToggle(true),
          { confirmLabel: "确认开启全站车控", danger: false }
        );
      } else {
        doToggle(false);
      }
    };

    const ovBtn = document.getElementById("btn-adm-rc-ov-toggle");
    const cardBtn = document.getElementById("btn-adm-rc-toggle");
    if (ovBtn) ovBtn.addEventListener("click", handleClick);
    if (cardBtn) cardBtn.addEventListener("click", handleClick);
  }

  function stopGricPolling() {
    if (gricPollTimer) {
      clearInterval(gricPollTimer);
      gricPollTimer = null;
    }
  }

  function startGricPolling() {
    if (gricPollTimer) return;
    gricPollTimer = setInterval(async () => {
      try {
        const res = await apiFetch("/api/admin/secrets/gric-extract/status?poll=1");
        renderGricExtractState(res);
        const st = res && res.session && res.session.state;
        if (st === "completed") {
          stopGricPolling();
          showToast("GRIC 密钥已端到端解密并加密入库，第二层实时车况已解锁！", "success");
          await refreshAll();
        } else if (st === "failed" || st === "expired") {
          stopGricPolling();
          showToast((res.session && res.session.message) || "GRIC 云端提取未成功", "warning");
        }
      } catch {
        // Ignore transient poll errors
      }
    }, 5000);
  }

  function renderGricExtractState(data) {
    const patPill = document.getElementById("gric-extract-pat-pill");
    const statusLine = document.getElementById("gric-extract-status-line");
    const progEl = document.getElementById("gric-extract-progress");
    const cancelBtn = document.getElementById("btn-gric-extract-cancel");
    const manualPanel = document.getElementById("gric-manual-panel");
    const pubOut = document.getElementById("gric-pub-key-out");
    const nonceOut = document.getElementById("gric-nonce-out");
    const wfLink = document.getElementById("gric-workflow-link");
    const runLink = document.getElementById("gric-run-link");
    const repoInput = document.getElementById("gric-gh-repo");
    const refInput = document.getElementById("gric-gh-ref");
    const clearPatBtn = document.getElementById("btn-clear-gric-pat");
    if (!patPill || !statusLine) return;

    const cfg = (data && data.config) || {};
    const sess = (data && data.session) || null;
    if (cfg.has_github_pat) {
      patPill.textContent = `一键云端就绪（${cfg.pat_source === "db" ? "后台PAT" : "环境变量"}）`;
      patPill.className = "pill pill-success";
    } else {
      patPill.textContent = "免 Token 模式可用";
      patPill.className = "pill";
    }
    if (repoInput && !repoInput.value && cfg.github_repo) repoInput.value = cfg.github_repo;
    if (refInput && !refInput.value && cfg.github_ref) refInput.value = cfg.github_ref;
    if (clearPatBtn) clearPatBtn.hidden = !cfg.pat_in_db;
    if (wfLink && cfg.workflow_url) wfLink.href = cfg.workflow_url;

    const st = (sess && sess.state) || "idle";
    const active = st === "awaiting_paste" || st === "queued" || st === "in_progress";
    if (cancelBtn) cancelBtn.hidden = !active;
    if (progEl) progEl.hidden = !(st === "queued" || st === "in_progress");
    if (runLink) {
      if (sess && sess.run_url) {
        runLink.href = sess.run_url;
        runLink.hidden = false;
      } else {
        runLink.hidden = true;
      }
    }
    if (manualPanel) {
      const showManual = Boolean(sess && sess.mode === "manual" && st === "awaiting_paste");
      manualPanel.hidden = !showManual;
      if (showManual) {
        if (pubOut) pubOut.value = sess.sealed_pub_key || "";
        if (nonceOut) nonceOut.value = sess.job_nonce || "";
      }
    }

    if (sess && sess.message) {
      statusLine.textContent = sess.message;
    } else {
      statusLine.textContent = "服务端仅在内存生成一次性 X25519 公私钥，GitHub Actions 无头模拟器提取验证后仅返回 CCSEAL1 密文，全程零明文泄露、零硬编码。";
    }

    if (sess && sess.mode === "auto" && (st === "queued" || st === "in_progress")) {
      startGricPolling();
    } else {
      stopGricPolling();
    }
  }

  function formatBytes(bytes) {
    const n = Number(bytes || 0);
    if (!n || n <= 0) return "--";
    if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB`;
    if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${n} B`;
  }

  function stopOtaPolling() {
    if (otaPollTimer) {
      clearInterval(otaPollTimer);
      otaPollTimer = null;
    }
  }

  function startOtaRestartReconnect(expectedVersion) {
    stopOtaPolling();
    if (otaRestartTimer) return;
    let attempts = 0;
    otaRestartTimer = setInterval(async () => {
      attempts += 1;
      try {
        const resp = await fetch("/api/health", { cache: "no-store" });
        if (resp.ok) {
          const data = await resp.json();
          if (data && data.ok) {
            if (!expectedVersion || data.version === expectedVersion) {
              clearInterval(otaRestartTimer);
              otaRestartTimer = null;
              showToast(`服务已恢复（当前 v${data.version || ""}），正在刷新页面…`, "success");
              setTimeout(() => window.location.reload(), 900);
            } else if (attempts >= 12) {
              clearInterval(otaRestartTimer);
              otaRestartTimer = null;
              showToast(
                `服务已恢复但仍运行在 v${data.version || "--"}（可能已自动回滚），正在刷新页面查看状态`,
                "warning"
              );
              setTimeout(() => window.location.reload(), 1200);
            }
          }
        }
      } catch {
        // 服务正在重启中，静默等待下次轮询
      }
      if (attempts >= 40) {
        clearInterval(otaRestartTimer);
        otaRestartTimer = null;
        showToast("等待服务自动重启超时，请手动刷新或检查宿主机进程状态", "warning");
      }
    }, 1500);
  }

  function startOtaPolling() {
    if (otaPollTimer) return;
    otaPollTimer = setInterval(async () => {
      try {
        const st = await apiFetch("/api/admin/ota/status");
        renderOtaState(st);
      } catch (err) {
        if (err && err.status === 401) stopOtaPolling();
      }
    }, 500);
  }

  function renderOtaState(st) {
    if (!st) return;
    currentOtaState = st;
    const modeLabels = {
      windows_exe: "Windows 桌面版",
      docker: "Docker 只读容器",
      linux_systemd: "Linux 服务端",
      source: "源码部署模式",
    };
    const metaLine = document.getElementById("ota-meta-line");
    const modePill = document.getElementById("ota-mode-pill");
    const statusPill = document.getElementById("ota-status-pill");
    const banner = document.getElementById("ota-update-banner");
    const bannerVer = document.getElementById("ota-banner-version");
    const bannerNotes = document.getElementById("ota-banner-notes");
    const latestBox = document.getElementById("ota-latest-box");
    const latestTitle = document.getElementById("ota-latest-title");
    const latestMeta = document.getElementById("ota-latest-meta");
    const notesPre = document.getElementById("ota-notes-pre");
    const shaLine = document.getElementById("ota-sha-line");
    const guidanceLine = document.getElementById("ota-guidance-line");
    const cmdBox = document.getElementById("ota-cmd-box");
    const cmdPre = document.getElementById("ota-cmd-pre");
    const progressWrap = document.getElementById("ota-progress-wrap");
    const progressText = document.getElementById("ota-progress-text");
    const progressPct = document.getElementById("ota-progress-pct");
    const progressBar = document.getElementById("ota-progress-bar");
    const applyBtn = document.getElementById("btn-ota-apply");
    const predownloadBtn = document.getElementById("btn-ota-predownload");
    const cancelBtn = document.getElementById("btn-ota-cancel");
    const autoCheckEl = document.getElementById("ota-auto-check");
    const notifyAdminEl = document.getElementById("ota-notify-admin");
    const releasesLink = document.getElementById("ota-releases-link");

    if (!metaLine || !modePill || !statusPill) return;

    const manifest = st.manifest || null;
    const latestVer = st.latest_version || (manifest && manifest.version) || "";
    const notes = st.release_notes || (manifest && manifest.releaseNotes) || "";
    const pubAt = st.published_at || (manifest && manifest.publishedAtIso) || "";
    const sha = st.sha256 || (manifest && manifest.sha256) || "";
    const bytes = st.bytes || (manifest && manifest.bytes) || 0;
    const srcMirror = st.source_mirror || "";
    const hasUpdate = Boolean(st.update_available && latestVer);
    const task = st.task || {};
    const phase = task.phase || "idle";
    const busy = Boolean(st.busy || ["downloading", "verified", "applying", "cancelling"].includes(phase));

    if (st.runtime_mode === "docker" && st.can_self_apply) {
      modePill.textContent = st.docker_overlay_active
        ? "Docker 容器 · 热更新运行中"
        : "Docker 容器 · 支持一键更新";
    } else {
      modePill.textContent = modeLabels[st.runtime_mode] || st.runtime_mode || "--";
    }
    metaLine.textContent = `当前版本：v${st.current_version || "--"} · 上次检查：${st.last_check_at ? st.last_check_at.replace("T", " ").slice(0, 19) : "尚未检查"}${srcMirror ? `（${srcMirror}）` : ""}`;

    if (st.releases_page_url && releasesLink) releasesLink.href = st.releases_page_url;
    if (st.settings) {
      if (autoCheckEl) autoCheckEl.checked = Boolean(st.settings.auto_check_enabled);
      if (notifyAdminEl) notifyAdminEl.checked = Boolean(st.settings.notify_admin_on_update);
    }

    if (phase === "restarting") {
      statusPill.textContent = "正在重启升级";
      statusPill.className = "pill pill-warning";
    } else if (busy) {
      statusPill.textContent = phase === "applying" ? "正在应用" : "下载中";
      statusPill.className = "pill pill-warning";
    } else if (phase === "failed" || st.last_error) {
      statusPill.textContent = "异常";
      statusPill.className = "pill pill-danger";
    } else if (hasUpdate) {
      statusPill.textContent = `发现新版 v${latestVer}`;
      statusPill.className = "pill pill-success";
    } else if (st.last_check_at) {
      statusPill.textContent = "已是最新";
      statusPill.className = "pill";
    } else {
      statusPill.textContent = "待检查";
      statusPill.className = "pill";
    }

    if (banner) {
      banner.hidden = !hasUpdate;
      if (hasUpdate) {
        bannerVer.textContent = `v${latestVer}`;
        bannerNotes.textContent = notes ? notes.split("\n")[0].slice(0, 140) : "点击右侧按钮查看完整更新说明与升级方式。";
      }
    }

    if (latestBox) {
      latestBox.hidden = !latestVer;
      if (latestVer) {
        latestTitle.textContent = hasUpdate ? `最新可用版本：v${latestVer}` : `远程清单版本：v${latestVer}（当前已是最新）`;
        latestMeta.textContent = `${pubAt ? pubAt.slice(0, 10) : "--"} · ${formatBytes(bytes)}`;
        notesPre.textContent = notes || "无更新说明";
        shaLine.textContent = sha ? `SHA-256: ${sha}` : "";
      }
    }

    if (guidanceLine) {
      guidanceLine.textContent = st.last_error ? `最近检查失败：${st.last_error}` : st.apply_guidance || "";
    }

    if (cmdBox && cmdPre) {
      const showCmd = Boolean(!st.can_self_apply && st.cli_upgrade_command);
      cmdBox.hidden = !showCmd;
      if (showCmd) cmdPre.textContent = st.cli_upgrade_command;
    }

    if (applyBtn) {
      applyBtn.hidden = !(hasUpdate && st.can_self_apply);
      applyBtn.disabled = busy;
    }
    if (predownloadBtn) {
      predownloadBtn.hidden = !(hasUpdate && !st.can_self_apply && st.can_predownload);
      predownloadBtn.disabled = busy;
    }
    if (cancelBtn) {
      cancelBtn.hidden = !(phase === "downloading" || phase === "cancelling");
    }

    if (progressWrap && progressText && progressPct && progressBar) {
      const showProgress = phase !== "idle";
      progressWrap.hidden = !showProgress;
      if (showProgress) {
        const pct = Math.max(0, Math.min(100, Number(task.progress_percent || 0)));
        progressBar.value = pct;
        progressPct.textContent = `${pct}%`;
        progressText.textContent = task.message || (task.error ? `失败：${task.error}` : phase);
      }
    }

    if (busy) {
      startOtaPolling();
    } else if (phase === "restarting") {
      startOtaRestartReconnect(task.target_version || latestVer);
    } else {
      stopOtaPolling();
    }
  }

  function bindOtaControls() {
    const gotoBtn = document.getElementById("btn-goto-ota");
    const checkBtn = document.getElementById("btn-ota-check");
    const applyBtn = document.getElementById("btn-ota-apply");
    const predownloadBtn = document.getElementById("btn-ota-predownload");
    const cancelBtn = document.getElementById("btn-ota-cancel");
    const copyCmdBtn = document.getElementById("btn-copy-ota-cmd");
    const autoCheckEl = document.getElementById("ota-auto-check");
    const notifyAdminEl = document.getElementById("ota-notify-admin");

    if (gotoBtn) {
      gotoBtn.addEventListener("click", () => {
        activateAdminTab("tab-adm-system", { syncHash: false });
        try {
          window.history.replaceState(null, "", "#ota");
        } catch {
          // ignore
        }
        const card = document.getElementById("ota-update-card");
        if (card) card.scrollIntoView({ behavior: "smooth", block: "start" });
      });
    }

    if (checkBtn) {
      checkBtn.addEventListener("click", async () => {
        const orig = checkBtn.textContent;
        checkBtn.disabled = true;
        checkBtn.textContent = "检查中…";
        try {
          const st = await apiFetch("/api/admin/ota/check", {
            method: "POST",
            body: JSON.stringify({ channel: "auto" }),
          });
          renderOtaState(st);
          if (st.update_available) {
            showToast(`发现新版本 v${st.latest_version}（来源：${st.source_mirror || "多镜像"}）`, "success");
          } else {
            showToast(`当前已是最新版本（v${st.current_version}）`, "success");
          }
        } catch (err) {
          showToast(err.message, "danger");
          try {
            const st = await apiFetch("/api/admin/ota/status");
            renderOtaState(st);
          } catch {
            // ignore
          }
        } finally {
          checkBtn.disabled = false;
          checkBtn.textContent = orig;
        }
      });
    }

    if (applyBtn) {
      applyBtn.addEventListener("click", () => {
        const targetVer = (currentOtaState && currentOtaState.latest_version) || "";
        openConfirm(
          `确认在线升级至 v${targetVer}`,
          "升级前将自动校验 SHA-256 并备份旧版（服务端同步执行 SQLite 在线热备份），完成后会自动短暂重启服务（约 3–10 秒）。确定继续吗？",
          async () => {
            const st = await apiFetch("/api/admin/ota/apply", {
              method: "POST",
              body: JSON.stringify({
                auto_restart: true,
                download_only: false,
                expected_version: targetVer,
              }),
            });
            renderOtaState(st);
            startOtaPolling();
            showToast(`已启动下载并升级至 v${targetVer}`, "success");
          },
          { confirmLabel: "立即下载并升级", danger: false }
        );
      });
    }

    if (predownloadBtn) {
      predownloadBtn.addEventListener("click", async () => {
        const targetVer = (currentOtaState && currentOtaState.latest_version) || "";
        try {
          const st = await apiFetch("/api/admin/ota/apply", {
            method: "POST",
            body: JSON.stringify({
              auto_restart: false,
              download_only: true,
              expected_version: targetVer,
            }),
          });
          renderOtaState(st);
          startOtaPolling();
          showToast("已开始预下载并校验升级包", "info");
        } catch (err) {
          showToast(err.message, "danger");
        }
      });
    }

    if (cancelBtn) {
      cancelBtn.addEventListener("click", async () => {
        try {
          const st = await apiFetch("/api/admin/ota/cancel", { method: "POST" });
          renderOtaState(st);
          showToast("已发送取消下载请求", "info");
        } catch (err) {
          showToast(err.message, "danger");
        }
      });
    }

    if (copyCmdBtn) {
      copyCmdBtn.addEventListener("click", async () => {
        const cmd = (document.getElementById("ota-cmd-pre") || {}).textContent || "";
        if (!cmd) return;
        try {
          await navigator.clipboard.writeText(cmd);
          showToast("已复制宿主机升级命令", "success");
        } catch {
          showToast("复制失败，请手动选中复制", "warning");
        }
      });
    }

    async function saveOtaPrefs() {
      try {
        const res = await apiFetch("/api/admin/ota/settings", {
          method: "PUT",
          body: JSON.stringify({
            auto_check_enabled: Boolean(autoCheckEl && autoCheckEl.checked),
            notify_admin_on_update: Boolean(notifyAdminEl && notifyAdminEl.checked),
          }),
        });
        if (res.ota) renderOtaState(res.ota);
        showToast("在线更新偏好已保存", "success");
      } catch (err) {
        showToast(err.message, "danger");
      }
    }

    if (autoCheckEl) autoCheckEl.addEventListener("change", saveOtaPrefs);
    if (notifyAdminEl) notifyAdminEl.addEventListener("change", saveOtaPrefs);
  }

  function renderInvites(invites) {
    const tbody = document.getElementById("invites-tbody");
    tbody.replaceChildren();
    if (!Array.isArray(invites) || invites.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 8;
      td.className = "muted";
      td.textContent = "暂无邀请码";
      tr.append(td);
      tbody.append(tr);
      return;
    }

    for (const inv of invites) {
      const tr = document.createElement("tr");
      const th = document.createElement("th");
      th.scope = "row";
      th.className = "mono";
      th.textContent = inv.formatted_code || inv.code;
      tr.append(th);

      const daysStr = inv.duration_days > 0 ? `${inv.duration_days} 天` : "永久";
      const cells = [
        ["授权 / 天数", `${inv.plan_label || inv.plan_type} / ${daysStr}`],
        ["加密状态", inv.is_encrypted ? "✓ 20位 Ed25519" : "旧版明文"],
        ["备注", inv.note || "--"],
        ["余量", `${inv.remaining} / ${inv.max_uses}（已用 ${inv.used_count}）`],
        ["状态", inv.enabled ? "启用" : "停用"],
        ["签发 / 过期", `${(inv.issued_at || inv.created_at || "").slice(0, 10)} / ${inv.expires_at ? inv.expires_at.slice(0, 10) : "永不过期"}`],
      ];
      for (const [label, val] of cells) {
        const td = document.createElement("td");
        td.dataset.label = label;
        td.textContent = val;
        tr.append(td);
      }

      const tdAct = document.createElement("td");
      tdAct.dataset.label = "操作";
      const wrap = document.createElement("div");
      wrap.className = "btn-row";

      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "btn-sm";
      copyBtn.textContent = "复制";
      copyBtn.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(inv.formatted_code || inv.code);
          showToast(`已复制邀请码 ${inv.formatted_code || inv.code}`, "success");
        } catch {
          showToast("复制失败，请手动选中复制", "warning");
        }
      });

      const toggleBtn = document.createElement("button");
      toggleBtn.type = "button";
      toggleBtn.className = "btn-sm";
      toggleBtn.textContent = inv.enabled ? "停用" : "启用";
      toggleBtn.addEventListener("click", async () => {
        try {
          await apiFetch(`/api/admin/invites/${inv.id}`, {
            method: "PATCH",
            body: JSON.stringify({ enabled: !inv.enabled }),
          });
          await loadInvites();
          showToast("邀请码状态已更新", "success");
        } catch (err) {
          showToast(err.message, "danger");
        }
      });

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn-sm btn-danger";
      delBtn.textContent = "删除";
      delBtn.addEventListener("click", () => {
        openConfirm("删除邀请码", `确认删除邀请码 ${inv.formatted_code || inv.code} 吗？`, async () => {
          await apiFetch(`/api/admin/invites/${inv.id}`, { method: "DELETE" });
          await loadInvites();
          showToast("邀请码已删除", "success");
        });
      });

      wrap.append(copyBtn, toggleBtn, delBtn);
      tdAct.append(wrap);
      tr.append(tdAct);
      tbody.append(tr);
    }
  }

  function renderAccounts() {
    const tbody = document.getElementById("accounts-tbody");
    tbody.replaceChildren();
    const filtered = allAdminAccounts.filter((acc) => {
      if (accountFilter === "all") return true;
      if (accountFilter === "expired") return Boolean(acc.subscription_expired);
      return acc.status === accountFilter;
    });

    if (filtered.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 8;
      td.className = "muted";
      td.textContent = "当前筛选条件下暂无托管账号";
      tr.append(td);
      tbody.append(tr);
      return;
    }

    for (const acc of filtered) {
      const tr = document.createElement("tr");
      const th = document.createElement("th");
      th.scope = "row";
      th.textContent = acc.display_label || acc.id;
      tr.append(th);

      const subText = acc.subscription_expires_at
        ? acc.subscription_expired
          ? `${acc.plan_label}（已到期）`
          : `${acc.plan_label}（剩 ${acc.subscription_remaining_days ?? 0} 天）`
        : `${acc.plan_label || "永久"}（不限期）`;

      const statusLabels = {
        active: "正常",
        paused_by_user: "用户暂停",
        lynkco_logged_out: "已登出领克",
        auth_invalid: "待重登",
        disabled_by_admin: "已禁用",
      };
      const cells = [
        ["接入方式", `${acc.login_type}${acc.mobile_verified ? "（已绑手机）" : ""}`],
        ["授权 / 剩余", subText],
        ["状态", statusLabels[acc.status] || acc.status],
        ["错峰时段", `${acc.schedule_window} / ${acc.assigned_time}`],
        ["最近成功", `${acc.last_success_date || "无"}（${acc.last_run_status || "--"}）`],
        ["Co客积分 / 能量体 / 连签", `${acc.last_point || "--"} / ${acc.last_growth_value || "--"} / ${acc.last_continue_days ?? "--"} 天`],
      ];
      for (const [label, val] of cells) {
        const td = document.createElement("td");
        td.dataset.label = label;
        td.textContent = val;
        tr.append(td);
      }

      const tdAct = document.createElement("td");
      tdAct.dataset.label = "操作";
      const wrap = document.createElement("div");
      wrap.className = "btn-row";

      const isDisabled = acc.status === "disabled_by_admin";
      const toggleBtn = document.createElement("button");
      toggleBtn.type = "button";
      toggleBtn.className = "btn-sm";
      toggleBtn.textContent = isDisabled ? "恢复" : "禁用";
      toggleBtn.addEventListener("click", async () => {
        try {
          await apiFetch(`/api/admin/accounts/${encodeURIComponent(acc.id)}`, {
            method: "PATCH",
            body: JSON.stringify({ status: isDisabled ? "active" : "disabled_by_admin" }),
          });
          await refreshAll();
          showToast(isDisabled ? "已恢复该账号状态" : "已禁用该账号", "success");
        } catch (err) {
          showToast(err.message, "danger");
        }
      });

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn-sm btn-danger";
      delBtn.textContent = "销毁";
      delBtn.addEventListener("click", () => {
        openConfirm(
          "物理彻底销毁账号",
          `确认强制销毁脱敏账号 ${acc.display_label} 吗？其加密凭据与日志将被永久抹除并释放名额。`,
          async () => {
            await apiFetch(`/api/admin/accounts/${encodeURIComponent(acc.id)}`, {
              method: "DELETE",
            });
            await refreshAll();
            showToast("账号已物理销毁", "success");
          }
        );
      });

      wrap.append(toggleBtn, delBtn);
      tdAct.append(wrap);
      tr.append(tdAct);
      tbody.append(tr);
    }
  }

  async function loadInvites() {
    const res = await apiFetch("/api/admin/invites");
    renderInvites(res.invites || []);
  }

  async function loadAccounts() {
    const res = await apiFetch("/api/admin/accounts");
    allAdminAccounts = res.accounts || [];
    renderAccounts();
  }

  function showAdminLogin() {
    document.getElementById("admin-login-section").hidden = false;
    document.getElementById("admin-dashboard-section").hidden = true;
    document.getElementById("btn-admin-logout").hidden = true;
  }

  async function refreshAll() {
    try {
      const ov = await apiFetch("/api/admin/overview");
      renderOverview(ov);
      await Promise.all([loadInvites(), loadAccounts()]);
    } catch (err) {
      if (err.status === 401) showAdminLogin();
      else showToast(err.message, "danger");
    }
  }

  function syncThemeButtons() {
    const pref = window.LkyTheme ? window.LkyTheme.getPreference() : "system";
    document.querySelectorAll(".theme-opt-btn").forEach((btn) => {
      btn.setAttribute("aria-pressed", btn.dataset.themePref === pref ? "true" : "false");
    });
  }

  function renderAdminAlertStatus(st) {
    const barkPill = document.getElementById("alert-bark-pill");
    const whPill = document.getElementById("alert-webhook-pill");
    const clearBarkBtn = document.getElementById("btn-clear-alert-bark");
    const clearWhBtn = document.getElementById("btn-clear-alert-webhook");
    const groupInput = document.getElementById("alert-bark-group");
    if (!barkPill || !whPill) return;

    if (st.bark_configured) {
      const srcLabel = st.bark_source === "db" ? "后台已配置" : "环境变量";
      barkPill.textContent = `Bark：已开启（${srcLabel}）`;
      barkPill.className = "pill pill-success";
      if (clearBarkBtn) clearBarkBtn.hidden = st.bark_source !== "db";
    } else {
      barkPill.textContent = "Bark：未配置";
      barkPill.className = "pill";
      if (clearBarkBtn) clearBarkBtn.hidden = true;
    }

    if (st.webhook_configured) {
      const chanMap = { feishu: "飞书", dingtalk: "钉钉", wecom: "企业微信" };
      const ch = chanMap[st.webhook_channel] || "Webhook";
      const srcLabel = st.webhook_source === "db" ? "后台" : "环境变量";
      whPill.textContent = `${ch}：已开启（${srcLabel}）`;
      whPill.className = "pill pill-success";
      if (clearWhBtn) clearWhBtn.hidden = st.webhook_source !== "db";
    } else {
      whPill.textContent = "机器人：未配置";
      whPill.className = "pill";
      if (clearWhBtn) clearWhBtn.hidden = true;
    }

    if (groupInput) groupInput.value = st.bark_group || "轻云签运维";
  }

  function bindAdminAlertControls() {
    const form = document.getElementById("admin-alert-form");
    const testBtn = document.getElementById("btn-test-alert");
    const clearBarkBtn = document.getElementById("btn-clear-alert-bark");
    const clearWhBtn = document.getElementById("btn-clear-alert-webhook");
    if (!form) return;

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!form.reportValidity()) return;
      const barkInput = document.getElementById("alert-bark-key");
      const whInput = document.getElementById("alert-webhook-url");
      const payload = {
        bark_group: document.getElementById("alert-bark-group").value.trim(),
      };
      // 支持用户直接粘贴完整 https://api.day.app/<KEY>/... 自动提取 Key
      let barkVal = barkInput.value.trim();
      if (barkVal && /^https?:\/\/api\.day\.app\//i.test(barkVal)) {
        try {
          const parsed = new URL(barkVal);
          const firstSeg = parsed.pathname.split("/").filter(Boolean)[0] || "";
          if (firstSeg) barkVal = firstSeg;
        } catch {
          // 保持原值由后端校验提示
        }
      }
      if (barkVal) payload.bark_key = barkVal;
      const whVal = whInput.value.trim();
      if (whVal) payload.webhook_url = whVal;

      try {
        const res = await apiFetch("/api/admin/alert-channels", {
          method: "PUT",
          body: JSON.stringify(payload),
        });
        barkInput.value = "";
        whInput.value = "";
        renderAdminAlertStatus(res.admin_alert || {});
        showToast("管理员运维告警通道已加密保存（密文不回传），可立即点「发送测试告警」验证", "success");
      } catch (err) {
        showToast(err.message, "danger");
      }
    });

    if (testBtn) {
      testBtn.addEventListener("click", async () => {
        const orig = testBtn.textContent;
        testBtn.disabled = true;
        testBtn.textContent = "推送中…";
        try {
          const res = await apiFetch("/api/admin/alert-channels/test", { method: "POST" });
          const chs = (res.result && res.result.channels) || {};
          const errs = Object.entries(chs)
            .filter(([, v]) => v && v.error)
            .map(([k, v]) => `${k}: ${v.error}`);
          if (errs.length > 0) {
            showToast(`测试告警部分异常：${errs.join("；")}`, "warning");
          } else {
            showToast("测试告警已发出，请查看手机锁屏 / 群聊通知！", "success");
          }
        } catch (err) {
          showToast(err.message, "danger");
        } finally {
          testBtn.disabled = false;
          testBtn.textContent = orig;
        }
      });
    }

    if (clearBarkBtn) {
      clearBarkBtn.addEventListener("click", () => {
        openConfirm("清空 Bark 告警", "确认清空后台保存的 Bark 推送 Key 吗？", async () => {
          const res = await apiFetch("/api/admin/alert-channels", {
            method: "PUT",
            body: JSON.stringify({ clear_bark: true }),
          });
          renderAdminAlertStatus(res.admin_alert || {});
          showToast("已清空后台 Bark 告警通道", "success");
        });
      });
    }

    if (clearWhBtn) {
      clearWhBtn.addEventListener("click", () => {
        openConfirm("清空机器人告警", "确认清空后台保存的群机器人 Webhook 吗？", async () => {
          const res = await apiFetch("/api/admin/alert-channels", {
            method: "PUT",
            body: JSON.stringify({ clear_webhook: true }),
          });
          renderAdminAlertStatus(res.admin_alert || {});
          showToast("已清空后台群机器人告警通道", "success");
        });
      });
    }
  }

  function bindEvents() {
    bindPasswordToggles();
    bindAdminAlertControls();
    bindOtaControls();
    bindAdminRemoteControlToggle();

    // Theme controls
    syncThemeButtons();
    window.addEventListener("lky:theme-change", syncThemeButtons);
    document.querySelectorAll(".theme-opt-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (window.LkyTheme) window.LkyTheme.setPreference(btn.dataset.themePref);
      });
    });

    // Admin workspace tabs
    const tabs = Array.from(document.querySelectorAll(".workspace-tab"));
    tabs.forEach((tab, idx) => {
      tab.addEventListener("click", () => activateAdminTab(tab.id));
      tab.addEventListener("keydown", (e) => {
        if (e.key === "ArrowRight") {
          const next = tabs[(idx + 1) % tabs.length];
          next.focus();
          activateAdminTab(next.id);
        } else if (e.key === "ArrowLeft") {
          const prev = tabs[(idx - 1 + tabs.length) % tabs.length];
          prev.focus();
          activateAdminTab(prev.id);
        }
      });
    });

    // Account filter pills
    document.querySelectorAll(".adm-acc-filter").forEach((pill) => {
      pill.addEventListener("click", () => {
        accountFilter = pill.dataset.filter || "all";
        document.querySelectorAll(".adm-acc-filter").forEach((p) => {
          p.setAttribute("aria-pressed", p === pill ? "true" : "false");
        });
        renderAccounts();
      });
    });

    // Plan type -> default days auto sync
    document.getElementById("inv-plan-type").addEventListener("change", (e) => {
      const plan = e.target.value;
      const daysInput = document.getElementById("inv-duration-days");
      if (plan in PLAN_DEFAULT_DAYS) {
        daysInput.value = String(PLAN_DEFAULT_DAYS[plan]);
      }
    });

    // Copy public key PEM
    document.getElementById("btn-copy-pubkey").addEventListener("click", async () => {
      if (!latestPublicKeyPem) return;
      try {
        await navigator.clipboard.writeText(latestPublicKeyPem);
        showToast("已复制 Ed25519 公钥 PEM", "success");
      } catch {
        showToast("复制失败", "warning");
      }
    });

    document.getElementById("admin-login-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const rememberBox = document.getElementById("admin-remember-me");
      const rememberMe = Boolean(rememberBox && rememberBox.checked);
      try {
        await apiFetch("/api/admin/login", {
          method: "POST",
          body: JSON.stringify({
            token: document.getElementById("admin-token-input").value.trim(),
            remember_me: rememberMe,
          }),
        });
        document.getElementById("admin-token-input").value = "";
        showToast(rememberMe ? "管理员登录成功（已保持 7 天登录态）" : "管理员登录成功", "success");
        await refreshAll();
        syncTabFromHash();
      } catch (err) {
        showToast(err.message, "danger");
      }
    });

    document.getElementById("btn-admin-logout").addEventListener("click", async () => {
      try {
        await apiFetch("/api/admin/logout", { method: "POST" });
        showToast("已退出管理员会话", "info");
        await refreshAll();
      } catch (err) {
        showToast(err.message, "danger");
      }
    });

    document.getElementById("btn-refresh-overview").addEventListener("click", refreshAll);
    document.getElementById("btn-refresh-accounts").addEventListener("click", () =>
      loadAccounts().catch((e) => showToast(e.message, "danger"))
    );

    document.getElementById("btn-resume-scheduler").addEventListener("click", async () => {
      try {
        await apiFetch("/api/admin/settings", {
          method: "PUT",
          body: JSON.stringify({ scheduler_paused: false }),
        });
        await refreshAll();
        showToast("已清空熔断原因并恢复后台调度", "success");
      } catch (err) {
        showToast(err.message, "danger");
      }
    });

    document.getElementById("btn-refresh-cdn").addEventListener("click", async () => {
      const btn = document.getElementById("btn-refresh-cdn");
      btn.disabled = true;
      try {
        const res = await apiFetch("/api/admin/secrets/refresh-cdn", { method: "POST" });
        await refreshAll();
        showToast(`CDN 提取成功（APK ${res.apk_version || "最新"}，下载 ${res.downloaded_bytes ?? 0} B）`, "success");
      } catch (err) {
        showToast(err.message, "danger");
      } finally {
        btn.disabled = false;
      }
    });

    document.getElementById("manual-secrets-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const payload = {};
      const fields = [
        ["sec-raw-json", "raw_json"],
        ["sec-key", "nativeAppKey"],
        ["sec-secret", "nativeAppSecret"],
        ["sec-native-code", "nativeAppCode"],
        ["sec-login-code", "loginAppCode"],
        ["sec-gric-secret", "gricSecret"],
        ["sec-lynkco-appsecret", "lynkcoAppsecret"],
      ];
      for (const [id, key] of fields) {
        const val = document.getElementById(id).value.trim();
        if (val) payload[key] = val;
      }
      try {
        await apiFetch("/api/admin/secrets/manual", {
          method: "PUT",
          body: JSON.stringify(payload),
        });
        for (const [id] of fields) document.getElementById(id).value = "";
        await refreshAll();
        showToast("应用级签名密钥已加密入库", "success");
      } catch (err) {
        showToast(err.message, "danger");
      }
    });

    const clearGricBtnEl = document.getElementById("btn-clear-gric-secret");
    if (clearGricBtnEl) {
      clearGricBtnEl.addEventListener("click", async () => {
        try {
          await apiFetch("/api/admin/secrets/manual", {
            method: "PUT",
            body: JSON.stringify({ clear_gric_secret: true }),
          });
          await refreshAll();
          showToast("已清空后台保存的 GRIC 车联密钥", "success");
        } catch (err) {
          showToast(err.message, "danger");
        }
      });
    }
    const clearAppSecBtnEl = document.getElementById("btn-clear-lynkco-appsecret");
    if (clearAppSecBtnEl) {
      clearAppSecBtnEl.addEventListener("click", async () => {
        try {
          await apiFetch("/api/admin/secrets/manual", {
            method: "PUT",
            body: JSON.stringify({ clear_lynkco_appsecret: true }),
          });
          await refreshAll();
          showToast("已清空后台保存的 access-code appsecret", "success");
        } catch (err) {
          showToast(err.message, "danger");
        }
      });
    }

    // 声明式剪贴板复制按钮（Invoker Commands + 渐进降级 + 状态气泡）
    const copyTimers = new WeakMap();
    let lastCopyMessage = "";

    function legacyCopyText(text) {
      const prevFocus = document.activeElement;
      const field = document.createElement("textarea");
      field.value = text;
      field.setAttribute("readonly", "");
      field.style.position = "fixed";
      field.style.insetBlockStart = "0";
      field.style.opacity = "0";
      document.body.append(field);
      field.select();
      try {
        return document.execCommand("copy");
      } catch {
        return false;
      } finally {
        field.remove();
        if (prevFocus && typeof prevFocus.focus === "function") {
          prevFocus.focus({ preventScroll: true });
        }
      }
    }

    function reportCopyFeedback(button, ok) {
      const tip = button.nextElementSibling;
      clearTimeout(copyTimers.get(button));
      button.removeAttribute("data-copied");
      button.removeAttribute("data-failed");
      let msg = ok ? "已复制" : "复制失败";
      if (msg === lastCopyMessage) msg += "\u00A0";
      lastCopyMessage = msg;
      if (tip) tip.textContent = "";
      void button.offsetWidth;
      button.setAttribute(ok ? "data-copied" : "data-failed", "");
      requestAnimationFrame(() => {
        if (tip) tip.textContent = msg;
      });
      copyTimers.set(
        button,
        setTimeout(() => {
          button.removeAttribute("data-copied");
          button.removeAttribute("data-failed");
          if (tip) tip.textContent = "";
        }, 2000)
      );
    }

    async function copyFromTarget(button, target) {
      if (!button || !target) return;
      const text = target.matches("input, textarea")
        ? String(target.value || "")
        : String(target.innerText || "").trim();
      if (!text) return;
      try {
        if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
          throw new Error("clipboard_unavailable");
        }
        await navigator.clipboard.writeText(text);
        reportCopyFeedback(button, true);
      } catch {
        reportCopyFeedback(button, legacyCopyText(text));
      }
    }

    document.addEventListener(
      "command",
      (event) => {
        if (event.command === "--copy" && event.source && event.target) {
          copyFromTarget(event.source, event.target);
        }
      },
      true
    );
    if (!("CommandEvent" in window)) {
      document.addEventListener("click", (event) => {
        if (event.defaultPrevented) return;
        const button = event.target.closest('button[command="--copy"]');
        if (!button) return;
        const target = document.getElementById(button.getAttribute("commandfor") || "");
        if (target) copyFromTarget(button, target);
      });
    }

    // GRIC 密钥云端自动提取（L2 一键后台自动回收 / L1 免 Token 一次性 X25519 信封）
    const gricAutoBtn = document.getElementById("btn-gric-auto-extract");
    if (gricAutoBtn) {
      gricAutoBtn.addEventListener("click", async () => {
        gricAutoBtn.disabled = true;
        const apiSelect = document.getElementById("gric-sysimg-api");
        const sysimgApi = (apiSelect && apiSelect.value) ? apiSelect.value : "31";
        try {
          const res = await apiFetch("/api/admin/secrets/gric-extract/start", {
            method: "POST",
            body: JSON.stringify({ mode: "auto", sysimg_api: sysimgApi }),
          });
          renderGricExtractState(res);
          showToast("已派发云端无头模拟器提取任务（可关闭此页，后台将自动回收加密入库）", "success");
        } catch (err) {
          const detailsEl = document.getElementById("gric-gh-config-details");
          if (detailsEl && err.message && err.message.includes("PAT")) {
            detailsEl.open = true;
          }
          showToast(err.message, "warning");
        } finally {
          gricAutoBtn.disabled = false;
        }
      });
    }

    const gricManualBtn = document.getElementById("btn-gric-manual-seal");
    if (gricManualBtn) {
      gricManualBtn.addEventListener("click", async () => {
        try {
          const res = await apiFetch("/api/admin/secrets/gric-extract/start", {
            method: "POST",
            body: JSON.stringify({ mode: "manual" }),
          });
          renderGricExtractState(res);
          showToast("已生成一次性 X25519 公钥与 Nonce（私钥仅留内存 30 分钟）", "success");
        } catch (err) {
          showToast(err.message, "danger");
        }
      });
    }

    const gricCancelBtn = document.getElementById("btn-gric-extract-cancel");
    if (gricCancelBtn) {
      gricCancelBtn.addEventListener("click", async () => {
        try {
          const res = await apiFetch("/api/admin/secrets/gric-extract/cancel", { method: "POST" });
          renderGricExtractState(res);
          showToast("已取消提取并销毁内存私钥", "info");
        } catch (err) {
          showToast(err.message, "danger");
        }
      });
    }

    const gricUnsealForm = document.getElementById("gric-unseal-form");
    if (gricUnsealForm) {
      gricUnsealForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        if (!gricUnsealForm.reportValidity()) return;
        const input = document.getElementById("gric-sealed-input");
        try {
          const res = await apiFetch("/api/admin/secrets/gric-extract/unseal", {
            method: "POST",
            body: JSON.stringify({ sealed_envelope: input.value.trim() }),
          });
          input.value = "";
          renderGricExtractState(res);
          await refreshAll();
          showToast("GRIC 密钥已端到端解密并加密入库！", "success");
        } catch (err) {
          showToast(err.message, "danger");
        }
      });
    }

    const gricCfgForm = document.getElementById("gric-gh-config-form");
    if (gricCfgForm) {
      gricCfgForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const payload = {
          github_repo: document.getElementById("gric-gh-repo").value.trim(),
          github_ref: document.getElementById("gric-gh-ref").value.trim(),
        };
        const patInput = document.getElementById("gric-gh-pat");
        if (patInput.value.trim()) payload.github_pat = patInput.value.trim();
        try {
          await apiFetch("/api/admin/secrets/gric-extract/config", {
            method: "PUT",
            body: JSON.stringify(payload),
          });
          patInput.value = "";
          const st = await apiFetch("/api/admin/secrets/gric-extract/status");
          renderGricExtractState(st);
          showToast("GitHub 云端提取配置已加密保存", "success");
        } catch (err) {
          showToast(err.message, "danger");
        }
      });
    }

    const clearGricPatBtn = document.getElementById("btn-clear-gric-pat");
    if (clearGricPatBtn) {
      clearGricPatBtn.addEventListener("click", async () => {
        try {
          await apiFetch("/api/admin/secrets/gric-extract/config", {
            method: "PUT",
            body: JSON.stringify({ clear_pat: true }),
          });
          const st = await apiFetch("/api/admin/secrets/gric-extract/status");
          renderGricExtractState(st);
          showToast("已清空后台保存的 GitHub PAT", "success");
        } catch (err) {
          showToast(err.message, "danger");
        }
      });
    }

    document.getElementById("admin-settings-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!e.currentTarget.reportValidity()) return;
      const reqInviteBox = document.getElementById("adm-require-invite");
      const rcBox = document.getElementById("adm-remote-control-enabled");
      const payload = {
        max_accounts: Number.parseInt(document.getElementById("adm-max-accounts").value, 10),
        scheduler_paused: document.getElementById("adm-scheduler-paused").checked,
        announcement: document.getElementById("adm-announcement").value.trim(),
      };
      if (rcBox) payload.remote_control_enabled = Boolean(rcBox.checked);
      if (!reqInviteBox.disabled) payload.require_invite_code = reqInviteBox.checked;
      try {
        await apiFetch("/api/admin/settings", {
          method: "PUT",
          body: JSON.stringify(payload),
        });
        await refreshAll();
        showToast("系统设置已保存", "success");
      } catch (err) {
        showToast(err.message, "danger");
      }
    });

    // 签发 20 位加密邀请码（支持批量）
    document.getElementById("create-invite-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!e.currentTarget.reportValidity()) return;
      const payload = {
        plan_type: document.getElementById("inv-plan-type").value,
        duration_days: Number.parseInt(document.getElementById("inv-duration-days").value || "0", 10),
        count: Number.parseInt(document.getElementById("inv-count").value || "1", 10),
        note: document.getElementById("inv-note").value.trim(),
        max_uses: Number.parseInt(document.getElementById("inv-max-uses").value || "1", 10),
      };
      const code = document.getElementById("inv-code").value.trim();
      if (code) {
        payload.code = code;
        payload.count = 1;
      }
      const expDays = document.getElementById("inv-expires-days").value.trim();
      if (expDays) payload.expires_in_days = Number.parseInt(expDays, 10);
      try {
        const created = await apiFetch("/api/admin/invites", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        document.getElementById("inv-code").value = "";
        document.getElementById("inv-note").value = "";
        const items = Array.isArray(created.items) ? created.items : [created];
        const lines = items.map((it) => it.formatted_code || it.code).join("\n");
        document.getElementById("batch-codes-output").value = lines;
        document.getElementById("batch-codes-box").hidden = false;
        await refreshAll();
        showToast(`已签发 ${items.length} 个 20 位加密邀请码`, "success");
      } catch (err) {
        showToast(err.message, "danger");
      }
    });

    document.getElementById("btn-copy-batch-codes").addEventListener("click", async () => {
      const text = document.getElementById("batch-codes-output").value;
      if (!text) return;
      try {
        await navigator.clipboard.writeText(text);
        showToast("已复制全部邀请码到剪贴板", "success");
      } catch {
        showToast("复制失败，请手动全选复制", "warning");
      }
    });

    // 邀请码解密与 Ed25519 验签测试器
    document.getElementById("inspect-invite-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const code = document.getElementById("inspect-code-input").value.trim();
      const pre = document.getElementById("inspect-result-pre");
      if (!code) return;
      try {
        const res = await apiFetch("/api/admin/invites/inspect", {
          method: "POST",
          body: JSON.stringify({ code }),
        });
        pre.textContent = JSON.stringify(res, null, 2);
        pre.hidden = false;
        showToast(res.signature_valid ? "✓ Ed25519 公钥验签通过" : "已返回解码检查结果", res.signature_valid ? "success" : "warning");
      } catch (err) {
        showToast(err.message, "danger");
      }
    });

    const confirmDialog = document.getElementById("admin-confirm-dialog");
    document.getElementById("btn-adm-cancel").addEventListener("click", () => {
      pendingConfirmAction = null;
      confirmDialog.close();
    });
    document.getElementById("btn-adm-confirm").addEventListener("click", async () => {
      const fn = pendingConfirmAction;
      pendingConfirmAction = null;
      confirmDialog.close();
      if (typeof fn === "function") {
        try {
          await fn();
        } catch (err) {
          showToast(err.message, "danger");
        }
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    bindEvents();
    syncTabFromHash();
    window.addEventListener("hashchange", syncTabFromHash);
    refreshAll().then(() => syncTabFromHash());
  });
})();
