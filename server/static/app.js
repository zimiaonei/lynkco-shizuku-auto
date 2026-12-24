(() => {
  "use strict";

  const ALLOWED_GEETEST_HOSTS = ["geely.com", "geetest.com", "lynkco.com"];

  const state = {
    publicInfo: null,
    account: null,
    authView: "login", // "login" | "register" | "recovery"
    registerMethod: "sms", // "sms" | "json"
    geetestSessionId: "",
    geetestActiveMobile: "",
    geetestObj: null,
    loadedScriptServer: "",
    smsCooldownDeadline: 0,
    lynkcoAuthOpen: false,
    lynkcoAuthFromLogin: false,
    lynkcoAuthMethod: "sms",
    lynkcoGeetestSessionId: "",
    lynkcoGeetestActiveMobile: "",
    lynkcoGeetestObj: null,
    lynkcoSmsCooldownDeadline: 0,
    otpAbortController: null,
    clearChannels: new Set(),
    confirmMode: "",
    legalModalRequired: false,
    allLogs: [],
    logFilter: "all",
    lastTelemetry: null,
    serverOffsetMs: 0,
    cooldowns: {
      status_check: { deadline: 0, totalSec: 180 },
      run_now: { deadline: 0, totalSec: 180 },
      test_notify: { deadline: 0, totalSec: 180 },
      coupon_check: { deadline: 0, totalSec: 180 },
      coupon_claim: { deadline: 0, totalSec: 180 },
      vehicle_check: { deadline: 0, totalSec: 180 },
    },
    cooldownBannerAction: "",
    cooldownBannerPrefix: "",
    tickerId: null,
  };

  /* ---------- Utilities & Safe DOM Helpers ---------- */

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
    const toast = document.getElementById("global-toast");
    const announcer = document.getElementById("live-announcer");
    toast.className = "toast";
    if (level === "danger") toast.classList.add("alert-danger");
    else if (level === "warning") toast.classList.add("alert-warning");
    else if (level === "success") toast.classList.add("alert-success");
    toast.textContent = message;
    toast.hidden = false;
    announcer.textContent = message;
  }

  function formatMMSS(totalSec) {
    const sec = Math.max(0, Math.ceil(totalSec));
    const m = Math.floor(sec / 60);
    const s = sec % 60;
    return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
  }

  function formatHHMMSS(totalSec) {
    const sec = Math.max(0, Math.floor(totalSec));
    const h = Math.floor(sec / 3600);
    const m = Math.floor((sec % 3600) / 60);
    const s = sec % 60;
    return `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
  }

  function formatDurationHuman(seconds) {
    if (seconds === null || seconds === undefined) return "未知";
    const s = Number(seconds);
    if (!Number.isFinite(s) || s <= 0) return "已过期 / 待续期";
    const days = Math.floor(s / 86400);
    const hours = Math.floor((s % 86400) / 3600);
    const mins = Math.floor((s % 3600) / 60);
    if (days >= 1) return `约 ${days} 天 ${hours} 小时`;
    if (hours >= 1) return `约 ${hours} 小时 ${mins} 分钟`;
    return `约 ${Math.max(1, mins)} 分钟`;
  }

  function formatInviteInputVisual(raw) {
    const cleaned = String(raw || "").trim();
    const compact = cleaned.replace(/[\s-]+/g, "").toUpperCase();
    if (/^[0-9A-Z]{20}$/.test(compact)) {
      return `${compact.slice(0, 5)}-${compact.slice(5, 10)}-${compact.slice(10, 15)}-${compact.slice(15, 20)}`;
    }
    return cleaned;
  }

  function formatCstClock(nowMs) {
    const cstDate = new Date(nowMs + 8 * 3600 * 1000);
    const hh = String(cstDate.getUTCHours()).padStart(2, "0");
    const mm = String(cstDate.getUTCMinutes()).padStart(2, "0");
    const ss = String(cstDate.getUTCSeconds()).padStart(2, "0");
    const yyyy = cstDate.getUTCFullYear();
    const mo = String(cstDate.getUTCMonth() + 1).padStart(2, "0");
    const dd = String(cstDate.getUTCDate()).padStart(2, "0");
    return {
      dateStr: `${yyyy}-${mo}-${dd}`,
      timeStr: `${hh}:${mm}:${ss}`,
      secOfDay: cstDate.getUTCHours() * 3600 + cstDate.getUTCMinutes() * 60 + cstDate.getUTCSeconds(),
    };
  }

  function formatIsoShort(iso) {
    if (!iso) return "--";
    return String(iso).replace("T", " ").slice(0, 19);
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
      err.detail = data.detail || null;
      throw err;
    }
    return data;
  }

  /* ---------- Top-Layer Modal Exit Animation Fallback (Modern Web Guidance) ---------- */

  let supportsDisplayTransition;
  function canTransitionDisplay() {
    if (supportsDisplayTransition !== undefined) return supportsDisplayTransition;
    if (!window.CSS?.supports?.("transition-behavior", "allow-discrete") || !document.body) {
      return false;
    }
    const probe = document.createElement("div");
    probe.style.cssText = "transition: display 1s allow-discrete !important; display: block;";
    document.body.appendChild(probe);
    getComputedStyle(probe).display;
    probe.style.display = "none";
    supportsDisplayTransition = getComputedStyle(probe).display === "block";
    probe.remove();
    return supportsDisplayTransition;
  }

  function supportsTopLayerExit() {
    return Boolean(window.CSS?.supports?.("overlay", "auto") && canTransitionDisplay());
  }

  async function closeDialogSmooth(dialog) {
    if (!dialog || !dialog.open) return;
    if (!supportsTopLayerExit()) {
      dialog.setAttribute("data-closing", "");
      const animations = dialog.getAnimations ? dialog.getAnimations({ subtree: true }) : [];
      if (animations.length > 0) {
        await Promise.race([
          Promise.allSettled(animations.map((a) => a.finished)),
          new Promise((r) => setTimeout(r, 320)),
        ]);
      }
      if (!dialog.hasAttribute("data-closing")) return;
      dialog.removeAttribute("data-closing");
    }
    dialog.close();
  }

  function wireDialogAnimatedCancel(dialog) {
    if (!dialog) return;
    dialog.addEventListener("cancel", (e) => {
      e.preventDefault();
      closeDialogSmooth(dialog);
    });
  }

  /* ---------- View Transition Helper with Focus Routing ---------- */

  function transitionView(updateFn, focusTargetId) {
    const run = () => {
      updateFn();
    };
    const focusAfter = () => {
      if (focusTargetId) {
        const el = document.getElementById(focusTargetId);
        if (el) el.focus({ preventScroll: true });
      }
    };
    const prefersReduced =
      window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (!document.startViewTransition || prefersReduced) {
      run();
      focusAfter();
      return;
    }
    try {
      const vt = document.startViewTransition(run);
      vt.finished.finally(focusAfter);
    } catch {
      run();
      focusAfter();
    }
  }

  /* ---------- WebOTP (SMS One-Time-Code) Lifecycle ---------- */

  function stopSmsOtpListener() {
    if (state.otpAbortController) {
      state.otpAbortController.abort();
      state.otpAbortController = null;
    }
  }

  async function startSmsOtpListener() {
    const otpInput = document.getElementById("sms-code");
    const otpForm = document.getElementById("sms-complete-form");
    if (!otpInput || !otpForm || !("OTPCredential" in window)) return;
    stopSmsOtpListener();
    const ac = new AbortController();
    state.otpAbortController = ac;
    try {
      const otp = await navigator.credentials.get({
        otp: { transport: ["sms"] },
        signal: ac.signal,
      });
      if (!otp || !otp.code) return;
      otpInput.value = otp.code;
      const pwInput = document.getElementById("sms-password");
      if (pwInput && pwInput.value.length >= 8) {
        otpForm.requestSubmit();
      } else if (pwInput) {
        pwInput.focus();
      }
    } catch (err) {
      if (err && err.name === "AbortError") return;
    }
  }

  /* ---------- Geetest v4 Loader ---------- */

  function isTrustedGeetestServer(apiServer) {
    try {
      const parsed = new URL(apiServer);
      if (parsed.protocol !== "https:") return false;
      const host = parsed.hostname.toLowerCase();
      return ALLOWED_GEETEST_HOSTS.some(
        (allowed) => host === allowed || host.endsWith(`.${allowed}`)
      );
    } catch {
      return false;
    }
  }

  function getGeetestInitFn() {
    if (typeof window.initGeetest === "function") return window.initGeetest;
    if (typeof window.initGeetest4 === "function") return window.initGeetest4;
    return null;
  }

  function loadGeetestScript(apiServer) {
    if (!isTrustedGeetestServer(apiServer)) {
      return Promise.reject(new Error("极验服务域名未通过安全白名单校验"));
    }
    const scriptUrl = `${apiServer.replace(/\/+$/, "")}/www/gt4.js`;
    if (getGeetestInitFn() && state.loadedScriptServer === apiServer) {
      return Promise.resolve();
    }
    return new Promise((resolve, reject) => {
      const existing = document.querySelector('script[data-geetest-gt4="1"]');
      if (existing) existing.remove();
      const s = document.createElement("script");
      s.src = scriptUrl;
      s.async = true;
      s.dataset.geetestGt4 = "1";
      s.onload = () => {
        if (getGeetestInitFn()) {
          state.loadedScriptServer = apiServer;
          resolve();
        } else {
          reject(new Error("极验脚本加载成功但未暴露 initGeetest"));
        }
      };
      s.onerror = () => reject(new Error("极验验证脚本加载失败，请检查网络后重试"));
      document.head.append(s);
    });
  }

  /* ---------- Real-Time Per-Second Ticker Engine ---------- */

  function syncServerClock(serverNowTs) {
    if (typeof serverNowTs === "number" && Number.isFinite(serverNowTs) && serverNowTs > 0) {
      state.serverOffsetMs = serverNowTs * 1000 - Date.now();
    }
  }

  function setActionCooldown(action, remainingSec, totalSec) {
    const slot = state.cooldowns[action];
    if (!slot) return;
    const sec = Math.max(0, Number(remainingSec || 0));
    const fallbackTotal = state.publicInfo?.manual_cooldown_sec || slot.totalSec || 180;
    slot.totalSec = Math.max(1, Number(totalSec || fallbackTotal));
    slot.deadline = sec > 0 ? Date.now() + sec * 1000 : 0;
    renderLiveTimers();
  }

  function showLiveCooldownBanner(action, prefix, remainingSec) {
    state.cooldownBannerAction = action;
    state.cooldownBannerPrefix = prefix;
    setActionCooldown(action, remainingSec);
    const banner = document.getElementById("cooldown-live-banner");
    if (banner) banner.hidden = false;
    renderLiveTimers();
  }

  function renderActionCooldownButton(action, btnId, badgeId) {
    const btn = document.getElementById(btnId);
    const badge = document.getElementById(badgeId);
    const slot = state.cooldowns[action];
    if (!btn || !badge || !slot) return 0;

    const remMs = slot.deadline > 0 ? slot.deadline - Date.now() : 0;
    const remSec = remMs > 0 ? Math.ceil(remMs / 1000) : 0;

    if (remSec > 0) {
      const pct = Math.min(100, Math.max(0, (remSec / Math.max(1, slot.totalSec)) * 100));
      btn.disabled = true;
      btn.style.setProperty("--cd-progress", `${pct.toFixed(1)}%`);
      badge.textContent = formatMMSS(remSec);
      badge.hidden = false;
    } else {
      if (slot.deadline > 0) {
        slot.deadline = 0;
        const announcer = document.getElementById("live-announcer");
        if (announcer) {
          const nameMap = {
            status_check: "只读检查",
            run_now: "立即签到",
            test_notify: "测试推送",
            coupon_check: "售后券检查",
            coupon_claim: "售后券领取",
            vehicle_check: "车辆参数查询",
          };
          announcer.textContent = `${nameMap[action] || "操作"}冷却已结束，可重新触发`;
        }
      }
      const lockedByStatus =
        state.account &&
        (((action === "run_now" || action === "coupon_claim" || action === "vehicle_check") &&
          (state.account.status === "auth_invalid" ||
            state.account.status === "lynkco_logged_out" ||
            state.account.status === "disabled_by_admin")) ||
          ((action === "status_check" || action === "coupon_check") &&
            state.account.status === "lynkco_logged_out"));
      if (!btn.dataset.busy) {
        btn.disabled = Boolean(lockedByStatus);
      }
      btn.style.setProperty("--cd-progress", "0%");
      badge.hidden = true;
    }
    return remSec;
  }

  function renderLiveTimers() {
    const nowMs = Date.now();
    const serverNowMs = nowMs + state.serverOffsetMs;

    // 1. 短信验证码 60s 倒计时（基于单调截止时间，防止手机后台挂起停跳）
    const smsBtn = document.getElementById("btn-geetest-sms");
    if (smsBtn && state.smsCooldownDeadline > 0) {
      const left = Math.ceil((state.smsCooldownDeadline - nowMs) / 1000);
      if (left > 0) {
        smsBtn.disabled = true;
        smsBtn.textContent = `短信已发送（${left}s 后可重试）`;
      } else {
        state.smsCooldownDeadline = 0;
        smsBtn.disabled = false;
        smsBtn.textContent = "1. 完成滑块验证并发送短信";
      }
    }

    const lynkcoSmsBtn = document.getElementById("btn-lynkco-geetest-sms");
    if (lynkcoSmsBtn && state.lynkcoSmsCooldownDeadline > 0) {
      const left = Math.ceil((state.lynkcoSmsCooldownDeadline - nowMs) / 1000);
      if (left > 0) {
        lynkcoSmsBtn.disabled = true;
        lynkcoSmsBtn.textContent = `短信已发送（${left}s 后可重试）`;
      } else {
        state.lynkcoSmsCooldownDeadline = 0;
        lynkcoSmsBtn.disabled = false;
        lynkcoSmsBtn.textContent = "1. 完成滑块验证并发送短信";
      }
    }

    if (!state.account) return;

    // 2. 北京时间实时时钟 & 下次自动签到跳秒倒计时
    const cst = formatCstClock(serverNowMs);
    const clockEl = document.getElementById("dash-cst-clock");
    if (clockEl) clockEl.textContent = `${cst.timeStr} CST`;

    const nextCdEl = document.getElementById("stat-next-run-countdown");
    const nextHintEl = document.getElementById("stat-next-run-hint");
    const todayBadgeEl = document.getElementById("stat-today-badge");
    const acc = state.account;
    const assignedMin = Number(acc.assigned_minute_of_day ?? 450);
    const targetSecOfDay = assignedMin * 60;
    const doneToday = acc.last_success_date === cst.dateStr;

    if (todayBadgeEl) {
      todayBadgeEl.className = "pill";
      if (acc.subscription_expired && state.publicInfo?.run_mode === "public") {
        todayBadgeEl.textContent = "已到期暂停";
        todayBadgeEl.classList.add("pill-warning");
      } else if (acc.status === "lynkco_logged_out") {
        todayBadgeEl.textContent = "领克已登出";
        todayBadgeEl.classList.add("pill-warning");
      } else if (acc.status === "paused_by_user") {
        todayBadgeEl.textContent = "已手动暂停";
        todayBadgeEl.classList.add("pill-warning");
      } else if (acc.status === "auth_invalid") {
        todayBadgeEl.textContent = "待重登领克";
        todayBadgeEl.classList.add("pill-danger");
      } else if (doneToday) {
        todayBadgeEl.textContent = "✓ 今日已完成";
        todayBadgeEl.classList.add("pill-success");
      } else {
        todayBadgeEl.textContent = "今日待执行";
        todayBadgeEl.classList.add("pill-brand");
      }
    }

    if (nextCdEl && nextHintEl) {
      if (
        acc.status !== "active" ||
        (acc.subscription_expired && state.publicInfo?.run_mode === "public")
      ) {
        nextCdEl.textContent = acc.status === "lynkco_logged_out" ? "已登出领克" : "已暂停";
        nextHintEl.textContent =
          acc.status === "lynkco_logged_out"
            ? "当前已手动登出领克 App，重新登录后恢复东八区定时执行"
            : acc.status === "auth_invalid"
            ? "领克登录态已失效，点击「登录领克 App」后恢复自动签到"
            : "恢复正常状态后将自动恢复东八区定时执行";
      } else {
        let deltaSec;
        if (doneToday) {
          deltaSec = 86400 - cst.secOfDay + targetSecOfDay;
          nextHintEl.textContent = `今日已打卡，距明日 ${acc.estimated_run_time} 自动执行`;
        } else if (cst.secOfDay < targetSecOfDay) {
          deltaSec = targetSecOfDay - cst.secOfDay;
          nextHintEl.textContent = `预计今日 ${acc.estimated_run_time} CST 自动执行`;
        } else {
          deltaSec = 0;
          nextHintEl.textContent = `已进入今日 ${acc.estimated_run_time} 触发窗口，调度队列排队中`;
        }
        nextCdEl.textContent = deltaSec > 0 ? formatHHMMSS(deltaSec) : "队列触发中";
      }
    }

    // 3. 手动操作按钮的实时跳秒冷却
    const remRun = renderActionCooldownButton("run_now", "btn-run-now", "cd-badge-run-now");
    const remStatus = renderActionCooldownButton("status_check", "btn-status-check", "cd-badge-status-check");
    const remNotify = renderActionCooldownButton("test_notify", "btn-test-notify", "cd-badge-test-notify");
    const remCouponCheck = renderActionCooldownButton("coupon_check", "btn-coupon-check", "cd-badge-coupon-check");
    const remCouponClaim = renderActionCooldownButton("coupon_claim", "btn-coupon-claim", "cd-badge-coupon-claim");
    const remVehicle = renderActionCooldownButton("vehicle_check", "btn-vehicle-refresh", "cd-badge-vehicle-check");

    // 4. 429 限流提示条本身同步跳秒，绝不静态卡死
    const cdBanner = document.getElementById("cooldown-live-banner");
    const cdText = document.getElementById("cooldown-live-text");
    if (cdBanner && !cdBanner.hidden && state.cooldownBannerAction) {
      const mapRem = {
        run_now: remRun,
        status_check: remStatus,
        test_notify: remNotify,
        coupon_check: remCouponCheck,
        coupon_claim: remCouponClaim,
        vehicle_check: remVehicle,
      };
      const curRem = mapRem[state.cooldownBannerAction] ?? 0;
      if (curRem > 0) {
        cdBanner.className = "alert alert-warning";
        cdText.textContent = `${state.cooldownBannerPrefix}（实时倒计时：${formatMMSS(curRem)} / ${curRem} 秒后自动解锁）`;
      } else {
        cdBanner.className = "alert alert-success";
        cdText.textContent = `${state.cooldownBannerPrefix.replace(/冷却中.*/, "")}冷却已结束，现在可以重新操作。`;
        state.cooldownBannerAction = "";
      }
    }
  }

  function ensureTickerRunning() {
    if (state.tickerId !== null) return;
    state.tickerId = window.setInterval(renderLiveTimers, 250);
  }

  /* ---------- Accessible Form Validation ---------- */

  function initAccessibleValidation() {
    const announcer = document.getElementById("live-announcer");
    const flagged = new WeakSet();
    const linkError = (el, shown) => {
      const errorId = el.dataset.error;
      if (!errorId) return;
      const ids = (el.getAttribute("aria-describedby") || "")
        .split(/\s+/)
        .filter((id) => id && id !== errorId);
      if (shown) ids.push(errorId);
      if (ids.length) el.setAttribute("aria-describedby", ids.join(" "));
      else el.removeAttribute("aria-describedby");
    };
    const syncAria = (el, announce = false) => {
      if (!el?.matches?.("input, select, textarea")) return;
      const invalid = el.matches(":user-invalid");
      if (invalid) {
        el.setAttribute("aria-invalid", "true");
        linkError(el, true);
        flagged.add(el);
        if (announce && announcer && el.dataset.error) {
          const errEl = document.getElementById(el.dataset.error);
          if (errEl) announcer.textContent = errEl.textContent || "";
        }
      } else if (flagged.has(el) || el.getAttribute("aria-invalid") !== "true") {
        el.setAttribute("aria-invalid", "false");
        linkError(el, false);
        flagged.delete(el);
      }
    };
    document.querySelectorAll("input, select, textarea").forEach((el) => syncAria(el));
    document.addEventListener("blur", (e) => syncAria(e.target, true), true);
    document.addEventListener("input", (e) => {
      if (e.target?.hasAttribute?.("aria-invalid")) syncAria(e.target);
    });
    document.addEventListener("change", (e) => syncAria(e.target, true), true);
    document.addEventListener("invalid", (e) => syncAria(e.target), true);
  }

  function bindPasswordToggles() {
    document.querySelectorAll(".toggle-pw-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const input = document.getElementById(btn.dataset.target || "");
        if (!input) return;
        const show = input.type === "password";
        input.type = show ? "text" : "password";
        btn.setAttribute("aria-pressed", show ? "true" : "false");
        btn.setAttribute("aria-label", show ? "隐藏密码" : "显示密码");
        btn.classList.toggle("is-visible", show);
      });
    });
  }

  function bindCustomTimeSelect(selectId, wrapId, inputId) {
    const sel = document.getElementById(selectId);
    const wrap = document.getElementById(wrapId);
    const input = document.getElementById(inputId);
    if (!sel || !wrap || !input) return;
    const sync = () => {
      const isCustom = sel.value === "custom";
      wrap.hidden = !isCustom;
      input.required = isCustom;
      if (!isCustom) input.value = "";
    };
    sel.addEventListener("change", sync);
    sync();
  }

  /* ---------- Auth Views & Register Method Switching ---------- */

  function syncRegisterInviteRequirements() {
    const reqInvite = Boolean(state.publicInfo?.require_invite_code);
    const isRecovery = state.authView === "recovery";
    const block = document.getElementById("register-invite-block");
    const input = document.getElementById("reg-invite-code");
    const mark = document.getElementById("reg-invite-required-mark");

    block.hidden = isRecovery;
    input.required = !isRecovery && reqInvite;
    mark.hidden = !(!isRecovery && reqInvite);
  }

  function setRegisterMethod(method) {
    state.registerMethod = method === "json" ? "json" : "sms";
    const tabSms = document.getElementById("tab-reg-sms");
    const tabJson = document.getElementById("tab-reg-json");
    const panelSms = document.getElementById("panel-reg-sms");
    const panelJson = document.getElementById("panel-reg-json");
    const isSms = state.registerMethod === "sms";
    tabSms.setAttribute("aria-selected", isSms ? "true" : "false");
    tabJson.setAttribute("aria-selected", isSms ? "false" : "true");
    panelSms.hidden = !isSms;
    panelJson.hidden = isSms;
  }

  function setAuthView(view, { animate = true } = {}) {
    state.authView = view;
    const loginView = document.getElementById("auth-view-login");
    const regView = document.getElementById("auth-view-register");
    const heading = document.getElementById("register-view-heading");
    const subtitle = document.getElementById("register-view-subtitle");
    const switchRecBtn = document.getElementById("btn-switch-recovery");

    const applyDom = () => {
      const authStage = document.getElementById("auth-stage");
      if (view === "login") {
        loginView.hidden = false;
        regView.hidden = true;
        if (authStage) authStage.classList.remove("is-wide");
        stopSmsOtpListener();
      } else {
        loginView.hidden = true;
        regView.hidden = false;
        if (authStage) authStage.classList.add("is-wide");
        if (view === "recovery") {
          heading.textContent = "找回密码";
          subtitle.textContent = "已有成员忘记密码或被手机端顶下线？通过绑定手机短信验证即可重设密码并恢复托管。";
          setRegisterMethod("sms");
          switchRecBtn.textContent = "改用邀请码注册";
        } else {
          heading.textContent = "注册";
          subtitle.textContent = "填写 20 位 Ed25519 加密邀请码完成账号绑定。";
          switchRecBtn.textContent = "忘记密码？短信找回";
        }
        syncRegisterInviteRequirements();
      }
    };

    const focusId = view === "login" ? "login-view-heading" : "register-view-heading";
    if (animate) transitionView(applyDom, focusId);
    else applyDom();
  }

  /* ---------- Workspace Tabs ---------- */

  function activateWorkspaceTab(tabId) {
    const tabs = Array.from(document.querySelectorAll(".workspace-tab"));
    for (const tab of tabs) {
      const selected = tab.id === tabId;
      tab.setAttribute("aria-selected", selected ? "true" : "false");
      const panel = document.getElementById(tab.getAttribute("aria-controls") || "");
      if (panel) panel.hidden = !selected;
      if (selected && typeof tab.scrollIntoView === "function") {
        try {
          tab.scrollIntoView({ block: "nearest", inline: "nearest" });
        } catch {
          // Ignore on older engines
        }
      }
    }
  }

  /* ---------- Legal Modal ---------- */

  function renderLegalSections(container, sections) {
    container.replaceChildren();
    for (const sec of sections || []) {
      const box = document.createElement("article");
      box.className = "legal-section";
      if (sec.level === "danger") box.classList.add("legal-danger");
      else if (sec.level === "warning") box.classList.add("legal-warning");

      const h = document.createElement("h3");
      h.textContent = sec.title || "";
      box.append(h);

      if (sec.summary) {
        const p = document.createElement("p");
        p.style.margin = "0 0 0.35rem";
        p.style.fontWeight = "600";
        p.textContent = sec.summary;
        box.append(p);
      }

      if (Array.isArray(sec.items) && sec.items.length > 0) {
        const ul = document.createElement("ul");
        for (const item of sec.items) {
          const li = document.createElement("li");
          li.textContent = item;
          ul.append(li);
        }
        box.append(ul);
      }
      container.append(box);
    }
  }

  function openLegalDialog({ requiredForAccount = false } = {}) {
    const dialog = document.getElementById("legal-dialog");
    const checkbox = document.getElementById("modal-legal-checkbox");
    const confirmBtn = document.getElementById("btn-legal-confirm");
    const dismissBtn = document.getElementById("btn-legal-dismiss");
    state.legalModalRequired = requiredForAccount;
    checkbox.checked = false;
    confirmBtn.disabled = true;
    dismissBtn.textContent = requiredForAccount ? "暂不确认（仍可去注销或退出）" : "关闭";
    if (!dialog.open) dialog.showModal();
  }

  /* ---------- Telemetry & Detailed Step-Trace Console Renderer ---------- */

  function formatRunStatusLabel(status) {
    const map = {
      success: "执行成功",
      already_done: "今日已签",
      partial_failed: "部分失败",
      failed: "执行失败",
      auth_invalid: "登录态失效",
      skipped: "已跳过",
      coupon_claimed: "售后券已领",
      coupon_no_new: "无新售后券",
      coupon_partial: "售后券部分失败",
      coupon_risk_stopped: "售后券风控中止",
    };
    return map[status] || status || "暂无";
  }

  function formatTriggerSourceLabel(source) {
    const map = {
      scheduled: "定时调度",
      manual: "手动触发",
      retry: "自动重试",
      coupon_scheduled: "售后券巡检",
      coupon_manual: "售后券手动",
    };
    return map[source] || source || "--";
  }

  function formatCouponDecisionLabel(decision) {
    const map = {
      claimable_free: ["可免费领取", "pill-success"],
      already_claimed: ["已领取", "pill-brand"],
      skipped_paid: ["非免费跳过", "pill-warning"],
      ineligible_cached: ["资格不符(缓存)", ""],
      sold_out: ["已抢光", ""],
      not_started: ["未开始", ""],
      ended: ["已结束", ""],
      unavailable: ["暂不可领", ""],
    };
    return map[decision] || [decision || "未知", ""];
  }

  function formatTokenSourceLabel(source) {
    const map = {
      cache: "命中本地缓存",
      refreshed: "已自动续期轮换",
      refreshed_after_retry: "失效后强刷续期",
      refreshed_after_payload_retry: "鉴权后强刷续期",
    };
    return map[source] || source || "--";
  }

  function formatTaskProgressClient(name, rawProc) {
    const proc = String(rawProc ?? "").trim();
    if (!proc || proc === "?") return { label: "未知", done: false };
    if (proc.includes("/")) {
      const parts = proc.split("/");
      const done = parts.length === 2 && parts[0].trim() === parts[1].trim() && parts[1].trim() !== "0";
      return { label: proc, done };
    }
    if (/^\d+$/.test(proc)) {
      const remaining = Number.parseInt(proc, 10);
      if (remaining === 0) return { label: "已完成", done: true };
      const m = String(name || "").match(/(\d+)\s*天/);
      if (m) {
        const total = Number.parseInt(m[1], 10);
        if (remaining > 0 && remaining <= total) {
          return { label: `${total - remaining}/${total} 天 · 还差 ${remaining} 天`, done: false };
        }
      }
      return { label: `还差 ${remaining} 天`, done: false };
    }
    return { label: proc, done: false };
  }

  function createParamCell(label, value, highlightClass = "") {
    const cell = document.createElement("div");
    cell.className = "param-cell";
    const k = document.createElement("span");
    k.className = "param-k";
    k.textContent = label;
    const v = document.createElement("span");
    v.className = `param-v ${highlightClass}`.trim();
    v.textContent = value === null || value === undefined || value === "" ? "--" : String(value);
    cell.append(k, v);
    return cell;
  }

  function renderStepsInto(container, steps) {
    container.replaceChildren();
    if (!Array.isArray(steps) || steps.length === 0) {
      const empty = document.createElement("div");
      empty.className = "step-summary";
      empty.textContent = "本次操作未记录分步轨迹。";
      container.append(empty);
      return;
    }

    for (const st of steps) {
      const row = document.createElement("div");
      row.className = `step-row${st.ok === false ? " fail" : ""}`;

      const main = document.createElement("div");
      main.className = "step-row-main";

      const num = document.createElement("span");
      num.className = "step-time";
      num.textContent = `[${String(st.step || 0).padStart(2, "0")}] ${st.timestamp || "--:--:--"}`;

      const phase = document.createElement("span");
      phase.className = "step-phase";
      phase.textContent = st.phase || "STEP";

      const iconAndLabel = document.createElement("strong");
      iconAndLabel.textContent = `${st.ok === false ? "✗" : "✓"} ${st.label || ""}`;

      const dur = document.createElement("span");
      dur.className = "step-dur";
      dur.textContent = `${st.duration_ms ?? 0} ms`;

      main.append(num, phase, iconAndLabel, dur);
      row.append(main);

      if (st.summary) {
        const sum = document.createElement("div");
        sum.className = "step-summary";
        sum.textContent = st.summary;
        row.append(sum);
      }

      if (st.params && typeof st.params === "object" && Object.keys(st.params).length > 0) {
        const det = document.createElement("details");
        const sumEl = document.createElement("summary");
        sumEl.style.cursor = "pointer";
        sumEl.style.color = "#94a3b8";
        sumEl.style.fontSize = "0.78rem";
        sumEl.textContent = "查看脱敏参数 JSON";
        const pre = document.createElement("pre");
        pre.className = "step-params-pre";
        pre.textContent = JSON.stringify(st.params, null, 2);
        det.append(sumEl, pre);
        row.append(det);
      }
      container.append(row);
    }
  }

  function renderVehicleCard(snapshot, gricConfigured) {
    const pill = document.getElementById("vehicle-gric-pill");
    const updatedEl = document.getElementById("vehicle-updated-at");
    const wrap = document.getElementById("vehicle-content-wrap");
    if (!pill || !updatedEl || !wrap) return;

    const gric = (snapshot && snapshot.gric) || {};
    pill.className = "pill";
    if (gric.status === "ok") {
      pill.textContent = "GRIC 实时车况已连通";
      pill.classList.add("pill-success");
    } else if (gricConfigured) {
      pill.textContent = gric.status === "error" ? "GRIC 暂不可用" : "GRIC 已配置待采集";
      pill.classList.add(gric.status === "error" ? "pill-warning" : "pill-brand");
    } else {
      pill.textContent = "GRIC 未配置（仅直连档案）";
    }

    if (!snapshot || typeof snapshot !== "object") {
      updatedEl.textContent = "尚未采集";
      wrap.hidden = true;
      wrap.replaceChildren();
      return;
    }

    updatedEl.textContent = snapshot.checked_at ? `采集于 ${formatIsoShort(snapshot.checked_at)}` : "已采集";
    wrap.replaceChildren();
    wrap.hidden = false;

    const formatDateYmd = (raw) => {
      const s = String(raw || "").trim();
      if (!s) return "";
      if (/^\d{10}$/.test(s) || /^\d{13}$/.test(s)) {
        const ms = s.length === 10 ? Number(s) * 1000 : Number(s);
        if (Number.isFinite(ms) && ms > 0) {
          return new Date(ms + 8 * 3600 * 1000).toISOString().slice(0, 10);
        }
      }
      return s.slice(0, 10);
    };

    const addKv = (dl, label, val, extraClass = "") => {
      const item = document.createElement("div");
      item.className = "vehicle-kv-item";
      const dt = document.createElement("dt");
      dt.textContent = label;
      const dd = document.createElement("dd");
      if (extraClass) dd.className = extraClass;
      dd.textContent = val !== null && val !== undefined && val !== "" ? String(val) : "--";
      item.append(dt, dd);
      dl.append(item);
    };

    // 1. 车辆档案卡片列表
    const vehicles = Array.isArray(snapshot.vehicles) ? snapshot.vehicles : [];
    if (vehicles.length > 0) {
      const grid = document.createElement("div");
      grid.className = "vehicle-grid";
      for (const v of vehicles) {
        const card = document.createElement("article");
        card.className = "vehicle-item-card";
        const heading = document.createElement("h4");
        heading.textContent = v.vehicle_type_name || v.item_name || v.vehicle_type || "领克车辆";
        const dl = document.createElement("dl");
        dl.className = "vehicle-kv-grid";
        addKv(dl, "脱敏车架号", v.vin_masked, "mono");
        addKv(dl, "车身颜色", v.color_name || v.color_code);
        addKv(dl, "年款 / 配置", [v.year_edition_name, v.sale_version_name, v.appearance_name].filter(Boolean).join(" · ") || v.item_name);
        addKv(dl, "动力 / 驱动", [v.engine_name, v.transmission_name].filter(Boolean).join(" · "));
        addKv(dl, "类目", v.category_path);
        if (v.sim_cert) {
          const certDate = formatDateYmd(v.sim_cert.auth_date);
          addKv(dl, "SIM 实名状态", `${v.sim_cert.auth_result || v.sim_cert.auth_status || "--"}${certDate ? `（${certDate}）` : ""}`);
        }
        card.append(heading, dl);
        grid.append(card);
      }
      wrap.append(grid);
    }

    // 2. 账户扩展参数
    const prof = snapshot.profile || {};
    const counts = prof.counts || {};
    const exp = prof.expiring_energy || {};
    const profCard = document.createElement("article");
    profCard.className = "vehicle-item-card";
    const profTitle = document.createElement("h4");
    profTitle.textContent = "账户与卡券扩展参数（直连）";
    const profDl = document.createElement("dl");
    profDl.className = "vehicle-kv-grid";
    addKv(profDl, "昵称", prof.display_name);
    addKv(profDl, "认证车主", prof.is_car_owner === true ? "是" : prof.is_car_owner === false ? "否" : "--");
    addKv(profDl, "会员等级", [prof.member_level, prof.vehicle_identify].filter(Boolean).join(" · "));
    addKv(profDl, "持有卡券总数", counts.coupon_count !== null && counts.coupon_count !== undefined ? `${counts.coupon_count} 张` : "--", "tnum");
    addKv(profDl, "勋章 / 粉丝 / 关注", `${counts.medal_count ?? "--"} / ${counts.fans_count ?? "--"} / ${counts.focus_count ?? "--"}`, "tnum");
    addKv(profDl, "即将过期积分", exp.point !== null && exp.point !== undefined ? `${exp.point} 分${exp.expired_date ? `（${exp.expired_date}）` : ""}` : "--", "tnum");
    profCard.append(profTitle, profDl);
    wrap.append(profCard);

    // 3. GRIC 实时车况子面板
    const gricCard = document.createElement("article");
    gricCard.className = "vehicle-item-card";
    const gricTitle = document.createElement("h4");
    gricTitle.textContent = "GRIC 实时车况";
    gricCard.append(gricTitle);

    if (gric.status === "ok" && gric.vehicle_status) {
      const vs = gric.vehicle_status;
      const energy = vs.energy || {};
      const chg = vs.charging || {};
      const sec = vs.security || {};
      const cli = vs.climate || {};
      const maint = vs.maintenance || {};
      const tires = vs.tires || {};
      const pos = vs.position || {};
      const gricDl = document.createElement("dl");
      gricDl.className = "vehicle-kv-grid";
      if (energy.soc_pct !== null && energy.soc_pct !== undefined) addKv(gricDl, "动力电池 SOC", `${energy.soc_pct}%`, "tnum");
      if (energy.ev_range_km !== null && energy.ev_range_km !== undefined) addKv(gricDl, "纯电续航", `${energy.ev_range_km} km`, "tnum");
      if (energy.fuel_level_pct !== null && energy.fuel_level_pct !== undefined) {
        const fuelText = energy.fuel_level_l !== null && energy.fuel_level_l !== undefined
          ? `${energy.fuel_level_pct}%（${energy.fuel_level_l} L）`
          : `${energy.fuel_level_pct}%`;
        addKv(gricDl, "油量", fuelText, "tnum");
      }
      if (
        energy.fuel_range_km !== null && energy.fuel_range_km !== undefined
        && energy.ev_range_km !== null && energy.ev_range_km !== undefined
      ) {
        addKv(gricDl, "燃油续航", `${energy.fuel_range_km} km`, "tnum");
      }
      if (energy.total_range_km !== null && energy.total_range_km !== undefined) addKv(gricDl, "综合续航", `${energy.total_range_km} km`, "tnum");
      if (energy.odometer_km !== null && energy.odometer_km !== undefined) {
        const odoText = energy.ev_odometer_km !== null && energy.ev_odometer_km !== undefined
          ? `${energy.odometer_km} km（纯电 ${energy.ev_odometer_km} km）`
          : `${energy.odometer_km} km`;
        addKv(gricDl, "总里程", odoText, "tnum");
      }
      let chgText = chg.status || "--";
      if (chg.is_charging === true) {
        const extras = [];
        if (chg.power_kw !== null && chg.power_kw !== undefined) extras.push(`${chg.power_kw} kW`);
        if (chg.time_to_full_min !== null && chg.time_to_full_min !== undefined) extras.push(`约 ${chg.time_to_full_min} 分钟充满`);
        chgText = extras.length > 0 ? `充电中（${extras.join(" · ")}）` : "充电中";
      } else if (chg.is_charging === false) {
        chgText = "未充电";
      }
      addKv(gricDl, "充电状态", chgText);
      addKv(gricDl, "中控锁", sec.central_locked === true ? "已锁车" : sec.central_locked === false ? "未锁车" : "--");
      addKv(gricDl, "门 / 窗未关数", `${sec.doors_open_count ?? 0} / ${sec.windows_open_count ?? 0}`, "tnum");
      const tempText = `${cli.interior_temp_c ?? "--"}°C / ${cli.exterior_temp_c ?? "--"}°C${cli.interior_humidity_pct !== null && cli.interior_humidity_pct !== undefined ? ` · 湿度 ${cli.interior_humidity_pct}%` : ""}`;
      addKv(gricDl, "车内 / 车外温度", tempText, "tnum");
      const hasAnyTire = [tires.fl, tires.fr, tires.rl, tires.rr].some((t) => t && t.pressure_bar !== null && t.pressure_bar !== undefined);
      const fmtTire = (t) => (t && t.pressure_bar !== null && t.pressure_bar !== undefined ? `${t.pressure_bar}` : "--");
      addKv(gricDl, "胎压（前左/前右/后左/后右）", `${fmtTire(tires.fl)} / ${fmtTire(tires.fr)} / ${fmtTire(tires.rl)} / ${fmtTire(tires.rr)}${hasAnyTire ? " bar" : ""}`, "tnum");
      addKv(gricDl, "距下次保养", `${maint.distance_to_service_km ?? "--"} km / ${maint.days_to_service ?? "--"} 天`, "tnum");
      if (
        (energy.battery_12v !== null && energy.battery_12v !== undefined)
        || (maint.oil_health_pct !== null && maint.oil_health_pct !== undefined)
      ) {
        addKv(
          gricDl,
          "12V 电压 / 机油寿命",
          `${energy.battery_12v !== null && energy.battery_12v !== undefined ? `${energy.battery_12v} V` : "--"} / ${maint.oil_health_pct !== null && maint.oil_health_pct !== undefined ? `${maint.oil_health_pct}%` : "--"}`,
          "tnum"
        );
      }
      addKv(gricDl, "未读车联消息 / 定位", `${gric.unread_car_messages ?? "--"} 条 / ${pos.located ? "已定位(已脱敏)" : "无"}`);
      if (vs.updated_at) addKv(gricDl, "车况上报时间", formatIsoShort(vs.updated_at), "tnum");
      gricCard.append(gricDl);
    } else {
      const hint = document.createElement("p");
      hint.className = "hint";
      hint.style.margin = "0";
      hint.textContent = gric.message || "暂未配置 GRIC 密钥（可在管理后台补录 gricSecret 解锁实时车况）。";
      gricCard.append(hint);
    }
    wrap.append(gricCard);
  }

  function renderTelemetryConsole(payload) {
    state.lastTelemetry = payload;
    const panel = document.getElementById("telemetry-panel");
    const modePill = document.getElementById("tele-mode-pill");
    const titleEl = document.getElementById("tele-title");
    const statusPill = document.getElementById("tele-status-pill");
    const durPill = document.getElementById("tele-duration-pill");
    const timeLabel = document.getElementById("tele-time-label");
    const summaryAlert = document.getElementById("tele-summary-alert");
    const paramsGrid = document.getElementById("tele-params-grid");
    const tasksWrap = document.getElementById("tele-tasks-wrap");
    const tasksGrid = document.getElementById("tele-tasks-grid");
    const stepsWrap = document.getElementById("tele-steps-wrap");
    const stepsList = document.getElementById("tele-steps-list");

    panel.hidden = false;
    paramsGrid.replaceChildren();
    tasksGrid.replaceChildren();
    stepsList.replaceChildren();

    const mode = payload.mode || "status_check";
    const isRun = mode === "run_now";
    const isCoupon = mode === "coupon_check" || mode === "coupon_claim";
    const isCouponClaim = mode === "coupon_claim";
    const isVehicle = mode === "vehicle_snapshot";
    modePill.textContent = isRun
      ? "立即签到执行"
      : mode === "test_notify"
        ? "推送通道测试"
        : isVehicle
          ? "车辆与账户参数"
          : isCouponClaim
            ? "售后服务券领取"
            : mode === "coupon_check"
              ? "售后服务券体检"
              : "只读状态检查";
    titleEl.textContent = isRun
      ? "签到与分享全链路诊断"
      : mode === "test_notify"
        ? "多渠道推送诊断结果"
        : isVehicle
          ? "车辆档案与 GRIC 车联只读诊断"
          : isCouponClaim
            ? "售后服务券扫描与领取报告"
            : mode === "coupon_check"
              ? "售后服务券只读体检报告"
              : "账户状态只读体检报告";
    durPill.textContent = `${payload.duration_ms ?? 0} ms`;
    timeLabel.textContent = (payload.executed_at || payload.checked_at || "").replace("T", " ").slice(0, 19);

    statusPill.className = "pill";
    if (isRun) {
      const ok = payload.outcome_kind === "success" || payload.outcome_kind === "already_done";
      statusPill.textContent = ok
        ? payload.outcome_kind === "already_done"
          ? "✓ 今日已签"
          : "✓ 执行成功"
        : `⚠ ${payload.outcome_kind || "异常"}`;
      statusPill.classList.add(ok ? "pill-success" : "pill-warning");
    } else if (isCoupon) {
      if (isCouponClaim) {
        const ok = payload.outcome_kind === "claimed" || payload.outcome_kind === "no_new";
        statusPill.textContent =
          payload.outcome_kind === "claimed"
            ? `✓ 已领 ${(payload.claimed || []).length} 张`
            : payload.outcome_kind === "no_new"
              ? "○ 无新可领券"
              : payload.outcome_kind === "risk_stopped"
                ? "⚠ 风控中止"
                : "⚠ 部分失败";
        statusPill.classList.add(ok ? (payload.outcome_kind === "claimed" ? "pill-success" : "pill-brand") : "pill-warning");
      } else {
        const claimableCnt = Number(payload.counts?.claimable_free ?? 0);
        statusPill.textContent = claimableCnt > 0 ? `✓ 可领 ${claimableCnt} 张` : "○ 暂无新可领券";
        statusPill.classList.add(claimableCnt > 0 ? "pill-success" : "pill-brand");
      }
    } else if (isVehicle) {
      const gricSt = payload.snapshot?.gric?.status;
      statusPill.textContent = gricSt === "ok" ? "✓ 直连+GRIC" : gricSt === "not_configured" ? "○ 仅直连" : "⚠ 部分可用";
      statusPill.classList.add(gricSt === "ok" ? "pill-success" : gricSt === "not_configured" ? "pill-brand" : "pill-warning");
    } else if (mode === "test_notify") {
      statusPill.textContent = payload.any_sent ? "✓ 推送已发出" : "⚠ 未配置渠道";
      statusPill.classList.add(payload.any_sent ? "pill-success" : "pill-warning");
    } else {
      statusPill.textContent = payload.already_signed ? "✓ 今日已签到" : "○ 今日未签到";
      statusPill.classList.add(payload.already_signed ? "pill-success" : "pill-brand");
    }

    if (payload.summary) {
      const okSummary =
        payload.outcome_kind === "success" ||
        payload.outcome_kind === "already_done" ||
        payload.outcome_kind === "claimed";
      summaryAlert.className = `alert ${okSummary ? "alert-success" : "alert-brand"}`;
      summaryAlert.textContent = payload.summary;
      summaryAlert.hidden = false;
    } else {
      summaryAlert.hidden = true;
    }

    const tok = payload.token_status || {};
    if (mode === "test_notify") {
      const chMap = { bark: "Bark", feishu: "飞书", dingtalk: "钉钉", wecom: "企业微信" };
      for (const [k, info] of Object.entries(payload.channels || {})) {
        const val = info.ok ? "✓ 发送成功" : info.skipped ? "未配置（跳过）" : `✗ 失败：${info.error || "未知"}`;
        paramsGrid.append(createParamCell(chMap[k] || k, val));
      }
      tasksWrap.hidden = true;
      stepsWrap.hidden = true;
      return;
    }

    if (isVehicle) {
      const snap = payload.snapshot || {};
      const ep = snap.endpoint_statuses || {};
      const epKeys = Object.keys(ep);
      const okCnt = epKeys.filter((k) => ep[k]?.ok).length;
      const prof = snap.profile || {};
      const counts = prof.counts || {};
      paramsGrid.append(
        createParamCell("直连+车联接口", `${okCnt} / ${epKeys.length} 成功`, "tnum"),
        createParamCell("识别车辆数", `${(snap.vehicles || []).length} 辆`, "tnum"),
        createParamCell("持有卡券总数", counts.coupon_count !== null && counts.coupon_count !== undefined ? `${counts.coupon_count} 张` : "--", "tnum"),
        createParamCell("认证车主", prof.is_car_owner === true ? "是" : prof.is_car_owner === false ? "否" : "--"),
        createParamCell("GRIC 状态", snap.gric?.status || "--"),
        createParamCell("Token 来源", formatTokenSourceLabel(tok.source)),
        createParamCell("Token 剩余寿命", formatDurationHuman(tok.token_expires_in_sec)),
        createParamCell("设备标识（脱敏）", tok.device_id_masked || "--", "mono")
      );
      tasksWrap.hidden = true;
      if (Array.isArray(payload.steps) && payload.steps.length > 0) {
        stepsWrap.hidden = false;
        renderStepsInto(stepsList, payload.steps);
      } else {
        stepsWrap.hidden = true;
      }
      return;
    }

    if (isCoupon) {
      const cts = payload.counts || {};
      const cats = Array.isArray(payload.categories)
        ? payload.categories.map((c) => `${c.categoryName}(${c.couponCount ?? 0})`).join(" / ")
        : "--";
      paramsGrid.append(
        createParamCell("巡检分类", cats || "售后服务"),
        createParamCell("在架售后券总数", `${cts.total ?? 0} 张`),
        createParamCell("免费可领新券", `${cts.claimable_free ?? 0} 张`),
        createParamCell("已领跳过", `${cts.already_claimed ?? 0} 张`),
        createParamCell("非免费/积分跳过", `${cts.skipped_paid ?? 0} 张`),
        createParamCell("提交领取次数", `${payload.write_calls ?? 0} 次`),
        createParamCell("Token 来源", formatTokenSourceLabel(tok.source)),
        createParamCell("Token 剩余寿命", formatDurationHuman(tok.token_expires_in_sec)),
        createParamCell("设备标识（脱敏）", tok.device_id_masked || "--", "mono")
      );
      if (isCouponClaim) {
        paramsGrid.append(
          createParamCell("本次新领成功", `${(payload.claimed || []).length} 张`),
          createParamCell("资格不符", `${(payload.ineligible || []).length} 张`),
          createParamCell("累计已领总数", `${payload.total_claimed_count ?? 0} 张`)
        );
      }

      const couponItems = Array.isArray(payload.items) ? payload.items : [];
      if (couponItems.length > 0) {
        tasksWrap.hidden = false;
        const tasksHeading = tasksWrap.querySelector("h4");
        if (tasksHeading) tasksHeading.textContent = "售后服务券明细（免费判定与资格状态）";
        for (const item of couponItems) {
          const [decLabel, decCls] = formatCouponDecisionLabel(item.decision);
          const chip = document.createElement("div");
          chip.className = `task-chip${item.decision === "claimable_free" || item.decision === "already_claimed" ? " done" : ""}`;
          const left = document.createElement("div");
          const title = document.createElement("strong");
          const titleText = item.value ? `${item.name || "售后券"}（${item.value}）` : (item.name || "售后券");
          title.textContent = titleText;
          left.append(title);
          const meta = document.createElement("div");
          meta.className = "hint";
          const validity = item.validity || "长期有效";
          meta.textContent = `${validity}${item.reason ? ` · ${item.reason}` : ""}`;
          left.append(meta);
          const badge = document.createElement("span");
          badge.className = `pill tnum ${decCls}`.trim();
          badge.textContent = decLabel;
          chip.append(left, badge);
          tasksGrid.append(chip);
        }
      } else {
        tasksWrap.hidden = true;
      }

      if (Array.isArray(payload.steps) && payload.steps.length > 0) {
        stepsWrap.hidden = false;
        renderStepsInto(stepsList, payload.steps);
      } else {
        stepsWrap.hidden = true;
      }
      return;
    }

    const tasksHeadingReset = tasksWrap.querySelector("h4");
    if (tasksHeadingReset) tasksHeadingReset.textContent = "签到任务进度明细";

    if (isRun) {
      const deltaStr =
        payload.point_delta !== null && payload.point_delta !== undefined
          ? `${payload.point_delta >= 0 ? "+" : ""}${payload.point_delta}`
          : "--";
      const hasEnergyBefore =
        payload.growth_before_value !== null &&
        payload.growth_before_value !== undefined &&
        payload.growth_before_value !== "" &&
        payload.growth_before_value !== "?";
      const energyDeltaStr =
        payload.growth_delta !== null && payload.growth_delta !== undefined
          ? ` (${payload.growth_delta >= 0 ? "+" : ""}${payload.growth_delta})`
          : "";
      const energyValText = hasEnergyBefore
        ? `${payload.growth_before_value} → ${payload.growth_value || "?"}${energyDeltaStr}`
        : payload.growth_value || "--";
      paramsGrid.append(
        createParamCell("业务日期", payload.biz_date),
        createParamCell("Co客积分变化", `${payload.point_before || "?"} → ${payload.point_after || "?"} (${deltaStr})`),
        createParamCell("能量体变化", energyValText),
        createParamCell("能量体等级", payload.growth_level || "--"),
        createParamCell("连续签到", payload.continue_days !== null && payload.continue_days !== undefined ? `${payload.continue_days} 天` : "--"),
        createParamCell("可用补签卡", payload.sign_card_number !== null && payload.sign_card_number !== undefined ? `${payload.sign_card_number} 张` : "--"),
        createParamCell("签到结果", payload.sign_detail?.message || (payload.sign_ok ? "成功" : "失败")),
        createParamCell(
          "分享任务",
          payload.share_detail?.enabled
            ? payload.share_detail.article_title
              ? `${payload.share_ok ? "✓" : "✗"} ${payload.share_detail.article_title}`
              : payload.share_detail.message
            : "未开启分享"
        ),
        createParamCell("复查等待延迟", `${payload.energy_delay_sec ?? 0} 秒`),
        createParamCell("Token 来源", formatTokenSourceLabel(tok.source)),
        createParamCell("Token 剩余寿命", formatDurationHuman(tok.token_expires_in_sec)),
        createParamCell("设备标识（脱敏）", tok.device_id_masked || "--", "mono")
      );
      if (payload.sign_card_number !== null && payload.sign_card_number !== undefined) {
        const scEl = document.getElementById("stat-sign-card");
        if (scEl) scEl.textContent = `补签卡 ${payload.sign_card_number} 张`;
      }
      if (payload.notify_result && typeof payload.notify_result === "object") {
        const chSummary = Object.entries(payload.notify_result)
          .filter(([k]) => ["bark", "feishu", "dingtalk", "wecom"].includes(k))
          .map(([k, v]) => `${k}:${v?.skipped ? "跳过" : "已发"}`)
          .join(" / ");
        if (chSummary) paramsGrid.append(createParamCell("推送回执", chSummary));
      }
    } else {
      paramsGrid.append(
        createParamCell("业务日期", payload.biz_date),
        createParamCell("今日签到态", payload.already_signed ? "✓ 已完成签到" : "○ 尚未签到"),
        createParamCell("当前 Co客积分", payload.point || "--"),
        createParamCell("当前能量体", payload.growth_value || "--"),
        createParamCell("能量体等级", payload.growth_level || "--"),
        createParamCell("连续签到天数", payload.continue_days !== null && payload.continue_days !== undefined ? `${payload.continue_days} 天` : "--"),
        createParamCell("可用补签卡", payload.sign_card_number !== null && payload.sign_card_number !== undefined ? `${payload.sign_card_number} 张` : "--"),
        createParamCell("Token 来源", formatTokenSourceLabel(tok.source)),
        createParamCell("Token 剩余寿命", formatDurationHuman(tok.token_expires_in_sec)),
        createParamCell("Refresh 剩余寿命", formatDurationHuman(tok.refresh_expires_in_sec)),
        createParamCell("设备标识（脱敏）", tok.device_id_masked || "--", "mono")
      );
      if (payload.sign_card_number !== null && payload.sign_card_number !== undefined) {
        const scEl = document.getElementById("stat-sign-card");
        if (scEl) scEl.textContent = `补签卡 ${payload.sign_card_number} 张`;
      }
    }

    const tasksList = isRun ? payload.tasks_after || payload.tasks_before : payload.tasks;
    if (Array.isArray(tasksList) && tasksList.length > 0) {
      tasksWrap.hidden = false;
      for (const task of tasksList) {
        const { label: procLabel, done } = formatTaskProgressClient(task.name, task.process);
        const chip = document.createElement("div");
        chip.className = `task-chip${done ? " done" : ""}`;
        const left = document.createElement("div");
        const title = document.createElement("strong");
        title.textContent = `${done ? "✓ " : "○ "}${task.name || "未命名任务"}`;
        left.append(title);
        if (task.reward) {
          const rw = document.createElement("div");
          rw.className = "hint";
          rw.textContent = `奖励：${task.reward}`;
          left.append(rw);
        }
        const badge = document.createElement("span");
        badge.className = `pill tnum ${done ? "pill-success" : ""}`.trim();
        badge.textContent = procLabel;
        chip.append(left, badge);
        tasksGrid.append(chip);
      }
    } else {
      tasksWrap.hidden = true;
    }

    if (Array.isArray(payload.steps) && payload.steps.length > 0) {
      stepsWrap.hidden = false;
      renderStepsInto(stepsList, payload.steps);
    } else {
      stepsWrap.hidden = true;
    }
  }

  /* ---------- Public Info & Dashboard Hydration ---------- */

  function applyPublicInfo(info) {
    state.publicInfo = info;
    const modeBadge = document.getElementById("badge-mode");
    if (modeBadge) {
      modeBadge.textContent = info.run_mode === "public" ? "公网托管模式" : "私有自部署模式";
    }

    const quotaBadge = document.getElementById("badge-quota");
    if (quotaBadge) {
      quotaBadge.textContent = `余位 ${info.remaining_slots}/${info.max_accounts}`;
      quotaBadge.className = "meta-dot tnum";
    }

    const secBadge = document.getElementById("badge-secrets");
    if (secBadge) {
      secBadge.textContent = info.secrets_ready ? "密钥就绪" : "密钥未配置";
      secBadge.className = "meta-dot";
    }

    const annBanner = document.getElementById("announcement-banner");
    const annText = document.getElementById("announcement-text");
    if (info.announcement) {
      annText.textContent = info.announcement;
      annBanner.hidden = false;
    } else {
      annBanner.hidden = true;
    }

    document.getElementById("scheduler-paused-banner").hidden = !info.scheduler_paused;

    const allowCustom = Boolean(info.allow_custom_time);
    for (const selId of ["sms-window", "json-window", "set-window"]) {
      const sel = document.getElementById(selId);
      const customOpt = sel ? sel.querySelector('option[value="custom"]') : null;
      if (customOpt) customOpt.hidden = !allowCustom;
    }
    const customCard = document.getElementById("window-option-custom");
    if (customCard) customCard.hidden = !allowCustom;

    if (info.legal) {
      const legalVerTag = document.getElementById("legal-version-tag");
      if (legalVerTag) legalVerTag.textContent = info.legal.version || "";
      document.getElementById("modal-legal-version").textContent = info.legal.version || "";
      renderLegalSections(document.getElementById("modal-legal-sections"), info.legal.sections);
    }
    syncRegisterInviteRequirements();
  }

  function syncWindowRadioCards(windowValue) {
    const sel = document.getElementById("set-window");
    if (sel) sel.value = windowValue;
    document.querySelectorAll('input[name="set_window_radio"]').forEach((radio) => {
      radio.checked = radio.value === windowValue;
    });
    const customWrap = document.getElementById("set-custom-time-wrap");
    const customInput = document.getElementById("set-custom-hhmm");
    const isCustom = windowValue === "custom";
    customWrap.hidden = !isCustom;
    customInput.required = isCustom;
    if (!isCustom) customInput.value = "";
  }

  function renderAccountDashboard(acc) {
    state.account = acc;
    state.clearChannels.clear();
    if (acc.server_now_ts) syncServerClock(acc.server_now_ts);

    document.getElementById("auth-section").hidden = true;
    document.getElementById("dashboard-section").hidden = false;

    document.getElementById("dash-label").textContent = acc.display_label || "--";
    document.getElementById("dash-estimated-time").textContent = acc.estimated_run_time || "--:--";

    const statusPill = document.getElementById("dash-status-pill");
    statusPill.className = "pill";
    const statusMap = {
      active: ["✓ 正常运行中", "pill-success"],
      paused_by_user: ["⏸ 已手动暂停", "pill-warning"],
      lynkco_logged_out: ["○ 领克已登出", "pill-warning"],
      auth_invalid: ["✗ 领克登录态失效", "pill-danger"],
      disabled_by_admin: ["✗ 管理员已禁用", "pill-danger"],
    };
    const [label, cls] = statusMap[acc.status] || [acc.status, ""];
    statusPill.textContent = label;
    if (cls) statusPill.classList.add(cls);

    // 顶部栏与安全页：领克 App 连接态按钮联动
    const isLynkcoConnected = Boolean(acc.lynkco_connected);
    const isLynkcoLoggedOut = acc.status === "lynkco_logged_out";
    const isAdminDisabled = acc.status === "disabled_by_admin";
    const heroLoginBtn = document.getElementById("btn-lynkco-login-hero");
    const heroLogoutBtn = document.getElementById("btn-lynkco-logout-hero");
    const heroCheckBtn = document.getElementById("btn-lynkco-check");
    if (heroLoginBtn) heroLoginBtn.hidden = isLynkcoConnected || isAdminDisabled;
    if (heroLogoutBtn) heroLogoutBtn.hidden = !isLynkcoConnected;
    if (heroCheckBtn) heroCheckBtn.hidden = isLynkcoLoggedOut || isAdminDisabled;

    const secConnPill = document.getElementById("sec-lynkco-conn-pill");
    if (secConnPill) {
      secConnPill.className = "pill";
      if (isLynkcoConnected) {
        secConnPill.textContent = "✓ 领克已连接托管";
        secConnPill.classList.add("pill-success");
      } else if (isLynkcoLoggedOut) {
        secConnPill.textContent = "○ 领克已手动登出";
        secConnPill.classList.add("pill-warning");
      } else if (acc.status === "auth_invalid") {
        secConnPill.textContent = "✗ 领克登录态已失效";
        secConnPill.classList.add("pill-danger");
      } else {
        secConnPill.textContent = label;
      }
    }
    const secLogoutBtn = document.getElementById("btn-sec-lynkco-logout");
    if (secLogoutBtn) secLogoutBtn.disabled = isLynkcoLoggedOut || !isLynkcoConnected;
    const secCheckBtn = document.getElementById("btn-sec-lynkco-check");
    if (secCheckBtn) secCheckBtn.disabled = isLynkcoLoggedOut || isAdminDisabled;
    const secLoginBtn = document.getElementById("btn-sec-lynkco-login");
    if (secLoginBtn) {
      secLoginBtn.disabled = isAdminDisabled;
      secLoginBtn.textContent = isLynkcoConnected ? "重新登录领克 App" : "登录领克 App";
    }

    // 套餐权益胶囊与详情
    const planPill = document.getElementById("dash-plan-pill");
    const planDetailBadge = document.getElementById("plan-detail-badge");
    const planExpiryEl = document.getElementById("plan-detail-expiry");
    const planFill = document.getElementById("plan-progress-fill");
    const planLabel = acc.plan_label || "托管版";
    if (acc.subscription_expires_at) {
      const rem = acc.subscription_remaining_days ?? 0;
      const expShort = String(acc.subscription_expires_at).slice(0, 10);
      planPill.textContent = acc.subscription_expired
        ? `${planLabel} · 已到期`
        : `${planLabel} · 剩 ${rem} 天`;
      planPill.className = `pill ${acc.subscription_expired ? "pill-danger" : rem <= 7 ? "pill-warning" : "pill-brand"}`;
      planDetailBadge.textContent = planPill.textContent;
      planExpiryEl.textContent = `有效期至：${expShort}（剩余 ${rem} 天）`;
      const baseDays = acc.plan_type === "annual" ? 365 : 31;
      const pct = acc.subscription_expired ? 0 : Math.min(100, Math.max(4, (rem / baseDays) * 100));
      planFill.style.inlineSize = `${pct.toFixed(1)}%`;
    } else {
      planPill.textContent = `${planLabel} · 永久有效`;
      planPill.className = "pill pill-brand";
      planDetailBadge.textContent = `${planLabel} · 永久有效`;
      planExpiryEl.textContent = "到期时间：永久有效（不限期）";
      planFill.style.inlineSize = "100%";
    }

    document.getElementById("dash-auth-invalid-alert").hidden = acc.status !== "auth_invalid";
    if (acc.auth_invalid_reason) {
      document.getElementById("dash-auth-invalid-reason").textContent = acc.auth_invalid_reason;
    }
    const loggedOutAlert = document.getElementById("dash-lynkco-logged-out-alert");
    if (loggedOutAlert) loggedOutAlert.hidden = acc.status !== "lynkco_logged_out";
    document.getElementById("dash-sub-expired-alert").hidden = !(
      acc.subscription_expired && state.publicInfo?.run_mode === "public"
    );
    document.getElementById("dash-legal-banner").hidden = !acc.legal_reconsent_required;

    // Bento KPI Cards
    document.getElementById("stat-last-success").textContent = `最近成功：${acc.last_success_date || "尚未完成"}`;
    document.getElementById("stat-point").textContent = acc.last_point || "--";
    const lv = acc.last_growth_level || "--";
    const gv = acc.last_growth_value || "--";
    document.getElementById("stat-growth").textContent = gv;
    const energyLvEl = document.getElementById("stat-energy-level");
    if (energyLvEl) energyLvEl.textContent = lv;
    document.getElementById("stat-continue").textContent =
      acc.last_continue_days !== null && acc.last_continue_days !== undefined
        ? `${acc.last_continue_days} 天`
        : "--";
    document.getElementById("stat-last-run-status").textContent = `最近结果：${formatRunStatusLabel(acc.last_run_status)}`;
    const tokenHealthText =
      acc.status === "lynkco_logged_out"
        ? "已手动登出领克"
        : acc.status === "auth_invalid"
        ? "已失效 · 待重登"
        : formatDurationHuman(acc.token_expires_in_sec);
    document.getElementById("stat-token-health").textContent = `领克凭据：${tokenHealthText}`;

    // 安全页健康指标
    document.getElementById("sec-token-ttl").textContent =
      acc.status === "lynkco_logged_out" ? "已清空（未登录）" : formatDurationHuman(acc.token_expires_in_sec);
    document.getElementById("sec-refresh-ttl").textContent =
      acc.status === "lynkco_logged_out" ? "已清空（未登录）" : formatDurationHuman(acc.refresh_expires_in_sec);
    document.getElementById("sec-login-type").textContent = acc.login_type === "mobile" ? "手机号短信托管" : "迁移 JSON 托管";
    document.getElementById("sec-legal-ver").textContent = acc.legal_accepted_version || "--";

    // 水合实时跳秒冷却状态
    if (acc.cooldowns) {
      const cds = acc.cooldowns;
      if (cds.server_now_ts) syncServerClock(cds.server_now_ts);
      setActionCooldown("status_check", cds.status_check_retry_after, cds.manual_cooldown_sec);
      setActionCooldown("run_now", cds.run_now_retry_after, cds.manual_cooldown_sec);
      setActionCooldown("test_notify", cds.test_notify_retry_after, cds.manual_cooldown_sec);
      setActionCooldown("coupon_check", cds.coupon_check_retry_after, cds.manual_cooldown_sec);
      setActionCooldown("coupon_claim", cds.coupon_claim_retry_after, cds.manual_cooldown_sec);
      setActionCooldown("vehicle_check", cds.vehicle_check_retry_after, cds.manual_cooldown_sec);
      const remDaily = Math.max(0, (cds.manual_daily_limit ?? 5) - (cds.manual_daily_used ?? 0));
      document.getElementById("manual-quota-pill").textContent =
        `今日手动余量 ${remDaily} / ${cds.manual_daily_limit ?? 5}`;
    }

    const pauseBtn = document.getElementById("btn-toggle-pause");
    pauseBtn.textContent = acc.status === "paused_by_user" ? "恢复定时" : "暂停定时";
    pauseBtn.disabled =
      acc.status === "auth_invalid" ||
      acc.status === "lynkco_logged_out" ||
      acc.status === "disabled_by_admin";

    // 同步调度设置
    const winVal = acc.schedule_window || "early_morning";
    syncWindowRadioCards(winVal);
    if (winVal === "custom") {
      document.getElementById("set-custom-hhmm").value = acc.estimated_run_time || "";
    }
    document.getElementById("set-do-share").checked = Boolean(acc.do_share);
    document.getElementById("set-energy-delay").value = String(acc.energy_delay_sec ?? 5);
    const autoCouponBox = document.getElementById("set-auto-coupon");
    if (autoCouponBox) autoCouponBox.checked = Boolean(acc.auto_claim_aftersale_coupon);
    const couponIntervalSel = document.getElementById("set-coupon-interval");
    if (couponIntervalSel) couponIntervalSel.value = String(acc.aftersale_coupon_interval_hours ?? 24);

    const couponPill = document.getElementById("coupon-auto-pill");
    if (couponPill) {
      couponPill.className = "pill";
      if (acc.auto_claim_aftersale_coupon) {
        const hrs = Number(acc.aftersale_coupon_interval_hours ?? 24);
        couponPill.textContent = hrs >= 24 && hrs % 24 === 0 ? `每 ${hrs / 24} 天自动巡检` : `每 ${hrs} 小时自动巡检`;
        couponPill.classList.add("pill-success");
      } else {
        couponPill.textContent = "未开启自动领取";
      }
    }
    const couponTotalEl = document.getElementById("coupon-total-claimed");
    if (couponTotalEl) couponTotalEl.textContent = `累计已领 ${acc.aftersale_coupon_total_claimed ?? 0} 张`;
    const couponSummaryEl = document.getElementById("coupon-last-summary");
    if (couponSummaryEl) {
      if (acc.last_coupon_check_at) {
        const tsShort = formatIsoShort(acc.last_coupon_check_at);
        couponSummaryEl.textContent = `最近巡检 ${tsShort} · ${acc.last_coupon_check_summary || formatRunStatusLabel(acc.last_coupon_check_status)}`;
      } else {
        couponSummaryEl.textContent = "仅巡检「领券中心 · 售后服务」固定入口的免费券，严禁消耗 Co客积分或触碰付费券；可在「调度、推送与外观」开启定期巡检。";
      }
    }
    const autoVehicleBox = document.getElementById("set-auto-vehicle");
    if (autoVehicleBox) autoVehicleBox.checked = Boolean(acc.auto_refresh_vehicle);
    const vehIvVal = String(acc.vehicle_refresh_interval_hours ?? 6);
    const vehRadio = document.querySelector(`input[name="vehicle_refresh_interval_hours"][value="${vehIvVal}"]`);
    if (vehRadio) vehRadio.checked = true;
    const vehAutoPill = document.getElementById("vehicle-auto-pill");
    if (vehAutoPill) {
      vehAutoPill.className = "pill";
      if (acc.auto_refresh_vehicle) {
        vehAutoPill.textContent = `每 ${acc.vehicle_refresh_interval_hours ?? 6} 小时自动刷新`;
        vehAutoPill.classList.add("pill-success");
      } else {
        vehAutoPill.textContent = "定时关闭";
      }
    }
    renderVehicleCard(acc.vehicle_snapshot || null, Boolean(acc.gric_configured));

    const ch = acc.notify_channels || {};
    const channelLabels = [
      ["bark", "Bark"],
      ["feishu", "飞书"],
      ["dingtalk", "钉钉"],
      ["wecom", "企业微信"],
    ];
    const configuredNames = [];
    for (const [key, cn] of channelLabels) {
      const ok = Boolean(ch[key]);
      if (ok) configuredNames.push(cn);
      const el = document.getElementById(`badge-ch-${key}`);
      if (el) el.textContent = ok ? "已配置（加密）" : "未配置";
    }
    document.getElementById("notify-summary-pills").textContent = configuredNames.length
      ? `已配置：${configuredNames.join(" / ")}`
      : "未配置任何推送";

    for (const id of ["set-bark-key", "set-bark-icon", "set-feishu", "set-dingtalk", "set-wecom"]) {
      document.getElementById(id).value = "";
    }
    document.getElementById("set-bark-group").value = acc.bark_group || "example";
    document.getElementById("set-bark-method").value = acc.bark_method || "get";
    document.getElementById("set-bark-ttl").value = String(acc.bark_ttl ?? 600);

    ensureTickerRunning();
    renderLiveTimers();

    if (acc.legal_reconsent_required) {
      openLegalDialog({ requiredForAccount: true });
    } else {
      loadLogs();
    }
  }

  /* ---------- Logs Table & Historical Detail Modal ---------- */

  function openLogDetailDialog(logItem) {
    const dialog = document.getElementById("log-detail-dialog");
    const title = document.getElementById("log-detail-title");
    const meta = document.getElementById("log-detail-meta");
    const stepsBox = document.getElementById("log-detail-steps");
    title.textContent = `${logItem.biz_date} · ${formatTriggerSourceLabel(logItem.trigger_source)}执行日志详情`;
    meta.replaceChildren();
    const d = logItem.detail || {};
    meta.append(
      createParamCell("业务日期", logItem.biz_date),
      createParamCell("触发来源", formatTriggerSourceLabel(logItem.trigger_source)),
      createParamCell("执行状态", formatRunStatusLabel(logItem.status)),
      createParamCell("Co客积分变化", `${logItem.point_before || "?"} → ${logItem.point_after || "?"}`),
      createParamCell("执行耗时", d.duration_ms !== undefined ? `${d.duration_ms} ms` : "--"),
      createParamCell("Token 来源", formatTokenSourceLabel(d.token_status?.source))
    );
    if (Array.isArray(d.steps) && d.steps.length > 0) {
      renderStepsInto(stepsBox, d.steps);
    } else {
      stepsBox.replaceChildren();
      const note = document.createElement("div");
      note.className = "step-summary";
      note.textContent = logItem.summary || "该历史记录未包含分步明细。";
      stepsBox.append(note);
    }
    if (!dialog.open) dialog.showModal();
  }

  function renderLogsTable() {
    const tbody = document.getElementById("logs-tbody");
    tbody.replaceChildren();
    const filtered = state.allLogs.filter((item) => {
      if (state.logFilter === "all") return true;
      if (state.logFilter === "success") {
        return (
          item.status === "success" ||
          item.status === "already_done" ||
          item.status === "coupon_claimed" ||
          item.status === "coupon_no_new"
        );
      }
      if (state.logFilter === "failed") {
        return (
          item.status === "failed" ||
          item.status === "partial_failed" ||
          item.status === "auth_invalid" ||
          item.status === "coupon_partial" ||
          item.status === "coupon_risk_stopped"
        );
      }
      if (state.logFilter === "manual") {
        return item.trigger_source === "manual" || item.trigger_source === "coupon_manual";
      }
      if (state.logFilter === "scheduled") {
        return (
          item.trigger_source === "scheduled" ||
          item.trigger_source === "retry" ||
          item.trigger_source === "coupon_scheduled"
        );
      }
      return true;
    });

    if (filtered.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 9;
      td.className = "muted";
      td.textContent = "当前筛选条件下暂无运行日志";
      tr.append(td);
      tbody.append(tr);
      return;
    }

    for (const item of filtered) {
      const tr = document.createElement("tr");
      const th = document.createElement("th");
      th.scope = "row";
      th.textContent = item.biz_date || "--";
      tr.append(th);

      const isCouponRow = String(item.status || "").startsWith("coupon_") || String(item.trigger_source || "").startsWith("coupon_");
      const cells = [
        ["来源", formatTriggerSourceLabel(item.trigger_source)],
        ["结果", formatRunStatusLabel(item.status)],
        ["签到/分享", isCouponRow ? "-- / --" : `${item.sign_ok ? "签✓" : "签✗"} / ${item.share_ok ? "享✓" : "享-"}`],
        ["Co客积分变化", `${item.point_before || "?"} → ${item.point_after || "?"}`],
        ["连签", item.continue_days !== null && item.continue_days !== undefined ? `${item.continue_days} 天` : "--"],
        ["摘要", item.summary || ""],
        ["执行时间", (item.created_at || "--").replace("T", " ").slice(0, 19)],
      ];
      for (const [label, val] of cells) {
        const td = document.createElement("td");
        td.dataset.label = label;
        td.textContent = val;
        tr.append(td);
      }

      const tdDetail = document.createElement("td");
      tdDetail.dataset.label = "详情";
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn-sm btn-ghost";
      btn.textContent = item.detail ? "查看步骤" : "摘要";
      btn.addEventListener("click", () => openLogDetailDialog(item));
      tdDetail.append(btn);
      tr.append(tdDetail);

      tbody.append(tr);
    }
  }

  async function loadLogs() {
    try {
      const res = await apiFetch("/api/account/logs?limit=30");
      state.allLogs = res.logs || [];
      renderLogsTable();
    } catch (err) {
      if (err.status !== 403) showToast(err.message, "warning");
    }
  }

  /* ---------- Invite Pre-check ---------- */

  async function runInvitePrecheck(codeRaw) {
    const input = document.getElementById("reg-invite-code");
    const statusEl = document.getElementById("reg-invite-status");
    const code = (codeRaw !== undefined ? codeRaw : input.value).trim();
    if (!code) {
      statusEl.className = "invite-status-pill err";
      statusEl.textContent = "✗ 请输入 20 位加密邀请码（个人或家庭成员请向管理员获取）。";
      return false;
    }
    input.value = formatInviteInputVisual(code);
    statusEl.className = "invite-status-pill subtle";
    statusEl.textContent = "正在执行 Ed25519 公钥与时间戳验签…";
    try {
      const res = await apiFetch("/api/auth/invite/check", {
        method: "POST",
        body: JSON.stringify({ code: input.value.trim() }),
      });
      if (res.valid) {
        const daysLabel = res.duration_days > 0 ? `${res.duration_days} 天` : "永久有效";
        const issuedLabel = res.issued_at ? ` · 签发于 ${formatIsoShort(res.issued_at)}` : "";
        const cryptoBadge = res.is_encrypted && res.crypto_verified ? " · Ed25519 验签通过" : "";
        statusEl.className = "invite-status-pill ok";
        statusEl.textContent = `✓ 注册码有效：${res.plan_label || "标准版"}（${daysLabel}，余 ${res.remaining} 次${issuedLabel}${cryptoBadge}）`;
        return true;
      }
      statusEl.className = "invite-status-pill err";
      statusEl.textContent = `✗ ${res.reason || "注册码无效、已过期或次数耗尽"}`;
      return false;
    } catch (err) {
      statusEl.className = "invite-status-pill err";
      statusEl.textContent = `✗ ${err.message}`;
      return false;
    }
  }

  /* ---------- Geetest + SMS Send Flow ---------- */

  async function triggerGeetestAndSendSms() {
    const form = document.getElementById("sms-init-form");
    const mobile = document.getElementById("sms-mobile").value.trim();
    const mode = state.authView === "recovery" ? "reset_password" : "register";
    const inviteInput = document.getElementById("reg-invite-code");
    const inviteCode = mode === "register" ? inviteInput.value.trim() : "";
    const legalAccepted = document.getElementById("sms-legal-accept").checked;
    const legalVersion = state.publicInfo?.legal?.version || "";
    const statusBox = document.getElementById("geetest-status-box");
    const captchaBox = document.getElementById("captcha-box");
    const reloadBtn = document.getElementById("btn-geetest-reload");
    const submitBtn = document.getElementById("btn-geetest-sms");

    if (mode === "register" && state.publicInfo?.require_invite_code && !inviteCode) {
      inviteInput.focus();
      showToast("新成员注册需先填写 20 位加密邀请码，请向管理员获取", "warning");
      return;
    }
    if (!form.reportValidity()) return;
    if (!legalAccepted) {
      showToast("请先勾选同意全部合规条款与单设备互斥提示", "warning");
      return;
    }

    submitBtn.disabled = true;
    reloadBtn.hidden = true;
    if (captchaBox) captchaBox.replaceChildren();
    statusBox.textContent = "正在请求极验安全配置…";

    try {
      const initRes = await apiFetch("/api/auth/geetest/init", {
        method: "POST",
        body: JSON.stringify({
          mobile,
          mode,
          invite_code: inviteCode,
          legal_accepted: true,
          legal_version: legalVersion,
        }),
      });
      state.geetestSessionId = initRes.geetest_session_id;
      state.geetestActiveMobile = mobile;

      statusBox.textContent = "正在加载极验 v4 滑块组件…";
      await loadGeetestScript(initRes.apiServer);

      const useLegacyV4 = typeof window.initGeetest !== "function" && typeof window.initGeetest4 === "function";
      const initGeetestFn = getGeetestInitFn();
      if (!initGeetestFn) throw new Error("极验验证组件尚未就绪，请重试");

      const apiServerHost = new URL(initRes.apiServer).hostname;
      const gtConfig = {
        captchaId: initRes.captchaId,
        apiServers: [apiServerHost],
        protocol: "https://",
      };
      if (useLegacyV4) {
        gtConfig.product = "bind";
        gtConfig.language = "zho";
      }

      if (captchaBox) captchaBox.replaceChildren();
      statusBox.textContent = "请在弹出的滑块组件中完成拼图验证…";
      initGeetestFn(gtConfig, (captchaObj) => {
        state.geetestObj = captchaObj;
        let verificationSubmitted = false;
        captchaObj.onSuccess(async () => {
          const val = captchaObj.getValidate();
          if (!val) {
            statusBox.textContent = "未获取到滑块校验参数，请重试";
            submitBtn.disabled = false;
            reloadBtn.hidden = false;
            return;
          }
          verificationSubmitted = true;
          statusBox.textContent = "滑块校验完成，正在发送短信验证码…";
          try {
            const smsRes = await apiFetch("/api/auth/sms/send", {
              method: "POST",
              body: JSON.stringify({
                geetest_session_id: state.geetestSessionId,
                mobile: state.geetestActiveMobile,
                lot_number: val.lot_number,
                captcha_output: val.captcha_output,
                pass_token: val.pass_token,
                gen_time: val.gen_time,
                scene: initRes.scene || "mobileLoginSendsms",
              }),
            });
            statusBox.textContent = `短信已发送至 ${smsRes.mobile_masked}，请填写验证码与站内密码。`;
            document.getElementById("sms-complete-form").hidden = false;
            document.getElementById("sms-code").focus();
            state.smsCooldownDeadline = Date.now() + 60 * 1000;
            ensureTickerRunning();
            renderLiveTimers();
            startSmsOtpListener();
            showToast("短信验证码已发送", "success");
          } catch (err) {
            statusBox.textContent = err.message;
            submitBtn.disabled = false;
            reloadBtn.hidden = false;
            showToast(err.message, "danger");
          }
        });
        captchaObj.onError((geErr) => {
          const msg = geErr?.msg || "极验滑块加载或校验出错，请重新加载滑块";
          statusBox.textContent = msg;
          submitBtn.disabled = false;
          reloadBtn.hidden = false;
          showToast(msg, "danger");
        });
        captchaObj.onClose(() => {
          if (!verificationSubmitted) {
            statusBox.textContent = "滑块验证已关闭，请点击下方按钮重试";
            submitBtn.disabled = false;
            reloadBtn.hidden = false;
          }
        });
        if (typeof captchaObj.appendTo === "function" && typeof captchaObj.showBox === "function") {
          captchaObj.appendTo("#captcha-box");
          captchaObj.showBox();
        } else if (typeof captchaObj.showCaptcha === "function") {
          captchaObj.onReady(() => captchaObj.showCaptcha());
        }
      });
    } catch (err) {
      statusBox.textContent = err.message;
      submitBtn.disabled = false;
      reloadBtn.hidden = false;
      showToast(err.message, "danger");
    }
  }

  /* ---------- Authenticated Lynk & Co Login Modal (Non-Top-Layer for Geetest v4) ---------- */

  function setLynkcoAuthMethod(method) {
    state.lynkcoAuthMethod = method === "json" ? "json" : "sms";
    const tabSms = document.getElementById("tab-lynkco-sms");
    const tabJson = document.getElementById("tab-lynkco-json");
    const panelSms = document.getElementById("panel-lynkco-sms");
    const panelJson = document.getElementById("panel-lynkco-json");
    const isSms = state.lynkcoAuthMethod === "sms";
    tabSms.setAttribute("aria-selected", isSms ? "true" : "false");
    tabJson.setAttribute("aria-selected", isSms ? "false" : "true");
    panelSms.hidden = !isSms;
    panelJson.hidden = isSms;
  }

  function resetLynkcoAuthModalFields() {
    const codeInput = document.getElementById("lynkco-sms-code");
    const jsonInput = document.getElementById("lynkco-rebind-json-input");
    const completeForm = document.getElementById("lynkco-sms-complete-form");
    const captchaBox = document.getElementById("lynkco-captcha-box");
    const reloadBtn = document.getElementById("btn-lynkco-geetest-reload");
    const statusBox = document.getElementById("lynkco-geetest-status");
    const submitBtn = document.getElementById("btn-lynkco-geetest-sms");
    if (codeInput) codeInput.value = "";
    if (jsonInput) jsonInput.value = "";
    if (completeForm) completeForm.hidden = true;
    if (captchaBox) captchaBox.replaceChildren();
    if (reloadBtn) reloadBtn.hidden = true;
    if (statusBox) statusBox.textContent = "点击下方按钮加载极验 v4 滑块并发送领克登录短信验证码。";
    if (submitBtn && state.lynkcoSmsCooldownDeadline <= Date.now()) {
      submitBtn.disabled = false;
      submitBtn.textContent = "1. 完成滑块验证并发送短信";
    }
    state.lynkcoGeetestSessionId = "";
    state.lynkcoGeetestActiveMobile = "";
    state.lynkcoGeetestObj = null;
  }

  function openLynkcoAuthModal({
    fromLogin = false,
    title = "登录领克 App",
    reason = "检测到领克账号当前未登录或已被官方 App 顶下线，请重新登录领克 App 以恢复自动签到。",
    level = "warning",
    prefillMobile = "",
  } = {}) {
    const overlay = document.getElementById("lynkco-auth-overlay");
    const dialog = document.getElementById("lynkco-auth-dialog");
    const titleEl = document.getElementById("lynkco-auth-title");
    const reasonEl = document.getElementById("lynkco-auth-reason");
    const skipBtn = document.getElementById("btn-lynkco-auth-skip");
    const mobileInput = document.getElementById("lynkco-sms-mobile");
    if (!overlay || !dialog) return;

    state.lynkcoAuthOpen = true;
    state.lynkcoAuthFromLogin = Boolean(fromLogin);
    resetLynkcoAuthModalFields();
    setLynkcoAuthMethod("sms");

    if (titleEl) titleEl.textContent = title;
    if (reasonEl) {
      reasonEl.className = "alert";
      if (level === "danger") reasonEl.classList.add("alert-danger");
      else if (level === "success") reasonEl.classList.add("alert-success");
      else reasonEl.classList.add("alert-warning");
      reasonEl.textContent = reason;
    }
    if (skipBtn) {
      skipBtn.textContent = fromLogin ? "暂不登录领克，先进入控制台" : "取消";
    }
    if (mobileInput && prefillMobile && /^1[3-9]\d{9}$/.test(prefillMobile)) {
      mobileInput.value = prefillMobile;
    }

    overlay.hidden = false;
    if (!dialog.open) dialog.show();
    if (mobileInput) mobileInput.focus();
  }

  async function closeLynkcoAuthModal({ enterDashboard = false } = {}) {
    const overlay = document.getElementById("lynkco-auth-overlay");
    const dialog = document.getElementById("lynkco-auth-dialog");
    const wasFromLogin = state.lynkcoAuthFromLogin;
    state.lynkcoAuthOpen = false;
    state.lynkcoAuthFromLogin = false;
    resetLynkcoAuthModalFields();
    if (dialog && dialog.open) dialog.close();
    if (overlay) overlay.hidden = true;
    if (enterDashboard || wasFromLogin) {
      await refreshSessionAndPublic();
    }
  }

  async function triggerLynkcoGeetestAndSendSms() {
    const form = document.getElementById("lynkco-sms-init-form");
    const mobile = document.getElementById("lynkco-sms-mobile").value.trim();
    const statusBox = document.getElementById("lynkco-geetest-status");
    const captchaBox = document.getElementById("lynkco-captcha-box");
    const reloadBtn = document.getElementById("btn-lynkco-geetest-reload");
    const submitBtn = document.getElementById("btn-lynkco-geetest-sms");

    if (!form.reportValidity()) return;

    submitBtn.disabled = true;
    reloadBtn.hidden = true;
    if (captchaBox) captchaBox.replaceChildren();
    statusBox.textContent = "正在请求极验安全配置…";

    try {
      const initRes = await apiFetch("/api/account/lynkco/geetest/init", {
        method: "POST",
        body: JSON.stringify({ mobile }),
      });
      state.lynkcoGeetestSessionId = initRes.geetest_session_id;
      state.lynkcoGeetestActiveMobile = mobile;

      statusBox.textContent = "正在加载极验 v4 滑块组件…";
      await loadGeetestScript(initRes.apiServer);

      const useLegacyV4 = typeof window.initGeetest !== "function" && typeof window.initGeetest4 === "function";
      const initGeetestFn = getGeetestInitFn();
      if (!initGeetestFn) throw new Error("极验验证组件尚未就绪，请重试");

      const apiServerHost = new URL(initRes.apiServer).hostname;
      const gtConfig = {
        captchaId: initRes.captchaId,
        apiServers: [apiServerHost],
        protocol: "https://",
      };
      if (useLegacyV4) {
        gtConfig.product = "bind";
        gtConfig.language = "zho";
      }

      if (captchaBox) captchaBox.replaceChildren();
      statusBox.textContent = "请在弹出的滑块组件中完成拼图验证…";
      initGeetestFn(gtConfig, (captchaObj) => {
        state.lynkcoGeetestObj = captchaObj;
        let verificationSubmitted = false;
        captchaObj.onSuccess(async () => {
          const val = captchaObj.getValidate();
          if (!val) {
            statusBox.textContent = "未获取到滑块校验参数，请重试";
            submitBtn.disabled = false;
            reloadBtn.hidden = false;
            return;
          }
          verificationSubmitted = true;
          statusBox.textContent = "滑块校验完成，正在发送短信验证码…";
          try {
            const smsRes = await apiFetch("/api/account/lynkco/sms/send", {
              method: "POST",
              body: JSON.stringify({
                geetest_session_id: state.lynkcoGeetestSessionId,
                mobile: state.lynkcoGeetestActiveMobile,
                lot_number: val.lot_number,
                captcha_output: val.captcha_output,
                pass_token: val.pass_token,
                gen_time: val.gen_time,
                scene: initRes.scene || "mobileLoginSendsms",
              }),
            });
            statusBox.textContent = `短信已发送至 ${smsRes.mobile_masked}，请填写验证码完成领克 App 登录。`;
            document.getElementById("lynkco-sms-complete-form").hidden = false;
            document.getElementById("lynkco-sms-code").focus();
            state.lynkcoSmsCooldownDeadline = Date.now() + 60 * 1000;
            ensureTickerRunning();
            renderLiveTimers();
            showToast("领克登录短信验证码已发送", "success");
          } catch (err) {
            statusBox.textContent = err.message;
            submitBtn.disabled = false;
            reloadBtn.hidden = false;
            showToast(err.message, "danger");
          }
        });
        captchaObj.onError((geErr) => {
          const msg = geErr?.msg || "极验滑块加载或校验出错，请重新加载滑块";
          statusBox.textContent = msg;
          submitBtn.disabled = false;
          reloadBtn.hidden = false;
          showToast(msg, "danger");
        });
        captchaObj.onClose(() => {
          if (!verificationSubmitted) {
            statusBox.textContent = "滑块验证已关闭，请点击下方按钮重试";
            submitBtn.disabled = false;
            reloadBtn.hidden = false;
          }
        });
        if (typeof captchaObj.appendTo === "function" && typeof captchaObj.showBox === "function") {
          captchaObj.appendTo("#lynkco-captcha-box");
          captchaObj.showBox();
        } else if (typeof captchaObj.showCaptcha === "function") {
          captchaObj.onReady(() => captchaObj.showCaptcha());
        }
      });
    } catch (err) {
      statusBox.textContent = err.message;
      submitBtn.disabled = false;
      reloadBtn.hidden = false;
      showToast(err.message, "danger");
    }
  }

  async function runManualLynkcoSessionCheck(triggerBtn) {
    if (triggerBtn) {
      triggerBtn.disabled = true;
    }
    showToast("正在只读校验领克 App 登录态…", "info");
    try {
      const res = await apiFetch("/api/account/lynkco/check", { method: "POST" });
      if (res.account) renderAccountDashboard(res.account);
      const chk = res.lynkco_check || {};
      if (chk.need_lynkco_login) {
        showToast(chk.message || "检测到领克账号已离线，请重新登录领克 App", "warning");
        openLynkcoAuthModal({
          fromLogin: false,
          title: chk.state === "auth_invalid" ? "领克账号已被顶下线 · 请重新登录" : "登录领克 App",
          reason: chk.message || "检测到领克账号已登出或失效，请重新登录以恢复自动签到。",
          level: chk.state === "auth_invalid" ? "danger" : "warning",
        });
      } else if (chk.state === "valid") {
        showToast(chk.message || "领克 App 登录态在线正常", "success");
      } else {
        showToast(chk.message || "领克登录态检测暂未完成", "warning");
      }
    } catch (err) {
      showToast(err.message, "danger");
    } finally {
      if (triggerBtn) triggerBtn.disabled = false;
    }
  }

  /* ---------- Session Lifecycle & Sensitive Field Cleanup ---------- */

  function clearConfirmDialogSensitiveFields() {
    const pwInput = document.getElementById("confirm-password");
    const exportOut = document.getElementById("export-json-output");
    const exportWrap = document.getElementById("export-result-wrap");
    const errBox = document.getElementById("confirm-dialog-error");
    if (pwInput) pwInput.value = "";
    if (exportOut) exportOut.value = "";
    if (exportWrap) exportWrap.hidden = true;
    if (errBox) errBox.hidden = true;
  }

  function resetSensitiveDomState({ resetAuthForms = true } = {}) {
    stopSmsOtpListener();
    const sensitiveIds = [
      "sms-code",
      "sms-password",
      "json-password",
      "json-raw",
      "login-password",
      "pw-old",
      "pw-new",
      "rebind-json-input",
      "lynkco-sms-mobile",
      "lynkco-sms-code",
      "lynkco-rebind-json-input",
      "confirm-password",
      "export-json-output",
      "set-bark-key",
      "set-bark-icon",
      "set-feishu",
      "set-dingtalk",
      "set-wecom",
    ];
    for (const id of sensitiveIds) {
      const el = document.getElementById(id);
      if (el) el.value = "";
    }
    clearConfirmDialogSensitiveFields();
    if (resetAuthForms) {
      document.getElementById("sms-complete-form").hidden = true;
      document.getElementById("captcha-box").replaceChildren();
      document.getElementById("btn-geetest-reload").hidden = true;
      document.getElementById("geetest-status-box").textContent =
        "点击下方按钮后将按需加载极验 v4 滑块验证码并触发短信发送。";
      state.geetestSessionId = "";
      state.geetestActiveMobile = "";
      state.geetestObj = null;
    }
  }

  function openConfirmDialog(mode) {
    state.confirmMode = mode;
    const dialog = document.getElementById("confirm-dialog");
    const title = document.getElementById("confirm-dialog-title");
    const desc = document.getElementById("confirm-dialog-desc");
    const submitBtn = document.getElementById("btn-confirm-submit");

    clearConfirmDialogSensitiveFields();
    submitBtn.hidden = false;

    if (mode === "destroy") {
      title.textContent = "一键物理彻底销毁账号";
      desc.textContent =
        "此操作不可逆！将在单一数据库事务中覆写密文、物理删除您的所有凭据、配置与运行日志，并立即释放 1 个名额。";
      submitBtn.textContent = "确认彻底销毁";
      submitBtn.className = "btn-danger";
    } else {
      title.textContent = "导出自有迁移 JSON";
      desc.textContent = "仅导出您自己的 refreshToken、deviceId 与通知配置，绝不含服务端应用签名密钥。";
      submitBtn.textContent = "验证密码并导出";
      submitBtn.className = "btn-primary";
    }
    if (!dialog.open) dialog.showModal();
  }

  async function refreshSessionAndPublic() {
    const info = await apiFetch("/api/public/info");
    applyPublicInfo(info);
    try {
      const me = await apiFetch("/api/account/me");
      renderAccountDashboard(me);
    } catch (err) {
      if (err.status === 401) {
        state.account = null;
        document.getElementById("dashboard-section").hidden = true;
        document.getElementById("auth-section").hidden = false;
        applyInitialAuthParams();
      } else {
        showToast(err.message, "danger");
      }
    }
  }

  let initialUrlHandled = false;
  function applyInitialAuthParams() {
    if (initialUrlHandled) return;
    initialUrlHandled = true;
    const params = new URLSearchParams(window.location.search);
    const view = (params.get("view") || "").toLowerCase();
    const code = (params.get("code") || "").trim();
    if (code) {
      const inp = document.getElementById("reg-invite-code");
      if (inp) inp.value = formatInviteInputVisual(code);
      setAuthView("register", { animate: false });
      runInvitePrecheck(code);
    } else if (view === "register" || window.location.hash === "#register") {
      setAuthView("register", { animate: false });
    } else if (view === "recovery" || window.location.hash === "#recovery") {
      setAuthView("recovery", { animate: false });
    } else {
      setAuthView("login", { animate: false });
    }
  }

  /* ---------- Theme Settings Sync ---------- */

  function syncThemeButtons() {
    const pref = window.LkyTheme ? window.LkyTheme.getPreference() : "system";
    document.querySelectorAll(".theme-opt-btn").forEach((btn) => {
      btn.setAttribute("aria-pressed", btn.dataset.themePref === pref ? "true" : "false");
    });
  }

  /* ---------- Event Wiring ---------- */

  function bindEvents() {
    bindPasswordToggles();
    bindCustomTimeSelect("sms-window", "sms-custom-time-wrap", "sms-custom-hhmm");
    bindCustomTimeSelect("json-window", "json-custom-time-wrap", "json-custom-hhmm");
    bindCustomTimeSelect("set-window", "set-custom-time-wrap", "set-custom-hhmm");

    // Theme controls inside Settings
    syncThemeButtons();
    window.addEventListener("lky:theme-change", syncThemeButtons);
    document.querySelectorAll(".theme-opt-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (window.LkyTheme) window.LkyTheme.setPreference(btn.dataset.themePref);
      });
    });

    // Dialog animated cancel hooks
    wireDialogAnimatedCancel(document.getElementById("legal-dialog"));
    wireDialogAnimatedCancel(document.getElementById("confirm-dialog"));
    wireDialogAnimatedCancel(document.getElementById("log-detail-dialog"));
    wireDialogAnimatedCancel(document.getElementById("lynkco-logout-dialog"));
    document.getElementById("btn-log-detail-close").addEventListener("click", () => {
      closeDialogSmooth(document.getElementById("log-detail-dialog"));
    });

    // Lynk & Co App Login Modal bindings
    document.getElementById("tab-lynkco-sms").addEventListener("click", () => setLynkcoAuthMethod("sms"));
    document.getElementById("tab-lynkco-json").addEventListener("click", () => setLynkcoAuthMethod("json"));
    document.getElementById("btn-lynkco-auth-close").addEventListener("click", () => {
      closeLynkcoAuthModal();
    });
    document.getElementById("btn-lynkco-auth-skip").addEventListener("click", () => {
      closeLynkcoAuthModal();
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && state.lynkcoAuthOpen) {
        const gtBox = document.querySelector(".geetest_box_wrap, .geetest_panel");
        const gtVisible = Boolean(gtBox && gtBox.offsetParent !== null);
        if (!gtVisible) {
          closeLynkcoAuthModal();
        }
      }
    });
    document.getElementById("lynkco-sms-init-form").addEventListener("submit", (e) => {
      e.preventDefault();
      triggerLynkcoGeetestAndSendSms();
    });
    document.getElementById("btn-lynkco-geetest-reload").addEventListener("click", () => {
      triggerLynkcoGeetestAndSendSms();
    });
    document.getElementById("lynkco-sms-complete-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const form = e.currentTarget;
      if (!form.reportValidity()) return;
      const btn = document.getElementById("btn-lynkco-sms-complete");
      btn.disabled = true;
      try {
        const res = await apiFetch("/api/account/lynkco/sms/complete", {
          method: "POST",
          body: JSON.stringify({
            geetest_session_id: state.lynkcoGeetestSessionId,
            mobile: state.lynkcoGeetestActiveMobile || document.getElementById("lynkco-sms-mobile").value.trim(),
            verification_code: document.getElementById("lynkco-sms-code").value.trim(),
          }),
        });
        const fromLogin = state.lynkcoAuthFromLogin;
        await closeLynkcoAuthModal({ enterDashboard: fromLogin });
        if (!fromLogin && res.account) {
          renderAccountDashboard(res.account);
        }
        showToast("领克 App 登录成功，云端自动签到已恢复", "success");
      } catch (err) {
        showToast(err.message, "danger");
      } finally {
        btn.disabled = false;
      }
    });
    document.getElementById("lynkco-rebind-json-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const form = e.currentTarget;
      if (!form.reportValidity()) return;
      const btn = document.getElementById("btn-lynkco-rebind-submit");
      btn.disabled = true;
      try {
        const res = await apiFetch("/api/account/lynkco/rebind-json", {
          method: "POST",
          body: JSON.stringify({
            raw_json: document.getElementById("lynkco-rebind-json-input").value.trim(),
          }),
        });
        const fromLogin = state.lynkcoAuthFromLogin;
        await closeLynkcoAuthModal({ enterDashboard: fromLogin });
        if (!fromLogin && res.account) {
          renderAccountDashboard(res.account);
        }
        showToast("领克凭据已恢复，云端自动签到已启用", "success");
      } catch (err) {
        showToast(err.message, "danger");
      } finally {
        btn.disabled = false;
      }
    });

    // Dashboard Lynk & Co manual Login / Logout / Check controls
    const openDashboardLynkcoLogin = () => {
      const acc = state.account;
      const isInvalid = acc?.status === "auth_invalid";
      const isLoggedOut = acc?.status === "lynkco_logged_out";
      openLynkcoAuthModal({
        fromLogin: false,
        title: isInvalid ? "重新登录领克 App" : "登录领克 App",
        reason: isInvalid
          ? acc.auth_invalid_reason || "领克登录态已失效，请重新登录领克 App 恢复自动签到。"
          : isLoggedOut
          ? "当前已手动登出领克 App。登录后将重新保存加密凭据并恢复每日自动签到。"
          : "重新完成领克 App 认证将刷新云端加密凭据，不改变平台密码与推送配置。",
        level: isInvalid ? "danger" : "warning",
      });
    };
    document.getElementById("btn-lynkco-login-hero").addEventListener("click", openDashboardLynkcoLogin);
    document.getElementById("btn-auth-invalid-relogin").addEventListener("click", openDashboardLynkcoLogin);
    document.getElementById("btn-logged-out-relogin").addEventListener("click", openDashboardLynkcoLogin);
    document.getElementById("btn-sec-lynkco-login").addEventListener("click", openDashboardLynkcoLogin);

    const openLynkcoLogoutDialog = () => {
      const dlg = document.getElementById("lynkco-logout-dialog");
      if (dlg && !dlg.open) dlg.showModal();
    };
    document.getElementById("btn-lynkco-logout-hero").addEventListener("click", openLynkcoLogoutDialog);
    document.getElementById("btn-sec-lynkco-logout").addEventListener("click", openLynkcoLogoutDialog);
    document.getElementById("btn-lynkco-logout-cancel").addEventListener("click", () => {
      closeDialogSmooth(document.getElementById("lynkco-logout-dialog"));
    });
    document.getElementById("btn-lynkco-logout-confirm").addEventListener("click", async () => {
      const confirmBtn = document.getElementById("btn-lynkco-logout-confirm");
      confirmBtn.disabled = true;
      try {
        const res = await apiFetch("/api/account/lynkco/logout", { method: "POST" });
        await closeDialogSmooth(document.getElementById("lynkco-logout-dialog"));
        if (res.account) renderAccountDashboard(res.account);
        showToast("已安全登出领克 App 并清空云端凭据，现在可放心使用官方 App", "success");
      } catch (err) {
        showToast(err.message, "danger");
      } finally {
        confirmBtn.disabled = false;
      }
    });

    document.getElementById("btn-lynkco-check").addEventListener("click", (e) => {
      runManualLynkcoSessionCheck(e.currentTarget);
    });
    document.getElementById("btn-sec-lynkco-check").addEventListener("click", (e) => {
      runManualLynkcoSessionCheck(e.currentTarget);
    });

    // Auth View switching
    document.getElementById("btn-goto-register").addEventListener("click", () => setAuthView("register"));
    document.getElementById("btn-goto-reset").addEventListener("click", () => setAuthView("recovery"));
    document.getElementById("btn-back-to-login").addEventListener("click", () => setAuthView("login"));
    document.getElementById("btn-switch-recovery").addEventListener("click", () => {
      setAuthView(state.authView === "recovery" ? "register" : "recovery");
    });

    // Register method tabs (SMS vs JSON)
    document.getElementById("tab-reg-sms").addEventListener("click", () => setRegisterMethod("sms"));
    document.getElementById("tab-reg-json").addEventListener("click", () => setRegisterMethod("json"));

    // Auto-format 20-char invite code input on blur
    const regInviteInput = document.getElementById("reg-invite-code");
    regInviteInput.addEventListener("blur", () => {
      if (regInviteInput.value.trim()) {
        regInviteInput.value = formatInviteInputVisual(regInviteInput.value);
      }
    });
    document.getElementById("btn-check-invite").addEventListener("click", () => runInvitePrecheck());

    // Workspace tabs + keyboard arrow support
    const wsTabs = Array.from(document.querySelectorAll(".workspace-tab"));
    wsTabs.forEach((tab, idx) => {
      tab.addEventListener("click", () => activateWorkspaceTab(tab.id));
      tab.addEventListener("keydown", (e) => {
        if (e.key === "ArrowRight") {
          const next = wsTabs[(idx + 1) % wsTabs.length];
          next.focus();
          activateWorkspaceTab(next.id);
        } else if (e.key === "ArrowLeft") {
          const prev = wsTabs[(idx - 1 + wsTabs.length) % wsTabs.length];
          prev.focus();
          activateWorkspaceTab(prev.id);
        }
      });
    });

    // Visual schedule window radio cards synced with hidden select
    document.querySelectorAll('input[name="set_window_radio"]').forEach((radio) => {
      radio.addEventListener("change", () => {
        if (radio.checked) syncWindowRadioCards(radio.value);
      });
    });

    // Log filter pills
    document.querySelectorAll(".filter-pill").forEach((pill) => {
      pill.addEventListener("click", () => {
        state.logFilter = pill.dataset.logFilter || "all";
        document.querySelectorAll(".filter-pill").forEach((p) => {
          p.setAttribute("aria-pressed", p === pill ? "true" : "false");
        });
        renderLogsTable();
      });
    });

    // Legal dialog
    document.querySelectorAll("#open-legal-modal-btn, .open-legal-trigger").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.preventDefault();
        e.stopPropagation();
        openLegalDialog({ requiredForAccount: false });
      });
    });
    document.getElementById("btn-reopen-legal").addEventListener("click", () => {
      openLegalDialog({ requiredForAccount: true });
    });

    const legalCheckbox = document.getElementById("modal-legal-checkbox");
    const legalConfirmBtn = document.getElementById("btn-legal-confirm");
    const legalDialog = document.getElementById("legal-dialog");
    legalCheckbox.addEventListener("change", () => {
      legalConfirmBtn.disabled = !legalCheckbox.checked;
    });
    document.getElementById("btn-legal-dismiss").addEventListener("click", () => {
      closeDialogSmooth(legalDialog);
    });
    legalConfirmBtn.addEventListener("click", async () => {
      if (!legalCheckbox.checked) return;
      const version = state.publicInfo?.legal?.version || "";
      if (state.account && state.legalModalRequired) {
        try {
          const updated = await apiFetch("/api/account/legal/accept", {
            method: "POST",
            body: JSON.stringify({ legal_version: version, accepted: true }),
          });
          await closeDialogSmooth(legalDialog);
          showToast("新版合规条款确认成功，操作面板已解锁", "success");
          renderAccountDashboard(updated);
        } catch (err) {
          showToast(err.message, "danger");
        }
      } else {
        document.getElementById("sms-legal-accept").checked = true;
        document.getElementById("json-legal-accept").checked = true;
        await closeDialogSmooth(legalDialog);
        showToast("已勾选同意合规与风险声明", "success");
      }
    });

    // Login form
    document.getElementById("login-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const form = e.currentTarget;
      if (!form.reportValidity()) return;
      const btn = document.getElementById("btn-login-submit");
      const labelSpan = btn.querySelector("span");
      const origLabel = labelSpan ? labelSpan.textContent : "登录";
      const identifier = document.getElementById("login-identifier").value.trim();
      btn.disabled = true;
      if (labelSpan) labelSpan.textContent = "登录并校验领克登录态…";
      try {
        const loginRes = await apiFetch("/api/auth/login", {
          method: "POST",
          body: JSON.stringify({
            identifier,
            password: document.getElementById("login-password").value,
          }),
        });
        document.getElementById("login-password").value = "";
        const chk = loginRes.lynkco_check || {};
        if (loginRes.need_lynkco_login) {
          const isKicked = chk.state === "auth_invalid";
          showToast(
            isKicked
              ? "平台登录成功，检测到领克账号已被顶下线，请重新登录领克 App"
              : "平台登录成功，当前领克 App 处于登出状态",
            "warning"
          );
          openLynkcoAuthModal({
            fromLogin: true,
            title: isKicked ? "检测到领克账号已登出 · 请重新登录" : "领克 App 当前未登录",
            reason:
              chk.message ||
              (isKicked
                ? "检测到您的领克账号可能已在手机官方 App 登录而被顶下线，请重新登录领克 App 以恢复自动签到。"
                : "您的领克账号当前处于手动登出状态，登录领克 App 后即可恢复自动签到。"),
            level: isKicked ? "danger" : "warning",
            prefillMobile: /^1[3-9]\d{9}$/.test(identifier) ? identifier : "",
          });
        } else if (chk.state === "check_failed") {
          showToast("平台登录成功（领克只读校验暂时超时，已保留原状态）", "warning");
          await refreshSessionAndPublic();
        } else {
          showToast("登录成功，领克登录态校验正常", "success");
          await refreshSessionAndPublic();
        }
      } catch (err) {
        showToast(err.message, "danger");
      } finally {
        btn.disabled = false;
        if (labelSpan) labelSpan.textContent = origLabel;
      }
    });

    // SMS Init / Reload
    document.getElementById("sms-init-form").addEventListener("submit", (e) => {
      e.preventDefault();
      triggerGeetestAndSendSms();
    });
    document.getElementById("btn-geetest-reload").addEventListener("click", () => {
      triggerGeetestAndSendSms();
    });

    // SMS Complete
    document.getElementById("sms-complete-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      stopSmsOtpListener();
      const form = e.currentTarget;
      if (!form.reportValidity()) return;
      const win = document.getElementById("sms-window").value;
      const delayParsed = Number.parseInt(document.getElementById("sms-energy-delay").value, 10);
      const payload = {
        geetest_session_id: state.geetestSessionId,
        mobile: state.geetestActiveMobile || document.getElementById("sms-mobile").value.trim(),
        verification_code: document.getElementById("sms-code").value.trim(),
        password: document.getElementById("sms-password").value,
        schedule_window: win,
        do_share: document.getElementById("sms-do-share").checked,
        energy_delay_sec: Number.isNaN(delayParsed) ? 5 : delayParsed,
      };
      if (win === "custom") payload.custom_hhmm = document.getElementById("sms-custom-hhmm").value.trim();
      const btn = document.getElementById("btn-sms-complete");
      btn.disabled = true;
      try {
        await apiFetch("/api/auth/sms/complete", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        resetSensitiveDomState({ resetAuthForms: true });
        showToast("托管认证成功，欢迎进入轻云签控制台", "success");
        await refreshSessionAndPublic();
      } catch (err) {
        showToast(err.message, "danger");
      } finally {
        btn.disabled = false;
      }
    });

    // Migration JSON Register
    document.getElementById("import-json-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const inviteInput = document.getElementById("reg-invite-code");
      const inviteCode = inviteInput.value.trim();
      if (state.publicInfo?.require_invite_code && !inviteCode) {
        inviteInput.focus();
        showToast("新成员注册需先填写 20 位加密邀请码，请向管理员获取", "warning");
        return;
      }
      const form = e.currentTarget;
      if (!form.reportValidity()) return;
      const win = document.getElementById("json-window").value;
      const payload = {
        username: document.getElementById("json-username").value.trim(),
        password: document.getElementById("json-password").value,
        raw_json: document.getElementById("json-raw").value.trim(),
        invite_code: inviteCode,
        legal_accepted: document.getElementById("json-legal-accept").checked,
        legal_version: state.publicInfo?.legal?.version || "",
        schedule_window: win,
      };
      if (win === "custom") payload.custom_hhmm = document.getElementById("json-custom-hhmm").value.trim();
      const btn = document.getElementById("btn-json-submit");
      btn.disabled = true;
      try {
        await apiFetch("/api/auth/import-json", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        document.getElementById("json-password").value = "";
        document.getElementById("json-raw").value = "";
        showToast("迁移 JSON 在线核验并注册成功", "success");
        await refreshSessionAndPublic();
      } catch (err) {
        showToast(err.message, "danger");
      } finally {
        btn.disabled = false;
      }
    });

    // Logout
    document.getElementById("btn-logout").addEventListener("click", async () => {
      try {
        await apiFetch("/api/auth/logout", { method: "POST" });
        resetSensitiveDomState({ resetAuthForms: true });
        document.getElementById("telemetry-panel").hidden = true;
        document.getElementById("cooldown-live-banner").hidden = true;
        state.cooldownBannerAction = "";
        showToast("已安全退出登录", "info");
        await refreshSessionAndPublic();
        setAuthView("login", { animate: false });
      } catch (err) {
        showToast(err.message, "danger");
      }
    });

    // 立即签到执行（带详细参数日志 + 实时跳秒冷却）
    document.getElementById("btn-run-now").addEventListener("click", async () => {
      const btn = document.getElementById("btn-run-now");
      btn.dataset.busy = "1";
      btn.disabled = true;
      showToast("正在执行签到与分享全链路任务，请稍候…", "info");
      try {
        const res = await apiFetch("/api/account/run-now", { method: "POST" });
        if (res.cooldown) {
          if (res.cooldown.server_now_ts) syncServerClock(res.cooldown.server_now_ts);
          setActionCooldown("run_now", res.cooldown.retry_after_sec, res.cooldown.cooldown_sec);
        }
        renderTelemetryConsole(res);
        if (res.point_delta !== null && res.point_delta !== undefined) {
          const deltaBadge = document.getElementById("stat-point-delta");
          deltaBadge.textContent = `${res.point_delta >= 0 ? "+" : ""}${res.point_delta}`;
          deltaBadge.hidden = false;
        }
        showToast(
          res.outcome_kind === "success" || res.outcome_kind === "already_done"
            ? `任务完成：${res.summary}`
            : `执行提示：${res.summary}`,
          res.outcome_kind === "success" || res.outcome_kind === "already_done" ? "success" : "warning"
        );
        await refreshSessionAndPublic();
      } catch (err) {
        if (err.status === 429 && err.detail?.retry_after) {
          if (err.detail.server_now_ts) syncServerClock(err.detail.server_now_ts);
          showLiveCooldownBanner("run_now", "立即签到执行冷却中", err.detail.retry_after);
        }
        showToast(err.message, "danger");
      } finally {
        delete btn.dataset.busy;
        renderLiveTimers();
      }
    });

    // 只读检查（带详细参数日志 + 实时跳秒冷却）
    document.getElementById("btn-status-check").addEventListener("click", async () => {
      const btn = document.getElementById("btn-status-check");
      btn.dataset.busy = "1";
      btn.disabled = true;
      showToast("正在只读探测 Co客积分、能量体、签到状态与签到任务…", "info");
      try {
        const res = await apiFetch("/api/account/status-check", { method: "POST" });
        if (res.cooldown) {
          if (res.cooldown.server_now_ts) syncServerClock(res.cooldown.server_now_ts);
          setActionCooldown("status_check", res.cooldown.retry_after_sec, res.cooldown.cooldown_sec);
        }
        renderTelemetryConsole(res);
        document.getElementById("stat-point").textContent = res.point || "--";
        document.getElementById("stat-growth").textContent = res.growth_value || "--";
        const energyLvEl = document.getElementById("stat-energy-level");
        if (energyLvEl) energyLvEl.textContent = res.growth_level || "--";
        if (res.continue_days !== null && res.continue_days !== undefined) {
          document.getElementById("stat-continue").textContent = `${res.continue_days} 天`;
        }
        showToast("只读体检完成，已更新下方详细参数与步骤日志", "success");
      } catch (err) {
        if (err.status === 429 && err.detail?.retry_after) {
          if (err.detail.server_now_ts) syncServerClock(err.detail.server_now_ts);
          showLiveCooldownBanner("status_check", "只读检查冷却中", err.detail.retry_after);
        }
        showToast(err.message, "danger");
        if (err.code === "auth_invalid" || err.code === "lynkco_logged_out") {
          openLynkcoAuthModal({
            fromLogin: false,
            title: err.code === "auth_invalid" ? "领克登录态已失效 · 请重新登录" : "登录领克 App",
            reason: err.message,
            level: err.code === "auth_invalid" ? "danger" : "warning",
          });
        }
      } finally {
        delete btn.dataset.busy;
        renderLiveTimers();
      }
    });

    // 测试推送（带实时跳秒冷却）
    document.getElementById("btn-test-notify").addEventListener("click", async () => {
      const btn = document.getElementById("btn-test-notify");
      btn.dataset.busy = "1";
      btn.disabled = true;
      try {
        const res = await apiFetch("/api/account/test-notify", { method: "POST" });
        if (res.cooldown) {
          if (res.cooldown.server_now_ts) syncServerClock(res.cooldown.server_now_ts);
          setActionCooldown("test_notify", res.cooldown.retry_after_sec, res.cooldown.cooldown_sec);
        }
        renderTelemetryConsole({ mode: "test_notify", ...res });
        showToast(res.any_sent ? "测试推送已发出" : "未发送任何推送，请先在「调度、推送与外观」配置渠道", res.any_sent ? "success" : "warning");
      } catch (err) {
        if (err.status === 429 && err.detail?.retry_after) {
          if (err.detail.server_now_ts) syncServerClock(err.detail.server_now_ts);
          showLiveCooldownBanner("test_notify", "测试推送冷却中", err.detail.retry_after);
        }
        showToast(err.message, "danger");
      } finally {
        delete btn.dataset.busy;
        renderLiveTimers();
      }
    });

    // 售后服务券：只读检查
    document.getElementById("btn-coupon-check").addEventListener("click", async () => {
      const btn = document.getElementById("btn-coupon-check");
      btn.dataset.busy = "1";
      btn.disabled = true;
      showToast("正在只读巡检「售后服务」分类在架卡券…", "info");
      try {
        const res = await apiFetch("/api/account/coupons/aftersale/check", { method: "POST" });
        if (res.cooldown) {
          if (res.cooldown.server_now_ts) syncServerClock(res.cooldown.server_now_ts);
          setActionCooldown("coupon_check", res.cooldown.retry_after_sec, res.cooldown.cooldown_sec);
        }
        renderTelemetryConsole(res);
        showToast(res.summary || "售后券只读检查完成", "success");
      } catch (err) {
        if (err.status === 429 && err.detail?.retry_after) {
          if (err.detail.server_now_ts) syncServerClock(err.detail.server_now_ts);
          showLiveCooldownBanner("coupon_check", "售后券查询冷却中", err.detail.retry_after);
        }
        showToast(err.message, "danger");
        if (err.code === "auth_invalid" || err.code === "lynkco_logged_out") {
          openLynkcoAuthModal({
            fromLogin: false,
            title: err.code === "auth_invalid" ? "领克登录态已失效 · 请重新登录" : "登录领克 App",
            reason: err.message,
            level: err.code === "auth_invalid" ? "danger" : "warning",
          });
        }
      } finally {
        delete btn.dataset.busy;
        renderLiveTimers();
      }
    });

    // 售后服务券：立即检查并领取免费券
    document.getElementById("btn-coupon-claim").addEventListener("click", async () => {
      const btn = document.getElementById("btn-coupon-claim");
      btn.dataset.busy = "1";
      btn.disabled = true;
      showToast("正在检查并领取「售后服务」免费新券（跳过积分/付费券）…", "info");
      try {
        const res = await apiFetch("/api/account/coupons/aftersale/claim", { method: "POST" });
        if (res.cooldown) {
          if (res.cooldown.server_now_ts) syncServerClock(res.cooldown.server_now_ts);
          setActionCooldown("coupon_claim", res.cooldown.retry_after_sec, res.cooldown.cooldown_sec);
        }
        renderTelemetryConsole(res);
        const okLevel = res.outcome_kind === "claimed" ? "success" : (res.outcome_kind === "no_new" ? "info" : "warning");
        showToast(res.summary || "售后券领取完成", okLevel);
        await refreshSessionAndPublic();
      } catch (err) {
        if (err.status === 429 && err.detail?.retry_after) {
          if (err.detail.server_now_ts) syncServerClock(err.detail.server_now_ts);
          showLiveCooldownBanner("coupon_claim", "售后券领取冷却中", err.detail.retry_after);
        }
        showToast(err.message, "danger");
        if (err.code === "auth_invalid" || err.code === "lynkco_logged_out") {
          openLynkcoAuthModal({
            fromLogin: false,
            title: err.code === "auth_invalid" ? "领克登录态已失效 · 请重新登录" : "登录领克 App",
            reason: err.message,
            level: err.code === "auth_invalid" ? "danger" : "warning",
          });
        }
      } finally {
        delete btn.dataset.busy;
        renderLiveTimers();
      }
    });

    // 车辆档案与可选 GRIC 实时车联：只读抓取
    const vehBtn = document.getElementById("btn-vehicle-refresh");
    if (vehBtn) {
      vehBtn.addEventListener("click", async () => {
        vehBtn.dataset.busy = "1";
        vehBtn.disabled = true;
        showToast("正在只读抓取车辆档案、账户扩展与 GRIC 车联参数…", "info");
        try {
          const res = await apiFetch("/api/account/vehicle/snapshot", { method: "POST" });
          if (res.cooldown) {
            if (res.cooldown.server_now_ts) syncServerClock(res.cooldown.server_now_ts);
            setActionCooldown("vehicle_check", res.cooldown.retry_after_sec, res.cooldown.cooldown_sec);
          }
          renderVehicleCard(res.snapshot || null, Boolean(res.gric_configured));
          renderTelemetryConsole(res);
          showToast(res.summary || "车辆参数采集完成", "success");
        } catch (err) {
          if (err.status === 429 && err.detail?.retry_after) {
            if (err.detail.server_now_ts) syncServerClock(err.detail.server_now_ts);
            showLiveCooldownBanner("vehicle_check", "车辆参数查询冷却中", err.detail.retry_after);
          }
          showToast(err.message, "danger");
          if (err.code === "auth_invalid" || err.code === "lynkco_logged_out") {
            openLynkcoAuthModal({
              fromLogin: false,
              title: err.code === "auth_invalid" ? "领克登录态已失效 · 请重新登录" : "登录领克 App",
              reason: err.message,
              level: err.code === "auth_invalid" ? "danger" : "warning",
            });
          }
        } finally {
          delete vehBtn.dataset.busy;
          renderLiveTimers();
        }
      });
    }

    // 复制脱敏诊断报告
    document.getElementById("btn-copy-telemetry").addEventListener("click", async () => {
      if (!state.lastTelemetry) return;
      try {
        await navigator.clipboard.writeText(JSON.stringify(state.lastTelemetry, null, 2));
        showToast("已复制脱敏诊断报告 JSON 到剪贴板", "success");
      } catch {
        showToast("浏览器未授权剪贴板写入", "warning");
      }
    });

    // 清除今日锁 & 暂停切换
    document.getElementById("btn-clear-lock").addEventListener("click", async () => {
      try {
        await apiFetch("/api/account/clear-today-lock", { method: "POST" });
        showToast("已清除今日完成锁，可手动重新执行", "success");
        await refreshSessionAndPublic();
      } catch (err) {
        showToast(err.message, "danger");
      }
    });

    document.getElementById("btn-toggle-pause").addEventListener("click", async () => {
      if (!state.account) return;
      const wantPaused = state.account.status !== "paused_by_user";
      try {
        const updated = await apiFetch("/api/account/settings", {
          method: "PUT",
          body: JSON.stringify({ paused: wantPaused }),
        });
        renderAccountDashboard(updated);
        showToast(wantPaused ? "已暂停每日定时任务" : "已恢复每日定时任务", "success");
      } catch (err) {
        showToast(err.message, "danger");
      }
    });

    // 渠道清空标记与设置保存
    document.querySelectorAll(".clear-channel-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const ch = btn.dataset.channel;
        if (!ch) return;
        state.clearChannels.add(ch);
        const badge = document.getElementById(`badge-ch-${ch}`);
        if (badge) badge.textContent = "待保存清空";
        showToast(`已标记清空 ${ch} 渠道，点击「保存调度与推送配置」生效`, "warning");
      });
    });

    document.getElementById("settings-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const form = e.currentTarget;
      if (!form.reportValidity()) return;
      const win = document.getElementById("set-window").value;
      const delayParsed = Number.parseInt(document.getElementById("set-energy-delay").value, 10);
      const intervalParsed = Number.parseInt(document.getElementById("set-coupon-interval").value, 10);
      const vehRadioChecked = document.querySelector('input[name="vehicle_refresh_interval_hours"]:checked');
      const vehIvParsed = vehRadioChecked ? Number.parseInt(vehRadioChecked.value, 10) : 6;
      const autoVehBox = document.getElementById("set-auto-vehicle");
      const payload = {
        do_share: document.getElementById("set-do-share").checked,
        energy_delay_sec: Number.isNaN(delayParsed) ? 5 : delayParsed,
        auto_claim_aftersale_coupon: document.getElementById("set-auto-coupon").checked,
        aftersale_coupon_interval_hours: Number.isNaN(intervalParsed) ? 24 : intervalParsed,
        auto_refresh_vehicle: Boolean(autoVehBox && autoVehBox.checked),
        vehicle_refresh_interval_hours: [2, 6, 12, 24].includes(vehIvParsed) ? vehIvParsed : 6,
        schedule_window: win,
      };
      if (win === "custom") payload.custom_hhmm = document.getElementById("set-custom-hhmm").value.trim();

      const barkKeyVal = document.getElementById("set-bark-key").value.trim();
      const hasOrSettingBark = Boolean(barkKeyVal) || Boolean(state.account?.notify_channels?.bark);
      if (hasOrSettingBark && !state.clearChannels.has("bark")) {
        const grp = document.getElementById("set-bark-group").value.trim();
        if (grp) payload.bark_group = grp;
        payload.bark_method = document.getElementById("set-bark-method").value;
        const ttlRaw = document.getElementById("set-bark-ttl").value.trim();
        const ttlParsed = Number.parseInt(ttlRaw, 10);
        if (ttlRaw !== "" && !Number.isNaN(ttlParsed)) payload.bark_ttl = ttlParsed;
      }

      const optionalFields = [
        ["set-bark-key", "bark_key"],
        ["set-bark-icon", "bark_icon"],
        ["set-feishu", "feishu_webhook"],
        ["set-dingtalk", "dingtalk_webhook"],
        ["set-wecom", "wecom_webhook"],
      ];
      for (const [elId, key] of optionalFields) {
        const val = document.getElementById(elId).value.trim();
        if (val) payload[key] = val;
      }
      for (const ch of state.clearChannels) payload[`clear_${ch}`] = true;

      try {
        const updated = await apiFetch("/api/account/settings", {
          method: "PUT",
          body: JSON.stringify(payload),
        });
        renderAccountDashboard(updated);
        showToast("个人调度与推送设置已保存", "success");
      } catch (err) {
        showToast(err.message, "danger");
      }
    });

    // 兑换 20 位加密注册码续费
    const redeemInput = document.getElementById("redeem-code-input");
    redeemInput.addEventListener("blur", () => {
      if (redeemInput.value.trim()) redeemInput.value = formatInviteInputVisual(redeemInput.value);
    });
    document.getElementById("redeem-code-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const form = e.currentTarget;
      if (!form.reportValidity()) return;
      const btn = document.getElementById("btn-redeem-submit");
      btn.disabled = true;
      try {
        const res = await apiFetch("/api/account/redeem-code", {
          method: "POST",
          body: JSON.stringify({ code: redeemInput.value.trim() }),
        });
        redeemInput.value = "";
        renderAccountDashboard(res.account);
        const added = res.redeemed?.added_days > 0 ? `+${res.redeemed.added_days} 天` : "永久有效";
        showToast(`延期成功！当前授权：${res.redeemed?.plan_label || "成员授权"}（${added}）`, "success");
      } catch (err) {
        showToast(err.message, "danger");
      } finally {
        btn.disabled = false;
      }
    });

    // Rebind JSON & Change Password
    document.getElementById("rebind-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!e.currentTarget.reportValidity()) return;
      try {
        const updated = await apiFetch("/api/account/rebind-json", {
          method: "POST",
          body: JSON.stringify({ raw_json: document.getElementById("rebind-json-input").value.trim() }),
        });
        document.getElementById("rebind-json-input").value = "";
        renderAccountDashboard(updated);
        showToast("迁移凭据已重新绑定并恢复活跃", "success");
      } catch (err) {
        showToast(err.message, "danger");
      }
    });

    document.getElementById("change-pw-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!e.currentTarget.reportValidity()) return;
      try {
        await apiFetch("/api/account/password", {
          method: "PUT",
          body: JSON.stringify({
            old_password: document.getElementById("pw-old").value,
            new_password: document.getElementById("pw-new").value,
          }),
        });
        document.getElementById("pw-old").value = "";
        document.getElementById("pw-new").value = "";
        showToast("站内管理密码已更新，旧设备 Cookie 已全部失效", "success");
      } catch (err) {
        showToast(err.message, "danger");
      }
    });

    // Export / Destroy Modal
    document.getElementById("btn-refresh-logs").addEventListener("click", loadLogs);
    document.getElementById("btn-open-export").addEventListener("click", () => openConfirmDialog("export"));
    document.getElementById("btn-open-destroy").addEventListener("click", () => openConfirmDialog("destroy"));

    const confirmDialog = document.getElementById("confirm-dialog");
    confirmDialog.addEventListener("close", clearConfirmDialogSensitiveFields);
    document.getElementById("btn-confirm-cancel").addEventListener("click", () => {
      clearConfirmDialogSensitiveFields();
      closeDialogSmooth(confirmDialog);
    });

    document.getElementById("confirm-dialog-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const pw = document.getElementById("confirm-password").value;
      const errBox = document.getElementById("confirm-dialog-error");
      errBox.hidden = true;
      try {
        if (state.confirmMode === "destroy") {
          await apiFetch("/api/account/me", {
            method: "DELETE",
            body: JSON.stringify({ password: pw }),
          });
          resetSensitiveDomState({ resetAuthForms: true });
          await closeDialogSmooth(confirmDialog);
          showToast("您的账号、密文与全部运行日志已物理彻底销毁", "success");
          await refreshSessionAndPublic();
        } else {
          const exported = await apiFetch("/api/account/export-migration", {
            method: "POST",
            body: JSON.stringify({ password: pw }),
          });
          document.getElementById("confirm-password").value = "";
          document.getElementById("export-json-output").value = JSON.stringify(exported, null, 2);
          document.getElementById("export-result-wrap").hidden = false;
          document.getElementById("btn-confirm-submit").hidden = true;
        }
      } catch (err) {
        errBox.textContent = err.message;
        errBox.hidden = false;
      }
    });

    document.getElementById("btn-copy-export").addEventListener("click", async () => {
      const text = document.getElementById("export-json-output").value;
      if (!text) return;
      try {
        await navigator.clipboard.writeText(text);
        showToast("已复制迁移 JSON 到剪贴板", "success");
      } catch {
        showToast("浏览器未授权剪贴板，请手动全选复制", "warning");
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    initAccessibleValidation();
    bindEvents();
    refreshSessionAndPublic().catch((err) => {
      showToast(err.message || "初始化失败", "danger");
    });
  });
})();
