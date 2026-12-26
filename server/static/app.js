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
    activeVehicleTab: "tab-veh-live",
    activeRcPage: "quick",
    rcLogsMode: "page", // "page" | "scroll"
    rcLogsFilter: "all", // "all" | "ok" | "fail"
    rcLogsPage: 1,
    rcLogsPageSize: 5,
    rcLogsLoadedCount: 5,
    rcLogsAll: [],
    rcLogsScrollObserver: null,
    tripsPage: 1,
    tripsPageSize: 20,
    tripsTotal: 0,
    tripsLastData: [],
    tripsChartMetric: "energy", // "energy" | "speed" | "distance" | "combo"
    tripsChartType: "bar", // "bar" | "line"
    tripsChartActiveIdx: -1,
    chargingPage: 1,
    chargingPageSize: 20,
    chargingTotal: 0,
    rcDisclaimerIntervalId: null,
    rcDisclaimerDeadlineMs: 0,
    rcDisclaimerVersion: "",
    rcDisclaimerRemaining: 0,
    rcPendingAction: null,
    rcLastSessionId: "",
    depDirty: false,
    savedDeparturePlan: null,
    lastVehicleRenderKey: "",
    lastRcActionsKey: "",
  };

  function setTextIfChanged(el, nextText) {
    if (el && el.textContent !== nextText) el.textContent = nextText;
  }

  function setClassIfChanged(el, nextClass) {
    if (el && el.className !== nextClass) el.className = nextClass;
  }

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
    if (iso === null || iso === undefined || iso === "") return "--";
    if (typeof iso === "number" && Number.isFinite(iso) && iso > 0) {
      const ms = iso > 10_000_000_000 ? iso : iso * 1000;
      if (ms > 0) {
        return new Date(ms + 8 * 3600 * 1000).toISOString().replace("T", " ").slice(0, 19);
      }
    }
    const raw = String(iso).trim();
    if (!raw) return "--";
    if (/^\d{10}$/.test(raw) || /^\d{13}$/.test(raw)) {
      const ms = raw.length === 10 ? Number(raw) * 1000 : Number(raw);
      if (Number.isFinite(ms) && ms > 0) {
        return new Date(ms + 8 * 3600 * 1000).toISOString().replace("T", " ").slice(0, 19);
      }
    }
    return raw.replace("T", " ").slice(0, 19);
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
      if (!btn.disabled) btn.disabled = true;
      btn.style.setProperty("--cd-progress", `${pct.toFixed(1)}%`);
      setTextIfChanged(badge, formatMMSS(remSec));
      if (badge.hidden) badge.hidden = false;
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
        const wantDisabled = Boolean(lockedByStatus);
        if (btn.disabled !== wantDisabled) btn.disabled = wantDisabled;
      }
      if (btn.style.getPropertyValue("--cd-progress") !== "0%") {
        btn.style.setProperty("--cd-progress", "0%");
      }
      if (!badge.hidden) badge.hidden = true;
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
    setTextIfChanged(clockEl, `${cst.timeStr} CST`);

    const nextCdEl = document.getElementById("stat-next-run-countdown");
    const nextHintEl = document.getElementById("stat-next-run-hint");
    const todayBadgeEl = document.getElementById("stat-today-badge");
    const acc = state.account;
    const assignedMin = Number(acc.assigned_minute_of_day ?? 450);
    const targetSecOfDay = assignedMin * 60;
    const doneToday = acc.last_success_date === cst.dateStr;

    if (todayBadgeEl) {
      let badgeText = "今日待执行";
      let badgeCls = "pill pill-brand";
      if (acc.subscription_expired && state.publicInfo?.run_mode === "public") {
        badgeText = "已到期暂停";
        badgeCls = "pill pill-warning";
      } else if (acc.status === "lynkco_logged_out") {
        badgeText = "领克已登出";
        badgeCls = "pill pill-warning";
      } else if (acc.status === "paused_by_user") {
        badgeText = "已手动暂停";
        badgeCls = "pill pill-warning";
      } else if (acc.status === "auth_invalid") {
        badgeText = "待重登领克";
        badgeCls = "pill pill-danger";
      } else if (doneToday) {
        badgeText = "✓ 今日已完成";
        badgeCls = "pill pill-success";
      }
      setClassIfChanged(todayBadgeEl, badgeCls);
      setTextIfChanged(todayBadgeEl, badgeText);
    }

    if (nextCdEl && nextHintEl) {
      if (
        acc.status !== "active" ||
        (acc.subscription_expired && state.publicInfo?.run_mode === "public")
      ) {
        setTextIfChanged(nextCdEl, acc.status === "lynkco_logged_out" ? "已登出领克" : "已暂停");
        setTextIfChanged(
          nextHintEl,
          acc.status === "lynkco_logged_out"
            ? "当前已手动登出领克 App，重新登录后恢复东八区定时执行"
            : acc.status === "auth_invalid"
            ? "领克登录态已失效，点击「登录领克 App」后恢复自动签到"
            : "恢复正常状态后将自动恢复东八区定时执行"
        );
      } else {
        let deltaSec;
        if (doneToday) {
          deltaSec = 86400 - cst.secOfDay + targetSecOfDay;
          setTextIfChanged(nextHintEl, `今日已打卡，距明日 ${acc.estimated_run_time} 自动执行`);
        } else if (cst.secOfDay < targetSecOfDay) {
          deltaSec = targetSecOfDay - cst.secOfDay;
          setTextIfChanged(nextHintEl, `预计今日 ${acc.estimated_run_time} CST 自动执行`);
        } else {
          deltaSec = 0;
          setTextIfChanged(nextHintEl, `已进入今日 ${acc.estimated_run_time} 触发窗口，调度队列排队中`);
        }
        setTextIfChanged(nextCdEl, deltaSec > 0 ? formatHHMMSS(deltaSec) : "队列触发中");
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
    state.tickerId = window.setInterval(() => {
      if (!document.hidden) renderLiveTimers();
    }, 1000);
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden) renderLiveTimers();
    });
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
    const liveEmpty = document.getElementById("vehicle-live-empty");
    const chargeExtWrap = document.getElementById("vehicle-charge-ext-wrap");
    const guardExtWrap = document.getElementById("vehicle-guard-ext-wrap");
    const cabinExtWrap = document.getElementById("vehicle-cabin-ext-wrap");
    if (!pill || !updatedEl || !wrap) return;

    const gric = (snapshot && snapshot.gric) || {};
    const gricExt = (gric && gric.extended) || {};
    const extDirect = (snapshot && snapshot.extended_direct) || {};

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
      state.lastVehicleRenderKey = "";
      updatedEl.textContent = state.account?.vault_locked ? "加密已锁定" : "尚未采集";
      wrap.hidden = true;
      wrap.replaceChildren();
      if (liveEmpty) {
        liveEmpty.hidden = false;
        liveEmpty.textContent = state.account?.vault_locked
          ? "个人数据端到端加密已锁定，请在上方输入站内密码解锁后查看完整只读数据。"
          : "尚未采集车辆快照，点击上方「抓取完整车辆与账户参数」即可读取最新完整档案与 GRIC 实时车况。";
      }
      renderExtendedTabPlaceholder(chargeExtWrap, "暂无充电与能耗快照，请先抓取完整车辆参数。");
      renderExtendedTabPlaceholder(guardExtWrap, "暂无车机与安防快照，请先抓取完整车辆参数。");
      renderExtendedTabPlaceholder(cabinExtWrap, "暂无座舱与钥匙快照，请先抓取完整车辆参数。");
      return;
    }

    const vehRenderKey = `${Boolean(gricConfigured)}|${Boolean(state.account?.vault_locked)}|${snapshot.checked_at || ""}|${gric.status || ""}|${gric.vehicle_status?.updated_at || ""}|${Object.keys(snapshot.endpoint_statuses || {}).length}`;
    if (state.lastVehicleRenderKey === vehRenderKey && !wrap.hidden && wrap.childElementCount > 0) {
      return;
    }
    state.lastVehicleRenderKey = vehRenderKey;

    if (liveEmpty) liveEmpty.hidden = true;
    updatedEl.textContent = snapshot.checked_at ? `采集于 ${formatIsoShort(snapshot.checked_at)}` : "已采集";
    wrap.replaceChildren();
    wrap.hidden = false;

    const hasVal = (v) => v !== null && v !== undefined && v !== "";
    const fmtNum = (v, unit = "") => (hasVal(v) ? `${v}${unit ? ` ${unit}` : ""}` : "--");
    const fmtBool = (v, t = "是", f = "否") => (v === true ? t : v === false ? f : "--");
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
      dd.textContent = hasVal(val) ? String(val) : "--";
      item.append(dt, dd);
      dl.append(item);
    };

    // 1. 车辆档案卡片列表（完整无脱敏 VIN / 车牌 / 硬件标识）
    const vehicles = Array.isArray(snapshot.vehicles) ? snapshot.vehicles : [];
    const vehDetail = gric.vehicle_detail && typeof gric.vehicle_detail === "object" ? gric.vehicle_detail : null;
    if (vehicles.length > 0) {
      const grid = document.createElement("div");
      grid.className = "vehicle-grid";
      for (const v of vehicles) {
        const card = document.createElement("article");
        card.className = "vehicle-item-card";
        const heading = document.createElement("h4");
        heading.textContent = v.vehicle_type_name || v.item_name || v.vehicle_type || v.model_name || "领克车辆";
        const dl = document.createElement("dl");
        dl.className = "vehicle-kv-grid";
        addKv(dl, "完整车架号 (VIN)", v.vin || v.vin_masked, "mono");
        addKv(dl, "车牌号", v.plate_no || v.plate_masked, "mono");
        addKv(dl, "车身颜色", v.color_name || v.color_code);
        addKv(dl, "年款 / 配置", [v.year_edition_name, v.sale_version_name, v.appearance_name].filter(Boolean).join(" · ") || v.item_name);
        addKv(dl, "动力 / 驱动", [v.engine_name, v.transmission_name].filter(Boolean).join(" · "));
        addKv(dl, "类目", v.category_path);
        if (v.sim_cert) {
          const certDate = formatDateYmd(v.sim_cert.auth_date);
          addKv(dl, "SIM 实名状态", `${v.sim_cert.auth_result || v.sim_cert.auth_status || "--"}${certDate ? `（${certDate}）` : ""}`);
          if (v.sim_cert.owner_info && typeof v.sim_cert.owner_info === "object") {
            const oi = v.sim_cert.owner_info;
            const oiText = [oi.name || oi.realName, oi.mobile || oi.phone, oi.idCard || oi.idNo].filter(Boolean).join(" · ");
            if (oiText) addKv(dl, "实名车主信息", oiText);
          }
          if (v.sim_cert.agent_info && typeof v.sim_cert.agent_info === "object") {
            const ai = v.sim_cert.agent_info;
            const aiText = [ai.name || ai.realName, ai.mobile || ai.phone, ai.idCard || ai.idNo].filter(Boolean).join(" · ");
            if (aiText) addKv(dl, "代办人信息", aiText);
          }
        }
        if (hasVal(v.iccid || vehDetail?.iccid)) addKv(dl, "SIM ICCID", v.iccid || vehDetail?.iccid, "mono");
        if (hasVal(v.imsi || vehDetail?.imsi)) addKv(dl, "SIM IMSI", v.imsi || vehDetail?.imsi, "mono");
        if (hasVal(v.msisdn || vehDetail?.msisdn)) addKv(dl, "SIM MSISDN", v.msisdn || vehDetail?.msisdn, "mono");
        if (hasVal(v.tbox_id || v.tboxId || vehDetail?.tbox_id || vehDetail?.tboxId)) {
          addKv(dl, "T-BOX ID", v.tbox_id || v.tboxId || vehDetail?.tbox_id || vehDetail?.tboxId, "mono");
        }
        card.append(heading, dl);
        grid.append(card);
      }
      wrap.append(grid);
    } else if (vehDetail) {
      const hwCard = document.createElement("article");
      hwCard.className = "vehicle-item-card";
      const h = document.createElement("h4");
      h.textContent = "车机硬件与 SIM 档案";
      const dl = document.createElement("dl");
      dl.className = "vehicle-kv-grid";
      addKv(dl, "完整 VIN", vehDetail.vin, "mono");
      addKv(dl, "SIM ICCID", vehDetail.iccid, "mono");
      addKv(dl, "SIM IMSI", vehDetail.imsi, "mono");
      addKv(dl, "SIM MSISDN", vehDetail.msisdn, "mono");
      addKv(dl, "T-BOX ID", vehDetail.tbox_id || vehDetail.tboxId, "mono");
      hwCard.append(h, dl);
      wrap.append(hwCard);
    }

    // 2. 账户完整档案（车主本人无脱敏）
    const prof = snapshot.profile || {};
    const counts = prof.counts || {};
    const exp = prof.expiring_energy || {};
    const profCard = document.createElement("article");
    profCard.className = "vehicle-item-card";
    const profTitle = document.createElement("h4");
    profTitle.textContent = "车主完整账户与会员档案";
    const profDl = document.createElement("dl");
    profDl.className = "vehicle-kv-grid";
    addKv(profDl, "昵称", prof.display_name);
    if (hasVal(prof.real_name)) addKv(profDl, "真实姓名", prof.real_name);
    if (hasVal(prof.mobile)) addKv(profDl, "手机号", prof.mobile, "mono");
    if (hasVal(prof.email)) addKv(profDl, "邮箱", prof.email, "mono");
    if (hasVal(prof.id_code)) addKv(profDl, "证件号", prof.id_code, "mono");
    addKv(profDl, "认证车主", fmtBool(prof.is_car_owner));
    addKv(profDl, "会员等级", [prof.member_level, (prof.member_level_expire_at || prof.member_expire_date) ? `至 ${formatDateYmd(prof.member_level_expire_at || prof.member_expire_date)}` : ""].filter(Boolean).join(" "));
    if (hasVal(prof.vehicle_identify)) addKv(profDl, "车主标识", prof.vehicle_identify);
    const commText = Array.isArray(prof.community_identify)
      ? prof.community_identify.filter(Boolean).join("、")
      : (hasVal(prof.community_identify) ? String(prof.community_identify) : "");
    if (commText) addKv(profDl, "社区标识", commText);
    addKv(profDl, "卡券总数", hasVal(counts.coupon_count) ? `${counts.coupon_count} 张` : "--", "tnum");
    addKv(profDl, "Co客积分 / 成长值", `${counts.point_balance ?? counts.point ?? counts.points ?? "--"} / ${counts.growth ?? counts.growth_value ?? "--"}`, "tnum");
    addKv(profDl, "勋章 / 粉丝 / 关注", `${counts.medal_count ?? "--"} / ${counts.fans_count ?? "--"} / ${counts.focus_count ?? "--"}`, "tnum");
    addKv(profDl, "收藏 / 发布", `${counts.collection_count ?? "--"} / ${counts.publish_count ?? "--"}`, "tnum");
    addKv(profDl, "即将过期积分", hasVal(exp.point) ? `${exp.point} 分${exp.expired_date ? `（${exp.expired_date}）` : ""}` : "--", "tnum");
    if (extDirect.mall_unread_count !== undefined && extDirect.mall_unread_count !== null) {
      addKv(profDl, "商城未读消息", `${typeof extDirect.mall_unread_count === "object" ? (extDirect.mall_unread_count.count ?? extDirect.mall_unread_count.unreadCount ?? "--") : extDirect.mall_unread_count} 条`, "tnum");
    }
    if (extDirect.birthday_reminder) {
      const br = extDirect.birthday_reminder;
      addKv(profDl, "生日权益提醒", typeof br === "object" ? (br.message || br.tip || br.title || (br.isBirthday ? "今日生日" : "正常")) : String(br));
    }
    profCard.append(profTitle, profDl);

    if (Array.isArray(prof.medals) && prof.medals.length > 0) {
      const medalWrap = document.createElement("div");
      medalWrap.className = "badge-row";
      for (const m of prof.medals.slice(0, 16)) {
        const mp = document.createElement("span");
        mp.className = "pill";
        mp.textContent = typeof m === "string" ? m : (m.name || m.medalName || m.title || "勋章");
        medalWrap.append(mp);
      }
      profCard.append(medalWrap);
    }
    wrap.append(profCard);

    // 3. GRIC 实时车况与精确 GPS 定位
    const gricCard = document.createElement("article");
    gricCard.className = "vehicle-item-card";
    const gricTitle = document.createElement("h4");
    gricTitle.textContent = "GRIC 实时车况与精确 GPS 定位";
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

      // 3a. 精确 GPS 定位与安全地图跳转
      const posTitle = document.createElement("div");
      posTitle.className = "vehicle-section-subtitle";
      posTitle.textContent = "精确 GPS 位置";
      gricCard.append(posTitle);
      const posDl = document.createElement("dl");
      posDl.className = "vehicle-kv-grid";
      const coords = validateLatLng(pos.latitude, pos.longitude);
      addKv(posDl, "定位状态", pos.located ? "已定位（完整坐标）" : (coords ? "有坐标记录" : "无定位"));
      addKv(posDl, "纬度 / 经度", coords ? `${coords.lat.toFixed(6)}, ${coords.lng.toFixed(6)}` : "--", "mono tnum");
      if (hasVal(pos.altitude)) addKv(posDl, "海拔", `${pos.altitude} m`, "tnum");
      if (hasVal(pos.direction)) addKv(posDl, "航向角", `${pos.direction}°`, "tnum");
      if (hasVal(pos.updated_at || vs.updated_at)) addKv(posDl, "上报时间", formatIsoShort(pos.updated_at || vs.updated_at), "tnum");
      gricCard.append(posDl);
      if (coords) {
        gricCard.append(createMapLinks(coords.lat, coords.lng, "车辆位置"));
      }

      // 3b. 能源、电池与充电
      const energyTitle = document.createElement("div");
      energyTitle.className = "vehicle-section-subtitle";
      energyTitle.textContent = "能源、电池与充电";
      gricCard.append(energyTitle);
      const energyDl = document.createElement("dl");
      energyDl.className = "vehicle-kv-grid";
      if (hasVal(energy.soc_pct)) addKv(energyDl, "动力电池 SOC", `${energy.soc_pct}%`, "tnum");
      if (hasVal(energy.ev_range_km)) addKv(energyDl, "纯电续航", `${energy.ev_range_km} km`, "tnum");
      if (hasVal(energy.ev_range_100_km)) addKv(energyDl, "满电预计续航", `${energy.ev_range_100_km} km`, "tnum");
      if (hasVal(energy.ev_range_20_km)) addKv(energyDl, "20% SOC 续航", `${energy.ev_range_20_km} km`, "tnum");
      if (hasVal(energy.fuel_level_pct)) {
        addKv(energyDl, "油量", hasVal(energy.fuel_level_l) ? `${energy.fuel_level_pct}%（${energy.fuel_level_l} L）` : `${energy.fuel_level_pct}%`, "tnum");
      }
      if (hasVal(energy.fuel_range_km)) addKv(energyDl, "燃油续航", `${energy.fuel_range_km} km`, "tnum");
      if (hasVal(energy.total_range_km)) addKv(energyDl, "综合续航", `${energy.total_range_km} km`, "tnum");
      if (hasVal(energy.odometer_km)) {
        addKv(energyDl, "总里程", hasVal(energy.ev_odometer_km) ? `${energy.odometer_km} km（纯电 ${energy.ev_odometer_km} km）` : `${energy.odometer_km} km`, "tnum");
      }
      if (hasVal(energy.avg_power_consumption || energy.aver_power_consumption)) {
        addKv(energyDl, "平均电耗", `${energy.avg_power_consumption ?? energy.aver_power_consumption} kWh/100km`, "tnum");
      }
      if (hasVal(energy.battery_12v)) addKv(energyDl, "12V 蓄电池", `${energy.battery_12v} V`, "tnum");
      if (hasVal(energy.hv_battery_voltage ?? energy.hv_voltage ?? energy.battery_voltage)) {
        addKv(energyDl, "高压电池电压", `${energy.hv_battery_voltage ?? energy.hv_voltage ?? energy.battery_voltage} V`, "tnum");
      }
      if (hasVal(energy.hv_battery_temp_c ?? energy.battery_temp_c ?? energy.battery_temp_smart_c)) {
        addKv(energyDl, "动力电池温度", `${energy.hv_battery_temp_c ?? energy.battery_temp_c ?? energy.battery_temp_smart_c}°C`, "tnum");
      }
      if (hasVal(energy.soh_pct)) addKv(energyDl, "电池健康度 SOH", `${energy.soh_pct}%`, "tnum");
      let chgText = chg.status || "--";
      if (chg.is_charging === true) {
        const extras = [];
        if (hasVal(chg.power_kw)) extras.push(`${chg.power_kw} kW`);
        if (hasVal(chg.time_to_full_min)) extras.push(`约 ${chg.time_to_full_min} 分钟充满`);
        chgText = extras.length > 0 ? `充电中（${extras.join(" · ")}）` : "充电中";
      } else if (chg.is_charging === false) {
        chgText = "未充电";
      }
      addKv(energyDl, "充电状态", chgText);
      if (hasVal(energy.charge_mode || chg.charge_mode)) addKv(energyDl, "充电模式", energy.charge_mode || chg.charge_mode);
      if (hasVal(energy.charge_lid_status || chg.charge_lid_status)) addKv(energyDl, "充电口盖", energy.charge_lid_status || chg.charge_lid_status);
      if (energy.discharging === true || chg.discharging === true) addKv(energyDl, "对外放电", "放电中");
      gricCard.append(energyDl);

      // 3c. 安防、车门与车窗
      const secTitle = document.createElement("div");
      secTitle.className = "vehicle-section-subtitle";
      secTitle.textContent = "安防、车门与车窗";
      gricCard.append(secTitle);
      const secDl = document.createElement("dl");
      secDl.className = "vehicle-kv-grid";
      const parseOpenState = (raw) => {
        if (raw === null || raw === undefined || raw === "") return null;
        if (typeof raw === "boolean") return raw;
        const s = String(raw).trim().toLowerCase();
        if (["1", "open", "true", "ajar", "vent"].includes(s)) return true;
        if (["0", "2", "closed", "close", "false"].includes(s)) return false;
        return null;
      };
      const parseLockState = (raw) => {
        if (raw === null || raw === undefined || raw === "") return null;
        if (typeof raw === "boolean") return raw;
        const s = String(raw).trim().toLowerCase();
        if (["1", "2", "locked", "true"].includes(s)) return true;
        if (["0", "unlocked", "false"].includes(s)) return false;
        return null;
      };

      addKv(secDl, "中控锁", fmtBool(sec.central_locked, "已锁车", "未锁车"));
      addKv(secDl, "发动机 / 点火", fmtBool(sec.engine_running, "运行中", "已熄火"));
      addKv(secDl, "电子手刹", fmtBool(sec.electric_park_brake ?? sec.park_brake_status, "已拉起", "已释放"));
      addKv(secDl, "后备箱", [hasVal(sec.trunk_open) ? (sec.trunk_open ? "开启" : "关闭") : "", hasVal(sec.trunk_locked) ? (sec.trunk_locked ? "已锁" : "未锁") : ""].filter(Boolean).join(" / ") || "--");
      addKv(secDl, "前机舱盖", fmtBool(sec.hood_open, "开启", "关闭"));
      addKv(secDl, "天窗 / 遮阳帘", [
        hasVal(cli.sunroof_open ?? sec.sunroof_open) ? ((cli.sunroof_open ?? sec.sunroof_open) ? "天窗开" : "天窗关") : "",
        hasVal(cli.sunroof_pos) ? `位置 ${cli.sunroof_pos}%` : "",
        hasVal(cli.sunshade) ? `遮阳帘 ${cli.sunshade}` : "",
      ].filter(Boolean).join(" · ") || "--");
      if (hasVal(sec.slide_door_left) || hasVal(sec.slide_door_right)) {
        addKv(secDl, "电动侧滑门 (左/右)", `${sec.slide_door_left ?? "--"} / ${sec.slide_door_right ?? "--"}`);
      }
      gricCard.append(secDl);

      const dwGrid = document.createElement("div");
      dwGrid.className = "door-window-grid";
      const doorLocks = sec.door_locks || {};
      const doorOpen = sec.door_open || sec.doors || {};
      const doorPos = sec.door_positions || {};
      const winOpen = sec.windows || sec.window_open || {};
      const winPos = cli.window_positions || sec.window_positions || {};
      const posNames = [
        ["driver", "主驾"],
        ["passenger", "副驾"],
        ["driver_rear", "左后"],
        ["passenger_rear", "右后"],
      ];
      for (const [k, label] of posNames) {
        const dOpen = parseOpenState(doorOpen[k]);
        const dLock = parseLockState(doorLocks[k]);
        const dPosVal = doorPos[k];
        const wOpen = parseOpenState(winOpen[k]);
        const wPosVal = winPos[k];
        const hasAnyDW = hasVal(doorOpen[k]) || hasVal(doorLocks[k]) || hasVal(dPosVal) || hasVal(winOpen[k]) || hasVal(wPosVal);
        if (!hasAnyDW) continue;
        const cell = document.createElement("div");
        const alertFlag = dOpen === true || dLock === false || wOpen === true;
        cell.className = `dw-cell${alertFlag ? " is-alert" : ""}`;
        const ck = document.createElement("span");
        ck.className = "dw-cell-k";
        ck.textContent = label;
        const cv = document.createElement("span");
        cv.className = "dw-cell-v";
        const doorText = dOpen !== null ? (dOpen ? "门开" : "门关") : (hasVal(dPosVal) ? `门 ${dPosVal}` : "门--");
        const lockText = dLock !== null ? (dLock ? "已锁" : "未锁") : "";
        const winText = wOpen !== null ? (wOpen ? "窗开" : "窗关") : (hasVal(wPosVal) ? `窗 ${wPosVal}%` : "");
        cv.textContent = [doorText, lockText, winText].filter(Boolean).join(" · ");
        cell.append(ck, cv);
        dwGrid.append(cell);
      }
      if (dwGrid.children.length > 0) gricCard.append(dwGrid);

      // 3d. 四轮胎压、胎温与报警徽章
      const tireTitle = document.createElement("div");
      tireTitle.className = "vehicle-section-subtitle";
      tireTitle.textContent = "胎压、胎温与告警";
      gricCard.append(tireTitle);
      const tireGrid = document.createElement("div");
      tireGrid.className = "tire-grid";
      for (const [tk, tlabel] of [["fl", "前左"], ["fr", "前右"], ["rl", "后左"], ["rr", "后右"]]) {
        const t = tires[tk] || {};
        const pWarn = Boolean(t.warning && t.warning !== "0" && t.warning !== 0 && t.warning !== "NORMAL");
        const tWarn = Boolean(t.temp_warning && t.temp_warning !== "0" && t.temp_warning !== 0 && t.temp_warning !== "NORMAL");
        const tc = document.createElement("div");
        tc.className = `tire-card${pWarn || tWarn ? " has-warning" : ""}`;
        const head = document.createElement("div");
        head.className = "tire-card-head";
        const hl = document.createElement("span");
        hl.textContent = tlabel;
        head.append(hl);
        if (pWarn || tWarn) {
          const wb = document.createElement("span");
          wb.className = "pill pill-warning";
          wb.style.padding = "0.08rem 0.42rem";
          wb.style.fontSize = "0.7rem";
          wb.textContent = pWarn && tWarn ? "压/温告警" : pWarn ? "胎压告警" : "胎温告警";
          head.append(wb);
        }
        const tv = document.createElement("span");
        tv.className = "tire-card-val tnum";
        const pStr = hasVal(t.pressure_bar)
          ? `${t.pressure_bar} bar`
          : hasVal(t.pressure_kpa)
            ? `${t.pressure_kpa} kPa`
            : "--";
        const pExtra = hasVal(t.pressure_bar) && hasVal(t.pressure_kpa) ? ` (${t.pressure_kpa} kPa)` : "";
        tv.textContent = `${pStr}${pExtra}`;
        const tm = document.createElement("span");
        tm.className = "hint tnum";
        tm.textContent = hasVal(t.temp_c) ? `胎温 ${t.temp_c}°C` : "胎温 --";
        tc.append(head, tv, tm);
        tireGrid.append(tc);
      }
      gricCard.append(tireGrid);

      // 3e. 空调、空气质量与座舱舒适
      const cliTitle = document.createElement("div");
      cliTitle.className = "vehicle-section-subtitle";
      cliTitle.textContent = "空调、空气与舒适";
      gricCard.append(cliTitle);
      const cliDl = document.createElement("dl");
      cliDl.className = "vehicle-kv-grid";
      addKv(cliDl, "车内 / 车外温度", `${cli.interior_temp_c ?? "--"}°C / ${cli.exterior_temp_c ?? "--"}°C`, "tnum");
      if (hasVal(cli.interior_humidity_pct)) addKv(cliDl, "车内湿度", `${cli.interior_humidity_pct}%`, "tnum");
      if (hasVal(cli.pm25) || hasVal(cli.aqi)) addKv(cliDl, "PM2.5 / AQI", `${cli.pm25 ?? "--"} / ${cli.aqi ?? "--"}`, "tnum");
      if (hasVal(cli.ac_on ?? cli.air_blower_active)) addKv(cliDl, "空调 / 鼓风机", fmtBool(cli.ac_on ?? cli.air_blower_active, "开启", "关闭"));
      if (hasVal(cli.pre_climate_active)) addKv(cliDl, "预调节空调", fmtBool(cli.pre_climate_active, "运行中", "关闭"));
      if (hasVal(cli.defrost_active)) addKv(cliDl, "除霜除雾", fmtBool(cli.defrost_active, "开启", "关闭"));
      if (hasVal(cli.cabin_vent_active)) addKv(cliDl, "座舱通风", fmtBool(cli.cabin_vent_active, "开启", "关闭"));
      if (hasVal(cli.rapid_warm_active)) addKv(cliDl, "极速升温", fmtBool(cli.rapid_warm_active, "运行中", "关闭"));
      if (hasVal(cli.rapid_cool_active)) addKv(cliDl, "极速降温", fmtBool(cli.rapid_cool_active, "运行中", "关闭"));
      if (hasVal(cli.seat_heat_active) || hasVal(cli.seat_heat_level)) {
        addKv(cliDl, "座椅加热", `${fmtBool(cli.seat_heat_active, "开", "关")}${hasVal(cli.seat_heat_level) ? ` · ${cli.seat_heat_level} 档` : ""}`);
      }
      if (hasVal(cli.seat_vent_active) || hasVal(cli.seat_vent_level)) {
        addKv(cliDl, "座椅通风", `${fmtBool(cli.seat_vent_active, "开", "关")}${hasVal(cli.seat_vent_level) ? ` · ${cli.seat_vent_level} 档` : ""}`);
      }
      if (hasVal(cli.steering_heat_active)) addKv(cliDl, "方向盘加热", fmtBool(cli.steering_heat_active, "开启", "关闭"));
      if (hasVal(cli.fragrance_level)) addKv(cliDl, "车载香氛档位", String(cli.fragrance_level));
      gricCard.append(cliDl);

      // 3f. 保养、油液与灯光
      const maintTitle = document.createElement("div");
      maintTitle.className = "vehicle-section-subtitle";
      maintTitle.textContent = "保养、油液与灯光";
      gricCard.append(maintTitle);
      const maintDl = document.createElement("dl");
      maintDl.className = "vehicle-kv-grid";
      addKv(maintDl, "距下次保养", `${maint.distance_to_service_km ?? "--"} km / ${maint.days_to_service ?? "--"} 天`, "tnum");
      if (hasVal(maint.service_warning)) addKv(maintDl, "保养告警", String(maint.service_warning));
      if (hasVal(maint.oil_health_pct)) addKv(maintDl, "机油寿命", `${maint.oil_health_pct}%`, "tnum");
      if (hasVal(maint.oil_level_status)) addKv(maintDl, "机油液位", String(maint.oil_level_status));
      if (hasVal(maint.oil_pressure_status)) addKv(maintDl, "机油压力", String(maint.oil_pressure_status));
      if (hasVal(maint.oil_temp_c)) addKv(maintDl, "机油温度", `${maint.oil_temp_c}°C`, "tnum");
      if (hasVal(maint.brake_fluid_status)) addKv(maintDl, "制动液", String(maint.brake_fluid_status));
      if (hasVal(maint.washer_fluid_status)) addKv(maintDl, "玻璃水", String(maint.washer_fluid_status));
      if (hasVal(maint.coolant_level) || hasVal(maint.coolant_temp_c)) {
        addKv(maintDl, "冷却液", `${maint.coolant_level ?? "--"}${hasVal(maint.coolant_temp_c) ? ` · ${maint.coolant_temp_c}°C` : ""}`);
      }
      if (hasVal(maint.high_beam) || hasVal(maint.low_beam)) {
        addKv(maintDl, "远光 / 近光灯", `${fmtBool(maint.high_beam, "开", "关")} / ${fmtBool(maint.low_beam, "开", "关")}`);
      }
      if (hasVal(gric.unread_car_messages)) addKv(maintDl, "未读车联消息", `${gric.unread_car_messages} 条`, "tnum");
      gricCard.append(maintDl);
    } else {
      const hint = document.createElement("p");
      hint.className = "hint";
      hint.style.margin = "0";
      hint.textContent = gric.message || "暂未配置 GRIC 密钥（可在管理后台补录 gricSecret 解锁实时车况）。";
      gricCard.append(hint);
    }
    wrap.append(gricCard);

    // 4. 渲染扩展子标签页（行车排行 / 充电与能耗 / 车机与安防 / 座舱与钥匙）
    const epStatuses = snapshot.endpoint_statuses && typeof snapshot.endpoint_statuses === "object"
      ? snapshot.endpoint_statuses
      : {};
    renderRankingsCard(document.getElementById("trips-rankings-wrap"), gricExt.rankings, epStatuses);
    renderChargingExtendedPanel(chargeExtWrap, gricExt.charging, epStatuses);
    renderGuardExtendedPanel(guardExtWrap, gricExt, epStatuses);
    renderCabinExtendedPanel(cabinExtWrap, gricExt, extDirect, epStatuses);
  }

  /* ---------- Safe Map Links, Extended Panels & SVG Trajectory Helpers ---------- */

  function validateLatLng(latRaw, lngRaw) {
    if (latRaw === null || latRaw === undefined || latRaw === "" || lngRaw === null || lngRaw === undefined || lngRaw === "") {
      return null;
    }
    let lat = Number(latRaw);
    let lng = Number(lngRaw);
    if (!Number.isFinite(lat) || !Number.isFinite(lng)) return null;
    if ((Math.abs(lat) > 90 || Math.abs(lng) > 180) && Math.max(Math.abs(lat), Math.abs(lng)) >= 10000) {
      lat /= 3600000;
      lng /= 3600000;
    }
    if (lat < -90 || lat > 90 || lng < -180 || lng > 180) return null;
    if (lat === 0 && lng === 0) return null;
    return { lat, lng };
  }

  function createMapLinks(lat, lng, label = "车辆位置", opts = {}) {
    const wrap = document.createElement("div");
    wrap.className = "map-links";
    const safeLat = lat.toFixed(6);
    const safeLng = lng.toFixed(6);
    const wgsSuffix = opts && opts.marsCoordinates === false ? "&coordinate=wgs84" : "";

    const amap = document.createElement("a");
    amap.className = "map-link-btn";
    amap.href = `https://uri.amap.com/marker?position=${encodeURIComponent(`${safeLng},${safeLat}`)}&name=${encodeURIComponent(label)}${wgsSuffix}`;
    amap.target = "_blank";
    amap.rel = "noopener noreferrer";
    amap.textContent = `↗ 高德地图（${label}）`;

    const osm = document.createElement("a");
    osm.className = "map-link-btn";
    osm.href = `https://www.openstreetmap.org/?mlat=${encodeURIComponent(safeLat)}&mlon=${encodeURIComponent(safeLng)}#map=16/${encodeURIComponent(safeLat)}/${encodeURIComponent(safeLng)}`;
    osm.target = "_blank";
    osm.rel = "noopener noreferrer";
    osm.textContent = `↗ OSM（${label}）`;

    wrap.append(amap, osm);
    return wrap;
  }

  function renderExtendedTabPlaceholder(container, msg) {
    if (!container) return;
    container.replaceChildren();
    const p = document.createElement("p");
    p.className = "hint";
    p.style.margin = "0";
    p.textContent = msg;
    container.append(p);
  }

  function isEmptyFridgeSkeleton(val) {
    if (!val || typeof val !== "object" || Array.isArray(val)) return false;
    if (!("fridgeModel" in val)) return false;
    const allowedTop = new Set(["activeStatus", "bookingActive", "fridgeModel"]);
    if (Object.keys(val).some((k) => !allowedTop.has(k))) return false;
    const isBlank = (x) => x === null || x === undefined || x === "";
    if (!isBlank(val.activeStatus) || !isBlank(val.bookingActive)) return false;
    const fm = val.fridgeModel;
    if (!fm || typeof fm !== "object" || Array.isArray(fm)) return isBlank(fm);
    const settings = Array.isArray(fm.setting) ? fm.setting : [];
    const allowedSettingKeys = new Set([
      "duration", "mode", "nowTimerId", "operation", "pae",
      "scheduledTime", "stCycle", "temp", "timerDataList",
    ]);
    for (const st of settings) {
      if (!st || typeof st !== "object" || Array.isArray(st)) return false;
      if (Object.keys(st).some((sk) => !allowedSettingKeys.has(sk))) return false;
      if (!isBlank(st.duration) || !isBlank(st.mode) || !isBlank(st.temp) || !isBlank(st.operation)) {
        return false;
      }
      if (!isBlank(st.nowTimerId) || !isBlank(st.scheduledTime) || !isBlank(st.stCycle)) {
        return false;
      }
      if (Array.isArray(st.timerDataList) && st.timerDataList.length > 0) return false;
    }
    return true;
  }

  function hasMeaningfulValue(val) {
    if (val === null || val === undefined || val === "") return false;
    if (typeof val === "string") return val.trim() !== "";
    if (typeof val === "boolean" || typeof val === "number") return true;
    if (Array.isArray(val)) return val.some((item) => hasMeaningfulValue(item));
    if (typeof val === "object") {
      if (isEmptyFridgeSkeleton(val)) return false;
      return Object.values(val).some((v) => hasMeaningfulValue(v));
    }
    return false;
  }

  function fmtBoolZh(v, t = "是", f = "否") {
    return v === true ? t : v === false ? f : "";
  }

  function formatSocTargetPct(raw) {
    if (raw === null || raw === undefined || raw === "") return "";
    const candidate = typeof raw === "object"
      ? (raw.soc ?? raw.targetSoc ?? raw.dischargeSoc ?? "")
      : raw;
    if (candidate === null || candidate === undefined || String(candidate).trim() === "") return "";
    const num = Number(candidate);
    if (!Number.isFinite(num)) return String(candidate).trim();
    const pct = num > 100 && num <= 1000 ? num / 10 : num;
    return Number.isInteger(pct) ? `${pct}%` : `${Number(pct.toFixed(1))}%`;
  }

  function formatWeekdayZh(dayRaw) {
    const map = { "1": "周一", "2": "周二", "3": "周三", "4": "周四", "5": "周五", "6": "周六", "7": "周日" };
    return map[String(dayRaw ?? "").trim()] || `周${dayRaw}`;
  }

  function formatCompactDateTime(raw) {
    const s = String(raw ?? "").trim();
    if (!s) return "";
    if (/^\d{14}$/.test(s)) {
      return `${s.slice(0, 4)}-${s.slice(4, 6)}-${s.slice(6, 8)} ${s.slice(8, 10)}:${s.slice(10, 12)}:${s.slice(12, 14)}`;
    }
    return formatIsoShort(s);
  }

  function summarizeEndpointErrors(epStatuses, keys) {
    if (!epStatuses || typeof epStatuses !== "object" || !Array.isArray(keys) || keys.length === 0) {
      return "";
    }
    const entries = keys.map((k) => epStatuses[k]).filter((e) => e && typeof e === "object");
    if (entries.length === 0 || entries.some((e) => e.ok === true)) return "";
    const reasons = [];
    const seen = new Set();
    for (const e of entries) {
      const rawErr = String(e.error || "").trim();
      let label = "";
      if (/404\s*not\s*found/i.test(rawErr)) {
        label = "当前车型网关未开放该接口（404）";
      } else if (/method not supported|method not allowed/i.test(rawErr)) {
        label = "接口请求方式不兼容";
      } else if (rawErr) {
        label = rawErr.slice(0, 80);
      } else {
        label = "接口未返回有效数据";
      }
      if (!seen.has(label)) {
        seen.add(label);
        reasons.push(label);
      }
    }
    return reasons.length > 0 ? `暂无数据：${reasons.join("；")}。` : "";
  }

  function makeExtScrollList(items, renderItemFn) {
    const list = document.createElement("div");
    list.className = "ext-scroll-list";
    for (const item of items) {
      const node = renderItemFn(item);
      if (node) list.append(node);
    }
    return list.children.length > 0 ? list : null;
  }

  function makeExtListItem(titleText, metaText, bodyText, pills = []) {
    const row = document.createElement("div");
    row.className = "ext-item";
    const head = document.createElement("div");
    head.className = "ext-item-head";
    const title = document.createElement("strong");
    title.textContent = titleText || "记录";
    head.append(title);
    if (Array.isArray(pills) && pills.length > 0) {
      const pillGroup = document.createElement("div");
      pillGroup.className = "btn-row";
      pillGroup.style.gap = "0.3rem";
      for (const p of pills) {
        if (!p || !p.text) continue;
        const badge = document.createElement("span");
        badge.className = `pill ${p.cls || ""}`.trim();
        badge.textContent = p.text;
        pillGroup.append(badge);
      }
      if (pillGroup.children.length > 0) head.append(pillGroup);
    }
    row.append(head);
    if (metaText) {
      const meta = document.createElement("div");
      meta.className = "hint tnum";
      meta.textContent = metaText;
      row.append(meta);
    }
    if (bodyText) {
      const body = document.createElement("p");
      body.className = "ext-item-body";
      body.textContent = bodyText;
      row.append(body);
    }
    return row;
  }

  function extractExtArray(val, ...keys) {
    if (Array.isArray(val)) return val;
    if (!val || typeof val !== "object") return [];
    for (const k of [...keys, "list", "records", "rows", "items", "data"]) {
      if (Array.isArray(val[k])) return val[k];
    }
    return [];
  }

  function safeHttpsUrl(raw) {
    if (typeof raw !== "string") return "";
    const trimmed = raw.trim();
    if (!trimmed) return "";
    try {
      const u = new URL(trimmed);
      return u.protocol === "https:" ? u.href : "";
    } catch {
      return "";
    }
  }

  function createExtJsonCard(title, data, summaryPairs = [], extraOpts = {}) {
    const opts = extraOpts && typeof extraOpts === "object" ? extraOpts : {};
    const bodyNodes = Array.isArray(opts.bodyNodes) ? opts.bodyNodes.filter(Boolean) : [];
    const emptyNote = opts.emptyNote || "";
    const jsonSummaryLabel = opts.jsonSummaryLabel || "查看原始字段 JSON";

    const card = document.createElement("article");
    card.className = "vehicle-item-card";
    const h = document.createElement("h4");
    h.textContent = title;
    card.append(h);

    const validPairs = (Array.isArray(summaryPairs) ? summaryPairs : []).filter(
      (pair) => Array.isArray(pair) && pair[1] !== undefined && pair[1] !== null && String(pair[1]).trim() !== ""
    );
    const dataHasContent = hasMeaningfulValue(data);

    if (validPairs.length === 0 && bodyNodes.length === 0 && !dataHasContent) {
      const p = document.createElement("p");
      p.className = "hint";
      p.style.margin = "0";
      p.textContent = emptyNote || "暂无数据（车型可能不支持或接口未返回）。";
      card.append(p);
      return card;
    }

    if (validPairs.length > 0) {
      const dl = document.createElement("dl");
      dl.className = "vehicle-kv-grid";
      for (const [k, v, extraCls] of validPairs) {
        const item = document.createElement("div");
        item.className = "vehicle-kv-item";
        const dt = document.createElement("dt");
        dt.textContent = k;
        const dd = document.createElement("dd");
        if (extraCls) dd.className = extraCls;
        dd.textContent = typeof v === "object" ? JSON.stringify(v).slice(0, 160) : String(v);
        item.append(dt, dd);
        dl.append(item);
      }
      card.append(dl);
    }

    for (const node of bodyNodes) {
      card.append(node);
    }

    if (dataHasContent) {
      const det = document.createElement("details");
      det.className = "ext-json-details";
      const sum = document.createElement("summary");
      sum.textContent = jsonSummaryLabel;
      const pre = document.createElement("pre");
      pre.className = "ext-json-pre";
      const fullText = JSON.stringify(data, null, 2);
      const limit = 16000;
      pre.textContent = fullText.length > limit
        ? `${fullText.slice(0, limit)}\n…（已截断显示，完整共 ${fullText.length} 字符）`
        : fullText;
      det.append(sum, pre);
      card.append(det);
    }
    return card;
  }

  function renderRankingsCard(container, rankings, epStatuses = {}) {
    if (!container) return;
    container.replaceChildren();
    const cleaned = rankings && typeof rankings === "object" ? rankings : null;
    const summary = [];
    if (cleaned) {
      if (hasMeaningfulValue(cleaned.mileage)) summary.push(["里程排行", cleaned.mileage]);
      if (hasMeaningfulValue(cleaned.fuel_consumption)) summary.push(["油耗排行", cleaned.fuel_consumption]);
      if (hasMeaningfulValue(cleaned.electricity_consumption)) summary.push(["电耗排行", cleaned.electricity_consumption]);
    }
    const emptyNote = summarizeEndpointErrors(epStatuses, [
      "gric_rank_mileage",
      "gric_rank_fuel",
      "gric_rank_electricity",
    ]);
    if (!hasMeaningfulValue(cleaned) && !emptyNote) {
      container.hidden = true;
      return;
    }
    container.hidden = false;
    container.append(createExtJsonCard("能耗与里程排行", cleaned, summary, { emptyNote }));
  }

  function renderChargingExtendedPanel(container, charging, epStatuses = {}) {
    if (!container) return;
    container.replaceChildren();
    if (!charging || typeof charging !== "object") {
      renderExtendedTabPlaceholder(container, "暂未获取到充电预约与目标 SOC 配置（请确认已配置 GRIC 密钥并抓取完整车辆参数）。");
      return;
    }
    const grid = document.createElement("div");
    grid.className = "vehicle-grid";
    const soc = charging.target_soc ?? charging.latest_soc;
    const dischargeSoc = charging.discharge_soc ?? charging.latest_discharge_soc;
    const compactObj = (obj) => {
      const out = {};
      for (const [k, v] of Object.entries(obj)) {
        if (hasMeaningfulValue(v)) out[k] = v;
      }
      return Object.keys(out).length > 0 ? out : null;
    };

    const socPairs = [
      ["目标充电 SOC", formatSocTargetPct(soc) || "未设置", "tnum"],
      ["目标 SOC 更新时间", soc && typeof soc === "object" ? formatCompactDateTime(soc.socTime) : "", "tnum"],
      ["放电截止 SOC", formatSocTargetPct(dischargeSoc) || "未设置", "tnum"],
      ["放电阈值更新时间", dischargeSoc && typeof dischargeSoc === "object" ? formatCompactDateTime(dischargeSoc.socTime) : "", "tnum"],
    ];

    const cp = charging.charging_plan ?? charging.charging_plans;
    const oncePlan = charging.once_charging_plan ?? charging.once_plan;
    const bc = charging.booking_charge;
    const chargePlanCombined = compactObj({
      charging_plan: cp,
      once_charging_plan: oncePlan,
      booking_charge: bc,
    });
    const chargePlanPairs = [];
    const chargeBodyNodes = [];
    if (cp && typeof cp === "object") {
      const cmdLabel = cp.command === "start" ? "已启用" : cp.command === "stop" ? "已关闭" : (cp.command || "");
      chargePlanPairs.push(["定时充电状态", cmdLabel]);
      if (cp.startTime && cp.endTime) {
        chargePlanPairs.push(["充电时段", `${cp.startTime} ~ ${cp.endTime}`, "tnum"]);
      }
      if (cp.scheduledTime) chargePlanPairs.push(["预约时间", cp.scheduledTime, "tnum"]);
      if (Array.isArray(cp.scheduleList)) {
        chargePlanPairs.push(["周期日程数", `${cp.scheduleList.length} 条`, "tnum"]);
      }
    }
    if (bc && typeof bc === "object") {
      if (typeof bc.priorityToSoc === "boolean") {
        chargePlanPairs.push(["优先充至目标 SOC", fmtBoolZh(bc.priorityToSoc)]);
      }
      const slots = Array.isArray(bc.settings) ? bc.settings : [];
      const slotList = makeExtScrollList(slots, (slot) => {
        if (!slot || typeof slot !== "object") return null;
        const enabled = Number(slot.sts) === 1 || slot.sts === true;
        return makeExtListItem(
          `预约槽 #${slot.id ?? "--"}`,
          `${slot.startTime || "--"} ~ ${slot.endTime || "--"}`,
          "",
          [{ text: enabled ? "启用" : "未启用", cls: enabled ? "pill-success" : "" }]
        );
      });
      if (slotList) chargeBodyNodes.push(slotList);
    }

    const tp = charging.travel_plan;
    const vtm = charging.booking_vtm;
    const travelCombined = compactObj({
      travel_plan: tp,
      booking_vtm: vtm,
    });
    const travelPairs = [];
    const travelBodyNodes = [];
    if (tp && typeof tp === "object") {
      const cmdLabel = tp.command === "start" ? "已启用" : tp.command === "stop" ? "已关闭" : (tp.command || "");
      travelPairs.push(["出行计划状态", cmdLabel]);
      if (tp.ac !== undefined && tp.ac !== "") {
        travelPairs.push(["预调空调", String(tp.ac) === "true" ? "开启" : "关闭"]);
      }
      if (tp.btActive !== undefined && tp.btActive !== "") {
        travelPairs.push(["电池预热", String(tp.btActive) === "true" ? "开启" : "关闭"]);
      }
      if (tp.scheduledTime) travelPairs.push(["单次预约时间", tp.scheduledTime, "tnum"]);
      const schedules = Array.isArray(tp.scheduleList) ? tp.scheduleList : [];
      if (schedules.length > 0) {
        const badgeRow = document.createElement("div");
        badgeRow.className = "badge-row";
        for (const sc of schedules) {
          if (!sc || typeof sc !== "object") continue;
          const active = String(sc.timerActivation) === "1" || sc.timerActivation === true;
          const pill = document.createElement("span");
          pill.className = `pill tnum ${active ? "pill-success" : ""}`.trim();
          pill.textContent = `${formatWeekdayZh(sc.day)} ${sc.startTime || "--"}${active ? "（已启用）" : "（停用）"}`;
          badgeRow.append(pill);
        }
        if (badgeRow.children.length > 0) travelBodyNodes.push(badgeRow);
      }
    }

    grid.append(
      createExtJsonCard(
        "目标 SOC 与放电阈值",
        compactObj({ target_soc: soc, discharge_soc: dischargeSoc }),
        socPairs,
        {
          emptyNote: summarizeEndpointErrors(epStatuses, [
            "gric_charge_latest_soc",
            "gric_charge_latest_discharge_soc",
          ]),
        }
      ),
      createExtJsonCard("充电计划与预约", chargePlanCombined, chargePlanPairs, {
        bodyNodes: chargeBodyNodes,
        emptyNote: summarizeEndpointErrors(epStatuses, [
          "gric_charge_plan_new",
          "gric_charge_once_plan",
          "gric_charge_booking",
        ]),
      }),
      createExtJsonCard("出行计划与 VTM 预约", travelCombined, travelPairs, {
        bodyNodes: travelBodyNodes,
        emptyNote: summarizeEndpointErrors(epStatuses, [
          "gric_charge_travel_plan",
          "gric_charge_booking_vtm",
        ]),
      })
    );
    container.append(grid);
  }

  function renderGuardExtendedPanel(container, gricExt, epStatuses = {}) {
    if (!container) return;
    container.replaceChildren();
    if (!gricExt || typeof gricExt !== "object") {
      renderExtendedTabPlaceholder(container, "暂未获取到车机与安防数据。");
      return;
    }
    const grid = document.createElement("div");
    grid.className = "vehicle-grid";

    // 1. 电源模式与桌面组件
    const pm = gricExt.power_mode;
    const ws = gricExt.widget_status;
    const pmPairs = [];
    if (hasMeaningfulValue(pm)) {
      pmPairs.push(["电源模式", typeof pm === "object" ? (pm.powerMode ?? JSON.stringify(pm)) : String(pm)]);
    }
    if (ws && typeof ws === "object") {
      for (const [k, v] of Object.entries(ws).slice(0, 4)) {
        if (hasMeaningfulValue(v) && typeof v !== "object") pmPairs.push([k, String(v)]);
      }
    }

    // 2. 车机流量信息
    const flow = gricExt.flow;
    const flowPairs = [];
    if (flow && typeof flow === "object") {
      if (flow.remainFlow !== undefined && flow.remainFlow !== "") flowPairs.push(["剩余流量", String(flow.remainFlow), "tnum"]);
      if (flow.totalFlow !== undefined && flow.totalFlow !== "") flowPairs.push(["总流量", String(flow.totalFlow), "tnum"]);
      if (flow.usedFlow !== undefined && flow.usedFlow !== "") flowPairs.push(["已用流量", String(flow.usedFlow), "tnum"]);
      if (flow.remainMb !== undefined && flow.remainMb !== "") flowPairs.push(["剩余流量", `${flow.remainMb} MB`, "tnum"]);
      if (Array.isArray(flow.listFlow)) flowPairs.push(["流量包数", `${flow.listFlow.length} 个`, "tnum"]);
    }

    // 3. OTA 车机版本与检测
    const ota = gricExt.ota && typeof gricExt.ota === "object" ? gricExt.ota : null;
    const otaVer = ota && ota.version && typeof ota.version === "object" ? ota.version : null;
    const otaApp = ota && ota.check_app && typeof ota.check_app === "object" ? ota.check_app : null;
    const otaSet = ota && ota.setting && typeof ota.setting === "object" ? ota.setting : null;
    const otaPairs = [];
    const otaBodyNodes = [];
    if (otaVer) {
      const curVer = otaVer.currentVehicleVersion?.displayVersion || otaVer.currentVersion || "";
      const tgtVer = otaVer.targetVehicleVersion?.displayVersion || "";
      if (curVer) otaPairs.push(["当前车机版本", curVer, "mono"]);
      if (tgtVer) otaPairs.push(["目标版本", tgtVer, "mono"]);
      if (otaVer.hasNewAssignment === true) otaPairs.push(["新版本检测", "发现新版本"]);
      else if (otaVer.hasNewAssignment === false) otaPairs.push(["新版本检测", "已是最新"]);
      if (otaVer.synchronizeStatus) otaPairs.push(["云端同步状态", String(otaVer.synchronizeStatus)]);
      const notes = otaVer.currentVehicleVersion?.bssPackageReleaseNotes;
      if (Array.isArray(notes) && notes.length > 0) {
        const picked =
          notes.find((n) => n && /cn-GB|zh-CN|zh/i.test(String(n.language || ""))) ||
          notes.find((n) => n && String(n.language || "").toLowerCase() === "default") ||
          notes[0];
        const noteText = picked && (picked.releaseNote || picked.note || picked.content || picked.text || "");
        if (noteText) {
          const det = document.createElement("details");
          det.className = "ext-json-details";
          const sum = document.createElement("summary");
          sum.textContent = "查看当前版本更新说明";
          const pre = document.createElement("pre");
          pre.className = "ext-json-pre";
          pre.textContent = String(noteText).slice(0, 8000);
          det.append(sum, pre);
          otaBodyNodes.push(det);
        }
      }
    }
    if (otaSet) {
      if (typeof otaSet.autoDownload === "boolean") otaPairs.push(["自动下载", fmtBoolZh(otaSet.autoDownload)]);
      if (typeof otaSet.autoInstallation === "boolean") {
        const instVal = otaSet.autoInstallation
          ? (otaSet.autoInstallationTime ? `开启（${otaSet.autoInstallationTime}）` : "开启")
          : "关闭";
        otaPairs.push(["自动安装", instVal]);
      }
      if (typeof otaSet.autoSync === "boolean") otaPairs.push(["自动同步", fmtBoolZh(otaSet.autoSync)]);
      if (typeof otaSet.nightInstallation === "boolean") otaPairs.push(["夜间安装", fmtBoolZh(otaSet.nightInstallation)]);
    }
    const appSupport = otaApp?.isSupportApp ?? otaSet?.isSupportApp;
    if (typeof appSupport === "boolean") {
      otaPairs.push(["App 远程 OTA", fmtBoolZh(appSupport)]);
    }

    // 4. 车联消息列表
    const cm = gricExt.car_messages;
    const cmList = extractExtArray(cm);
    const cmPairs = [];
    const cmBodyNodes = [];
    if (cm && typeof cm === "object" && (cm.total !== undefined || cmList.length > 0)) {
      const totalCnt = cm.total ?? cmList.length;
      const unreadCnt = cmList.filter((m) => m && m.read === false).length;
      cmPairs.push(["消息总数", `${totalCnt} 条`, "tnum"]);
      cmPairs.push(["本页加载", `${cmList.length} 条`, "tnum"]);
      cmPairs.push(["本页未读", `${unreadCnt} 条`, "tnum"]);
      const scroll = makeExtScrollList(cmList.slice(0, 40), (m) => {
        if (!m || typeof m !== "object") return null;
        const pills = [];
        if (m.messageType) pills.push({ text: String(m.messageType), cls: "pill-brand" });
        if (m.read === false) pills.push({ text: "未读", cls: "pill-warning" });
        else if (m.read === true) pills.push({ text: "已读" });
        return makeExtListItem(
          m.title || "车联消息",
          formatCompactDateTime(m.messageTimeStamp || m.createTime || m.sendTime),
          m.content ? String(m.content).slice(0, 300) : "",
          pills
        );
      });
      if (scroll) cmBodyNodes.push(scroll);
    }

    // 5. 驻车拍照与哨兵影像
    const sentinel = gricExt.sentinel && typeof gricExt.sentinel === "object" ? gricExt.sentinel : null;
    const sParking = sentinel ? extractExtArray(sentinel.parking_pics, "pics", "photos", "picList") : [];
    const sEvents = sentinel ? extractExtArray(sentinel.alarm_events, "events", "videos") : [];
    const sPhotos = sentinel ? extractExtArray(sentinel.photos, "pics", "photos", "picList") : [];
    const sFiles = sentinel ? extractExtArray(sentinel.files, "files", "videos") : [];
    const sPairs = [];
    const sBodyNodes = [];
    const isVideoUrl = (u) => /\.(?:mp4|mov|m3u8|webm|ts)(?:[?#]|$)/i.test(String(u || ""));

    const normalizedMedia = [];
    const pushMediaGroup = (items, defaultTag) => {
      for (const it of items) {
        if (normalizedMedia.length >= 24) return;
        if (typeof it === "string") {
          const safeU = safeHttpsUrl(it);
          if (!safeU) continue;
          const isVid = isVideoUrl(safeU) || defaultTag === "录像文件";
          const tag = defaultTag === "哨兵照片" && /PARKING/i.test(safeU) ? "驻车拍照" : defaultTag;
          normalizedMedia.push({
            tag,
            title: tag,
            timeText: "",
            imgUrl: isVid ? "" : safeU,
            videoUrl: isVid ? safeU : "",
            extraType: "",
          });
          continue;
        }
        if (!it || typeof it !== "object") continue;
        const rawName = String(it.picName || it.fileName || it.name || it.eventType || it.alarmType || "");
        const imgUrl = [
          it.coverUrl,
          it.thumbUrl,
          it.thumbnailUrl,
          it.picUrl,
          it.alarmImageUrl,
          it.imageUrl,
          it.imgUrl,
          it.fileUrl,
          it.url,
          it.picPath,
          it.ossUrl,
        ]
          .map((cand) => safeHttpsUrl(cand))
          .find((u) => u && !isVideoUrl(u)) || "";
        const videoUrl = [
          it.alarmVideoUrl,
          it.videoUrl,
          ...(isVideoUrl(it.fileUrl) || defaultTag === "录像文件" ? [it.fileUrl] : []),
          ...(isVideoUrl(it.url) || defaultTag === "录像文件" ? [it.url] : []),
        ]
          .map((cand) => safeHttpsUrl(cand))
          .find(Boolean) || "";
        const tag = defaultTag === "哨兵照片" && (/PARKING/i.test(imgUrl) || /PARKING/i.test(rawName))
          ? "驻车拍照"
          : defaultTag;
        normalizedMedia.push({
          tag,
          title: rawName || tag,
          timeText: formatCompactDateTime(it.createTime || it.alarmTime || it.shootTime || it.eventTime || it.timestamp),
          imgUrl,
          videoUrl,
          extraType: it.type ? String(it.type) : "",
        });
      }
    };
    pushMediaGroup(sParking, "驻车拍照");
    pushMediaGroup(sEvents, "哨兵告警");
    pushMediaGroup(sPhotos, "哨兵照片");
    pushMediaGroup(sFiles, "录像文件");

    const tagCounts = { 驻车拍照: 0, 哨兵告警: 0, 哨兵照片: 0, 录像文件: 0 };
    for (const m of normalizedMedia) {
      if (Object.prototype.hasOwnProperty.call(tagCounts, m.tag)) tagCounts[m.tag] += 1;
    }
    if (tagCounts.驻车拍照 > 0) sPairs.push(["驻车拍照", `${tagCounts.驻车拍照} 张`, "tnum"]);
    if (tagCounts.哨兵告警 > 0) sPairs.push(["哨兵告警", `${tagCounts.哨兵告警} 条`, "tnum"]);
    if (tagCounts.哨兵照片 > 0) sPairs.push(["哨兵照片", `${tagCounts.哨兵照片} 张`, "tnum"]);
    if (tagCounts.录像文件 > 0) sPairs.push(["录像文件", `${tagCounts.录像文件} 个`, "tnum"]);

    const visualItems = normalizedMedia.filter((m) => m.imgUrl || m.videoUrl);
    const metaOnlyItems = normalizedMedia.filter((m) => !m.imgUrl && !m.videoUrl);
    if (visualItems.length > 0) {
      const thumbGrid = document.createElement("div");
      thumbGrid.className = "photo-thumb-grid";
      for (const m of visualItems) {
        const card = document.createElement("div");
        card.className = "photo-thumb-card";
        if (m.imgUrl) {
          const link = document.createElement("a");
          link.className = "photo-thumb-link";
          link.href = m.imgUrl;
          link.target = "_blank";
          link.rel = "noopener noreferrer";
          const img = document.createElement("img");
          img.className = "photo-thumb-img";
          img.src = m.imgUrl;
          img.alt = String(m.title || m.tag);
          img.loading = "lazy";
          img.referrerPolicy = "no-referrer";
          link.append(img);
          card.append(link);
        }
        const meta = document.createElement("div");
        meta.className = "photo-thumb-meta";
        const pill = document.createElement("span");
        pill.className = m.tag === "哨兵告警" ? "pill pill-warning" : "pill pill-brand";
        pill.style.alignSelf = "flex-start";
        pill.textContent = m.tag;
        meta.append(pill);
        const titleEl = document.createElement("strong");
        titleEl.textContent = String(m.title || m.tag);
        meta.append(titleEl);
        if (m.timeText) {
          const timeEl = document.createElement("span");
          timeEl.className = "hint tnum";
          timeEl.textContent = m.timeText;
          meta.append(timeEl);
        }
        const actions = document.createElement("div");
        actions.className = "photo-thumb-actions";
        if (m.imgUrl) {
          const orig = document.createElement("a");
          orig.href = m.imgUrl;
          orig.target = "_blank";
          orig.rel = "noopener noreferrer";
          orig.textContent = "查看原图";
          actions.append(orig);
        }
        if (m.videoUrl) {
          const vid = document.createElement("a");
          vid.href = m.videoUrl;
          vid.target = "_blank";
          vid.rel = "noopener noreferrer";
          vid.textContent = "查看录像";
          actions.append(vid);
        }
        if (actions.children.length > 0) meta.append(actions);
        card.append(meta);
        thumbGrid.append(card);
      }
      sBodyNodes.push(thumbGrid);
      if (tagCounts.哨兵告警 === 0 && tagCounts.录像文件 === 0) {
        const videoNote = document.createElement("p");
        videoNote.className = "hint";
        videoNote.style.margin = "0.45rem 0 0";
        videoNote.textContent = "当前未发现云端哨兵告警录像（哨兵视频仅在车端触发告警并上传云端后才会显示；部分车型需先在领克 App 中触发车端上传）。";
        sBodyNodes.push(videoNote);
      }
    }
    if (metaOnlyItems.length > 0) {
      const scroll = makeExtScrollList(metaOnlyItems, (m) => {
        const pills = [{ text: m.tag, cls: m.tag === "哨兵告警" ? "pill-warning" : "" }];
        if (m.extraType) pills.push({ text: m.extraType });
        return makeExtListItem(m.title, m.timeText, "", pills);
      });
      if (scroll) sBodyNodes.push(scroll);
    }

    // 6. 电子围栏列表
    const fences = gricExt.fences;
    const fenceList = extractExtArray(fences);
    const fPairs = [];
    const fBodyNodes = [];
    if (fenceList.length > 0) {
      fPairs.push(["围栏数量", `${fenceList.length} 个`, "tnum"]);
      const scroll = makeExtScrollList(fenceList.slice(0, 30), (fc) => {
        if (!fc || typeof fc !== "object") return null;
        const on = fc.enable === true || fc.enable === 1 || fc.status === 1;
        return makeExtListItem(
          fc.name || fc.centerName || "电子围栏",
          [
            fc.centerName && fc.centerName !== fc.name ? fc.centerName : "",
            fc.radius !== undefined ? `半径 ${fc.radius} m` : "",
          ].filter(Boolean).join(" · "),
          "",
          fc.enable !== undefined || fc.status !== undefined
            ? [{ text: on ? "已启用" : "未启用", cls: on ? "pill-success" : "" }]
            : []
        );
      });
      if (scroll) fBodyNodes.push(scroll);
    }

    // 7. 车辆能力集与权限
    const caps = gricExt.capabilities;
    const perms = gricExt.permissions;
    const capPairs = [];
    const capBodyNodes = [];
    if (caps && typeof caps === "object") {
      const capCount = Array.isArray(caps) ? caps.length : Object.keys(caps).length;
      capPairs.push(["已启用能力总数", `${capCount} 项`, "tnum"]);
      if (!Array.isArray(caps)) {
        if (caps.C_ZAF_9) {
          const rangeText = String(caps.C_ZAF_9).replace(",", " ~ ");
          capPairs.push(["空调温度区间", `${rangeText} °C`, "tnum"]);
        }
        if (caps.T_DK_1 !== undefined && caps.T_DK_1 !== "") {
          capPairs.push(["数字钥匙额度", `${caps.T_DK_1} 把`, "tnum"]);
        }
        if (caps.S_SHARE_1 !== undefined && caps.S_SHARE_1 !== "") {
          capPairs.push(["车辆分享额度", `${caps.S_SHARE_1} 次`, "tnum"]);
        }
        if (caps.V_OTA_1 !== undefined && caps.V_OTA_1 !== "") {
          capPairs.push(["支持 OTA", String(caps.V_OTA_1).toUpperCase() === "Y" ? "支持" : String(caps.V_OTA_1)]);
        }
        if (caps.V_LOCATION_1 !== undefined && caps.V_LOCATION_1 !== "") {
          capPairs.push(["支持车联定位", String(caps.V_LOCATION_1).toUpperCase() === "Y" ? "支持" : String(caps.V_LOCATION_1)]);
        }
      }
    }
    const permArr = Array.isArray(perms) ? perms : [];
    if (permArr.length > 0) {
      const permLabels = {
        "digital-key": "数字钥匙",
        "remote-control": "远程车控",
        "view-vehicle-location": "查看车辆位置",
      };
      const badgeRow = document.createElement("div");
      badgeRow.className = "badge-row";
      for (const p of permArr) {
        const key = String(p || "");
        if (!key) continue;
        const badge = document.createElement("span");
        badge.className = "pill pill-brand";
        badge.textContent = permLabels[key] ? `${permLabels[key]} (${key})` : key;
        badgeRow.append(badge);
      }
      if (badgeRow.children.length > 0) capBodyNodes.push(badgeRow);
    }

    grid.append(
      createExtJsonCard(
        "电源模式与桌面组件",
        hasMeaningfulValue({ power_mode: pm, widget_status: ws }) ? { power_mode: pm, widget_status: ws } : null,
        pmPairs,
        { emptyNote: summarizeEndpointErrors(epStatuses, ["gric_power_mode", "gric_widget_status"]) }
      ),
      createExtJsonCard("车机流量信息", hasMeaningfulValue(flow) ? flow : null, flowPairs, {
        emptyNote: summarizeEndpointErrors(epStatuses, ["gric_flow"]) || "暂无数据（当前车型未返回车机流量包）。",
      }),
      createExtJsonCard("OTA 车机版本与检测", hasMeaningfulValue(ota) ? ota : null, otaPairs, {
        bodyNodes: otaBodyNodes,
        emptyNote: summarizeEndpointErrors(epStatuses, ["gric_ota_version", "gric_ota_check_app", "gric_ota_setting"]),
      }),
      createExtJsonCard("车联消息列表", hasMeaningfulValue(cm) ? cm : null, cmPairs, {
        bodyNodes: cmBodyNodes,
        emptyNote: summarizeEndpointErrors(epStatuses, ["gric_car_message_list"]),
      }),
      createExtJsonCard("驻车拍照与哨兵影像", hasMeaningfulValue(sentinel) ? sentinel : null, sPairs, {
        bodyNodes: sBodyNodes,
        emptyNote:
          summarizeEndpointErrors(epStatuses, [
            "gric_parking_pics",
            "gric_sentinel_events",
            "gric_sentinel_photos",
            "gric_sentinel_files",
          ]) || "暂无驻车拍照或哨兵影像记录。",
      }),
      createExtJsonCard("电子围栏列表", hasMeaningfulValue(fences) ? fences : null, fPairs, {
        bodyNodes: fBodyNodes,
        emptyNote: summarizeEndpointErrors(epStatuses, ["gric_fences"]),
      }),
      createExtJsonCard(
        "车辆能力集与权限",
        hasMeaningfulValue({ capabilities: caps, permissions: perms }) ? { capabilities: caps, permissions: perms } : null,
        capPairs,
        {
          bodyNodes: capBodyNodes,
          emptyNote: summarizeEndpointErrors(epStatuses, ["gric_capabilities", "gric_permissions"]),
        }
      )
    );
    container.append(grid);
  }

  function renderCabinExtendedPanel(container, gricExt, extDirect, epStatuses = {}) {
    if (!container) return;
    container.replaceChildren();
    const grid = document.createElement("div");
    grid.className = "vehicle-grid";

    // 1. 座舱舒适（过滤空冷暖箱骨架）
    const rawCabin = gricExt && gricExt.cabin && typeof gricExt.cabin === "object" ? gricExt.cabin : null;
    const cabinClean = {};
    if (rawCabin) {
      for (const [k, v] of Object.entries(rawCabin)) {
        if (k === "fridge" && isEmptyFridgeSkeleton(v)) continue;
        if (hasMeaningfulValue(v)) cabinClean[k] = v;
      }
    }
    const cabinHasData = Object.keys(cabinClean).length > 0;
    const cabinPairs = [];
    if (cabinHasData) {
      if (cabinClean.climate_schedules !== undefined) {
        const arr = extractExtArray(cabinClean.climate_schedules);
        cabinPairs.push(["空调预约数", `${arr.length} 条`, "tnum"]);
      }
      if (cabinClean.smart_temp !== undefined) cabinPairs.push(["智能温控", cabinClean.smart_temp]);
      if (cabinClean.temperature_pattern !== undefined) cabinPairs.push(["温控模式", cabinClean.temperature_pattern]);
      if (cabinClean.fragrance !== undefined) cabinPairs.push(["香氛状态", cabinClean.fragrance]);
      if (cabinClean.fridge !== undefined) cabinPairs.push(["车载冷暖箱", cabinClean.fridge]);
      if (cabinClean.freezer !== undefined) cabinPairs.push(["冷冻箱", cabinClean.freezer]);
      if (cabinClean.oxygen_supply !== undefined) cabinPairs.push(["供氧状态", cabinClean.oxygen_supply]);
      if (cabinClean.ai_climate !== undefined) cabinPairs.push(["AI 空调", cabinClean.ai_climate]);
    }

    // 2. 数字钥匙
    const dk = gricExt && gricExt.digital_keys && typeof gricExt.digital_keys === "object" ? gricExt.digital_keys : null;
    const dkbsList = dk ? extractExtArray(dk.dkbs_keys) : [];
    const cccList = dk ? extractExtArray(dk.ccc_keys, "shareDigitalKeyList") : [];
    const bksList = dk ? extractExtArray(dk.bks_keys) : [];
    const slotsRaw = dk ? dk.remaining_slots : null;
    const slotsVal = slotsRaw && typeof slotsRaw === "object"
      ? (slotsRaw.remainingSlotQuantity ?? slotsRaw.remaining ?? null)
      : slotsRaw;
    const dkPairs = [];
    const dkBodyNodes = [];
    if (dkHasAny(dkbsList, cccList, bksList, slotsVal)) {
      if (dkbsList.length > 0) dkPairs.push(["DKBS 钥匙数", `${dkbsList.length} 把`, "tnum"]);
      if (cccList.length > 0) dkPairs.push(["CCC 钥匙数", `${cccList.length} 把`, "tnum"]);
      if (bksList.length > 0) dkPairs.push(["BKS 钥匙数", `${bksList.length} 把`, "tnum"]);
      if (slotsVal !== null && slotsVal !== undefined && slotsVal !== "") {
        dkPairs.push(["剩余钥匙槽位", `${slotsVal} 个`, "tnum"]);
      }
      const allKeys = [...dkbsList, ...cccList, ...bksList].slice(0, 30);
      const scroll = makeExtScrollList(allKeys, (k) => {
        if (!k || typeof k !== "object") return null;
        return makeExtListItem(
          k.name || k.keyName || k.nickName || k.deviceName || k.keyId || k.dkId || "数字钥匙",
          formatCompactDateTime(k.createTime || k.updateTime),
          "",
          k.dkStatus !== undefined || k.status !== undefined
            ? [{ text: String(k.dkStatus ?? k.status) }]
            : []
        );
      });
      if (scroll) dkBodyNodes.push(scroll);
    }

    // 3. 车辆授权分享与历史
    const vs = gricExt && gricExt.vehicle_shares && typeof gricExt.vehicle_shares === "object" ? gricExt.vehicle_shares : null;
    const shareList = vs ? extractExtArray(vs.share_list) : [];
    const shareHist = vs ? extractExtArray(vs.share_histories) : [];
    const shareCount = vs && vs.share_count !== null && vs.share_count !== undefined
      ? (typeof vs.share_count === "object" ? (vs.share_count.count ?? vs.share_count.total ?? vs.share_count) : vs.share_count)
      : null;
    const sharePairs = [];
    const shareBodyNodes = [];
    if (shareCount !== null || shareList.length > 0 || shareHist.length > 0) {
      if (shareCount !== null && shareCount !== "") sharePairs.push(["当前有效分享数", `${shareCount} 人`, "tnum"]);
      if (shareList.length > 0) sharePairs.push(["分享列表", `${shareList.length} 条`, "tnum"]);
      if (shareHist.length > 0) sharePairs.push(["历史分享", `${shareHist.length} 条`, "tnum"]);
      const mergedShares = [...shareList, ...shareHist].slice(0, 30);
      const scroll = makeExtScrollList(mergedShares, (sh) => {
        if (!sh || typeof sh !== "object") return null;
        return makeExtListItem(
          sh.toUserName || sh.userName || sh.toUserPhone || sh.shareId || "车辆分享",
          [
            sh.startTime ? `开始 ${formatCompactDateTime(sh.startTime)}` : "",
            sh.endTime ? `结束 ${formatCompactDateTime(sh.endTime)}` : "",
          ].filter(Boolean).join(" · "),
          "",
          sh.shareStatus !== undefined ? [{ text: String(sh.shareStatus) }] : []
        );
      });
      if (scroll) shareBodyNodes.push(scroll);
    }

    // 4. 站内消息与经销商档案
    const directObj = extDirect && typeof extDirect === "object" ? extDirect : null;
    const simDetail = directObj && directObj.sim_cert_detail && typeof directObj.sim_cert_detail === "object"
      ? directObj.sim_cert_detail
      : null;
    const mallMsgs = directObj ? extractExtArray(directObj.mall_messages) : [];
    const dealers = directObj ? extractExtArray(directObj.order_dealers) : [];
    const directPairs = [];
    const directBodyNodes = [];
    if (simDetail) {
      if (simDetail.vehicleName || simDetail.categoryName) {
        directPairs.push(["实名车型", simDetail.vehicleName || simDetail.categoryName]);
      }
      if (simDetail.colorName) directPairs.push(["外观颜色", simDetail.colorName]);
      if (simDetail.authResult) directPairs.push(["认证结果", simDetail.authResult]);
      if (simDetail.authDate) directPairs.push(["认证时间", formatCompactDateTime(simDetail.authDate), "tnum"]);
      if (simDetail.ownerInfo && typeof simDetail.ownerInfo === "object") {
        if (simDetail.ownerInfo.name) directPairs.push(["实名车主", simDetail.ownerInfo.name]);
        if (simDetail.ownerInfo.idNo) directPairs.push(["证件号", simDetail.ownerInfo.idNo, "mono"]);
      }
    }
    if (mallMsgs.length > 0) {
      directPairs.push(["站内消息数", `${mallMsgs.length} 条`, "tnum"]);
      const scroll = makeExtScrollList(mallMsgs.slice(0, 30), (msg) => {
        if (!msg || typeof msg !== "object") return null;
        return makeExtListItem(
          msg.title || "站内消息",
          [msg.senderName || "", formatCompactDateTime(msg.sendTime)].filter(Boolean).join(" · "),
          msg.content ? String(msg.content).slice(0, 300) : ""
        );
      });
      if (scroll) directBodyNodes.push(scroll);
    }
    if (dealers.length > 0) {
      directPairs.push(["关联经销商数", `${dealers.length} 家`, "tnum"]);
      const dNames = dealers
        .slice(0, 10)
        .map((d) => (d && typeof d === "object" ? (d.dealerName || d.name || "") : ""))
        .filter(Boolean);
      if (dNames.length > 0) {
        const note = document.createElement("p");
        note.className = "ext-card-note";
        note.textContent = `经销商：${dNames.join("、")}`;
        directBodyNodes.push(note);
      }
    }

    grid.append(
      createExtJsonCard("座舱舒适（空调预约/香氛/冷暖箱/供氧）", cabinHasData ? cabinClean : null, cabinPairs, {
        emptyNote: "当前车型未配备或暂无座舱舒适扩展数据（香氛 / 冷暖箱 / 供氧 / AI 空调）。",
      }),
      createExtJsonCard("数字钥匙（蓝牙/NFC/CCC 与余量）", hasMeaningfulValue(dk) ? dk : null, dkPairs, {
        bodyNodes: dkBodyNodes,
        emptyNote: summarizeEndpointErrors(epStatuses, [
          "gric_dkbs_key_list",
          "gric_dkbs_ccc_key_list",
          "gric_dkbs_remaining_slots",
          "gric_bks_key_list",
        ]),
      }),
      createExtJsonCard("车辆授权分享与历史", hasMeaningfulValue(vs) ? vs : null, sharePairs, {
        bodyNodes: shareBodyNodes,
        emptyNote: summarizeEndpointErrors(epStatuses, [
          "gric_share_count",
          "gric_share_list",
          "gric_share_histories",
        ]),
      }),
      createExtJsonCard("站内消息与经销商档案", hasMeaningfulValue(directObj) ? directObj : null, directPairs, {
        bodyNodes: directBodyNodes,
        emptyNote: summarizeEndpointErrors(epStatuses, [
          "sim_cert_record_detail",
          "mall_message_paging",
          "order_dealer_list",
        ]),
      })
    );
    container.append(grid);
  }

  function dkHasAny(dkbsList, cccList, bksList, slotsVal) {
    return dkbsList.length > 0 || cccList.length > 0 || bksList.length > 0
      || (slotsVal !== null && slotsVal !== undefined && slotsVal !== "");
  }

  function activateVehicleTab(tabId) {
    state.activeVehicleTab = tabId;
    const tabs = Array.from(document.querySelectorAll(".vehicle-subtab"));
    for (const tab of tabs) {
      const selected = tab.id === tabId;
      tab.setAttribute("aria-selected", selected ? "true" : "false");
      const panel = document.getElementById(tab.getAttribute("aria-controls") || "");
      if (panel) panel.hidden = !selected;
      if (selected && typeof tab.scrollIntoView === "function") {
        try {
          tab.scrollIntoView({ block: "nearest", inline: "nearest" });
        } catch {
          // ignore
        }
      }
    }
  }

  /* ---------- Driving Trips & SVG Trackpoints ---------- */

  function extractTripsArray(data) {
    if (!data) return [];
    if (Array.isArray(data.trips)) return data.trips;
    if (Array.isArray(data.list)) return data.list;
    if (Array.isArray(data.records)) return data.records;
    if (data.data && Array.isArray(data.data.list)) return data.data.list;
    if (data.data && Array.isArray(data.data.records)) return data.data.records;
    return [];
  }

  function formatDurationSec(raw) {
    if (raw === null || raw === undefined || raw === "") return "--";
    const s = String(raw).trim();
    if (!s || !/^\d+(?:\.\d+)?$/.test(s)) return s || "--";
    const sec = Math.max(0, Math.round(Number(s)));
    if (!Number.isFinite(sec)) return s;
    if (sec < 60) return `${sec} 秒`;
    const hours = Math.floor(sec / 3600);
    const mins = Math.floor((sec % 3600) / 60);
    const remSec = sec % 60;
    if (hours > 0) return mins > 0 ? `${hours} 小时 ${mins} 分` : `${hours} 小时`;
    return remSec > 0 ? `${mins} 分 ${remSec} 秒` : `${mins} 分`;
  }

  function parseTripNum(raw) {
    if (raw === null || raw === undefined || raw === "") return null;
    if (typeof raw === "number") return Number.isFinite(raw) ? raw : null;
    const m = String(raw).trim().match(/-?\d+(?:\.\d+)?/);
    if (!m) return null;
    const n = Number(m[0]);
    return Number.isFinite(n) ? n : null;
  }

  function formatTripShortLabel(rawTime, fallbackIdx) {
    const formatted = formatIsoShort(rawTime);
    if (formatted && formatted !== "--") {
      const m = formatted.match(/(?:\d{4}-)(\d{2}-\d{2})\s+(\d{2}:\d{2})/) || formatted.match(/(\d{2}-\d{2})\s+(\d{2}:\d{2})/);
      if (m) return `${m[1]} ${m[2]}`;
      const d = formatted.match(/(?:\d{4}-)(\d{2}-\d{2})/) || formatted.match(/(\d{2}-\d{2})/);
      if (d) return d[1];
    }
    return `#${fallbackIdx + 1}`;
  }

  function formatTripDateOnly(rawTime, fallbackIdx) {
    const formatted = formatIsoShort(rawTime);
    if (formatted && formatted !== "--") {
      const m = formatted.match(/(?:\d{4}-)(\d{2}-\d{2})/) || formatted.match(/(\d{2}-\d{2})/);
      if (m) return m[1];
    }
    return `#${fallbackIdx + 1}`;
  }

  function extractTripAnalyticsRecords(trips) {
    const records = trips.map((trip, origIdx) => {
      const startTime = trip.startTime ?? trip.start_time ?? "";
      const endTime = trip.endTime ?? trip.end_time ?? "";
      const sortRaw = startTime || endTime;
      let sortMs = 0;
      const nRaw = Number(sortRaw);
      if (Number.isFinite(nRaw) && nRaw > 0) sortMs = nRaw > 1e11 ? nRaw : nRaw * 1000;
      else if (sortRaw) {
        const parsed = Date.parse(String(sortRaw).replace(" ", "T"));
        if (Number.isFinite(parsed)) sortMs = parsed;
      }
      const dist = parseTripNum(trip.traveledDistance ?? trip.distance ?? trip.mileage ?? trip.totalDistance);
      const speed = parseTripNum(trip.avgSpeed ?? trip.averageSpeed ?? trip.avg_speed);
      const elec = parseTripNum(trip.electricConsumption ?? trip.electricityConsumption ?? trip.powerConsumption ?? trip.energy);
      const regen = parseTripNum(trip.electricRegeneration);
      const fuel = parseTripNum(trip.fuelConsumption);
      let dur = parseTripNum(trip.duration ?? trip.drivingTime ?? trip.costTime);
      if (dur === null) {
        const sNum = Number(startTime);
        const eNum = Number(endTime);
        if (Number.isFinite(sNum) && Number.isFinite(eNum) && eNum > sNum) {
          dur = Math.round((eNum > 1e11 ? eNum / 1000 : eNum) - (sNum > 1e11 ? sNum / 1000 : sNum));
        }
      }
      return {
        origIdx,
        sortMs,
        startLabel: formatTripShortLabel(startTime || endTime, origIdx),
        shortDate: formatTripDateOnly(startTime || endTime, origIdx),
        dist: dist !== null && dist >= 0 ? dist : null,
        speed: speed !== null && speed >= 0 ? speed : null,
        elec: elec !== null && elec >= 0 ? elec : null,
        regen: regen !== null && regen >= 0 ? regen : null,
        fuel: fuel !== null && fuel >= 0 ? fuel : null,
        dur,
        startAddr: String(trip.startAddress ?? trip.start_address ?? trip.startLocation ?? ""),
        endAddr: String(trip.endAddress ?? trip.end_address ?? trip.endLocation ?? ""),
      };
    });
    const allHaveTime = records.length > 1 && records.every((r) => r.sortMs > 0);
    if (allHaveTime) {
      records.sort((a, b) => a.sortMs - b.sortMs);
    } else if (records.length > 1) {
      records.reverse();
    }
    return records;
  }

  function svgEl(tag, attrs = {}) {
    const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v !== undefined && v !== null && !String(v).includes("NaN")) {
        el.setAttribute(k, String(v));
      }
    }
    return el;
  }

  function updateTripsChartDetail(rec) {
    const detail = document.getElementById("trips-chart-detail");
    if (!detail) return;
    if (!rec) {
      detail.textContent = "点击或悬停图表中的数据点，查看该次行程能耗、速度与里程详情。";
      return;
    }
    const parts = [
      rec.startLabel,
      rec.dist !== null ? `里程 ${rec.dist.toFixed(1)} km` : "",
      rec.dur !== null ? `时长 ${formatDurationSec(rec.dur)}` : "",
      rec.speed !== null ? `均速 ${rec.speed.toFixed(1)} km/h` : "",
      rec.elec !== null ? `电耗 ${rec.elec.toFixed(1)}` : "",
      rec.regen !== null ? `回收 ${rec.regen.toFixed(1)}` : "",
      rec.fuel !== null && rec.fuel > 0 ? `油耗 ${rec.fuel.toFixed(1)}` : "",
    ].filter(Boolean);
    if (rec.startAddr || rec.endAddr) {
      parts.push(`${rec.startAddr || "?"} → ${rec.endAddr || "?"}`);
    }
    detail.textContent = parts.join(" · ");
  }

  function highlightTripCardByOrigIdx(origIdx) {
    document.querySelectorAll(".trip-card.is-highlighted").forEach((el) => el.classList.remove("is-highlighted"));
    const target = document.querySelector(`.trip-card[data-trip-idx="${origIdx}"]`);
    if (target) {
      target.classList.add("is-highlighted");
      try {
        target.scrollIntoView({ behavior: "smooth", block: "nearest" });
      } catch {
        target.scrollIntoView();
      }
      window.setTimeout(() => target.classList.remove("is-highlighted"), 2600);
    }
  }

  function renderTripsLegend(items) {
    const wrap = document.getElementById("trips-chart-legend");
    if (!wrap) return;
    wrap.replaceChildren();
    for (const item of items) {
      const span = document.createElement("span");
      span.className = "legend-item";
      const sw = document.createElement("span");
      sw.className = `legend-swatch${item.kind === "line" ? " is-line" : item.kind === "dashed" ? " is-dashed" : ""}`;
      if (item.kind === "dashed") sw.style.color = item.color;
      else sw.style.backgroundColor = item.color;
      const txt = document.createElement("span");
      txt.textContent = item.label;
      span.append(sw, txt);
      wrap.append(span);
    }
  }

  function buildTripsChartSvg(records, metric, chartType) {
    const n = records.length;
    const minPlotW = Math.max(520, n * 58);
    const padL = 44;
    const padR = metric === "combo" ? 44 : 18;
    const padT = 20;
    const padB = 34;
    const H = 248;
    const W = padL + minPlotW + padR;
    const plotW = minPlotW;
    const plotH = H - padT - padB;
    const baseY = padT + plotH;

    const svg = svgEl("svg", {
      viewBox: `0 0 ${W} ${H}`,
      class: "trips-chart-svg",
      role: "img",
      "aria-label": `行车统计${chartType === "bar" ? "柱状图" : "折线图"}`,
      style: `min-width:${Math.min(W, Math.max(320, n * 44))}px`,
    });

    const COLORS = {
      elec: "#319af6",
      regen: "#1b7f52",
      fuel: "#d97706",
      speed: "#2563eb",
      dist: "#0ea5e9",
    };

    const hasFuel = records.some((r) => r.fuel !== null && r.fuel > 0);
    let series = [];
    let leftUnit = "";
    let rightSeries = null;
    let avgInfo = null;

    if (metric === "energy") {
      series = [
        { key: "elec", label: "电耗", color: COLORS.elec, values: records.map((r) => r.elec) },
        { key: "regen", label: "能耗回收", color: COLORS.regen, values: records.map((r) => r.regen) },
      ];
      if (hasFuel) {
        series.push({ key: "fuel", label: "油耗", color: COLORS.fuel, values: records.map((r) => r.fuel) });
      }
      renderTripsLegend(series.map((s) => ({ label: s.label, color: s.color, kind: chartType === "line" ? "line" : "bar" })));
    } else if (metric === "speed") {
      const vals = records.map((r) => r.speed);
      const valid = vals.filter((v) => v !== null);
      const avg = valid.length ? valid.reduce((a, b) => a + b, 0) / valid.length : null;
      series = [{ key: "speed", label: "平均车速 (km/h)", color: COLORS.speed, values: vals }];
      leftUnit = "km/h";
      if (avg !== null) avgInfo = { val: avg, label: `均值 ${avg.toFixed(1)}` };
      renderTripsLegend([
        { label: "平均车速 (km/h)", color: COLORS.speed, kind: chartType === "line" ? "line" : "bar" },
        ...(avgInfo ? [{ label: avgInfo.label, color: "var(--brand-text)", kind: "dashed" }] : []),
      ]);
    } else if (metric === "distance") {
      const vals = records.map((r) => r.dist);
      const valid = vals.filter((v) => v !== null);
      const avg = valid.length ? valid.reduce((a, b) => a + b, 0) / valid.length : null;
      series = [{ key: "dist", label: "行程里程 (km)", color: COLORS.dist, values: vals }];
      leftUnit = "km";
      if (avg !== null) avgInfo = { val: avg, label: `均值 ${avg.toFixed(1)}` };
      renderTripsLegend([
        { label: "行程里程 (km)", color: COLORS.dist, kind: chartType === "line" ? "line" : "bar" },
        ...(avgInfo ? [{ label: avgInfo.label, color: "var(--brand-text)", kind: "dashed" }] : []),
      ]);
    } else {
      series = [{ key: "elec", label: "电耗 (左轴)", color: COLORS.elec, values: records.map((r) => r.elec) }];
      rightSeries = { key: "speed", label: "平均车速 (右轴)", color: COLORS.fuel, values: records.map((r) => r.speed) };
      renderTripsLegend([
        { label: "电耗 (左轴)", color: COLORS.elec, kind: "bar" },
        { label: "平均车速 km/h (右轴)", color: COLORS.fuel, kind: "line" },
      ]);
    }

    const leftVals = series.flatMap((s) => s.values.filter((v) => v !== null));
    const maxLeftRaw = leftVals.length ? Math.max(...leftVals) : 0;
    const maxLeft = maxLeftRaw > 0 ? maxLeftRaw * 1.18 : 1;

    const rightVals = rightSeries ? rightSeries.values.filter((v) => v !== null) : [];
    const maxRightRaw = rightVals.length ? Math.max(...rightVals) : 0;
    const maxRight = maxRightRaw > 0 ? maxRightRaw * 1.18 : 1;

    const yForLeft = (v) => padT + plotH - (Math.max(0, v) / maxLeft) * plotH;
    const yForRight = (v) => padT + plotH - (Math.max(0, v) / maxRight) * plotH;
    const slotW = plotW / Math.max(1, n);
    const xCenter = (i) => padL + slotW * i + slotW / 2;

    // Gridlines & Y-axis ticks (4 steps)
    for (let t = 0; t <= 4; t++) {
      const frac = t / 4;
      const y = baseY - frac * plotH;
      svg.append(svgEl("line", { x1: padL, y1: y.toFixed(1), x2: W - padR, y2: y.toFixed(1), class: t === 0 ? "chart-axis-line" : "chart-grid-line" }));
      const tickVal = maxLeft * frac;
      const lbl = svgEl("text", { x: padL - 7, y: (y + 4).toFixed(1), "text-anchor": "end", class: "chart-axis-label" });
      lbl.textContent = maxLeftRaw > 0 ? (tickVal >= 10 ? tickVal.toFixed(0) : tickVal.toFixed(1)) : String(t === 0 ? 0 : "");
      svg.append(lbl);
      if (rightSeries && maxRightRaw > 0) {
        const rv = maxRight * frac;
        const rLbl = svgEl("text", { x: W - padR + 7, y: (y + 4).toFixed(1), "text-anchor": "start", class: "chart-axis-label" });
        rLbl.textContent = rv >= 10 ? rv.toFixed(0) : rv.toFixed(1);
        svg.append(rLbl);
      }
    }
    if (leftUnit) {
      const unitLbl = svgEl("text", { x: padL, y: padT - 7, "text-anchor": "start", class: "chart-axis-label" });
      unitLbl.textContent = leftUnit;
      svg.append(unitLbl);
    }

    // Draw interactive hover/click columns first (behind lines/bars visually or on top transparent)
    const hitCols = [];
    for (let i = 0; i < n; i++) {
      const rec = records[i];
      const rect = svgEl("rect", {
        x: (padL + i * slotW).toFixed(1),
        y: padT,
        width: slotW.toFixed(1),
        height: plotH,
        rx: 4,
        tabindex: 0,
        role: "button",
        class: `chart-hit-col${state.tripsChartActiveIdx === rec.origIdx ? " is-active" : ""}`,
        "aria-label": `${rec.startLabel} 行程数据`,
      });
      const activatePoint = () => {
        state.tripsChartActiveIdx = rec.origIdx;
        hitCols.forEach((c) => c.classList.toggle("is-active", c === rect));
        updateTripsChartDetail(rec);
      };
      rect.addEventListener("mouseenter", activatePoint);
      rect.addEventListener("focus", activatePoint);
      rect.addEventListener("click", () => {
        activatePoint();
        highlightTripCardByOrigIdx(rec.origIdx);
      });
      rect.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          activatePoint();
          highlightTripCardByOrigIdx(rec.origIdx);
        }
      });
      hitCols.push(rect);
      svg.append(rect);
    }

    // Draw Bars (for bar mode, or always for combo's left series)
    const drawBars = chartType === "bar" || metric === "combo";
    if (drawBars) {
      const sc = series.length;
      const groupW = Math.min(slotW * 0.72, 42 * sc);
      const barW = Math.max(6, (groupW - (sc - 1) * 3) / sc);
      const totalUsed = barW * sc + (sc - 1) * 3;
      series.forEach((s, si) => {
        s.values.forEach((v, i) => {
          if (v === null) return;
          const x = xCenter(i) - totalUsed / 2 + si * (barW + 3);
          const y = yForLeft(v);
          const bh = Math.max(2, baseY - y);
          svg.append(svgEl("rect", {
            x: x.toFixed(1),
            y: y.toFixed(1),
            width: barW.toFixed(1),
            height: bh.toFixed(1),
            rx: 4,
            fill: s.color,
            opacity: metric === "combo" ? "0.78" : "0.9",
            class: "chart-bar",
          }));
        });
      });
    }

    // Draw Lines (for line mode, or combo's right series)
    const drawLineSeries = (s, yFn) => {
      let seg = [];
      const flush = () => {
        if (seg.length >= 2) {
          svg.append(svgEl("polyline", {
            fill: "none",
            stroke: s.color,
            "stroke-width": "2.6",
            "stroke-linecap": "round",
            "stroke-linejoin": "round",
            points: seg.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" "),
            style: "pointer-events:none",
          }));
        }
        seg = [];
      };
      s.values.forEach((v, i) => {
        if (v === null) {
          flush();
          return;
        }
        const pt = { x: xCenter(i), y: yFn(v) };
        seg.push(pt);
      });
      flush();
      s.values.forEach((v, i) => {
        if (v === null) return;
        svg.append(svgEl("circle", {
          cx: xCenter(i).toFixed(1),
          cy: yFn(v).toFixed(1),
          r: n > 14 ? "3.6" : "4.4",
          fill: s.color,
          class: "chart-dot",
        }));
      });
    };

    if (chartType === "line" && metric !== "combo") {
      series.forEach((s) => drawLineSeries(s, yForLeft));
    }
    if (rightSeries) {
      drawLineSeries(rightSeries, yForRight);
    }

    // Average reference line
    if (avgInfo && maxLeftRaw > 0) {
      const ay = yForLeft(avgInfo.val);
      svg.append(svgEl("line", { x1: padL, y1: ay.toFixed(1), x2: W - padR, y2: ay.toFixed(1), class: "chart-avg-line", style: "pointer-events:none" }));
    }

    // X-axis labels (thin out smoothly when crowded)
    const labelStep = n > 14 ? 2 : 1;
    records.forEach((rec, i) => {
      if (i % labelStep !== 0 && i !== n - 1) return;
      const xl = svgEl("text", { x: xCenter(i).toFixed(1), y: H - 10, "text-anchor": "middle", class: "chart-axis-label" });
      xl.textContent = rec.shortDate;
      svg.append(xl);
    });

    return svg;
  }

  function renderTripsAnalytics(trips) {
    const card = document.getElementById("trips-analytics-card");
    const kpiStrip = document.getElementById("trips-kpi-strip");
    const metaEl = document.getElementById("trips-chart-meta");
    const svgWrap = document.getElementById("trips-chart-svg-wrap");
    if (!card || !kpiStrip || !svgWrap) return;

    if (!Array.isArray(trips) || trips.length === 0) {
      card.hidden = true;
      svgWrap.replaceChildren();
      kpiStrip.replaceChildren();
      return;
    }

    const records = extractTripAnalyticsRecords(trips);
    card.hidden = false;
    if (metaEl) metaEl.textContent = `当前页 ${records.length} 条行程`;

    const avgOf = (arr) => {
      const valid = arr.filter((v) => v !== null);
      return valid.length ? valid.reduce((a, b) => a + b, 0) / valid.length : null;
    };
    const sumOf = (arr) => arr.filter((v) => v !== null).reduce((a, b) => a + b, 0);

    const totalDist = sumOf(records.map((r) => r.dist));
    const avgElec = avgOf(records.map((r) => r.elec));
    const avgSpeed = avgOf(records.map((r) => r.speed));
    const avgRegen = avgOf(records.map((r) => r.regen));
    const avgFuel = avgOf(records.map((r) => r.fuel));
    const showFuelKpi = avgFuel !== null && avgFuel > 0 && (avgRegen === null || avgRegen === 0);

    kpiStrip.replaceChildren();
    const addKpi = (label, value, sub) => {
      const cell = document.createElement("div");
      cell.className = "trips-kpi-cell";
      const k = document.createElement("span");
      k.className = "trips-kpi-k";
      k.textContent = label;
      const v = document.createElement("span");
      v.className = "trips-kpi-v";
      v.textContent = value;
      cell.append(k, v);
      if (sub) {
        const s = document.createElement("span");
        s.className = "trips-kpi-sub tnum";
        s.textContent = sub;
        cell.append(s);
      }
      kpiStrip.append(cell);
    };

    const distVals = records.map((r) => r.dist).filter((v) => v !== null);
    const maxSpeed = records.map((r) => r.speed).filter((v) => v !== null);
    addKpi("本页总里程", `${totalDist.toFixed(1)} km`, distVals.length ? `单程均 ${(totalDist / distVals.length).toFixed(1)} km` : "");
    addKpi("平均电耗", avgElec !== null ? avgElec.toFixed(1) : "--", records.some((r) => r.elec !== null) ? "当前页行程均值" : "接口未返回");
    addKpi("平均车速", avgSpeed !== null ? `${avgSpeed.toFixed(1)} km/h` : "--", maxSpeed.length ? `最高均速 ${Math.max(...maxSpeed).toFixed(1)}` : "");
    if (showFuelKpi) {
      addKpi("平均油耗", avgFuel.toFixed(1), "当前页行程均值");
    } else {
      addKpi("平均能耗回收", avgRegen !== null ? avgRegen.toFixed(1) : "--", records.some((r) => r.regen !== null) ? "当前页行程均值" : "接口未返回");
    }

    svgWrap.replaceChildren(buildTripsChartSvg(records, state.tripsChartMetric, state.tripsChartType));
    const activeRec = records.find((r) => r.origIdx === state.tripsChartActiveIdx) || records[records.length - 1] || null;
    updateTripsChartDetail(activeRec);
  }

  function renderTrackSpeedSvg(points) {
    const speeds = points.map((p) => {
      const s = Number(p.speed);
      return Number.isFinite(s) && s >= 0 ? s : null;
    });
    const valid = speeds.filter((v) => v !== null);
    if (valid.length < 2) return null;

    const W = 600;
    const H = 132;
    const padL = 38;
    const padR = 14;
    const padT = 14;
    const padB = 22;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;
    const maxS = Math.max(10, Math.max(...valid) * 1.15);

    const svg = svgEl("svg", {
      viewBox: `0 0 ${W} ${H}`,
      class: "trackpoints-speed-svg",
      role: "img",
      "aria-label": `本次行程 GPS 车速曲线（最高 ${Math.max(...valid).toFixed(0)} km/h）`,
    });

    for (let t = 0; t <= 2; t++) {
      const frac = t / 2;
      const y = padT + plotH - frac * plotH;
      svg.append(svgEl("line", { x1: padL, y1: y.toFixed(1), x2: W - padR, y2: y.toFixed(1), class: t === 0 ? "chart-axis-line" : "chart-grid-line" }));
      const lbl = svgEl("text", { x: padL - 6, y: (y + 4).toFixed(1), "text-anchor": "end", class: "chart-axis-label" });
      lbl.textContent = (maxS * frac).toFixed(0);
      svg.append(lbl);
    }

    const pts = [];
    speeds.forEach((s, i) => {
      if (s === null) return;
      const x = padL + (points.length <= 1 ? plotW / 2 : (i / (points.length - 1)) * plotW);
      const y = padT + plotH - (s / maxS) * plotH;
      pts.push([x, y]);
    });
    if (pts.length >= 2) {
      const lineStr = pts.map((p) => `${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(" ");
      const areaStr = `${pts[0][0].toFixed(1)},${(padT + plotH).toFixed(1)} ${lineStr} ${pts[pts.length - 1][0].toFixed(1)},${(padT + plotH).toFixed(1)}`;
      svg.append(svgEl("polygon", { points: areaStr, fill: "rgba(49, 154, 246, 0.14)" }));
      svg.append(svgEl("polyline", { points: lineStr, fill: "none", stroke: "#319af6", "stroke-width": "2.2", "stroke-linejoin": "round", "stroke-linecap": "round" }));
    }
    const startLbl = svgEl("text", { x: padL, y: H - 5, "text-anchor": "start", class: "chart-axis-label" });
    startLbl.textContent = "起点";
    const endLbl = svgEl("text", { x: W - padR, y: H - 5, "text-anchor": "end", class: "chart-axis-label" });
    endLbl.textContent = "终点 (km/h)";
    svg.append(startLbl, endLbl);
    return svg;
  }

  function renderTripsView(res) {
    const statusHint = document.getElementById("trips-status-hint");
    const rankingsWrap = document.getElementById("trips-rankings-wrap");
    const listWrap = document.getElementById("trips-list-wrap");
    const pageInfo = document.getElementById("trips-page-info");
    const prevBtn = document.getElementById("btn-trips-prev");
    const nextBtn = document.getElementById("btn-trips-next");
    if (!listWrap) return;

    const trips = extractTripsArray(res);
    state.tripsLastData = trips;
    state.tripsChartActiveIdx = -1;
    const total = Number(res.total ?? res.data?.total ?? trips.length);
    state.tripsTotal = Number.isFinite(total) ? total : trips.length;
    if (pageInfo) pageInfo.textContent = `第 ${state.tripsPage} 页${total > 0 ? ` · 共 ${total} 条` : ""}`;
    if (prevBtn) prevBtn.disabled = state.tripsPage <= 1;
    if (nextBtn) nextBtn.disabled = trips.length < state.tripsPageSize;
    if (statusHint) {
      if (trips.length > 0) {
        statusHint.textContent = `已拉取 ${trips.length} 条行程记录。点击图表数据点可高亮对应行程卡片。`;
      } else if (res.ok === false) {
        statusHint.textContent = res.message || "行车日志查询失败";
      } else {
        statusHint.textContent = "近 90 天内未查询到行程记录（接口返回正常；若领克 App 内可见，请确认车机行车日志云端同步已开启）。";
      }
    }

    // Rankings (from snapshot or response)
    const rankings = res.rankings || state.account?.vehicle_snapshot?.gric?.extended?.rankings || null;
    const epStatuses = state.account?.vehicle_snapshot?.endpoint_statuses || {};
    renderRankingsCard(rankingsWrap, rankings, epStatuses);
    renderTripsAnalytics(trips);

    listWrap.replaceChildren();
    trips.forEach((trip, tripIdx) => {
      const card = document.createElement("article");
      card.className = "trip-card";
      card.dataset.tripIdx = String(tripIdx);
      const tripId = String(trip.tripId ?? trip.trip_id ?? trip.id ?? "");
      const reportTime = String(trip.reportTime ?? trip.report_time ?? trip.endTime ?? "");
      const startTime = trip.startTime ?? trip.start_time ?? "--";
      const endTime = trip.endTime ?? trip.end_time ?? "--";
      const dist = trip.traveledDistance ?? trip.distance ?? trip.mileage ?? trip.totalDistance;
      let dur = trip.duration ?? trip.drivingTime ?? trip.costTime;
      if (dur === null || dur === undefined || dur === "") {
        const sNum = Number(startTime);
        const eNum = Number(endTime);
        if (Number.isFinite(sNum) && Number.isFinite(eNum) && eNum > sNum) {
          const sSec = sNum > 1e11 ? sNum / 1000 : sNum;
          const eSec = eNum > 1e11 ? eNum / 1000 : eNum;
          dur = Math.round(eSec - sSec);
        }
      }
      const avgSpeed = trip.avgSpeed ?? trip.averageSpeed ?? trip.avg_speed;
      const elec = trip.electricConsumption ?? trip.electricityConsumption ?? trip.powerConsumption ?? trip.energy;
      const fuel = trip.fuelConsumption;
      const regen = trip.electricRegeneration;
      const startAddr = trip.startAddress ?? trip.start_address ?? trip.startLocation ?? "";
      const endAddr = trip.endAddress ?? trip.end_address ?? trip.endLocation ?? "";

      const head = document.createElement("div");
      head.className = "trip-card-head";
      const title = document.createElement("strong");
      title.className = "tnum";
      title.textContent = `${formatIsoShort(startTime)} → ${formatIsoShort(endTime)}`;
      head.append(title);
      if (tripId) {
        const trackBtn = document.createElement("button");
        trackBtn.type = "button";
        trackBtn.className = "btn-sm btn-ghost";
        trackBtn.textContent = "查看 GPS 轨迹";
        trackBtn.addEventListener("click", () => loadTripTrackpoints(tripId, reportTime, trackBtn));
        head.append(trackBtn);
      }
      card.append(head);

      const dl = document.createElement("dl");
      dl.className = "vehicle-kv-grid";
      const addItem = (k, v) => {
        if (v === undefined || v === null || v === "") return;
        const item = document.createElement("div");
        item.className = "vehicle-kv-item";
        const dt = document.createElement("dt");
        dt.textContent = k;
        const dd = document.createElement("dd");
        dd.textContent = String(v);
        item.append(dt, dd);
        dl.append(item);
      };
      addItem("行程里程", dist !== undefined && dist !== null ? `${dist} km` : "--");
      addItem("行程时长", formatDurationSec(dur));
      const avgSpeedText = avgSpeed !== undefined && avgSpeed !== null && avgSpeed !== ""
        ? (Number.isFinite(Number(avgSpeed)) ? `${Number(Number(avgSpeed).toFixed(1))} km/h` : `${avgSpeed} km/h`)
        : "--";
      addItem("平均车速", avgSpeedText);
      if (elec !== undefined && elec !== null && elec !== "") addItem("电耗", String(elec));
      if (regen !== undefined && regen !== null && regen !== "") addItem("能耗回收", String(regen));
      if (fuel !== undefined && fuel !== null && fuel !== "") addItem("油耗", String(fuel));
      if (trip.startOdometer !== undefined && trip.startOdometer !== null && trip.endOdometer !== undefined && trip.endOdometer !== null) {
        addItem("起止里程", `${trip.startOdometer} → ${trip.endOdometer} km`);
      }
      if (startAddr) addItem("起点", startAddr);
      if (endAddr) addItem("终点", endAddr);
      card.append(dl);

      let sc = validateLatLng(trip.startLat ?? trip.startLatitude ?? trip.start_lat, trip.startLng ?? trip.startLongitude ?? trip.start_lng);
      let ec = validateLatLng(trip.endLat ?? trip.endLatitude ?? trip.end_lat, trip.endLng ?? trip.endLongitude ?? trip.end_lng);
      let startMars = trip.marsCoordinates;
      let endMars = trip.marsCoordinates;
      if (Array.isArray(trip.trackPoints) && trip.trackPoints.length > 0) {
        const firstPt = trip.trackPoints[0];
        const lastPt = trip.trackPoints[trip.trackPoints.length - 1];
        if (firstPt && typeof firstPt === "object") {
          if (startMars === undefined && firstPt.marsCoordinates !== undefined) startMars = firstPt.marsCoordinates;
          if (!sc) sc = validateLatLng(firstPt.latitude ?? firstPt.lat, firstPt.longitude ?? firstPt.lng);
        }
        if (lastPt && typeof lastPt === "object") {
          if (endMars === undefined && lastPt.marsCoordinates !== undefined) endMars = lastPt.marsCoordinates;
          if (!ec) ec = validateLatLng(lastPt.latitude ?? lastPt.lat, lastPt.longitude ?? lastPt.lng);
        }
      }
      if (sc || ec) {
        const row = document.createElement("div");
        row.className = "map-links";
        if (sc) {
          const wgsSuffix = startMars === false ? "&coordinate=wgs84" : "";
          const a = document.createElement("a");
          a.className = "map-link-btn";
          a.href = `https://uri.amap.com/marker?position=${encodeURIComponent(`${sc.lng.toFixed(6)},${sc.lat.toFixed(6)}`)}&name=${encodeURIComponent("行程起点")}${wgsSuffix}`;
          a.target = "_blank";
          a.rel = "noopener noreferrer";
          a.textContent = "起点地图";
          row.append(a);
        }
        if (ec) {
          const wgsSuffix = endMars === false ? "&coordinate=wgs84" : "";
          const a = document.createElement("a");
          a.className = "map-link-btn";
          a.href = `https://uri.amap.com/marker?position=${encodeURIComponent(`${ec.lng.toFixed(6)},${ec.lat.toFixed(6)}`)}&name=${encodeURIComponent("行程终点")}${wgsSuffix}`;
          a.target = "_blank";
          a.rel = "noopener noreferrer";
          a.textContent = "终点地图";
          row.append(a);
        }
        card.append(row);
      }
      listWrap.append(card);
    });
  }

  function renderTrackpointsSvg(points) {
    const NS = "http://www.w3.org/2000/svg";
    const W = 600;
    const H = 220;
    const PAD = 24;
    const svg = document.createElementNS(NS, "svg");
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    svg.setAttribute("class", "trackpoints-svg");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", `包含 ${points.length} 个 GPS 轨迹点的折线示意图`);

    let minLat = Infinity;
    let maxLat = -Infinity;
    let minLng = Infinity;
    let maxLng = -Infinity;
    for (const p of points) {
      if (p.lat < minLat) minLat = p.lat;
      if (p.lat > maxLat) maxLat = p.lat;
      if (p.lng < minLng) minLng = p.lng;
      if (p.lng > maxLng) maxLng = p.lng;
    }
    const spanLng = Math.max(0.0001, maxLng - minLng);
    const spanLat = Math.max(0.0001, maxLat - minLat);
    const innerW = W - PAD * 2;
    const innerH = H - PAD * 2;
    const scale = Math.min(innerW / spanLng, innerH / spanLat);
    const offsetX = PAD + (innerW - spanLng * scale) / 2;
    const offsetY = PAD + (innerH - spanLat * scale) / 2;

    const mapPt = (p) => [
      (offsetX + (p.lng - minLng) * scale).toFixed(1),
      (offsetY + (maxLat - p.lat) * scale).toFixed(1),
    ];

    const poly = document.createElementNS(NS, "polyline");
    poly.setAttribute("fill", "none");
    poly.setAttribute("stroke", "#319af6");
    poly.setAttribute("stroke-width", "3");
    poly.setAttribute("stroke-linecap", "round");
    poly.setAttribute("stroke-linejoin", "round");
    poly.setAttribute("points", points.map((p) => mapPt(p).join(",")).join(" "));
    svg.append(poly);

    const [sx, sy] = mapPt(points[0]);
    const startCircle = document.createElementNS(NS, "circle");
    startCircle.setAttribute("cx", sx);
    startCircle.setAttribute("cy", sy);
    startCircle.setAttribute("r", "5.5");
    startCircle.setAttribute("fill", "#1b7f52");
    svg.append(startCircle);

    const [ex, ey] = mapPt(points[points.length - 1]);
    const endCircle = document.createElementNS(NS, "circle");
    endCircle.setAttribute("cx", ex);
    endCircle.setAttribute("cy", ey);
    endCircle.setAttribute("r", "5.5");
    endCircle.setAttribute("fill", "#c23344");
    svg.append(endCircle);

    return svg;
  }

  async function loadTripsPage(pageNum) {
    const btn = document.getElementById("btn-load-trips");
    if (btn) btn.disabled = true;
    showToast("正在拉取行车日志…", "info");
    try {
      const res = await apiFetch("/api/account/vehicle/trips", {
        method: "POST",
        body: JSON.stringify({ page_num: pageNum, page_size: state.tripsPageSize }),
      });
      state.tripsPage = pageNum;
      renderTripsView(res);
      showToast(res.ok === false ? (res.message || "行车日志查询失败") : "行车日志已更新", res.ok === false ? "warning" : "success");
    } catch (err) {
      showToast(err.message, "danger");
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function loadTripTrackpoints(tripId, reportTime, triggerBtn) {
    if (triggerBtn) triggerBtn.disabled = true;
    const panel = document.getElementById("trip-trackpoints-panel");
    const summaryEl = document.getElementById("trackpoints-summary");
    const svgWrap = document.getElementById("trackpoints-svg-wrap");
    const speedWrap = document.getElementById("trackpoints-speed-wrap");
    const linksWrap = document.getElementById("trackpoints-links");
    try {
      const res = await apiFetch("/api/account/vehicle/trips/trackpoints", {
        method: "POST",
        body: JSON.stringify({ trip_id: tripId, trip_report_time: reportTime || "" }),
      });
      const rawPts = res.trackpoints || res.points || res.data?.list || res.data || [];
      const validPts = [];
      for (const item of Array.isArray(rawPts) ? rawPts : []) {
        if (!item || typeof item !== "object") continue;
        const c = validateLatLng(item.lat ?? item.latitude, item.lng ?? item.lon ?? item.longitude);
        if (c) {
          validPts.push({
            lat: c.lat,
            lng: c.lng,
            speed: item.speed,
            altitude: item.altitude,
            marsCoordinates: item.marsCoordinates,
          });
        }
      }
      if (panel) panel.hidden = false;
      if (svgWrap) svgWrap.replaceChildren();
      if (speedWrap) {
        speedWrap.replaceChildren();
        speedWrap.hidden = true;
      }
      if (linksWrap) linksWrap.replaceChildren();

      if (validPts.length >= 2) {
        const speeds = validPts.map((p) => Number(p.speed)).filter((v) => Number.isFinite(v) && v >= 0);
        const alts = validPts.map((p) => Number(p.altitude)).filter((v) => Number.isFinite(v));
        const extraParts = [];
        if (speeds.length) extraParts.push(`最高车速 ${Math.max(...speeds).toFixed(0)} km/h`);
        if (alts.length) extraParts.push(`海拔 ${Math.min(...alts).toFixed(0)}~${Math.max(...alts).toFixed(0)} m`);
        const extraText = extraParts.length ? ` · ${extraParts.join(" · ")}` : "";
        if (summaryEl) {
          summaryEl.textContent = `行程 ${tripId} 共 ${validPts.length} 个有效 GPS 轨迹点${extraText}（绿点=起点，红点=终点）。`;
        }
        if (svgWrap) svgWrap.append(renderTrackpointsSvg(validPts));
        if (speedWrap) {
          const speedSvg = renderTrackSpeedSvg(validPts);
          if (speedSvg) {
            const st = document.createElement("div");
            st.className = "trackpoints-speed-title";
            st.textContent = `行程车速曲线（km/h · 最高 ${Math.max(...speeds).toFixed(0)}）`;
            speedWrap.append(st, speedSvg);
            speedWrap.hidden = false;
          }
        }
        if (linksWrap) {
          const first = validPts[0];
          const last = validPts[validPts.length - 1];
          linksWrap.append(
            createMapLinks(first.lat, first.lng, "起点", { marsCoordinates: first.marsCoordinates }),
            createMapLinks(last.lat, last.lng, "终点", { marsCoordinates: last.marsCoordinates }),
          );
        }
      } else if (validPts.length === 1) {
        const only = validPts[0];
        if (summaryEl) summaryEl.textContent = `行程 ${tripId} 仅返回 1 个坐标点。`;
        if (linksWrap) {
          linksWrap.append(createMapLinks(only.lat, only.lng, `行程点 ${tripId}`, { marsCoordinates: only.marsCoordinates }));
        }
      } else {
        if (summaryEl) summaryEl.textContent = res.message || `行程 ${tripId} 未返回可用 GPS 轨迹点。`;
      }
      showToast(res.ok === false ? (res.message || "GPS 轨迹查询失败") : "GPS 轨迹已加载", res.ok === false ? "warning" : "success");
    } catch (err) {
      showToast(err.message, "danger");
    } finally {
      if (triggerBtn) triggerBtn.disabled = false;
    }
  }

  async function loadChargingRecordsPage(pageNum) {
    const btn = document.getElementById("btn-load-charging-records");
    const statusHint = document.getElementById("charge-status-hint");
    const wrap = document.getElementById("charge-records-wrap");
    const pageInfo = document.getElementById("charge-page-info");
    const prevBtn = document.getElementById("btn-charge-prev");
    const nextBtn = document.getElementById("btn-charge-next");
    if (btn) btn.disabled = true;
    showToast("正在查询历史充电记录…", "info");
    try {
      const res = await apiFetch("/api/account/vehicle/charging-records", {
        method: "POST",
        body: JSON.stringify({ page_num: pageNum, page_size: state.chargingPageSize }),
      });
      state.chargingPage = pageNum;
      const list = res.records || res.list || res.data?.list || res.data?.records || [];
      const arr = Array.isArray(list) ? list : [];
      if (pageInfo) pageInfo.textContent = `第 ${pageNum} 页`;
      if (prevBtn) prevBtn.disabled = pageNum <= 1;
      if (nextBtn) nextBtn.disabled = arr.length < state.chargingPageSize;
      if (statusHint) statusHint.textContent = arr.length > 0 ? `已返回 ${arr.length} 条充电记录。` : (res.message || "当前页暂无充电记录。");
      if (wrap) {
        wrap.replaceChildren();
        for (const rec of arr) {
          const item = document.createElement("div");
          item.className = "ext-item";
          const head = document.createElement("div");
          head.className = "ext-item-head";
          const title = document.createElement("strong");
          title.textContent = rec.stationName || rec.address || formatIsoShort(rec.startTime || rec.start_time) || "充电记录";
          const badge = document.createElement("span");
          badge.className = "pill pill-brand tnum";
          badge.textContent = rec.chargePower !== undefined || rec.energy !== undefined ? `${rec.chargePower ?? rec.energy} kWh` : (rec.chargeType || "充电");
          head.append(title, badge);
          const meta = document.createElement("div");
          meta.className = "hint tnum";
          meta.textContent = [
            rec.startTime ? `开始 ${formatIsoShort(rec.startTime)}` : "",
            rec.endTime ? `结束 ${formatIsoShort(rec.endTime)}` : "",
            rec.startSoc !== undefined && rec.endSoc !== undefined ? `SOC ${rec.startSoc}% → ${rec.endSoc}%` : "",
          ].filter(Boolean).join(" · ") || JSON.stringify(rec).slice(0, 120);
          item.append(head, meta);
          wrap.append(item);
        }
      }
      showToast(res.ok === false ? (res.message || "充电记录查询失败") : "充电记录已更新", res.ok === false ? "warning" : "success");
    } catch (err) {
      showToast(err.message, "danger");
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  /* ---------- Remote Vehicle Control (50s Disclaimer + Secondary Confirmation) ---------- */

  function stopRcDisclaimerTimer() {
    if (state.rcDisclaimerIntervalId !== null) {
      clearInterval(state.rcDisclaimerIntervalId);
      state.rcDisclaimerIntervalId = null;
    }
  }

  function updateRcDisclaimerCountdownUi() {
    const cdEl = document.getElementById("rc-disclaimer-countdown");
    const chk = document.getElementById("rc-disclaimer-checkbox");
    const confirmBtn = document.getElementById("btn-rc-disclaimer-confirm");
    const remMs = state.rcDisclaimerDeadlineMs > 0 ? state.rcDisclaimerDeadlineMs - Date.now() : 0;
    const remSec = remMs > 0 ? Math.ceil(remMs / 1000) : 0;
    state.rcDisclaimerRemaining = remSec;

    if (cdEl) {
      if (remSec > 0) {
        cdEl.className = "pill pill-warning rc-countdown-pill tnum";
        cdEl.textContent = `请仔细阅读全部风险条款（剩余 ${remSec} 秒）`;
      } else {
        cdEl.className = "pill pill-success rc-countdown-pill tnum";
        cdEl.textContent = "阅读计时已完成（勾选后可启用）";
        stopRcDisclaimerTimer();
      }
    }
    if (confirmBtn) {
      confirmBtn.disabled = !(remSec <= 0 && Boolean(chk && chk.checked));
    }
  }

  function startRcDisclaimerCountdown(remainingSec) {
    stopRcDisclaimerTimer();
    const sec = Math.max(0, Number(remainingSec || 0));
    state.rcDisclaimerDeadlineMs = sec > 0 ? Date.now() + sec * 1000 : 0;
    updateRcDisclaimerCountdownUi();
    if (sec > 0) {
      state.rcDisclaimerIntervalId = window.setInterval(updateRcDisclaimerCountdownUi, 250);
    }
  }

  function riskBadgeMeta(level) {
    if (level === "high") return ["高风险", "rc-risk-high", "risk-high"];
    if (level === "medium") return ["中风险", "rc-risk-medium", "risk-medium"];
    return ["低风险", "rc-risk-low", "risk-low"];
  }

  function buildRcParamsForAction(actionObj) {
    const a = actionObj.action || "";
    if (a === "climate_start") {
      const tempEl = document.getElementById("rc-param-temp");
      const durEl = document.getElementById("rc-param-duration");
      const temperature = tempEl ? Number(tempEl.value || 22) : 22;
      const duration_min = durEl ? Number(durEl.value || 15) : 15;
      return {
        params: { temperature, duration_min },
        summary: `目标温度 ${temperature}°C · 持续 ${duration_min} 分钟`,
      };
    }
    if (a === "seat_heat" || a === "seat_ventilation") {
      const seatEl = document.getElementById("rc-param-seat");
      const lvlEl = document.getElementById("rc-param-seat-level");
      const durEl = document.getElementById("rc-param-duration");
      const seat = seatEl ? seatEl.value : "driver";
      const level = lvlEl ? Number(lvlEl.value) : 2;
      const duration_min = durEl ? Number(durEl.value || 15) : 15;
      const funcLabel = a === "seat_ventilation" ? "通风" : "加热";
      return {
        params: { seat, level, duration_min },
        summary: `${seat === "passenger" ? "副驾座椅" : "主驾座椅"}${funcLabel} · ${level} 档${level === 0 ? "（关闭）" : ` · 持续 ${duration_min} 分钟`}`,
      };
    }
    if (a === "steering_heat" || a === "cabin_ventilation" || a === "defrost" || a === "rapid_warm" || a === "rapid_cool") {
      const stEl = document.getElementById("rc-param-steering-enable");
      const durEl = document.getElementById("rc-param-duration");
      const enable = stEl ? stEl.value === "true" : true;
      const duration_min = durEl ? Number(durEl.value || 15) : 15;
      const labelMap = {
        steering_heat: "方向盘加热",
        cabin_ventilation: "座舱通风",
        defrost: "前风挡除霜",
        rapid_warm: "极速升温",
        rapid_cool: "极速降温",
      };
      const fnName = labelMap[a] || actionObj.label || a;
      return {
        params: { enable, duration_min },
        summary: enable ? `开启${fnName} · 持续 ${duration_min} 分钟` : `关闭${fnName}`,
      };
    }
    return { params: {}, summary: "" };
  }

  function openRcConfirmDialog(actionObj) {
    const { params, summary } = buildRcParamsForAction(actionObj);
    state.rcPendingAction = { actionObj, params, summary };
    const dlg = document.getElementById("rc-confirm-dialog");
    const riskBadge = document.getElementById("rc-confirm-risk-badge");
    const labelEl = document.getElementById("rc-confirm-action-label");
    const warnEl = document.getElementById("rc-confirm-warning");
    const paramsEl = document.getElementById("rc-confirm-params");
    const errEl = document.getElementById("rc-confirm-error");
    const submitBtn = document.getElementById("btn-rc-confirm-submit");
    const [riskText, riskCls] = riskBadgeMeta(actionObj.risk_level);

    if (riskBadge) {
      riskBadge.className = `pill ${riskCls}`;
      riskBadge.textContent = riskText;
    }
    if (labelEl) labelEl.textContent = actionObj.label || actionObj.action;
    if (warnEl) warnEl.textContent = actionObj.confirm_warning || "即将向车辆发送远程物理控制指令，请确认周边环境安全。";
    if (submitBtn) submitBtn.textContent = "确认发送指令";
    if (paramsEl) {
      if (summary) {
        paramsEl.hidden = false;
        paramsEl.textContent = `指令参数：${summary}`;
      } else {
        paramsEl.hidden = true;
        paramsEl.textContent = "";
      }
    }
    if (errEl) errEl.hidden = true;
    if (dlg && !dlg.open) dlg.showModal();
  }

  function renderRcFeedback(res) {
    const box = document.getElementById("rc-feedback-box");
    const pill = document.getElementById("rc-fb-status-pill");
    const msg = document.getElementById("rc-fb-message");
    const meta = document.getElementById("rc-fb-meta");
    const pollBtn = document.getElementById("btn-rc-poll");
    if (!box) return;

    box.hidden = false;
    const status = String(res.command_status || (res.ok ? "success" : "failed")).toLowerCase();
    state.rcLastSessionId = String(res.session_id || "");

    const isPending = ["submitted", "processing", "pending", "queued", "running", "accepted"].includes(status);
    const isOk = res.ok && !isPending && ["success", "cmd_success", "completed", "finished"].includes(status);
    if (pill) {
      pill.className = `pill ${isPending ? "pill-warning" : isOk ? "pill-success" : "pill-danger"}`;
      pill.textContent = isPending ? "执行中" : isOk ? "✓ 已完成" : status || "异常";
    }
    if (msg) msg.textContent = res.message || (res.ok ? "指令已下发" : "指令执行未成功");
    if (meta) {
      meta.textContent = [
        res.service_id ? `serviceId: ${res.service_id}` : "",
        res.session_id ? `sessionId: ${res.session_id}` : "",
        res.executed_at ? `时间: ${formatIsoShort(res.executed_at)}` : "",
      ].filter(Boolean).join(" · ");
    }
    if (pollBtn) {
      pollBtn.hidden = !(isPending && Boolean(state.rcLastSessionId));
    }
  }

  const RC_PAGES = ["quick", "climate", "departure"];

  function activateRcPage(pageKey) {
    const validKey = RC_PAGES.includes(pageKey) ? pageKey : "quick";
    state.activeRcPage = validKey;
    const idx = RC_PAGES.indexOf(validKey);
    const tabs = Array.from(document.querySelectorAll(".rc-subtab"));
    for (const tab of tabs) {
      const selected = tab.dataset.rcPage === validKey;
      tab.setAttribute("aria-selected", selected ? "true" : "false");
      const panel = document.getElementById(tab.getAttribute("aria-controls") || "");
      if (panel) panel.hidden = !selected;
      if (selected && typeof tab.scrollIntoView === "function") {
        try {
          tab.scrollIntoView({ block: "nearest", inline: "nearest" });
        } catch {
          // ignore
        }
      }
    }
    const ind = document.getElementById("rc-page-indicator");
    if (ind) ind.textContent = `${idx + 1} / ${RC_PAGES.length}`;
    const prevBtn = document.getElementById("btn-rc-page-prev");
    const nextBtn = document.getElementById("btn-rc-page-next");
    if (prevBtn) prevBtn.disabled = idx <= 0;
    if (nextBtn) nextBtn.disabled = idx >= RC_PAGES.length - 1;
  }

  function makeRcIcon(actionKey) {
    const svg = svgEl("svg", {
      viewBox: "0 0 24 24",
      fill: "none",
      stroke: "currentColor",
      "stroke-width": "1.9",
      "stroke-linecap": "round",
      "stroke-linejoin": "round",
      class: "rc-btn-icon",
      "aria-hidden": "true",
    });
    const addPath = (d) => svg.append(svgEl("path", { d }));
    if (actionKey === "lock_doors") {
      svg.append(svgEl("rect", { x: 4, y: 11, width: 16, height: 10, rx: 2 }));
      addPath("M8 11V7a4 4 0 0 1 8 0v4");
    } else if (actionKey === "unlock_doors") {
      svg.append(svgEl("rect", { x: 4, y: 11, width: 16, height: 10, rx: 2 }));
      addPath("M8 11V7a4 4 0 0 1 7.6-1.6");
    } else if (actionKey === "unlock_trunk" || actionKey === "lock_trunk") {
      addPath("M3 16l2-5h10l3 2 3 1v4H3z");
      addPath("M16 11l3-4");
    } else if (actionKey === "find_car_horn_flash" || actionKey === "find_car_flash") {
      addPath("M12 3v3M5.6 5.6l2.1 2.1M18.4 5.6l-2.1 2.1M3 13h3M18 13h3");
      svg.append(svgEl("circle", { cx: 12, cy: 14, r: 4 }));
    } else if (actionKey === "close_windows" || actionKey === "vent_windows" || actionKey === "open_windows") {
      svg.append(svgEl("rect", { x: 4, y: 5, width: 16, height: 14, rx: 2 }));
      addPath(actionKey === "close_windows" ? "M4 12h16M12 16V9M9 11l3-3 3 3" : "M4 12h16M12 8v7M9 13l3 3 3-3");
    } else if (actionKey === "climate_start" || actionKey === "climate_stop") {
      addPath("M12 12c0-3 2.5-5 4-5s2 1.5 1 3-3 2-5 2zm0 0c3 0 5 2.5 5 4s-1.5 2-3 1-2-3-2-5zm0 0c0 3-2.5 5-4 5s-2-1.5-1-3 3-2 5-2zm0 0c-3 0-5-2.5-5-4s1.5-2 3-1 2 3 2 5z");
      if (actionKey === "climate_stop") addPath("M4 4l16 16");
    } else if (actionKey === "seat_heat" || actionKey === "seat_ventilation") {
      addPath("M7 19h10M8 15h8l1-5a2 2 0 0 0-2-2h-1l-1-4H9l1 4H9a2 2 0 0 0-2 2l1 5z");
      addPath(actionKey === "seat_heat" ? "M11 4c.8.8.8 1.6 0 2.4M14 4c.8.8.8 1.6 0 2.4" : "M12 18v-3");
    } else if (actionKey === "steering_heat") {
      svg.append(svgEl("circle", { cx: 12, cy: 12, r: 8 }));
      addPath("M5 11h14M12 11v9");
    } else if (actionKey === "cabin_ventilation") {
      addPath("M4 10h11a3 3 0 1 0-3-3M4 15h14a2.5 2.5 0 1 1-2.5 2.5");
    } else if (actionKey === "defrost") {
      addPath("M4 18h16M6 18l2-10h8l2 10");
      addPath("M9 14c-.6-.8.6-1.6 0-2.4M12 14c-.6-.8.6-1.6 0-2.4M15 14c-.6-.8.6-1.6 0-2.4");
    } else if (actionKey === "rapid_warm") {
      svg.append(svgEl("circle", { cx: 12, cy: 12, r: 4 }));
      addPath("M12 3v2M12 19v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M3 12h2M19 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4");
    } else if (actionKey === "rapid_cool") {
      addPath("M12 3v18M3 12h18M5.6 5.6l12.8 12.8M18.4 5.6L5.6 18.4");
    } else if (actionKey === "charge_start" || actionKey === "charge_stop") {
      addPath("M13 2L4 14h7l-1 8 9-12h-7l1-8z");
      if (actionKey === "charge_stop") addPath("M4 4l16 16");
    } else {
      svg.append(svgEl("circle", { cx: 12, cy: 12, r: 6 }));
    }
    return svg;
  }

  function renderRcLiveStrip(snapshot) {
    const strip = document.getElementById("rc-live-strip");
    if (!strip) return;
    strip.replaceChildren();
    const vs = snapshot?.gric?.vehicle_status;
    if (!vs || typeof vs !== "object") {
      strip.hidden = true;
      return;
    }
    const cli = vs.climate || {};
    const sec = vs.security || {};
    const energy = vs.energy || {};
    const chips = [];
    if (cli.interior_temp_c !== null && cli.interior_temp_c !== undefined && cli.interior_temp_c !== "") {
      chips.push(["车内温度", `${cli.interior_temp_c}°C`]);
    }
    if (cli.ac_on === true || cli.pre_climate_active === true) chips.push(["空调", "运行中"]);
    else if (cli.ac_on === false) chips.push(["空调", "关闭"]);
    if (sec.central_locked === true) chips.push(["门锁", "已锁车"]);
    else if (sec.central_locked === false) chips.push(["门锁", "未锁车"]);
    if (energy.soc_pct !== null && energy.soc_pct !== undefined && energy.soc_pct !== "") {
      const rangeStr = energy.ev_range_km !== null && energy.ev_range_km !== undefined && energy.ev_range_km !== ""
        ? ` · ${energy.ev_range_km}km`
        : "";
      chips.push(["电量", `${energy.soc_pct}%${rangeStr}`]);
    }
    if (cli.rapid_warm_active === true) chips.push(["极速升温", "开启"]);
    if (cli.rapid_cool_active === true) chips.push(["极速降温", "开启"]);

    if (chips.length === 0) {
      strip.hidden = true;
      return;
    }
    for (const [k, v] of chips) {
      const chip = document.createElement("span");
      chip.className = "rc-live-chip";
      const ks = document.createElement("span");
      ks.textContent = k;
      const vsEl = document.createElement("strong");
      vsEl.textContent = v;
      chip.append(ks, vsEl);
      strip.append(chip);
    }
    strip.hidden = false;
  }

  function renderRemoteControlActions(actions) {
    const grid = document.getElementById("rc-actions-grid");
    const climateDeck = document.getElementById("rc-climate-deck");
    if (!grid) return;
    const list = Array.isArray(actions) ? actions : [];
    const liveInteriorForKey = state.account?.vehicle_snapshot?.gric?.vehicle_status?.climate?.interior_temp_c ?? "";
    const rcActionsKey = `${liveInteriorForKey}|${list.map((a) => `${a.action}:${a.label}:${a.risk_level}`).join(",")}`;
    if (state.lastRcActionsKey === rcActionsKey && grid.childElementCount > 0) {
      return;
    }
    state.lastRcActionsKey = rcActionsKey;
    // 在重建网格前保留用户已选择的空调/座椅/方向盘参数，避免 refreshSessionAndPublic() 重置输入
    const savedParamValues = {
      temp: document.getElementById("rc-param-temp")?.value ?? "22",
      duration: document.getElementById("rc-param-duration")?.value ?? "15",
      seat: document.getElementById("rc-param-seat")?.value ?? "driver",
      seatLevel: document.getElementById("rc-param-seat-level")?.value ?? "2",
      steeringEnable: document.getElementById("rc-param-steering-enable")?.value ?? "true",
    };
    grid.replaceChildren();
    if (climateDeck) climateDeck.replaceChildren();
    const catMeta = {
      lock: "门锁与后备箱",
      window: "车窗控制",
      find: "寻车提醒",
      charge: "充电控制",
      climate: "空调与舒适",
    };
    const grouped = new Map();
    for (const act of list) {
      const cat = act.category || "other";
      if (!grouped.has(cat)) grouped.set(cat, []);
      grouped.get(cat).push(act);
    }

    const createRcBtn = (act) => {
      const [, , btnRiskCls] = riskBadgeMeta(act.risk_level);
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `rc-action-btn ${btnRiskCls}`;
      btn.append(makeRcIcon(act.action));
      const span = document.createElement("span");
      span.textContent = act.label || act.action;
      btn.append(span);
      btn.addEventListener("click", () => openRcConfirmDialog(act));
      return btn;
    };

    // Page 1: Quick control Bento (lock / window / find / charge)
    const quickOrder = ["lock", "window", "find", "charge"];
    for (const cat of quickOrder) {
      const items = grouped.get(cat);
      if (!items || items.length === 0) continue;
      const card = document.createElement("article");
      card.className = "rc-category-card";
      const h = document.createElement("h4");
      h.textContent = catMeta[cat] || cat;
      card.append(h);
      const row = document.createElement("div");
      row.className = "rc-action-btn-grid";
      for (const act of items) row.append(createRcBtn(act));
      card.append(row);
      grid.append(card);
    }
    // Any extra unknown non-climate categories
    for (const [cat, items] of grouped.entries()) {
      if (cat === "climate" || quickOrder.includes(cat)) continue;
      const card = document.createElement("article");
      card.className = "rc-category-card";
      const h = document.createElement("h4");
      h.textContent = catMeta[cat] || cat;
      card.append(h);
      const row = document.createElement("div");
      row.className = "rc-action-btn-grid";
      for (const act of items) row.append(createRcBtn(act));
      card.append(row);
      grid.append(card);
    }

    // Page 2: Climate & Comfort Deck
    const climateItems = grouped.get("climate") || [];
    if (climateDeck && climateItems.length > 0) {
      const card = document.createElement("article");
      card.className = "rc-climate-card";
      const top = document.createElement("div");
      top.className = "rc-climate-top";

      // Left: Tactile temperature stepper + presets
      const tempPanel = document.createElement("div");
      tempPanel.className = "rc-temp-panel";
      const tempHead = document.createElement("div");
      tempHead.className = "rc-temp-head";
      const tempLbl = document.createElement("label");
      tempLbl.htmlFor = "rc-param-temp";
      tempLbl.textContent = "目标空调温度 (°C)";
      const liveInterior = state.account?.vehicle_snapshot?.gric?.vehicle_status?.climate?.interior_temp_c;
      tempHead.append(tempLbl);
      if (liveInterior !== null && liveInterior !== undefined && liveInterior !== "") {
        const liBadge = document.createElement("span");
        liBadge.className = "pill tnum";
        liBadge.textContent = `车内 ${liveInterior}°C`;
        tempHead.append(liBadge);
      }

      const stepper = document.createElement("div");
      stepper.className = "rc-temp-stepper";
      const tempInp = document.createElement("input");
      tempInp.type = "number";
      tempInp.id = "rc-param-temp";
      tempInp.min = "15.5";
      tempInp.max = "30";
      tempInp.step = "0.5";
      tempInp.value = String(savedParamValues.temp);
      const clampTemp = (val) => {
        const n = Number(val);
        if (!Number.isFinite(n)) return 22;
        return Math.min(30, Math.max(15.5, Math.round(n * 2) / 2));
      };
      const minusBtn = document.createElement("button");
      minusBtn.type = "button";
      minusBtn.id = "btn-rc-temp-minus";
      minusBtn.className = "rc-temp-step-btn btn-ghost";
      minusBtn.setAttribute("aria-label", "降低 0.5°C");
      minusBtn.textContent = "−";
      minusBtn.addEventListener("click", () => {
        tempInp.value = String(clampTemp(Number(tempInp.value || 22) - 0.5));
      });
      const plusBtn = document.createElement("button");
      plusBtn.type = "button";
      plusBtn.id = "btn-rc-temp-plus";
      plusBtn.className = "rc-temp-step-btn btn-ghost";
      plusBtn.setAttribute("aria-label", "升高 0.5°C");
      plusBtn.textContent = "+";
      plusBtn.addEventListener("click", () => {
        tempInp.value = String(clampTemp(Number(tempInp.value || 22) + 0.5));
      });
      stepper.append(minusBtn, tempInp, plusBtn);

      const presetRow = document.createElement("div");
      presetRow.className = "rc-preset-row";
      for (const pTemp of [18, 22, 26]) {
        const pb = document.createElement("button");
        pb.type = "button";
        pb.className = "rc-preset-btn tnum";
        pb.dataset.tempPreset = String(pTemp);
        pb.textContent = `${pTemp}°C`;
        pb.addEventListener("click", () => {
          tempInp.value = String(pTemp);
        });
        presetRow.append(pb);
      }
      tempPanel.append(tempHead, stepper, presetRow);

      // Right: Duration + presets + seat/level/mode selectors
      const ctrlGrid = document.createElement("div");
      ctrlGrid.className = "rc-climate-controls-grid";

      const durField = document.createElement("div");
      durField.className = "field rc-duration-field";
      const durLb = document.createElement("label");
      durLb.htmlFor = "rc-param-duration";
      durLb.textContent = "运行时长 (5–30 分钟)";
      const durRow = document.createElement("div");
      durRow.className = "rc-duration-row";
      const durInp = document.createElement("input");
      durInp.type = "number";
      durInp.id = "rc-param-duration";
      durInp.min = "5";
      durInp.max = "30";
      durInp.step = "1";
      durInp.value = String(savedParamValues.duration);
      durRow.append(durInp);
      for (const dMin of [10, 15, 30]) {
        const db = document.createElement("button");
        db.type = "button";
        db.className = "rc-preset-btn tnum";
        db.dataset.durationPreset = String(dMin);
        db.textContent = `${dMin}分`;
        db.addEventListener("click", () => {
          durInp.value = String(dMin);
        });
        durRow.append(db);
      }
      durField.append(durLb, durRow);

      const makeSelField = (id, label, opts, val) => {
        const f = document.createElement("div");
        f.className = "field";
        const lb = document.createElement("label");
        lb.htmlFor = id;
        lb.textContent = label;
        const sel = document.createElement("select");
        sel.id = id;
        for (const [ov, ol] of opts) {
          const o = document.createElement("option");
          o.value = String(ov);
          o.textContent = ol;
          if (String(ov) === String(val)) o.selected = true;
          sel.append(o);
        }
        f.append(lb, sel);
        return f;
      };

      ctrlGrid.append(
        durField,
        makeSelField("rc-param-seat", "目标座椅", [["driver", "主驾"], ["passenger", "副驾"]], savedParamValues.seat),
        makeSelField("rc-param-seat-level", "座椅档位", [[0, "0档(关闭)"], [1, "1档"], [2, "2档"], [3, "3档"]], savedParamValues.seatLevel),
        makeSelField("rc-param-steering-enable", "开关模式", [["true", "开启"], ["false", "关闭"]], savedParamValues.steeringEnable)
      );

      top.append(tempPanel, ctrlGrid);
      card.append(top);

      const paramHint = document.createElement("p");
      paramHint.className = "hint";
      paramHint.style.margin = "0";
      paramHint.textContent = "座椅档位选「0档(关闭)」可关闭对应座椅加热/通风；「开关模式」选「关闭」可关闭方向盘加热、座舱通风、除霜与极速升/降温。";
      card.append(paramHint);

      const actionGrid = document.createElement("div");
      actionGrid.className = "rc-climate-actions";
      for (const act of climateItems) actionGrid.append(createRcBtn(act));
      card.append(actionGrid);
      climateDeck.append(card);
    }
  }

  function calcDepartureTriggerTime(timeStr, durationMin) {
    const raw = String(timeStr || "07:30").trim();
    const parts = raw.split(":");
    const leadMin = Math.max(5, Math.min(30, Math.round(Number(durationMin || 15))));
    if (parts.length !== 2 || !/^\d{2}$/.test(parts[0]) || !/^\d{2}$/.test(parts[1])) {
      return { triggerTime: raw, leadMin, prevDay: false };
    }
    const total = Number(parts[0]) * 60 + Number(parts[1]);
    if (!Number.isFinite(total) || total < 0 || total >= 1440) {
      return { triggerTime: raw, leadMin, prevDay: false };
    }
    const shifted = total - leadMin;
    const prevDay = shifted < 0;
    const norm = ((shifted % 1440) + 1440) % 1440;
    const hh = String(Math.floor(norm / 60)).padStart(2, "0");
    const mm = String(norm % 60).padStart(2, "0");
    return { triggerTime: `${hh}:${mm}`, leadMin, prevDay };
  }

  function syncDepartureFormFieldStates() {
    const acEnabled = Boolean(document.getElementById("rc-dep-ac-enabled")?.checked);
    const acModeEl = document.getElementById("rc-dep-ac-mode");
    const tempEl = document.getElementById("rc-dep-temp");
    const acMode = acModeEl ? String(acModeEl.value || "normal") : "normal";
    if (acModeEl) acModeEl.disabled = !acEnabled;
    if (tempEl) tempEl.disabled = !acEnabled || acMode === "rapid_warm" || acMode === "rapid_cool";
    const triggerHint = document.getElementById("rc-dep-trigger-hint");
    if (triggerHint) {
      const timeVal = document.getElementById("rc-dep-time")?.value || "07:30";
      const durVal = document.getElementById("rc-dep-duration")?.value || 15;
      const calc = calcDepartureTriggerTime(timeVal, durVal);
      triggerHint.textContent = `预计提前 ${calc.leadMin} 分钟于 ${calc.prevDay ? "前一天 " : ""}${calc.triggerTime} 自动启动预调；若保存时已处于该预调窗口内将立即启动。`;
    }
  }

  function summarizeDepartureCloudActions(plan) {
    if (!plan || typeof plan !== "object") return [];
    const items = [];
    if (plan.ac_enabled) {
      const m = String(plan.ac_mode || "normal");
      if (m === "rapid_warm") items.push("极速升温");
      else if (m === "rapid_cool") items.push("极速降温");
      else items.push(`远程空调 ${Number(plan.temperature ?? 22).toFixed(1)}°C`);
    }
    const shD = Number(plan.seat_heat_driver_level || 0);
    const shP = Number(plan.seat_heat_passenger_level || 0);
    const svD = Number(plan.seat_vent_driver_level || 0);
    const svP = Number(plan.seat_vent_passenger_level || 0);
    if (shD > 0) items.push(`主驾座椅加热 ${shD}档`);
    if (shP > 0) items.push(`副驾座椅加热 ${shP}档`);
    if (svD > 0) items.push(`主驾座椅通风 ${svD}档`);
    if (svP > 0) items.push(`副驾座椅通风 ${svP}档`);
    if (plan.steering_heat) items.push("方向盘加热");
    if (plan.defrost) items.push("前风挡除霜");
    if (plan.cabin_ventilation) items.push("座舱通风");
    return items;
  }

  function renderDeparturePlan(plan) {
    if (!plan || typeof plan !== "object") return;
    if (!state.depDirty) {
      state.savedDeparturePlan = { ...plan };
    }
    const nativePill = document.getElementById("rc-dep-native-pill");
    const cloudPill = document.getElementById("rc-dep-cloud-pill");
    const statusText = document.getElementById("rc-dep-status-text");
    const depTabDot = document.getElementById("rc-tab-dep-dot");
    if (depTabDot) depTabDot.hidden = !Boolean(plan.enabled);

    const nStatus = String(plan.native_status || "idle");
    if (nativePill) {
      if (nStatus === "synced") {
        nativePill.className = "pill pill-success";
        nativePill.textContent = "原车已同步";
      } else if (nStatus === "failed") {
        nativePill.className = "pill pill-warning";
        nativePill.textContent = "原车不可用";
      } else if (nStatus === "skipped") {
        nativePill.className = "pill";
        nativePill.textContent = "原车已跳过";
      } else if (nStatus === "disabled") {
        nativePill.className = "pill";
        nativePill.textContent = "原车已关闭";
      } else {
        nativePill.className = "pill";
        nativePill.textContent = "原车未同步";
      }
    }
    if (cloudPill) {
      if (plan.enabled && plan.cloud_fallback_active) {
        const calc = calcDepartureTriggerTime(plan.time || "07:30", plan.duration_min ?? 15);
        cloudPill.className = "pill pill-brand";
        cloudPill.textContent = `云端 ${calc.triggerTime} 启动（${plan.time || "07:30"} 出发）`;
      } else if (plan.enabled && !plan.cloud_fallback_active) {
        cloudPill.className = "pill";
        cloudPill.textContent = "云端待命";
      } else {
        cloudPill.className = "pill";
        cloudPill.textContent = "云端未启用";
      }
    }
    if (statusText) {
      const parts = [];
      if (plan.native_message) parts.push(`原车状态：${plan.native_message}`);
      if (plan.last_cloud_run_at || plan.last_cloud_run_summary) {
        const at = plan.last_cloud_run_at ? `${formatIsoShort(plan.last_cloud_run_at)} ` : "";
        parts.push(`最近云端执行：${at}${plan.last_cloud_run_summary || plan.last_cloud_run_status || ""}`);
      }
      statusText.textContent = parts.join(" · ") || "尚未同步预约出行计划。";
    }

    if (state.depDirty) {
      syncDepartureFormFieldStates();
      return;
    }
    const setChk = (id, val) => { const el = document.getElementById(id); if (el) el.checked = Boolean(val); };
    const setVal = (id, val) => { const el = document.getElementById(id); if (el) el.value = String(val); };
    setChk("rc-dep-enabled", plan.enabled);
    setVal("rc-dep-mode", plan.mode || "native_fallback");
    setVal("rc-dep-time", plan.time || "07:30");
    setVal("rc-dep-duration", plan.duration_min ?? 15);
    setVal("rc-dep-ac-mode", plan.ac_mode || "normal");
    setVal("rc-dep-temp", plan.temperature ?? 22);
    setVal("rc-dep-sh-d", plan.seat_heat_driver_level ?? 0);
    setVal("rc-dep-sv-d", plan.seat_vent_driver_level ?? 0);
    setVal("rc-dep-sh-p", plan.seat_heat_passenger_level ?? 0);
    setVal("rc-dep-sv-p", plan.seat_vent_passenger_level ?? 0);
    setChk("rc-dep-ac-enabled", plan.ac_enabled !== false);
    setChk("rc-dep-bw", plan.battery_warm);
    setChk("rc-dep-sw", plan.steering_heat);
    setChk("rc-dep-df", plan.defrost);
    setChk("rc-dep-cv", plan.cabin_ventilation);
    setChk("rc-dep-notify", plan.notify_on_run !== false);
    const activeDays = new Set(Array.isArray(plan.days) ? plan.days.map((d) => Number(d)) : [1, 2, 3, 4, 5]);
    document.querySelectorAll('#rc-dep-days input[type="checkbox"]').forEach((cb) => {
      cb.checked = activeDays.has(Number(cb.value));
    });
    syncDepartureFormFieldStates();
  }

  function collectDeparturePlanPayload() {
    const getChk = (id) => Boolean(document.getElementById(id)?.checked);
    const getVal = (id, dflt) => document.getElementById(id)?.value ?? dflt;
    const days = [];
    document.querySelectorAll('#rc-dep-days input[type="checkbox"]:checked').forEach((cb) => {
      const n = Number(cb.value);
      if (Number.isInteger(n) && n >= 1 && n <= 7) days.push(n);
    });
    return {
      enabled: getChk("rc-dep-enabled"),
      mode: String(getVal("rc-dep-mode", "native_fallback")),
      time: String(getVal("rc-dep-time", "07:30")),
      days,
      ac_enabled: getChk("rc-dep-ac-enabled"),
      ac_mode: String(getVal("rc-dep-ac-mode", "normal")),
      temperature: Number(getVal("rc-dep-temp", 22)),
      duration_min: Number(getVal("rc-dep-duration", 15)),
      battery_warm: getChk("rc-dep-bw"),
      seat_heat_driver_level: Number(getVal("rc-dep-sh-d", 0)),
      seat_vent_driver_level: Number(getVal("rc-dep-sv-d", 0)),
      seat_heat_passenger_level: Number(getVal("rc-dep-sh-p", 0)),
      seat_vent_passenger_level: Number(getVal("rc-dep-sv-p", 0)),
      steering_heat: getChk("rc-dep-sw"),
      defrost: getChk("rc-dep-df"),
      cabin_ventilation: getChk("rc-dep-cv"),
      notify_on_run: getChk("rc-dep-notify"),
      confirm_ack: true,
    };
  }

  function getFilteredRcLogs() {
    const all = Array.isArray(state.rcLogsAll) ? state.rcLogsAll : [];
    if (state.rcLogsFilter === "ok") return all.filter((it) => Boolean(it && it.ok));
    if (state.rcLogsFilter === "fail") return all.filter((it) => Boolean(it && !it.ok));
    return all;
  }

  function updateRcLogsShadows() {
    const vp = document.getElementById("rc-logs-viewport");
    if (!vp) return;
    vp.classList.toggle("more-start", vp.scrollTop > 2);
    vp.classList.toggle("more-end", vp.scrollTop + vp.clientHeight < vp.scrollHeight - 2);
  }

  function renderRcLogsView() {
    const logsList = document.getElementById("rc-logs-list");
    const countPill = document.getElementById("rc-logs-count-pill");
    const summaryEl = document.getElementById("rc-logs-page-summary");
    const prevBtn = document.getElementById("btn-rc-logs-prev");
    const nextBtn = document.getElementById("btn-rc-logs-next");
    const pageNumEl = document.getElementById("rc-logs-page-num");
    const loadMoreBtn = document.getElementById("btn-rc-logs-load-more");
    const sentinel = document.getElementById("rc-logs-scroll-sentinel");
    const sizeSelect = document.getElementById("rc-logs-page-size");
    const sizeLabel = document.querySelector(".rc-logs-size-label");
    if (!logsList) return;

    const all = Array.isArray(state.rcLogsAll) ? state.rcLogsAll : [];
    const filtered = getFilteredRcLogs();
    const isScroll = state.rcLogsMode === "scroll";
    const pageSize = Math.max(1, Number(state.rcLogsPageSize || 5));

    if (countPill) {
      countPill.textContent = state.rcLogsFilter === "all"
        ? `${all.length} 条`
        : `${filtered.length} / ${all.length} 条`;
    }

    logsList.replaceChildren();
    if (state.account?.vault_locked) {
      const p = document.createElement("p");
      p.className = "hint";
      p.style.margin = "0.4rem 0.2rem";
      p.textContent = "个人数据端到端加密已锁定，解锁后可查看历史控车记录。";
      logsList.append(p);
      if (summaryEl) summaryEl.textContent = "已锁定";
      if (prevBtn) prevBtn.hidden = true;
      if (nextBtn) nextBtn.hidden = true;
      if (pageNumEl) pageNumEl.hidden = true;
      if (sizeSelect) sizeSelect.hidden = true;
      if (sizeLabel) sizeLabel.hidden = true;
      if (loadMoreBtn) loadMoreBtn.hidden = true;
      if (sentinel) sentinel.hidden = true;
      return;
    }

    if (sizeSelect) sizeSelect.hidden = false;
    if (sizeLabel) sizeLabel.hidden = false;

    if (filtered.length === 0) {
      const p = document.createElement("p");
      p.className = "hint";
      p.style.margin = "0.4rem 0.2rem";
      p.textContent = all.length === 0 ? "暂无控车操作记录。" : "当前筛选条件下暂无控车记录。";
      logsList.append(p);
      if (summaryEl) summaryEl.textContent = all.length === 0 ? "共 0 条记录" : `筛选结果 0 / ${all.length} 条`;
      if (prevBtn) { prevBtn.hidden = isScroll; prevBtn.disabled = true; }
      if (nextBtn) { nextBtn.hidden = isScroll; nextBtn.disabled = true; }
      if (pageNumEl) { pageNumEl.hidden = isScroll; pageNumEl.textContent = "1 / 1"; }
      if (loadMoreBtn) loadMoreBtn.hidden = true;
      if (sentinel) sentinel.hidden = true;
      return;
    }

    let visible = [];
    if (isScroll) {
      const count = Math.min(filtered.length, Math.max(pageSize, state.rcLogsLoadedCount));
      state.rcLogsLoadedCount = count;
      visible = filtered.slice(0, count);
      const hasMore = count < filtered.length;
      if (summaryEl) summaryEl.textContent = `已加载 ${count} / ${filtered.length} 条${hasMore ? " · 向下滚动自动加载" : " · 已显示全部"}`;
      if (prevBtn) prevBtn.hidden = true;
      if (nextBtn) nextBtn.hidden = true;
      if (pageNumEl) pageNumEl.hidden = true;
      if (loadMoreBtn) {
        loadMoreBtn.hidden = false;
        loadMoreBtn.textContent = hasMore ? `加载更多（余 ${filtered.length - count}）` : "已全部加载";
        loadMoreBtn.disabled = !hasMore;
      }
      if (sentinel) sentinel.hidden = !hasMore;
    } else {
      const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
      state.rcLogsPage = Math.min(totalPages, Math.max(1, state.rcLogsPage));
      const start = (state.rcLogsPage - 1) * pageSize;
      visible = filtered.slice(start, start + pageSize);
      if (summaryEl) summaryEl.textContent = `第 ${start + 1}–${start + visible.length} 条 · 共 ${filtered.length} 条`;
      if (prevBtn) { prevBtn.hidden = false; prevBtn.disabled = state.rcLogsPage <= 1; }
      if (nextBtn) { nextBtn.hidden = false; nextBtn.disabled = state.rcLogsPage >= totalPages; }
      if (pageNumEl) { pageNumEl.hidden = false; pageNumEl.textContent = `${state.rcLogsPage} / ${totalPages}`; }
      if (loadMoreBtn) loadMoreBtn.hidden = true;
      if (sentinel) sentinel.hidden = true;
    }

    for (const item of visible) {
      const row = document.createElement("div");
      row.className = "rc-log-item";
      const main = document.createElement("div");
      main.className = "rc-log-item-main";
      const title = document.createElement("strong");
      title.textContent = item.action_label || item.action || "控车指令";
      const meta = document.createElement("span");
      meta.className = "rc-log-item-meta mono";
      meta.textContent = `${formatIsoShort(item.executed_at || item.created_at)} · ${item.message || item.command_status || ""}`;
      main.append(title, meta);
      const badge = document.createElement("span");
      badge.className = `pill ${item.ok ? "pill-success" : "pill-danger"}`;
      badge.textContent = item.command_status || (item.ok ? "成功" : "失败");
      row.append(main, badge);
      logsList.append(row);
    }
    window.requestAnimationFrame(updateRcLogsShadows);
  }

  function loadMoreRcLogs() {
    if (state.rcLogsMode !== "scroll") return false;
    const filtered = getFilteredRcLogs();
    if (state.rcLogsLoadedCount >= filtered.length) return false;
    state.rcLogsLoadedCount = Math.min(filtered.length, state.rcLogsLoadedCount + Math.max(1, Number(state.rcLogsPageSize || 5)));
    renderRcLogsView();
    return true;
  }

  function renderRemoteControlPanel(acc) {
    const rc = acc.remote_control || {};
    const adminOffEl = document.getElementById("rc-state-admin-off");
    const needDiscEl = document.getElementById("rc-state-need-disclaimer");
    const readyEl = document.getElementById("rc-state-ready");
    const userToggle = document.getElementById("rc-user-enabled-toggle");
    const userStatusPill = document.getElementById("rc-user-status-pill");
    const acceptedMeta = document.getElementById("rc-accepted-meta");
    const disabledHint = document.getElementById("rc-controls-disabled-hint");
    const controlsArea = document.getElementById("rc-controls-area");

    const adminEnabled = Boolean(rc.admin_enabled);
    const discAccepted = Boolean(rc.disclaimer_accepted);
    const userEnabled = Boolean(rc.user_enabled);

    if (adminOffEl) adminOffEl.hidden = adminEnabled;
    if (needDiscEl) needDiscEl.hidden = !adminEnabled || discAccepted;
    if (readyEl) readyEl.hidden = !adminEnabled || !discAccepted;

    if (adminEnabled && discAccepted) {
      if (userToggle) userToggle.checked = userEnabled;
      if (userStatusPill) {
        userStatusPill.className = `pill ${userEnabled ? "pill-success" : ""}`;
        userStatusPill.textContent = userEnabled ? "已开启" : "已关闭";
      }
      if (acceptedMeta) {
        acceptedMeta.textContent = rc.disclaimer_accepted_at
          ? `免责确认于 ${formatIsoShort(rc.disclaimer_accepted_at)}`
          : "";
      }
      renderRcLiveStrip(acc.vehicle_snapshot || null);
      if (disabledHint) disabledHint.hidden = userEnabled;
      if (controlsArea) controlsArea.hidden = !userEnabled;
      if (userEnabled) {
        renderRemoteControlActions(rc.actions || []);
        renderDeparturePlan(rc.departure_plan || null);
        activateRcPage(state.activeRcPage || "quick");
      }
    } else {
      renderRcLiveStrip(null);
    }

    state.rcLogsAll = Array.isArray(acc.remote_control_logs) ? acc.remote_control_logs : [];
    renderRcLogsView();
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
    const vaultLockedCard = document.getElementById("vault-locked-card");
    const e2eePill = document.getElementById("vehicle-e2ee-pill");
    if (vaultLockedCard) vaultLockedCard.hidden = !acc.vault_locked;
    if (e2eePill) {
      e2eePill.className = acc.vault_locked ? "pill pill-warning" : "pill pill-brand";
      e2eePill.textContent = acc.vault_locked
        ? "端到端加密已锁定 · 请输入密码解锁"
        : "用户密钥端到端加密 · 管理员不可见";
    }
    renderVehicleCard(acc.vehicle_snapshot || null, Boolean(acc.gric_configured));
    renderRemoteControlPanel(acc);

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
      "vault-unlock-password",
      "rc-pin-code",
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
    state.rcLogsAll = [];
    state.rcLogsPage = 1;
    state.rcLogsLoadedCount = Math.max(1, Number(state.rcLogsPageSize || 5));
    state.tripsLastData = [];
    state.tripsChartActiveIdx = -1;
    state.lastVehicleRenderKey = "";
    state.lastRcActionsKey = "";
    const rcLogsListEl = document.getElementById("rc-logs-list");
    if (rcLogsListEl) rcLogsListEl.replaceChildren();
    const tripsCardEl = document.getElementById("trips-analytics-card");
    if (tripsCardEl) tripsCardEl.hidden = true;
    const tpSpeedEl = document.getElementById("trackpoints-speed-wrap");
    if (tpSpeedEl) { tpSpeedEl.replaceChildren(); tpSpeedEl.hidden = true; }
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

  async function refreshAccountOnly() {
    const me = await apiFetch("/api/account/me");
    renderAccountDashboard(me);
    return me;
  }

  async function refreshSessionAndPublic() {
    const [infoRes, meRes] = await Promise.allSettled([
      apiFetch("/api/public/info"),
      apiFetch("/api/account/me"),
    ]);
    if (infoRes.status === "fulfilled") {
      applyPublicInfo(infoRes.value);
    } else {
      throw infoRes.reason;
    }
    if (meRes.status === "fulfilled") {
      renderAccountDashboard(meRes.value);
    } else if (meRes.reason && meRes.reason.status === 401) {
      state.account = null;
      document.getElementById("dashboard-section").hidden = true;
      document.getElementById("auth-section").hidden = false;
      applyInitialAuthParams();
    } else if (meRes.reason) {
      showToast(meRes.reason.message, "danger");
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

    // Vehicle subtabs + full keyboard navigation (ArrowLeft/ArrowRight/Home/End)
    const vehTabs = Array.from(document.querySelectorAll(".vehicle-subtab"));
    vehTabs.forEach((tab, idx) => {
      tab.addEventListener("click", () => activateVehicleTab(tab.id));
      tab.addEventListener("keydown", (e) => {
        let nextIdx = -1;
        if (e.key === "ArrowRight") nextIdx = (idx + 1) % vehTabs.length;
        else if (e.key === "ArrowLeft") nextIdx = (idx - 1 + vehTabs.length) % vehTabs.length;
        else if (e.key === "Home") nextIdx = 0;
        else if (e.key === "End") nextIdx = vehTabs.length - 1;
        if (nextIdx >= 0) {
          e.preventDefault();
          vehTabs[nextIdx].focus();
          activateVehicleTab(vehTabs[nextIdx].id);
        }
      });
    });

    // Horizontal wheel convenience & scrollability fade fallback (Modern Web Guidance)
    document.querySelectorAll(".workspace-tabs, .vehicle-subtabs, .rc-subtabs").forEach((strip) => {
      strip.addEventListener("wheel", (e) => {
        if (strip.scrollWidth <= strip.clientWidth + 2) return;
        if (Math.abs(e.deltaY) > Math.abs(e.deltaX)) {
          const atStart = strip.scrollLeft <= 0 && e.deltaY < 0;
          const atEnd = strip.scrollLeft + strip.clientWidth >= strip.scrollWidth - 1 && e.deltaY > 0;
          if (!atStart && !atEnd) {
            e.preventDefault();
            strip.scrollLeft += e.deltaY;
          }
        }
      }, { passive: false });

      if (!window.CSS || !CSS.supports("animation-timeline", "scroll()")) {
        const updateFade = () => {
          strip.classList.toggle("more-start", strip.scrollLeft > 2);
          strip.classList.toggle("more-end", strip.scrollLeft + strip.clientWidth < strip.scrollWidth - 2);
        };
        strip.addEventListener("scroll", updateFade, { passive: true });
        window.addEventListener("resize", updateFade, { passive: true });
        updateFade();
      }
    });

    // Remote Control 3-page tabs + stepper buttons
    const rcTabs = Array.from(document.querySelectorAll(".rc-subtab"));
    rcTabs.forEach((tab, idx) => {
      tab.addEventListener("click", () => activateRcPage(tab.dataset.rcPage || "quick"));
      tab.addEventListener("keydown", (e) => {
        let nextIdx = -1;
        if (e.key === "ArrowRight") nextIdx = (idx + 1) % rcTabs.length;
        else if (e.key === "ArrowLeft") nextIdx = (idx - 1 + rcTabs.length) % rcTabs.length;
        else if (e.key === "Home") nextIdx = 0;
        else if (e.key === "End") nextIdx = rcTabs.length - 1;
        if (nextIdx >= 0) {
          e.preventDefault();
          rcTabs[nextIdx].focus();
          activateRcPage(rcTabs[nextIdx].dataset.rcPage || "quick");
        }
      });
    });
    const rcPrevPageBtn = document.getElementById("btn-rc-page-prev");
    if (rcPrevPageBtn) {
      rcPrevPageBtn.addEventListener("click", () => {
        const curIdx = Math.max(0, RC_PAGES.indexOf(state.activeRcPage));
        if (curIdx > 0) activateRcPage(RC_PAGES[curIdx - 1]);
      });
    }
    const rcNextPageBtn = document.getElementById("btn-rc-page-next");
    if (rcNextPageBtn) {
      rcNextPageBtn.addEventListener("click", () => {
        const curIdx = Math.max(0, RC_PAGES.indexOf(state.activeRcPage));
        if (curIdx < RC_PAGES.length - 1) activateRcPage(RC_PAGES[curIdx + 1]);
      });
    }

    // Remote Control live refresh & bounded logs pagination / wheel-scroll loading
    const refreshRcState = async (triggerBtn, okMsg) => {
      if (triggerBtn) triggerBtn.disabled = true;
      try {
        await refreshAccountOnly();
        showToast(okMsg, "success");
      } catch (err) {
        showToast(err.message || "刷新失败", "danger");
      } finally {
        if (triggerBtn) triggerBtn.disabled = false;
      }
    };
    const rcRefreshStateBtn = document.getElementById("btn-rc-refresh-state");
    if (rcRefreshStateBtn) {
      rcRefreshStateBtn.addEventListener("click", () => refreshRcState(rcRefreshStateBtn, "已刷新车控状态与实时车况"));
    }
    const rcLogsRefreshBtn = document.getElementById("btn-rc-logs-refresh");
    if (rcLogsRefreshBtn) {
      rcLogsRefreshBtn.addEventListener("click", () => {
        state.rcLogsPage = 1;
        state.rcLogsLoadedCount = Math.max(1, Number(state.rcLogsPageSize || 5));
        refreshRcState(rcLogsRefreshBtn, "控车记录已刷新");
      });
    }
    document.querySelectorAll(".rc-log-filter-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.rcLogsFilter = btn.dataset.rcLogFilter || "all";
        state.rcLogsPage = 1;
        state.rcLogsLoadedCount = Math.max(1, Number(state.rcLogsPageSize || 5));
        document.querySelectorAll(".rc-log-filter-btn").forEach((b) => b.setAttribute("aria-pressed", b === btn ? "true" : "false"));
        renderRcLogsView();
      });
    });
    document.querySelectorAll(".rc-log-mode-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.rcLogsMode = btn.dataset.rcLogMode === "scroll" ? "scroll" : "page";
        state.rcLogsPage = 1;
        state.rcLogsLoadedCount = Math.max(1, Number(state.rcLogsPageSize || 5));
        document.querySelectorAll(".rc-log-mode-btn").forEach((b) => b.setAttribute("aria-pressed", b === btn ? "true" : "false"));
        const vp = document.getElementById("rc-logs-viewport");
        if (vp) vp.scrollTop = 0;
        renderRcLogsView();
      });
    });
    const rcLogsSizeSel = document.getElementById("rc-logs-page-size");
    if (rcLogsSizeSel) {
      rcLogsSizeSel.addEventListener("change", () => {
        const val = Number.parseInt(rcLogsSizeSel.value, 10);
        state.rcLogsPageSize = val === 10 ? 10 : 5;
        state.rcLogsPage = 1;
        state.rcLogsLoadedCount = state.rcLogsPageSize;
        renderRcLogsView();
      });
    }
    const rcLogsPrevBtn = document.getElementById("btn-rc-logs-prev");
    if (rcLogsPrevBtn) {
      rcLogsPrevBtn.addEventListener("click", () => {
        state.rcLogsPage = Math.max(1, state.rcLogsPage - 1);
        const vp = document.getElementById("rc-logs-viewport");
        if (vp) vp.scrollTop = 0;
        renderRcLogsView();
      });
    }
    const rcLogsNextBtn = document.getElementById("btn-rc-logs-next");
    if (rcLogsNextBtn) {
      rcLogsNextBtn.addEventListener("click", () => {
        state.rcLogsPage += 1;
        const vp = document.getElementById("rc-logs-viewport");
        if (vp) vp.scrollTop = 0;
        renderRcLogsView();
      });
    }
    const rcLogsMoreBtn = document.getElementById("btn-rc-logs-load-more");
    if (rcLogsMoreBtn) {
      rcLogsMoreBtn.addEventListener("click", () => loadMoreRcLogs());
    }
    const rcLogsVp = document.getElementById("rc-logs-viewport");
    const rcLogsSentinel = document.getElementById("rc-logs-scroll-sentinel");
    if (rcLogsVp) {
      rcLogsVp.addEventListener("scroll", () => {
        updateRcLogsShadows();
        if (state.rcLogsMode === "scroll" && rcLogsVp.scrollTop + rcLogsVp.clientHeight >= rcLogsVp.scrollHeight - 40) {
          loadMoreRcLogs();
        }
      }, { passive: true });
      if (rcLogsSentinel && "IntersectionObserver" in window) {
        state.rcLogsScrollObserver = new IntersectionObserver((entries) => {
          if (entries.some((e) => e.isIntersecting) && state.rcLogsMode === "scroll") {
            loadMoreRcLogs();
          }
        }, { root: rcLogsVp, rootMargin: "48px" });
        state.rcLogsScrollObserver.observe(rcLogsSentinel);
      }
      updateRcLogsShadows();
    }

    // Driving Trips chart type & metric switchers
    document.querySelectorAll(".trips-chart-type-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.tripsChartType = btn.dataset.chartType === "line" ? "line" : "bar";
        document.querySelectorAll(".trips-chart-type-btn").forEach((b) => b.setAttribute("aria-pressed", b === btn ? "true" : "false"));
        if (state.tripsLastData.length > 0) renderTripsAnalytics(state.tripsLastData);
      });
    });
    document.querySelectorAll(".trips-metric-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.tripsChartMetric = btn.dataset.tripMetric || "energy";
        document.querySelectorAll(".trips-metric-btn").forEach((b) => b.setAttribute("aria-pressed", b === btn ? "true" : "false"));
        if (state.tripsLastData.length > 0) renderTripsAnalytics(state.tripsLastData);
      });
    });

    // User-keyed E2EE Vault unlock form
    const vaultUnlockForm = document.getElementById("vault-unlock-form");
    if (vaultUnlockForm) {
      vaultUnlockForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        if (!vaultUnlockForm.reportValidity()) return;
        const pwEl = document.getElementById("vault-unlock-password");
        const errEl = document.getElementById("vault-unlock-error");
        const btn = document.getElementById("btn-vault-unlock");
        if (errEl) errEl.hidden = true;
        if (btn) btn.disabled = true;
        try {
          const res = await apiFetch("/api/account/vault/unlock", {
            method: "POST",
            body: JSON.stringify({ password: pwEl.value }),
          });
          pwEl.value = "";
          if (res.account) renderAccountDashboard(res.account);
          else await refreshSessionAndPublic();
          showToast("个人加密数据已解锁", "success");
        } catch (err) {
          if (errEl) {
            errEl.textContent = err.message;
            errEl.hidden = false;
          }
          showToast(err.message, "danger");
        } finally {
          if (btn) btn.disabled = false;
        }
      });
    }

    // Driving trips & trackpoints & charging records
    const loadTripsBtn = document.getElementById("btn-load-trips");
    if (loadTripsBtn) loadTripsBtn.addEventListener("click", () => loadTripsPage(1));
    const tripsPrevBtn = document.getElementById("btn-trips-prev");
    if (tripsPrevBtn) tripsPrevBtn.addEventListener("click", () => loadTripsPage(Math.max(1, state.tripsPage - 1)));
    const tripsNextBtn = document.getElementById("btn-trips-next");
    if (tripsNextBtn) tripsNextBtn.addEventListener("click", () => loadTripsPage(state.tripsPage + 1));
    const tpCloseBtn = document.getElementById("btn-trackpoints-close");
    if (tpCloseBtn) {
      tpCloseBtn.addEventListener("click", () => {
        const panel = document.getElementById("trip-trackpoints-panel");
        if (panel) panel.hidden = true;
      });
    }

    const loadChgBtn = document.getElementById("btn-load-charging-records");
    if (loadChgBtn) loadChgBtn.addEventListener("click", () => loadChargingRecordsPage(1));
    const chgPrevBtn = document.getElementById("btn-charge-prev");
    if (chgPrevBtn) chgPrevBtn.addEventListener("click", () => loadChargingRecordsPage(Math.max(1, state.chargingPage - 1)));
    const chgNextBtn = document.getElementById("btn-charge-next");
    if (chgNextBtn) chgNextBtn.addEventListener("click", () => loadChargingRecordsPage(state.chargingPage + 1));

    // Remote Control 50s disclaimer flow
    const rcDiscDialog = document.getElementById("rc-disclaimer-dialog");
    const rcDiscChk = document.getElementById("rc-disclaimer-checkbox");
    const rcDiscConfirmBtn = document.getElementById("btn-rc-disclaimer-confirm");
    const rcDiscCancelBtn = document.getElementById("btn-rc-disclaimer-cancel");
    const rcStartDiscBtn = document.getElementById("btn-rc-start-disclaimer");

    if (rcDiscDialog) {
      rcDiscDialog.addEventListener("cancel", (e) => {
        e.preventDefault();
      });
    }
    if (rcDiscChk) {
      rcDiscChk.addEventListener("change", () => updateRcDisclaimerCountdownUi());
    }
    if (rcDiscCancelBtn && rcDiscDialog) {
      rcDiscCancelBtn.addEventListener("click", () => {
        stopRcDisclaimerTimer();
        closeDialogSmooth(rcDiscDialog);
      });
    }
    if (rcStartDiscBtn && rcDiscDialog) {
      rcStartDiscBtn.addEventListener("click", async () => {
        rcStartDiscBtn.disabled = true;
        try {
          const res = await apiFetch("/api/account/vehicle/control/disclaimer/start", { method: "POST" });
          state.rcDisclaimerVersion = res.version || "";
          const verEl = document.getElementById("rc-disclaimer-version");
          const secEl = document.getElementById("rc-disclaimer-sections");
          const errEl = document.getElementById("rc-disclaimer-error");
          if (verEl) verEl.textContent = state.rcDisclaimerVersion || "--";
          if (secEl) renderLegalSections(secEl, res.sections || []);
          if (rcDiscChk) rcDiscChk.checked = false;
          if (errEl) errEl.hidden = true;
          startRcDisclaimerCountdown(res.remaining_sec ?? res.wait_sec ?? 50);
          if (!rcDiscDialog.open) rcDiscDialog.showModal();
        } catch (err) {
          showToast(err.message, "danger");
        } finally {
          rcStartDiscBtn.disabled = false;
        }
      });
    }
    if (rcDiscConfirmBtn && rcDiscDialog) {
      rcDiscConfirmBtn.addEventListener("click", async () => {
        if (state.rcDisclaimerRemaining > 0 || !(rcDiscChk && rcDiscChk.checked)) return;
        rcDiscConfirmBtn.disabled = true;
        const errEl = document.getElementById("rc-disclaimer-error");
        if (errEl) errEl.hidden = true;
        try {
          const res = await apiFetch("/api/account/vehicle/control/disclaimer/accept", {
            method: "POST",
            body: JSON.stringify({
              version: state.rcDisclaimerVersion,
              accepted: true,
            }),
          });
          stopRcDisclaimerTimer();
          await closeDialogSmooth(rcDiscDialog);
          if (res.account) renderAccountDashboard(res.account);
          else await refreshSessionAndPublic();
          showToast("已完成 50 秒风险免责确认，远程车控已启用", "success");
        } catch (err) {
          if (err.code === "disclaimer_read_time_insufficient" && err.detail?.remaining_sec !== undefined) {
            startRcDisclaimerCountdown(Number(err.detail.remaining_sec));
          }
          if (errEl) {
            errEl.textContent = err.message;
            errEl.hidden = false;
          }
          showToast(err.message, "warning");
          updateRcDisclaimerCountdownUi();
        }
      });
    }

    // Remote Control user self-toggle
    const rcUserToggle = document.getElementById("rc-user-enabled-toggle");
    if (rcUserToggle) {
      rcUserToggle.addEventListener("change", async () => {
        const wantEnabled = rcUserToggle.checked;
        rcUserToggle.disabled = true;
        try {
          const updated = await apiFetch("/api/account/settings", {
            method: "PUT",
            body: JSON.stringify({ remote_control_enabled_by_user: wantEnabled }),
          });
          renderAccountDashboard(updated);
          showToast(wantEnabled ? "已开启本账号远程车控" : "已关闭本账号远程车控", "success");
        } catch (err) {
          rcUserToggle.checked = !wantEnabled;
          showToast(err.message, "danger");
        } finally {
          rcUserToggle.disabled = false;
        }
      });
    }

    // Remote Control secondary confirmation modal & execution
    const rcConfirmDialog = document.getElementById("rc-confirm-dialog");
    wireDialogAnimatedCancel(rcConfirmDialog);
    if (rcConfirmDialog) {
      rcConfirmDialog.addEventListener("close", () => {
        state.rcPendingAction = null;
      });
    }
    const rcConfirmCancel = document.getElementById("btn-rc-confirm-cancel");
    if (rcConfirmCancel && rcConfirmDialog) {
      rcConfirmCancel.addEventListener("click", () => {
        state.rcPendingAction = null;
        closeDialogSmooth(rcConfirmDialog);
      });
    }
    const rcConfirmSubmit = document.getElementById("btn-rc-confirm-submit");
    if (rcConfirmSubmit && rcConfirmDialog) {
      rcConfirmSubmit.addEventListener("click", async () => {
        const pending = state.rcPendingAction;
        if (!pending) return;
        rcConfirmSubmit.disabled = true;
        const errEl = document.getElementById("rc-confirm-error");
        if (errEl) errEl.hidden = true;
        const pinInput = document.getElementById("rc-pin-code");
        const pinCode = pinInput ? pinInput.value.trim() : "";
        try {
          if (pending.customEndpoint) {
            const res = await apiFetch(pending.customEndpoint, {
              method: "POST",
              body: JSON.stringify(pending.customBody || { confirm_ack: true }),
            });
            state.rcPendingAction = null;
            await closeDialogSmooth(rcConfirmDialog);
            if (res.departure_plan) {
              state.depDirty = false;
              state.savedDeparturePlan = { ...res.departure_plan };
              renderDeparturePlan(res.departure_plan);
            }
            showToast(res.message || res.summary || "操作已完成", res.ok ? "success" : "warning");
            await refreshAccountOnly();
            return;
          }
          const res = await apiFetch("/api/account/vehicle/control/execute", {
            method: "POST",
            body: JSON.stringify({
              action: pending.actionObj.action,
              params: pending.params || {},
              confirm_ack: true,
              pin_code: pinCode,
            }),
          });
          if (pinInput) pinInput.value = "";
          state.rcPendingAction = null;
          await closeDialogSmooth(rcConfirmDialog);
          renderRcFeedback(res);
          showToast(res.message || "车控指令已发送", res.ok ? "success" : "warning");
          await refreshAccountOnly();
        } catch (err) {
          if (errEl) {
            errEl.textContent = err.message;
            errEl.hidden = false;
          }
          showToast(err.message, "danger");
        } finally {
          rcConfirmSubmit.disabled = false;
        }
      });
    }

    // Remote Control manual poll status
    const rcPollBtn = document.getElementById("btn-rc-poll");
    if (rcPollBtn) {
      rcPollBtn.addEventListener("click", async () => {
        if (!state.rcLastSessionId) return;
        rcPollBtn.disabled = true;
        try {
          const res = await apiFetch("/api/account/vehicle/control/poll", {
            method: "POST",
            body: JSON.stringify({ session_id: state.rcLastSessionId }),
          });
          renderRcFeedback(res);
          showToast(res.message || "已刷新指令状态", "info");
        } catch (err) {
          showToast(err.message, "danger");
        } finally {
          rcPollBtn.disabled = false;
        }
      });
    }

    // Departure plan dirty tracking, mutual exclusion (heat vs vent), save & run-now
    const depCard = document.getElementById("rc-departure-card");
    if (depCard) {
      depCard.querySelectorAll("input, select").forEach((el) => {
        el.addEventListener("change", () => {
          state.depDirty = true;
          if (el.id === "rc-dep-sh-d" && Number(el.value) > 0) {
            const sv = document.getElementById("rc-dep-sv-d");
            if (sv) sv.value = "0";
          } else if (el.id === "rc-dep-sv-d" && Number(el.value) > 0) {
            const sh = document.getElementById("rc-dep-sh-d");
            if (sh) sh.value = "0";
          } else if (el.id === "rc-dep-sh-p" && Number(el.value) > 0) {
            const sv = document.getElementById("rc-dep-sv-p");
            if (sv) sv.value = "0";
          } else if (el.id === "rc-dep-sv-p" && Number(el.value) > 0) {
            const sh = document.getElementById("rc-dep-sh-p");
            if (sh) sh.value = "0";
          }
          syncDepartureFormFieldStates();
        });
      });
    }
    const depSaveBtn = document.getElementById("btn-rc-dep-save");
    if (depSaveBtn) {
      depSaveBtn.addEventListener("click", () => {
        const body = collectDeparturePlanPayload();
        if (!/^\d{2}:\d{2}$/.test(body.time)) {
          showToast("请选择合法的出发时刻（HH:MM）", "warning");
          return;
        }
        const cloudItems = summarizeDepartureCloudActions(body);
        const hasNativeItem = Boolean(body.ac_enabled || body.battery_warm);
        if (body.enabled) {
          if (!body.days.length) {
            showToast("启用预约出行时请至少选择一个重复星期", "warning");
            return;
          }
          if (body.mode === "cloud_only" && !cloudItems.length) {
            showToast("仅云端定时模式不支持单独原车电池预热，请至少开启一项空调、加热、通风或除霜功能", "warning");
            return;
          }
          if ((body.mode === "native_fallback" || body.mode === "native_only") && !cloudItems.length && !hasNativeItem) {
            showToast("启用预约出行时请至少开启一项空调、电池预热、加热、通风或除霜功能", "warning");
            return;
          }
        }
        const modeLabel =
          body.mode === "cloud_only"
            ? "仅云端定时启动"
            : body.mode === "native_only"
            ? "仅原车预约接口"
            : "原车同步 + 云端双保险定时启动";
        const actionSummary = cloudItems.length ? cloudItems.join("、") : (body.battery_warm ? "仅原车电池预热" : "无");
        const calc = calcDepartureTriggerTime(body.time, body.duration_min);
        const summary = `${body.enabled ? "启用" : "关闭"} · 出发 ${body.time}（提前 ${calc.leadMin} 分钟于 ${calc.prevDay ? "前一天 " : ""}${calc.triggerTime} 启动） · ${modeLabel} · 星期 ${body.days.join(",") || "无"} · 动作：${actionSummary}`;
        state.rcPendingAction = {
          customEndpoint: "/api/account/vehicle/departure-plan",
          customBody: body,
        };
        const dlg = document.getElementById("rc-confirm-dialog");
        const riskBadge = document.getElementById("rc-confirm-risk-badge");
        const labelEl = document.getElementById("rc-confirm-action-label");
        const warnEl = document.getElementById("rc-confirm-warning");
        const paramsEl = document.getElementById("rc-confirm-params");
        const errEl = document.getElementById("rc-confirm-error");
        const submitBtn = document.getElementById("btn-rc-confirm-submit");
        if (riskBadge) { riskBadge.className = "pill rc-risk-medium"; riskBadge.textContent = "中风险"; }
        if (labelEl) labelEl.textContent = "保存并同步预约出行计划";
        if (warnEl) warnEl.textContent = "将向原车同步预约出行计划；若为「仅云端」或「原车+云端双保险」模式，服务端会在出发前设定时长自动启动所选空调/加热/通风/除霜功能（保存时已处于该预调窗口内则立即启动）。";
        if (paramsEl) { paramsEl.hidden = false; paramsEl.textContent = `计划参数：${summary}`; }
        if (submitBtn) submitBtn.textContent = "确认保存并同步";
        if (errEl) errEl.hidden = true;
        if (dlg && !dlg.open) dlg.showModal();
      });
    }
    const depRunNowBtn = document.getElementById("btn-rc-dep-run-now");
    if (depRunNowBtn) {
      depRunNowBtn.addEventListener("click", () => {
        if (state.depDirty) {
          showToast("当前表单有未保存修改，请先点击「保存并同步预约出行」再试跑", "warning");
          return;
        }
        const saved = state.savedDeparturePlan;
        const savedItems = summarizeDepartureCloudActions(saved);
        if (!savedItems.length) {
          showToast("当前已保存的预约出行未勾选任何云端可执行舒适项，请先勾选并保存", "warning");
          return;
        }
        state.rcPendingAction = {
          customEndpoint: "/api/account/vehicle/departure-plan/run-now",
          customBody: { confirm_ack: true },
        };
        const dlg = document.getElementById("rc-confirm-dialog");
        const riskBadge = document.getElementById("rc-confirm-risk-badge");
        const labelEl = document.getElementById("rc-confirm-action-label");
        const warnEl = document.getElementById("rc-confirm-warning");
        const paramsEl = document.getElementById("rc-confirm-params");
        const errEl = document.getElementById("rc-confirm-error");
        const submitBtn = document.getElementById("btn-rc-confirm-submit");
        if (riskBadge) { riskBadge.className = "pill rc-risk-medium"; riskBadge.textContent = "中风险"; }
        if (labelEl) labelEl.textContent = "立即试跑一次云端出发准备";
        if (warnEl) warnEl.textContent = "将按已保存的预约出行舒适项顺序向车辆下发指令，请确认周边环境安全（手动试跑不会占用今日定时触发机会）。";
        if (paramsEl) {
          paramsEl.hidden = false;
          paramsEl.textContent = `已保存动作（持续 ${saved?.duration_min ?? 15} 分钟）：${savedItems.join("、")}`;
        }
        if (submitBtn) submitBtn.textContent = "确认立即试跑";
        if (errEl) errEl.hidden = true;
        if (dlg && !dlg.open) dlg.showModal();
      });
    }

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
        await refreshAccountOnly();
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
        await refreshAccountOnly();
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
          if (state.account) state.account.vehicle_snapshot = res.snapshot || null;
          state.lastVehicleRenderKey = "";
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
        await refreshAccountOnly();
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
