(() => {
  "use strict";

  const canvas = document.getElementById("ambient-lines-canvas");
  if (!canvas || typeof canvas.getContext !== "function") return;
  const ctx = canvas.getContext("2d", { alpha: true });
  if (!ctx) return;

  const reducedMotionQuery = window.matchMedia
    ? window.matchMedia("(prefers-reduced-motion: reduce)")
    : { matches: false };
  const coarsePointerQuery = window.matchMedia
    ? window.matchMedia("(pointer: coarse)")
    : { matches: false };
  const FRAME_INTERVAL_MS = coarsePointerQuery.matches ? 42 : 33;

  let width = 0;
  let height = 0;
  let dpr = 1;
  let rafId = null;
  let pointerX = 0.5;
  let pointerY = 0.5;
  let smoothX = 0.5;
  let smoothY = 0.5;
  let time = 0;
  let lastTs = 0;
  let lastDrawTs = 0;
  let cachedDark = false;
  let cachedRibbonColors = [];
  let cachedThreadColor = "";

  // Curated architectural silk-ribbon curves (delicate multi-layer mist aesthetic)
  const RIBBONS = [
    { yBase: 0.14, amp: 34, freq: 0.95, speed: 0.18, phase: 0.4, width: 1.0, tone: "slate", alpha: 0.13 },
    { yBase: 0.19, amp: 42, freq: 0.78, speed: 0.14, phase: 1.3, width: 1.35, tone: "white", alpha: 0.72 },
    { yBase: 0.27, amp: 28, freq: 1.15, speed: 0.21, phase: 2.2, width: 0.9, tone: "slate", alpha: 0.10 },
    { yBase: 0.34, amp: 52, freq: 0.68, speed: 0.12, phase: 3.1, width: 1.1, tone: "azure", alpha: 0.15 },
    { yBase: 0.43, amp: 38, freq: 0.92, speed: 0.16, phase: 0.9, width: 1.25, tone: "white", alpha: 0.68 },
    { yBase: 0.51, amp: 46, freq: 0.84, speed: 0.13, phase: 4.0, width: 0.95, tone: "slate", alpha: 0.12 },
    { yBase: 0.58, amp: 32, freq: 1.08, speed: 0.19, phase: 2.7, width: 1.0, tone: "azure", alpha: 0.12 },
    { yBase: 0.66, amp: 54, freq: 0.72, speed: 0.11, phase: 5.1, width: 1.3, tone: "white", alpha: 0.74 },
    { yBase: 0.73, amp: 36, freq: 0.98, speed: 0.17, phase: 1.8, width: 0.9, tone: "slate", alpha: 0.14 },
    { yBase: 0.81, amp: 44, freq: 0.80, speed: 0.15, phase: 3.6, width: 1.15, tone: "white", alpha: 0.65 },
    { yBase: 0.88, amp: 30, freq: 1.12, speed: 0.20, phase: 0.2, width: 0.95, tone: "slate", alpha: 0.11 },
    { yBase: 0.94, amp: 24, freq: 0.88, speed: 0.14, phase: 2.4, width: 1.0, tone: "azure", alpha: 0.10 },
  ];

  // Diagonal architectural hairlines with slow luminous pulse travelers
  const THREADS = [
    { x0: -0.05, y0: 0.82, cx: 0.34, cy: 0.46, x1: 1.06, y1: 0.12, pulseOffset: 0.12, pulseSpeed: 0.055 },
    { x0: -0.04, y0: 0.30, cx: 0.52, cy: 0.62, x1: 1.05, y1: 0.24, pulseOffset: 0.58, pulseSpeed: 0.045 },
    { x0: 0.08, y0: 1.04, cx: 0.58, cy: 0.58, x1: 1.04, y1: 0.68, pulseOffset: 0.84, pulseSpeed: 0.050 },
  ];

  function isDarkScheme() {
    if (window.LkyTheme && typeof window.LkyTheme.getResolvedScheme === "function") {
      return window.LkyTheme.getResolvedScheme() === "dark";
    }
    const meta = document.querySelector('meta[name="color-scheme"]');
    return Boolean(meta && meta.getAttribute("content") === "dark");
  }

  function strokeColor(tone, alpha, dark) {
    if (dark) {
      if (tone === "white") return `rgba(255, 255, 255, ${(alpha * 0.14).toFixed(3)})`;
      if (tone === "azure") return `rgba(96, 178, 252, ${(alpha * 1.15).toFixed(3)})`;
      return `rgba(148, 163, 184, ${(alpha * 1.15).toFixed(3)})`;
    }
    if (tone === "white") return `rgba(255, 255, 255, ${alpha.toFixed(3)})`;
    if (tone === "azure") return `rgba(49, 154, 246, ${alpha.toFixed(3)})`;
    return `rgba(71, 85, 105, ${alpha.toFixed(3)})`;
  }

  function refreshThemePalette() {
    cachedDark = isDarkScheme();
    cachedRibbonColors = RIBBONS.map((r) => strokeColor(r.tone, r.alpha, cachedDark));
    cachedThreadColor = cachedDark ? "rgba(148, 163, 184, 0.14)" : "rgba(71, 85, 105, 0.085)";
  }

  function resize() {
    dpr = Math.min(window.devicePixelRatio || 1, 1.5);
    const parent = canvas.parentElement;
    width = Math.max(1, Math.floor((parent && parent.clientWidth) || document.documentElement.clientWidth || window.innerWidth));
    height = Math.max(1, Math.floor((parent && parent.clientHeight) || document.documentElement.clientHeight || window.innerHeight));
    canvas.width = Math.max(1, Math.floor(width * dpr));
    canvas.height = Math.max(1, Math.floor(height * dpr));
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    drawFrame(time);
  }

  function quadPoint(p0x, p0y, cpx, cpy, p1x, p1y, t) {
    const u = 1 - t;
    return {
      x: u * u * p0x + 2 * u * t * cpx + t * t * p1x,
      y: u * u * p0y + 2 * u * t * cpy + t * t * p1y,
    };
  }

  function drawFrame(t) {
    ctx.clearRect(0, 0, width, height);
    const dark = cachedDark;
    const px = (smoothX - 0.5) * 18;
    const py = (smoothY - 0.5) * 14;

    // 1. Subtle flowing contour silk ribbons
    const segments = Math.max(20, Math.min(44, Math.floor(width / 38)));
    for (let i = 0; i < RIBBONS.length; i += 1) {
      const r = RIBBONS[i];
      const depthFactor = 0.45 + (i / RIBBONS.length) * 0.75;
      const baseY = height * r.yBase + py * depthFactor;

      ctx.beginPath();
      for (let s = 0; s <= segments; s += 1) {
        const u = s / segments;
        const x = -24 + (width + 48) * u;
        const wave1 = Math.sin(u * Math.PI * 2 * r.freq + t * r.speed + r.phase) * r.amp;
        const wave2 = Math.cos(u * Math.PI * 3.1 * r.freq - t * r.speed * 0.65 + r.phase * 1.4) * (r.amp * 0.36);
        const tilt = (u - 0.5) * (px * 0.65);
        const y = baseY + wave1 + wave2 + tilt;
        if (s === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }
      ctx.lineWidth = r.width;
      ctx.strokeStyle = cachedRibbonColors[i];
      ctx.stroke();
    }

    // 2. Architectural curved hairlines with traveling soft shimmer pulses
    for (let j = 0; j < THREADS.length; j += 1) {
      const th = THREADS[j];
      const p0x = width * th.x0;
      const p0y = height * th.y0;
      const cpx = width * th.cx + px * 1.2 + Math.sin(t * 0.25 + j) * 26;
      const cpy = height * th.cy + py * 1.2 + Math.cos(t * 0.21 + j * 1.7) * 22;
      const p1x = width * th.x1;
      const p1y = height * th.y1;

      ctx.beginPath();
      ctx.moveTo(p0x, p0y);
      ctx.quadraticCurveTo(cpx, cpy, p1x, p1y);
      ctx.lineWidth = 1;
      ctx.strokeStyle = cachedThreadColor;
      ctx.stroke();

      // Gliding light-pulse segment along the curve
      const head = (th.pulseOffset + t * th.pulseSpeed) % 1.28 - 0.14;
      const tail = head - 0.14;
      const tStart = Math.max(0, tail);
      const tEnd = Math.min(1, head);
      if (tEnd > tStart + 0.01) {
        const a = quadPoint(p0x, p0y, cpx, cpy, p1x, p1y, tStart);
        const b = quadPoint(p0x, p0y, cpx, cpy, p1x, p1y, tEnd);
        const grad = ctx.createLinearGradient(a.x, a.y, b.x, b.y);
        if (dark) {
          grad.addColorStop(0, "rgba(75, 163, 245, 0)");
          grad.addColorStop(0.7, "rgba(120, 194, 255, 0.36)");
          grad.addColorStop(1, "rgba(255, 255, 255, 0.48)");
        } else {
          grad.addColorStop(0, "rgba(49, 154, 246, 0)");
          grad.addColorStop(0.65, "rgba(49, 154, 246, 0.28)");
          grad.addColorStop(1, "rgba(255, 255, 255, 0.9)");
        }
        ctx.beginPath();
        const steps = 16;
        for (let k = 0; k <= steps; k += 1) {
          const pt = quadPoint(p0x, p0y, cpx, cpy, p1x, p1y, tStart + ((tEnd - tStart) * k) / steps);
          if (k === 0) ctx.moveTo(pt.x, pt.y);
          else ctx.lineTo(pt.x, pt.y);
        }
        ctx.lineWidth = 1.65;
        ctx.lineCap = "round";
        ctx.strokeStyle = grad;
        ctx.stroke();
      }
    }
  }

  function tick(ts) {
    if (document.hidden || reducedMotionQuery.matches) {
      rafId = null;
      return;
    }
    if (lastDrawTs && ts - lastDrawTs < FRAME_INTERVAL_MS) {
      rafId = window.requestAnimationFrame(tick);
      return;
    }
    if (document.querySelector("dialog[open]")) {
      lastDrawTs = ts;
      lastTs = ts;
      rafId = window.requestAnimationFrame(tick);
      return;
    }
    if (!lastTs) lastTs = ts;
    const dt = Math.min(0.08, Math.max(0.001, (ts - lastTs) / 1000));
    lastTs = ts;
    lastDrawTs = ts;
    time += dt;
    smoothX += (pointerX - smoothX) * Math.min(1, dt * 2.4);
    smoothY += (pointerY - smoothY) * Math.min(1, dt * 2.4);
    drawFrame(time);
    rafId = window.requestAnimationFrame(tick);
  }

  function start() {
    if (reducedMotionQuery.matches) {
      drawFrame(1.4);
      return;
    }
    if (rafId === null && !document.hidden) {
      lastTs = 0;
      lastDrawTs = 0;
      rafId = window.requestAnimationFrame(tick);
    }
  }

  function stop() {
    if (rafId !== null) {
      window.cancelAnimationFrame(rafId);
      rafId = null;
    }
  }

  window.addEventListener("resize", resize, { passive: true });
  window.addEventListener(
    "pointermove",
    (e) => {
      if (width > 0 && height > 0) {
        pointerX = Math.max(0, Math.min(1, e.clientX / width));
        pointerY = Math.max(0, Math.min(1, e.clientY / height));
      }
    },
    { passive: true }
  );
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) stop();
    else start();
  });
  window.addEventListener("lky:theme-change", () => {
    refreshThemePalette();
    drawFrame(time);
  });
  if (typeof reducedMotionQuery.addEventListener === "function") {
    reducedMotionQuery.addEventListener("change", () => {
      if (reducedMotionQuery.matches) {
        stop();
        drawFrame(1.4);
      } else {
        start();
      }
    });
  }

  refreshThemePalette();
  resize();
  start();
})();
