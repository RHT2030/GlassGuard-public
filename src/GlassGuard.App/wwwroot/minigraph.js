(function () {
  const post = (m) => window.chrome?.webview?.postMessage(m);
  document.getElementById("drag-head").addEventListener("mousedown", (e) => {
    if (e.target.closest("button")) return;
    post({ type: "window.drag" });
  });
  document.getElementById("btn-lock").onclick = () => post({ type: "mini.toggleLockdown" });
  document.getElementById("btn-open").onclick = () => post({ type: "mini.openMain" });
  document.getElementById("btn-hide").onclick = () => post({ type: "mini.hide" });

  function fmtRate(b, unit) {
    if (unit === "BytesPerSecond") {
      if (b < 1024) return `${b.toFixed(0)} B/s`;
      if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB/s`;
      return `${(b / (1024 * 1024)).toFixed(2)} MB/s`;
    }
    const bits = b * 8;
    if (bits < 1000) return `${bits.toFixed(0)} bps`;
    if (bits < 1e6) return `${(bits / 1000).toFixed(1)} Kbps`;
    return `${(bits / 1e6).toFixed(2)} Mbps`;
  }

  function draw(samples) {
    const c = document.getElementById("mini-canvas");
    const r = c.getBoundingClientRect();
    if (!r.width || !r.height) return;
    const dpr = window.devicePixelRatio || 1;
    const targetW = Math.round(r.width * dpr);
    const targetH = Math.round(r.height * dpr);
    if (c.width !== targetW || c.height !== targetH) {
      c.width = targetW;
      c.height = targetH;
    }
    const ctx = c.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const w = r.width;
    const h = r.height;
    ctx.clearRect(0, 0, w, h);

    const pts = (samples && samples.length > 1) ? samples : [{ dl: 0, ul: 0 }, { dl: 0, ul: 0 }];
    const peak = Math.max(...pts.map(s => Math.max(s.dl, s.ul)), 0);
    const max = Math.max(peak * 1.15, 0.1);
    const st = getComputedStyle(document.documentElement);
    const dlColor = st.getPropertyValue("--a1").trim();
    const ulColor = st.getPropertyValue("--a2").trim();

    // Subtle download area gradient fill
    ctx.beginPath();
    ctx.moveTo(0, h);
    pts.forEach((s, i) => {
      const x = (i / (pts.length - 1)) * w;
      const y = h - 4 - (s.dl / max) * (h - 8);
      ctx.lineTo(x, y);
    });
    ctx.lineTo(w, h);
    ctx.closePath();
    const grad = ctx.createLinearGradient(0, 0, 0, h);
    grad.addColorStop(0, "rgba(56,189,248,0.22)");
    grad.addColorStop(1, "rgba(56,189,248,0)");
    ctx.fillStyle = grad;
    ctx.fill();

    const paint = (arr, color) => {
      ctx.beginPath();
      arr.forEach((v, i) => {
        const x = (i / (arr.length - 1)) * w;
        const y = h - 4 - (v / max) * (h - 8);
        if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      });
      ctx.strokeStyle = color;
      ctx.lineWidth = 2;
      ctx.stroke();
    };
    paint(pts.map(s => s.dl), dlColor);
    paint(pts.map(s => s.ul), ulColor);
  }

  let lastThemeKey = "";
  window.chrome?.webview?.addEventListener("message", (ev) => {
    const m = ev.data;
    if (!m || m.type !== "mini.snapshot") return;
    const theme = m.theme || "dark";
    const preset = m.preset || "LuminaSand";
    const pct = m.frost ?? 52;
    const themeKey = `${theme}|${preset}|${pct}`;
    if (lastThemeKey !== themeKey) {
      lastThemeKey = themeKey;
      const isLight = theme === "light";
      const alpha = isLight
        ? (0.24 + (pct / 100) * 0.44).toFixed(2)
        : (0.18 + (pct / 100) * 0.46).toFixed(2);
      document.documentElement.style.setProperty("--frost-alpha", alpha);
      document.documentElement.setAttribute("data-theme", theme);
      document.documentElement.setAttribute("data-preset", preset);
    }
    document.getElementById("top-app").textContent = m.topApp || "Network Live";
    document.getElementById("dl").textContent = `↓ ${fmtRate(m.dlBytesPerSec || 0, m.speedUnit)}`;
    document.getElementById("ul").textContent = `↑ ${fmtRate(m.ulBytesPerSec || 0, m.speedUnit)}`;
    document.getElementById("btn-lock").classList.toggle("danger", !!m.lockdown);
    draw(m.samples);
  });
})();
