(function () {
  const PAGE_TITLES = {
    dashboard: "Network & Firewall Dashboard",
    firewall: "Application Firewall",
    usage: "Usage, Hosts & Data Plan",
    alerts: "Security & Behavior Alerts",
    things: "LAN Network Scanner (Things)",
    settings: "Settings & Pro Configuration",
    about: "About GlassGuard"
  };

  const PRESETS = [
    { id: "LuminaSand", name: "Lumina Warm Sand", grad: "linear-gradient(135deg,#431407,#fb923c)" },
    { id: "CrystalObsidian", name: "Crystal Obsidian", grad: "linear-gradient(135deg,#0f172a,#38bdf8)" },
    { id: "AuraAmethyst", name: "Aura Amethyst", grad: "linear-gradient(135deg,#3b0764,#c084fc)" },
    { id: "EmeraldGraphite", name: "Emerald Graphite", grad: "linear-gradient(135deg,#042f2e,#2dd4bf)" },
    { id: "MidnightSapphire", name: "Midnight Sapphire", grad: "linear-gradient(135deg,#0f172a,#2563eb)" }
  ];

  const ui = {
    page: "dashboard",
    settingsTab: "general",
    usageTab: "apps",
    search: "",
    tableFilter: "all",
    dashSortBy: "rate",
    dashSortDir: "desc",
    fwFilter: "all",
    fwDraft: { name: "", ip: "", port: "", proto: "TCP" },
    alertFilter: "all",
    timeframe: "5m",
    timeframeLockUntil: 0,
    clearAllArmedUntil: 0,
    mountedPage: null,
    lastRenderKey: "",
    lastThemeKey: "",
    lastDrawerKey: "",
    scanningLan: false,
    hoverIndex: -1,
    chartPoints: [],
    chartRafPending: false,
    inspectedAppKey: null,
    vtResult: null,
    vtScanning: false,
    vtHash: "",
    optimisticBlocks: new Map(),
    snapshot: null
  };

  const post = (msg) => {
    if (window.chrome && window.chrome.webview) {
      window.chrome.webview.postMessage(msg);
    }
  };

  const el = (id) => document.getElementById(id);

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function formatBytes(bytes) {
    if (!bytes || bytes < 1024) return `${bytes || 0} B`;
    const units = ["KB", "MB", "GB", "TB"];
    let val = bytes / 1024;
    let idx = 0;
    while (val >= 1024 && idx < units.length - 1) {
      val /= 1024;
      idx++;
    }
    return `${val.toFixed(val >= 100 ? 0 : 2)} ${units[idx]}`;
  }

  function formatRate(bytesPerSec, speedUnit) {
    const b = Math.max(0, Number(bytesPerSec) || 0);
    if (speedUnit === "BytesPerSecond") {
      if (b < 1024) return `${b.toFixed(0)} B/s`;
      if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB/s`;
      return `${(b / (1024 * 1024)).toFixed(2)} MB/s`;
    }
    const bits = b * 8;
    if (bits < 1000) return `${bits.toFixed(0)} bps`;
    if (bits < 1_000_000) return `${(bits / 1000).toFixed(1)} Kbps`;
    if (bits < 1_000_000_000) return `${(bits / 1_000_000).toFixed(2)} Mbps`;
    return `${(bits / 1_000_000_000).toFixed(2)} Gbps`;
  }

  function formatTime(iso) {
    try {
      return new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
    } catch {
      return "";
    }
  }

  function sparkSvg(points, blocked) {
    const pts = (points && points.length >= 2) ? points : [0, 0, 0, 0];
    const w = 68, h = 22;
    const max = Math.max(...pts, 0.01);
    const coords = pts.map((v, i) => {
      const x = (i / (pts.length - 1)) * (w - 4) + 2;
      const y = h - 3 - (v / max) * (h - 6);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    }).join(" ");
    const color = blocked ? "var(--accent-rose)" : "var(--accent-emerald)";
    return `<svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}"><polyline fill="none" stroke="${color}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" points="${coords}"/></svg>`;
  }

  function statusBadge(app, lockdown, blockedOverride) {
    const blocked = blockedOverride !== undefined ? blockedOverride : app.isBlocked;
    if (lockdown || blocked) return `<span class="pill-badge badge-block">Blocked</span>`;
    if (app.signatureState === "Pending") return `<span class="pill-badge muted">Verifying</span>`;
    if (app.signatureState === "Unsigned") return `<span class="pill-badge badge-warn">Unsigned</span>`;
    if (app.signatureState === "ProtectedSystem") return `<span class="pill-badge badge-info">System</span>`;
    if (app.activeConnections > 0) return `<span class="pill-badge badge-ok">Allowed</span>`;
    return `<span class="pill-badge muted">Idle</span>`;
  }

  function isEffectiveBlocked(app) {
    const opt = ui.optimisticBlocks.get(app.appKey);
    if (opt && (Date.now() - opt.ts) < 6000) return { blocked: opt.blocked, pending: true };
    if (opt) ui.optimisticBlocks.delete(app.appKey);
    return { blocked: !!app.isBlocked, pending: false };
  }

  function appIconHtml(app) {
    if (app.hasIcon && app.appKey) {
      return `<div class="app-icon-wrap"><img class="app-icon-img" src="https://icons.glassguard.local/${encodeURIComponent(app.appKey)}.png" alt="" /></div>`;
    }
    const letter = esc((app.name || "?").trim().charAt(0).toUpperCase() || "A");
    return `<div class="app-icon-wrap"><span class="app-icon-monogram">${letter}</span></div>`;
  }

  function deviceTypeIconSvg(deviceType) {
    const t = String(deviceType || "").toLowerCase();
    if (t.includes("phone")) {
      return `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2"><rect x="7" y="2" width="10" height="20" rx="2.5"/><path d="M11 18h2"/></svg>`;
    }
    if (t.includes("tablet")) {
      return `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2"><rect x="4" y="2" width="16" height="20" rx="2.5"/><path d="M11 18h2"/></svg>`;
    }
    if (t.includes("laptop")) {
      return `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2"><rect x="4" y="4" width="16" height="11" rx="2"/><path d="M2 19h20"/></svg>`;
    }
    if (t.includes("tv") || t.includes("media")) {
      return `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="5" width="20" height="13" rx="2"/><path d="M8 21h8M12 18v3"/></svg>`;
    }
    if (t.includes("gateway") || t.includes("router")) {
      return `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 13V9m10 4V9M8.5 6.5a5 5 0 0 1 7 0M6 4a8.5 8.5 0 0 1 12 0"/></svg>`;
    }
    if (t.includes("console")) {
      return `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="7" width="18" height="11" rx="4"/><path d="M7 12h4m-2-2v4m6-3h.01M17 13h.01"/></svg>`;
    }
    if (t.includes("printer")) {
      return `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2"><path d="M6 9V3h12v6M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2"/><rect x="6" y="14" width="12" height="7"/></svg>`;
    }
    if (t.includes("server")) {
      return `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="18" height="7" rx="2"/><rect x="3" y="14" width="18" height="7" rx="2"/><path d="M7 6.5h.01M7 17.5h.01"/></svg>`;
    }
    if (t.includes("desktop") || t.includes("this pc") || t.includes("pc")) {
      return `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="18" height="13" rx="2"/><path d="M8 21h8m-4-5v5"/></svg>`;
    }
    if (t.includes("iot")) {
      return `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"/><path d="M12 3v3m0 12v3M3 12h3m12 0h3M5.6 5.6l2.1 2.1m8.6 8.6l2.1 2.1m0-12.8l-2.1 2.1m-8.6 8.6l-2.1 2.1"/></svg>`;
    }
    return `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8M3.6 15h16.8M12 3a14 14 0 0 1 0 18 14 14 0 0 1 0-18"/></svg>`;
  }

  function setTextIfChanged(node, text) {
    if (node && node.textContent !== text) node.textContent = text;
  }

  function applyThemeAndFrost(snap) {
    if (!snap) return;
    const theme = snap.effectiveTheme || "dark";
    const preset = snap.settings?.themePreset || "LuminaSand";
    const pct = snap.settings?.frostOpacityPercent ?? 52;
    const key = `${theme}|${preset}|${pct}`;
    if (ui.lastThemeKey === key) return;
    ui.lastThemeKey = key;

    document.documentElement.setAttribute("data-theme", theme);
    document.documentElement.setAttribute("data-preset", preset);
    const isLight = theme === "light";
    const alpha = isLight
      ? (0.24 + (pct / 100) * 0.44).toFixed(2)
      : (0.18 + (pct / 100) * 0.46).toFixed(2);
    document.documentElement.style.setProperty("--frost-alpha", alpha);
  }

  function renderHeader(snap) {
    const unit = snap.settings?.speedUnit || "BitsPerSecond";
    setTextIfChanged(el("page-title"), PAGE_TITLES[ui.page] || "GlassGuard");
    const engineShort = snap.isEtwKernelActive ? "ETW" : "Live";
    setTextIfChanged(el("engine-badge"), `${engineShort} · ↓ ${formatRate(snap.downloadBytesPerSec, unit)} · ↑ ${formatRate(snap.uploadBytesPerSec, unit)}`);
    setTextIfChanged(el("header-alert-count"), String(snap.unreadAlertCount || 0));
    el("dock-alert-dot").classList.toggle("hidden", !(snap.unreadAlertCount > 0));
    el("btn-elevate").classList.toggle("hidden", !!(snap.isElevated || snap.isServiceConnected));
    el("btn-lock-ui")?.classList.toggle("hidden", !snap.hasUiLock);

    const lockOverlay = el("lock-overlay");
    if (lockOverlay) {
      const shouldLock = !!(snap.hasUiLock && snap.isUiLocked);
      const wasHidden = lockOverlay.classList.contains("hidden");
      lockOverlay.classList.toggle("hidden", !shouldLock);
      if (shouldLock && wasHidden) {
        const pinInput = el("lock-pin-input");
        if (pinInput) {
          pinInput.value = "";
          setTimeout(() => pinInput.focus(), 40);
        }
        const errEl = el("lock-error");
        if (errEl) errEl.textContent = "";
      }
    }

    const incBtn = el("btn-incognito");
    const incOn = !!snap.settings?.incognitoMode;
    incBtn.classList.toggle("incognito-on", incOn);
    incBtn.textContent = incOn ? "Incognito ON" : "Incognito";

    const camCount = (snap.activeCameraApps || []).length;
    const micCount = (snap.activeMicApps || []).length;
    const camPill = el("cammic-pill");
    if (camCount > 0 || micCount > 0) {
      camPill.classList.remove("hidden");
      const names = [...new Set([...(snap.activeCameraApps || []), ...(snap.activeMicApps || [])])].slice(0, 2).join(", ");
      camPill.textContent = `${camCount > 0 ? "Cam" : ""}${camCount > 0 && micCount > 0 ? "/" : ""}${micCount > 0 ? "Mic" : ""} Live: ${names}`;
    } else {
      camPill.classList.add("hidden");
    }

    const lockdownOn = snap.firewallMode === "LockdownAll";
    el("btn-dock-lockdown").classList.toggle("danger-on", lockdownOn);
    el("btn-mini-graph").classList.toggle("active", !!snap.settings?.showMiniGraph);

    const ask = (snap.pendingAskQueue && snap.pendingAskQueue[0]) || null;
    const banner = el("ask-banner");
    if (ask) {
      banner.classList.remove("hidden");
      banner.innerHTML = `
        <div>
          <strong>Ask to Connect:</strong> ${esc(ask.appName)} (${esc(ask.signatureState)}) wants to reach <span class="mono">${esc(ask.remoteHost)}</span> (${esc(ask.protocol)}).
        </div>
        <div style="display:flex;gap:8px;flex-shrink:0;">
          <button class="btn-primary" data-ask-key="${esc(ask.appKey)}" data-ask-allow="true">Allow</button>
          <button class="btn-secondary" data-ask-key="${esc(ask.appKey)}" data-ask-allow="false">Block</button>
        </div>
      `;
    } else {
      banner.classList.add("hidden");
    }

    const incBanner = el("incognito-banner");
    if (incBanner) {
      if (incOn) {
        incBanner.classList.remove("hidden");
        incBanner.innerHTML = `
          <div>
            <strong>Incognito Mode is ON:</strong> Traffic history and per-app MB usage are paused (RAM only) and reset automatically on restart.
          </div>
          <button class="btn-primary" id="btn-resume-recording" style="flex-shrink:0;">Resume Recording</button>
        `;
      } else {
        incBanner.classList.add("hidden");
      }
    }
  }

  function renderDashboardSkeleton() {
    return `
      <div class="bento-top">
        <section class="glass-card">
          <div class="card-head">
            <div>
              <div class="card-title">Live Bandwidth</div>
              <div id="dash-live-speed" class="mono" style="font-size:15px;font-weight:700;margin-top:2px;"></div>
            </div>
            <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
              <button class="seg-btn" id="btn-pause-graph" style="border:1px solid var(--rim-border);">Pause</button>
              <div class="seg-group" id="dash-tf-group">
                ${["5m", "3h", "24h", "7d"].map(tf => `<button class="seg-btn ${ui.timeframe === tf ? "active" : ""}" data-tf="${tf}">${tf}</button>`).join("")}
              </div>
            </div>
          </div>
          <div class="chart-wrap">
            <canvas id="live-traffic-canvas"></canvas>
            <div id="chart-tooltip" class="chart-tooltip hidden"></div>
          </div>
        </section>

        <div class="bento-right">
          <section class="glass-card" id="dash-shield-card" style="display:flex;flex-direction:column;align-items:center;justify-content:space-between;"></section>
          <section class="glass-card" id="dash-hourly-card" style="display:flex;flex-direction:column;justify-content:space-between;"></section>
          <section class="glass-card span-2" id="dash-proto-card" style="display:flex;align-items:center;justify-content:space-between;gap:12px;"></section>
        </div>
      </div>

      <section class="glass-card">
        <div class="card-head">
          <div>
            <span class="card-title">Applications &amp; Live Firewall</span>
            <span id="dash-apps-count" class="muted" style="margin-left:8px;font-size:12px;"></span>
          </div>
          <div class="seg-group" id="dash-tfilter-group">
            ${["all", "active", "blocked"].map(f => `<button class="seg-btn ${ui.tableFilter === f ? "active" : ""}" data-tfilter="${f}">${f[0].toUpperCase() + f.slice(1)}</button>`).join("")}
          </div>
        </div>
        <div style="overflow-x:auto;">
          <table class="data-table">
            <thead>
              <tr>
                <th class="sortable-th" data-dsort="name">Application<span class="sort-ind" data-dsort-ind="name"></span></th>
                <th>Primary Host &amp; Scope</th>
                <th class="sortable-th" data-dsort="protocol">Protocol<span class="sort-ind" data-dsort-ind="protocol"></span></th>
                <th class="sortable-th" data-dsort="rate">Live Rate<span class="sort-ind" data-dsort-ind="rate"></span></th>
                <th class="sortable-th" data-dsort="status">Status<span class="sort-ind" data-dsort-ind="status"></span></th>
                <th>Trend</th>
                <th style="text-align:right;">Firewall</th>
              </tr>
            </thead>
            <tbody id="dash-apps-tbody"></tbody>
          </table>
        </div>
      </section>
    `;
  }

  function patchDashboard(snap) {
    const unit = snap.settings?.speedUnit || "BitsPerSecond";
    const lockdown = snap.firewallMode === "LockdownAll";
    const q = ui.search.trim().toLowerCase();
    const filteredApps = (snap.apps || []).filter(a => {
      if (ui.tableFilter === "active" && (a.isBlocked || a.activeConnections === 0)) return false;
      if (ui.tableFilter === "blocked" && !a.isBlocked) return false;
      if (q) {
        return (a.name || "").toLowerCase().includes(q) ||
               (a.primaryHost || "").toLowerCase().includes(q) ||
               (a.executablePath || "").toLowerCase().includes(q);
      }
      return true;
    }).sort((x, y) => {
      const mul = ui.dashSortDir === "asc" ? 1 : -1;
      if (ui.dashSortBy === "name") return mul * (x.name || "").localeCompare(y.name || "");
      if (ui.dashSortBy === "protocol") return mul * (x.primaryProtocol || "").localeCompare(y.primaryProtocol || "");
      if (ui.dashSortBy === "status") {
        const sx = isEffectiveBlocked(x).blocked ? 2 : (x.signatureState === "Unsigned" ? 1 : 0);
        const sy = isEffectiveBlocked(y).blocked ? 2 : (y.signatureState === "Unsigned" ? 1 : 0);
        return mul * (sx - sy);
      }
      const rx = isEffectiveBlocked(x).blocked || lockdown ? 0 : ((x.downloadBytesPerSec || 0) + (x.uploadBytesPerSec || 0));
      const ry = isEffectiveBlocked(y).blocked || lockdown ? 0 : ((y.downloadBytesPerSec || 0) + (y.uploadBytesPerSec || 0));
      if (rx !== ry) return mul * (rx - ry);
      return (y.activeConnections || 0) - (x.activeConnections || 0);
    });

    document.querySelectorAll(".sortable-th[data-dsort]").forEach(th => {
      const active = th.dataset.dsort === ui.dashSortBy;
      th.classList.toggle("active", active);
      const ind = th.querySelector(".sort-ind");
      if (ind) ind.textContent = active ? (ui.dashSortDir === "asc" ? "▲" : "▼") : "";
    });

    el("dash-live-speed").innerHTML = `
      <span style="color:var(--accent-sky)">↓ ${formatRate(snap.downloadBytesPerSec, unit)}</span>
      <span class="muted" style="margin:0 6px;">·</span>
      <span style="color:var(--accent-emerald)">↑ ${formatRate(snap.uploadBytesPerSec, unit)}</span>
      ${snap.settings?.incognitoMode ? `<span class="muted" style="font-size:11px;font-weight:500;margin-left:8px;">· RAM only (Incognito)</span>` : ""}
    `;
    const pauseBtn = el("btn-pause-graph");
    pauseBtn.className = `seg-btn ${snap.isGraphPaused ? "active" : ""}`;
    pauseBtn.textContent = snap.isGraphPaused ? "Resume" : "Pause";

    el("dash-tf-group")?.querySelectorAll("[data-tf]").forEach(btn => {
      btn.classList.toggle("active", btn.dataset.tf === ui.timeframe);
    });

    const arcLen = Math.round((snap.securityScore / 100) * 144.5);
    el("dash-shield-card").innerHTML = `
      <div class="row-between" style="width:100%;">
        <span class="card-title">Security Shield</span>
        <span class="pill-badge ${lockdown ? "badge-block" : snap.securityScore >= 85 ? "badge-ok" : "badge-warn"}">${esc(snap.securityStatusLabel)}</span>
      </div>
      <svg viewBox="0 0 120 68" width="136" height="78">
        <defs>
          <linearGradient id="shieldGrad" x1="0" y1="0" x2="1" y2="0">
            <stop offset="0%" stop-color="var(--accent-primary)"/>
            <stop offset="100%" stop-color="var(--accent-secondary)"/>
          </linearGradient>
        </defs>
        <path d="M 14 60 A 46 46 0 0 1 106 60" fill="none" stroke="var(--grid-line)" stroke-width="10" stroke-linecap="round"/>
        <path d="M 14 60 A 46 46 0 0 1 106 60" fill="none" stroke="url(#shieldGrad)" stroke-width="10" stroke-linecap="round" stroke-dasharray="${arcLen} 200"/>
        <text x="60" y="53" text-anchor="middle" fill="var(--text-main)" font-size="18" font-weight="700">${snap.securityScore}%</text>
      </svg>
      <div class="muted" style="font-size:11.5px;">${esc(snap.activeFirewallProfile)} · ${esc(snap.firewallMode)}</div>
    `;

    const buckets = snap.hourlyBuckets || [];
    const maxBucket = Math.max(...buckets.map(b => b.totalMegabytes), 1);
    el("dash-hourly-card").innerHTML = `
      <div class="row-between">
        <span class="card-title">Hourly Traffic</span>
        <span class="muted" style="font-size:11.5px;">MB</span>
      </div>
      <div class="bar-cols">
        ${buckets.map(b => {
          const h = Math.max(8, Math.round((b.totalMegabytes / maxBucket) * 100));
          return `
            <div class="bar-col" title="${esc(b.label)}: ${b.totalMegabytes} MB">
              <div class="bar-fill ${b.isPeak ? "peak" : ""}" style="height:${h}%"></div>
              <span class="muted" style="font-size:10.5px;">${esc(b.label)}</span>
            </div>
          `;
        }).join("")}
      </div>
    `;

    const protos = snap.protocols || [];
    let dashOffset = 25;
    const colors = ["var(--accent-primary)", "var(--accent-secondary)", "var(--accent-emerald)", "var(--accent-amber)"];
    const donutCircles = protos.map((p, idx) => {
      const pct = Math.max(0, p.percentage);
      const seg = `<circle cx="21" cy="21" r="15" fill="none" stroke="${colors[idx % colors.length]}" stroke-width="5.5" stroke-dasharray="${pct} ${100 - pct}" stroke-dashoffset="${dashOffset}"/>`;
      dashOffset -= pct;
      return seg;
    }).join("");
    el("dash-proto-card").innerHTML = `
      <div>
        <div class="card-title">Protocol Breakdown</div>
        <div style="display:flex;flex-wrap:wrap;gap:10px;margin-top:6px;font-size:12px;">
          ${protos.map((p, idx) => `<span><span style="color:${colors[idx % colors.length]};">●</span> ${esc(p.name)} <strong>${p.percentage}%</strong></span>`).join("")}
        </div>
      </div>
      <svg viewBox="0 0 42 42" width="54" height="54" style="flex-shrink:0;">
        <circle cx="21" cy="21" r="15" fill="none" stroke="var(--grid-line)" stroke-width="5.5"/>
        ${donutCircles}
      </svg>
    `;

    el("dash-apps-count").textContent = `${filteredApps.length} apps · Click any row to inspect sockets & VirusTotal hash`;
    el("dash-tfilter-group")?.querySelectorAll("[data-tfilter]").forEach(btn => {
      btn.classList.toggle("active", btn.dataset.tfilter === ui.tableFilter);
    });

    const visibleApps = filteredApps.slice(0, 20);
    const tbody = el("dash-apps-tbody");
    const existingRows = Array.from(tbody.querySelectorAll("tr[data-inspect-app]"));
    const sameOrder = existingRows.length === visibleApps.length &&
      visibleApps.every((a, i) => existingRows[i].dataset.inspectApp === a.appKey);

    if (sameOrder && visibleApps.length > 0) {
      visibleApps.forEach((a, i) => {
        const tr = existingRows[i];
        const { blocked, pending } = isEffectiveBlocked(a);
        const cells = tr.children;

        const subEl = tr.querySelector(".app-sub-meta");
        const nextSub = `${a.processName} · ${a.publisher}`;
        if (subEl && subEl.textContent !== nextSub) subEl.textContent = nextSub;

        const iconSlot = tr.querySelector(".app-icon-slot");
        if (iconSlot && iconSlot.dataset.hasIcon !== String(!!a.hasIcon)) {
          iconSlot.dataset.hasIcon = String(!!a.hasIcon);
          iconSlot.innerHTML = appIconHtml(a);
        }

        const hostEl = tr.querySelector(".host-main");
        if (hostEl && hostEl.textContent !== a.primaryHost) hostEl.textContent = a.primaryHost;
        const geoEl = tr.querySelector(".host-geo");
        const nextGeo = `${a.geoLabel} · ${a.activeConnections} sockets`;
        if (geoEl && geoEl.textContent !== nextGeo) geoEl.textContent = nextGeo;

        const protoEl = cells[2]?.querySelector(".pill-badge");
        if (protoEl && protoEl.textContent !== a.primaryProtocol) protoEl.textContent = a.primaryProtocol;

        const rateText = blocked || lockdown
          ? "Blocked"
          : `${formatRate(a.downloadBytesPerSec, unit)} ↓ · ${formatRate(a.uploadBytesPerSec, unit)} ↑`;
        if (cells[3] && cells[3].textContent !== rateText) cells[3].textContent = rateText;

        const badgeHtml = statusBadge(a, lockdown, blocked);
        if (cells[4] && cells[4].innerHTML !== badgeHtml) cells[4].innerHTML = badgeHtml;

        if (cells[5]) cells[5].innerHTML = sparkSvg(a.sparkline, blocked || lockdown);

        const sw = tr.querySelector("[data-toggle-app]");
        if (sw) {
          sw.className = `win-switch ${blocked ? "blocked" : "allowed on"}${pending ? " pending" : ""}`;
          sw.dataset.nextBlocked = String(!blocked);
          sw.title = blocked ? "Click to Allow" : "Click to Block";
        }
      });
    } else {
      tbody.innerHTML = visibleApps.map(a => {
        const { blocked, pending } = isEffectiveBlocked(a);
        return `
          <tr data-inspect-app="${esc(a.appKey)}">
            <td>
              <div class="app-cell">
                <div class="app-icon-slot" data-has-icon="${!!a.hasIcon}">${appIconHtml(a)}</div>
                <div style="min-width:0;">
                  <div style="font-weight:600;">${esc(a.name)}</div>
                  <div class="muted app-sub-meta" style="font-size:11px;">${esc(a.processName)} · ${esc(a.publisher)}</div>
                </div>
              </div>
            </td>
            <td class="mono" style="font-size:12px;">
              <div class="host-main">${esc(a.primaryHost)}</div>
              <div class="muted host-geo" style="font-size:11px;">${esc(a.geoLabel)} · ${a.activeConnections} sockets</div>
            </td>
            <td><span class="pill-badge">${esc(a.primaryProtocol)}</span></td>
            <td class="mono">${blocked || lockdown ? "Blocked" : `${formatRate(a.downloadBytesPerSec, unit)} ↓ · ${formatRate(a.uploadBytesPerSec, unit)} ↑`}</td>
            <td>${statusBadge(a, lockdown, blocked)}</td>
            <td>${sparkSvg(a.sparkline, blocked || lockdown)}</td>
            <td style="text-align:right;">
              <button class="win-switch ${blocked ? "blocked" : "allowed on"}${pending ? " pending" : ""}"
                      data-toggle-app="${esc(a.appKey)}"
                      data-app-name="${esc(a.name)}"
                      data-app-exe="${esc(a.executablePath)}"
                      data-next-blocked="${!blocked}"
                      title="${blocked ? "Click to Allow" : "Click to Block"}"></button>
            </td>
          </tr>
        `;
      }).join("");
    }

    drawTrafficCanvas(snap);
  }

  function renderFirewall(snap) {
    const profiles = ["Default", "Home", "Public", "Work"];
    const modes = [
      { id: "ClickToBlock", title: "Click to Block", desc: "Allows apps by default until you toggle Block." },
      { id: "AskToConnect", title: "Ask to Connect", desc: "Prompts you when an unsigned or unseen app connects." },
      { id: "LockdownAll", title: "Lockdown All", desc: "Blocks all non-loopback traffic via Windows Firewall." }
    ];
    const q = ui.search.trim().toLowerCase();
    const filteredPortRules = (snap.customPortRules || []).filter(pr =>
      !q || (pr.name + pr.remoteIp + pr.remotePort + pr.protocol).toLowerCase().includes(q));
    const allFwApps = snap.apps || [];
    const filteredFwApps = allFwApps.filter(a => {
      const effBlocked = isEffectiveBlocked(a).blocked;
      if (ui.fwFilter === "blocked" && !effBlocked) return false;
      if (ui.fwFilter === "allowed" && effBlocked) return false;
      if (ui.fwFilter === "unsigned" && a.signatureState !== "Unsigned") return false;
      if (q) return (a.name + a.executablePath + a.publisher).toLowerCase().includes(q);
      return true;
    });
    const shownFwApps = filteredFwApps.slice(0, 35);

    return `
      <div class="stack">
        ${!snap.isElevated && !snap.isServiceConnected ? `
          <div class="glass-card" style="border-color:rgba(245,158,11,0.45);display:flex;align-items:center;justify-content:space-between;gap:12px;">
            <div>
              <strong>Standard User Session:</strong> Modifying Windows Defender Firewall rules requires Administrator privileges (or the GlassGuard Windows Service).
            </div>
            <button class="btn-primary" id="btn-fw-elevate">Restart Elevated (UAC)</button>
          </div>
        ` : ""}

        <div class="glass-card row-between">
          <div>
            <div class="card-title">Active Firewall Profile</div>
            <div class="muted" style="font-size:12px;">Swap rule sets instantly for Home, Work, or untrusted Public Wi-Fi.</div>
          </div>
          <div class="seg-group">
            ${profiles.map(p => `<button class="seg-btn ${snap.ActiveFirewallProfile === p || snap.activeFirewallProfile === p ? "active" : ""}" data-fw-profile="${p}">${p}</button>`).join("")}
          </div>
        </div>

        <div class="grid-3">
          ${modes.map(m => `
            <button class="glass-card" style="text-align:left;cursor:pointer;border-color:${snap.firewallMode === m.id ? "var(--accent-primary)" : "var(--rim-border)"}" data-fw-mode="${m.id}">
              <div class="row-between">
                <span class="card-title">${m.title}</span>
                ${snap.firewallMode === m.id ? `<span class="pill-badge badge-info">Active</span>` : ""}
              </div>
              <p class="muted" style="margin:6px 0 0;font-size:12px;">${m.desc}</p>
            </button>
          `).join("")}
        </div>

        <!-- Custom Port / IP Rule Creator -->
        <section class="glass-card stack">
          <div class="card-head" style="margin-bottom:0;">
            <div>
              <span class="card-title">Custom Port &amp; Remote IP Rules</span>
              <span class="muted" style="margin-left:8px;font-size:12px;">${filteredPortRules.length} rules in ${esc(snap.activeFirewallProfile)}</span>
            </div>
            <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
              <input id="pr-name" class="glass-input" placeholder="Rule name" value="${esc(ui.fwDraft.name)}" style="width:120px;" />
              <input id="pr-ip" class="glass-input mono" placeholder="IP / CIDR (or Any)" value="${esc(ui.fwDraft.ip)}" style="width:140px;" />
              <input id="pr-port" class="glass-input mono" placeholder="Port (e.g. 443)" value="${esc(ui.fwDraft.port)}" style="width:105px;" />
              <select id="pr-proto" class="glass-select">
                <option value="TCP" ${ui.fwDraft.proto === "TCP" ? "selected" : ""}>TCP</option>
                <option value="UDP" ${ui.fwDraft.proto === "UDP" ? "selected" : ""}>UDP</option>
                <option value="ANY" ${ui.fwDraft.proto === "ANY" ? "selected" : ""}>ANY</option>
              </select>
              <button class="btn-primary" id="btn-add-port-rule">Add Block Rule</button>
            </div>
          </div>
          ${filteredPortRules.length > 0 ? `
            <table class="data-table">
              <thead><tr><th>Rule</th><th>Protocol</th><th>Remote IP</th><th>Remote Port</th><th>Action</th><th style="text-align:right;">Remove</th></tr></thead>
              <tbody>
                ${filteredPortRules.map(pr => `
                  <tr>
                    <td><strong>${esc(pr.name)}</strong></td>
                    <td><span class="pill-badge">${esc(pr.protocol)}</span></td>
                    <td class="mono">${esc(pr.remoteIp)}</td>
                    <td class="mono">${esc(pr.remotePort)}</td>
                    <td><span class="pill-badge ${pr.isBlocked ? "badge-block" : "badge-ok"}">${pr.isBlocked ? "Block" : "Allow"}</span></td>
                    <td style="text-align:right;"><button class="btn-secondary" data-del-port-rule="${pr.id}">Remove</button></td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          ` : ""}
        </section>

        <section class="glass-card">
          <div class="card-head">
            <div>
              <span class="card-title">Application Rules</span>
              <span class="muted" style="margin-left:8px;font-size:12px;">${(snap.firewallRules || []).filter(r => r.isBlocked).length} blocked in ${esc(snap.activeFirewallProfile)}${q || ui.fwFilter !== "all" ? ` · ${shownFwApps.length} matching` : ""}</span>
            </div>
            <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
              <div class="seg-group">
                ${[["all", "All"], ["blocked", "Blocked"], ["allowed", "Allowed"], ["unsigned", "Unsigned"]].map(([k, l]) => `<button class="seg-btn ${ui.fwFilter === k ? "active" : ""}" data-fwfilter="${k}">${l}</button>`).join("")}
              </div>
              <button class="btn-primary" id="btn-block-exe">+ Block Custom .exe...</button>
            </div>
          </div>
          <table class="data-table">
            <thead>
              <tr>
                <th>Application</th>
                <th>Executable Path</th>
                <th>Rule State</th>
                <th style="text-align:right;">Action</th>
              </tr>
            </thead>
            <tbody>
              ${shownFwApps.length === 0 ? `<tr><td colspan="4" class="muted">No applications match "${esc(ui.search)}".</td></tr>` : shownFwApps.map(a => {
                const { blocked, pending } = isEffectiveBlocked(a);
                return `
                  <tr data-inspect-app="${esc(a.appKey)}">
                    <td>
                      <div class="app-cell">
                        ${appIconHtml(a)}
                        <span style="font-weight:600;">${esc(a.name)}</span>
                      </div>
                    </td>
                    <td class="mono muted" style="font-size:11.5px;max-width:340px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${esc(a.executablePath)}</td>
                    <td>${statusBadge(a, snap.firewallMode === "LockdownAll", blocked)}</td>
                    <td style="text-align:right;">
                      <button class="win-switch ${blocked ? "blocked" : "allowed on"}${pending ? " pending" : ""}"
                              data-toggle-app="${esc(a.appKey)}"
                              data-app-name="${esc(a.name)}"
                              data-app-exe="${esc(a.executablePath)}"
                              data-next-blocked="${!blocked}"></button>
                    </td>
                  </tr>
                `;
              }).join("")}
            </tbody>
          </table>
        </section>
      </div>
    `;
  }

  function renderUsageSkeleton() {
    return `
      <div class="stack">
        <div class="row-between">
          <div style="display:flex;gap:8px;flex-wrap:wrap;">
            <div class="seg-group" id="usage-tf-group">
              ${["5m", "3h", "24h", "7d", "30d", "all"].map(tf => `<button class="seg-btn ${ui.timeframe === tf ? "active" : ""}" data-tf="${tf}">${tf.toUpperCase()}</button>`).join("")}
            </div>
            <div class="seg-group" id="usage-tab-group">
              ${[["apps","Applications"],["hosts","Remote Hosts"],["protocols","Protocols"]].map(([k,l]) => `<button class="seg-btn ${ui.usageTab === k ? "active" : ""}" data-utab="${k}">${l}</button>`).join("")}
            </div>
          </div>
          <div style="display:flex;gap:8px;">
            <button class="btn-secondary" data-clear-history="24h">Clear 24h</button>
            <button class="btn-secondary" id="btn-clear-all-history">Clear All</button>
            <button class="btn-secondary" id="btn-export-csv">Export CSV</button>
            <button class="btn-primary" id="btn-export-json">Export JSON</button>
          </div>
        </div>

        <div class="grid-3">
          <div class="glass-card" id="usage-card-dl">
            <div class="muted" id="usage-dl-label"></div>
            <div id="usage-dl-val" style="font-size:22px;font-weight:700;margin-top:4px;color:var(--accent-sky);"></div>
            <div class="muted" id="usage-dl-sub" style="font-size:11px;margin-top:3px;"></div>
          </div>
          <div class="glass-card" id="usage-card-ul">
            <div class="muted" id="usage-ul-label"></div>
            <div id="usage-ul-val" style="font-size:22px;font-weight:700;margin-top:4px;color:var(--accent-emerald);"></div>
            <div class="muted" id="usage-ul-sub" style="font-size:11px;margin-top:3px;"></div>
          </div>
          <div class="glass-card" id="usage-card-plan"></div>
        </div>

        <section class="glass-card stack" id="usage-body-card"></section>
      </div>
    `;
  }

  function patchUsage(snap) {
    el("usage-tf-group")?.querySelectorAll("[data-tf]").forEach(btn => {
      btn.classList.toggle("active", btn.dataset.tf === ui.timeframe);
    });
    el("usage-tab-group")?.querySelectorAll("[data-utab]").forEach(btn => {
      btn.classList.toggle("active", btn.dataset.utab === ui.usageTab);
    });
    const clearAllBtn = el("btn-clear-all-history");
    if (clearAllBtn) {
      const armed = ui.clearAllArmedUntil > Date.now();
      clearAllBtn.textContent = armed ? "Confirm Clear All?" : "Clear All";
      clearAllBtn.classList.toggle("btn-danger-arm", armed);
    }

    const winDl = snap.windowDownloadBytes ?? snap.totalDownloadBytes ?? 0;
    const winUl = snap.windowUploadBytes ?? snap.totalUploadBytes ?? 0;
    const cycleBytes = snap.billingCycleBytes ?? ((snap.totalDownloadBytes || 0) + (snap.totalUploadBytes || 0));
    const planEnabled = !!(snap.settings?.enableDataPlanLimit && snap.settings?.monthlyDataPlanGb > 0);
    const planBytes = planEnabled ? snap.settings.monthlyDataPlanGb * 1024 * 1024 * 1024 : 0;
    const planPct = planEnabled ? Math.min(100, Math.round((cycleBytes / Math.max(1, planBytes)) * 100)) : 0;
    const tfUpper = ui.timeframe.toUpperCase();

    setTextIfChanged(el("usage-dl-label"), `Downloaded (${tfUpper})`);
    setTextIfChanged(el("usage-dl-val"), formatBytes(winDl));
    setTextIfChanged(el("usage-dl-sub"), `All-time: ${formatBytes(snap.totalDownloadBytes)}`);

    setTextIfChanged(el("usage-ul-label"), `Uploaded (${tfUpper})`);
    setTextIfChanged(el("usage-ul-val"), formatBytes(winUl));
    setTextIfChanged(el("usage-ul-sub"), `All-time: ${formatBytes(snap.totalUploadBytes)}`);

    const planHtml = planEnabled ? `
      <div class="muted">Cycle Usage (${formatBytes(cycleBytes)} / ${snap.settings.monthlyDataPlanGb} GB · Day ${snap.settings?.billingCycleDay || 1})</div>
      <div style="font-size:22px;font-weight:700;margin-top:4px;">${planPct}% used</div>
      <div class="progress-track" style="margin-top:8px;"><div class="progress-fill" style="width:${planPct}%"></div></div>
    ` : `
      <div class="muted">Monthly Data Usage (Day ${snap.settings?.billingCycleDay || 1})</div>
      <div style="display:flex;align-items:center;gap:8px;margin-top:4px;">
        <span style="font-size:22px;font-weight:700;">${formatBytes(cycleBytes)}</span>
        <span class="pill-badge badge-ok">Unlimited</span>
      </div>
      <div class="muted" style="font-size:11px;margin-top:3px;">No cap set · configure optional limits in Settings</div>
    `;
    const planCard = el("usage-card-plan");
    if (planCard && planCard.dataset.renderCache !== planHtml) {
      planCard.dataset.renderCache = planHtml;
      planCard.innerHTML = planHtml;
    }

    const q = ui.search.trim().toLowerCase();
    const rawUsageApps = (snap.usageTopApps && snap.usageTopApps.length > 0) ? snap.usageTopApps : (snap.apps || []);
    const sortedApps = [...rawUsageApps]
      .filter(a => !q || (a.name + a.processName + a.executablePath).toLowerCase().includes(q))
      .sort((a, b) => (b.totalDownloadBytes + b.totalUploadBytes) - (a.totalDownloadBytes + a.totalUploadBytes));
    const filteredHosts = (snap.remoteHosts || [])
      .filter(h => !q || (h.host + h.scope + h.protocol + h.apps).toLowerCase().includes(q));
    const maxAppBytes = Math.max(...sortedApps.map(a => a.totalDownloadBytes + a.totalUploadBytes), 1);

    const bodyCard = el("usage-body-card");
    if (!bodyCard) return;

    if (ui.usageTab === "hosts") {
      const hostsHtml = `
        <div class="card-title" style="margin-bottom:8px;">Active Remote Hosts &amp; Domains</div>
        <table class="data-table">
          <thead><tr><th>Remote Host</th><th>Scope</th><th>Protocol</th><th>Sockets</th><th>Applications</th></tr></thead>
          <tbody>
            ${filteredHosts.length === 0 ? `<tr><td colspan="5" class="muted">No remote hosts match "${esc(ui.search)}".</td></tr>` : filteredHosts.map(h => `
              <tr>
                <td class="mono">${esc(h.host)}</td>
                <td><span class="pill-badge">${esc(h.scope)}</span></td>
                <td><span class="pill-badge badge-info">${esc(h.protocol)}</span></td>
                <td class="mono">${h.SocketCount ?? h.socketCount}</td>
                <td class="muted">${esc(h.apps)}</td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      `;
      if (bodyCard.dataset.renderCache !== hostsHtml) {
        bodyCard.dataset.renderCache = hostsHtml;
        bodyCard.innerHTML = hostsHtml;
      }
      return;
    }

    if (ui.usageTab === "protocols") {
      const protoHtml = `
        <div class="card-title">Active Protocol Distribution</div>
        ${(snap.protocols || []).map(p => `
          <div style="display:flex;flex-direction:column;gap:4px;">
            <div class="row-between"><strong>${esc(p.name)}</strong><span class="mono">${p.percentage}% (${p.bytes} active sockets)</span></div>
            <div class="progress-track"><div class="progress-fill" style="width:${p.percentage}%"></div></div>
          </div>
        `).join("")}
      `;
      if (bodyCard.dataset.renderCache !== protoHtml) {
        bodyCard.dataset.renderCache = protoHtml;
        bodyCard.innerHTML = protoHtml;
      }
      return;
    }

    const visibleUsageApps = sortedApps.slice(0, 14);
    if (visibleUsageApps.length === 0) {
      const emptyHtml = `<div class="card-title">Top Applications by Bandwidth (${tfUpper})</div><div class="muted">No application bandwidth recorded for this timeframe yet.</div>`;
      if (bodyCard.dataset.renderCache !== emptyHtml) {
        bodyCard.dataset.renderCache = emptyHtml;
        bodyCard.innerHTML = emptyHtml;
      }
      return;
    }

    const existingItems = Array.from(bodyCard.querySelectorAll("[data-usage-app-key]"));
    const sameOrder = existingItems.length === visibleUsageApps.length &&
      visibleUsageApps.every((a, i) => existingItems[i].dataset.usageAppKey === a.appKey);

    if (sameOrder) {
      setTextIfChanged(el("usage-apps-title"), `Top Applications by Bandwidth (${tfUpper})`);
      visibleUsageApps.forEach((a, i) => {
        const row = existingItems[i];
        const bytes = a.totalDownloadBytes + a.totalUploadBytes;
        const pct = Math.max(2, Math.round((bytes / maxAppBytes) * 100));
        const iconSlot = row.querySelector(".app-icon-slot");
        if (iconSlot && iconSlot.dataset.hasIcon !== String(!!a.hasIcon)) {
          iconSlot.dataset.hasIcon = String(!!a.hasIcon);
          iconSlot.innerHTML = appIconHtml(a);
        }
        setTextIfChanged(row.querySelector(".usage-app-bytes"), `↓ ${formatBytes(a.totalDownloadBytes)} · ↑ ${formatBytes(a.totalUploadBytes)}`);
        const fill = row.querySelector(".progress-fill");
        if (fill) {
          const wStr = `${pct}%`;
          if (fill.style.width !== wStr) fill.style.width = wStr;
        }
      });
      bodyCard.dataset.renderCache = "apps-patched";
    } else {
      const appsHtml = `
        <div class="card-title" id="usage-apps-title">Top Applications by Bandwidth (${tfUpper})</div>
        ${visibleUsageApps.map(a => {
          const bytes = a.totalDownloadBytes + a.totalUploadBytes;
          const pct = Math.max(2, Math.round((bytes / maxAppBytes) * 100));
          return `
            <div data-inspect-app="${esc(a.appKey)}" data-usage-app-key="${esc(a.appKey)}" style="display:flex;flex-direction:column;gap:4px;cursor:pointer;">
              <div class="row-between" style="font-size:12px;">
                <span class="app-cell"><span class="app-icon-slot" data-has-icon="${!!a.hasIcon}">${appIconHtml(a)}</span><span><strong>${esc(a.name)}</strong> <span class="muted">(${esc(a.processName)})</span></span></span>
                <span class="mono usage-app-bytes">↓ ${formatBytes(a.totalDownloadBytes)} · ↑ ${formatBytes(a.totalUploadBytes)}</span>
              </div>
              <div class="progress-track"><div class="progress-fill" style="width:${pct}%"></div></div>
            </div>
          `;
        }).join("")}
      `;
      bodyCard.dataset.renderCache = "apps-patched";
      bodyCard.innerHTML = appsHtml;
    }
  }

  function renderAlerts(snap) {
    const q = ui.search.trim().toLowerCase();
    const allAlerts = snap.alerts || [];
    const sevCounts = { all: allAlerts.length, high: 0, medium: 0, low: 0 };
    for (const al of allAlerts) {
      const s = (al.severity || "").toLowerCase();
      if (s === "high") sevCounts.high++;
      else if (s === "medium") sevCounts.medium++;
      else sevCounts.low++;
    }
    const alerts = allAlerts.filter(al => {
      if (ui.alertFilter !== "all" && (al.severity || "").toLowerCase() !== ui.alertFilter) return false;
      if (q) return (al.title + al.appName + al.detail).toLowerCase().includes(q);
      return true;
    });

    return `
      <div class="stack">
        <div class="row-between">
          <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
            <div class="seg-group">
              ${["all", "high", "medium", "low"].map(f => `<button class="seg-btn ${ui.alertFilter === f ? "active" : ""}" data-af="${f}">${f[0].toUpperCase() + f.slice(1)} (${sevCounts[f] || 0})</button>`).join("")}
            </div>
            <div class="seg-group" title="Snooze popup alert notifications temporarily">
              ${(() => {
                const remMs = (snap.settings?.alertsSnoozedUntilUnixMs || 0) - Date.now();
                const sn24 = !!snap.isAlertsSnoozed && remMs > 90 * 60 * 1000;
                const sn1h = !!snap.isAlertsSnoozed && !sn24;
                return `
                  <button class="seg-btn ${!snap.isAlertsSnoozed ? "active" : ""}" data-snooze-min="0">Balloons Active</button>
                  <button class="seg-btn ${sn1h ? "active" : ""}" data-snooze-min="60">Snooze 1h</button>
                  <button class="seg-btn ${sn24 ? "active" : ""}" data-snooze-min="1440">Snooze 24h</button>
                `;
              })()}
            </div>
          </div>
          <div style="display:flex;gap:8px;">
            <button class="btn-secondary" id="btn-alerts-read">Mark All Read</button>
            <button class="btn-secondary" id="btn-alerts-clear">Clear Log</button>
          </div>
        </div>

        ${alerts.length === 0 ? `<div class="glass-card muted">No alerts match the current filter.</div>` : alerts.map(al => {
          const sevCls = al.severity === "High" ? "badge-block" : al.severity === "Medium" ? "badge-warn" : "badge-info";
          return `
            <div class="glass-card row-between">
              <div style="display:flex;flex-direction:column;gap:4px;">
                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                  <span class="pill-badge ${sevCls}">${esc(al.severity)} · ${esc(al.kind)}</span>
                  <strong>${esc(al.title)}</strong>
                  ${!al.isRead ? `<span class="pill-badge badge-info">New</span>` : ""}
                </div>
                <div class="muted">${esc(al.detail)}</div>
              </div>
              <div style="display:flex;flex-direction:column;align-items:flex-end;gap:6px;flex-shrink:0;">
                <div class="mono muted" style="font-size:11.5px;">${formatTime(al.timestampUtc)}</div>
                ${al.appKey ? `<button class="btn-secondary" data-inspect-app="${esc(al.appKey)}" style="padding:3px 9px;font-size:11px;">Inspect App</button>` : ""}
              </div>
            </div>
          `;
        }).join("")}
      </div>
    `;
  }

  function renderThings(snap) {
    const q = ui.search.trim().toLowerCase();
    const devices = (snap.lanDevices || []).filter(d => {
      if (!q) return true;
      return (d.ipAddress + d.macAddress + d.hostname + d.customName + d.vendor).toLowerCase().includes(q);
    });
    return `
      <div class="stack">
        <div class="glass-card row-between">
          <div>
            <div class="card-title">Local Subnet: <span class="mono">${esc(snap.activeSubnet)}</span> ${snap.activeWifiSsid ? `· Wi-Fi: <strong>${esc(snap.activeWifiSsid)}</strong>` : ""}</div>
            <div class="muted" style="font-size:12px;margin-top:2px;">ARP + concurrent ICMP ping sweep + MAC OUI vendor identification. Auto-scan: ${snap.settings?.lanAutoScanMinutes ? `Every ${snap.settings.lanAutoScanMinutes}m` : "Manual"}.</div>
          </div>
          <button class="btn-primary" id="btn-scan-lan" ${ui.scanningLan ? "disabled" : ""}>${ui.scanningLan ? "Scanning..." : "Scan Network Now"}</button>
        </div>

        <div class="grid-2">
          ${devices.length === 0 ? `<div class="glass-card muted span-2">Click "Scan Network Now" to discover devices on ${esc(snap.activeSubnet)}.</div>` : devices.map(d => `
            <div class="glass-card stack" style="gap:8px;">
              <div class="row-between">
                <div style="display:flex;align-items:center;gap:10px;min-width:0;flex:1;">
                  <div class="dev-icon-badge" title="${esc(d.deviceType)}">${deviceTypeIconSvg(d.deviceType)}</div>
                  <div style="min-width:0;">
                    <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
                      <strong>${esc(d.customName || d.modelName || d.hostname || d.ipAddress)}</strong>
                      ${d.isOnline ? `<span class="pill-badge badge-ok">Online</span>` : `<span class="pill-badge muted">Offline</span>`}
                      ${d.isGateway ? `<span class="pill-badge badge-info">Gateway</span>` : ""}
                      ${d.isTrusted ? `<span class="pill-badge badge-ok">Trusted</span>` : `<span class="pill-badge badge-warn">Unknown</span>`}
                    </div>
                    ${(d.modelName && (d.customName || d.hostname)) ? `<div class="dev-model-pill">${esc(d.modelName)} · ${esc(d.deviceType)}</div>` : `<div class="muted" style="font-size:11.5px;">${esc(d.deviceType)}${d.hostname ? ` · ${esc(d.hostname)}` : ""}</div>`}
                  </div>
                </div>
                <button class="btn-secondary" data-trust-mac="${esc(d.macAddress)}" data-trust-next="${!d.isTrusted}">
                  ${d.isTrusted ? "Untrust" : "Trust"}
                </button>
              </div>
              <div class="mono muted" style="font-size:12px;">${esc(d.ipAddress)} · ${esc(d.macAddress)} · ${esc(d.vendor)}</div>
              <div style="display:flex;gap:6px;align-items:center;">
                <input class="glass-input" style="flex:1;" placeholder="Nickname..." value="${esc(d.customName || "")}" data-dev-name="${esc(d.macAddress)}" />
                <select class="glass-select" data-dev-type="${esc(d.macAddress)}">
                  ${["Gateway / Router","This PC","Desktop","Laptop","Phone","Tablet","Apple Device","TV / Media","Console","Printer","IoT","Server","Host"].map(t => `<option value="${t}" ${d.deviceType === t ? "selected" : ""}>${t}</option>`).join("")}
                </select>
                <button class="btn-secondary" data-save-dev="${esc(d.macAddress)}">Save</button>
              </div>
            </div>
          `).join("")}
        </div>
      </div>
    `;
  }

  function renderSettings(snap) {
    const s = snap.settings || {};
    const stabs = [
      ["general", "General"],
      ["appearance", "Themes & Glass"],
      ["firewall", "Firewall & Limits"],
      ["security", "Security & Alerts"],
      ["privacy", "Privacy & History"],
      ["intel", "Threat Intel & Service"]
    ];

    let body = "";
    if (ui.settingsTab === "general") {
      body = `
        <div class="glass-card stack">
          <div class="card-title">General &amp; Windows Integration</div>
          <div class="row-between"><span>Appearance Mode (System follows Windows Dark/Light)</span>
            <div class="seg-group">
              ${["System", "Light", "Dark"].map(t => `<button class="seg-btn ${(s.theme || "System") === t ? "active" : ""}" data-theme-pick="${t}">${t}</button>`).join("")}
            </div>
          </div>
          <div class="row-between"><span>Speed Display Units</span>
            <select id="set-speed-unit" class="glass-select">
              <option value="BitsPerSecond" ${s.speedUnit === "BitsPerSecond" ? "selected" : ""}>Bits (Kbps / Mbps)</option>
              <option value="BytesPerSecond" ${s.speedUnit === "BytesPerSecond" ? "selected" : ""}>Bytes (KB/s / MB/s)</option>
            </select>
          </div>
          <div class="row-between"><span>Telemetry Refresh Rate</span>
            <select id="set-refresh" class="glass-select">
              <option value="1" ${s.refreshIntervalSeconds === 1 ? "selected" : ""}>1 second (Real-time)</option>
              <option value="2" ${s.refreshIntervalSeconds === 2 ? "selected" : ""}>2 seconds</option>
              <option value="5" ${s.refreshIntervalSeconds === 5 ? "selected" : ""}>5 seconds (Low CPU)</option>
            </select>
          </div>
          <div class="row-between"><span>Start GlassGuard with Windows</span><button class="win-switch ${s.startWithWindows ? "allowed on" : ""}" data-setting-toggle="startWithWindows"></button></div>
          <div class="row-between"><span>Start Minimized to System Tray</span><button class="win-switch ${s.startMinimized ? "allowed on" : ""}" data-setting-toggle="startMinimized"></button></div>
          <div class="row-between"><span>Minimize to System Tray on Close</span><button class="win-switch ${s.minimizeToTray ? "allowed on" : ""}" data-setting-toggle="minimizeToTray"></button></div>
          <div class="row-between"><span>Show Floating Desktop Mini-Graph</span><button class="win-switch ${s.showMiniGraph ? "allowed on" : ""}" id="set-minigraph"></button></div>
          <div class="row-between"><span>Interactive Alert Notifications</span><button class="win-switch ${s.enableBalloonNotifications ? "allowed on" : ""}" data-setting-toggle="enableBalloonNotifications"></button></div>
        </div>
      `;
    } else if (ui.settingsTab === "appearance") {
      body = `
        <div class="glass-card stack">
          <div class="card-title">5 Improved Liquid Glass Theme Presets (Light &amp; Dark)</div>
          <div class="row-between"><span>Theme Polarity</span>
            <div class="seg-group">
              ${["System", "Light", "Dark"].map(t => `<button class="seg-btn ${(s.theme || "System") === t ? "active" : ""}" data-theme-pick="${t}">${t}</button>`).join("")}
            </div>
          </div>
          <div class="grid-5">
            ${PRESETS.map(p => `
              <button class="preset-card ${(s.themePreset || "LuminaSand") === p.id ? "active" : ""}" data-preset-pick="${p.id}">
                <div class="preset-swatch" style="background:${p.grad};"></div>
                <strong style="font-size:12px;">${p.name}</strong>
              </button>
            `).join("")}
          </div>
          <div class="row-between"><span>Windows 11 DWM Backdrop</span>
            <select id="set-backdrop" class="glass-select">
              ${["Acrylic", "Mica", "MicaAlt"].map(b => `<option value="${b}" ${s.backdrop === b ? "selected" : ""}>${b}</option>`).join("")}
            </select>
          </div>
          <div class="row-between">
            <span>Glass Frost Opacity (<span id="frost-val">${s.frostOpacityPercent ?? 52}%</span>)</span>
            <input id="set-frost" type="range" min="15" max="95" value="${s.frostOpacityPercent ?? 52}" style="width:200px;" />
          </div>
        </div>
      `;
    } else if (ui.settingsTab === "firewall") {
      const planOn = !!s.enableDataPlanLimit;
      const speedOn = !!s.enableSpeedAlertLimit;
      body = `
        <div class="glass-card stack">
          <div class="card-title">Firewall Profile &amp; Optional Bandwidth Limits</div>
          <div class="row-between"><span>Active Firewall Profile</span>
            <select id="set-fw-prof" class="glass-select">
              ${["Default", "Home", "Public", "Work"].map(p => `<option value="${p}" ${s.activeFirewallProfile === p ? "selected" : ""}>${p}</option>`).join("")}
            </select>
          </div>
          <div class="row-between" style="padding-top:8px;border-top:1px solid var(--grid-line);">
            <div>
              <strong>Monthly Data Plan Limit</strong>
              <div class="muted" style="font-size:12px;">Default is Unlimited (no alerts). Enable to track a monthly GB cap.</div>
            </div>
            <div style="display:flex;align-items:center;gap:10px;">
              ${!planOn ? `<span class="pill-badge badge-ok">Unlimited</span>` : ""}
              <button class="win-switch ${planOn ? "allowed on" : ""}" id="btn-toggle-plan-limit"></button>
            </div>
          </div>
          ${planOn ? `
            <div class="row-between"><span>Monthly Data Cap (GB)</span><input id="set-plan-gb" type="number" min="1" max="100000" value="${s.monthlyDataPlanGb > 0 ? s.monthlyDataPlanGb : 250}" class="glass-input" style="width:110px;" /></div>
            <div class="row-between"><span>Data Plan Alert Threshold (%)</span><input id="set-plan-pct" type="number" min="10" max="100" value="${s.dataPlanAlertThresholdPercent ?? 80}" class="glass-input" style="width:110px;" /></div>
          ` : ""}
          <div class="row-between"><span>Billing Cycle Reset Day (1-28)</span><input id="set-bill-day" type="number" min="1" max="28" value="${s.billingCycleDay ?? 1}" class="glass-input" style="width:110px;" /></div>

          <div class="row-between" style="padding-top:8px;border-top:1px solid var(--grid-line);">
            <div>
              <strong>Download / Upload Speed Alert Limits</strong>
              <div class="muted" style="font-size:12px;">Default is Unlimited. Enable to alert when live Mbps exceeds a threshold.</div>
            </div>
            <div style="display:flex;align-items:center;gap:10px;">
              ${!speedOn ? `<span class="pill-badge badge-ok">Unlimited</span>` : ""}
              <button class="win-switch ${speedOn ? "allowed on" : ""}" id="btn-toggle-speed-limit"></button>
            </div>
          </div>
          ${speedOn ? `
            <div class="row-between"><span>Download Speed Alert Threshold (Mbps · 0 = off)</span><input id="set-dl-limit" type="number" min="0" max="100000" value="${s.downloadSpeedAlertMbps ?? 0}" class="glass-input" style="width:110px;" /></div>
            <div class="row-between"><span>Upload Speed Alert Threshold (Mbps · 0 = off)</span><input id="set-ul-limit" type="number" min="0" max="100000" value="${s.uploadSpeedAlertMbps ?? 0}" class="glass-input" style="width:110px;" /></div>
          ` : ""}

          <div class="row-between" style="padding-top:8px;border-top:1px solid var(--grid-line);"><span>LAN Auto-Scan Interval</span>
            <select id="set-lan-auto" class="glass-select">
              <option value="0" ${s.lanAutoScanMinutes === 0 ? "selected" : ""}>Manual only</option>
              <option value="5" ${s.lanAutoScanMinutes === 5 ? "selected" : ""}>Every 5 minutes</option>
              <option value="15" ${s.lanAutoScanMinutes === 15 ? "selected" : ""}>Every 15 minutes</option>
              <option value="30" ${s.lanAutoScanMinutes === 30 ? "selected" : ""}>Every 30 minutes</option>
            </select>
          </div>
        </div>
      `;
    } else if (ui.settingsTab === "security") {
      body = `
        <div class="glass-card stack">
          <div class="card-title">Security &amp; Privacy Watchers</div>
          ${[
            ["monitorFirstConnection", "First-Time App Connection Alerts"],
            ["monitorBinaryChanges", "Executable SHA-256 / Signature Change"],
            ["monitorWebcamMic", "Live Webcam & Microphone Access Monitor"],
            ["monitorRdpIncoming", "Incoming RDP (:3389) / VNC (:5900) Session Alert"],
            ["monitorHostsFile", "Windows hosts File Modification Watcher"],
            ["monitorDnsAndProxy", "DNS Server & WinINET Proxy Change Monitor"],
            ["monitorArpAndWifi", "ARP Gateway Spoof & Wi-Fi Evil Twin Detector"],
            ["monitorIdleTraffic", "High Network Activity While Idle"],
            ["monitorNewLanDevice", "New Unknown LAN Device Joined Alert"]
          ].map(([key, label]) => `
            <div class="row-between"><span>${label}</span><button class="win-switch ${s[key] ? "allowed on" : ""}" data-setting-toggle="${key}"></button></div>
          `).join("")}
        </div>
      `;
    } else if (ui.settingsTab === "privacy") {
      body = `
        <div class="glass-card stack">
          <div class="card-title">Privacy, Retention &amp; Backup</div>
          <div class="row-between"><span>Incognito Mode (Do not record samples/totals)</span><button class="win-switch ${s.incognitoMode ? "allowed on" : ""}" id="set-incognito-sw"></button></div>
          <div class="row-between"><span>History Retention Window</span>
            <select id="set-retention" class="glass-select">
              <option value="7" ${s.historyRetentionDays === 7 ? "selected" : ""}>7 Days</option>
              <option value="30" ${s.historyRetentionDays === 30 ? "selected" : ""}>30 Days</option>
              <option value="90" ${s.historyRetentionDays === 90 ? "selected" : ""}>90 Days</option>
              <option value="365" ${s.historyRetentionDays === 365 ? "selected" : ""}>1 Year</option>
              <option value="0" ${s.historyRetentionDays === 0 ? "selected" : ""}>Unlimited</option>
            </select>
          </div>
          <div class="row-between">
            <div>Clear Traffic History<div class="muted" style="font-size:12px;">Clears usage data. App identities, firewall rules and alerts are kept.</div></div>
            <div style="display:flex;gap:8px;">
              <button class="btn-secondary" data-clear-history="1h">Last Hour</button>
              <button class="btn-secondary" data-clear-history="24h">Last 24h</button>
              <button class="btn-secondary" id="btn-clear-all-history">Clear All</button>
            </div>
          </div>
          <div class="row-between">
            <span>Settings &amp; Rules Backup</span>
            <div style="display:flex;gap:8px;">
              <button class="btn-secondary" id="btn-export-backup">Export Settings</button>
              <button class="btn-primary" id="btn-import-backup">Import Settings</button>
            </div>
          </div>
          <div class="row-between" style="padding-top:8px;border-top:1px solid var(--grid-line);">
            <div>
              <strong>UI Lock PIN / Password:</strong> <span class="pill-badge ${snap.hasUiLock ? "badge-ok" : "muted"}">${snap.hasUiLock ? "Enabled" : "Not Set"}</span>
              <div class="muted" style="font-size:12px;margin-top:3px;">Protects firewall rules and telemetry behind a PBKDF2-SHA256 PIN or password.</div>
            </div>
            <div style="display:flex;gap:8px;flex-wrap:wrap;">
              ${snap.hasUiLock ? `<input id="set-current-lock-pin" type="password" class="glass-input" style="width:165px;" placeholder="Current PIN" autocomplete="off" />` : ""}
              <input id="set-lock-pin" type="password" class="glass-input" style="width:185px;" placeholder="New PIN / password (min 4)" autocomplete="off" />
              <button class="btn-primary" id="btn-set-lock-pin">${snap.hasUiLock ? "Update PIN" : "Enable Lock"}</button>
              ${snap.hasUiLock ? `<button class="btn-secondary" id="btn-clear-lock-pin">Remove</button>` : ""}
            </div>
          </div>
        </div>
      `;
    } else {
      body = `
        <div class="glass-card stack">
          <div class="card-title">Threat Intel (VirusTotal) &amp; Background Service</div>
          <div class="row-between">
            <span>VirusTotal API v3 Key (Hash Lookup Only · DPAPI Encrypted)</span>
            <div style="display:flex;gap:8px;">
              <input id="set-vt-key" type="password" value="" placeholder="${snap.hasVirusTotalApiKey ? "Configured (encrypted) — paste new key to replace" : "Optional VT API Key"}" class="glass-input" style="width:280px;" />
              <button class="btn-primary" id="btn-save-vt">Save Key</button>
            </div>
          </div>
          <div class="row-between">
            <span>Send hashes of new unsigned apps to VirusTotal automatically (paused in Incognito)</span>
            <button class="win-switch ${s.autoScanUnsignedVirusTotal ? "allowed on" : ""}" data-setting-toggle="autoScanUnsignedVirusTotal"></button>
          </div>
          <div class="row-between" style="padding-top:8px;border-top:1px solid var(--grid-line);">
            <div>
              <strong>GlassGuardService:</strong> <span class="pill-badge badge-info">${esc(snap.serviceStatus || "Not Installed")}</span>
              <div class="muted" style="font-size:12px;margin-top:4px;">Runs privileged Kernel ETW + Windows Firewall enforcement continuously at boot.</div>
            </div>
            <div style="display:flex;gap:8px;">
              <button class="btn-primary" id="btn-svc-install">Install / Start Service (UAC)</button>
              <button class="btn-secondary" id="btn-svc-uninstall">Uninstall Service</button>
            </div>
          </div>
          <div class="row-between" style="padding-top:8px;border-top:1px solid var(--grid-line);">
            <div>
              <strong>GlassGuard v${esc(snap.appVersion || "1.1.1")}</strong> <span class="muted">· Created by Rahmat Rezaei · Local Privacy Edition</span>
            </div>
            <div style="display:flex;gap:8px;">
              <button class="btn-secondary" id="btn-open-data-folder">Open Data &amp; Logs</button>
              <button class="btn-secondary" id="btn-exit-app">Exit GlassGuard</button>
            </div>
          </div>
        </div>
      `;
    }

    return `
      <div class="stack">
        <div class="seg-group" style="align-self:flex-start;flex-wrap:wrap;">
          ${stabs.map(([k, label]) => `<button class="seg-btn ${ui.settingsTab === k ? "active" : ""}" data-stab="${k}">${label}</button>`).join("")}
        </div>
        ${body}
      </div>
    `;
  }

  function renderAbout(snap) {
    const version = snap.appVersion || "1.1.1";
    const runtimeLabel = snap.isServiceConnected
      ? `Connected (${snap.serviceStatus || "Running"})`
      : `Local (${snap.isElevated ? "Elevated" : "Standard User"})`;

    return `
      <div class="stack">
        <section class="glass-card row-between" style="gap:16px;flex-wrap:wrap;">
          <div style="display:flex;align-items:center;gap:14px;">
            <div class="brand-badge" style="width:52px;height:52px;border-radius:16px;flex-shrink:0;">
              <svg viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                <path d="M8 12h2l1.5-3 2 6 1.5-3H17"/>
              </svg>
            </div>
            <div>
              <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                <span style="font-size:20px;font-weight:700;">GlassGuard</span>
                <span class="pill-badge badge-info">v${esc(version)}</span>
              </div>
              <div class="muted" style="font-size:12.5px;margin-top:3px;">Native Windows 11 Network Monitor &amp; Application Firewall</div>
            </div>
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;">
            <button class="btn-secondary" id="btn-open-data-folder">Open Data &amp; Logs</button>
            <button class="btn-primary" id="btn-export-backup">Export Settings Backup</button>
          </div>
        </section>

        <section class="glass-card row-between" style="gap:12px;flex-wrap:wrap;">
          <div>
            <div class="muted" style="font-size:11.5px;">Creator &amp; Author</div>
            <div style="font-size:16px;font-weight:700;margin-top:3px;">Rahmat Rezaei</div>
          </div>
          <div style="text-align:right;">
            <span class="pill-badge badge-ok">MIT License</span>
            <div class="muted" style="font-size:11.5px;margin-top:4px;">&copy; 2026 Rahmat Rezaei · All traffic stays local on your PC</div>
          </div>
        </section>

        <div class="grid-2">
          <section class="glass-card stack" style="gap:8px;">
            <div class="card-title">Application &amp; Runtime</div>
            <div class="row-between"><span class="muted">Version</span><strong class="mono">v${esc(version)}</strong></div>
            <div class="row-between"><span class="muted">Telemetry Engine</span><strong>${esc(snap.telemetryEngineLabel || "Live Monitor")}</strong></div>
            <div class="row-between"><span class="muted">Background Service</span><strong>${esc(runtimeLabel)}</strong></div>
            <div class="row-between"><span class="muted">Active Firewall Profile</span><strong>${esc(snap.activeFirewallProfile || "Default")} · ${esc(snap.firewallMode || "ClickToBlock")}</strong></div>
          </section>

          <section class="glass-card stack" style="gap:8px;">
            <div class="card-title">Architecture &amp; Privacy</div>
            <div class="row-between"><span class="muted">UI Runtime</span><strong>WPF DWM Glass + Offline WebView2</strong></div>
            <div class="row-between"><span class="muted">Core Platform</span><strong class="mono">.NET 10 (win-x64)</strong></div>
            <div class="row-between"><span class="muted">History Storage</span><strong>SQLite WAL (Local Only)</strong></div>
            <div class="row-between"><span class="muted">Firewall Enforcement</span><strong>Windows Defender Firewall (WFP)</strong></div>
          </section>
        </div>
      </div>
    `;
  }

  function renderInspectorDrawer() {
    const backdrop = el("inspector-backdrop");
    const drawer = el("inspector-drawer");
    if (!ui.inspectedAppKey || !ui.snapshot) {
      ui.lastDrawerKey = "";
      backdrop.classList.add("hidden");
      return;
    }

    const app = (ui.snapshot.apps || []).find(a => a.appKey === ui.inspectedAppKey)
      || (ui.snapshot.usageTopApps || []).find(a => a.appKey === ui.inspectedAppKey);
    if (!app) {
      ui.lastDrawerKey = "";
      backdrop.classList.add("hidden");
      return;
    }

    const unit = ui.snapshot.settings?.speedUnit || "BitsPerSecond";
    if (ui.vtHash !== (app.sha256 || "")) {
      ui.vtHash = app.sha256 || "";
      ui.vtScanning = false;
      ui.vtResult = null;
    }
    const pidSet = new Set(app.pids || [app.pid]);
    const appConns = (ui.snapshot.connections || []).filter(c => c.appKey === app.appKey || pidSet.has(c.pid)).slice(0, 16);
    const drawerKey = JSON.stringify([
      app.appKey, app.isBlocked, app.signatureState, app.downloadBytesPerSec, app.uploadBytesPerSec,
      app.totalDownloadBytes, app.totalUploadBytes, app.sha256,
      appConns.map(c => `${c.protocol}:${c.localPort}:${c.remoteAddress}:${c.remotePort}:${c.state}`),
      ui.vtScanning, ui.vtResult
    ]);
    if (!backdrop.classList.contains("hidden") && ui.lastDrawerKey === drawerKey) {
      return;
    }
    ui.lastDrawerKey = drawerKey;
    const drawerScroll = drawer.scrollTop;

    backdrop.classList.remove("hidden");
    drawer.innerHTML = `
      <div class="row-between">
        <div class="app-cell">
          ${appIconHtml(app)}
          <div>
            <div style="font-size:16px;font-weight:700;">${esc(app.name)}</div>
            <div class="muted" style="font-size:12px;">${esc(app.publisher)} · ${esc(app.signatureState)}</div>
          </div>
        </div>
        <button class="win-btn" id="btn-close-inspector">&#10005;</button>
      </div>

      <div class="glass-card stack" style="gap:6px;">
        <div class="row-between">
          <span class="muted">Executable</span>
          <div style="display:flex;gap:6px;">
            ${app.executablePath ? `<button class="btn-secondary" data-copy="${esc(app.executablePath)}">Copy Path</button>` : ""}
            <button class="btn-secondary" id="btn-open-exe-loc" data-exe="${esc(app.executablePath)}">Open Folder</button>
          </div>
        </div>
        <div class="mono" style="font-size:11.5px;word-break:break-all;">${esc(app.executablePath)}</div>
        <div class="row-between" style="margin-top:4px;">
          <span class="muted">SHA-256</span>
          ${app.sha256 ? `<button class="btn-secondary" data-copy="${esc(app.sha256)}">Copy SHA-256</button>` : ""}
        </div>
        <div class="mono" style="font-size:11px;word-break:break-all;">${esc(app.sha256 || "Protected / Unavailable")}</div>
      </div>

      <div class="grid-2">
        <div class="glass-card"><div class="muted">Live Speed</div><div class="mono" style="font-weight:700;margin-top:4px;">↓ ${formatRate(app.downloadBytesPerSec, unit)}<br/>↑ ${formatRate(app.uploadBytesPerSec, unit)}</div></div>
        <div class="glass-card"><div class="muted">Total Logged</div><div class="mono" style="font-weight:700;margin-top:4px;">↓ ${formatBytes(app.totalDownloadBytes)}<br/>↑ ${formatBytes(app.totalUploadBytes)}</div></div>
      </div>

      <div class="row-between">
        <button class="btn-primary" id="btn-vt-scan" ${ui.vtScanning || !app.sha256 ? "disabled" : ""} data-sha="${esc(app.sha256 || "")}">${ui.vtScanning ? "Checking VirusTotal..." : "Scan Hash on VirusTotal"}</button>
        <button class="btn-secondary" data-toggle-app="${esc(app.appKey)}" data-app-name="${esc(app.name)}" data-app-exe="${esc(app.executablePath)}" data-next-blocked="${!app.isBlocked}">
          ${app.isBlocked ? "Allow App" : "Block App"}
        </button>
      </div>

      ${ui.vtResult ? `
        <div class="glass-card" style="border-color:${ui.vtResult.malicious > 0 || ui.vtResult.suspicious > 0 ? "var(--accent-rose)" : ui.vtResult.success && (ui.vtResult.harmless + ui.vtResult.undetected) > 0 ? "var(--accent-emerald)" : "var(--grid-line)"};">
          <strong>VirusTotal Result:</strong>
          <div style="margin-top:4px;">${esc(ui.vtResult.summary)}</div>
        </div>
      ` : ""}

      <div class="glass-card stack" style="gap:6px;">
        <div class="card-title">Active Sockets (${appConns.length})</div>
        ${appConns.length === 0 ? `<div class="muted">No active sockets right now.</div>` : appConns.map(c => `
          <div class="mono" style="font-size:11.5px;padding:4px 0;border-bottom:1px solid var(--grid-line);">
            ${esc(c.protocol)} ${esc(c.localAddress)}:${c.localPort} → ${esc(c.remoteAddress)}:${c.remotePort} (${esc(c.state)})
          </div>
        `).join("")}
      </div>
    `;
    drawer.scrollTop = drawerScroll;
  }

  function colorWithAlpha(cssColor, alpha) {
    if (!cssColor) return `rgba(251,146,60,${alpha})`;
    if (cssColor.startsWith("#")) {
      const hex = cssColor.slice(1);
      const norm = hex.length === 3 ? hex.split("").map(c => c + c).join("") : hex;
      const n = parseInt(norm, 16);
      if (!Number.isNaN(n) && norm.length === 6) {
        return `rgba(${(n >> 16) & 255}, ${(n >> 8) & 255}, ${n & 255}, ${alpha})`;
      }
    }
    const m = cssColor.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)/);
    if (m) return `rgba(${m[1]}, ${m[2]}, ${m[3]}, ${alpha})`;
    return `rgba(251,146,60,${alpha})`;
  }

  function formatAxisTime(tsMs, spanMs) {
    try {
      const d = new Date(tsMs);
      if (spanMs > 36 * 3600 * 1000)
        return d.toLocaleDateString([], { month: "short", day: "numeric" });
      return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    } catch {
      return "";
    }
  }

  function drawTrafficCanvas(snap) {
    const canvas = document.getElementById("live-traffic-canvas");
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    if (!rect.width || !rect.height) return;

    const dpr = window.devicePixelRatio || 1;
    canvas.width = Math.round(rect.width * dpr);
    canvas.height = Math.round(rect.height * dpr);
    const ctx = canvas.getContext("2d");
    ctx.scale(dpr, dpr);

    const w = rect.width;
    const h = rect.height;
    ctx.clearRect(0, 0, w, h);

    const styles = getComputedStyle(document.documentElement);
    const gridColor = styles.getPropertyValue("--grid-line").trim();
    const dlStroke = styles.getPropertyValue("--accent-sky").trim();
    const ulStroke = styles.getPropertyValue("--accent-emerald").trim();
    const mutedColor = styles.getPropertyValue("--text-muted").trim() || "rgba(226,232,240,0.75)";
    const unit = snap.settings?.speedUnit || "BitsPerSecond";

    const padLeft = 4;
    const padRight = 4;
    const padTop = 10;
    const padBottom = 18;
    const plotW = Math.max(20, w - padLeft - padRight);
    const plotH = Math.max(24, h - padTop - padBottom);
    const baseY = padTop + plotH;

    ctx.strokeStyle = gridColor;
    ctx.lineWidth = 1;
    for (let i = 1; i <= 3; i++) {
      const y = padTop + (plotH / 3) * (i - 1);
      ctx.beginPath();
      ctx.moveTo(padLeft, y);
      ctx.lineTo(padLeft + plotW, y);
      ctx.stroke();
    }
    ctx.beginPath();
    ctx.moveTo(padLeft, baseY);
    ctx.lineTo(padLeft + plotW, baseY);
    ctx.stroke();

    const WINDOW_MS = {
      "5m": 5 * 60 * 1000,
      "3h": 3 * 3600 * 1000,
      "24h": 24 * 3600 * 1000,
      "7d": 7 * 86400 * 1000,
      "30d": 30 * 86400 * 1000
    };

    const rawSamples = (snap.samples || []).filter(s => s && s.timestampUnixMs > 0);
    const nowMs = Date.now();
    const winMs = WINDOW_MS[ui.timeframe] || null;
    const lastTs = rawSamples.length > 0 ? rawSamples[rawSamples.length - 1].timestampUnixMs : nowMs;
    const firstTs = rawSamples.length > 0 ? rawSamples[0].timestampUnixMs : (nowMs - (winMs || 300000));
    const endMs = Math.max(nowMs, lastTs);
    const startMs = winMs ? (endMs - winMs) : Math.min(firstTs, endMs - 60000);
    const spanMs = Math.max(10000, endMs - startMs);

    const peakMbps = rawSamples.length > 0
      ? Math.max(...rawSamples.map(s => Math.max(s.downloadBps || 0, s.uploadBps || 0) / 1_000_000), 0)
      : 0;
    const maxMbps = Math.max(peakMbps * 1.15, 0.1);

    const pts = rawSamples.map(s => {
      const ratio = Math.max(0, Math.min(1, (s.timestampUnixMs - startMs) / spanMs));
      const dlMbps = Math.max(0, (s.downloadBps || 0) / 1_000_000);
      const ulMbps = Math.max(0, (s.uploadBps || 0) / 1_000_000);
      return {
        ts: s.timestampUnixMs,
        x: padLeft + ratio * plotW,
        yDl: baseY - (dlMbps / maxMbps) * plotH,
        yUl: baseY - (ulMbps / maxMbps) * plotH,
        sample: s
      };
    });
    ui.chartPoints = pts;

    const expectedStepMs = Math.max(5000, spanMs / 45);
    const gapMs = Math.max(15000, expectedStepMs * 2.6);

    const segments = [];
    if (pts.length > 0) {
      let cur = [pts[0]];
      for (let i = 1; i < pts.length; i++) {
        if (pts[i].ts - pts[i - 1].ts > gapMs) {
          segments.push(cur);
          cur = [pts[i]];
        } else {
          cur.push(pts[i]);
        }
      }
      segments.push(cur);
    }

    const drawSeries = (yKey, stroke, fillAlpha) => {
      segments.forEach(seg => {
        if (seg.length === 1) {
          const p = seg[0];
          ctx.beginPath();
          ctx.moveTo(p.x, baseY);
          ctx.lineTo(p.x, p[yKey]);
          ctx.strokeStyle = stroke;
          ctx.lineWidth = 2.2;
          ctx.stroke();
          ctx.fillStyle = stroke;
          ctx.beginPath();
          ctx.arc(p.x, p[yKey], 2.5, 0, Math.PI * 2);
          ctx.fill();
          return;
        }

        ctx.beginPath();
        ctx.moveTo(seg[0].x, baseY);
        seg.forEach((p, idx) => {
          if (idx === 0) ctx.lineTo(p.x, p[yKey]);
          else {
            const prev = seg[idx - 1];
            const cx = (prev.x + p.x) / 2;
            ctx.bezierCurveTo(cx, prev[yKey], cx, p[yKey], p.x, p[yKey]);
          }
        });
        ctx.lineTo(seg[seg.length - 1].x, baseY);
        ctx.closePath();

        const grad = ctx.createLinearGradient(0, padTop, 0, baseY);
        grad.addColorStop(0, fillAlpha);
        grad.addColorStop(1, "rgba(0,0,0,0)");
        ctx.fillStyle = grad;
        ctx.fill();

        ctx.beginPath();
        seg.forEach((p, idx) => {
          if (idx === 0) ctx.moveTo(p.x, p[yKey]);
          else {
            const prev = seg[idx - 1];
            const cx = (prev.x + p.x) / 2;
            ctx.bezierCurveTo(cx, prev[yKey], cx, p[yKey], p.x, p[yKey]);
          }
        });
        ctx.strokeStyle = stroke;
        ctx.lineWidth = 2.2;
        ctx.stroke();
      });
    };

    drawSeries("yDl", dlStroke, colorWithAlpha(dlStroke, 0.28));
    drawSeries("yUl", ulStroke, colorWithAlpha(ulStroke, 0.22));

    // Y-axis scale labels
    ctx.save();
    ctx.font = '10px "Cascadia Code", Consolas, monospace';
    ctx.fillStyle = mutedColor;
    ctx.textAlign = "right";
    ctx.fillText(formatRate((maxMbps * 1_000_000) / 8, unit), padLeft + plotW - 4, padTop + 10);
    ctx.fillText(formatRate((maxMbps * 500_000) / 8, unit), padLeft + plotW - 4, padTop + (plotH / 2) - 4);

    // X-axis time ticks
    const tickCount = 5;
    for (let i = 0; i < tickCount; i++) {
      const f = i / (tickCount - 1);
      const tx = padLeft + f * plotW;
      const tMs = startMs + f * spanMs;
      ctx.textAlign = i === 0 ? "left" : i === tickCount - 1 ? "right" : "center";
      ctx.fillText(formatAxisTime(tMs, spanMs), tx, h - 4);
    }
    ctx.restore();

    // Event Pins
    pts.forEach(p => {
      if (!p.sample.eventLabel) return;
      ctx.strokeStyle = "#f59e0b";
      ctx.setLineDash([3, 3]);
      ctx.beginPath();
      ctx.moveTo(p.x, padTop + 2);
      ctx.lineTo(p.x, baseY - 2);
      ctx.stroke();
      ctx.setLineDash([]);
      ctx.fillStyle = "#f59e0b";
      ctx.beginPath();
      ctx.arc(p.x, padTop + 6, 4, 0, Math.PI * 2);
      ctx.fill();
    });

    if (ui.hoverIndex >= 0 && ui.hoverIndex < pts.length) {
      const pt = pts[ui.hoverIndex];
      const s = pt.sample;
      ctx.strokeStyle = gridColor;
      ctx.setLineDash([4, 3]);
      ctx.beginPath();
      ctx.moveTo(pt.x, padTop);
      ctx.lineTo(pt.x, baseY);
      ctx.stroke();
      ctx.setLineDash([]);

      const tip = document.getElementById("chart-tooltip");
      if (tip) {
        tip.classList.remove("hidden");
        tip.style.left = `${Math.min(w - 165, Math.max(8, pt.x + 8))}px`;
        tip.style.top = "8px";
        const tsLabel = formatTime(new Date(s.timestampUnixMs).toISOString());
        tip.innerHTML = `<div class="mono"><span class="muted" style="font-size:10px;">${esc(tsLabel)}</span><br/>↓ ${formatRate((s.downloadBps || 0) / 8, unit)}<br/>↑ ${formatRate((s.uploadBps || 0) / 8, unit)}${s.eventLabel ? `<br/><span style="color:var(--accent-amber)">● ${esc(s.eventLabel)}</span>` : ""}</div>`;
      }
    } else {
      const tip = document.getElementById("chart-tooltip");
      if (tip) tip.classList.add("hidden");
    }
  }

  function computePageRenderKey(page, snap) {
    if (page === "settings") {
      return JSON.stringify([ui.settingsTab, snap.serviceStatus, snap.hasVirusTotalApiKey, snap.hasUiLock, snap.settings]);
    }
    if (page === "things") {
      return JSON.stringify([ui.scanningLan, ui.search, snap.activeSubnet, snap.activeWifiSsid, snap.lanDevices]);
    }
    if (page === "alerts") {
      return JSON.stringify([ui.alertFilter, ui.search, snap.isAlertsSnoozed, snap.alerts?.length, snap.unreadAlertCount, snap.alerts?.[0]?.id]);
    }
    if (page === "firewall") {
      return JSON.stringify([
        ui.search, ui.fwFilter, snap.isElevated, snap.isServiceConnected, snap.firewallMode, snap.activeFirewallProfile,
        snap.firewallRules, snap.customPortRules,
        (snap.apps || []).slice(0, 35).map(a => `${a.appKey}:${a.isBlocked}:${a.signatureState}:${a.activeConnections}:${a.hasIcon}`)
      ]);
    }
    if (page === "usage") {
      const topList = (snap.usageTopApps && snap.usageTopApps.length > 0 ? snap.usageTopApps : snap.apps) || [];
      return JSON.stringify([
        ui.usageTab, ui.timeframe, ui.search, snap.windowDownloadBytes, snap.windowUploadBytes,
        snap.billingCycleBytes, snap.totalDownloadBytes, snap.totalUploadBytes, snap.settings?.incognitoMode,
        snap.settings?.enableDataPlanLimit, snap.settings?.monthlyDataPlanGb, snap.settings?.billingCycleDay,
        ui.usageTab === "hosts" ? snap.remoteHosts : ui.usageTab === "protocols" ? snap.protocols : topList.slice(0, 14).map(a => `${a.appKey}:${a.totalDownloadBytes}:${a.totalUploadBytes}:${a.hasIcon}`)
      ]);
    }
    if (page === "about") {
      return JSON.stringify([snap.appVersion, snap.telemetryEngineLabel, snap.serviceStatus, snap.isElevated, snap.isServiceConnected, snap.activeFirewallProfile, snap.firewallMode]);
    }
    return "";
  }

  function scheduleChartRedraw() {
    if (ui.chartRafPending) return;
    ui.chartRafPending = true;
    requestAnimationFrame(() => {
      ui.chartRafPending = false;
      if (ui.page === "dashboard" && ui.snapshot && !document.hidden)
        drawTrafficCanvas(ui.snapshot);
    });
  }

  function mountCanvasListeners() {
    const canvas = document.getElementById("live-traffic-canvas");
    if (!canvas || canvas.dataset.bound === "1") return;
    canvas.dataset.bound = "1";
    canvas.addEventListener("mousemove", (ev) => {
      const r = canvas.getBoundingClientRect();
      const pts = ui.chartPoints || [];
      if (pts.length > 0) {
        const mx = ev.clientX - r.left;
        let bestIdx = 0;
        let bestDist = Infinity;
        for (let i = 0; i < pts.length; i++) {
          const d = Math.abs(pts[i].x - mx);
          if (d < bestDist) {
            bestDist = d;
            bestIdx = i;
          }
        }
        if (ui.hoverIndex !== bestIdx) {
          ui.hoverIndex = bestIdx;
          scheduleChartRedraw();
        }
      }
    });
    canvas.addEventListener("mouseleave", () => {
      ui.hoverIndex = -1;
      const tip = document.getElementById("chart-tooltip");
      if (tip) tip.classList.add("hidden");
      if (ui.snapshot) scheduleChartRedraw();
    });
  }

  function renderView(forceRebuild = false) {
    const snap = ui.snapshot;
    if (!snap || document.hidden) return;

    applyThemeAndFrost(snap);
    renderHeader(snap);
    renderInspectorDrawer();

    // Never clobber active text/number/slider inputs on 1s ticks
    const activeEl = document.activeElement;
    if (activeEl && ["INPUT", "SELECT"].includes(activeEl.tagName) && activeEl.id !== "global-search") {
      return;
    }

    const root = el("view-root");
    const pageSwitched = ui.mountedPage !== ui.page;

    if (ui.page === "dashboard") {
      if (pageSwitched || forceRebuild || !el("dash-apps-tbody")) {
        root.innerHTML = renderDashboardSkeleton();
        ui.mountedPage = "dashboard";
        ui.lastRenderKey = "";
        root.scrollTop = 0;
        mountCanvasListeners();
      }
      patchDashboard(snap);
      return;
    }

    if (ui.page === "usage") {
      if (pageSwitched || forceRebuild || !el("usage-body-card")) {
        root.innerHTML = renderUsageSkeleton();
        ui.mountedPage = "usage";
        ui.lastRenderKey = "";
        root.scrollTop = 0;
      }
      patchUsage(snap);
      return;
    }

    const key = computePageRenderKey(ui.page, snap);
    if (!pageSwitched && !forceRebuild && key === ui.lastRenderKey) {
      return;
    }

    const rootScroll = pageSwitched ? 0 : root.scrollTop;
    if (ui.page === "firewall") root.innerHTML = renderFirewall(snap);
    else if (ui.page === "alerts") root.innerHTML = renderAlerts(snap);
    else if (ui.page === "things") root.innerHTML = renderThings(snap);
    else if (ui.page === "about") root.innerHTML = renderAbout(snap);
    else root.innerHTML = renderSettings(snap);

    ui.mountedPage = ui.page;
    ui.lastRenderKey = key;
    root.scrollTop = rootScroll;
  }

  function showToast(message, needsElevation) {
    const t = el("toast");
    t.innerHTML = `<span>${esc(message)}</span>${needsElevation ? `<button class="btn-primary" id="toast-elevate">Elevate</button>` : ""}`;
    t.classList.remove("hidden");
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => t.classList.add("hidden"), 4500);
  }

  if (window.chrome && window.chrome.webview) {
    window.chrome.webview.addEventListener("message", (event) => {
      const msg = event.data;
      if (!msg) return;
      try {
        if (msg.type === "snapshot") {
          ui.snapshot = msg.data;
          if (msg.data?.activeTimeframe && Date.now() > ui.timeframeLockUntil && msg.data.activeTimeframe !== ui.timeframe) {
            ui.timeframe = msg.data.activeTimeframe;
          }
          renderView();
        } else if (msg.type === "lan.finished") {
          ui.scanningLan = false;
          renderView();
        } else if (msg.type === "toast") {
          showToast(msg.message, msg.needsElevation);
        } else if (msg.type === "vt.result") {
          if (msg.sha256 !== ui.vtHash) return;
          ui.vtScanning = false;
          ui.vtResult = msg.data;
          renderInspectorDrawer();
        } else if (msg.type === "window.state") {
          const maxBtn = el("win-max");
          if (maxBtn) {
            maxBtn.innerHTML = msg.maximized ? "&#10064;" : "&#9633;";
            maxBtn.title = msg.maximized ? "Restore" : "Maximize";
          }
        } else if (msg.type === "ui.navigate" && msg.page) {
          ui.page = msg.page;
          if (msg.inspectAppKey) {
            ui.inspectedAppKey = msg.inspectAppKey;
            ui.vtResult = null;
          }
          document.querySelectorAll(".dock-btn[data-page]").forEach(b => b.classList.toggle("active", b.dataset.page === msg.page));
          renderView(true);
        } else if (msg.type === "firewall.actionDone" && msg.appKey) {
          ui.optimisticBlocks.delete(msg.appKey);
          renderView();
        } else if (msg.type === "ui.unlockResult") {
          const errEl = el("lock-error");
          if (errEl) errEl.textContent = msg.ok ? "" : (msg.message || "Incorrect PIN.");
          const input = el("lock-pin-input");
          if (input && msg.ok) input.value = "";
          else input?.select();
        }
      } catch (err) {
        const root = el("view-root");
        if (root) {
          root.innerHTML = `<div class="glass-card" style="border-color:var(--accent-rose);"><strong>UI Render Error:</strong> ${esc(err && err.stack ? err.stack : String(err))}</div>`;
        }
      }
    });
  }

  document.addEventListener("mousedown", (e) => {
    if (e.button !== 0) return;
    if (e.target.closest("button, input, select, a, .search-pill, .win-controls")) return;
    if (e.target.closest("[data-drag]")) {
      post({ type: "window.drag" });
    }
  });

  document.addEventListener("dblclick", (e) => {
    if (e.target.closest("button, input, select, a, .search-pill, .win-controls")) return;
    if (e.target.closest("[data-drag]")) {
      post({ type: "window.toggleMaximize" });
    }
  });

  document.addEventListener("click", (e) => {
    if (e.target.id === "inspector-backdrop" || e.target.id === "btn-close-inspector") {
      ui.inspectedAppKey = null;
      ui.vtResult = null;
      renderInspectorDrawer();
      return;
    }

    const copyBtn = e.target.closest("[data-copy]");
    if (copyBtn) {
      const txt = copyBtn.dataset.copy || "";
      if (txt) {
        if (navigator.clipboard?.writeText) navigator.clipboard.writeText(txt).catch(() => {});
        post({ type: "app.copyText", text: txt });
        showToast("Copied to clipboard.", false);
      }
      return;
    }

    const dsort = e.target.closest("[data-dsort]");
    if (dsort) {
      const col = dsort.dataset.dsort;
      if (ui.dashSortBy === col) {
        ui.dashSortDir = ui.dashSortDir === "asc" ? "desc" : "asc";
      } else {
        ui.dashSortBy = col;
        ui.dashSortDir = (col === "name" || col === "protocol") ? "asc" : "desc";
      }
      renderView();
      return;
    }

    const fwfBtn = e.target.closest("[data-fwfilter]");
    if (fwfBtn) { ui.fwFilter = fwfBtn.dataset.fwfilter; renderView(); return; }

    const toggleApp = e.target.closest("[data-toggle-app]");
    if (toggleApp) {
      const appKey = toggleApp.dataset.toggleApp;
      const nextBlocked = toggleApp.dataset.nextBlocked === "true";
      ui.optimisticBlocks.set(appKey, { blocked: nextBlocked, ts: Date.now() });
      if (toggleApp.classList.contains("win-switch")) {
        toggleApp.className = `win-switch ${nextBlocked ? "blocked" : "allowed on"} pending`;
        toggleApp.dataset.nextBlocked = String(!nextBlocked);
      }
      post({
        type: "firewall.toggleApp",
        appKey,
        name: toggleApp.dataset.appName,
        exe: toggleApp.dataset.appExe,
        blocked: nextBlocked
      });
      return;
    }

    const row = e.target.closest("[data-inspect-app]");
    if (row) {
      ui.inspectedAppKey = row.dataset.inspectApp;
      ui.vtResult = null;
      renderInspectorDrawer();
      return;
    }

    const dockBtn = e.target.closest("[data-page]");
    if (dockBtn) {
      ui.page = dockBtn.dataset.page;
      document.querySelectorAll(".dock-btn[data-page]").forEach(b => b.classList.toggle("active", b === dockBtn));
      renderView();
      return;
    }

    const stab = e.target.closest("[data-stab]");
    if (stab) { ui.settingsTab = stab.dataset.stab; renderView(); return; }

    const utab = e.target.closest("[data-utab]");
    if (utab) { ui.usageTab = utab.dataset.utab; renderView(); return; }

    const tfBtn = e.target.closest("[data-tf]");
    if (tfBtn) {
      ui.timeframe = tfBtn.dataset.tf;
      ui.timeframeLockUntil = Date.now() + 1800;
      post({ type: "usage.timeframe", value: ui.timeframe });
      renderView();
      return;
    }

    const filterBtn = e.target.closest("[data-tfilter]");
    if (filterBtn) { ui.tableFilter = filterBtn.dataset.tfilter; renderView(); return; }

    const afBtn = e.target.closest("[data-af]");
    if (afBtn) { ui.alertFilter = afBtn.dataset.af; renderView(); return; }

    const snoozeBtn = e.target.closest("[data-snooze-min]");
    if (snoozeBtn) { post({ type: "alerts.snooze", minutes: Number(snoozeBtn.dataset.snoozeMin) || 0 }); return; }

    const fwMode = e.target.closest("[data-fw-mode]");
    if (fwMode) { post({ type: "firewall.setMode", mode: fwMode.dataset.fwMode }); return; }

    const fwProf = e.target.closest("[data-fw-profile]");
    if (fwProf) { post({ type: "firewall.switchProfile", profile: fwProf.dataset.fwProfile }); return; }

    const delPr = e.target.closest("[data-del-port-rule]");
    if (delPr) { post({ type: "firewall.removePortRule", id: Number(delPr.dataset.delPortRule) }); return; }

    const askBtn = e.target.closest("[data-ask-key]");
    if (askBtn) { post({ type: "firewall.resolveAsk", appKey: askBtn.dataset.askKey, allow: askBtn.dataset.askAllow === "true" }); return; }

    const trustBtn = e.target.closest("[data-trust-mac]");
    if (trustBtn) { post({ type: "things.toggleTrust", mac: trustBtn.dataset.trustMac, trusted: trustBtn.dataset.trustNext === "true" }); return; }

    const saveDev = e.target.closest("[data-save-dev]");
    if (saveDev) {
      const mac = saveDev.dataset.saveDev;
      const safeMac = CSS.escape(mac);
      const customName = document.querySelector(`[data-dev-name="${safeMac}"]`)?.value || "";
      const deviceType = document.querySelector(`[data-dev-type="${safeMac}"]`)?.value || "Host";
      post({ type: "things.updateDevice", mac, customName, deviceType });
      return;
    }

    const clearHist = e.target.closest("[data-clear-history]");
    if (clearHist) { post({ type: "history.clear", scope: clearHist.dataset.clearHistory }); return; }
    if (e.target.closest("#btn-clear-all-history")) {
      if (ui.clearAllArmedUntil > Date.now()) {
        ui.clearAllArmedUntil = 0;
        post({ type: "history.clear", scope: "all" });
        const b = el("btn-clear-all-history");
        if (b) { b.textContent = "Clear All"; b.classList.remove("btn-danger-arm"); }
      } else {
        ui.clearAllArmedUntil = Date.now() + 3500;
        const b = el("btn-clear-all-history");
        if (b) { b.textContent = "Confirm Clear All?"; b.classList.add("btn-danger-arm"); }
        setTimeout(() => {
          if (ui.clearAllArmedUntil && ui.clearAllArmedUntil <= Date.now()) {
            ui.clearAllArmedUntil = 0;
            const btnNow = el("btn-clear-all-history");
            if (btnNow) { btnNow.textContent = "Clear All"; btnNow.classList.remove("btn-danger-arm"); }
          }
        }, 3600);
      }
      return;
    }

    const presetBtn = e.target.closest("[data-preset-pick]");
    if (presetBtn) { post({ type: "theme.preset", value: presetBtn.dataset.presetPick }); return; }

    const themePickBtn = e.target.closest("[data-theme-pick]");
    if (themePickBtn) { post({ type: "theme.set", value: themePickBtn.dataset.themePick }); return; }

    const setToggle = e.target.closest("[data-setting-toggle]");
    if (setToggle && ui.snapshot?.settings) {
      const key = setToggle.dataset.settingToggle;
      post({ type: "settings.save", settings: { ...ui.snapshot.settings, [key]: !ui.snapshot.settings[key] } });
      return;
    }

    const btn = e.target.closest("button");
    const id = btn?.id;
    if (id === "win-min") post({ type: "window.minimize" });
    else if (id === "win-max") post({ type: "window.toggleMaximize" });
    else if (id === "win-close") post({ type: "window.close" });
    else if (id === "btn-elevate" || id === "btn-fw-elevate" || id === "toast-elevate") post({ type: "app.elevate" });
    else if (id === "btn-mini-graph") post({ type: "miniGraph.toggle" });
    else if (id === "btn-pause-graph") post({ type: "graph.togglePause" });
    else if (id === "btn-incognito" || id === "set-incognito-sw" || id === "btn-resume-recording") post({ type: "incognito.toggle" });
    else if (id === "btn-dock-lockdown") {
      const next = ui.snapshot?.firewallMode === "LockdownAll" ? "ClickToBlock" : "LockdownAll";
      post({ type: "firewall.setMode", mode: next });
    }
    else if (id === "btn-theme-toggle") {
      const next = (ui.snapshot?.effectiveTheme === "dark") ? "Light" : "Dark";
      post({ type: "theme.set", value: next });
    }
    else if (id === "btn-alerts-pill") {
      ui.page = "alerts";
      document.querySelectorAll(".dock-btn[data-page]").forEach(b => b.classList.toggle("active", b.dataset.page === "alerts"));
      renderView();
    }
    else if (id === "btn-block-exe") post({ type: "firewall.blockCustomExe" });
    else if (id === "btn-add-port-rule") {
      const nameVal = el("pr-name")?.value || "Custom Rule";
      const ipVal = el("pr-ip")?.value || "Any";
      const portVal = el("pr-port")?.value || "Any";
      const protoVal = el("pr-proto")?.value || "ANY";
      ui.fwDraft = { name: "", ip: "", port: "", proto: protoVal };
      post({
        type: "firewall.addPortRule",
        name: nameVal,
        remoteIp: ipVal,
        remotePort: portVal,
        protocol: protoVal
      });
    }
    else if (id === "btn-export-csv") post({ type: "usage.exportCsv" });
    else if (id === "btn-export-json") post({ type: "usage.exportJson" });
    else if (id === "btn-alerts-read") post({ type: "alerts.markAllRead" });
    else if (id === "btn-alerts-clear") post({ type: "alerts.clear" });
    else if (id === "btn-scan-lan") { ui.scanningLan = true; renderView(); post({ type: "things.scan" }); }
    else if (id === "set-minigraph") post({ type: "miniGraph.toggle" });
    else if (id === "btn-open-exe-loc") post({ type: "app.openLocation", path: btn.dataset.exe });
    else if (id === "btn-vt-scan") { ui.vtScanning = true; renderInspectorDrawer(); post({ type: "app.scanVirusTotal", sha256: btn.dataset.sha }); }
    else if (id === "btn-save-vt" && ui.snapshot?.settings) {
      const vtVal = el("set-vt-key")?.value || "";
      post({ type: "settings.setVirusTotalKey", key: vtVal });
      if (el("set-vt-key")) el("set-vt-key").value = "";
    }
    else if (id === "btn-export-backup") post({ type: "settings.exportBackup" });
    else if (id === "btn-import-backup") post({ type: "settings.importBackup" });
    else if (id === "btn-toggle-plan-limit" && ui.snapshot?.settings) {
      const s = ui.snapshot.settings;
      const nextOn = !s.enableDataPlanLimit;
      post({
        type: "settings.save",
        settings: {
          ...s,
          enableDataPlanLimit: nextOn,
          monthlyDataPlanGb: nextOn && !(s.monthlyDataPlanGb > 0) ? 250 : s.monthlyDataPlanGb
        }
      });
    }
    else if (id === "btn-toggle-speed-limit" && ui.snapshot?.settings) {
      const s = ui.snapshot.settings;
      const nextOn = !s.enableSpeedAlertLimit;
      post({
        type: "settings.save",
        settings: {
          ...s,
          enableSpeedAlertLimit: nextOn,
          downloadSpeedAlertMbps: nextOn && !(s.downloadSpeedAlertMbps > 0) ? 100 : s.downloadSpeedAlertMbps
        }
      });
    }
    else if (id === "btn-svc-install") post({ type: "service.install" });
    else if (id === "btn-svc-uninstall") post({ type: "service.uninstall" });
    else if (id === "btn-open-data-folder") post({ type: "app.openDataFolder" });
    else if (id === "btn-lock-ui") post({ type: "ui.lock" });
    else if (id === "btn-unlock-submit") post({ type: "ui.unlock", pin: el("lock-pin-input")?.value || "" });
    else if (id === "btn-set-lock-pin") {
      const currentPin = el("set-current-lock-pin")?.value || "";
      const pin = el("set-lock-pin")?.value || "";
      if (ui.snapshot?.hasUiLock && !currentPin) {
        el("set-current-lock-pin")?.focus();
        showToast("Enter your current PIN first.", false);
        return;
      }
      post({ type: "ui.setLockPin", currentPin, pin });
      if (el("set-current-lock-pin")) el("set-current-lock-pin").value = "";
      if (el("set-lock-pin")) el("set-lock-pin").value = "";
    }
    else if (id === "btn-clear-lock-pin") {
      const currentPin = el("set-current-lock-pin")?.value || "";
      if (ui.snapshot?.hasUiLock && !currentPin) {
        el("set-current-lock-pin")?.focus();
        showToast("Enter your current PIN first.", false);
        return;
      }
      post({ type: "ui.clearLockPin", currentPin });
      if (el("set-current-lock-pin")) el("set-current-lock-pin").value = "";
    }
    else if (id === "btn-exit-app") post({ type: "app.exit" });
  });

  document.addEventListener("change", (e) => {
    if (e.target.id === "pr-proto") {
      ui.fwDraft.proto = e.target.value;
      return;
    }
    if (!ui.snapshot?.settings) return;
    const s = ui.snapshot.settings;
    if (e.target.id === "set-theme") post({ type: "theme.set", value: e.target.value });
    else if (e.target.id === "set-backdrop") post({ type: "backdrop.set", value: e.target.value });
    else if (e.target.id === "set-speed-unit") post({ type: "settings.save", settings: { ...s, speedUnit: e.target.value } });
    else if (e.target.id === "set-refresh") post({ type: "settings.save", settings: { ...s, refreshIntervalSeconds: Number(e.target.value) || 1 } });
    else if (e.target.id === "set-fw-prof") post({ type: "firewall.switchProfile", profile: e.target.value });
    else if (e.target.id === "set-plan-gb") post({ type: "settings.save", settings: { ...s, enableDataPlanLimit: true, monthlyDataPlanGb: Math.max(1, Number(e.target.value) || 250) } });
    else if (e.target.id === "set-plan-pct") post({ type: "settings.save", settings: { ...s, dataPlanAlertThresholdPercent: Math.min(100, Math.max(10, Number(e.target.value) || 80)) } });
    else if (e.target.id === "set-dl-limit") post({ type: "settings.save", settings: { ...s, enableSpeedAlertLimit: true, downloadSpeedAlertMbps: Math.max(0, Number(e.target.value) || 0) } });
    else if (e.target.id === "set-ul-limit") post({ type: "settings.save", settings: { ...s, enableSpeedAlertLimit: true, uploadSpeedAlertMbps: Math.max(0, Number(e.target.value) || 0) } });
    else if (e.target.id === "set-bill-day") post({ type: "settings.save", settings: { ...s, billingCycleDay: Math.min(28, Math.max(1, Number(e.target.value) || 1)) } });
    else if (e.target.id === "set-lan-auto") post({ type: "settings.save", settings: { ...s, lanAutoScanMinutes: Number(e.target.value) || 0 } });
    else if (e.target.id === "set-retention") post({ type: "settings.save", settings: { ...s, historyRetentionDays: Number(e.target.value) || 0 } });
  });

  let frostSaveTimer = null;
  document.addEventListener("input", (e) => {
    if (e.target.id === "pr-name") {
      ui.fwDraft.name = e.target.value;
    } else if (e.target.id === "pr-ip") {
      ui.fwDraft.ip = e.target.value;
    } else if (e.target.id === "pr-port") {
      ui.fwDraft.port = e.target.value;
    } else if (e.target.id === "global-search") {
      ui.search = e.target.value;
      renderView();
    } else if (e.target.id === "set-frost" && ui.snapshot?.settings) {
      const val = Number(e.target.value);
      const lbl = document.getElementById("frost-val");
      if (lbl) lbl.textContent = `${val}%`;
      const next = { ...ui.snapshot.settings, frostOpacityPercent: val };
      ui.snapshot.settings = next;
      applyThemeAndFrost(ui.snapshot);
      clearTimeout(frostSaveTimer);
      frostSaveTimer = setTimeout(() => post({ type: "settings.save", settings: next }), 250);
    }
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && document.activeElement?.id === "lock-pin-input") {
      e.preventDefault();
      post({ type: "ui.unlock", pin: el("lock-pin-input")?.value || "" });
      return;
    }
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      el("global-search")?.focus();
    } else if ((e.ctrlKey || e.metaKey) && ["1", "2", "3", "4", "5", "6", "7"].includes(e.key)) {
      e.preventDefault();
      const pages = ["dashboard", "firewall", "usage", "alerts", "things", "settings", "about"];
      const target = pages[Number(e.key) - 1];
      if (target) {
        ui.page = target;
        document.querySelectorAll(".dock-btn[data-page]").forEach(b => b.classList.toggle("active", b.dataset.page === target));
        renderView();
      }
    } else if (e.key === "Escape" && ui.inspectedAppKey) {
      ui.inspectedAppKey = null;
      renderInspectorDrawer();
    }
  });

  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && ui.snapshot) renderView();
  });

  window.addEventListener("resize", () => {
    if (ui.page === "dashboard" && ui.snapshot) scheduleChartRedraw();
  });
})();
