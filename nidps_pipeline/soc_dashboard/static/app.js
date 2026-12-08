(() => {
  let activeRole = "tier1";
  let csrfToken = "";
  let authRequired = false;
  let sessionUser = null;
  let activeTab = "overview";
  let selectedDecisionId = null;
  let threatsOnly = true;
  let livePaused = false;
  let adminActionsEnabled = false;
  let responseActionsEnabled = false;
  let feedbackEnabled = false;
  let refreshTimer = null;
  let logsPage = 0;
  let logsTotal = 0;
  let logsAllTotal = null;
  let logsInitialized = false;
  let logsSearchTimer = null;
  let lastAnalytics = null;
  let lastKpis = null;

  const $ = (id) => document.getElementById(id);

  const ROLE_BANNERS = {
    tier1: "<strong>Tier-1 Triage View</strong> — Prioritized alert queue, top-3 plain-language TreeSHAP evidence drivers, and escalation guidance.",
    tier2: "<strong>Tier-2 Incident Responder View</strong> — MITRE ATT&amp;CK mapping, Suricata-vs-ML evidence, counterfactuals, and IPS rule enforcement.",
    tier3: "<strong>Tier-3 Threat Hunter &amp; ML Engineer View</strong> — Full feature-level TreeSHAP telemetry, raw flow forensics, latency profiling, and sensor governance.",
  };

  const ROLE_WORKFLOWS = {
    tier1: [
      { title: "1. Triage Critical & High Queue", body: "Filter Alert Queue by CRITICAL/HIGH and inspect plain-language TreeSHAP drivers." },
      { title: "2. Validate Behavioral Anomalies", body: "Review ML-only and Behavioral Anomaly candidates for false positives before escalation." },
      { title: "3. Escalate or Label Feedback", body: "Mark confirmed attacks or false positives to improve future model calibration." },
    ],
    tier2: [
      { title: "1. Correlate MITRE ATT&CK Tactics", body: "Inspect technique IDs and counterfactual thresholds in the Role-Aware XAI Inspector." },
      { title: "2. Enforce Dynamic IPS Rules", body: "Approve TTL-bounded Suricata drop rules (SID 9001000+) with allowlist guardrails." },
      { title: "3. Trace Lateral Topology", body: "Use Threat Map & Topology to identify targeted internal servers and ports." },
    ],
    tier3: [
      { title: "1. Audit Model & Fusion Latency", body: "Verify Layer 3 ML inference and Layer 4 fusion stay within real-time SLA budgets." },
      { title: "2. Forensics & Raw Flow Inspection", body: "Inspect raw flow vectors, probability distributions, and conflict resolution notes." },
      { title: "3. Govern Sensor & Retraining", body: "Manage Suricata Npcap capture, revoke expired rules, and export verified JSON." },
    ],
  };

  const VERDICT_COLORS = {
    BENIGN: "#10b981",
    ZERO_DAY_SUSPECT: "#eab308",
    ML_EVASION_ATTACK: "#f97316",
    DUAL_CONFIRMED_ATTACK: "#ef4444",
    CONFIRMED_BLOCKED_ATTACK: "#dc2626",
    SIGNATURE_WITH_ANOMALY: "#a855f7",
    PAYLOAD_SIGNATURE_ALERT: "#38bdf8",
    SIGNATURE_BLOCKED_ONLY: "#f43f5e",
    ML_ENFORCED_BLOCK: "#fb7185",
  };

  const SEV_COLORS = {
    CRITICAL: "#ef4444",
    HIGH: "#f97316",
    MEDIUM: "#eab308",
    INFO: "#10b981",
  };

  const MITRE_CATALOG = [
    { tactic: "Reconnaissance", techs: [["T1595", "Active Scanning"], ["T1046", "Network Service Discovery"]] },
    { tactic: "Initial Access", techs: [["T1190", "Exploit Public-Facing App"], ["T1133", "External Remote Services"]] },
    { tactic: "Credential Access", techs: [["T1110", "Brute Force"], ["T1110.001", "Password Guessing"]] },
    { tactic: "Execution", techs: [["T1059", "Command & Scripting"], ["T1203", "Client Execution"]] },
    { tactic: "Discovery", techs: [["T1018", "Remote System Discovery"], ["T1049", "Network Connections"]] },
    { tactic: "Command and Control", techs: [["T1071", "Application Layer Protocol"], ["T1095", "Non-App Layer Protocol"]] },
    { tactic: "Exfiltration", techs: [["T1041", "Exfiltration Over C2"], ["T1048", "Exfiltration Over Alt Protocol"]] },
    { tactic: "Impact", techs: [["T1498", "Network Denial of Service"], ["T1499", "Endpoint Denial of Service"]] },
  ];

  function displayVerdict(verdict) {
    return verdict || "UNKNOWN";
  }

  function showToast(msg) {
    const t = $("toast");
    t.textContent = msg;
    t.classList.remove("hidden");
    setTimeout(() => t.classList.add("hidden"), 3200);
  }

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function fmtTime(epochSec, isoStr) {
    if (epochSec) {
      const d = new Date(epochSec * 1000);
      if (!Number.isNaN(d.getTime())) return d.toLocaleTimeString([], { hour12: false });
    }
    if (isoStr && String(isoStr).length >= 19) return String(isoStr).slice(11, 19);
    return "—";
  }

  function fmtLogTime(epochSec) {
    const date = new Date(Number(epochSec) * 1000);
    return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
  }

  async function api(url, opts = {}) {
    const method = String(opts.method || "GET").toUpperCase();
    const headers = new Headers(opts.headers || {});
    if (!headers.has("Content-Type")) headers.set("Content-Type", "application/json");
    if (csrfToken && ["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
      headers.set("X-CSRF-Token", csrfToken);
    }
    const res = await fetch(url, { ...opts, headers });
    if (res.status === 401) {
      window.location.assign("/auth/login");
      throw new Error("Authentication required.");
    }
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Request failed");
    return data;
  }

  function applyRoleContext() {
    const badge = $("activeRoleBadge");
    badge.textContent = activeRole.toUpperCase().replace("TIER", "TIER-");
    badge.className = `active-role-badge role-${activeRole}`;
    $("userIdentityRole").textContent = activeRole.toUpperCase();
    $("roleBanner").innerHTML = ROLE_BANNERS[activeRole] || ROLE_BANNERS.tier1;

    const wf = ROLE_WORKFLOWS[activeRole] || ROLE_WORKFLOWS.tier1;
    $("roleWorkflowBody").innerHTML = wf
      .map((item) => `<div class="workflow-item"><strong>${esc(item.title)}</strong><span class="muted">${esc(item.body)}</span></div>`)
      .join("");

    document.querySelectorAll(".role-btn").forEach((b) => {
      b.classList.toggle("active", b.getAttribute("data-role") === activeRole);
    });
  }

  function configureSession(data) {
    authRequired = Boolean(data.auth_required);
    csrfToken = typeof data.csrf_token === "string" ? data.csrf_token : "";
    sessionUser = data.authenticated && data.user ? data.user : null;
    if (!authRequired || !sessionUser) {
      applyRoleContext();
      return;
    }

    activeRole = sessionUser.role;
    $("roleSwitcher").classList.add("hidden");
    $("btnLogout").classList.remove("hidden");
    $("userIdentityName").textContent = sessionUser.name || "Authenticated analyst";
    $("securityNoticeTitle").textContent = "Authenticated Private Deployment";
    $("securityNoticeText").textContent =
      "Identity and permissions are enforced server-side via Microsoft Entra OIDC application roles.";
    $("deploymentLabel").textContent = "ENTRA OIDC";
    responseActionsEnabled = ["tier2", "tier3"].includes(activeRole);
    feedbackEnabled = true;
    adminActionsEnabled = activeRole === "tier3";
    applyRoleContext();
  }

  function setupCanvas(canvas, cssH) {
    if (!canvas) return null;
    const dpr = window.devicePixelRatio || 1;
    const cssW = canvas.clientWidth || canvas.parentElement?.clientWidth || 460;
    const h = cssH || canvas.clientHeight || 160;
    canvas.width = Math.floor(cssW * dpr);
    canvas.height = Math.floor(h * dpr);
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, cssW, h);
    return { ctx, w: cssW, h };
  }

  // ---- HiDPI Canvas Charts ----
  function drawTimelineChart(timeline, canvasId = "chartTimeline", heightPx = 190) {
    const setup = setupCanvas($(canvasId), heightPx);
    if (!setup) return;
    const { ctx, w, h } = setup;

    if (!timeline || !timeline.length) {
      ctx.fillStyle = "#64748b";
      ctx.font = "12px sans-serif";
      ctx.fillText("Waiting for live network flows from Suricata...", 16, h / 2);
      return;
    }

    const maxVal = Math.max(1, ...timeline.map((b) => b.alerts + b.benign));
    const padL = 40, padB = 24, padT = 14, padR = 14;
    const plotW = w - padL - padR;
    const plotH = h - padT - padB;
    const step = plotW / timeline.length;
    const barW = Math.max(10, Math.min(34, step * 0.56));

    ctx.strokeStyle = "rgba(148, 163, 184, 0.12)";
    ctx.lineWidth = 1;
    [0, 0.5, 1].forEach((frac) => {
      const gy = padT + plotH * (1 - frac);
      ctx.beginPath();
      ctx.moveTo(padL, gy);
      ctx.lineTo(w - padR, gy);
      ctx.stroke();

      ctx.fillStyle = "#64748b";
      ctx.font = "10px monospace";
      ctx.textAlign = "right";
      ctx.fillText(String(Math.round(maxVal * frac)), padL - 6, gy + 3);
    });

    const trendPts = [];
    ctx.textAlign = "center";
    timeline.forEach((b, i) => {
      const x = padL + i * step + (step - barW) / 2;
      const benignH = (b.benign / maxVal) * plotH;
      const alertH = (b.alerts / maxVal) * plotH;

      ctx.fillStyle = "rgba(16, 185, 129, 0.78)";
      ctx.fillRect(x, padT + plotH - benignH, barW, benignH);

      ctx.fillStyle = "rgba(239, 68, 68, 0.9)";
      ctx.fillRect(x, padT + plotH - benignH - alertH, barW, alertH);

      trendPts.push({ x: x + barW / 2, y: padT + plotH - alertH });

      if (i % Math.max(1, Math.floor(timeline.length / 6)) === 0) {
        ctx.fillStyle = "#94a3b8";
        ctx.font = "10px monospace";
        ctx.fillText(b.label, x + barW / 2, h - 6);
      }
    });

    // Overlay threat trend line
    if (trendPts.length > 1) {
      ctx.beginPath();
      ctx.strokeStyle = "#38bdf8";
      ctx.lineWidth = 2;
      trendPts.forEach((pt, idx) => (idx === 0 ? ctx.moveTo(pt.x, pt.y) : ctx.lineTo(pt.x, pt.y)));
      ctx.stroke();
    }
  }

  function drawPostureGauge(score, kpis) {
    const canvas = $("chartPosture");
    if (!canvas) return;
    const dpr = window.devicePixelRatio || 1;
    const w = 220, h = 135;
    canvas.width = w * dpr;
    canvas.height = h * dpr;
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);

    const val = Math.max(0, Math.min(100, Number(score ?? 100)));
    const cx = w / 2, cy = 110, r = 78;

    ctx.lineCap = "round";
    ctx.beginPath();
    ctx.arc(cx, cy, r, Math.PI, 0);
    ctx.strokeStyle = "#18253d";
    ctx.lineWidth = 15;
    ctx.stroke();

    const color = val >= 85 ? "#10b981" : val >= 65 ? "#38bdf8" : val >= 45 ? "#f59e0b" : "#ef4444";
    const grade = val >= 85 ? "OPTIMAL" : val >= 65 ? "GUARDED" : val >= 45 ? "ELEVATED" : "CRITICAL";

    ctx.beginPath();
    ctx.arc(cx, cy, r, Math.PI, Math.PI + (val / 100) * Math.PI);
    ctx.strokeStyle = color;
    ctx.lineWidth = 15;
    ctx.stroke();

    ctx.fillStyle = "#f8fafc";
    ctx.font = "bold 28px monospace";
    ctx.textAlign = "center";
    ctx.fillText(String(val), cx, cy - 16);

    ctx.fillStyle = color;
    ctx.font = "bold 11px sans-serif";
    ctx.fillText(grade, cx, cy + 6);

    const activeRules = kpis?.active_ips_rules ?? 0;
    const critHigh = kpis?.high_critical_last_24h ?? 0;
    $("postureSummary").textContent = `${critHigh} Crit/High alerts · ${activeRules} active IPS blocks`;
  }

  function drawSeverityDonut(sevMap) {
    const canvas = $("chartSeverity");
    const legend = $("severityLegend");
    if (!canvas || !legend) return;
    const dpr = window.devicePixelRatio || 1;
    const cssSize = 156;
    canvas.width = Math.floor(cssSize * dpr);
    canvas.height = Math.floor(cssSize * dpr);

    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, cssSize, cssSize);

    const items = [
      { key: "CRITICAL", color: "#ef4444", val: sevMap.CRITICAL || 0 },
      { key: "HIGH", color: "#f97316", val: sevMap.HIGH || 0 },
      { key: "MEDIUM", color: "#eab308", val: sevMap.MEDIUM || 0 },
      { key: "INFO", color: "#10b981", val: sevMap.INFO || 0 },
    ];
    const total = items.reduce((a, b) => a + b.val, 0);
    const cx = cssSize / 2, cy = cssSize / 2, r = 56;

    if (!total) {
      ctx.beginPath();
      ctx.arc(cx, cy, r, 0, Math.PI * 2);
      ctx.strokeStyle = "#1e293b";
      ctx.lineWidth = 16;
      ctx.stroke();
    } else {
      let start = -Math.PI / 2;
      items.forEach((it) => {
        if (!it.val) return;
        const angle = (it.val / total) * Math.PI * 2;
        ctx.beginPath();
        ctx.arc(cx, cy, r, start, start + angle);
        ctx.strokeStyle = it.color;
        ctx.lineWidth = 16;
        ctx.stroke();
        start += angle;
      });
    }

    ctx.fillStyle = "#f1f5f9";
    ctx.font = "bold 18px monospace";
    ctx.textAlign = "center";
    ctx.fillText(String(total), cx, cy + 6);

    legend.innerHTML = items
      .map(
        (it) =>
          `<div class="legend-item"><span class="legend-dot" style="background:${it.color}"></span><span>${it.key}: <strong class="mono">${it.val}</strong></span></div>`
      )
      .join("");
  }

  function drawProtocolChart(protocols) {
    const setup = setupCanvas($("chartProtocol"), 165);
    if (!setup) return;
    const { ctx, w, h } = setup;
    const legend = $("protocolLegend");

    if (!protocols || !protocols.length) {
      ctx.fillStyle = "#64748b";
      ctx.font = "12px sans-serif";
      ctx.fillText("No protocol telemetry yet.", 14, h / 2);
      if (legend) legend.innerHTML = "";
      return;
    }

    const items = protocols.slice(0, 6);
    const maxV = Math.max(1, ...items.map((p) => p.count));
    const padL = 54, padR = 20, padT = 14, padB = 22;
    const plotW = w - padL - padR;
    const rowH = Math.min(28, (h - padT - padB) / items.length);

    items.forEach((p, idx) => {
      const y = padT + idx * rowH + 4;
      const barH = Math.max(10, rowH - 10);
      const totalW = (p.count / maxV) * plotW;
      const threatW = (p.threats / maxV) * plotW;

      ctx.fillStyle = "#94a3b8";
      ctx.font = "bold 11px monospace";
      ctx.textAlign = "right";
      ctx.fillText(p.proto, padL - 8, y + barH - 1);

      ctx.fillStyle = "#18253d";
      ctx.fillRect(padL, y, plotW, barH);

      ctx.fillStyle = "#38bdf8";
      ctx.fillRect(padL, y, totalW, barH);

      if (threatW > 0) {
        ctx.fillStyle = "#ef4444";
        ctx.fillRect(padL, y, threatW, barH);
      }

      ctx.fillStyle = "#cbd5e1";
      ctx.font = "10.5px monospace";
      ctx.textAlign = "left";
      ctx.fillText(`${p.count} (${p.threats} threats)`, padL + Math.min(plotW - 70, totalW + 6), y + barH - 1);
    });

    if (legend) {
      legend.innerHTML = `
        <div class="legend-item"><span class="legend-dot" style="background:#38bdf8"></span><span>Total Flows</span></div>
        <div class="legend-item"><span class="legend-dot" style="background:#ef4444"></span><span>Threat Flows</span></div>
      `;
    }
  }

  function drawRiskHistogram(buckets) {
    const setup = setupCanvas($("chartRiskHist"), 170);
    if (!setup) return;
    const { ctx, w, h } = setup;

    if (!buckets || !buckets.length) {
      ctx.fillStyle = "#64748b";
      ctx.font = "12px sans-serif";
      ctx.fillText("No risk scores recorded yet.", 14, h / 2);
      return;
    }

    const colors = ["#10b981", "#38bdf8", "#eab308", "#f97316", "#ef4444"];
    const maxV = Math.max(1, ...buckets.map((b) => b.count));
    const padL = 34, padR = 14, padT = 16, padB = 24;
    const plotW = w - padL - padR;
    const plotH = h - padT - padB;
    const step = plotW / buckets.length;
    const barW = Math.max(18, step * 0.56);

    buckets.forEach((b, i) => {
      const x = padL + i * step + (step - barW) / 2;
      const bh = (b.count / maxV) * plotH;
      const y = padT + plotH - bh;

      ctx.fillStyle = colors[i % colors.length];
      ctx.fillRect(x, y, barW, bh);

      ctx.fillStyle = "#e2e8f0";
      ctx.font = "bold 11px monospace";
      ctx.textAlign = "center";
      ctx.fillText(String(b.count), x + barW / 2, Math.max(12, y - 4));

      ctx.fillStyle = "#94a3b8";
      ctx.font = "10.5px monospace";
      ctx.fillText(b.bucket, x + barW / 2, h - 6);
    });
  }

  function drawTopologyGraph(edges) {
    const setup = setupCanvas($("topologyCanvas"), 310);
    if (!setup) return;
    const { ctx, w, h } = setup;
    $("topologyStats").textContent = `${(edges || []).length} active edges`;

    if (!edges || !edges.length) {
      ctx.fillStyle = "#64748b";
      ctx.font = "12px sans-serif";
      ctx.fillText("Waiting for live network edges...", 18, h / 2);
      return;
    }

    const isPrivateIp = (ip) =>
      /^(10\.|192\.168\.|127\.|172\.(1[6-9]|2\d|3[0-1])\.)/.test(String(ip || ""));

    const nodeMap = new Map();
    edges.slice(0, 18).forEach((e) => {
      [e.src_ip, e.dst_ip].forEach((ip) => {
        if (!ip) return;
        if (!nodeMap.has(ip)) {
          nodeMap.set(ip, { ip, priv: isPrivateIp(ip), threats: 0, hits: 0 });
        }
        const n = nodeMap.get(ip);
        n.hits += e.hits || 1;
        n.threats += e.threats || 0;
      });
    });

    const internals = [];
    const externals = [];
    nodeMap.forEach((n) => (n.priv ? internals : externals).push(n));

    const cx = w / 2, cy = h / 2;
    const innerR = Math.min(w, h) * 0.18;
    const outerR = Math.min(w, h) * 0.40;

    internals.forEach((n, idx) => {
      if (internals.length === 1) {
        n.x = cx;
        n.y = cy;
      } else {
        const ang = (idx / internals.length) * Math.PI * 2 - Math.PI / 2;
        n.x = cx + Math.cos(ang) * innerR;
        n.y = cy + Math.sin(ang) * innerR;
      }
    });

    externals.forEach((n, idx) => {
      const ang = (idx / Math.max(1, externals.length)) * Math.PI * 2 - Math.PI / 4;
      n.x = cx + Math.cos(ang) * outerR;
      n.y = cy + Math.sin(ang) * outerR;
    });

    // Draw edges
    edges.slice(0, 18).forEach((e) => {
      const s = nodeMap.get(e.src_ip);
      const d = nodeMap.get(e.dst_ip);
      if (!s || !d) return;
      const col = e.threats > 0 ? (SEV_COLORS[e.max_severity] || "#f97316") : "rgba(56, 189, 248, 0.35)";
      ctx.beginPath();
      ctx.strokeStyle = col;
      ctx.lineWidth = e.threats > 0 ? 2 : 1;
      ctx.moveTo(s.x, s.y);
      ctx.lineTo(d.x, d.y);
      ctx.stroke();
    });

    // Draw nodes
    nodeMap.forEach((n) => {
      const col = n.threats > 0 ? "#ef4444" : n.priv ? "#10b981" : "#38bdf8";
      ctx.beginPath();
      ctx.arc(n.x, n.y, n.priv ? 8 : 6, 0, Math.PI * 2);
      ctx.fillStyle = col;
      ctx.fill();
      ctx.strokeStyle = "#050912";
      ctx.lineWidth = 2;
      ctx.stroke();

      ctx.fillStyle = "#cbd5e1";
      ctx.font = "10px monospace";
      ctx.textAlign = "center";
      ctx.fillText(n.ip, n.x, n.y - 10);
    });
  }

  // ---- Offline SVG Cyber Threat Map ----
  function projectGeo(lat, lon) {
    const x = ((Number(lon) + 180) / 360) * 800;
    const y = ((90 - Number(lat)) / 180) * 340;
    return [Math.max(20, Math.min(780, x)), Math.max(20, Math.min(320, y))];
  }

  function renderThreatMap(containerId, origins, compact = false) {
    const el = $(containerId);
    if (!el) return;
    const socHub = projectGeo(24.86, 67.00);
    const items = origins || [];

    const continentPaths = `
      <path d="M55,55 L185,48 L220,92 L175,142 L135,165 L95,145 L62,102 Z" fill="#131f35" stroke="#243758" stroke-width="1"/>
      <path d="M168,175 L228,178 L252,226 L220,295 L188,302 L172,240 Z" fill="#131f35" stroke="#243758" stroke-width="1"/>
      <path d="M358,58 L442,46 L468,85 L435,112 L372,110 L355,85 Z" fill="#131f35" stroke="#243758" stroke-width="1"/>
      <path d="M362,126 L448,125 L485,180 L452,265 L408,272 L372,195 Z" fill="#131f35" stroke="#243758" stroke-width="1"/>
      <path d="M465,52 L658,48 L705,110 L650,175 L555,185 L485,148 L465,105 Z" fill="#131f35" stroke="#243758" stroke-width="1"/>
      <path d="M630,222 L712,220 L732,272 L655,282 Z" fill="#131f35" stroke="#243758" stroke-width="1"/>
    `;

    const arcs = items.slice(0, 10).map((o) => {
      const [ox, oy] = projectGeo(o.lat, o.lon);
      const col = SEV_COLORS[o.severity] || "#f97316";
      const mx = (ox + socHub[0]) / 2;
      const my = Math.min(oy, socHub[1]) - 36;
      const arc = o.is_private
        ? ""
        : `<path class="map-arc" d="M${ox.toFixed(1)},${oy.toFixed(1)} Q${mx.toFixed(1)},${Math.max(12, my).toFixed(1)} ${socHub[0].toFixed(1)},${socHub[1].toFixed(1)}" stroke="${col}" stroke-width="1.6" opacity="0.82"/>`;
      return `
        ${arc}
        <g>
          <title>${esc(o.src_ip)} · ${esc(o.region)} · ${o.hits} hits (${esc(o.severity)})</title>
          <circle class="map-pulse" cx="${ox.toFixed(1)}" cy="${oy.toFixed(1)}" r="5" fill="none" stroke="${col}" stroke-width="1.5"/>
          <circle cx="${ox.toFixed(1)}" cy="${oy.toFixed(1)}" r="4" fill="${col}"/>
          ${!compact ? `<text x="${ox.toFixed(1)}" y="${(oy - 8).toFixed(1)}" fill="#cbd5e1" font-size="9" font-family="monospace" text-anchor="middle">${esc(o.src_ip)}</text>` : ""}
        </g>
      `;
    }).join("");

    el.innerHTML = `
      <svg viewBox="0 0 800 340" preserveAspectRatio="xMidYMid meet" role="img" aria-label="Cyber Threat Map">
        <defs>
          <pattern id="grid-${containerId}" width="40" height="40" patternUnits="userSpaceOnUse">
            <path d="M 40 0 L 0 0 0 40" fill="none" stroke="rgba(56,189,248,0.06)" stroke-width="1"/>
          </pattern>
        </defs>
        <rect width="800" height="340" fill="url(#grid-${containerId})"/>
        ${continentPaths}
        ${arcs}
        <g>
          <title>Protected SOC Perimeter (HOME_NET)</title>
          <circle class="map-pulse" cx="${socHub[0].toFixed(1)}" cy="${socHub[1].toFixed(1)}" r="10" fill="none" stroke="#10b981" stroke-width="2"/>
          <circle cx="${socHub[0].toFixed(1)}" cy="${socHub[1].toFixed(1)}" r="5.5" fill="#10b981" stroke="#fff" stroke-width="1.5"/>
          <text x="${socHub[0].toFixed(1)}" y="${(socHub[1] + 18).toFixed(1)}" fill="#6ee7b7" font-size="10" font-weight="bold" font-family="sans-serif" text-anchor="middle">SOC PERIMETER</text>
        </g>
      </svg>
    `;
  }

  function renderMitreMatrix(mitreList) {
    const grid = $("mitreMatrixGrid");
    if (!grid) return;
    const hitMap = new Map();
    (mitreList || []).forEach((m) => hitMap.set(m.technique_id, m));

    grid.innerHTML = MITRE_CATALOG.map((col) => {
      const cards = col.techs.map(([tid, name]) => {
        const hit = hitMap.get(tid);
        const cls = hit ? `hit-${hit.max_severity}` : "unseen";
        return `
          <div class="mitre-tech-card ${cls}">
            <div class="mono" style="font-weight:700;">${esc(tid)} ${hit ? `<span class="xai-pill">${hit.count}</span>` : ""}</div>
            <div class="muted">${esc(name)}</div>
          </div>
        `;
      }).join("");
      return `
        <div class="mitre-tactic-col">
          <div class="mitre-tactic-head">${esc(col.tactic)}</div>
          ${cards}
        </div>
      `;
    }).join("");
  }

  function renderSemanticBars(containerId, rows, labelKey, colorFn) {
    const el = $(containerId);
    if (!el) return;
    if (!rows || !rows.length) {
      el.innerHTML = `<p class="muted">No data recorded yet.</p>`;
      return;
    }
    const maxV = Math.max(1, ...rows.map((r) => r.count));
    el.innerHTML = rows.slice(0, 7)
      .map((r) => {
        const lbl = String(r[labelKey]);
        const pct = Math.max(2, (r.count / maxV) * 100);
        const col = colorFn(lbl);
        return `
          <div class="hbar-row">
            <div class="hbar-head">
              <span class="mono">${esc(lbl)}</span>
              <strong class="mono">${r.count}</strong>
            </div>
            <div class="hbar-track">
              <div class="hbar-fill" style="width:${pct.toFixed(1)}%;background:${col}"></div>
            </div>
          </div>`;
      })
      .join("");
  }

  function openAlertInQueue(decisionId) {
    selectedDecisionId = decisionId;
    document.querySelector('.tab-btn[data-tab="alerts"]')?.click();
    loadAlertDetail(decisionId);
  }

  function filterAlertsByIp(ip) {
    $("searchInput").value = ip;
    document.querySelector('.tab-btn[data-tab="alerts"]')?.click();
  }

  function getWindowQuery() {
    const val = $("globalTimeRange")?.value;
    return val ? `window=${encodeURIComponent(val)}` : "";
  }

  function pivotToSpl(query) {
    $("splInput").value = query;
    document.querySelector('.tab-btn[data-tab="spl"]')?.click();
  }

  function setSplMode(mode) {
    const isStats = mode === "stats";
    $("splTabEvents").classList.toggle("active", !isStats);
    $("splTabStats").classList.toggle("active", isStats);
    $("splEventsWrap").classList.toggle("hidden", isStats);
    $("splStatsWrap").classList.toggle("hidden", !isStats);
  }

  async function runSplSearch(queryOverride = null) {
    if (queryOverride !== null) $("splInput").value = queryOverride;
    const q = $("splInput").value.trim();
    const params = new URLSearchParams({ q, limit: "150" });
    const winVal = $("globalTimeRange")?.value;
    if (winVal) params.set("window", winVal);

    const res = await api(`/api/spl/search?${params.toString()}`);
    $("splExecMeta").textContent = `${new Intl.NumberFormat().format(res.total_matched)} matching events in ${res.elapsed_ms} ms`;
    $("splEventsCount").textContent = String((res.events || []).length);
    $("splStatsCount").textContent = String((res.stats_rows || []).length);

    drawTimelineChart(res.timeline, "chartSplTimeline", 125);

    // Interesting Fields Sidebar
    const fieldsEl = $("splFieldsList");
    fieldsEl.innerHTML = (res.fields || []).map((f) => {
      const vals = (f.top_values || []).map((v) => `
        <button class="spl-field-val" data-spl-field="${esc(f.field)}" data-spl-val="${esc(v.value)}" type="button">
          <div class="spl-field-val-top">
            <span class="mono">${esc(v.value)}</span>
            <span class="muted mono">${v.count} (${v.percent}%)</span>
          </div>
          <div class="spl-val-bar" style="width:${Math.max(4, v.percent)}%"></div>
        </button>
      `).join("");
      return `
        <div class="spl-field-group">
          <div class="spl-field-head">
            <span class="mono">${esc(f.field)}</span>
            <span class="muted mono">${f.distinct}</span>
          </div>
          ${vals}
        </div>
      `;
    }).join("");

    fieldsEl.querySelectorAll("button[data-spl-field]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const fk = btn.getAttribute("data-spl-field");
        const fv = btn.getAttribute("data-spl-val");
        const cur = $("splInput").value.trim();
        const pipeIdx = cur.indexOf("|");
        const base = pipeIdx >= 0 ? cur.slice(0, pipeIdx).trim() : cur;
        const pipe = pipeIdx >= 0 ? " " + cur.slice(pipeIdx).trim() : "";
        const nextBase = base ? `${base} ${fk}=${fv}` : `${fk}=${fv}`;
        runSplSearch(`${nextBase}${pipe}`);
      });
    });

    // Events Table
    const evBody = $("splEventsBody");
    evBody.innerHTML = (res.events || []).length
      ? res.events.map((ev) => `
          <tr>
            <td class="mono muted">${fmtTime(ev.created_at, ev.timestamp)}</td>
            <td><span class="sev-badge sev-${esc(ev.severity)}">${esc(ev.severity)}</span></td>
            <td><strong>${esc(displayVerdict(ev.final_verdict))}</strong><br><span class="muted">${esc(ev.canonical_attack_class)}</span></td>
            <td class="mono">${esc(ev.src_ip)} → ${esc(ev.dst_ip)}:${esc(ev.dst_port)} <span class="muted">(${esc(ev.proto)})</span></td>
            <td class="mono"><strong>${Math.round(ev.risk_score || 0)}</strong></td>
            <td><button class="btn btn-ghost btn-xs" data-spl-inspect="${esc(ev.decision_id)}" type="button">Inspect XAI →</button></td>
          </tr>
        `).join("")
      : `<tr><td colspan="6" class="empty-cell">No events matched your SPL query in the selected time range.</td></tr>`;

    evBody.querySelectorAll("button[data-spl-inspect]").forEach((btn) => {
      btn.addEventListener("click", () => openAlertInQueue(btn.getAttribute("data-spl-inspect")));
    });

    // Statistics Table
    const stHead = $("splStatsHead");
    const stBody = $("splStatsBody");
    const cols = res.stats_columns || [];
    if (cols.length && (res.stats_rows || []).length) {
      stHead.innerHTML = `<tr>${cols.map((c) => `<th class="mono">${esc(c)}</th>`).join("")}</tr>`;
      stBody.innerHTML = res.stats_rows.map((row) => `
        <tr>${cols.map((c) => `<td class="mono">${esc(row[c] ?? "—")}</td>`).join("")}</tr>
      `).join("");
    } else {
      stHead.innerHTML = "";
      stBody.innerHTML = `<tr><td class="empty-cell">Add a pipe command like <code class="mono">| stats count by src_ip</code> or <code class="mono">| top dst_port</code> to generate statistics.</td></tr>`;
    }

    setSplMode(res.mode === "stats" ? "stats" : "events");
  }

  // ---- Data Refreshers ----
  async function refreshKpis() {
    const wq = getWindowQuery();
    const k = await api(wq ? `/api/kpis?${wq}` : "/api/kpis");
    lastKpis = k;
    $("kpiTotal").textContent = k.decisions_last_24h ?? "—";
    $("kpiAlerts").textContent = k.threat_decisions_last_24h ?? "—";
    $("kpiCritical").textContent = k.high_critical_last_24h ?? "—";
    $("kpiAnomalies").textContent = k.anomaly_reviews_last_24h ?? "—";
    $("kpiRules").textContent = k.active_ips_rules ?? "—";
    $("kpiLatency").textContent = `${k.avg_fusion_ms_last_24h ?? "—"} ms`;
    $("navThreatCount").textContent = k.threat_decisions_last_24h ?? "0";
    $("navRulesCount").textContent = k.active_ips_rules ?? "0";
    if (lastAnalytics) drawPostureGauge(lastAnalytics.posture_score, lastKpis);
  }

  function redrawVisibleCharts() {
    if (!lastAnalytics) return;
    const a = lastAnalytics;
    if (activeTab === "overview") {
      drawTimelineChart(a.timeline);
      drawPostureGauge(a.posture_score, lastKpis);
      drawSeverityDonut(a.severity_breakdown);
      renderThreatMap("miniThreatMap", a.threat_origins, true);
    } else if (activeTab === "threatmap") {
      renderThreatMap("fullThreatMap", a.threat_origins, false);
      drawTopologyGraph(a.network_edges);
    } else if (activeTab === "analytics") {
      drawProtocolChart(a.protocol_breakdown);
      drawRiskHistogram(a.risk_histogram);
    }
  }

  async function refreshAnalytics() {
    const wq = getWindowQuery();
    const a = await api(wq ? `/api/analytics?${wq}` : "/api/analytics");
    lastAnalytics = a;

    requestAnimationFrame(() => redrawVisibleCharts());
    renderMitreMatrix(a.mitre_breakdown);

    renderSemanticBars("verdictBars", a.verdict_breakdown, "verdict", (v) => VERDICT_COLORS[v] || "#3b82f6");
    renderSemanticBars("classBars", a.attack_class_breakdown, "attack_class", () => "#f97316");

    // Map Stats Bar
    const extCount = (a.threat_origins || []).filter((o) => !o.is_private).length;
    const privCount = (a.threat_origins || []).filter((o) => o.is_private).length;
    $("mapStatsBar").innerHTML = `
      <span class="chip mono">External Origins: <strong>${extCount}</strong></span>
      <span class="chip mono">Internal Sources: <strong>${privCount}</strong></span>
      <span class="chip mono">Edges: <strong>${(a.network_edges || []).length}</strong></span>
    `;

    // Recent Incidents on Command Center
    const incBody = $("recentIncidentsBody");
    const recents = a.recent_incidents || [];
    incBody.innerHTML = recents.length
      ? recents.map((r) => `
          <tr class="clickable-row" data-incident-id="${esc(r.decision_id)}">
            <td class="mono muted">${fmtTime(r.created_at, r.timestamp)}</td>
            <td><span class="sev-badge sev-${esc(r.severity)}">${esc(r.severity)}</span></td>
            <td><strong>${esc(displayVerdict(r.final_verdict))}</strong><br><span class="muted">${esc(r.canonical_attack_class)}</span></td>
            <td class="mono">${esc(r.src_ip)} → ${esc(r.dst_ip)}:${esc(r.dst_port)}</td>
            <td class="mono"><strong>${Math.round(r.risk_score || 0)}</strong></td>
          </tr>
        `).join("")
      : `<tr><td colspan="5" class="empty-cell">No non-benign incidents recorded yet.</td></tr>`;

    incBody.querySelectorAll("tr[data-incident-id]").forEach((tr) => {
      tr.addEventListener("click", () => openAlertInQueue(tr.getAttribute("data-incident-id")));
    });

    // Threat Origins Table
    const originsBody = $("threatOriginsBody");
    originsBody.innerHTML = (a.threat_origins || []).length
      ? a.threat_origins.map((o) => `
          <tr class="clickable-row" data-ip="${esc(o.src_ip)}">
            <td class="mono"><strong>${esc(o.src_ip)}</strong></td>
            <td>${esc(o.region)}</td>
            <td class="mono">${o.hits}</td>
            <td class="mono">${o.max_risk}</td>
            <td><span class="sev-badge sev-${esc(o.severity)}">${esc(o.severity)}</span></td>
          </tr>
        `).join("")
      : `<tr><td colspan="5" class="empty-cell">No threat origins observed yet.</td></tr>`;

    originsBody.querySelectorAll("tr[data-ip]").forEach((tr) => {
      tr.addEventListener("click", () => filterAlertsByIp(tr.getAttribute("data-ip")));
    });

    // Top Source IPs
    $("topIpsBody").innerHTML = a.top_source_ips.length
      ? a.top_source_ips.map((r) => `
          <tr class="clickable-row" data-ip="${esc(r.src_ip)}">
            <td class="mono"><strong>${esc(r.src_ip)}</strong></td>
            <td class="mono">${r.hits}</td>
            <td class="mono">${r.max_risk}</td>
            <td><span class="xai-pill">${esc(displayVerdict(r.top_verdict))}</span></td>
          </tr>
        `).join("")
      : `<tr><td colspan="4" class="empty-cell">No attack sources recorded yet.</td></tr>`;

    $("topIpsBody").querySelectorAll("tr[data-ip]").forEach((tr) => {
      tr.addEventListener("click", () => filterAlertsByIp(tr.getAttribute("data-ip")));
    });

    $("topPortsBody").innerHTML = a.top_target_ports.length
      ? a.top_target_ports
          .map(
            (r) =>
              `<tr><td class="mono"><strong>${esc(r.dst_port)}</strong></td><td>${esc(r.proto)}</td><td class="mono">${r.hits}</td><td><span class="sev-badge sev-${esc(r.top_severity)}">${esc(r.top_severity)}</span></td></tr>`
          )
          .join("")
      : `<tr><td colspan="4" class="empty-cell">No targeted ports recorded yet.</td></tr>`;

    $("mitreBody").innerHTML = a.mitre_breakdown.length
      ? a.mitre_breakdown
          .map(
            (m) =>
              `<tr><td class="mono"><strong>${esc(m.technique_id)}</strong></td><td>${esc(m.technique_name)}</td><td>${esc(m.tactic)}</td><td class="mono">${m.count}</td><td><span class="sev-badge sev-${esc(m.max_severity)}">${esc(m.max_severity)}</span></td></tr>`
          )
          .join("")
      : `<tr><td colspan="5" class="empty-cell">No MITRE ATT&amp;CK detections yet.</td></tr>`;
  }

  function updateExportLink() {
    const params = new URLSearchParams({ threats_only: String(threatsOnly) });
    const sev = $("severityFilter").value;
    const verd = $("verdictFilter").value;
    const proto = $("protoFilter").value;
    const q = $("searchInput").value.trim();
    if (sev) params.set("severity", sev);
    if (verd) params.set("verdict", verd);
    if (proto) params.set("proto", proto);
    if (q) params.set("search", q);
    $("alertsExportLink").href = `/api/alerts/export.csv?${params.toString()}`;
  }

  async function refreshAlerts() {
    updateExportLink();
    const params = new URLSearchParams({ limit: "150", threats_only: String(threatsOnly) });
    const sev = $("severityFilter").value;
    const verd = $("verdictFilter").value;
    const proto = $("protoFilter").value;
    const q = $("searchInput").value.trim();
    if (sev) params.set("severity", sev);
    if (verd) params.set("verdict", verd);
    if (proto) params.set("proto", proto);
    if (q) params.set("search", q);

    const data = await api(`/api/alerts?${params.toString()}`);
    const items = threatsOnly ? data.items.filter((x) => x.final_verdict !== "BENIGN") : data.items;
    const body = $("alertsBody");
    if (!items.length) {
      body.innerHTML = `<tr><td colspan="7" class="empty-cell">${threatsOnly ? "No non-benign decisions match these filters in the latest results." : "No decisions match these filters."}</td></tr>`;
      return;
    }

    body.innerHTML = items
      .map((item) => {
        const risk = Math.min(100, Math.max(0, Number(item.risk_score || 0)));
        const riskCol = risk >= 80 ? "#ef4444" : risk >= 50 ? "#f97316" : "#10b981";
        const verdictLabel = displayVerdict(item.final_verdict);
        return `
        <tr data-id="${esc(item.decision_id)}" class="${item.decision_id === selectedDecisionId ? "selected" : ""}">
          <td class="mono muted">${fmtTime(item.created_at, item.timestamp)}</td>
          <td><span class="sev-badge sev-${esc(item.severity)}">${esc(item.severity)}</span></td>
          <td><strong>${esc(verdictLabel)}</strong><br><span class="muted">${esc(item.canonical_attack_class)}</span></td>
          <td class="mono">${esc(item.src_ip)} → ${esc(item.dst_ip)}:${esc(item.dst_port)} <span class="muted">(${esc(item.proto)})</span></td>
          <td>
            <div class="risk-cell">
              <span>${Math.round(risk)}</span>
              <div class="risk-track"><div class="risk-fill" style="width:${risk}%;background:${riskCol}"></div></div>
            </div>
          </td>
          <td class="mono">x${item.occurrence_count}</td>
          <td>${item.has_xai ? '<span class="xai-pill">SHAP</span>' : "—"}</td>
        </tr>`;
      })
      .join("");

    body.querySelectorAll("tr[data-id]").forEach((tr) => {
      tr.addEventListener("click", () => {
        selectedDecisionId = tr.getAttribute("data-id");
        refreshAlerts();
        loadAlertDetail(selectedDecisionId);
      });
    });
  }

  async function loadAlertDetail(decisionId) {
    if (!decisionId) return;
    const detail = await api(`/api/alerts/${decisionId}?role=${activeRole}`);
    const d = detail.decision;
    const rv = detail.role_view;
    const isBenign = d.final_verdict === "BENIGN";
    const verdictLabel = displayVerdict(d.final_verdict);
    const decisionReason = d.final_verdict === "ML_EVASION_ATTACK"
      ? "No Suricata signature matched. This ML-only prediction is uncorroborated; verify context before escalation."
      : d.final_verdict === "ZERO_DAY_SUSPECT"
        ? "The anomaly detector flagged unusual behavior. This is advisory evidence, not proof of a zero-day or attack; verify context before escalation."
        : d.decision_reason;

    let html = `
      <div class="card-box">
        <h3>${esc(verdictLabel)} (${esc(d.canonical_attack_class)})</h3>
        <p>${esc(decisionReason)}</p>
        <p class="muted mono" style="margin-top:6px;">Flow: ${d.flow_id} • Proto: ${esc(d.proto)} • Risk: ${d.risk_score}/100 • Fusion: ${d.fusion_ms} ms</p>
        ${d.conflict_resolved ? `<p style="color:#fde047;margin-top:6px;">⚡ Conflict Guard: ${esc(d.conflict_note)}</p>` : ""}
      </div>
    `;

    if (!isBenign && rv) {
      if (activeRole === "tier1") {
        const drivers = (rv.top_3_shap_drivers || [])
          .map((g) => {
            const pct = Math.min(100, Math.abs(g.shap_impact) * 35);
            const cls = g.shap_impact < 0 ? "benign" : "";
            return `
              <div class="shap-row">
                <div class="shap-label"><span>${esc(g.category)}: ${esc(g.plain_english)}</span><strong class="mono">${g.shap_impact > 0 ? "+" : ""}${g.shap_impact}</strong></div>
                <div class="shap-bar-bg"><div class="shap-bar-fill ${cls}" style="width:${pct}%"></div></div>
              </div>`;
          })
          .join("");
        html += `
          <div class="card-box">
            <h3>Tier-1 Fast Triage</h3>
            <p><strong>Suricata:</strong> ${esc(rv.suricata_summary)}</p>
            <div style="margin-top:8px;">${drivers}</div>
          </div>`;
      } else if (activeRole === "tier2") {
        const feats = (rv.top_10_feature_attributions || []).slice(0, 6)
          .map((f) => `<div><code class="mono">${esc(f.feature)}=${f.value}</code> (SHAP ${f.binary_shap >= 0 ? "+" : ""}${f.binary_shap}) — ${esc(f.description)}</div>`)
          .join("");
        const tmpl = rv.enforcement_templates || {};
        const ruleTxt = `${tmpl.suricata || ""}\n\n${tmpl.windows_firewall || ""}`.trim();
        html += `
          <div class="card-box">
            <h3>MITRE ATT&amp;CK &amp; Counterfactual</h3>
            <p><strong class="mono">${esc((rv.mitre_attack || {}).technique_id || "")}</strong> — ${esc((rv.mitre_attack || {}).technique_name || "")}</p>
            <p style="margin-top:4px;">${esc(rv.counterfactual_insight || "")}</p>
          </div>
          <div class="card-box">
            <h3>Top Feature-Level TreeSHAP</h3>
            ${feats}
          </div>
          <div class="card-box">
            <div class="card-box-head">
              <h3>Sanitized Enforcement Rules</h3>
              <button class="btn btn-ghost btn-xs" id="btnCopyRule" type="button">Copy Rule</button>
            </div>
            <pre class="code-block" id="ruleCodeBlock">${esc(ruleTxt)}</pre>
          </div>`;
      } else {
        const lat = rv.latency_breakdown_ms || {};
        html += `
          <div class="card-box">
            <h3>Tier-3 Forensics &amp; Latency</h3>
            <p class="mono">ML: <strong>${lat.ml_inference_ms} ms</strong> | Fusion: <strong>${lat.decision_fusion_ms} ms</strong> | XAI: <strong>${lat.async_xai_ms} ms</strong></p>
            <pre class="code-block" style="margin-top:6px;">${esc(JSON.stringify(rv.ml_evidence, null, 2))}</pre>
          </div>`;
      }
    }

    if (!isBenign) {
      const actions = [];
      if (responseActionsEnabled) {
        actions.push('<button class="btn btn-danger btn-sm" id="btnApproveBlock" type="button">🛡 Approve &amp; Block (IPS)</button>');
      }
      if (feedbackEnabled) {
        actions.push('<button class="btn btn-ok btn-sm" id="btnConfirmAtk" type="button">✓ Confirm Attack</button>');
        actions.push('<button class="btn btn-ghost btn-sm" id="btnFalsePos" type="button">✕ Mark False Positive</button>');
      }
      html += actions.length
        ? `<div class="action-row">${actions.join("")}</div>`
        : `<div class="card-box"><h3>Response actions disabled</h3><p>Enable authenticated server-side authorization before IPS changes or analyst feedback are enabled.</p></div>`;
    }

    $("inspectorContent").innerHTML = html;

    const copyBtn = $("btnCopyRule");
    if (copyBtn) {
      copyBtn.onclick = () => {
        navigator.clipboard?.writeText($("ruleCodeBlock").textContent || "");
        showToast("Enforcement rule copied to clipboard");
      };
    }

    if (!isBenign && responseActionsEnabled) {
      $("btnApproveBlock").onclick = async () => {
        try {
          const res = await api(`/api/alerts/${decisionId}/approve`, {
            method: "POST",
            body: JSON.stringify({ role: activeRole, ttl_minutes: 30 }),
          });
          showToast(`Blocked ${res.rule.src_ip} (SID ${res.rule.sid}) for 30 min`);
          refreshAll();
        } catch (err) {
          showToast(`Block rejected: ${err.message}`);
        }
      };
    }
    if (!isBenign && feedbackEnabled) {
      $("btnConfirmAtk").onclick = async () => {
        await api(`/api/alerts/${decisionId}/feedback`, {
          method: "POST",
          body: JSON.stringify({ label: "CONFIRMED_ATTACK", role: activeRole }),
        });
        showToast("Feedback saved: CONFIRMED_ATTACK");
        refreshFeedback();
      };
      $("btnFalsePos").onclick = async () => {
        await api(`/api/alerts/${decisionId}/feedback`, {
          method: "POST",
          body: JSON.stringify({ label: "FALSE_POSITIVE", role: activeRole }),
        });
        showToast("Feedback saved: FALSE_POSITIVE");
        refreshFeedback();
      };
    }
  }

  async function refreshRules() {
    const data = await api("/api/rules");
    if (data.allowlist_ips) {
      $("allowlistChips").innerHTML =
        `<span class="muted">Protected Allowlist:</span> ` +
        data.allowlist_ips.map((ip) => `<span class="chip mono">🛡 ${esc(ip)}</span>`).join("");
    }

    const body = $("rulesBody");
    if (!data.items.length) {
      body.innerHTML = `<tr><td colspan="6" class="empty-cell">No dynamic IPS rules enforced yet.</td></tr>`;
      return;
    }
    body.innerHTML = data.items
      .map(
        (r) => `
      <tr>
        <td class="mono"><strong>${r.sid}</strong></td>
        <td class="mono">${esc(r.src_ip)}</td>
        <td><span class="sev-badge sev-${r.status === "ACTIVE" ? "CRITICAL" : "INFO"}">${esc(r.status)}</span></td>
        <td>${esc(r.approved_by_role.toUpperCase())}</td>
        <td><pre class="code-block">${esc(r.rule_text)}</pre></td>
        <td>${r.status === "ACTIVE" && adminActionsEnabled ? `<button class="btn btn-ghost btn-xs admin-action" data-revoke="${r.id}" type="button">Revoke</button>` : (r.status === "ACTIVE" ? "Disabled" : "—")}</td>
      </tr>`
      )
      .join("");

    body.querySelectorAll("button[data-revoke]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        await api(`/api/rules/${btn.getAttribute("data-revoke")}/revoke`, { method: "POST" });
        showToast("IPS rule revoked");
        refreshAll();
      });
    });
  }

  async function refreshFeedback() {
    const data = await api("/api/feedback");
    const items = data.items || [];
    const confirmed = items.filter((f) => f.label === "CONFIRMED_ATTACK").length;
    const fp = items.filter((f) => f.label === "FALSE_POSITIVE").length;
    $("feedbackStats").innerHTML = `
      <span class="chip mono">Total Verified: <strong>${items.length}</strong></span>
      <span class="chip mono">Confirmed Attacks: <strong>${confirmed}</strong></span>
      <span class="chip mono">False Positives: <strong>${fp}</strong></span>
    `;

    const body = $("feedbackBody");
    body.innerHTML = items.length
      ? items
          .map(
            (f) =>
              `<tr><td class="mono">#${f.id}</td><td class="mono">${esc(f.flow_id)}</td><td><span class="sev-badge sev-${f.label === "CONFIRMED_ATTACK" ? "HIGH" : "INFO"}">${esc(f.label)}</span></td><td>${esc(f.analyst_role.toUpperCase())}</td><td>${esc(f.notes || "—")}</td></tr>`
          )
          .join("")
      : `<tr><td colspan="5" class="empty-cell">No analyst feedback submitted yet.</td></tr>`;
  }

  async function refreshLogs() {
    const pageSize = Number($("logsPageSize").value);
    const params = new URLSearchParams({
      limit: String(pageSize),
      offset: String(logsPage * pageSize),
    });
    const category = "network";
    const level = $("logsLevel").value;
    const search = $("logsSearch").value.trim();
    params.set("category", category);
    if (level) params.set("level", level);
    if (search) params.set("search", search);

    const data = await api(`/api/logs?${params.toString()}`);
    const isUnfiltered = !level && !search;
    if (isUnfiltered) {
      logsAllTotal = data.total;
    } else if (logsAllTotal === null) {
      const allLogs = await api("/api/logs?category=network&limit=1&offset=0");
      logsAllTotal = allLogs.total;
    }
    logsInitialized = true;
    logsTotal = data.total;
    $("navLogsCount").textContent = new Intl.NumberFormat().format(logsAllTotal);
    $("logsRetentionDays").textContent = `${data.retention_days} days`;
    $("retentionLabel").textContent = `Logs retained for ${data.retention_days} days`;

    const start = logsTotal ? logsPage * pageSize + 1 : 0;
    const end = Math.min(logsTotal, (logsPage + 1) * pageSize);
    const totalPages = Math.max(1, Math.ceil(logsTotal / pageSize));
    $("logsPageSummary").textContent = `${new Intl.NumberFormat().format(logsTotal)} saved records`;
    $("logsPageStatus").textContent = `Showing ${start}–${end} · Page ${logsPage + 1} of ${totalPages}`;
    $("btnLogsPrev").disabled = logsPage === 0;
    $("btnLogsNext").disabled = end >= logsTotal;

    const body = $("logsBody");
    if (!data.items.length) {
      body.innerHTML = `<tr><td colspan="7" class="empty-cell">No saved logs match these filters.</td></tr>`;
      return;
    }

    body.innerHTML = data.items.map((item) => {
      const flowStr = `${esc(item.src_ip || "—")}${item.src_port ? `:${item.src_port}` : ""} → ${esc(item.dst_ip || "—")}${item.dst_port ? `:${item.dst_port}` : ""}`;
      const aiTag = item.ml_verdict
        ? `<span class="sev-badge sev-${item.ml_verdict === "BENIGN" ? "INFO" : "HIGH"}">${esc(item.ml_verdict)}</span> <span class="mono muted">${esc(item.ml_class || "")}</span>`
        : `<span class="muted">suricata_eve</span>`;
      const sigHtml = item.signature ? `<div class="muted" style="font-size:11px;">${esc(item.signature)}</div>` : "";
      const metricsStr = item.pkts || item.bytes ? `${item.pkts} pkts / ${item.bytes} B` : "—";
      return `
      <tr>
        <td class="mono muted">${fmtTime(item.created_at)}</td>
        <td><span class="xai-pill">${esc(item.proto || "—")}</span></td>
        <td class="mono">${flowStr}</td>
        <td><span class="log-level ${esc(item.level)}">${esc(item.event_type)}</span></td>
        <td>${aiTag}${sigHtml}</td>
        <td class="mono muted">${metricsStr}</td>
        <td><button class="btn btn-ghost btn-xs log-open-btn" data-log-id="${esc(item.log_id)}" type="button">JSON</button></td>
      </tr>`;
    }).join("");

    body.querySelectorAll("button[data-log-id]").forEach((button) => {
      button.addEventListener("click", async () => {
        try {
          const detail = await api(`/api/logs/detail?log_id=${encodeURIComponent(button.getAttribute("data-log-id"))}`);
          $("logDetailTitle").textContent = detail.event_type || detail.category || "Log details";
          $("logDetailMeta").textContent = `${detail.category} · ${detail.source || "stored decision"} · ${detail.level || "details"}`;
          $("logDetailBody").textContent = JSON.stringify(detail.details, null, 2);
          $("logDetailPanel").classList.remove("hidden");
          $("logDetailPanel").scrollIntoView({ behavior: "smooth", block: "nearest" });
        } catch (error) {
          showToast(`Could not load log details: ${error.message}`);
        }
      });
    });
  }

  async function refreshHealth() {
    const h = await api("/api/health");
    const l = h.layers;
    const localMutationsEnabled = Boolean((h.security || {}).local_mutations_enabled);
    adminActionsEnabled = authRequired
      ? Boolean(sessionUser && sessionUser.role === "tier3")
      : localMutationsEnabled;
    responseActionsEnabled = authRequired
      ? Boolean(sessionUser && ["tier2", "tier3"].includes(sessionUser.role))
      : localMutationsEnabled;
    feedbackEnabled = authRequired || localMutationsEnabled;
    document.querySelectorAll(".admin-action").forEach((button) => {
      button.hidden = !adminActionsEnabled;
    });

    const readiness = h.production_readiness || {};
    const readinessLabel = (readiness.status || "NOT_VERIFIED").replace(/_/g, " ");
    $("readinessHeader").textContent = `Production readiness: ${readinessLabel}`;
    $("readinessStatus").textContent = readinessLabel;
    $("readinessStatus").classList.toggle("readiness-blocked", readiness.status !== "READY_FOR_REVIEW");
    $("readinessChecks").innerHTML = (readiness.checks || [])
      .map((check) => `
        <div class="readiness-check">
          <span class="readiness-check-state state-${esc(check.status)}">${esc(check.status.replace(/_/g, " "))}</span>
          <div><strong>${esc(check.name)}</strong><p>${esc(check.evidence)}</p></div>
        </div>`)
      .join("");

    const sRunning = l.layer1_suricata.running_live;
    $("sensorPill").classList.toggle("live", Boolean(sRunning));
    $("sensorText").textContent = sRunning ? "Sensor: Live Npcap" : "Sensor: Standby";
    $("sensorSideText").textContent = sRunning ? "Suricata sensor live" : "Suricata sensor standby";
    $("sidebarSensorDot").classList.toggle("live", Boolean(sRunning));
    $("logsRetentionDays").textContent = `${h.log_retention_days || 30} days`;
    $("retentionLabel").textContent = `Logs retained for ${h.log_retention_days || 30} days`;

    $("sensorTelemetryGrid").innerHTML = `
      <div class="panel"><span class="kpi-label">Suricata Version</span><strong class="kpi-value mono" style="font-size:18px;">${esc(l.layer1_suricata.version || "8.0.5")}</strong><span class="kpi-sub">Engine ready: ${l.layer1_suricata.ready}</span></div>
      <div class="panel"><span class="kpi-label">Npcap Live Driver</span><strong class="kpi-value mono" style="font-size:18px;">${l.layer1_suricata.npcap ? "ENABLED" : "OFFLINE"}</strong><span class="kpi-sub">Capture running: ${sRunning}</span></div>
      <div class="panel"><span class="kpi-label">Stream Broker</span><strong class="kpi-value mono" style="font-size:18px;">${esc(String(l.layer2_ingestion.backend || "memory").toUpperCase())}</strong><span class="kpi-sub">Flows published: ${l.layer2_ingestion.flows_published}</span></div>
      <div class="panel"><span class="kpi-label">Database Integrity</span><strong class="kpi-value mono" style="font-size:18px;">${esc(String(h.database_integrity || "ok").toUpperCase())}</strong><span class="kpi-sub">SQLite WAL store</span></div>
    `;

    const layerStatus = (layer) => Number(layer.errors || 0) > 0 ? "DEGRADED" : "ACTIVE";
    const brokerFallback = Boolean((l.layer2_ingestion.broker_health || {}).fallback_reason);
    const rows = [
      ["Layer 1", "Suricata Engine", l.layer1_suricata.ready ? (sRunning ? "ACTIVE" : "STANDBY") : "OFFLINE", `v${l.layer1_suricata.version || "unknown"}, Npcap=${l.layer1_suricata.npcap}, live=${sRunning}`],
      ["Layer 2", "Ingestion & Buffer", brokerFallback ? "DEGRADED" : layerStatus(l.layer2_ingestion), `Backend=${l.layer2_ingestion.backend}, flows=${l.layer2_ingestion.flows_published}, alerts=${l.layer2_ingestion.alerts_cached}${brokerFallback ? ", fallback active" : ""}`],
      ["Layer 3", "ML Inference", layerStatus(l.layer3_ml_inference), `Processed=${l.layer3_ml_inference.flows_processed}, avg=${l.layer3_ml_inference.avg_latency_ms} ms`],
      ["Layer 4", "Decision Fusion", layerStatus(l.layer4_decision_fusion), `Unified=${l.layer4_decision_fusion.decisions_total}, suppressed=${l.layer4_decision_fusion.duplicates_suppressed}`],
      ["Layer 5", "Async Role-Aware XAI", layerStatus(l.layer5_async_xai), `Explained=${l.layer5_async_xai.explained_total}, avg=${l.layer5_async_xai.avg_xai_ms} ms`],
      ["Layer 6", "SIEM Store & Enforcer", "ACTIVE", `Active rules=${l.layer6_siem_dashboard.kpis.active_ips_rules}, feedback=${l.layer6_siem_dashboard.kpis.analyst_feedback_count}`],
    ];

    $("pipelineFlowStrip").innerHTML = rows.map(([layer, comp, st]) => {
      const cls = st === "OFFLINE" ? "offline" : (st === "DEGRADED" || st === "STANDBY") ? "degraded" : "";
      return `<div class="pipeline-node ${cls}"><div class="mono muted" style="font-size:10.5px;">${layer}</div><strong>${comp}</strong><div style="margin-top:5px;"><span class="status-badge status-${esc(st)}">${esc(st)}</span></div></div>`;
    }).join("");

    $("healthTableBody").innerHTML = rows
      .map(
        ([layer, comp, st, met]) =>
          `<tr><td><strong>${layer}</strong></td><td>${comp}</td><td><span class="status-badge status-${esc(st)}">${esc(st)}</span></td><td class="mono">${esc(met)}</td></tr>`
      )
      .join("");
  }

  function scheduleRefresh() {
    if (livePaused || refreshTimer) return;
    refreshTimer = setTimeout(() => {
      refreshTimer = null;
      refreshAll();
    }, 1200);
  }

  function connectWebSocket() {
    const proto = location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(`${proto}://${location.host}/ws/alerts`);
    ws.onopen = () => {
      $("wsStatus").classList.add("live");
      $("wsText").textContent = "Live WebSocket";
    };
    ws.onmessage = () => scheduleRefresh();
    ws.onclose = () => {
      $("wsStatus").classList.remove("live");
      $("wsText").textContent = "Reconnecting...";
      setTimeout(connectWebSocket, 3000);
    };
  }

  // ---- Event Wiring ----
  $("btnMobileMenu").addEventListener("click", () => {
    $("sidebar").classList.toggle("open");
    $("sidebarBackdrop").classList.toggle("hidden");
  });
  $("sidebarBackdrop").addEventListener("click", () => {
    $("sidebar").classList.remove("open");
    $("sidebarBackdrop").classList.add("hidden");
  });

  document.querySelectorAll(".role-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      activeRole = btn.getAttribute("data-role");
      applyRoleContext();
      if (selectedDecisionId) loadAlertDetail(selectedDecisionId);
    });
  });

  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      const tab = btn.getAttribute("data-tab");
      activeTab = tab;
      $("pageTitle").textContent = btn.getAttribute("data-title") || btn.textContent.trim();
      $("pageSubtitle").textContent = btn.getAttribute("data-subtitle") || "";
      document.querySelectorAll(".tab-section").forEach((sec) => sec.classList.add("hidden"));
      $(`tab-${tab}`).classList.remove("hidden");
      $("sidebar").classList.remove("open");
      $("sidebarBackdrop").classList.add("hidden");
      requestAnimationFrame(() => redrawVisibleCharts());
      refreshAll();
    });
  });

  document.querySelectorAll("[data-open-tab]").forEach((button) => {
    button.addEventListener("click", () => {
      const tab = button.getAttribute("data-open-tab");
      document.querySelector(`.tab-btn[data-tab="${tab}"]`)?.click();
    });
  });

  $("btnThreatsOnly").addEventListener("click", () => {
    threatsOnly = !threatsOnly;
    $("btnThreatsOnly").classList.toggle("active", threatsOnly);
    $("btnThreatsOnly").setAttribute("aria-pressed", String(threatsOnly));
    $("btnThreatsOnly").textContent = threatsOnly ? "Threats only" : "All flows";
    refreshAlerts();
  });

  $("btnPauseLive").addEventListener("click", () => {
    livePaused = !livePaused;
    $("btnPauseLive").classList.toggle("paused", livePaused);
    $("btnPauseLive").textContent = livePaused ? "Resume Feed" : "Pause Feed";
    if (!livePaused) refreshAll();
  });

  $("btnStartSensor").addEventListener("click", async () => {
    const iface = $("sensorInterface").value.trim() || "auto";
    const res = await api("/api/suricata/start", { method: "POST", body: JSON.stringify({ interface: iface }) });
    const detail = res.device ? ` (${res.device})` : (res.pid ? ` (PID ${res.pid})` : "");
    $("sensorDetailText").textContent = `${res.message}${detail}`;
    showToast(res.message);
    refreshHealth();
  });

  $("btnStopSensor").addEventListener("click", async () => {
    const res = await api("/api/suricata/stop", { method: "POST" });
    $("sensorDetailText").textContent = "Suricata live capture stopped.";
    showToast(res.was_running ? "Suricata stopped" : "Suricata was not running");
    refreshHealth();
  });

  $("btnRefreshRules").addEventListener("click", refreshRules);
  $("btnRefreshFeedback").addEventListener("click", refreshFeedback);
  $("btnRefreshHealth").addEventListener("click", refreshHealth);
  $("btnLogout").addEventListener("click", async () => {
    try {
      const result = await api("/auth/logout", { method: "POST" });
      csrfToken = "";
      window.location.assign(result.logout_url);
    } catch (error) {
      showToast(`Sign out failed: ${error.message}`);
    }
  });
  $("btnRefreshLogs").addEventListener("click", refreshAll);
  $("btnLogsPrev").addEventListener("click", () => { logsPage = Math.max(0, logsPage - 1); refreshAll(); });
  $("btnLogsNext").addEventListener("click", () => { logsPage += 1; refreshAll(); });
  $("logsCategory").addEventListener("change", () => { logsPage = 0; refreshAll(); });
  $("logsLevel").addEventListener("change", () => { logsPage = 0; refreshAll(); });
  $("logsPageSize").addEventListener("change", () => { logsPage = 0; refreshAll(); });
  $("logsSearch").addEventListener("input", () => {
    clearTimeout(logsSearchTimer);
    logsPage = 0;
    logsSearchTimer = setTimeout(refreshAll, 250);
  });
  $("btnCloseLogDetail").addEventListener("click", () => $("logDetailPanel").classList.add("hidden"));
  $("searchInput").addEventListener("input", refreshAlerts);
  $("severityFilter").addEventListener("change", refreshAlerts);
  $("verdictFilter").addEventListener("change", refreshAlerts);
  $("protoFilter").addEventListener("change", refreshAlerts);
  $("globalTimeRange").addEventListener("change", refreshAll);

  $("splForm").addEventListener("submit", (e) => {
    e.preventDefault();
    runSplSearch();
  });
  document.querySelectorAll(".spl-preset").forEach((btn) => {
    btn.addEventListener("click", () => runSplSearch(btn.getAttribute("data-spl")));
  });
  $("splTabEvents").addEventListener("click", () => setSplMode("events"));
  $("splTabStats").addEventListener("click", () => setSplMode("stats"));

  window.addEventListener("resize", () => {
    requestAnimationFrame(() => redrawVisibleCharts());
  });

  async function refreshAll() {
    const tasks = [refreshKpis(), refreshHealth()];
    if (["overview", "threatmap", "analytics", "mitre"].includes(activeTab)) tasks.push(refreshAnalytics());
    if (activeTab === "spl") tasks.push(runSplSearch());
    if (activeTab === "alerts") tasks.push(refreshAlerts());
    if (activeTab === "rules" || activeTab === "sensor") tasks.push(refreshRules());
    if (activeTab === "feedback") tasks.push(refreshFeedback());
    if (activeTab === "logs" || !logsInitialized) tasks.push(refreshLogs());
    const results = await Promise.allSettled(tasks);
    const failures = results
      .filter((result) => result.status === "rejected")
      .map((result) => result.reason instanceof Error ? result.reason.message : "Request failed");
    const errorBanner = $("runtimeError");
    if (failures.length) {
      errorBanner.textContent = `Dashboard update incomplete: ${failures.slice(0, 3).join("; ")}. Displayed values may be stale.`;
      errorBanner.classList.remove("hidden");
    } else {
      errorBanner.textContent = "";
      errorBanner.classList.add("hidden");
    }
  }

  async function startDashboard() {
    const session = await api("/api/session");
    configureSession(session);
    await refreshAll();
    connectWebSocket();
  }

  startDashboard().catch((error) => {
    const errorBanner = $("runtimeError");
    errorBanner.textContent = `Dashboard startup failed: ${error.message}`;
    errorBanner.classList.remove("hidden");
  });
})();
