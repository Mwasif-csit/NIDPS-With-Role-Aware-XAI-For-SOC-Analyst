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

  const $ = (id) => document.getElementById(id);

  function displayVerdict(verdict) {
    if (verdict === "ML_EVASION_ATTACK") return "ML-only candidate";
    if (verdict === "ZERO_DAY_SUSPECT") return "Behavioral anomaly candidate";
    return verdict;
  }

  const ROLE_BANNERS = {
    tier1: "<strong>Tier-1 explanation view</strong> — Prioritized triage, top-three plain-language evidence drivers, and escalation guidance.",
    tier2: "<strong>Tier-2 explanation view</strong> — MITRE ATT&amp;CK context, Suricata-vs-ML evidence, counterfactuals, and response guidance.",
    tier3: "<strong>Tier-3 explanation view</strong> — Feature-level model evidence, raw flow data, and pipeline latency details.",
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
      .replace(/>/g, "&gt;");
  }

  function fmtTime(epochSec, isoStr) {
    if (epochSec) {
      const d = new Date(epochSec * 1000);
      return d.toLocaleTimeString([], { hour12: false });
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

  function configureSession(data) {
    authRequired = Boolean(data.auth_required);
    csrfToken = typeof data.csrf_token === "string" ? data.csrf_token : "";
    sessionUser = data.authenticated && data.user ? data.user : null;
    if (!authRequired || !sessionUser) return;

    activeRole = sessionUser.role;
    $("roleSwitcher").classList.add("hidden");
    $("userIdentity").classList.remove("hidden");
    $("userIdentityName").textContent = sessionUser.name || "Authenticated analyst";
    $("userIdentityRole").textContent = sessionUser.role.toUpperCase();
    $("securityNoticeTitle").textContent = "Authenticated private deployment";
    $("securityNoticeText").textContent =
      "Identity and permissions are provided by your organization's Microsoft Entra application role.";
    $("deploymentLabel").textContent = "AUTHENTICATED DEPLOYMENT";
    $("activeRoleBadge").textContent = sessionUser.role.toUpperCase();
    $("roleBanner").innerHTML = ROLE_BANNERS[activeRole] || ROLE_BANNERS.tier1;
    responseActionsEnabled = ["tier2", "tier3"].includes(activeRole);
    feedbackEnabled = true;
    adminActionsEnabled = activeRole === "tier3";
  }

  // ---- HiDPI Canvas Charts ----
  function drawTimelineChart(timeline) {
    const canvas = $("chartTimeline");
    if (!canvas) return;
    const dpr = window.devicePixelRatio || 1;
    const cssW = canvas.clientWidth || 500;
    const cssH = 155;
    canvas.width = Math.floor(cssW * dpr);
    canvas.height = Math.floor(cssH * dpr);

    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, cssW, cssH);

    if (!timeline || !timeline.length) {
      ctx.fillStyle = "#64748b";
      ctx.font = "12px sans-serif";
      ctx.fillText("Waiting for live network flows from Suricata...", 16, cssH / 2);
      return;
    }

    const maxVal = Math.max(1, ...timeline.map((b) => b.alerts + b.benign));
    const padL = 38, padB = 22, padT = 12, padR = 12;
    const plotW = cssW - padL - padR;
    const plotH = cssH - padT - padB;
    const step = plotW / timeline.length;
    const barW = Math.max(10, Math.min(34, step * 0.58));

    // Subtle horizontal gridlines
    ctx.strokeStyle = "#1f2937";
    ctx.lineWidth = 1;
    [0, 0.5, 1].forEach((frac) => {
      const gy = padT + plotH * (1 - frac);
      ctx.beginPath();
      ctx.moveTo(padL, gy);
      ctx.lineTo(cssW - padR, gy);
      ctx.stroke();

      ctx.fillStyle = "#64748b";
      ctx.font = "10px monospace";
      ctx.textAlign = "right";
      ctx.fillText(String(Math.round(maxVal * frac)), padL - 6, gy + 3);
    });

    ctx.textAlign = "center";
    timeline.forEach((b, i) => {
      const x = padL + i * step + (step - barW) / 2;
      const benignH = (b.benign / maxVal) * plotH;
      const alertH = (b.alerts / maxVal) * plotH;

      ctx.fillStyle = "#10b981";
      ctx.fillRect(x, padT + plotH - benignH, barW, benignH);

      ctx.fillStyle = "#ef4444";
      ctx.fillRect(x, padT + plotH - benignH - alertH, barW, alertH);

      if (i % Math.max(1, Math.floor(timeline.length / 5)) === 0) {
        ctx.fillStyle = "#94a3b8";
        ctx.font = "10px monospace";
        ctx.fillText(b.label, x + barW / 2, cssH - 6);
      }
    });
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
    ctx.font = "bold 18px sans-serif";
    ctx.textAlign = "center";
    ctx.fillText(String(total), cx, cy + 6);

    legend.innerHTML = items
      .map(
        (it) =>
          `<div class="legend-item"><span class="legend-dot" style="background:${it.color}"></span><span>${it.key}: <strong>${it.val}</strong></span></div>`
      )
      .join("");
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

  // ---- Data Refreshers ----
  async function refreshKpis() {
    const k = await api("/api/kpis");
    $("kpiTotal").textContent = k.decisions_last_24h ?? "—";
    $("kpiAlerts").textContent = k.threat_decisions_last_24h ?? "—";
    $("kpiCritical").textContent = k.high_critical_last_24h ?? "—";
    $("kpiAnomalies").textContent = k.anomaly_reviews_last_24h ?? "—";
    $("kpiRules").textContent = k.active_ips_rules ?? "—";
    $("kpiLatency").textContent = `${k.avg_fusion_ms_last_24h ?? "—"} ms`;
    $("navThreatCount").textContent = k.threat_decisions_last_24h ?? "0";
  }

  async function refreshAnalytics() {
    const a = await api("/api/analytics");
    drawTimelineChart(a.timeline);
    drawSeverityDonut(a.severity_breakdown);
    renderSemanticBars("verdictBars", a.verdict_breakdown, "verdict", (v) => VERDICT_COLORS[v] || "#3b82f6");
    renderSemanticBars("classBars", a.attack_class_breakdown, "attack_class", () => "#f97316");

    $("topIpsBody").innerHTML = a.top_source_ips.length
      ? a.top_source_ips
          .map(
            (r) =>
              `<tr><td class="mono"><strong>${esc(r.src_ip)}</strong></td><td class="mono">${r.hits}</td><td class="mono">${r.max_risk}</td><td><span class="xai-pill">${esc(r.top_verdict)}</span></td></tr>`
          )
          .join("")
      : `<tr><td colspan="4" class="empty-cell">No attack sources recorded yet.</td></tr>`;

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

  async function refreshAlerts() {
    const params = new URLSearchParams({ limit: "150", threats_only: String(threatsOnly) });
    const sev = $("severityFilter").value;
    const verd = $("verdictFilter").value;
    const q = $("searchInput").value.trim();
    if (sev) params.set("severity", sev);
    if (verd) params.set("verdict", verd);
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
          <td class="mono">${esc(item.src_ip)} → ${esc(item.dst_ip)}:${esc(item.dst_port)}</td>
          <td>
            <div class="risk-cell">
              <span>${risk}</span>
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
        <p class="muted mono" style="margin-top:4px;">Flow: ${d.flow_id} • Risk: ${d.risk_score}/100 • Fusion: ${d.fusion_ms} ms</p>
        ${d.conflict_resolved ? `<p style="color:#fde047;margin-top:4px;">⚡ Conflict Guard: ${esc(d.conflict_note)}</p>` : ""}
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
              <button class="btn btn-ghost btn-xs" id="btnCopyRule">Copy Rule</button>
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
        actions.push('<button class="btn btn-danger" id="btnApproveBlock">🛡 Approve &amp; Block (IPS)</button>');
      }
      if (feedbackEnabled) {
        actions.push('<button class="btn btn-ok" id="btnConfirmAtk">✓ Confirm Attack</button>');
        actions.push('<button class="btn btn-ghost" id="btnFalsePos">✕ Mark False Positive</button>');
      }
      html += actions.length
        ? `<div class="action-row">${actions.join("")}</div>`
        : `<div class="card-box"><h3>Response actions disabled</h3><p>Configure authenticated server-side authorization before IPS changes or analyst feedback are enabled.</p></div>`;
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
          showToast(`Blocked rejected: ${err.message}`);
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
        <td>${r.status === "ACTIVE" && adminActionsEnabled ? `<button class="btn btn-ghost btn-xs admin-action" data-revoke="${r.id}">Revoke</button>` : (r.status === "ACTIVE" ? "Disabled" : "—")}</td>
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
    const body = $("feedbackBody");
    body.innerHTML = data.items.length
      ? data.items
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
    const category = $("logsCategory").value;
    const level = $("logsLevel").value;
    const search = $("logsSearch").value.trim();
    if (category) params.set("category", category);
    if (level) params.set("level", level);
    if (search) params.set("search", search);

    const data = await api(`/api/logs?${params.toString()}`);
    const isUnfiltered = !category && !level && !search;
    if (isUnfiltered) {
      logsAllTotal = data.total;
    } else if (logsAllTotal === null) {
      const allLogs = await api("/api/logs?limit=1&offset=0");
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

    const categoryLabels = {
      decision: "Decision",
      network: "Network",
      system: "System",
    };
    body.innerHTML = data.items.map((item) => `
      <tr>
        <td class="mono muted">${fmtLogTime(item.created_at)}</td>
        <td><span class="log-category ${esc(item.category)}">${categoryLabels[item.category] || esc(item.category)}</span></td>
        <td><span class="log-level ${esc(item.level)}">${esc(item.level)}</span></td>
        <td class="mono">${esc(item.source)}</td>
        <td>${esc(item.event_type)}</td>
        <td class="log-message">${esc(item.message)}</td>
        <td><button class="btn btn-ghost log-open-btn" data-log-id="${esc(item.log_id)}">View</button></td>
      </tr>
    `).join("");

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

    const layerStatus = (layer) => Number(layer.errors || 0) > 0 ? "DEGRADED" : "ACTIVE";
    const brokerFallback = Boolean((l.layer2_ingestion.broker_health || {}).fallback_reason);
    const rows = [
      ["Layer 1", "Suricata Engine", l.layer1_suricata.ready ? (sRunning ? "ACTIVE" : "STANDBY") : "OFFLINE", `v${l.layer1_suricata.version || "unknown"}, Npcap=${l.layer1_suricata.npcap}, live capture=${sRunning}`],
      ["Layer 2", "Ingestion & Buffer", brokerFallback ? "DEGRADED" : layerStatus(l.layer2_ingestion), `Backend=${l.layer2_ingestion.backend}, flows=${l.layer2_ingestion.flows_published}, alerts=${l.layer2_ingestion.alerts_cached}${brokerFallback ? ", fallback active" : ""}`],
      ["Layer 3", "ML Inference", layerStatus(l.layer3_ml_inference), `Processed=${l.layer3_ml_inference.flows_processed}, avg=${l.layer3_ml_inference.avg_latency_ms} ms`],
      ["Layer 4", "Decision Fusion", layerStatus(l.layer4_decision_fusion), `Unified=${l.layer4_decision_fusion.decisions_total}, suppressed duplicates=${l.layer4_decision_fusion.duplicates_suppressed}`],
      ["Layer 5", "Async Role-Aware XAI", layerStatus(l.layer5_async_xai), `Explained=${l.layer5_async_xai.explained_total}, avg=${l.layer5_async_xai.avg_xai_ms} ms`],
      ["Layer 6", "SIEM Store & Enforcer", "ACTIVE", `Active rules=${l.layer6_siem_dashboard.kpis.active_ips_rules}, analyst feedback=${l.layer6_siem_dashboard.kpis.analyst_feedback_count}`],
    ];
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

  document.querySelectorAll(".role-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".role-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      activeRole = btn.getAttribute("data-role");
      $("activeRoleBadge").textContent = btn.textContent.toUpperCase();
      $("roleBanner").innerHTML = ROLE_BANNERS[activeRole];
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
    $("btnThreatsOnly").textContent = threatsOnly ? "Candidates only" : "Include benign";
    refreshAlerts();
  });

  $("btnPauseLive").addEventListener("click", () => {
    livePaused = !livePaused;
    $("btnPauseLive").classList.toggle("paused", livePaused);
    $("btnPauseLive").textContent = livePaused ? "Resume Feed" : "Pause Feed";
    if (!livePaused) refreshAll();
  });

  $("btnStartSensor").addEventListener("click", async () => {
    const res = await api("/api/suricata/start", { method: "POST", body: JSON.stringify({ interface: "auto" }) });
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
  $("btnLogsPrev").addEventListener("click", () => {
    logsPage = Math.max(0, logsPage - 1);
    refreshAll();
  });
  $("btnLogsNext").addEventListener("click", () => {
    logsPage += 1;
    refreshAll();
  });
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

  async function refreshAll() {
    const tasks = [refreshKpis(), refreshHealth()];
    if (activeTab === "overview" || activeTab === "analytics" || activeTab === "mitre") tasks.push(refreshAnalytics());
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
