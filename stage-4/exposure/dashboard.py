"""Self-contained, offline Operations Dashboard HTML for Stage 2 (GET /dashboard)."""
from __future__ import annotations

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Exposure Operations Console</title>
<link rel="icon" href="data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAzMiAzMiI+PHJlY3Qgd2lkdGg9IjMyIiBoZWlnaHQ9IjMyIiByeD0iNiIgZmlsbD0iIzBmNGM1YyIvPjxwYXRoIGQ9Ik05IDEwaDE0djNIMTJ2M2g5djNoLTl2M2gxMXYzSDl6IiBmaWxsPSIjZjhmYWZjIi8+PC9zdmc+">
<style>
  :root {
    --bg: #f4f6f8;
    --surface: #ffffff;
    --surface-subtle: #f8fafb;
    --ink: #111827;
    --ink-muted: #4b5563;
    --border: #d8e0e8;
    --border-strong: #c0ccd8;
    --accent: #0f4c5c;
    --accent-hover: #0b3a47;
    --accent-tint: #e8f2f5;
    --danger-bg: #fef2f2;
    --danger-border: #fecaca;
    --danger-ink: #991b1b;
    --warn-bg: #fffbeb;
    --warn-border: #fde68a;
    --warn-ink: #92400e;
    --open-bg: #eff6ff;
    --open-border: #bfdbfe;
    --open-ink: #1e40af;
    --radius: 8px;
    --ease: cubic-bezier(0.23, 1, 0.32, 1);
    --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
  }

  *, *::before, *::after { box-sizing: border-box; }
  [hidden] { display: none !important; }

  html, body {
    margin: 0;
    padding: 0;
    background: var(--bg);
    color: var(--ink);
    font-family: var(--font-sans);
    font-size: 14px;
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
  }

  .shell {
    max-width: 1180px;
    margin: 0 auto;
    padding: 24px 20px 48px;
  }

  .topbar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    padding-bottom: 18px;
    border-bottom: 1px solid var(--border);
    margin-bottom: 20px;
  }

  .brand {
    display: flex;
    align-items: center;
    gap: 12px;
  }

  .brand-mark {
    width: 34px;
    height: 34px;
    border-radius: 7px;
    background: var(--accent);
    color: #f8fafc;
    display: grid;
    place-items: center;
    font-weight: 700;
    font-size: 16px;
    letter-spacing: -0.02em;
    flex-shrink: 0;
  }

  .brand h1 {
    margin: 0;
    font-size: 18px;
    font-weight: 700;
    letter-spacing: -0.02em;
    line-height: 1.2;
  }

  .brand p {
    margin: 2px 0 0;
    font-size: 13px;
    color: var(--ink-muted);
  }

  .auth-panel {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 16px 18px;
    margin-bottom: 18px;
  }

  .auth-form {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-end;
    gap: 12px;
  }

  .field {
    display: flex;
    flex-direction: column;
    gap: 5px;
    flex: 1 1 280px;
    min-width: 0;
  }

  .field label {
    font-size: 12px;
    font-weight: 600;
    color: var(--ink-muted);
    letter-spacing: 0.01em;
  }

  .input, .select {
    height: 38px;
    padding: 0 12px;
    border: 1px solid var(--border-strong);
    border-radius: 6px;
    background: var(--surface);
    color: var(--ink);
    font-family: var(--font-mono);
    font-size: 13px;
    transition: border-color 140ms var(--ease), box-shadow 140ms var(--ease);
  }

  .select {
    font-family: var(--font-sans);
    font-weight: 500;
    min-width: 170px;
    cursor: pointer;
  }

  .input:focus-visible, .select:focus-visible, .btn:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: 2px;
  }

  .actions {
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
  }

  .btn {
    height: 38px;
    padding: 0 16px;
    border-radius: 6px;
    border: 1px solid transparent;
    font-family: var(--font-sans);
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
    transition: background-color 140ms var(--ease), border-color 140ms var(--ease), transform 90ms var(--ease);
  }

  .btn:active { transform: scale(0.98); }

  .btn-primary {
    background: var(--accent);
    color: #f8fafc;
  }

  .btn-primary:hover { background: var(--accent-hover); }

  .btn-secondary {
    background: var(--surface);
    color: var(--ink);
    border-color: var(--border-strong);
  }

  .btn-secondary:hover {
    background: var(--surface-subtle);
    border-color: var(--accent);
  }

  .btn:disabled {
    opacity: 0.55;
    cursor: not-allowed;
    transform: none;
  }

  .error-banner {
    background: var(--danger-bg);
    border: 1px solid var(--danger-border);
    color: var(--danger-ink);
    border-radius: var(--radius);
    padding: 12px 16px;
    font-size: 13px;
    font-weight: 500;
    margin-bottom: 18px;
  }

  .locked-note {
    background: var(--surface);
    border: 1px dashed var(--border-strong);
    border-radius: var(--radius);
    padding: 28px 20px;
    text-align: center;
    color: var(--ink-muted);
  }

  .locked-note strong {
    display: block;
    color: var(--ink);
    font-size: 15px;
    margin-bottom: 4px;
  }

  .metrics-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
    gap: 12px;
    margin-bottom: 20px;
  }

  .metric {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 14px 16px;
  }

  .metric-label {
    display: block;
    font-size: 12px;
    font-weight: 600;
    color: var(--ink-muted);
    margin-bottom: 6px;
  }

  .metric-value {
    display: block;
    font-size: 26px;
    font-weight: 700;
    letter-spacing: -0.02em;
    line-height: 1.15;
    font-variant-numeric: tabular-nums;
    color: var(--ink);
  }

  .metric-danger .metric-value { color: var(--danger-ink); }
  .metric-warn .metric-value { color: var(--warn-ink); }

  .table-panel {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    overflow: hidden;
  }

  .table-toolbar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 14px 16px;
    border-bottom: 1px solid var(--border);
    background: var(--surface-subtle);
  }

  .table-heading {
    display: flex;
    align-items: baseline;
    gap: 10px;
  }

  .table-heading h2 {
    margin: 0;
    font-size: 15px;
    font-weight: 700;
    letter-spacing: -0.01em;
  }

  .table-meta {
    font-size: 12px;
    color: var(--ink-muted);
  }

  .filter-group {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .filter-group label {
    font-size: 12px;
    font-weight: 600;
    color: var(--ink-muted);
  }

  .table-wrap {
    width: 100%;
    overflow-x: auto;
  }

  table {
    width: 100%;
    border-collapse: collapse;
    text-align: left;
    font-size: 13px;
  }

  thead th {
    padding: 10px 14px;
    font-size: 12px;
    font-weight: 600;
    color: var(--ink-muted);
    background: var(--surface);
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
  }

  tbody td {
    padding: 10px 14px;
    border-bottom: 1px solid var(--border);
    vertical-align: middle;
    white-space: nowrap;
  }

  tbody tr:last-child td { border-bottom: none; }
  tbody tr:hover { background: var(--surface-subtle); }

  .mono {
    font-family: var(--font-mono);
    font-size: 12.5px;
  }

  .num {
    font-variant-numeric: tabular-nums;
    font-family: var(--font-mono);
  }

  .badge {
    display: inline-block;
    padding: 2px 9px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 600;
    border: 1px solid transparent;
    line-height: 1.4;
  }

  .badge-exploited {
    background: var(--danger-bg);
    border-color: var(--danger-border);
    color: var(--danger-ink);
  }

  .badge-overdue {
    background: var(--warn-bg);
    border-color: var(--warn-border);
    color: var(--warn-ink);
  }

  .badge-open {
    background: var(--open-bg);
    border-color: var(--open-border);
    color: var(--open-ink);
  }

  .empty-state {
    padding: 28px 16px;
    text-align: center;
    color: var(--ink-muted);
    font-size: 13px;
    margin: 0;
  }

  @media (prefers-reduced-motion: reduce) {
    .btn, .input, .select { transition: none; }
    .btn:active { transform: none; }
  }
</style>
</head>
<body>
  <main class="shell">
    <header class="topbar">
      <div class="brand">
        <div class="brand-mark" aria-hidden="true">EX</div>
        <div>
          <h1>Exposure Operations Console</h1>
          <p>Fleet risk summary and active advisory exposures across package ecosystems</p>
        </div>
      </div>
    </header>

    <section class="auth-panel" aria-label="Operations authentication">
      <form id="auth-form" class="auth-form">
        <div class="field">
          <label for="dashboard-token">Operations bearer token</label>
          <input
            id="dashboard-token"
            data-testid="dashboard-token"
            class="input"
            type="text"
            autocomplete="off"
            spellcheck="false"
            placeholder="Paste ops token"
          >
        </div>
        <div class="actions">
          <button type="submit" data-testid="dashboard-open" class="btn btn-primary">Open fleet</button>
          <button type="button" id="dashboard-refresh" data-testid="dashboard-refresh" class="btn btn-secondary">Refresh</button>
        </div>
      </form>
    </section>

    <div id="dashboard-error" data-testid="dashboard-error" class="error-banner" role="alert" hidden></div>

    <section id="locked-state" class="locked-note">
      <strong>Operations token required</strong>
      Enter the ops bearer token and select Open fleet to inspect fleet risk and open exposures.
    </section>

    <section id="fleet-section" hidden>
      <div class="metrics-grid" aria-label="Fleet risk summary">
        <div class="metric">
          <span class="metric-label">Current day</span>
          <span class="metric-value" data-testid="summary-day"></span>
        </div>
        <div class="metric">
          <span class="metric-label">Open exposures</span>
          <span class="metric-value" data-testid="summary-open-exposures"></span>
        </div>
        <div class="metric metric-warn">
          <span class="metric-label">Overdue</span>
          <span class="metric-value" data-testid="summary-overdue"></span>
        </div>
        <div class="metric metric-danger">
          <span class="metric-label">Exploited open</span>
          <span class="metric-value" data-testid="summary-exploited-open"></span>
        </div>
        <div class="metric">
          <span class="metric-label">Total risk</span>
          <span class="metric-value" data-testid="summary-risk"></span>
        </div>
      </div>

      <div class="table-panel">
        <div class="table-toolbar">
          <div class="table-heading">
            <h2>Open exposures</h2>
            <span id="exposures-meta" class="table-meta"></span>
          </div>
          <div class="filter-group">
            <label for="exposures-ecosystem">Ecosystem</label>
            <select id="exposures-ecosystem" data-testid="exposures-ecosystem" class="select">
              <option value="">All ecosystems</option>
              <option value="plain">plain</option>
              <option value="wren">wren</option>
              <option value="heron">heron</option>
              <option value="crane">crane</option>
            </select>
          </div>
        </div>

        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Deployment</th>
                <th>Advisory</th>
                <th>Package</th>
                <th>Version</th>
                <th>Fix-by day</th>
                <th>State</th>
              </tr>
            </thead>
            <tbody id="exposures" data-testid="exposures"></tbody>
          </table>
        </div>
        <p id="exposures-empty" class="empty-state" hidden>No open exposures match the selected ecosystem.</p>
      </div>
    </section>
  </main>

<script>
(function () {
  "use strict";

  var formEl = document.getElementById("auth-form");
  var tokenInput = document.getElementById("dashboard-token");
  var refreshBtn = document.getElementById("dashboard-refresh");
  var errorEl = document.getElementById("dashboard-error");
  var lockedEl = document.getElementById("locked-state");
  var fleetEl = document.getElementById("fleet-section");
  var ecosystemSelect = document.getElementById("exposures-ecosystem");
  var exposuresBody = document.getElementById("exposures");
  var exposuresEmpty = document.getElementById("exposures-empty");
  var exposuresMeta = document.getElementById("exposures-meta");

  var summaryEls = {
    day: document.querySelector('[data-testid="summary-day"]'),
    open_exposures: document.querySelector('[data-testid="summary-open-exposures"]'),
    overdue: document.querySelector('[data-testid="summary-overdue"]'),
    exploited_open: document.querySelector('[data-testid="summary-exploited-open"]'),
    risk: document.querySelector('[data-testid="summary-risk"]')
  };

  var activeToken = "";
  var reqSeq = 0;

  function clearFleet() {
    fleetEl.hidden = true;
    exposuresBody.replaceChildren();
    exposuresEmpty.hidden = true;
    exposuresMeta.textContent = "";
    summaryEls.day.textContent = "";
    summaryEls.open_exposures.textContent = "";
    summaryEls.overdue.textContent = "";
    summaryEls.exploited_open.textContent = "";
    summaryEls.risk.textContent = "";
  }

  function showError(message) {
    activeToken = "";
    clearFleet();
    lockedEl.hidden = true;
    errorEl.textContent = message;
    errorEl.hidden = false;
  }

  function renderSummary(summary) {
    summaryEls.day.textContent = String(summary.day);
    summaryEls.open_exposures.textContent = String(summary.open_exposures);
    summaryEls.overdue.textContent = String(summary.overdue);
    summaryEls.exploited_open.textContent = String(summary.exploited_open);
    summaryEls.risk.textContent = String(summary.risk);
  }

  function renderExposures(payload) {
    var rows = Array.isArray(payload.exposures) ? payload.exposures.slice(0, 50) : [];
    var frag = document.createDocumentFragment();

    for (var i = 0; i < rows.length; i += 1) {
      var exp = rows[i];
      var key = exp.deployment_id + "/" + exp.advisory_id;
      var state = exp.exploited ? "exploited" : (exp.overdue ? "overdue" : "open");

      var tr = document.createElement("tr");
      tr.setAttribute("data-testid", "exposure-" + key);

      var tdDep = document.createElement("td");
      tdDep.className = "mono";
      tdDep.textContent = exp.deployment_id;
      tr.appendChild(tdDep);

      var tdAdv = document.createElement("td");
      tdAdv.className = "mono";
      tdAdv.textContent = exp.advisory_id;
      tr.appendChild(tdAdv);

      var tdPkg = document.createElement("td");
      tdPkg.className = "mono";
      tdPkg.setAttribute("data-testid", "exposure-" + key + "-package");
      tdPkg.textContent = exp.ecosystem + " " + exp.package;
      tr.appendChild(tdPkg);

      var tdVer = document.createElement("td");
      tdVer.className = "mono";
      tdVer.setAttribute("data-testid", "exposure-" + key + "-version");
      tdVer.textContent = exp.version;
      tr.appendChild(tdVer);

      var tdDue = document.createElement("td");
      tdDue.className = "num";
      tdDue.setAttribute("data-testid", "exposure-" + key + "-due");
      tdDue.textContent = String(exp.fix_by);
      tr.appendChild(tdDue);

      var tdState = document.createElement("td");
      var badge = document.createElement("span");
      badge.className = "badge badge-" + state;
      badge.setAttribute("data-testid", "exposure-" + key + "-state");
      badge.textContent = state;
      tdState.appendChild(badge);
      tr.appendChild(tdState);

      frag.appendChild(tr);
    }

    exposuresBody.replaceChildren(frag);
    exposuresEmpty.hidden = rows.length !== 0;
    exposuresMeta.textContent = payload.has_more
      ? "Showing first " + rows.length + " exposures"
      : rows.length + (rows.length === 1 ? " exposure" : " exposures");
  }

  async function fetchJson(path, token) {
    var resp = await fetch(path, {
      method: "GET",
      cache: "no-store",
      headers: { Authorization: "Bearer " + token }
    });
    var body = null;
    try {
      body = await resp.json();
    } catch (_err) {
      body = null;
    }
    return { status: resp.status, body: body };
  }

  function formatAuthError(res) {
    if (res.body && res.body.error && res.body.error.message) {
      return "Access denied (" + res.status + "): " + res.body.error.message;
    }
    if (res.status === 401) {
      return "Authentication failed: unknown or revoked token.";
    }
    if (res.status === 403) {
      return "Authorization failed: an ops token is required to open the dashboard.";
    }
    return "Unable to load fleet data (HTTP " + res.status + ").";
  }

  async function loadFleet(token) {
    var cleaned = (token || "").trim();
    var mySeq = ++reqSeq;

    if (!cleaned) {
      showError("An ops bearer token is required.");
      return;
    }

    var eco = ecosystemSelect.value;
    var expUrl = "/exposures?limit=50" + (eco ? "&ecosystem=" + encodeURIComponent(eco) : "");

    try {
      var results = await Promise.all([
        fetchJson("/summary", cleaned),
        fetchJson(expUrl, cleaned)
      ]);
      if (mySeq !== reqSeq) {
        return;
      }

      var sumRes = results[0];
      var expRes = results[1];

      if (sumRes.status !== 200) {
        showError(formatAuthError(sumRes));
        return;
      }
      if (expRes.status !== 200) {
        showError(formatAuthError(expRes));
        return;
      }

      activeToken = cleaned;
      errorEl.hidden = true;
      errorEl.textContent = "";
      lockedEl.hidden = true;
      renderSummary(sumRes.body);
      renderExposures(expRes.body);
      fleetEl.hidden = false;
    } catch (_err) {
      if (mySeq !== reqSeq) {
        return;
      }
      showError("Network error while contacting the Exposure API.");
    }
  }

  formEl.addEventListener("submit", function (event) {
    event.preventDefault();
    loadFleet(tokenInput.value);
  });

  refreshBtn.addEventListener("click", function () {
    loadFleet(activeToken || tokenInput.value);
  });

  ecosystemSelect.addEventListener("change", function () {
    if (activeToken) {
      loadFleet(activeToken);
    }
  });
})();
</script>
</body>
</html>
"""
