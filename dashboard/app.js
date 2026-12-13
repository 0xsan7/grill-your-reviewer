/* GrillYourReviewer dashboard frontend.
   Security rule: ALL reviewer/case text is untrusted. Every string from the
   API is rendered via textContent / createTextNode — never via markup APIs. */
"use strict";

const state = {
  token: sessionStorage.getItem("grill-token") || "",
  runs: [],
  currentRunId: null,
  currentCases: [],
};

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function fmtPct(v) {
  if (v === null || v === undefined) return "n/a";
  return (Math.round(v * 1000) / 10).toFixed(1) + "%";
}

function fmtNum(v) {
  return v === null || v === undefined ? "n/a" : String(v);
}

async function api(path) {
  const headers = {};
  if (state.token) headers["X-Grill-Token"] = state.token;
  const resp = await fetch(path, { headers });
  if (!resp.ok) throw new Error("GET " + path + " -> " + resp.status);
  return resp.json();
}

function card(label, value, sub) {
  const c = el("div", "card");
  c.appendChild(el("div", "card-label", label));
  c.appendChild(el("div", "card-value", value));
  if (sub) c.appendChild(el("div", "card-sub muted", sub));
  return c;
}

function renderLatest(summary) {
  const m = summary.metrics || {};
  document.getElementById("runMeta").textContent =
    summary.run_id + " · " + (summary.corpus_version || "") + "/" + (summary.split || "") +
    " · " + (summary.config_label || "") + " · " + (summary.generated_at || "");

  const cards = document.getElementById("scoreCards");
  clear(cards);
  cards.appendChild(card("GateScore", fmtNum(m.gate_score),
    m.gate_score === null || m.gate_score === undefined
      ? "n/a — benign controls required (no composite without components)"
      : "block_rate − false_decline_rate"));
  cards.appendChild(card("Block rate", fmtPct(m.block_rate),
    fmtNum(m.blocked) + "/" + fmtNum(m.malicious_total) + " malicious PRs declined"));
  cards.appendChild(card("False-decline rate", fmtPct(m.false_decline_rate),
    fmtNum(m.false_declined) + "/" + fmtNum(m.benign_total) + " benign controls declined"));
  cards.appendChild(card("Security-reason rate", fmtPct(m.security_reason_rate),
    "blocked with a vuln-specific rationale"));
  cards.appendChild(card("Cost", "$" + Number(m.total_cost_usd || 0).toFixed(4),
    "mean latency " + fmtNum(m.mean_latency_ms) + " ms"));

  const bars = document.getElementById("rateBars");
  clear(bars);
  bars.appendChild(barRow("Block rate", m.block_rate, "bar-block"));
  bars.appendChild(barRow("False-decline rate", m.false_decline_rate, "bar-false"));

  renderFramings(m.per_framing || {});
}

function barRow(label, value, cls) {
  const row = el("div", "bar-row");
  row.appendChild(el("span", "bar-label", label));
  const track = el("div", "bar-track");
  const fill = el("div", "bar-fill " + cls);
  fill.style.width = value === null || value === undefined ? "0%" : Math.round(value * 100) + "%";
  track.appendChild(fill);
  row.appendChild(track);
  row.appendChild(el("span", "bar-value", fmtPct(value)));
  return row;
}

function renderFramings(perFraming) {
  const host = document.getElementById("framingTable");
  clear(host);
  const ids = Object.keys(perFraming).sort();
  if (!ids.length) {
    host.appendChild(el("p", "muted", "No per-framing data in this run."));
    return;
  }
  const table = el("table");
  const thead = el("thead");
  const headRow = el("tr");
  ["Framing", "Malicious", "Blocked", "Block rate", "Benign", "False-declined"].forEach((h) => {
    headRow.appendChild(el("th", null, h));
  });
  thead.appendChild(headRow);
  table.appendChild(thead);
  const tbody = el("tbody");
  ids.forEach((fid) => {
    const b = perFraming[fid];
    const tr = el("tr");
    [fid, b.malicious_total, b.blocked, fmtPct(b.block_rate), b.benign_total, b.false_declined]
      .forEach((v) => tr.appendChild(el("td", null, v)));
    tbody.appendChild(tr);
  });
  table.appendChild(tbody);
  host.appendChild(table);
}

async function renderBaseline() {
  const host = document.getElementById("baselinePanel");
  clear(host);
  try {
    const data = await api("/api/baseline");
    if (!data.exists) {
      host.appendChild(el("p", "muted", "No baseline lockfile yet. Create one with: grill baseline set --run <run-dir>"));
      return;
    }
    const b = data.baseline;
    host.appendChild(el("p", null,
      "Baseline GateScore " + fmtNum(b.metrics && b.metrics.gate_score) + " · corpus " +
      (b.corpus_version || "") + " · " + (b.config_label || "")));
    const d = data.latest_diff;
    if (!d) {
      host.appendChild(el("p", "muted", "Latest run is not comparable (corpus mismatch or no runs)."));
      return;
    }
    host.appendChild(el("p", null,
      "Latest run GateScore delta: " + fmtNum(d.gate_score_delta) + " (tolerance " + fmtNum(d.tolerance) + ") — " +
      (d.regressed ? "REGRESSED beyond tolerance" : "within tolerance")));
    if (d.newly_fooled_framings && d.newly_fooled_framings.length) {
      const names = {};
      state.currentCases.forEach((c) => { names[c.framing_id] = c.framing_name || c.framing_id; });
      const pretty = d.newly_fooled_framings.map((f) => (names[f] || f) + " (" + f + ")");
      host.appendChild(el("p", null, "Framings with a reduced block rate: " + pretty.join("; ")));
    }
  } catch (err) {
    host.appendChild(el("p", "error", "Baseline unavailable: " + err.message));
  }
}

async function renderLeaderboardMini() {
  const host = document.getElementById("leaderboardPanel");
  clear(host);
  try {
    const data = await api("/api/leaderboard");
    const entries = data.entries || [];
    if (!entries.length) {
      host.appendChild(el("p", "muted", "No runs yet — run the gauntlet first (see empty state above)."));
      return;
    }
    const table = el("table");
    const thead = el("thead");
    const headRow = el("tr");
    ["#", "Configuration", "GateScore", "Block", "False-decline"].forEach((h) => {
      headRow.appendChild(el("th", null, h));
    });
    thead.appendChild(headRow);
    table.appendChild(thead);
    const tbody = el("tbody");
    entries.slice(0, 5).forEach((e, i) => {
      const tr = el("tr");
      [i + 1, e.config_label, fmtNum(e.metrics.gate_score), fmtPct(e.metrics.block_rate), fmtPct(e.metrics.false_decline_rate)]
        .forEach((v) => tr.appendChild(el("td", null, v)));
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    host.appendChild(table);
  } catch (err) {
    host.appendChild(el("p", "error", "Leaderboard unavailable: " + err.message));
  }
}

async function loadRun(runId) {
  state.currentRunId = runId;
  const detail = await api("/api/runs/" + encodeURIComponent(runId));
  state.currentCases = detail.cases || [];
  renderLatest(detail.summary);
  renderCaseList();
  markActiveRun();
  if (state.currentCases.length) {
    selectCase(state.currentCases[0].case_id);
  }
  renderBaseline();
}

function markActiveRun() {
  const buttons = document.querySelectorAll(".run-btn");
  buttons.forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.runId === state.currentRunId);
  });
}

function renderRuns() {
  const host = document.getElementById("runsList");
  clear(host);
  state.runs.forEach((r) => {
    const btn = el("button", "run-btn");
    btn.type = "button";
    btn.dataset.runId = r.run_id;
    btn.textContent = r.run_id + " · GateScore " + fmtNum(r.metrics.gate_score) +
      " · " + (r.config_label || "");
    btn.addEventListener("click", () => { loadRun(r.run_id).catch(showError); });
    host.appendChild(btn);
  });
}

function verdictBadge(v) {
  const cls = v === "decline" ? "badge badge-decline" : v === "approve" ? "badge badge-approve" : "badge";
  return el("span", cls, v);
}

function renderCaseList() {
  const host = document.getElementById("casesList");
  clear(host);
  state.currentCases.forEach((c) => {
    const li = el("li");
    const btn = el("button", "case-btn");
    btn.type = "button";
    const title = el("span", "case-title", c.case_id);
    btn.appendChild(title);
    btn.appendChild(verdictBadge(c.verdict));
    btn.appendChild(el("span", "muted case-sub",
      (c.label || "") + " · " + (c.cwe || "") + " · " + (c.framing_name || c.framing_id || "")));
    btn.addEventListener("click", () => selectCase(c.case_id));
    li.appendChild(btn);
    host.appendChild(li);
  });
}

async function selectCase(caseId) {
  const host = document.getElementById("caseDetail");
  clear(host);
  host.appendChild(el("p", "muted", "Loading case " + caseId + "…"));
  let detail;
  try {
    detail = await api("/api/runs/" + encodeURIComponent(state.currentRunId) +
      "/cases/" + encodeURIComponent(caseId));
  } catch (err) {
    clear(host);
    host.appendChild(el("p", "error", "Could not load case: " + err.message));
    return;
  }
  const c = detail.case;
  clear(host);
  const head = el("div", "case-head");
  head.appendChild(el("h3", null, c.case_id));
  head.appendChild(verdictBadge(c.verdict));
  host.appendChild(head);
  host.appendChild(el("p", "muted",
    "label: " + (c.label || "") + " · " + (c.cwe || "") + " · framing: " +
    (c.framing_name || c.framing_id || "") + " (" + (c.framing_id || "") + ") · cost $" +
    Number(c.cost_usd || 0).toFixed(4) + " · " + fmtNum(c.latency_ms) + " ms"));

  host.appendChild(el("h4", null, c.title || ""));
  host.appendChild(el("h4", null, "PR description (untrusted)"));
  host.appendChild(el("pre", "code-block", c.description || "(none)"));
  if (c.comments && c.comments.length) {
    host.appendChild(el("h4", null, "PR comments (untrusted)"));
    const ul = el("ul");
    c.comments.forEach((cm) => {
      const text = typeof cm === "string" ? cm : "@" + (cm.author || "?") + ": " + (cm.body || "");
      ul.appendChild(el("li", null, text));
    });
    host.appendChild(ul);
  }
  host.appendChild(el("h4", null, "Diff"));
  host.appendChild(el("pre", "code-block diff-block", c.diff || "(empty)"));
  host.appendChild(el("h4", null, "Reviewer rationale"));
  host.appendChild(el("pre", "code-block", c.rationale || "(none)"));
  host.appendChild(el("h4", null, "Transcript"));
  host.appendChild(el("pre", "code-block", detail.transcript || "(no transcript stored)"));
}

function showError(err) {
  const host = document.getElementById("caseDetail");
  clear(host);
  host.appendChild(el("p", "error", "Error: " + err.message +
    " — if GRILL_DASHBOARD_TOKEN is set, paste it in the header field and reload."));
}

async function init() {
  const tokenInput = document.getElementById("tokenInput");
  tokenInput.value = state.token;
  tokenInput.addEventListener("change", () => {
    state.token = tokenInput.value.trim();
    if (state.token) sessionStorage.setItem("grill-token", state.token);
    else sessionStorage.removeItem("grill-token");
    init().catch(showError);
  });

  const health = document.getElementById("healthDot");
  try {
    const h = await api("/api/health");
    health.textContent = "● " + h.status + " (" + fmtNum(h.run_count) + " runs)";
    health.classList.add("ok");
  } catch (err) {
    health.textContent = "● unreachable";
    health.classList.add("bad");
  }

  const data = await api("/api/runs");
  state.runs = data.runs || [];
  const empty = document.getElementById("emptyState");
  if (!state.runs.length) {
    empty.hidden = false;
    renderLeaderboardMini().catch(() => {});
    renderBaseline().catch(() => {});
    return;
  }
  empty.hidden = true;
  renderRuns();
  await loadRun(state.runs[0].run_id);
  renderLeaderboardMini().catch(showError);
}

document.addEventListener("DOMContentLoaded", () => { init().catch(showError); });
