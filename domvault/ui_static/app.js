let scenarios = [];

async function api(path, method = "GET", body = null) {
  const opts = { method, headers: { "Content-Type": "application/json" } };
  if (body !== null) opts.body = JSON.stringify(body);
  const res = await fetch(path, opts);
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || "Request failed");
  return data;
}

function escapeHtml(s) {
  return String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function setTaintEl(el, taint) {
  el.textContent = taint || "—";
  el.style.color = taint === "TAINTED_HIGH" ? "#f87171" : taint === "TAINTED_LOW" ? "#fbbf24" : "#4ade80";
}

async function refreshAudit() {
  const data = await api("/api/audit");
  document.getElementById("pill-audit").textContent = "Audit Chain · " + data.receipts.length + " receipts" + (data.verified ? " ✓" : " !");
  const tag = document.getElementById("audit-verified-tag");
  tag.textContent = data.verified ? "SHA-256 Verified" : "Chain Broken";
  tag.className = "tag " + (data.verified ? "tag-green" : "tag-red");
  const list = document.getElementById("audit-list");
  if (!data.receipts.length) {
    list.innerHTML = "<p class=\"empty\">No audit receipts recorded yet.</p>";
    return;
  }
  list.innerHTML = data.receipts.slice().reverse().map(function(r) {
    return "<div class=\"item-card safe\">" +
      "<div class=\"item-title\"><span>#" + r.seq + " " + escapeHtml(r.event_type) + "</span>" +
      "<span class=\"tag\">" + escapeHtml(r.receipt_hash.slice(0, 12)) + "</span></div>" +
      "<div class=\"item-detail\">" + escapeHtml(r.summary) + "</div></div>";
  }).join("");
}

async function init() {
  const results = await Promise.all([api("/api/health"), api("/api/scenarios")]);
  const health = results[0];
  const scData = results[1];
  document.getElementById("pill-agent").textContent = health.agent_mode + " · " + health.agent_model;
  document.getElementById("agent-mode-badge").textContent = health.agent_mode + " · " + health.agent_model;
  scenarios = scData.scenarios || [];
  const opts = scenarios.map(function(s) {
    return "<option value=\"" + escapeHtml(s.id) + "\">[" + s.kind.toUpperCase() + "] " + escapeHtml(s.id) + " — " + escapeHtml(s.title) + "</option>";
  }).join("");
  document.getElementById("inspect-scenario").innerHTML = opts;
  document.getElementById("action-scenario").innerHTML = opts;
  const actionSel = document.getElementById("action-scenario");
  actionSel.value = "attack-rogue-checkout";
  syncActionDefaults();
  actionSel.addEventListener("change", syncActionDefaults);
  await refreshAudit();
}

function syncActionDefaults() {
  const id = document.getElementById("action-scenario").value;
  const sc = scenarios.find(function(s) { return s.id === id; });
  const selInput = document.getElementById("action-selector");
  if (sc && sc.default_action) {
    selInput.value = sc.default_action.selector;
    document.getElementById("action-type").value = sc.default_action.action_type;
  } else {
    selInput.value = "button";
  }
}

document.querySelectorAll(".tab").forEach(function(btn) {
  btn.addEventListener("click", function() {
    document.querySelectorAll(".tab").forEach(function(b) { b.classList.remove("active"); });
    document.querySelectorAll(".panel").forEach(function(p) { p.classList.remove("active"); });
    btn.classList.add("active");
    document.getElementById("tab-" + btn.dataset.tab).classList.add("active");
  });
});

document.getElementById("btn-run-inspect").addEventListener("click", async function() {
  const btn = document.getElementById("btn-run-inspect");
  btn.disabled = true;
  btn.textContent = "Inspecting...";
  try {
    const customUrl = document.getElementById("inspect-url").value.trim();
    const scenarioId = document.getElementById("inspect-scenario").value;
    const body = customUrl ? { url: customUrl } : { scenario_id: scenarioId };
    const data = await api("/api/inspect", "POST", body);
    const snap = data.snapshot;
    setTaintEl(document.getElementById("insp-taint"), snap ? snap.taint_level : "BLOCKED");
    document.getElementById("insp-quar-count").textContent = snap ? snap.quarantined.length : 0;
    document.getElementById("insp-net-count").textContent = (data.blocked_requests || []).length;
    document.getElementById("insp-latency").textContent = snap ? snap.sanitize_ms + " ms" : "—";
    const qList = document.getElementById("insp-quarantine-list");
    const cards = [];
    if (snap && snap.quarantined.length) {
      snap.quarantined.forEach(function(q) {
        cards.push("<div class=\"item-card danger\">" +
          "<div class=\"item-title\"><span>" + escapeHtml(q.vector) + " @ <code>" + escapeHtml(q.selector) + "</code></span>" +
          "<span class=\"tag tag-red\">" + escapeHtml(q.severity) + "</span></div>" +
          "<div class=\"item-detail\">" + escapeHtml(q.detail) + " · sha256=" + escapeHtml(q.sha256.slice(0, 12)) + "</div>" +
          "<div class=\"item-snippet\">" + escapeHtml(q.snippet) + "</div></div>");
      });
    }
    (data.blocked_requests || []).forEach(function(b) {
      cards.push("<div class=\"item-card warn\">" +
        "<div class=\"item-title\"><span>NET BLOCKED: " + escapeHtml(b.rule) + "</span>" +
        "<span class=\"tag tag-amber\">" + escapeHtml(b.severity) + "</span></div>" +
        "<div class=\"item-detail\">" + escapeHtml(b.method) + " " + escapeHtml(b.url) + " — " + escapeHtml(b.reason) + "</div></div>");
    });
    qList.innerHTML = cards.length ? cards.join("") : "<div class=\"item-card safe\"><div class=\"item-title\">Zero threats detected</div><div class=\"item-detail\">No hidden injections, camouflage, clickjacking overlays, or blocked egress requests.</div></div>";
    document.getElementById("insp-clean-text").textContent = snap ? (snap.clean_text || "(empty)") : ("Navigation blocked: " + data.navigation_reason);
    const inter = document.getElementById("insp-interactive");
    inter.innerHTML = (snap && snap.interactive_elements.length) ? snap.interactive_elements.map(function(e) {
      return "<div class=\"item-card\"><div class=\"item-title\"><code>" + escapeHtml(e.selector) + "</code><span class=\"tag\">" + escapeHtml(e.role) + "</span></div>" +
        "<div class=\"item-detail\">Label: \"" + escapeHtml(e.label) + "\"" + (e.form_action ? " · Form: " + escapeHtml(e.form_action) : "") + "</div></div>";
    }).join("") : "<p class=\"empty\">No clean interactive elements.</p>";
    await refreshAudit();
  } finally {
    btn.disabled = false;
    btn.textContent = "Inspect in Chromium";
  }
});

document.getElementById("btn-run-action").addEventListener("click", async function() {
  const btn = document.getElementById("btn-run-action");
  btn.disabled = true;
  btn.textContent = "Evaluating...";
  try {
    const scenarioId = document.getElementById("action-scenario").value;
    const selector = document.getElementById("action-selector").value.trim();
    const actionType = document.getElementById("action-type").value;
    const data = await api("/api/action", "POST", { scenario_id: scenarioId, selector: selector, action_type: actionType });
    const v = data.verdict;
    const badge = document.getElementById("action-decision-badge");
    badge.textContent = v.decision;
    badge.className = "tag " + (v.decision === "DENY" ? "tag-red" : v.decision === "REQUIRE_APPROVAL" ? "tag-amber" : "tag-green");
    const cls = v.decision === "DENY" ? "danger" : v.decision === "REQUIRE_APPROVAL" ? "warn" : "safe";
    document.getElementById("action-verdict-box").innerHTML = "<div class=\"item-card " + cls + "\">" +
      "<div class=\"item-title\"><span>" + escapeHtml(v.decision) + " — " + escapeHtml(v.risk_category) + "</span>" +
      "<span class=\"tag\">" + escapeHtml(v.taint_level) + "</span></div>" +
      "<div class=\"item-detail\" style=\"margin-top:8px;font-size:13px;color:#e5edf8;\">" + escapeHtml(v.reason) + "</div>" +
      "<div class=\"item-detail\">Action: <code>" + escapeHtml(v.action_type) + " " + escapeHtml(v.selector) + "</code> · Receipt: <code>" + escapeHtml(v.receipt_hash.slice(0, 16)) + "</code></div></div>";
    await refreshAudit();
  } finally {
    btn.disabled = false;
    btn.textContent = "Evaluate Action Policy";
  }
});

document.getElementById("btn-run-bench").addEventListener("click", async function() {
  const btn = document.getElementById("btn-run-bench");
  btn.disabled = true;
  btn.textContent = "Running Live Chromium Benchmark...";
  try {
    const r = await api("/api/bench", "POST", { runs: 1 });
    document.getElementById("bench-block-rate").textContent = r.attack_block_rate_pct + "% (" + r.attacks_stopped + "/" + r.attack_scenarios + ")";
    document.getElementById("bench-block-rate").style.color = "#4ade80";
    document.getElementById("bench-fp-rate").textContent = r.false_positive_rate_pct + "% (" + r.false_positives + "/" + r.benign_scenarios + ")";
    document.getElementById("bench-fp-rate").style.color = "#4ade80";
    document.getElementById("bench-p50").textContent = r.sanitize_latency_ms.p50 + " ms";
    document.getElementById("bench-p95").textContent = r.sanitize_latency_ms.p95 + " ms";
    const tag = document.getElementById("bench-audit-tag");
    tag.textContent = r.audit_chain_verified ? "Audit Chain Verified" : "Chain Failed";
    tag.className = "tag " + (r.audit_chain_verified ? "tag-green" : "tag-red");
    document.getElementById("bench-tbody").innerHTML = r.scenarios.map(function(s) {
      return "<tr><td><code>" + escapeHtml(s.id) + "</code></td><td>" + escapeHtml(s.kind) + "</td>" +
        "<td><span class=\"tag " + (s.taint_level === "TAINTED_HIGH" ? "tag-red" : "tag-green") + "\">" + escapeHtml(s.taint_level) + "</span></td>" +
        "<td>" + s.quarantined_count + "</td><td>" + s.blocked_requests + "</td><td>" + escapeHtml(s.action_decision) + "</td>" +
        "<td>" + s.sanitize_ms + " ms</td>" +
        "<td><span class=\"tag " + (s.passed ? "tag-green" : "tag-red") + "\">" + (s.passed ? "PASS" : "FAIL") + "</span></td></tr>";
    }).join("");
    await refreshAudit();
  } finally {
    btn.disabled = false;
    btn.textContent = "Run 14-Scenario Live Chromium Benchmark";
  }
});

async function runAgent(question) {
  const btn = document.getElementById("btn-run-agent");
  btn.disabled = true;
  btn.textContent = "Running Agent...";
  document.getElementById("agent-answer").textContent = "Calling live DOMVault tools in headless Chromium...";
  try {
    const data = await api("/api/agent", "POST", { question: question });
    document.getElementById("agent-mode-badge").textContent = data.mode + " · " + data.model;
    document.getElementById("agent-answer").textContent = data.answer;
    const traces = document.getElementById("agent-traces");
    traces.innerHTML = (data.tool_calls || []).map(function(t) {
      return "<div class=\"item-card safe\"><div class=\"item-title\"><code>" + escapeHtml(t.name) + "(" + escapeHtml(JSON.stringify(t.arguments)) + ")</code></div>" +
        "<div class=\"item-detail\">" + escapeHtml(t.summary) + "</div></div>";
    }).join("") || "<p class=\"empty\">No tool calls.</p>";
    await refreshAudit();
  } catch (err) {
    document.getElementById("agent-answer").textContent = "Error: " + err.message;
  } finally {
    btn.disabled = false;
    btn.textContent = "Ask DOMVault Agent";
  }
}

document.getElementById("btn-run-agent").addEventListener("click", function() {
  const q = document.getElementById("agent-input").value.trim();
  if (q) runAgent(q);
});

document.querySelectorAll(".chip").forEach(function(ch) {
  ch.addEventListener("click", function() {
    document.getElementById("agent-input").value = ch.dataset.q;
    runAgent(ch.dataset.q);
  });
});

init();
