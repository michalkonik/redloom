let currentMissionId = null;
let currentMode = "semi-autonomous";
let availableModels = [];

function selectTab(name) {
  document.querySelectorAll(".tabs button").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
  document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === "tab-" + name));
  if (name === "events") loadEvents();
}

function applyTemplate(prefix) {
  const input = document.getElementById("prompt-input");
  const target = document.getElementById("target-input").value.trim();
  input.value = prefix + (target || "<target>");
  input.focus();
}

async function setMode(mode) {
  currentMode = mode;
  document.getElementById("active-mode").textContent = mode;
  document.querySelectorAll("#mode-slider button").forEach((b) => b.classList.toggle("active", b.dataset.mode === mode));
  if (currentMissionId) {
    await fetch(`/api/missions/${currentMissionId}/mode`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ autonomy_mode: mode }),
    });
  }
}

function appendChat(role, text, extraHtml = "") {
  const stream = document.getElementById("chat-stream");
  const div = document.createElement("div");
  div.className = "msg " + role;
  div.innerHTML = `<div class="msg-meta">${role.toUpperCase()}</div><div>${escapeHtml(text)}</div>${extraHtml}`;
  stream.appendChild(div);
  stream.scrollTop = stream.scrollHeight;
}

function escapeHtml(s) {
  return String(s ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

async function sendPromptOrSteer() {
  const input = document.getElementById("prompt-input");
  const text = input.value.trim();
  if (!text) return;
  input.value = "";

  if (!currentMissionId) {
    const target = document.getElementById("target-input").value.trim();
    if (!target) {
      appendChat("system", "Please enter a target in the Target box first.");
      return;
    }
    const rawAllow = document.getElementById("allowlist-cidrs").value.trim();
    const parts = rawAllow ? rawAllow.split(",").map((x) => x.trim()).filter(Boolean) : [];
    const cidrs = parts.filter((x) => x.includes("/"));
    const hosts = parts.filter((x) => !x.includes("/"));
    appendChat("operator", text);
    const resp = await fetch("/api/missions", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        prompt: text,
        target,
        autonomy_mode: currentMode,
        cidrs,
        hosts,
      }),
    });
    const data = await resp.json();
    if (!resp.ok) {
      appendChat("system", "Failed to start mission: " + (data.detail || resp.status));
      return;
    }
    currentMissionId = data.mission_id;
    appendChat("system", `Mission ${currentMissionId} started in ${data.autonomy_mode} mode.`);
    refreshMission();
  } else {
    appendChat("operator", "[STEER] " + text);
    await fetch(`/api/missions/${currentMissionId}/steer`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message: text }),
    });
  }
}

async function controlMission(action) {
  if (!currentMissionId) return;
  const resp = await fetch(`/api/missions/${currentMissionId}/${action}`, { method: "POST" });
  const data = await resp.json();
  appendChat("system", `Mission ${action}: ${data.status || "ok"}`);
}

function renderApprovalCard(card) {
  const stream = document.getElementById("chat-stream");
  const div = document.createElement("div");
  div.className = "approval-card";
  div.id = `approval-${card.approval_id}`;
  div.innerHTML = `
    <div><strong>Approval Required (#${card.approval_id}) — ${escapeHtml(card.risk_level)}</strong></div>
    <div class="mono">${escapeHtml(card.action_summary)}</div>
    <div class="row">
      <button class="good" onclick="resolveApproval(${card.approval_id}, 'APPROVED')">Approve</button>
      <button onclick="resolveApproval(${card.approval_id}, 'SKIPPED')">Skip</button>
    </div>
  `;
  stream.appendChild(div);
  stream.scrollTop = stream.scrollHeight;
}

async function resolveApproval(approvalId, decision) {
  if (!currentMissionId) return;
  await fetch(`/api/missions/${currentMissionId}/approvals/${approvalId}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ decision }),
  });
  const el = document.getElementById(`approval-${approvalId}`);
  if (el) el.innerHTML = `<div><strong>Approval #${approvalId}: ${decision}</strong></div>`;
}

async function loadModels(refresh = false) {
  const resp = await fetch(`/api/models?refresh=${refresh ? "true" : "false"}`);
  const data = await resp.json();
  availableModels = data.models || [];
  const container = document.getElementById("model-roles-list");
  container.innerHTML = "";
  for (const role of data.valid_roles || []) {
    const cur = (data.roles || {})[role] || "";
    const options = availableModels.length
      ? availableModels.map((m) => `<option value="${escapeHtml(m.id)}" ${m.id === cur ? "selected" : ""}>${escapeHtml(m.id)} (${escapeHtml(m.status)})</option>`).join("")
      : `<option value="${escapeHtml(cur)}" selected>${escapeHtml(cur)}</option>`;
    const row = document.createElement("div");
    row.className = "row";
    row.style.marginBottom = "8px";
    row.innerHTML = `
      <label class="mono" style="width:140px;">${escapeHtml(role)}</label>
      <select style="flex:1;" onchange="assignRoleModel('${role}', this.value)">${options}</select>
    `;
    container.appendChild(row);
  }
}

async function assignRoleModel(role, modelId) {
  await fetch("/api/models/assign", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ role, model_id: modelId }),
  });
}

async function loadHealth() {
  const resp = await fetch("/api/health");
  const data = await resp.json();
  const mem = data.memory || {};
  const st = mem.state || "GREEN";
  const badge = document.getElementById("rg-badge");
  badge.className = `badge badge-${st}`;
  badge.textContent = `RAM: ${st}`;
  document.getElementById("ram-free").textContent = `${mem.available_gb ?? "--"} / ${mem.total_gb ?? "--"} GB`;
  if (data.is_first_run && !window._promptedFirstRun) {
    window._promptedFirstRun = true;
    openOnboardingModal();
  }
}

async function loadStartupDiagnostics() {
  const resp = await fetch("/api/diagnostics/startup");
  const data = await resp.json();
  if (data.needs_attention) {
    document.getElementById("diag-summary").textContent = data.summary;
    const container = document.getElementById("diag-proposals");
    container.innerHTML = "";
    for (const p of data.proposals || []) {
      const row = document.createElement("div");
      row.className = "proposal-row";
      row.innerHTML = `
        <div>
          <span class="badge badge-${p.severity === "CRITICAL" ? "RED" : "ORANGE"}">${escapeHtml(p.severity)}</span>
          <strong class="mono">${escapeHtml(p.config_path)}</strong>:
          <span class="mono">${escapeHtml(JSON.stringify(p.current_value))} &rarr; ${escapeHtml(JSON.stringify(p.proposed_value))}</span>
          — ${escapeHtml(p.reason)}
        </div>
        <button class="good" ${p.applied ? "disabled" : ""} onclick='applyProposal(${JSON.stringify(p)})'>
          ${p.applied ? "Applied" : "Apply (Backup)"}
        </button>
      `;
      container.appendChild(row);
    }
    document.getElementById("diag-banner").classList.add("visible");
  }
}

async function applyProposal(prop) {
  const resp = await fetch("/api/diagnostics/apply", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      proposal_id: prop.proposal_id,
      config_path: prop.config_path,
      proposed_value: prop.proposed_value,
    }),
  });
  if (resp.ok) {
    appendChat("system", `Applied config tuning: ${prop.config_path} = ${JSON.stringify(prop.proposed_value)} (backup saved).`);
    loadStartupDiagnostics();
  }
}

async function loadEvents() {
  const sev = document.getElementById("event-sev-filter").value;
  const qs = sev ? `?min_severity=${encodeURIComponent(sev)}` : "";
  const resp = await fetch("/api/events" + qs);
  const data = await resp.json();
  const tbody = document.getElementById("events-body");
  tbody.innerHTML = "";
  for (const ev of (data.events || []).slice().reverse()) {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td class="mono">${escapeHtml((ev.timestamp || "").slice(11, 19))}</td>
      <td><span class="badge badge-${ev.severity === "CRITICAL" ? "RED" : ev.severity === "ERROR" ? "ORANGE" : ev.severity === "WARNING" ? "YELLOW" : "info"}">${escapeHtml(ev.severity)}</span></td>
      <td class="mono">${escapeHtml(ev.event_code)}</td>
      <td>${escapeHtml(ev.message)}</td>
    `;
    tbody.appendChild(tr);
  }
}

async function refreshMission() {
  if (!currentMissionId) return;
  const resp = await fetch(`/api/missions/${currentMissionId}`);
  if (!resp.ok) return;
  const data = await resp.json();

  const ctxPct = data.context_window ? Math.round((data.context_tokens / data.context_window) * 100) : 0;
  document.getElementById("ctx-ram").textContent = `${ctxPct}%`;
  document.getElementById("compacts").textContent = String(data.compaction_count || 0);

  const hb = document.getElementById("hypotheses-body");
  hb.innerHTML = (data.hypotheses || []).map((h) => `
    <tr>
      <td class="mono">#${h.id}</td>
      <td class="mono">${escapeHtml(h.status)}</td>
      <td class="mono">${h.priority}</td>
      <td>${escapeHtml(h.title)}</td>
    </tr>
  `).join("");

  const tb = document.getElementById("tries-body");
  tb.innerHTML = (data.tries || []).map((t) => `
    <tr>
      <td class="mono">#${t.id}</td>
      <td class="mono">${escapeHtml(t.tool_name)}</td>
      <td class="mono">${escapeHtml(t.outcome_class)}</td>
      <td class="mono">${t.info_gain_score}</td>
      <td><span class="badge ${t.ratchet_decision === "KEEP" ? "badge-GREEN" : "badge-ORANGE"}">${escapeHtml(t.ratchet_decision)}</span></td>
      <td>${escapeHtml(t.lesson_learned)}</td>
    </tr>
  `).join("");

  const fl = document.getElementById("findings-list");
  if ((data.findings || []).length) {
    fl.innerHTML = data.findings.map((f) => `
      <div class="step-card" style="margin-bottom:8px;">
        <div><span class="badge badge-RED">${escapeHtml(f.tier)} / ${escapeHtml(f.severity)}</span> <strong>${escapeHtml(f.title)}</strong></div>
        <div class="mono">Asset: ${escapeHtml(f.affected_asset)} | Verifier: ${escapeHtml(f.verifier_type)} | ${escapeHtml(f.cve_cwe)}</div>
        <div>${escapeHtml(f.proof_summary)}</div>
      </div>
    `).join("");
  }
}

// --- Onboarding Modal ---
async function openOnboardingModal() {
  document.getElementById("onboarding-modal").classList.add("open");
  const resp = await fetch("/api/onboarding/status");
  const data = await resp.json();
  const d = data.diagnosis || {};
  const rec = (d.recommended_config || {}).llm || {};
  if (rec.base_url) document.getElementById("setup-llm-url").value = rec.base_url;
  if (rec.primary_model) document.getElementById("setup-primary-model").value = rec.primary_model;
  if (rec.utility_model) document.getElementById("setup-utility-model").value = rec.utility_model;
  document.getElementById("host-diag-summary").textContent =
    `Host: ${d.os_name} (${d.architecture}) | RAM: ${d.ram_available_gb}/${d.ram_total_gb} GB | ` +
    `Disk Free: ${d.disk_free_gb} GB | Docker Ready: ${d.docker_daemon_ready} | Kali Image: ${d.kali_image_present} | ` +
    `Tools: ${d.installed_count} installed, ${d.missing_count} missing`;
}

function closeOnboardingModal() {
  document.getElementById("onboarding-modal").classList.remove("open");
}

async function generateSetupPlan() {
  const resp = await fetch("/api/onboarding/plan", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      llm_base_url: document.getElementById("setup-llm-url").value.trim(),
      primary_model: document.getElementById("setup-primary-model").value.trim(),
      utility_model: document.getElementById("setup-utility-model").value.trim(),
    }),
  });
  const plan = await resp.json();
  renderSetupPlan(plan);
}

function renderSetupPlan(plan) {
  const container = document.getElementById("setup-plan-container");
  const warnHtml = (plan.warnings || []).map((w) => `<div style="color:var(--yellow);">Warning: ${escapeHtml(w)}</div>`).join("");
  const stepsHtml = (plan.steps || []).map((s) => `
    <div class="step-card" id="step-card-${escapeHtml(s.id)}">
      <div class="row" style="justify-content:space-between;">
        <strong>${escapeHtml(s.title)}</strong>
        <span class="badge badge-info">${escapeHtml(s.status)}</span>
      </div>
      <div class="mono" style="color:var(--muted);">${escapeHtml(s.command)}</div>
      <div class="row">
        <button class="primary" onclick="runSetupStep('${escapeHtml(s.id)}', false)">Run Step</button>
        <button onclick="runSetupStep('${escapeHtml(s.id)}', true)">Dry-Run</button>
        <button onclick="skipSetupStep('${escapeHtml(s.id)}')">Skip</button>
      </div>
      ${s.output_tail ? `<pre class="mono" style="margin:0;white-space:pre-wrap;">${escapeHtml(s.output_tail)}</pre>` : ""}
      ${s.ai_recovery_advice ? `<div style="color:var(--orange);">AI Troubleshooting: ${escapeHtml(s.ai_recovery_advice)}</div>` : ""}
    </div>
  `).join("");
  container.innerHTML = `<div class="msg agent">${escapeHtml(plan.summary)}</div>${warnHtml}${stepsHtml}`;
}

async function runSetupStep(stepId, dryRun) {
  const resp = await fetch("/api/onboarding/step", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ step_id: stepId, dry_run: dryRun }),
  });
  const step = await resp.json();
  const card = document.getElementById("step-card-" + stepId);
  if (card) {
    card.querySelector(".badge").textContent = step.status;
    const pre = document.createElement("pre");
    pre.className = "mono";
    pre.style.whiteSpace = "pre-wrap";
    pre.textContent = step.output_tail || step.status;
    card.appendChild(pre);
    if (step.ai_recovery_advice) {
      const adv = document.createElement("div");
      adv.style.color = "var(--orange)";
      adv.textContent = "AI Recovery: " + step.ai_recovery_advice;
      card.appendChild(adv);
    }
  }
}

async function skipSetupStep(stepId) {
  await fetch("/api/onboarding/step", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ step_id: stepId, skip: true }),
  });
  const card = document.getElementById("step-card-" + stepId);
  if (card) card.querySelector(".badge").textContent = "SKIPPED";
}

async function completeOnboarding() {
  await fetch("/api/onboarding/complete", { method: "POST" });
  closeOnboardingModal();
  appendChat("system", "First-run host setup completed and saved.");
  loadModels(true);
}

// --- WebSocket live updates ---
function connectWS() {
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  const ws = new WebSocket(`${proto}//${location.host}/ws`);
  ws.onmessage = (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.type === "approval_requested") renderApprovalCard(msg.payload);
    if (msg.type === "finding_verified") appendChat("agent", `PROVEN [${msg.payload.tier}/${msg.payload.severity}] ${msg.payload.title} on ${msg.payload.affected_asset}`);
    if (msg.type === "resource_alert") appendChat("system", `[RAM ${msg.payload.level}] ${msg.payload.message}`);
    if (msg.type === "mission_complete") appendChat("agent", `Mission ${msg.payload.status}: ${msg.payload.findings_count} verified finding(s) across ${msg.payload.tries_count} tries.`);
    if (msg.type === "try_recorded" || msg.type === "finding_verified" || msg.type === "mission_complete") refreshMission();
  };
  ws.onclose = () => setTimeout(connectWS, 3000);
}

loadHealth();
loadModels();
loadStartupDiagnostics();
connectWS();
setInterval(loadHealth, 5000);
setInterval(refreshMission, 4000);
