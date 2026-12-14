let currentMissionId = null;
let currentMode = "autonomous";
let availableSkills = [];
let slashMenuFiltered = [];
let slashMenuActiveIdx = 0;
let availableModels = [];
let renderedTryIds = new Set();
let renderedApprovalIds = new Set();
let approvalSummaries = {};
let archState = { core: {}, tools: [], plan: [] };
let expandedTools = new Set();
let dossierState = { targets: [], total_targets: 0, total_verified_findings: 0, total_candidate_findings: 0, total_tools_run: 0 };
let collapsedDossiers = new Set();
let liveActivity = {
  phase: "IDLE",
  status: "IDLE",
  detail: "Ready. Enter target and objective below to start a security assessment.",
  step_num: 0,
  phase_elapsed_s: 0,
  mission_elapsed_s: 0,
  synced_at_ms: Date.now(),
};

function fmtClock(seconds) {
  const s = Math.max(0, Math.floor(seconds || 0));
  const hrs = Math.floor(s / 3600);
  const mins = Math.floor((s % 3600) / 60);
  const secs = s % 60;
  const pad = (n) => String(n).padStart(2, "0");
  return hrs > 0 ? `${pad(hrs)}:${pad(mins)}:${pad(secs)}` : `${pad(mins)}:${pad(secs)}`;
}

function nowTimeStr() {
  return new Date().toTimeString().slice(0, 8);
}

function escapeHtml(s) {
  return String(s ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

function selectTab(name) {
  document.querySelectorAll(".tabs button").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
  document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === "tab-" + name));
  if (name === "events") loadEvents();
  if (name === "architecture") loadArchitecture();
  if (name === "findings") loadFindingsDossier();
}

function initWorkspaceResizer() {
  const resizer = document.getElementById("workspace-resizer");
  const ws = document.querySelector(".workspace");
  if (!resizer || !ws) return;
  const saved = localStorage.getItem("bh_left_pane_pct");
  if (saved) ws.style.setProperty("--left-pane-width", saved);

  let dragging = false;
  resizer.addEventListener("mousedown", (e) => {
    dragging = true;
    resizer.classList.add("dragging");
    document.body.style.cursor = "col-resize";
    e.preventDefault();
  });
  window.addEventListener("mousemove", (e) => {
    if (!dragging) return;
    const rect = ws.getBoundingClientRect();
    if (rect.width <= 0) return;
    const pct = Math.min(72, Math.max(28, ((e.clientX - rect.left) / rect.width) * 100));
    const val = `${pct.toFixed(1)}%`;
    ws.style.setProperty("--left-pane-width", val);
    localStorage.setItem("bh_left_pane_pct", val);
  });
  window.addEventListener("mouseup", () => {
    if (!dragging) return;
    dragging = false;
    resizer.classList.remove("dragging");
    document.body.style.cursor = "";
  });
}

function isChatNearBottom() {
  const stream = document.getElementById("chat-stream");
  if (!stream) return true;
  return stream.scrollHeight - stream.scrollTop - stream.clientHeight < 120;
}

function scrollChatIfNearBottom(force = false) {
  const stream = document.getElementById("chat-stream");
  const btn = document.getElementById("btn-jump-latest");
  if (!stream) return;
  if (force || isChatNearBottom()) {
    stream.scrollTop = stream.scrollHeight;
    if (btn) btn.classList.remove("visible");
  } else if (btn) {
    btn.classList.add("visible");
  }
}

function jumpChatToBottom() {
  scrollChatIfNearBottom(true);
}

function initChatScrollWatcher() {
  const stream = document.getElementById("chat-stream");
  const btn = document.getElementById("btn-jump-latest");
  if (!stream || !btn) return;
  stream.addEventListener("scroll", () => {
    if (isChatNearBottom()) btn.classList.remove("visible");
  });
}

async function loadFindingsDossier() {
  try {
    const resp = await fetch("/api/findings");
    if (!resp.ok) return;
    dossierState = await resp.json();
    renderFindingsDossier();
  } catch (_err) {
    // ignore transient fetch errors
  }
}

function toggleDossierCard(targetKey) {
  if (collapsedDossiers.has(targetKey)) collapsedDossiers.delete(targetKey);
  else collapsedDossiers.add(targetKey);
  renderFindingsDossier();
}

async function exportFindingsMarkdown() {
  try {
    const resp = await fetch("/api/findings/export");
    const text = resp.ok ? await resp.text() : `Failed to export dossier (${resp.status})`;
    document.getElementById("artifact-title").textContent = "target_findings_dossier.md";
    document.getElementById("artifact-body").textContent = text;
    document.getElementById("artifact-modal").classList.add("open");
  } catch (err) {
    appendChat("error", "Failed to export findings: " + String(err));
  }
}

async function clearFindingsDossier() {
  try {
    const resp = await fetch("/api/findings/clear", { method: "POST" });
    if (resp.ok) {
      dossierState = await resp.json();
      collapsedDossiers.clear();
      renderFindingsDossier();
    }
  } catch (_err) {
    // ignore
  }
}

function renderFindingsDossier() {
  const listEl = document.getElementById("findings-list");
  if (!listEl) return;
  const targets = dossierState.targets || [];
  const totalTargets = dossierState.total_targets ?? targets.length;
  const totalVerified = dossierState.total_verified_findings ?? 0;
  const totalSignals = dossierState.total_candidate_findings ?? 0;
  const totalTools = dossierState.total_tools_run ?? 0;

  const setText = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = String(val); };
  setText("stat-targets", totalTargets);
  setText("stat-verified", totalVerified);
  setText("stat-signals", totalSignals);
  setText("stat-tools", totalTools);

  const fCnt = document.getElementById("cnt-findings");
  if (fCnt) {
    const badgeVal = totalVerified + totalSignals > 0 ? totalVerified + totalSignals : totalTargets;
    fCnt.textContent = String(badgeVal);
    fCnt.classList.toggle("alert", totalVerified > 0);
  }

  const filterEl = document.getElementById("findings-filter");
  const q = filterEl ? filterEl.value.trim().toLowerCase() : "";
  const filtered = q
    ? targets.filter((t) => JSON.stringify(t).toLowerCase().includes(q))
    : targets;

  if (!filtered.length) {
    listEl.innerHTML = `<div class="msg system">${
      targets.length
        ? "No documented targets match the current filter."
        : "No targets or findings documented yet. Run a LAN discovery, target investigation, or mission to populate this dossier incrementally."
    }</div>`;
    return;
  }

  const kindLabel = (k) => {
    if (k === "web_app") return "WEB APP";
    if (k === "device") return "DEVICE";
    if (k === "network") return "NETWORK";
    return "HOST";
  };

  listEl.innerHTML = filtered.map((t, idx) => {
    const tKey = String(t.target || "unknown");
    const isCollapsed = collapsedDossiers.has(tKey);
    const verified = t.verified_findings || [];
    const candidates = t.candidate_findings || [];
    const ports = t.ports || [];
    const endpoints = t.endpoints || [];
    const tools = t.tools_used || [];
    const ident = t.identity || {};
    const identEntries = Object.entries(ident).filter(([, v]) => v !== null && v !== undefined && String(v).trim() !== "");
    const updatedShort = String(t.last_updated || "").slice(11, 19);

    return `
      <div class="dossier-card ${verified.length ? "has-verified" : ""}">
        <div class="dossier-card-head" onclick="toggleDossierCard('${escapeHtml(tKey).replaceAll("'", "&#39;")}')">
          <div class="row" style="min-width:0; flex:1;">
            <span class="badge badge-info">${kindLabel(t.kind)}</span>
            <span class="dossier-target-title">${escapeHtml(tKey)}</span>
          </div>
          <div class="row" style="flex-shrink:0; gap:5px;">
            ${verified.length ? `<span class="badge badge-RED">${verified.length} VERIFIED</span>` : ""}
            ${candidates.length ? `<span class="badge badge-ORANGE">${candidates.length} SIGNALS</span>` : ""}
            ${ports.length ? `<span class="badge badge-GREEN">${ports.length} PORTS</span>` : ""}
            <span class="badge badge-muted">${tools.length} TOOLS</span>
            ${updatedShort ? `<span class="mono" style="font-size:10px;color:var(--muted);">${escapeHtml(updatedShort)}</span>` : ""}
            <span class="mono" style="color:var(--muted);">${isCollapsed ? "+" : "&minus;"}</span>
          </div>
        </div>
        ${isCollapsed ? "" : `
          <div class="dossier-card-body">
            ${identEntries.length ? `
              <div>
                <div class="dossier-section-title">Target Identity &amp; Metadata</div>
                <div class="dossier-kv-grid">
                  ${identEntries.map(([k, v]) => `<div class="dossier-kv"><span>${escapeHtml(k)}:</span><strong>${escapeHtml(v)}</strong></div>`).join("")}
                </div>
              </div>
            ` : ""}

            ${verified.length ? `
              <div>
                <div class="dossier-section-title">Verified Tier A/B Findings (${verified.length})</div>
                ${verified.map((f) => `
                  <div class="dossier-finding-item verified">
                    <div class="row" style="justify-content:space-between;">
                      <div><span class="badge badge-RED">${escapeHtml(f.tier || "A")} / ${escapeHtml(f.severity || "HIGH")}</span> <strong>${escapeHtml(f.title || "")}</strong></div>
                      ${f.cve_cwe ? `<span class="mono" style="color:var(--muted);">${escapeHtml(f.cve_cwe)}</span>` : ""}
                    </div>
                    <div class="mono" style="font-size:11px;color:var(--muted);">Asset: ${escapeHtml(f.affected_asset || tKey)} | Verifier: ${escapeHtml(f.verifier_type || "deterministic")}</div>
                    <div>${escapeHtml(f.proof_summary || "")}</div>
                  </div>
                `).join("")}
              </div>
            ` : ""}

            ${candidates.length ? `
              <div>
                <div class="dossier-section-title">Observed Signals &amp; Candidate Findings (${candidates.length})</div>
                ${candidates.map((c) => `
                  <div class="dossier-finding-item">
                    <div class="row" style="justify-content:space-between;">
                      <div><span class="badge badge-ORANGE">${escapeHtml(c.severity || "INFO")}</span> <strong>${escapeHtml(c.title || "")}</strong></div>
                      <span class="badge badge-muted">${escapeHtml(c.tool || "")}</span>
                    </div>
                    ${c.evidence ? `<div class="mono" style="font-size:11px;color:var(--muted);">${escapeHtml(c.evidence)}</div>` : ""}
                  </div>
                `).join("")}
              </div>
            ` : ""}

            ${ports.length ? `
              <div>
                <div class="dossier-section-title">Open Ports &amp; Services (${ports.length})</div>
                <div class="port-pill-list">
                  ${ports.map((p) => `<span class="port-pill">${escapeHtml(p.port)}/${escapeHtml(p.proto || "tcp")} ${escapeHtml(p.service || "")}${p.version ? ` (${escapeHtml(p.version)})` : ""}</span>`).join("")}
                </div>
              </div>
            ` : ""}

            ${endpoints.length ? `
              <div>
                <div class="dossier-section-title">Discovered Endpoints (${endpoints.length})</div>
                <div class="mono" style="font-size:11px;display:flex;flex-direction:column;gap:2px;">
                  ${endpoints.slice(0, 25).map((ep) => `<div>&bull; ${escapeHtml(ep)}</div>`).join("")}
                  ${endpoints.length > 25 ? `<div style="color:var(--muted);">...and ${endpoints.length - 25} more</div>` : ""}
                </div>
              </div>
            ` : ""}

            <div>
              <div class="dossier-section-title">Tools Used (${tools.length})</div>
              ${tools.length ? tools.slice().reverse().map((tr, tIdx) => {
                const argsStr = Array.isArray(tr.args) && tr.args.length ? tr.args.join(" ") : "";
                const preId = `dos-pre-${idx}-${tIdx}`;
                const isErr = tr.status === "ERROR";
                return `
                  <div class="dossier-tool-row">
                    <div class="row" style="justify-content:space-between;">
                      <div class="row" style="gap:6px;">
                        <strong class="mono">${escapeHtml(tr.tool)}</strong>
                        <span class="badge ${isErr ? "badge-RED" : "badge-GREEN"}">${escapeHtml(tr.status || "DONE")}</span>
                        <span class="mono" style="color:var(--muted);">${Number(tr.duration_s || 0).toFixed(1)}s</span>
                        ${tr.timestamp ? `<span class="mono" style="font-size:10px;color:var(--muted);">${escapeHtml(String(tr.timestamp).slice(11, 19))}</span>` : ""}
                      </div>
                      ${tr.stdout_excerpt ? `<button class="small" onclick="const el=document.getElementById('${preId}'); el.style.display=el.style.display==='none'?'block':'none';">Output</button>` : ""}
                    </div>
                    ${argsStr ? `<div class="mono" style="font-size:11px;color:var(--muted);">Args: ${escapeHtml(argsStr)}</div>` : ""}
                    ${tr.summary ? `<div style="font-size:12px;">${escapeHtml(tr.summary)}</div>` : ""}
                    ${tr.stdout_excerpt ? `<pre id="${preId}" class="dossier-tool-pre mono" style="display:none;">${escapeHtml(tr.stdout_excerpt)}</pre>` : ""}
                  </div>
                `;
              }).join("") : `<div style="color:var(--muted);">Discovered passively (no active tools run against this target yet).</div>`}
            </div>
          </div>
        `}
      </div>
    `;
  }).join("");
}

async function loadArchitecture(refresh = false) {
  try {
    const url = refresh ? "/api/architecture?refresh=true" : "/api/architecture";
    const resp = await fetch(url);
    if (!resp.ok) return;
    archState = await resp.json();
    renderArchitecture();
  } catch (_err) {
    // ignore transient fetch errors
  }
}

function toggleToolBlock(toolName) {
  if (expandedTools.has(toolName)) expandedTools.delete(toolName);
  else expandedTools.add(toolName);
  renderArchitecture();
}

function setArchToolState(toolName, patch) {
  if (!archState.tools || !archState.tools.length) return;
  const key = String(toolName || "").toLowerCase();
  let matched = false;
  for (const t of archState.tools) {
    const aliases = Array.isArray(t.aliases) ? t.aliases.map((a) => String(a).toLowerCase()) : [];
    if (t.tool.toLowerCase() === key || aliases.includes(key)) {
      Object.assign(t, patch);
      matched = true;
    } else if (patch.status === "RUNNING" && t.status === "RUNNING") {
      t.status = t.run_count > 0 ? "COMPLETED" : "READY";
      t.active_detail = "";
    }
  }
  if (matched) {
    if (patch.status === "RUNNING") {
      archState.core.active_tool = key;
      archState.core.active_phase = "EXECUTING_TOOL";
      if (Array.isArray(archState.attack_types)) {
        for (const a of archState.attack_types) {
          const mapped = [...(a.tools || []), ...(a.ai_harnesses || [])].map((x) => String(x).toLowerCase());
          if (mapped.includes(key) || (key === "strixctl" && mapped.includes("strix"))) {
            a.status = "RUNNING";
            a.active_tool = key;
          } else if (a.status === "RUNNING") {
            a.status = "COMPLETED";
            a.active_tool = "";
          }
        }
      }
    } else if (archState.core.active_tool === key) {
      archState.core.active_tool = "";
    }
    renderArchitecture();
  }
}

function renderArchitecture() {
  const coreEl = document.getElementById("arch-core-diagram");
  const toolsEl = document.getElementById("arch-tools-diagram");
  const planEl = document.getElementById("arch-plan-timeline");
  const targetBadge = document.getElementById("arch-plan-target");
  const cntBadge = document.getElementById("cnt-arch-active");
  if (!coreEl || !toolsEl || !planEl) return;

  const core = archState.core || {};
  const tools = archState.tools || [];
  const plan = archState.plan || [];
  const phase = String(core.active_phase || "IDLE").toUpperCase();
  const isLlmActive = ["PLANNING_LLM", "REPORTING", "SELECTING_HYPOTHESIS"].includes(phase);
  const activeTool = core.active_tool || "";
  const activeCount = tools.filter((t) => t.status === "RUNNING").length;

  if (cntBadge) {
    cntBadge.textContent = activeCount > 0 ? `${activeCount} LIVE` : `${tools.filter((t) => t.ready).length}`;
    cntBadge.classList.toggle("alert", activeCount > 0);
  }
  if (targetBadge) {
    if (core.target) {
      targetBadge.className = "badge badge-info";
      targetBadge.textContent = core.target;
    } else {
      targetBadge.className = "badge badge-muted";
      targetBadge.textContent = "No active target";
    }
  }

  coreEl.innerHTML = `
    <div class="arch-core-row">
      <div class="arch-node">
        <div class="arch-node-title"><span>Operator Chat</span><span class="badge badge-info">127.0.0.1</span></div>
        <div class="arch-node-sub">Natural-language requests, live steering &amp; approvals</div>
      </div>
      <div class="arch-arrow">&rarr;</div>
      <div class="arch-node ${isLlmActive ? "active-llm" : ""}">
        <div class="arch-node-title">
          <span>ReAct Agent Core</span>
          <span class="badge ${isLlmActive ? "badge-info" : activeTool ? "badge-GREEN" : "badge-muted"}">${escapeHtml(phase.replaceAll("_", " "))}</span>
        </div>
        <div class="arch-node-sub mono">LLM: ${escapeHtml(core.orchestrator_model || "local llama-swap")}</div>
      </div>
      <div class="arch-arrow">&rarr;</div>
      <div class="arch-node">
        <div class="arch-node-title">
          <span>Safety Bus</span>
          <span class="badge badge-${escapeHtml(core.ram_state || "GREEN")}">RAM ${escapeHtml(core.ram_state || "GREEN")}</span>
        </div>
        <div class="arch-node-sub">ScopeGuard allowlist + non-destructive policy</div>
      </div>
    </div>
    <div class="arch-bus ${activeTool ? "active" : ""}">
      ${activeTool ? `&darr; ACTIVE TOOL EXECUTION: ${escapeHtml(activeTool)} &darr;` : "&darr; Tool Execution Bus (click any tool block for details) &darr;"}
    </div>
  `;

  // Group tools by category
  const groups = {};
  for (const t of tools) {
    const cat = t.category || "Tools";
    if (!groups[cat]) groups[cat] = [];
    groups[cat].push(t);
  }

  toolsEl.innerHTML = Object.entries(groups).map(([cat, list]) => {
    const readyN = list.filter((x) => x.ready).length;
    const brokenN = list.filter((x) => (x.health_status || x.status) === "BROKEN").length;
    const brokenSuffix = brokenN > 0 ? `, <span style="color:var(--red);">${brokenN} broken</span>` : "";
    return `
    <div class="arch-group">
      <div class="arch-group-title">${escapeHtml(cat)} (${readyN}/${list.length} ready${brokenSuffix})</div>
      <div class="arch-tool-grid">
        ${list.map((t) => {
          const st = t.status || (t.ready ? "READY" : "MISSING");
          const badgeCls =
            st === "RUNNING" ? "badge-GREEN" :
            st === "PLANNED" ? "badge-YELLOW" :
            st === "COMPLETED" || st === "DONE" ? "badge-info" :
            st === "BROKEN" || st === "ERROR" ? "badge-RED" : "badge-muted";
          const exp = expandedTools.has(t.tool);
          const isHarness = Boolean(t.is_ai_harness);
          const kindBadge = isHarness
            ? `<span class="badge badge-harness">AI HARNESS</span>`
            : t.kind === "native_probe"
              ? `<span class="badge badge-probe">NATIVE</span>`
              : `<span class="badge badge-cli">TOOL</span>`;
          const brokenErr = st === "BROKEN" && t.health_error
            ? `<div class="tool-block-broken-err">${escapeHtml(t.health_error)}</div>`
            : "";
          return `
            <div class="tool-block status-${escapeHtml(st)} ${isHarness ? "is-ai-harness" : ""} ${exp ? "expanded" : ""}" onclick="toggleToolBlock('${escapeHtml(t.tool)}')">
              <div class="tool-block-head">
                <span class="tool-block-name">${escapeHtml(t.tool)}</span>
                <span class="row" style="gap:4px;">${kindBadge}<span class="badge ${badgeCls}">${st === "RUNNING" ? "ACTIVE" : escapeHtml(st)}</span></span>
              </div>
              ${t.specialization ? `<div class="tool-block-spec">${isHarness ? "<strong>Specialization:</strong> " : ""}${escapeHtml(t.specialization)}</div>` : ""}
              ${t.active_detail && st === "RUNNING" ? `<div class="tool-block-live">${escapeHtml(t.active_detail)}</div>` : ""}
              ${brokenErr}
              <div class="tool-block-desc">${escapeHtml(t.description || "")}</div>
              ${(t.run_count > 0 || exp) ? `
                <div class="tool-block-foot">
                  <span>${t.run_count > 0 ? `runs: ${t.run_count}${t.last_duration_s != null ? ` (${t.last_duration_s}s)` : ""}` : `risk: ${escapeHtml(t.risk_level || "LOW")}`}</span>
                  <span>${escapeHtml(t.last_target || "")}</span>
                </div>
              ` : ""}
              ${exp && t.last_summary ? `<div class="mono" style="font-size:10px;color:var(--text);border-top:1px solid var(--border);padding-top:4px;">${escapeHtml(t.last_summary)}</div>` : ""}
            </div>
          `;
        }).join("")}
      </div>
    </div>
  `;
  }).join("");

  renderAttackTypes();

  if (!plan.length) {
    planEl.innerHTML = `<div class="msg system">No active plan yet. Ask the agent to discover your LAN or investigate a target in chat.</div>`;
  } else {
    planEl.innerHTML = plan.map((s) => {
      const st = String(s.status || "PLANNED").toUpperCase();
      const bCls =
        st === "DONE" ? "badge-GREEN" :
        st === "RUNNING" ? "badge-info" :
        st === "ADAPTED" ? "badge-YELLOW" :
        st === "ERROR" ? "badge-RED" : "badge-muted";
      const argsStr = Array.isArray(s.args) && s.args.length ? ` ${s.args.join(" ")}` : "";
      return `
        <div class="plan-step st-${escapeHtml(st)}">
          <div class="plan-step-num">#${escapeHtml(s.step)}</div>
          <div class="plan-step-body">
            <div class="row" style="justify-content:space-between;">
              <div class="row">
                <strong class="mono">${escapeHtml(s.tool)}</strong>
                <span class="badge ${bCls}">${escapeHtml(st)}</span>
                ${s.adapted ? `<span class="badge badge-YELLOW">DYNAMIC PIVOT</span>` : ""}
              </div>
              <span class="mono" style="color:var(--muted);">${s.duration_s != null ? `${s.duration_s}s` : escapeHtml(s.target || "")}</span>
            </div>
            <div class="mono" style="font-size:11px;color:var(--muted);">${escapeHtml(s.target || "")}${escapeHtml(argsStr)}</div>
            ${s.rationale ? `<div style="font-size:12px;">${escapeHtml(s.rationale)}</div>` : ""}
          </div>
        </div>
      `;
    }).join("");
  }
}

function renderAttackTypes() {
  const container = document.getElementById("attacks-catalog-list");
  const cntBadge = document.getElementById("cnt-attacks-active");
  const filterInput = document.getElementById("attacks-filter");
  if (!container) return;

  const attacks = Array.isArray(archState.attack_types) ? archState.attack_types : [];
  const runningCnt = attacks.filter((a) => a.status === "RUNNING").length;
  const plannedCnt = attacks.filter((a) => a.status === "PLANNED").length;
  if (cntBadge) {
    cntBadge.textContent = runningCnt > 0 ? `${runningCnt} LIVE` : plannedCnt > 0 ? `${plannedCnt} PLAN` : `${attacks.length}`;
    cntBadge.classList.toggle("alert", runningCnt > 0);
  }
  if (!attacks.length) {
    container.innerHTML = `<div class="msg system">No attack types loaded yet. Click Refresh to load the live catalog.</div>`;
    return;
  }

  const q = (filterInput ? filterInput.value : "").trim().toLowerCase();
  const filtered = q
    ? attacks.filter((a) => {
        const hay = [
          a.name,
          a.category,
          a.description,
          a.bounty_impact,
          ...(a.suitable_targets || []),
          ...(a.tools || []),
          ...(a.ai_harnesses || []),
        ].join(" ").toLowerCase();
        return hay.includes(q);
      })
    : attacks;

  if (!filtered.length) {
    container.innerHTML = `<div class="msg system">No attack types match "${escapeHtml(q)}".</div>`;
    return;
  }

  const groups = {};
  for (const a of filtered) {
    const cat = a.category || "Security Assessments";
    if (!groups[cat]) groups[cat] = [];
    groups[cat].push(a);
  }

  container.innerHTML = Object.entries(groups).map(([cat, list]) => `
    <div class="attack-group">
      <div class="attack-group-title">${escapeHtml(cat)} (${list.length})</div>
      <div class="attack-grid">
        ${list.map((a) => {
          const st = String(a.status || "IDLE").toUpperCase();
          const stBadge =
            st === "RUNNING" ? `<span class="badge badge-GREEN">EXECUTING NOW${a.active_tool ? `: ${escapeHtml(a.active_tool)}` : ""}</span>` :
            st === "PLANNED" ? `<span class="badge badge-YELLOW">PLANNED</span>` :
            st === "COMPLETED" ? `<span class="badge badge-info">TESTED</span>` :
            `<span class="badge badge-muted">READY</span>`;
          const targetsHtml = (a.suitable_targets || []).map((t) => `<span class="target-chip">${escapeHtml(t)}</span>`).join("");
          const harnessesHtml = (a.ai_harnesses || []).map((h) => `<span class="harness-chip">${escapeHtml(h)}</span>`).join("");
          const toolsHtml = (a.tools || []).map((t) => `<span class="tool-chip">${escapeHtml(t)}</span>`).join("");
          return `
            <div class="attack-card status-${escapeHtml(st)}">
              <div class="attack-card-head">
                <div class="attack-card-title">${escapeHtml(a.name)}</div>
                ${stBadge}
              </div>
              <div class="attack-card-desc">${escapeHtml(a.description || "")}</div>
              <div class="attack-chips-row">
                <span class="attack-chip-label">Targets:</span>
                ${targetsHtml}
              </div>
              ${harnessesHtml ? `
                <div class="attack-chips-row">
                  <span class="attack-chip-label">AI Harnesses:</span>
                  ${harnessesHtml}
                </div>
              ` : ""}
              ${toolsHtml ? `
                <div class="attack-chips-row">
                  <span class="attack-chip-label">Tools:</span>
                  ${toolsHtml}
                </div>
              ` : ""}
              ${a.bounty_impact ? `<div class="attack-impact"><strong>Bounty Impact:</strong> ${escapeHtml(a.bounty_impact)}</div>` : ""}
            </div>
          `;
        }).join("")}
      </div>
    </div>
  `).join("");
}

function setDetectedTarget(target) {
  const wrap = document.getElementById("active-target-wrap");
  const pill = document.getElementById("detected-target-pill");
  if (!pill) return;
  if (target) {
    if (wrap) wrap.style.display = "inline-flex";
    pill.className = "badge badge-info";
    pill.textContent = target;
  } else {
    if (wrap) wrap.style.display = "none";
    pill.textContent = "";
  }
}

function openModesInfoModal() {
  const m = document.getElementById("modes-info-modal");
  if (m) m.classList.add("open");
}

function closeModesInfoModal() {
  const m = document.getElementById("modes-info-modal");
  if (m) m.classList.remove("open");
}

async function loadSkills() {
  try {
    const resp = await fetch("/api/skills");
    if (!resp.ok) return;
    const data = await resp.json();
    availableSkills = Array.isArray(data.skills) ? data.skills : [];
  } catch (_err) {
    // ignore transient errors
  }
}

function closeSlashMenu() {
  const menu = document.getElementById("slash-menu");
  if (menu) menu.classList.remove("open");
  slashMenuFiltered = [];
  slashMenuActiveIdx = 0;
}

function renderSlashMenu() {
  const menu = document.getElementById("slash-menu");
  if (!menu) return;
  if (!slashMenuFiltered.length) {
    menu.classList.remove("open");
    return;
  }
  menu.innerHTML = slashMenuFiltered
    .map(
      (sk, idx) => `
      <div class="slash-item ${idx === slashMenuActiveIdx ? "active" : ""}" role="option"
           onmousedown="event.preventDefault(); selectSlashSkill(${idx});">
        <div class="slash-item-cmd">${escapeHtml(sk.command)}</div>
        <div class="slash-item-desc">${escapeHtml(sk.description || sk.name)}</div>
      </div>`
    )
    .join("");
  menu.classList.add("open");
}

function selectSlashSkill(idx) {
  const sk = slashMenuFiltered[idx];
  const input = document.getElementById("prompt-input");
  if (!sk || !input) return;
  input.value = `${sk.command} `;
  input.focus();
  closeSlashMenu();
}

function handlePromptInput() {
  const input = document.getElementById("prompt-input");
  if (!input) return;
  const val = input.value;
  // Show slash-command autocomplete only when typing the leading /command token (before first space)
  if (val.startsWith("/") && !val.includes(" ")) {
    const q = val.toLowerCase();
    slashMenuFiltered = availableSkills.filter(
      (sk) => sk.command.toLowerCase().startsWith(q) || (sk.description || "").toLowerCase().includes(q.slice(1))
    );
    slashMenuActiveIdx = 0;
    renderSlashMenu();
  } else {
    closeSlashMenu();
  }
}

function handlePromptKeydown(event) {
  const menu = document.getElementById("slash-menu");
  const isOpen = menu && menu.classList.contains("open") && slashMenuFiltered.length > 0;
  if (isOpen) {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      slashMenuActiveIdx = (slashMenuActiveIdx + 1) % slashMenuFiltered.length;
      renderSlashMenu();
      return;
    }
    if (event.key === "ArrowUp") {
      event.preventDefault();
      slashMenuActiveIdx = (slashMenuActiveIdx - 1 + slashMenuFiltered.length) % slashMenuFiltered.length;
      renderSlashMenu();
      return;
    }
    if (event.key === "Tab" || event.key === "Enter") {
      event.preventDefault();
      selectSlashSkill(slashMenuActiveIdx);
      return;
    }
    if (event.key === "Escape") {
      event.preventDefault();
      closeSlashMenu();
      return;
    }
  }
  if (event.key === "Enter") {
    sendPromptOrSteer();
  }
}

function applyTemplate(prefix) {
  const input = document.getElementById("prompt-input");
  input.value = prefix;
  input.focus();
}

async function setMode(mode, notifyBackend = true) {
  currentMode = mode;
  document.getElementById("active-mode").textContent = mode;
  document.querySelectorAll("#mode-slider button").forEach((b) => b.classList.toggle("active", b.dataset.mode === mode));
  if (notifyBackend && currentMissionId) {
    const resp = await fetch(`/api/missions/${currentMissionId}/mode`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ autonomy_mode: mode }),
    });
    const data = await resp.json();
    const autoCount = (data.auto_resolved_approvals || []).length;
    appendChat(
      "system",
      `Autonomy mode switched live to ${mode}` +
        (autoCount > 0 ? ` (auto-approved ${autoCount} pending approval(s) and resumed).` : ".")
    );
  }
}

function updateActivityBar(act) {
  if (!act) return;
  liveActivity = { ...liveActivity, ...act, synced_at_ms: Date.now() };
  const phase = String(liveActivity.phase || liveActivity.status || "IDLE").toUpperCase();
  const status = String(liveActivity.status || phase).toUpperCase();
  const bar = document.getElementById("activity-bar");
  const dot = document.getElementById("activity-dot");
  const pill = document.getElementById("activity-phase");
  const detail = document.getElementById("activity-detail");

  let visual = "idle";
  let badgeClass = "badge-muted";
  if (["PLANNING_LLM", "EXECUTING_TOOL", "EVALUATING", "SELECTING_HYPOTHESIS", "REPORTING", "RUNNING", "STOPPING"].includes(phase)) {
    visual = "working";
    badgeClass = "badge-GREEN";
  } else if (phase === "AWAITING_APPROVAL") {
    visual = "waiting";
    badgeClass = "badge-YELLOW";
  } else if (phase === "WAITING_RAM") {
    visual = "error";
    badgeClass = "badge-RED";
  } else if (phase === "PAUSED") {
    visual = "paused";
    badgeClass = "badge-info";
  } else if (["PAUSED_LOW_RAM", "FAILED"].includes(phase) || status === "FAILED") {
    visual = "error";
    badgeClass = "badge-RED";
  } else if (phase === "COMPLETE") {
    visual = "idle";
    badgeClass = "badge-GREEN";
  }

  bar.className = `activity-bar state-${visual}`;
  dot.className = `status-dot ${visual}`;
  pill.className = `badge ${badgeClass}`;
  pill.textContent = phase.replaceAll("_", " ");
  detail.textContent = liveActivity.detail || status;
  detail.title = liveActivity.detail || "";
  let stepText = `Step ${liveActivity.step_num || 0}`;
  if (liveActivity.iterations) {
    const ceil = liveActivity.max_iterations || liveActivity.iteration_ceiling;
    const wave = liveActivity.wave || 1;
    stepText += ceil ? ` · Iter ${liveActivity.iterations}/${ceil} · Wave ${wave}` : ` · Iter ${liveActivity.iterations} · Wave ${wave}`;
  }
  document.getElementById("activity-step").textContent = stepText;

  // Display explicit operator-set time/iteration limitations when set (hidden when unlimited)
  const limitsEl = document.getElementById("activity-limits");
  if (limitsEl) {
    const limitParts = [];
    if (liveActivity.max_hours && Number(liveActivity.max_hours) > 0) {
      limitParts.push(`${Number(liveActivity.max_hours)}h`);
    }
    const iterCap = liveActivity.max_iterations || liveActivity.iteration_ceiling;
    if (iterCap && Number(iterCap) > 0) {
      limitParts.push(`${Number(iterCap)} iters`);
    }
    if (liveActivity.max_steps && Number(liveActivity.max_steps) > 0) {
      limitParts.push(`${Number(liveActivity.max_steps)} steps`);
    }
    const label = liveActivity.limits_label || limitParts.join(" · ");
    if (label) {
      limitsEl.textContent = `Limit: ${label}`;
      limitsEl.style.display = "inline-flex";
    } else {
      limitsEl.textContent = "";
      limitsEl.style.display = "none";
    }
  }

  // Update Pause / Resume / Stop button states clearly
  const isRunning = status === "RUNNING" || visual === "working" || visual === "waiting";
  const isPaused = status === "PAUSED" || status === "PAUSED_LOW_RAM";
  const isActive = Boolean(currentMissionId) && !["COMPLETE", "STOPPED", "FAILED", "IDLE"].includes(status);
  const isChatWorking = !currentMissionId && visual === "working";
  document.getElementById("btn-pause").disabled = !isActive || isPaused;
  document.getElementById("btn-resume").disabled = !isActive || !isPaused;
  document.getElementById("btn-stop").disabled = !isActive && !isChatWorking;
  document.getElementById("btn-send").textContent = "Send";
}

function tickActivityTimers() {
  const phase = String(liveActivity.phase || "IDLE").toUpperCase();
  const activeTick = ["PLANNING_LLM", "EXECUTING_TOOL", "EVALUATING", "SELECTING_HYPOTHESIS", "AWAITING_APPROVAL", "REPORTING", "RUNNING"].includes(phase);
  const delta = activeTick ? (Date.now() - liveActivity.synced_at_ms) / 1000 : 0;
  document.getElementById("activity-phase-timer").textContent = `Phase: ${fmtClock((liveActivity.phase_elapsed_s || 0) + delta)}`;
  const elapsedTotal = (liveActivity.mission_elapsed_s || 0) + delta;
  const maxHrs = liveActivity.max_hours && Number(liveActivity.max_hours) > 0 ? Number(liveActivity.max_hours) : null;
  document.getElementById("activity-mission-timer").textContent = maxHrs
    ? `Total: ${fmtClock(elapsedTotal)} / ${fmtClock(maxHrs * 3600)}`
    : `Total: ${fmtClock(elapsedTotal)}`;
}

function appendChat(role, text, extraHtml = "") {
  const stream = document.getElementById("chat-stream");
  const shouldStick = role === "operator" || isChatNearBottom();
  const div = document.createElement("div");
  div.className = "msg " + role;
  const renderMd = role === "agent" || role === "system";
  const bodyHtml = renderMd
    ? `<div class="chat-md md-body">${renderMarkdownToHtml(text)}</div>`
    : `<div>${escapeHtml(text)}</div>`;
  div.innerHTML = `<div class="msg-meta"><span>${role.toUpperCase()}</span><span>${nowTimeStr()}</span></div>${bodyHtml}${extraHtml}`;
  stream.appendChild(div);
  scrollChatIfNearBottom(shouldStick);
}

function renderTryCard(t) {
  const tid = t.try_id ?? t.id;
  if (tid && renderedTryIds.has(tid)) return;
  if (tid) renderedTryIds.add(tid);

  const stream = document.getElementById("chat-stream");
  const isKeep = t.ratchet_decision === "KEEP";
  const isErr = ["SYNTAX_OR_ENV_ERR", "TIMEOUT", "SCOPE_BLOCKED"].includes(t.outcome_class);
  const cls = isErr ? "err" : (isKeep ? "keep" : "discard");
  const toolName = t.tool || t.tool_name || "tool";
  const artFile = t.artifact_filename || (t.artifact_path ? String(t.artifact_path).split("/").pop() : "");
  const dur = t.duration_s != null ? `${Number(t.duration_s).toFixed(1)}s` : "";

  const div = document.createElement("div");
  div.className = `try-card ${cls}`;
  div.innerHTML = `
    <div class="row" style="justify-content:space-between;">
      <div class="row">
        <strong class="mono">Try #${escapeHtml(tid)} — ${escapeHtml(toolName)}</strong>
        <span class="badge ${isErr ? "badge-RED" : isKeep ? "badge-GREEN" : "badge-ORANGE"}">${escapeHtml(t.outcome_class)}</span>
        <span class="badge ${isKeep ? "badge-GREEN" : "badge-muted"}">${escapeHtml(t.ratchet_decision)}</span>
        ${dur ? `<span class="mono" style="color:var(--muted);">${escapeHtml(dur)}</span>` : ""}
      </div>
      ${artFile && currentMissionId ? `<button class="small" onclick="openArtifact('${escapeHtml(artFile)}')">View Raw Log</button>` : ""}
    </div>
    ${t.summary_text ? `<div class="mono" style="color:var(--muted);">${escapeHtml(t.summary_text)}</div>` : ""}
    <div><strong>Lesson:</strong> ${escapeHtml(t.lesson_learned || "")}</div>
  `;
  stream.appendChild(div);
  scrollChatIfNearBottom();
}

async function openArtifact(filename) {
  if (!currentMissionId) return;
  const resp = await fetch(`/api/missions/${currentMissionId}/artifacts/${encodeURIComponent(filename)}`);
  const text = resp.ok ? await resp.text() : `Failed to load artifact (${resp.status})`;
  document.getElementById("artifact-title").textContent = filename;
  document.getElementById("artifact-body").textContent = text;
  document.getElementById("artifact-modal").classList.add("open");
}

function resetForNewMission() {
  currentMissionId = null;
  renderedTryIds.clear();
  renderedApprovalIds.clear();
  approvalSummaries = {};
  setDetectedTarget("");
  document.getElementById("chat-stream").innerHTML =
    `<div class="msg system"><div class="msg-meta"><span>SYSTEM</span><span>${nowTimeStr()}</span></div><div>Ready for a new session. Ask anything about the host, tools, network, or name a target in chat.</div></div>`;
  updateActivityBar({
    phase: "IDLE",
    status: "IDLE",
    detail: "Ready. Ask a question or name a target in chat.",
    step_num: 0,
    iterations: 0,
    iteration_ceiling: null,
    max_hours: null,
    max_iterations: null,
    max_steps: null,
    has_limits: false,
    limits_label: "",
    phase_elapsed_s: 0,
    mission_elapsed_s: 0,
  });
}

async function sendPromptOrSteer() {
  const input = document.getElementById("prompt-input");
  const text = input.value.trim();
  const attachmentsToSend = pendingAttachments.slice();
  if (!text && !attachmentsToSend.length) return;
  input.value = "";
  pendingAttachments = [];
  renderAttachmentChips();

  const displayMsg = attachmentsToSend.length
    ? `${text || "(Attached instruction file(s))"} [Files: ${attachmentsToSend.map((a) => a.filename).join(", ")}]`
    : text;
  appendChat("operator", displayMsg);
  closeSlashMenu();

  const prevPhase = liveActivity.phase;
  if (!currentMissionId || ["IDLE", "COMPLETE", "STOPPED", "FAILED"].includes(String(liveActivity.status || "IDLE").toUpperCase())) {
    updateActivityBar({ phase: "PLANNING_LLM", status: "RUNNING", detail: "Processing your request with local AI / host tools..." });
  }

  const rawMaxHours = (document.getElementById("limit-max-hours") || {}).value;
  const rawMaxIters = (document.getElementById("limit-max-iters") || {}).value;
  const parsedMaxHours = rawMaxHours && Number(rawMaxHours) > 0 ? Number(rawMaxHours) : null;
  const parsedMaxIters = rawMaxIters && parseInt(rawMaxIters, 10) > 0 ? parseInt(rawMaxIters, 10) : null;

  try {
    const resp = await fetch("/api/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        message: text || `Execute pen-test using attached instruction file(s): ${attachmentsToSend.map((a) => a.filename).join(", ")}`,
        autonomy_mode: currentMode,
        mission_id: currentMissionId,
        attachments: attachmentsToSend,
        ...(parsedMaxHours !== null ? { max_hours: parsedMaxHours } : {}),
        ...(parsedMaxIters !== null ? { max_iterations: parsedMaxIters } : {}),
      }),
    });
    const rawBody = await resp.text();
    let data = {};
    try {
      data = rawBody ? JSON.parse(rawBody) : {};
    } catch (_parseErr) {
      data = { detail: rawBody ? rawBody.slice(0, 300) : `HTTP ${resp.status}` };
    }
    if (!resp.ok) {
      appendChat("error", "Request failed: " + (data.detail || resp.status));
      updateActivityBar({ phase: "FAILED", status: "FAILED", detail: data.detail || `HTTP ${resp.status}` });
      return;
    }

    if (data.detected_target) setDetectedTarget(data.detected_target);
    if (data.reply) appendChat("agent", data.reply);

    if (data.started_mission && data.mission_id) {
      renderedTryIds.clear();
      renderedApprovalIds.clear();
      currentMissionId = data.mission_id;
      selectTab("tries");
      refreshMission();
    } else if (!currentMissionId || prevPhase === "IDLE") {
      updateActivityBar({ phase: "IDLE", status: "IDLE", detail: data.detected_target ? `Target highlighted: ${data.detected_target}. Ready for next instruction.` : "Ready." });
    }
  } catch (err) {
    appendChat("error", "Connection error: " + String(err));
    updateActivityBar({ phase: "FAILED", status: "FAILED", detail: String(err) });
  }
}

async function controlMission(action) {
  if (!currentMissionId) {
    if (action === "stop") {
      await fetch("/api/chat/stop", { method: "POST" });
      appendChat("system", "Stop requested for active chat investigation.");
      updateActivityBar({ phase: "STOPPING", status: "STOPPING", detail: "Stopping chat tool loop..." });
    }
    return;
  }
  const resp = await fetch(`/api/missions/${currentMissionId}/${action}`, { method: "POST" });
  const data = await resp.json();
  appendChat("system", `Operator clicked ${action.toUpperCase()} -> mission status: ${data.status || "ok"}`);
  refreshMission();
}

function renderChatToolStart(p) {
  const stream = document.getElementById("chat-stream");
  const div = document.createElement("div");
  div.className = "try-card";
  div.id = `chat-tool-${p.step}-${p.tool}`;
  const argsStr = Array.isArray(p.args) ? p.args.join(" ") : "";
  div.innerHTML = `
    <div class="row" style="justify-content:space-between;">
      <div class="row">
        <strong class="mono">Step ${escapeHtml(p.step)} — ${escapeHtml(p.tool)}</strong>
        <span class="badge badge-info">RUNNING</span>
      </div>
      <span class="mono" style="color:var(--muted);">${escapeHtml(p.target || "")}</span>
    </div>
    ${argsStr ? `<div class="mono" style="color:var(--muted);">Args: ${escapeHtml(argsStr)}</div>` : ""}
    ${p.rationale ? `<div>${escapeHtml(p.rationale)}</div>` : ""}
  `;
  stream.appendChild(div);
  scrollChatIfNearBottom();
}

function renderChatToolResult(r) {
  const stream = document.getElementById("chat-stream");
  const existing = document.getElementById(`chat-tool-${r.step}-${r.tool}`);
  const isErr = r.exit_code !== 0 && r.error_kind;
  const hasFindings = (r.candidate_findings || []).length > 0;
  const hasPorts = (r.discovered_ports || []).length > 0;
  const cls = isErr ? "err" : (hasFindings || hasPorts ? "keep" : "");
  const div = existing || document.createElement("div");
  div.className = `try-card ${cls}`;
  const portsText = hasPorts
    ? `Open ports: ${r.discovered_ports.map((p) => `${p.port}/${p.proto || "tcp"} (${p.service || "?"})`).join(", ")}`
    : "";
  const rawId = `raw-out-${Date.now()}-${Math.floor(Math.random() * 10000)}`;
  div.innerHTML = `
    <div class="row" style="justify-content:space-between;">
      <div class="row">
        <strong class="mono">Step ${escapeHtml(r.step)} — ${escapeHtml(r.tool)}</strong>
        <span class="badge ${isErr ? "badge-RED" : "badge-GREEN"}">${isErr ? escapeHtml(r.error_kind || "ERROR") : "DONE"}</span>
        <span class="mono" style="color:var(--muted);">${Number(r.duration_s || 0).toFixed(1)}s</span>
      </div>
      ${r.stdout_excerpt ? `<button class="small" onclick="const el=document.getElementById('${rawId}'); el.style.display=el.style.display==='none'?'block':'none';">Toggle Output</button>` : ""}
    </div>
    <div class="mono" style="color:var(--muted);">${escapeHtml(r.summary || "")}</div>
    ${portsText ? `<div><strong>${escapeHtml(portsText)}</strong></div>` : ""}
    ${hasFindings ? `<div style="color:var(--orange);"><strong>Findings flagged:</strong> ${r.candidate_findings.length}</div>` : ""}
    ${r.stdout_excerpt ? `<pre id="${rawId}" class="mono" style="display:none;margin:6px 0 0;padding:6px;background:rgba(0,0,0,0.25);border-radius:4px;max-height:240px;overflow:auto;white-space:pre-wrap;">${escapeHtml(r.stdout_excerpt)}</pre>` : ""}
  `;
  if (!existing) stream.appendChild(div);
  scrollChatIfNearBottom();
}

function renderApprovalCard(card) {
  const aid = card.approval_id ?? card.id;
  if (renderedApprovalIds.has(aid)) return;
  renderedApprovalIds.add(aid);
  approvalSummaries[aid] = card.action_summary || "";

  const stream = document.getElementById("chat-stream");
  const div = document.createElement("div");
  div.className = "approval-card";
  div.id = `approval-${aid}`;
  div.innerHTML = `
    <div class="row" style="justify-content:space-between;">
      <strong>Approval Required (#${aid}) — ${escapeHtml(card.risk_level)}</strong>
      <span class="badge badge-YELLOW">AWAITING DECISION</span>
    </div>
    <div class="mono">${escapeHtml(card.action_summary)}</div>
    <div class="row">
      <button class="good" onclick="resolveApproval(${aid}, 'APPROVED')">Approve & Run</button>
      <button onclick="resolveApproval(${aid}, 'SKIPPED')">Skip</button>
    </div>
  `;
  stream.appendChild(div);
  scrollChatIfNearBottom();
}

function markApprovalResolvedUI(approvalId, decision) {
  const el = document.getElementById(`approval-${approvalId}`);
  if (!el) return;
  const summary = approvalSummaries[approvalId] || "";
  el.className = "approval-card resolved";
  el.innerHTML = `
    <div class="row" style="justify-content:space-between;">
      <strong>Approval #${approvalId}</strong>
      <span class="badge ${decision === "APPROVED" ? "badge-GREEN" : "badge-muted"}">${escapeHtml(decision)}</span>
    </div>
    ${summary ? `<div class="mono" style="color:var(--muted);">${escapeHtml(summary)}</div>` : ""}
  `;
}

async function resolveApproval(approvalId, decision) {
  if (!currentMissionId) return;
  markApprovalResolvedUI(approvalId, decision);
  if (decision === "APPROVED") {
    updateActivityBar({ phase: "EXECUTING_TOOL", status: "RUNNING", detail: `Approved #${approvalId} — starting tool execution...` });
  }
  await fetch(`/api/missions/${currentMissionId}/approvals/${approvalId}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ decision }),
  });
}

async function loadModels(refresh = false) {
  const resp = await fetch(`/api/models?refresh=${refresh ? "true" : "false"}`);
  const data = await resp.json();
  availableModels = data.models || [];
  const descById = Object.fromEntries(availableModels.map((m) => [m.id, (m.description || "").toLowerCase()]));
  const container = document.getElementById("model-roles-list");
  container.innerHTML = "";
  const cap = data.parallel_capacity || null;
  if (cap) {
    const banner = document.createElement("div");
    banner.className = "parallel-cap-banner";
    const secLabel = cap.secondary_available ? escapeHtml(cap.secondary_model) : "standby (primary shared)";
    banner.innerHTML =
      `<strong>Parallel LLM Capacity:</strong> ${escapeHtml(cap.active_llm_instances)} LLM instance(s) &times; ${escapeHtml(cap.slots_per_llm)} slots = ` +
      `<strong>up to ${escapeHtml(cap.max_parallel_agents)} parallel agents</strong><br/>` +
      `<span class="mono" style="font-size:11px; color:var(--muted);">Primary: ${escapeHtml(cap.primary_model)} · Secondary: ${secLabel}</span>`;
    container.appendChild(banner);
  }
  for (const role of data.valid_roles || []) {
    const cur = (data.roles || {})[role] || "";
    const options = availableModels.length
      ? availableModels.map((m) => {
          const excl = (m.description || "").toLowerCase().includes("unloads everything else") ? " [exclusive]" : "";
          return `<option value="${escapeHtml(m.id)}" ${m.id === cur ? "selected" : ""}>${escapeHtml(m.id)} (${escapeHtml(m.status)})${excl}</option>`;
        }).join("")
      : `<option value="${escapeHtml(cur)}" selected>${escapeHtml(cur)}</option>`;
    const isExclusiveUtil = role === "utility_compactor" && (descById[cur] || "").includes("unloads everything else");
    const wrapper = document.createElement("div");
    wrapper.style.marginBottom = "10px";
    wrapper.innerHTML = `
      <div class="row">
        <label class="mono" style="width:140px;">${escapeHtml(role)}</label>
        <select style="flex:1;" onchange="assignRoleModel('${role}', this.value)">${options}</select>
      </div>
      ${isExclusiveUtil ? `<div class="model-warn">Warning: '${escapeHtml(cur)}' unloads other models in llama-swap. Prefer a co-grouped pool model (e.g. gemma-4-26b-a4b-pool) or match orchestrator.</div>` : ""}
    `;
    container.appendChild(wrapper);
  }
}

async function assignRoleModel(role, modelId) {
  await fetch("/api/models/assign", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ role, model_id: modelId }),
  });
  loadModels(false);
}

async function loadHealth() {
  try {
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
  } catch (_err) {
    // Server temporarily unreachable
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
  const events = data.events || [];
  const errCount = events.filter((e) => e.severity === "ERROR" || e.severity === "CRITICAL").length;
  const cntEl = document.getElementById("cnt-events");
  cntEl.textContent = String(events.length);
  cntEl.classList.toggle("alert", errCount > 0);

  const tbody = document.getElementById("events-body");
  tbody.innerHTML = "";
  for (const ev of events.slice().reverse()) {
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

async function attachLatestMissionIfAny() {
  if (currentMissionId) return;
  try {
    const resp = await fetch("/api/missions");
    const data = await resp.json();
    const list = data.missions || [];
    if (list.length > 0) {
      const latest = list[list.length - 1];
      currentMissionId = latest.mission_id;
      if (latest.target) setDetectedTarget(latest.target);
      setMode(latest.autonomy_mode || "semi-autonomous", false);
      await refreshMission();
    }
  } catch (_err) {
    // ignore
  }
}

async function refreshMission() {
  if (!currentMissionId) return;
  const resp = await fetch(`/api/missions/${currentMissionId}`);
  if (!resp.ok) return;
  const data = await resp.json();

  if (data.activity) updateActivityBar(data.activity);

  const ctxPct = data.context_window ? Math.round((data.context_tokens / data.context_window) * 100) : 0;
  document.getElementById("ctx-ram").textContent = `${ctxPct}%`;
  document.getElementById("compacts").textContent = String(data.compaction_count || 0);

  const hyps = data.hypotheses || [];
  const tries = data.tries || [];
  const findings = data.findings || [];
  const approvals = data.approvals || [];

  document.getElementById("cnt-hypotheses").textContent = String(hyps.length);
  document.getElementById("cnt-tries").textContent = String(tries.length);
  const fCnt = document.getElementById("cnt-findings");
  fCnt.textContent = String(findings.length);
  fCnt.classList.toggle("alert", findings.length > 0);

  // Sync any tries or pending approvals missed across page reload
  for (const t of tries) renderTryCard(t);
  for (const a of approvals) {
    if (a.status === "PENDING") renderApprovalCard({ ...a, approval_id: a.id });
  }

  const hb = document.getElementById("hypotheses-body");
  hb.innerHTML = hyps.map((h) => `
    <tr>
      <td class="mono">#${h.id}</td>
      <td class="mono"><span class="badge ${h.status === "PROVEN" ? "badge-GREEN" : h.status === "ACTIVE" ? "badge-info" : h.status === "BLOCKED_APPROVAL" ? "badge-YELLOW" : "badge-muted"}">${escapeHtml(h.status)}</span></td>
      <td class="mono">${h.attempts}/${h.max_attempts}</td>
      <td class="mono">${h.priority}</td>
      <td>${escapeHtml(h.title)}</td>
    </tr>
  `).join("");

  const tb = document.getElementById("tries-body");
  tb.innerHTML = tries.map((t) => `
    <tr>
      <td class="mono">#${t.id}</td>
      <td class="mono">${escapeHtml(t.tool_name)}</td>
      <td class="mono">${escapeHtml(t.outcome_class)}</td>
      <td class="mono">${Number(t.duration_s || 0).toFixed(1)}s</td>
      <td><span class="badge ${t.ratchet_decision === "KEEP" ? "badge-GREEN" : "badge-ORANGE"}">${escapeHtml(t.ratchet_decision)}</span></td>
      <td>${escapeHtml(t.lesson_learned)}</td>
    </tr>
  `).join("");

  const fl = document.getElementById("findings-list");
  if (fl && (findings.length || tries.length)) {
    loadFindingsDossier();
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
  const wsBadge = document.getElementById("ws-badge");
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  const ws = new WebSocket(`${proto}//${location.host}/ws`);
  ws.onopen = () => {
    wsBadge.className = "badge badge-GREEN";
    wsBadge.textContent = "WS: LIVE";
  };
  ws.onmessage = (ev) => {
    const msg = JSON.parse(ev.data);
    const p = msg.payload || {};
    if (msg.type === "activity_update") {
      updateActivityBar(p);
      archState.core.active_phase = p.phase || archState.core.active_phase;
      if (p.tool) {
        setArchToolState(p.tool, { status: "RUNNING", active_detail: p.detail || "" });
      } else {
        if (["IDLE", "PLANNING_LLM", "REPORTING", "COMPLETE", "STOPPED", "FAILED"].includes(String(p.phase || "").toUpperCase())) {
          archState.core.active_tool = "";
          for (const t of archState.tools || []) {
            if (t.status === "RUNNING") {
              t.status = t.run_count > 0 ? "DONE" : "READY";
              t.active_detail = "";
            }
          }
        }
        renderArchitecture();
      }
    }
    if (msg.type === "tool_heartbeat") {
      const detail = `Running ${p.tool} against ${p.target} (${p.elapsed_s}s elapsed)...`;
      updateActivityBar({ phase: "EXECUTING_TOOL", status: "RUNNING", detail });
      if (p.tool) setArchToolState(p.tool, { status: "RUNNING", active_detail: detail, last_target: p.target || "" });
    }
    if (msg.type === "chat" && p.role === "system" && p.content) {
      appendChat("system", p.content);
    }
    if (msg.type === "mode_changed") setMode(p.autonomy_mode, false);
    if (msg.type === "session_broker_update") {
      loadCapturedSessions();
    }
    if (msg.type === "target_detected" && p.target) {
      setDetectedTarget(p.target);
      archState.core.target = p.target;
      renderArchitecture();
    }
    if (msg.type === "agent_thought" && p.thought) {
      updateActivityBar({ phase: "PLANNING_LLM", status: "RUNNING", step_num: p.step || 0, detail: `Step ${p.step}: ${p.thought}` });
    }
    if (msg.type === "plan_updated") {
      archState.plan = p.plan || [];
      if (p.target) archState.core.target = p.target;
      renderArchitecture();
    }
    if (msg.type === "chat_tool_start") {
      renderChatToolStart(p);
      setArchToolState(p.tool, {
        status: "RUNNING",
        active_detail: p.rationale || `Running against ${p.target || ""}`,
        last_target: p.target || "",
      });
    }
    if (msg.type === "chat_tool_result") {
      renderChatToolResult(p);
      const isErr = p.exit_code !== 0 && p.error_kind;
      const existing = (archState.tools || []).find((t) => t.tool === p.tool);
      setArchToolState(p.tool, {
        status: isErr ? "ERROR" : "DONE",
        active_detail: "",
        last_target: p.target || "",
        last_summary: p.summary || "",
        last_duration_s: p.duration_s,
        run_count: ((existing && existing.run_count) || 0) + 1,
      });
    }
    if (msg.type === "approval_requested") renderApprovalCard(p);
    if (msg.type === "approval_resolved") markApprovalResolvedUI(p.approval_id, p.decision);
    if (msg.type === "dossier_updated") {
      dossierState = p;
      renderFindingsDossier();
    }
    if (msg.type === "try_recorded") {
      renderTryCard(p);
      refreshMission();
      loadFindingsDossier();
    }
    if (msg.type === "finding_verified") {
      appendChat("agent", `PROVEN [${p.tier}/${p.severity}] ${p.title} on ${p.affected_asset}`);
      refreshMission();
      loadFindingsDossier();
    }
    if (msg.type === "resource_alert") {
      appendChat(p.level === "RED" || p.level === "ORANGE" ? "error" : "system", `[RAM ${p.level}] ${p.message}`);
    }
    // --- Deep assessment loop telemetry ---
    if (msg.type === "target_profiled" && p.profile) {
      const prof = p.profile;
      const bits = [];
      if (prof.tech_stack && prof.tech_stack.length) bits.push(`stack: ${prof.tech_stack.slice(0, 6).join(", ")}`);
      if (prof.endpoints && prof.endpoints.length) bits.push(`${prof.endpoints.length} endpoint(s)`);
      if (prof.auth_surfaces && prof.auth_surfaces.length) bits.push(`auth: ${prof.auth_surfaces.slice(0, 4).join(", ")}`);
      appendChat("system", `Phase 0 profiling complete — ${bits.join("; ") || "baseline profile built"}. Hypotheses now target this profile.`);
    }
    if (msg.type === "profile_updated" && p.new_discoveries && p.new_discoveries.length) {
      appendChat("system", `Profile enriched (iter ${p.iteration}, wave ${p.wave}): ${p.new_discoveries.join(", ")}`);
    }
    if (msg.type === "profile_library_updated") {
      loadProfiles();
      if (activeProfileSlug && activeVaultKind === "profile" && p.slug === activeProfileSlug) {
        openProfile(activeProfileSlug, false);
      }
    }
    if (msg.type === "bounty_document_created") {
      loadBounties();
      if (activeProfileSlug && activeVaultKind === "bounty" && p.slug === activeProfileSlug) {
        openBounty(activeProfileSlug, false);
      }
    }
    if (msg.type === "bounty_report_created") {
      loadReports();
    }
    if (msg.type === "wave_synthesized") {
      appendChat("system", `Wave ${p.wave} synthesized: ${p.hypothesis_ids.length} new hypothesis(es) — ${p.reason}`);
    }
    if (msg.type === "constraint_added") {
      appendChat("system", `Negative constraint learned [${p.constraint_type}] ${p.pattern}: ${p.remediation}`);
    }
    if (msg.type === "layer_pivot") {
      const why = p.streak ? `after ${p.streak} straight discards` : (p.reason || "stagnation");
      appendChat("system", `LAYER PIVOT: ${p.layer} marked DEAD_VECTOR ${why} — loop moves to the next coverage area.`);
    }
    if (msg.type === "status_change") {
      appendChat("system", `Mission status: ${p.status || p.from || "?"}${p.to ? " \u2192 " + p.to : ""}${p.reason ? " (" + p.reason + ")" : ""}`);
    }
    if (msg.type === "coverage_update") {
      if (p.iterations) {
        liveActivity = {
          ...liveActivity,
          iterations: p.iterations,
          iteration_ceiling: p.iteration_ceiling ?? liveActivity.iteration_ceiling,
          max_hours: p.max_hours ?? liveActivity.max_hours,
          max_iterations: p.max_iterations ?? liveActivity.max_iterations,
          max_steps: p.max_steps ?? liveActivity.max_steps,
          has_limits: p.has_limits ?? liveActivity.has_limits,
          limits_label: p.limits_label ?? liveActivity.limits_label,
          wave: p.wave || liveActivity.wave,
        };
        updateActivityBar({});
      }
    }
    if (msg.type === "mission_error") {
      appendChat("error", `Mission failed: ${p.error}`);
      updateActivityBar({ phase: "FAILED", status: "FAILED", detail: p.error });
    }
    if (msg.type === "mission_complete") {
      appendChat("agent", `Mission ${p.status}: ${p.findings_count} verified finding(s) across ${p.tries_count} tries.`);
      refreshMission();
    }
    if (msg.type === "event_log" && (p.severity === "ERROR" || p.severity === "CRITICAL")) {
      // Avoid duplicating RAM_RED_OOM_PAUSE / RAM_ORANGE_PRESSURE already handled by resource_alert
      if (!String(p.event_code || "").startsWith("RAM_")) {
        appendChat("error", `[${p.severity} ${p.event_code}] ${p.message}`);
      }
      loadEvents();
    }
  };
  ws.onclose = () => {
    wsBadge.className = "badge badge-ORANGE";
    wsBadge.textContent = "WS: RECONNECTING";
    setTimeout(connectWS, 3000);
  };
}

// =========================================================================
// Chat File Attachments & Profiled Applications Tab (Markdown Viewer + Retest)
// =========================================================================
let pendingAttachments = [];
let retestAttachments = [];
let profilesState = { profiles: [], repo: {} };
let bountiesState = { bounties: [], repo: {} };
let reportsState = { reports: [], repo: {} };
let activeProfileSlug = null;
let activeVaultKind = "profile"; // "profile" | "bounty" | "report"
let activeVaultRawMd = "";

function readFilesAsAttachments(fileList, maxFiles = 5, maxBytes = 200000) {
  const files = Array.from(fileList || []).slice(0, maxFiles);
  return Promise.all(
    files.map(
      (f) =>
        new Promise((resolve) => {
          const reader = new FileReader();
          reader.onload = () => {
            const raw = String(reader.result || "");
            resolve({
              filename: f.name,
              content: raw.slice(0, maxBytes),
              content_type: f.type || "text/plain",
              size: f.size,
            });
          };
          reader.onerror = () => resolve(null);
          reader.readAsText(f);
        })
    )
  ).then((arr) => arr.filter(Boolean));
}

async function handleChatFilesSelected(inputEl) {
  const loaded = await readFilesAsAttachments(inputEl.files);
  for (const item of loaded) {
    if (pendingAttachments.length < 5) pendingAttachments.push(item);
  }
  inputEl.value = "";
  renderAttachmentChips();
}

function removePendingAttachment(idx) {
  pendingAttachments.splice(idx, 1);
  renderAttachmentChips();
}

function renderAttachmentChips() {
  const bar = document.getElementById("chat-attachments-bar");
  if (!bar) return;
  if (!pendingAttachments.length) {
    bar.classList.remove("visible");
    bar.innerHTML = "";
    return;
  }
  bar.classList.add("visible");
  bar.innerHTML = pendingAttachments
    .map(
      (a, idx) =>
        `<span class="attachment-chip">${escapeHtml(a.filename)} (${Math.max(1, Math.round((a.content.length || 0) / 1024))} KB) <button onclick="removePendingAttachment(${idx})" title="Remove">&times;</button></span>`
    )
    .join("");
}

function formatInlineMd(text) {
  let s = escapeHtml(text);
  s = s.replace(/`([^`]+)`/g, "<code>$1</code>");
  s = s.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
  s = s.replace(/_([^_]+)_/g, "<em>$1</em>");
  return s;
}

function renderMarkdownToHtml(md) {
  const lines = String(md || "").replace(/\r\n/g, "\n").split("\n");
  const out = [];
  let inCode = false;
  let codeBuf = [];
  let inList = false;
  let inTable = false;
  let tableHeaderDone = false;

  const closeList = () => {
    if (inList) {
      out.push("</ul>");
      inList = false;
    }
  };
  const closeTable = () => {
    if (inTable) {
      out.push("</tbody></table>");
      inTable = false;
      tableHeaderDone = false;
    }
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.trim().startsWith("```")) {
      closeList();
      closeTable();
      if (!inCode) {
        inCode = true;
        codeBuf = [];
      } else {
        out.push(`<pre><code>${escapeHtml(codeBuf.join("\n"))}</code></pre>`);
        inCode = false;
      }
      continue;
    }
    if (inCode) {
      codeBuf.push(line);
      continue;
    }

    const trimmed = line.trim();
    if (!trimmed) {
      closeList();
      closeTable();
      continue;
    }
    if (trimmed === "---" || trimmed === "***") {
      closeList();
      closeTable();
      out.push("<hr />");
      continue;
    }
    if (trimmed.startsWith("|") && trimmed.endsWith("|")) {
      closeList();
      const cells = trimmed.slice(1, -1).split("|").map((c) => c.trim());
      if (cells.every((c) => /^:?-+:?$/.test(c))) {
        tableHeaderDone = true;
        continue;
      }
      if (!inTable) {
        inTable = true;
        tableHeaderDone = false;
        out.push("<table><thead><tr>" + cells.map((c) => `<th>${formatInlineMd(c)}</th>`).join("") + "</tr></thead><tbody>");
      } else {
        out.push("<tr>" + cells.map((c) => `<td>${formatInlineMd(c)}</td>`).join("") + "</tr>");
      }
      continue;
    }
    closeTable();

    if (trimmed.startsWith("### ")) {
      closeList();
      out.push(`<h3>${formatInlineMd(trimmed.slice(4))}</h3>`);
      continue;
    }
    if (trimmed.startsWith("## ")) {
      closeList();
      out.push(`<h2>${formatInlineMd(trimmed.slice(3))}</h2>`);
      continue;
    }
    if (trimmed.startsWith("# ")) {
      closeList();
      out.push(`<h1>${formatInlineMd(trimmed.slice(2))}</h1>`);
      continue;
    }
    if (trimmed.startsWith("- ") || trimmed.startsWith("* ")) {
      if (!inList) {
        out.push("<ul>");
        inList = true;
      }
      out.push(`<li>${formatInlineMd(trimmed.slice(2))}</li>`);
      continue;
    }
    closeList();
    out.push(`<p>${formatInlineMd(trimmed)}</p>`);
  }
  closeList();
  closeTable();
  if (inCode) {
    out.push(`<pre><code>${escapeHtml(codeBuf.join("\n"))}</code></pre>`);
  }
  return out.join("\n");
}

async function loadProfiles() {
  try {
    const resp = await fetch("/api/profiles");
    if (!resp.ok) return;
    profilesState = await resp.json();
    const cnt = document.getElementById("cnt-profiles");
    if (cnt) cnt.textContent = String((profilesState.profiles || []).length);
    const repoEl = document.getElementById("profiles-repo-status");
    if (repoEl) {
      const r = profilesState.repo || {};
      const label = r.repo_url || r.repo_dir || "local";
      const st = r.last_sync_status ? ` [${r.last_sync_status}]` : "";
      repoEl.textContent = `Profiles repo: ${label}${st}`;
    }
    renderProfilesList();
  } catch (err) {
    // ignore transient poll errors
  }
}

async function syncProfilesRepo() {
  const repoEl = document.getElementById("profiles-repo-status");
  if (repoEl) repoEl.textContent = "Syncing with private GitHub repository...";
  try {
    const resp = await fetch("/api/profiles/sync", { method: "POST" });
    const data = await resp.json();
    profilesState = { profiles: data.profiles || [], repo: data.repo || {} };
    bountiesState = { bounties: data.bounties || [], repo: data.repo || {} };
    reportsState = { reports: data.reports || [], repo: data.repo || {} };
    renderProfilesList();
    renderBountiesList();
    renderReportsList();
    if (repoEl) {
      const r = data.repo || {};
      repoEl.textContent = `Vault repo: ${r.repo_url || r.repo_dir} [${r.last_sync_status || "done"}]`;
    }
  } catch (err) {
    if (repoEl) repoEl.textContent = "Sync failed: " + String(err);
  }
}

async function loadBounties() {
  try {
    const resp = await fetch("/api/bounties");
    if (!resp.ok) return;
    bountiesState = await resp.json();
    const cnt = document.getElementById("cnt-bounties");
    if (cnt) cnt.textContent = String((bountiesState.bounties || []).length);
    renderBountiesList();
  } catch (err) {
    // ignore transient poll errors
  }
}

function renderBountiesList() {
  const listEl = document.getElementById("bounties-list");
  if (!listEl) return;
  const q = String((document.getElementById("profiles-filter") || {}).value || "").trim().toLowerCase();
  const items = (bountiesState.bounties || []).filter((b) => {
    if (!q) return true;
    const hay = [b.bounty_id, b.program_name, b.organization, b.platform, b.source_url, b.reward_summary].join(" ").toLowerCase();
    return hay.includes(q);
  });
  if (!items.length) {
    listEl.innerHTML = `<div class="msg system">No bounty program briefs yet. Run <code>/create-bounty-document &lt;url&gt;</code> in chat.</div>`;
    return;
  }
  listEl.innerHTML = items
    .map((b) => {
      const idKey = b.bounty_id || b.slug;
      return `
      <div class="profile-row" onclick="openBounty('${escapeHtml(idKey)}')">
        <div class="row" style="justify-content:space-between; align-items:center; gap:6px;">
          <div class="row" style="gap:6px; align-items:center;">
            ${b.bounty_id ? `<span class="badge badge-info mono">${escapeHtml(b.bounty_id)}</span>` : ""}
            <strong class="mono">${escapeHtml(b.program_name || b.slug)}</strong>
          </div>
          <span class="badge badge-GREEN">${escapeHtml(b.platform || "Bounty")}</span>
        </div>
        <div class="row" style="gap:10px; margin-top:4px; font-size:11px; color:var(--muted); flex-wrap:wrap;">
          <span>Reward: <strong class="mono">${escapeHtml(b.reward_summary || "See brief")}</strong></span>
          <span>In-Scope: <strong>${b.in_scope_count || 0}</strong></span>
          <span>Qualifying: <strong>${b.qualifying_count || 0}</strong></span>
          <span>Accounts: <strong>${b.accounts_count || 0}</strong></span>
          <span>Updated: <strong class="mono">${escapeHtml(b.last_updated || "-")}</strong></span>
        </div>
      </div>
    `;
    })
    .join("");
}

async function openBounty(slug, scrollTop = true) {
  try {
    const resp = await fetch(`/api/bounties/${encodeURIComponent(slug)}`);
    if (!resp.ok) return;
    const data = await resp.json();
    const b = data.bounty;
    activeProfileSlug = slug;
    activeVaultKind = "bounty";
    document.getElementById("profiles-list").style.display = "none";
    const bSec = document.getElementById("bounties-section");
    if (bSec) bSec.style.display = "none";
    const rSec = document.getElementById("reports-section");
    if (rSec) rSec.style.display = "none";
    const detail = document.getElementById("profile-detail-view");
    detail.style.display = "block";
    document.getElementById("retest-panel").style.display = "none";
    const btnRetest = document.getElementById("btn-retest-profile");
    if (btnRetest) btnRetest.style.display = "none";
    activeVaultRawMd = b.markdown || "";
    document.getElementById("profile-detail-title").textContent = b.program_name || slug;
    document.getElementById("profile-detail-meta").textContent = `Bounty Brief | ${b.platform || ""} | Reward: ${b.reward_summary || "-"} | Last Updated: ${b.last_updated || "-"}`;
    document.getElementById("profile-md-render").innerHTML = renderMarkdownToHtml(b.markdown || "");
    if (scrollTop) detail.scrollTop = 0;
  } catch (err) {
    appendChat("error", "Failed to load bounty brief: " + String(err));
  }
}

async function loadReports() {
  try {
    const resp = await fetch("/api/reports");
    if (!resp.ok) return;
    reportsState = await resp.json();
    const cnt = document.getElementById("cnt-reports");
    if (cnt) cnt.textContent = String((reportsState.reports || []).length);
    renderReportsList();
  } catch (err) {
    // ignore transient poll errors
  }
}

function renderReportsList() {
  const listEl = document.getElementById("reports-list");
  if (!listEl) return;
  const q = String((document.getElementById("profiles-filter") || {}).value || "").trim().toLowerCase();
  const items = (reportsState.reports || []).filter((r) => {
    if (!q) return true;
    const hay = [r.report_id, r.bounty_id, r.profile_id, r.finding_title, r.severity, r.affected_asset, r.qualification_status].join(" ").toLowerCase();
    return hay.includes(q);
  });
  if (!items.length) {
    listEl.innerHTML = `<div class="msg system">No qualifying finding reports yet. Verified findings that qualify for a bounty reward are automatically drafted here.</div>`;
    return;
  }
  listEl.innerHTML = items
    .map((r) => {
      const idKey = r.report_id || r.file_stem;
      return `
      <div class="profile-row" onclick="openReport('${escapeHtml(idKey)}')">
        <div class="row" style="justify-content:space-between; align-items:center; gap:6px;">
          <div class="row" style="gap:6px; align-items:center;">
            <span class="badge badge-info mono">${escapeHtml(r.report_id || "RPT")}</span>
            <strong class="mono">${escapeHtml(r.finding_title || r.slug)}</strong>
          </div>
          <div class="row" style="gap:4px;">
            <span class="badge badge-GREEN">${escapeHtml(r.qualification_status || "QUALIFIES")}</span>
            <span class="badge badge-muted">${escapeHtml(r.severity || "MEDIUM")}</span>
          </div>
        </div>
        <div class="row" style="gap:10px; margin-top:4px; font-size:11px; color:var(--muted); flex-wrap:wrap;">
          <span>Reward Tier: <strong class="mono">${escapeHtml(r.estimated_reward_tier || "-")}</strong></span>
          <span>Asset: <strong class="mono">${escapeHtml(r.affected_asset || "-")}</strong></span>
          ${r.bounty_id ? `<span>Program: <strong class="mono">${escapeHtml(r.bounty_id)}</strong></span>` : ""}
          <span>Generated: <strong class="mono">${escapeHtml(r.created_at || "-")}</strong></span>
        </div>
      </div>
    `;
    })
    .join("");
}

async function openReport(identifier, scrollTop = true) {
  try {
    const resp = await fetch(`/api/reports/${encodeURIComponent(identifier)}`);
    if (!resp.ok) return;
    const data = await resp.json();
    const r = data.report;
    activeProfileSlug = r.report_id || identifier;
    activeVaultKind = "report";
    activeVaultRawMd = r.markdown || "";
    document.getElementById("profiles-list").style.display = "none";
    const bSec = document.getElementById("bounties-section");
    if (bSec) bSec.style.display = "none";
    const rSec = document.getElementById("reports-section");
    if (rSec) rSec.style.display = "none";
    const detail = document.getElementById("profile-detail-view");
    detail.style.display = "block";
    document.getElementById("retest-panel").style.display = "none";
    const btnRetest = document.getElementById("btn-retest-profile");
    if (btnRetest) btnRetest.style.display = "none";
    document.getElementById("profile-detail-title").textContent = `[${r.report_id}] ${r.finding_title || identifier}`;
    document.getElementById("profile-detail-meta").textContent = `Submission Report | ${r.qualification_status} | Severity: ${r.severity} | Est. Reward: ${r.estimated_reward_tier || "-"} | Asset: ${r.affected_asset || "-"}`;
    document.getElementById("profile-md-render").innerHTML = renderMarkdownToHtml(r.markdown || "");
    if (scrollTop) detail.scrollTop = 0;
  } catch (err) {
    appendChat("error", "Failed to load bounty finding report: " + String(err));
  }
}

function renderProfilesList() {
  const listEl = document.getElementById("profiles-list");
  if (!listEl) return;
  const q = String((document.getElementById("profiles-filter") || {}).value || "").trim().toLowerCase();
  const items = (profilesState.profiles || []).filter((p) => {
    if (!q) return true;
    const hay = [p.profile_id, p.bounty_id, p.target, p.kind, ...(p.tech_stack || []), ...(p.tools_used || []), ...(p.harnesses_used || [])].join(" ").toLowerCase();
    return hay.includes(q);
  });
  if (!items.length) {
    listEl.innerHTML = `<div class="msg system">No profiled applications match${q ? ` "${escapeHtml(q)}"` : ""}. Trigger a pen-test to create a permanent target profile.</div>`;
    return;
  }
  listEl.innerHTML = items
    .map((p) => {
      const toolsCount = (p.tools_used || []).length + (p.harnesses_used || []).length;
      const stackText = (p.tech_stack || []).slice(0, 5).join(", ");
      const idKey = p.profile_id || p.slug;
      return `
        <div class="profile-row" onclick="openProfile('${escapeHtml(idKey)}')">
          <div class="row" style="justify-content:space-between; align-items:center; gap:6px;">
            <div class="row" style="gap:6px; align-items:center;">
              ${p.profile_id ? `<span class="badge badge-info mono">${escapeHtml(p.profile_id)}</span>` : ""}
              <strong class="mono">${escapeHtml(p.target)}</strong>
            </div>
            <div class="row" style="gap:4px;">
              ${p.bounty_id ? `<span class="badge badge-GREEN mono">${escapeHtml(p.bounty_id)}</span>` : ""}
              <span class="badge badge-muted">${escapeHtml(p.kind || "app")}</span>
            </div>
          </div>
          <div class="row" style="gap:10px; margin-top:4px; font-size:11px; color:var(--muted); flex-wrap:wrap;">
            <span>Last Updated: <strong class="mono">${escapeHtml(p.last_updated || "-")}</strong></span>
            <span>Runs: <strong>${p.assessment_count || 1}</strong></span>
            <span>Findings: <strong>${p.findings_count || 0}</strong></span>
            <span>Ports: <strong>${p.ports_count || 0}</strong></span>
            <span>Tools/Harnesses: <strong>${toolsCount}</strong></span>
          </div>
          ${stackText ? `<div class="mono" style="font-size:11px; color:var(--muted); margin-top:3px;">Stack: ${escapeHtml(stackText)}</div>` : ""}
        </div>
      `;
    })
    .join("");
}

async function openProfile(slug, scrollTop = true) {
  try {
    const resp = await fetch(`/api/profiles/${encodeURIComponent(slug)}`);
    if (!resp.ok) return;
    const data = await resp.json();
    const prof = data.profile;
    activeProfileSlug = slug;
    activeVaultKind = "profile";
    document.getElementById("profiles-list").style.display = "none";
    const bSec = document.getElementById("bounties-section");
    if (bSec) bSec.style.display = "none";
    const detail = document.getElementById("profile-detail-view");
    detail.style.display = "block";
    const rSec = document.getElementById("reports-section");
    if (rSec) rSec.style.display = "none";
    const btnRetest = document.getElementById("btn-retest-profile");
    if (btnRetest) btnRetest.style.display = "inline-block";
    activeVaultRawMd = prof.markdown || "";
    document.getElementById("profile-detail-title").textContent = prof.target || slug;
    document.getElementById("profile-detail-meta").textContent = `Last Updated: ${prof.last_updated || "-"} | Runs: ${prof.assessment_count || 1} | Findings: ${(prof.findings || []).length}`;
    document.getElementById("profile-md-render").innerHTML = renderMarkdownToHtml(prof.markdown || "");
    if (scrollTop) detail.scrollTop = 0;
  } catch (err) {
    appendChat("error", "Failed to load profile: " + String(err));
  }
}

function closeProfileDetail() {
  activeProfileSlug = null;
  document.getElementById("profile-detail-view").style.display = "none";
  document.getElementById("retest-panel").style.display = "none";
  document.getElementById("profiles-list").style.display = "flex";
  const bSec = document.getElementById("bounties-section");
  if (bSec) bSec.style.display = "block";
  const rSec = document.getElementById("reports-section");
  if (rSec) rSec.style.display = "block";
}

async function copyActiveProfileMd() {
  if (!activeVaultRawMd) return;
  try {
    await navigator.clipboard.writeText(activeVaultRawMd);
    appendChat("system", `Copied Markdown for ${activeProfileSlug || "document"} to clipboard.`);
  } catch (err) {
    appendChat("error", "Clipboard copy failed: " + String(err));
  }
}

function downloadActiveProfileMd() {
  if (!activeProfileSlug) return;
  const base =
    activeVaultKind === "bounty"
      ? "/api/bounties/"
      : activeVaultKind === "report"
      ? "/api/reports/"
      : "/api/profiles/";
  window.open(`${base}${encodeURIComponent(activeProfileSlug)}/raw`, "_blank");
}

function toggleRetestPanel(forceState) {
  const panel = document.getElementById("retest-panel");
  if (!panel) return;
  const show = typeof forceState === "boolean" ? forceState : panel.style.display === "none";
  panel.style.display = show ? "flex" : "none";
  if (show) {
    const autoSel = document.getElementById("retest-autonomy-mode");
    if (autoSel) autoSel.value = currentMode;
  }
}

async function handleRetestFilesSelected(inputEl) {
  retestAttachments = await readFilesAsAttachments(inputEl.files);
  inputEl.value = "";
  const lbl = document.getElementById("retest-files-label");
  if (lbl) lbl.textContent = retestAttachments.length ? retestAttachments.map((a) => a.filename).join(", ") : "";
}

async function launchProfileRetest() {
  if (!activeProfileSlug) return;
  const additionalInfo = String((document.getElementById("retest-additional-info") || {}).value || "").trim();
  const autonomyMode = String((document.getElementById("retest-autonomy-mode") || {}).value || currentMode);
  const rawRetestHours = (document.getElementById("retest-max-hours") || {}).value;
  const rawRetestIters = (document.getElementById("retest-max-iters") || {}).value;
  const retestMaxHours = rawRetestHours && Number(rawRetestHours) > 0 ? Number(rawRetestHours) : null;
  const retestMaxIters = rawRetestIters && parseInt(rawRetestIters, 10) > 0 ? parseInt(rawRetestIters, 10) : null;

  try {
    const resp = await fetch(`/api/profiles/${encodeURIComponent(activeProfileSlug)}/retest`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        additional_info: additionalInfo,
        autonomy_mode: autonomyMode,
        attachments: retestAttachments,
        ...(retestMaxHours !== null ? { max_hours: retestMaxHours } : {}),
        ...(retestMaxIters !== null ? { max_iterations: retestMaxIters } : {}),
      }),
    });
    const data = await resp.json();
    if (!resp.ok) {
      appendChat("error", "Re-test launch failed: " + (data.detail || resp.status));
      return;
    }
    toggleRetestPanel(false);
    document.getElementById("retest-additional-info").value = "";
    retestAttachments = [];
    const lbl = document.getElementById("retest-files-label");
    if (lbl) lbl.textContent = "";

    renderedTryIds.clear();
    renderedApprovalIds.clear();
    currentMissionId = data.mission_id;
    setDetectedTarget(data.target);
    appendChat("system", `Launched new pen-test (${data.mission_id}) on profiled application ${data.target}.` + (additionalInfo ? ` Additional context included.` : ""));
    selectTab("tries");
    refreshMission();
  } catch (err) {
    appendChat("error", "Re-test request failed: " + String(err));
  }
}

// --- Assisted Session Broker ("Login Once" — Account A / Account B) ---
let activeAssistedLogin = null;

function formatSessionExpiry(isoStr) {
  if (!isoStr) return "no exp";
  try {
    const dt = new Date(isoStr);
    if (Number.isNaN(dt.getTime())) return String(isoStr).slice(0, 16);
    const pad = (n) => String(n).padStart(2, "0");
    return `${dt.getUTCFullYear()}-${pad(dt.getUTCMonth() + 1)}-${pad(dt.getUTCDate())} ${pad(dt.getUTCHours())}:${pad(dt.getUTCMinutes())}Z`;
  } catch (_err) {
    return String(isoStr).slice(0, 16);
  }
}

function renderSessionBadge(elId, label, info) {
  const el = document.getElementById(elId);
  if (!el) return;
  if (!info || !info.captured) {
    el.className = "badge badge-muted session-badge";
    el.textContent = `${label}: NONE`;
    el.title = `${label} session not captured yet.`;
    return;
  }
  const expText = formatSessionExpiry(info.expires_at);
  if (info.is_expired) {
    el.className = "badge badge-RED session-badge";
    el.textContent = `${label}: EXPIRED (${expText})`;
  } else {
    el.className = "badge badge-GREEN session-badge";
    el.textContent = `${label}: CAPTURED (${expText})`;
  }
  const parts = [
    `${label} (${info.account_label})`,
    `Origin: ${info.origin || "unknown"}`,
    `Captured: ${info.captured_at || "unknown"}`,
    `Expires: ${info.expires_at || "session / no expiry"}`,
    `Cookies: ${info.cookie_count || 0}`,
    `Auth header: ${info.has_auth_header ? "yes" : "no"}`,
    `Storage state: ${info.has_storage_state ? "yes" : "no"}`,
  ];
  el.title = parts.join("\n");
}

function updateAssistedLoginButtons(activeLogins) {
  const btnCapture = document.getElementById("btn-capture-session");
  const btnCancel = document.getElementById("btn-cancel-login");
  const sel = document.getElementById("session-account-select");
  const active = Array.isArray(activeLogins) && activeLogins.length > 0 ? activeLogins[0] : null;
  activeAssistedLogin = active;
  if (btnCapture) {
    btnCapture.disabled = !active;
    btnCapture.textContent = active
      ? `Capture Session (${active.account_label === "account_b" ? "B" : "A"})`
      : "Capture Session";
  }
  if (btnCancel) {
    btnCancel.style.display = active ? "inline-block" : "none";
  }
  if (active && sel && ["account_a", "account_b"].includes(active.account_label)) {
    sel.value = active.account_label;
  }
}

async function loadCapturedSessions() {
  try {
    const qs = currentMissionId ? `?mission_id=${encodeURIComponent(currentMissionId)}` : "";
    const resp = await fetch(`/api/sessions/assisted-login/list${qs}`);
    if (!resp.ok) return;
    const data = await resp.json();
    const accounts = data.accounts || {};
    renderSessionBadge("session-badge-a", "Account A", accounts.account_a);
    renderSessionBadge("session-badge-b", "Account B", accounts.account_b);
    updateAssistedLoginButtons(data.active_logins || []);
  } catch (_err) {
    // ignore transient poll errors
  }
}

async function startAssistedLogin() {
  const sel = document.getElementById("session-account-select");
  const accountLabel = sel ? sel.value : "account_a";
  const detectedPill = document.getElementById("detected-target-pill");
  const defaultTarget = (detectedPill && detectedPill.textContent ? detectedPill.textContent.trim() : "") || (archState && archState.core && archState.core.target) || "";
  const targetUrl = window.prompt(
    `Enter login URL for ${accountLabel === "account_b" ? "Account B" : "Account A"} (headed Chromium will open via mitmproxy):`,
    defaultTarget
  );
  if (!targetUrl || !targetUrl.trim()) return;
  try {
    const resp = await fetch("/api/sessions/assisted-login/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        target_url: targetUrl.trim(),
        account_label: accountLabel,
        mission_id: currentMissionId || null,
      }),
    });
    const data = await resp.json();
    if (!resp.ok) {
      appendChat("error", "Login Once failed: " + (data.detail || resp.status));
      return;
    }
    appendChat(
      "system",
      `Opened headed Chromium for **${accountLabel}** at \`${data.target_url}\` (proxy: \`${data.proxy_url || "direct"}\`). Sign in manually (including any 2FA/SSO/CAPTCHA), then click **Capture Session**.`
    );
    loadCapturedSessions();
  } catch (err) {
    appendChat("error", "Login Once request failed: " + String(err));
  }
}

async function captureAssistedSession() {
  const sel = document.getElementById("session-account-select");
  const accountLabel = (activeAssistedLogin && activeAssistedLogin.account_label) || (sel ? sel.value : "account_a");
  try {
    const resp = await fetch("/api/sessions/assisted-login/capture", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        account_label: accountLabel,
        mission_id: currentMissionId || (activeAssistedLogin && activeAssistedLogin.mission_id) || null,
        session_id: (activeAssistedLogin && activeAssistedLogin.session_id) || null,
      }),
    });
    const data = await resp.json();
    if (!resp.ok) {
      appendChat("error", "Capture Session failed: " + (data.detail || resp.status));
      return;
    }
    appendChat(
      "system",
      `Captured **${data.account_label}** session (${data.cookie_count || 0} cookie(s), auth header: ${data.has_auth_header ? "yes" : "no"}, expires: ${formatSessionExpiry(data.expires_at)}) into 0600 Session Vault.`
    );
    loadCapturedSessions();
  } catch (err) {
    appendChat("error", "Capture Session request failed: " + String(err));
  }
}

async function cancelAssistedLogin() {
  const sel = document.getElementById("session-account-select");
  const accountLabel = (activeAssistedLogin && activeAssistedLogin.account_label) || (sel ? sel.value : "account_a");
  try {
    await fetch("/api/sessions/assisted-login/cancel", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        account_label: accountLabel,
        mission_id: currentMissionId || (activeAssistedLogin && activeAssistedLogin.mission_id) || null,
        session_id: (activeAssistedLogin && activeAssistedLogin.session_id) || null,
      }),
    });
    loadCapturedSessions();
  } catch (_err) {
    // ignore
  }
}

initWorkspaceResizer();
initChatScrollWatcher();
loadHealth();
loadSkills();
loadArchitecture();
loadFindingsDossier();
loadProfiles();
loadBounties();
loadReports();
loadModels();
loadStartupDiagnostics();
loadEvents();
loadCapturedSessions();
attachLatestMissionIfAny();
connectWS();
setInterval(loadHealth, 5000);
setInterval(refreshMission, 4000);
setInterval(loadCapturedSessions, 8000);
setInterval(tickActivityTimers, 1000);
