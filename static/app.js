const state = {
  activeScreen: "command",
  latestAuditId: "latest",
  latestAudit: null,
  status: null,
};

const toneClass = {
  verified: "state-verified",
  blocked: "state-blocked",
  local: "state-local",
  ghosted: "state-ghosted",
};

const workflowIcon = {
  ghost_vision: "GV",
  prompt_firewall: "PF",
  audit_trail: "AT",
  proxy: "PX",
};

const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => [...document.querySelectorAll(selector)];

async function api(path, options = {}) {
  const headers = new Headers(options.headers || {});
  if (state.apiToken) headers.set('Authorization', `Bearer ${state.apiToken}`);
  const response = await fetch(path, { ...options, headers });
  if (!response.ok) {
    const text = await response.text();
    throw new Error(text || response.statusText);
  }
  return response.json();
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function prettyJson(value) {
  return JSON.stringify(value || {}, null, 2);
}

function pillHtml(label, tone) {
  const cls = toneClass[tone] || "state-local";
  return `<span class="state-pill ${cls}">${escapeHtml(label)}</span>`;
}

function chipHtml(label) {
  return `<span class="chip">${escapeHtml(label)}</span>`;
}

function renderSources(container, sources = []) {
  container.innerHTML = sources
    .slice(0, 3)
    .map(
      (source) => `
        <article class="source-item">
          <strong>${escapeHtml(source.title)}</strong>
          <span>${escapeHtml(source.uri)} | ${(Number(source.relevance) * 100).toFixed(0)}%</span>
        </article>
      `
    )
    .join("");
}

function renderDocumentAnalysis(analysis = {}) {
  const container = $("#document-analysis");
  const entities = analysis.extracted_entities || [];
  const suggestions = analysis.suggestions || [];
  const visual = analysis.visual_elements || [];
  container.innerHTML = `
    <div class="analysis-kv">
      <span>Type</span><strong>${escapeHtml(analysis.document_type || "unknown")}</strong>
      <span>Confidence</span><strong>${Math.round(Number(analysis.type_confidence || 0) * 100)}%</strong>
      <span>Vision</span><strong>${escapeHtml(analysis.vision_description || "local heuristic")}</strong>
    </div>
    <div class="analysis-block">
      <span class="metric-label">Extracted Entities</span>
      ${entities.length ? entities.map((entity) => `
        <p><strong>${escapeHtml(entity.field_name)}</strong>: ${escapeHtml(entity.value ?? "Value retained locally")} ${entity.pii ? "<em>ghosted</em>" : ""}</p>
      `).join("") : "<p>No structured entities found.</p>"}
    </div>
    <div class="analysis-block">
      <span class="metric-label">Suggestions</span>
      ${suggestions.map((item) => `<p>${escapeHtml(item)}</p>`).join("") || "<p>Review document locally.</p>"}
    </div>
    <div class="analysis-block">
      <span class="metric-label">Visual Elements</span>
      ${visual.map((item) => `<p>${escapeHtml(item.label || "element")} ${Math.round(Number(item.confidence || 0) * 100)}%</p>`).join("") || "<p>No visual elements detected.</p>"}
    </div>
  `;
}

function renderStatus(status) {
  state.status = status;
  const metrics = status.system_metrics || {};
  $("#audit-count").textContent = status.audit_count;
  $("#risk-score").textContent = status.latest_risk_score;
  $("#autonomy-score").textContent = metrics.cloud_decisions ?? 0;
  $("#vault-files").textContent = metrics.vault_files ?? 0;
  $("#global-badges").innerHTML = (status.badges || [])
    .map((badge) => pillHtml(badge.label, badge.tone))
    .join("");

  $("#workflow-grid").innerHTML = status.workflows
    .map(
      (workflow) => `
        <article class="mini-panel workflow-card ${workflow.active ? "is-active" : ""}">
          <span class="metric-label">${workflowIcon[workflow.id] || "WF"}</span>
          <h2>${escapeHtml(workflow.title)}</h2>
          <p>${escapeHtml(workflow.description)}</p>
          ${pillHtml(workflow.status, workflow.tone)}
        </article>
      `
    )
    .join("");
}

function renderAudit(audit) {
  state.latestAudit = audit;
  state.latestAuditId = audit.request_id || "latest";

  $("#audit-timestamp").textContent = audit.timestamp || "--";
  $("#audit-embedding").textContent = audit.embedding_model || "--";
  $("#audit-residency").textContent = audit.data_residency || "UNKNOWN";
  $("#audit-provider").textContent = audit.provider || "--";
  renderSources($("#audit-sources"), audit.rag_sources || []);

  const json = prettyJson(audit);
  $("#audit-json").textContent = json;
  $("#drawer-json").textContent = json;
}

function addMessage(kind, text) {
  const log = $("#chat-log");
  const node = document.createElement("article");
  node.className = `message ${kind}`;
  node.innerHTML = `<p>${escapeHtml(text)}</p>`;
  log.appendChild(node);
  log.scrollTop = log.scrollHeight;
}

function setScreen(screen) {
  state.activeScreen = screen;
  $$(".screen").forEach((section) => {
    section.classList.toggle("is-active", section.id === `screen-${screen}`);
  });
  $$(".tab-button").forEach((button) => {
    button.classList.toggle("is-active", button.dataset.screen === screen);
  });

  const active = $(`#screen-${screen}`);
  $("#screen-title").textContent = active?.dataset.title || "Command Center";
}

function setBusy(button, busy) {
  button.disabled = busy;
  button.dataset.originalText ||= button.textContent;
  button.textContent = busy ? "Working" : button.dataset.originalText;
}

async function refreshStatus() {
  renderStatus(await api("/api/status"));
}

async function refreshAudit(id = "latest") {
  const audit = await api(`/api/audit/${encodeURIComponent(id)}`);
  renderAudit(audit);
}

async function handleChat(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const button = form.querySelector("button");
  const input = $("#chat-input");
  const message = input.value.trim();
  if (!message) return;

  addMessage("user", message);
  input.value = "";
  setBusy(button, true);

  try {
    const result = await api("/api/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message }),
    });
    addMessage("system", result.answer);
    $("#archive-mode").textContent = result.policy_available ? "Policy RAG" : "LOCAL_ONLY";
    $("#archive-mode").className = `state-pill ${result.policy_available ? "state-local" : "state-verified"}`;
    $("#ghosted-prompt").textContent = result.ghosted_prompt_preview || "No sensitive prompt tokens detected.";
    renderSources($("#rag-sources"), result.rag_sources || []);
    renderAudit(result.audit);
    await refreshStatus();
  } catch (error) {
    addMessage("system", `Request failed: ${error.message}`);
  } finally {
    setBusy(button, false);
  }
}

async function handleUpload(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const button = form.querySelector("button");
  const fileInput = $("#file-input");
  if (!fileInput.files.length) return;

  const body = new FormData();
  body.append("file", fileInput.files[0]);
  setBusy(button, true);

  try {
    const result = await api("/api/vision/ghost", {
      method: "POST",
      body,
    });
    $("#sensitive-types").innerHTML = result.detected_sensitive_types.map(chipHtml).join("");
    renderDocumentAnalysis(result.document_analysis || {});
    $("#ghosted-output").textContent = result.ghosted_output_preview;
    $("#vault-confirmation").textContent = result.vault_confirmation;
    renderAudit(result.audit);
    await refreshStatus();
  } catch (error) {
    $("#ghosted-output").textContent = `Upload failed: ${error.message}`;
  } finally {
    setBusy(button, false);
  }
}

function bindUi() {
  $$(".tab-button").forEach((button) => {
    button.addEventListener("click", () => setScreen(button.dataset.screen));
  });
  $("#chat-form").addEventListener("submit", handleChat);
  $("#upload-form").addEventListener("submit", handleUpload);
  $("#file-input").addEventListener("change", (event) => {
    const file = event.currentTarget.files[0];
    $("#file-label").textContent = file ? file.name : "Choose document or image";
  });

  $("#open-audit").addEventListener("click", () => {
    $("#audit-drawer").classList.add("is-open");
    $("#audit-drawer").setAttribute("aria-hidden", "false");
  });
  $$("[data-close-audit]").forEach((node) => {
    node.addEventListener("click", () => {
      $("#audit-drawer").classList.remove("is-open");
      $("#audit-drawer").setAttribute("aria-hidden", "true");
    });
  });
}

function drawSignal() {
  const canvas = $("#signal-canvas");
  const ctx = canvas.getContext("2d");
  const width = canvas.width;
  const height = canvas.height;
  const risk = Number(state.status?.latest_risk_score || 8);
  const t = performance.now() / 900;

  ctx.clearRect(0, 0, width, height);
  ctx.fillStyle = "#16201d";
  ctx.fillRect(0, 0, width, height);

  ctx.strokeStyle = "rgba(217, 240, 233, 0.12)";
  ctx.lineWidth = 1;
  for (let x = 0; x < width; x += 34) {
    ctx.beginPath();
    ctx.moveTo(x, 0);
    ctx.lineTo(x, height);
    ctx.stroke();
  }
  for (let y = 0; y < height; y += 28) {
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(width, y);
    ctx.stroke();
  }

  const tones = ["#37b37e", "#e4a43a", "#d9534f"];
  const tone = risk > 70 ? tones[2] : risk > 34 ? tones[1] : tones[0];
  ctx.strokeStyle = tone;
  ctx.lineWidth = 4;
  ctx.beginPath();
  for (let x = 0; x < width; x += 8) {
    const progress = x / width;
    const wave = Math.sin(progress * 10 + t) * 16 + Math.sin(progress * 27 - t) * 6;
    const y = height * 0.55 - wave - risk * 0.35;
    if (x === 0) ctx.moveTo(x, y);
    else ctx.lineTo(x, y);
  }
  ctx.stroke();

  ctx.fillStyle = "rgba(255,255,255,0.88)";
  ctx.font = "700 18px system-ui, sans-serif";
  ctx.fillText("Security Signal", 22, 36);
  ctx.font = "800 54px system-ui, sans-serif";
  ctx.fillText(String(risk), 22, 100);

  requestAnimationFrame(drawSignal);
}

async function boot() {
  bindUi();
  document.querySelector('#connect-api').addEventListener('click', async () => {
    state.apiToken = document.querySelector('#api-token').value;
    document.querySelector('#api-token').value = '';
    try { await refreshStatus(); await refreshAudit(); }
    catch { document.querySelector('#connection-status').textContent = 'Connection failed. Check token and server configuration.'; return; }
    document.querySelector('#connection-status').textContent = 'Connected';
  });
  drawSignal();
  await refreshStatus();
  await refreshAudit("latest");
}

boot().catch((error) => {
  $("#workflow-grid").innerHTML = `<article class="mini-panel workflow-card"><h2>Server Offline</h2><p>${escapeHtml(error.message)}</p></article>`;
});
