const state = {
  activeScreen: "command",
  session: null,
  previewUrl: null,
  previewUpload: null,
  vaultBefore: null,
  auditBefore: null,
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

class ApiError extends Error {
  constructor(status) {
    super(`Request failed (HTTP ${status}).`);
    this.status = status;
  }
}

async function protectedFetch(path, options = {}, session = state.session) {
  const url = new URL(path, window.location.origin);
  if (url.origin !== window.location.origin || url.username || url.password) {
    throw new Error("Launchpad requests must use the same origin.");
  }
  if (!session) throw new Error("Connect to Launchpad first.");
  const headers = new Headers(options.headers);
  headers.set("Authorization", `Bearer ${session.token}`);
  let response;
  try {
    response = await fetch(url, {
      ...options, headers, redirect: "error", cache: "no-store", signal: session.controller.signal,
    });
  } catch (error) {
    if (error.name === "AbortError") throw error;
    throw new Error("Could not reach the Launchpad host.");
  }
  if (!response.ok) throw new ApiError(response.status);
  return response;
}

async function api(path, options, session) {
  return (await protectedFetch(path, options, session)).json();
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
  if (!sources.length) {
    container.textContent = "No sources used.";
    return;
  }
  container.innerHTML = sources
    .map(
      (source) => `
        <article class="source-item">
          <strong>${escapeHtml(source.title || "Private archive passage")}</strong>
          <span>${escapeHtml([source.uri, source.date, source.chunk_id].filter(Boolean).join(" · "))}</span>
        </article>
      `
    )
    .join("");
}

function renderDocumentAnalysis(analysis = {}) {
  const container = $("#document-analysis");
  const entities = analysis.extracted_entities || [];
  container.innerHTML = `
    <div class="analysis-kv">
      <span>Type</span><strong>${escapeHtml(analysis.document_type || "unknown")}</strong>
    </div>
    <div class="analysis-block">
      <span class="metric-label">Detected fields</span>
      ${entities.length ? entities.map((entity) => `
        <p>${escapeHtml(entity.field_name)}${entity.pii ? " <em>Sensitive</em>" : ""}</p>
      `).join("") : "<p>No structured fields detected.</p>"}
    </div>
  `;
}

function renderStatus(status) {
  state.status = status;
  const metrics = status.system_metrics || {};
  $("#audit-count").textContent = status.audit_count;
  $("#risk-score").textContent = status.latest_risk_score ?? "—";
  $("#external-workflows").textContent = metrics.cloud_decisions ?? 0;
  $("#vault-files").textContent = metrics.vault_files ?? 0;
  updateCorpus();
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

async function refreshStatus(session) {
  const status = await api("/api/status", {}, session);
  if (state.session === session) renderStatus(status);
}

function updateCorpus() {
  const metrics = state.status?.system_metrics || {};
  const archive = $("#chat-corpus").value === "archive";
  $("#chat-input").placeholder = archive ? "Ask about your local archive" : "Ask an Australian AI policy question";
  $("#corpus-status").textContent = archive
    ? `Private Archive: ${metrics.archive_state || "disabled"}`
    : `Public policy index: ${metrics.policy_index_state || "missing"}`;
  $("#external-option").hidden = archive || !metrics.openrouter_ready;
  if ($("#external-option").hidden) $("#allow-external").checked = false;
}

async function handleScore(event) {
  event.preventDefault();
  const session = state.session;
  if (!session) return;
  const content = $("#score-input").value.trim();
  if (!content) return;
  const button = event.currentTarget.querySelector("button");
  setBusy(button, true);
  try {
    const result = await api("/api/security/score", {
      method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({content}),
    }, session);
    if (state.session !== session) return;
    const details = [...result.injection_matches, ...result.detected_sensitive_types].join(" · ");
    $("#score-result").textContent = `${result.verdict}. Risk ${result.risk_score}. ${details}`;
    renderAudit(result.audit);
    await refreshStatus(session);
  } catch (error) {
    if (state.session === session) $("#score-result").textContent = error.message;
  } finally {
    if (state.session === session) setBusy(button, false);
  }
}

async function handleChat(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const button = form.querySelector("button");
  const input = $("#chat-input");
  const message = input.value.trim();
  const session = state.session;
  if (!message || !session) return;

  const mode = $("#chat-corpus").value;
  const allow_external = mode === "policy" && !$("#external-option").hidden && $("#allow-external").checked;
  $("#allow-external").checked = false;
  addMessage("user", message);
  input.value = "";
  setBusy(button, true);

  try {
    const result = await api("/api/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({message, mode, allow_external}),
    }, session);
    if (state.session !== session) return;
    addMessage("system", result.answer);
    const label = result.blocked ? "Prompt Injection Blocked" : ({
      policy_openrouter_rag: "External policy synthesis",
      policy_lexical_rag: "Local policy retrieval",
      policy_no_match: "No policy match",
      archive_lexical: "Local archive retrieval",
      archive_no_match: "No archive match",
      archive_unavailable: "Archive unavailable",
      guarded_fallback: "Policy index unavailable",
    })[result.chat_mode] || "Processed";
    $("#chat-mode").textContent = label;
    $("#chat-mode").className = `state-pill ${result.blocked ? "state-blocked" : "state-local"}`;
    $("#ghosted-prompt").textContent = result.ghosted_prompt_preview || "No sensitive prompt tokens detected.";
    renderSources($("#rag-sources"), result.rag_sources || []);
    renderAudit(result.audit);
    await refreshStatus(session);
  } catch (error) {
    if (state.session === session) addMessage("system", error.message);
  } finally {
    if (state.session === session) setBusy(button, false);
  }
}

function clearPreview() {
  if (state.previewUrl) URL.revokeObjectURL(state.previewUrl);
  state.previewUrl = null;
  state.previewUpload = null;
  $("#preview-image").removeAttribute("src");
  $("#preview-image").hidden = true;
  $("#preview-download").removeAttribute("href");
  $("#preview-media").hidden = true;
  $("#preview-error").hidden = true;
  $("#preview-error").textContent = "";
}

async function showPreview(result, session) {
  const path = result.redacted_image_url || result.ghosted_output_path;
  if (!path) return;
  // Only accept a generated file path. The token never enters the image or download URL.
  if (!/^\/ghosted_outputs\/[A-Za-z0-9_.-]+$/.test(path)) {
    throw new Error("The host returned an invalid preview path.");
  }
  const response = await protectedFetch(path, {}, session);
  const blob = await response.blob();
  if (state.session !== session) return;
  const expectedType = result.redacted_image_url ? "image/png" : "text/plain";
  if (blob.type.split(";")[0] !== expectedType) {
    throw new Error("The host returned an unexpected preview format.");
  }
  state.previewUrl = URL.createObjectURL(blob);
  state.previewUpload = result.request_id;
  const link = $("#preview-download");
  link.href = state.previewUrl;
  link.download = result.redacted_image_url ? "launchpad-preview.png" : "launchpad-preview.txt";
  if (result.redacted_image_url) {
    $("#preview-image").src = state.previewUrl;
    $("#preview-image").hidden = false;
  }
  $("#preview-media").hidden = false;
}

async function handleUpload(event) {
  event.preventDefault();
  const button = event.currentTarget.querySelector("button");
  const fileInput = $("#file-input");
  const session = state.session;
  if (!fileInput.files.length || !session) return;
  clearPreview();
  $("#upload-state").textContent = "Processing";
  $("#sensitive-types").replaceChildren();
  $("#document-analysis").textContent = "";
  $("#vault-confirmation").textContent = "";
  $("#ghosted-output").textContent = "";
  const body = new FormData();
  body.append("file", fileInput.files[0]);
  setBusy(button, true);

  try {
    const result = await api("/api/vision/ghost", {method: "POST", body}, session);
    if (state.session !== session) return;
    $("#upload-state").textContent = ({
      masked: "Mask applied", preview: "Preview available", stored: "Stored",
    })[result.preview_status] || "Processed";
    $("#sensitive-types").innerHTML = result.detected_sensitive_types.map(chipHtml).join("");
    renderDocumentAnalysis(result.document_analysis || {});
    $("#ghosted-output").textContent = result.ghosted_output_preview;
    $("#vault-confirmation").textContent = result.vault_confirmation;
    renderAudit(result.audit);
    try {
      await showPreview(result, session);
    } catch (error) {
      if (state.session !== session) return;
      $("#preview-error").textContent = `Preview unavailable. ${error.message}`;
      $("#preview-error").hidden = false;
    }
    await refreshStatus(session);
    await loadVault(session);
  } catch (error) {
    if (state.session === session) {
      $("#upload-state").textContent = "Request failed";
      $("#ghosted-output").textContent = error.status === 413 ? "The selected file or image exceeds the size limit."
        : error.status === 415 ? "Choose a valid UTF-8 text file, PNG, or JPEG." : error.message;
    }
  } finally {
    if (state.session === session) setBusy(button, false);
  }
}

async function loadVault(session, append = false) {
  const query = append && state.vaultBefore ? `?before=${encodeURIComponent(state.vaultBefore)}` : "";
  const result = await api(`/api/vault${query}`, {}, session);
  if (state.session !== session) return;
  const list = $("#vault-inventory");
  if (!append) list.replaceChildren();
  if (!append && !result.items.length) list.textContent = "No stored files.";
  for (const item of result.items) {
    const row = document.createElement("article");
    row.className = "source-item vault-item";
    const label = document.createElement("span");
    label.textContent = `${item.request_id} · ${item.preview_count} previews`;
    const button = document.createElement("button");
    button.className = "primary-button";
    button.textContent = "Delete";
    button.addEventListener("click", async () => {
      if (!window.confirm("Delete this original and its generated previews?")) return;
      setBusy(button, true);
      try {
        const deleted = await api(`/api/vault/${encodeURIComponent(item.request_id)}`, {method: "DELETE"}, session);
        if (state.session !== session) return;
        if (state.previewUpload === item.request_id) {
          clearPreview();
          $("#ghosted-output").textContent = "Preview deleted.";
          $("#vault-confirmation").textContent = "Original deleted.";
        }
        $("#vault-message").textContent = "Original and generated previews deleted.";
        renderAudit(deleted.audit);
        await loadVault(session);
        await refreshStatus(session);
      } catch (error) {
        if (state.session === session) $("#vault-message").textContent = error.message;
      } finally {
        setBusy(button, false);
      }
    });
    row.append(label, button);
    list.append(row);
  }
  state.vaultBefore = result.next_before;
  $("#vault-more").hidden = !state.vaultBefore;
}

async function loadHistory(session, append = false) {
  const query = append && state.auditBefore ? `?before=${encodeURIComponent(state.auditBefore)}` : "";
  const result = await api(`/api/audit/history${query}`, {}, session);
  if (state.session !== session) return;
  const list = $("#audit-history");
  if (!append) list.replaceChildren();
  if (!append && !result.items.length) list.textContent = "No events recorded.";
  for (const item of result.items) {
    const button = document.createElement("button");
    button.className = "primary-button history-item";
    const time = item.timestamp ? new Date(item.timestamp).toLocaleString() : "Date unavailable";
    const outcome = item.event_type === "transfer.pending" ? "Possible external transfer" : item.data_residency;
    button.textContent = `${item.workflow || "Legacy event"} · ${outcome} · ${time}`;
    button.addEventListener("click", () => renderAudit(item));
    list.append(button);
  }
  state.auditBefore = result.next_before;
  $("#audit-more").hidden = !state.auditBefore;
}

function disconnect(message = "Enter the operator token to connect.") {
  state.session?.controller.abort();
  state.session = null;
  state.status = null;
  clearPreview();
  $("#private-workspace").hidden = true;
  $(".tabbar").hidden = true;
  $("#open-audit").hidden = true;
  $("#disconnect-api").hidden = true;
  $("#connection-form").hidden = false;
  $("#connection-status").textContent = message;
  $("#api-token").value = "";
  $("#audit-drawer").classList.remove("is-open");
  $("#audit-drawer").setAttribute("aria-hidden", "true");
  for (const id of ["chat-log", "workflow-grid", "global-badges", "sensitive-types", "document-analysis", "rag-sources", "vault-inventory", "audit-history", "vault-message", "history-message", "score-result"]) {
    $(`#${id}`).replaceChildren();
  }
  $("#chat-form").reset();
  $("#score-form").reset();
  setBusy($("#score-form button"), false);
  $("#chat-corpus").value = "policy";
  $("#allow-external").checked = false;
  updateCorpus();
  state.vaultBefore = state.auditBefore = null;
  $("#vault-more").hidden = $("#audit-more").hidden = true;
  $("#upload-form").reset();
  $("#file-label").textContent = "Choose document or image";
  $("#ghosted-prompt").textContent = "No prompt yet.";
  $("#ghosted-output").textContent = "No file processed yet.";
  $("#vault-confirmation").textContent = "No original file stored yet.";
  $("#chat-mode").textContent = "No activity";
  $("#chat-mode").className = "state-pill state-local";
  $("#upload-state").textContent = "No activity";
  renderAudit({data_residency: "NO_ACTIVITY"});
  for (const id of ["connect-api", "chat-form", "upload-form"]) {
    setBusy(id === "connect-api" ? $(`#${id}`) : $(`#${id} button`), false);
  }
  setScreen("command");
}

async function connect(event) {
  event.preventDefault();
  const input = $("#api-token");
  const token = input.value.trim();
  if (!token) return;
  disconnect("Connecting to Launchpad…");
  const session = {token, controller: new AbortController()};
  state.session = session;
  setBusy($("#connect-api"), true);
  const timer = setTimeout(() => session.controller.abort(), 6000);
  try {
    const status = await api("/api/status", {}, session);
    const audit = await api("/api/audit/latest", {}, session);
    if (state.session !== session) return;
    renderStatus(status);
    renderAudit(audit);
    $("#private-workspace").hidden = false;
    $(".tabbar").hidden = false;
    $("#open-audit").hidden = false;
    $("#disconnect-api").hidden = false;
    $("#connection-form").hidden = true;
    $("#connection-status").textContent = "Connected to Launchpad.";
  } catch (error) {
    if (state.session !== session) return;
    const message = error.status === 401 ? "Incorrect operator token. Try again."
      : error.status === 503 ? "The host has no operator token configured."
      : error.name === "AbortError" ? "The Launchpad host did not respond."
      : error.message;
    disconnect(message);
    input.focus();
  } finally {
    clearTimeout(timer);
    if (state.session === session) setBusy($("#connect-api"), false);
  }
}

async function refreshList(load, message, append = false) {
  const session = state.session;
  if (!session) return;
  try {
    await load(session, append);
  } catch (error) {
    if (state.session === session) $(message).textContent = error.message;
  }
}

function bindUi() {
  $("#connection-form").addEventListener("submit", connect);
  $("#disconnect-api").addEventListener("click", () => {
    disconnect();
    $("#api-token").focus();
  });
  $$(".tab-button").forEach((button) => {
    button.addEventListener("click", () => {
      const screen = button.dataset.screen;
      setScreen(screen);
      if (screen === "ghost") refreshList(loadVault, "#vault-message");
      if (screen === "audit") refreshList(loadHistory, "#history-message");
    });
  });
  $("#chat-form").addEventListener("submit", handleChat);
  $("#score-form").addEventListener("submit", handleScore);
  $("#chat-corpus").addEventListener("change", updateCorpus);
  $("#vault-more").addEventListener("click", () => refreshList(loadVault, "#vault-message", true));
  $("#audit-more").addEventListener("click", () => refreshList(loadHistory, "#history-message", true));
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
  const risk = state.status?.latest_risk_score ?? null;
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
    const wave = risk === null ? 0 : Math.sin(progress * 10 + t) * 16 + Math.sin(progress * 27 - t) * 6;
    const y = height * 0.55 - wave - risk * 0.35;
    if (x === 0) ctx.moveTo(x, y);
    else ctx.lineTo(x, y);
  }
  ctx.stroke();

  ctx.fillStyle = "rgba(255,255,255,0.88)";
  ctx.font = "700 18px system-ui, sans-serif";
  ctx.fillText("Security Signal", 22, 36);
  ctx.font = "800 54px system-ui, sans-serif";
  ctx.fillText(risk === null ? "—" : String(risk), 22, 100);

  requestAnimationFrame(drawSignal);
}

bindUi();
disconnect();
drawSignal();
