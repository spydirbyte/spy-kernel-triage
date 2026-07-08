let reportData = null;
let activeFilter = "all";

function displayReport(data, statusText) {
  reportData = data;
  document.getElementById("load-status").textContent = statusText;
  renderSummary();
  renderFindings();
  document.getElementById("summary-bar").style.display = "flex";
  document.getElementById("filter-row").style.display = "flex";
}

document.getElementById("file-input").addEventListener("change", (e) => {
  const file = e.target.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = (event) => {
    try {
      const data = JSON.parse(event.target.result);
      displayReport(data, `${file.name} — ${data.findings.length} findings`);
    } catch (err) {
      document.getElementById("load-status").textContent = `parse error: ${err.message}`;
    }
  };
  reader.readAsText(file);
});

// ---------------------------------------------------------------------------
// Run trace panel
// ---------------------------------------------------------------------------
const runPanelToggle = document.getElementById("run-panel-toggle");
const runPanelBody = document.getElementById("run-panel-body");
if (runPanelToggle) {
  runPanelToggle.addEventListener("click", () => {
    const collapsed = runPanelBody.classList.toggle("collapsed");
    runPanelToggle.textContent = collapsed ? "\u25bc expand" : "\u25b2 collapse";
  });
}

const btnRunTrace = document.getElementById("btn-run-trace");
if (btnRunTrace) {
  btnRunTrace.addEventListener("click", runTrace);
}

async function runTrace() {
  const statusEl = document.getElementById("run-status");
  const compileCommands = document.getElementById("input-compile-commands").value.trim();
  if (!compileCommands) {
    statusEl.textContent = "compile_commands.json path is required.";
    statusEl.className = "run-status error";
    return;
  }

  const formData = new FormData();
  ["smatch", "sparse", "coccinelle"].forEach((tool) => {
    const input = document.getElementById(`input-file-${tool}`);
    if (input && input.files.length) {
      formData.append(`file_${tool}`, input.files[0]);
    }
  });

  if (!formData.has("file_smatch") && !formData.has("file_sparse") && !formData.has("file_coccinelle")) {
    statusEl.textContent = "Upload at least one analyzer output file.";
    statusEl.className = "run-status error";
    return;
  }

  formData.append("compile_commands", compileCommands);
  formData.append("subsystem", document.getElementById("input-subsystem").value.trim());
  formData.append("kernel_config", document.getElementById("input-kernel-config").value.trim());
  formData.append("entrypoints", document.getElementById("input-entrypoints").value.trim());
  formData.append("libclang_path", document.getElementById("input-libclang").value.trim());
  formData.append("line_window", document.getElementById("input-line-window").value.trim());

  btnRunTrace.disabled = true;
  btnRunTrace.textContent = "RUNNING TRACE...";
  statusEl.textContent = "Parsing findings, building call graph, tracing reachability — this can take a while on a large subsystem...";
  statusEl.className = "run-status";

  try {
    const res = await fetch("/api/run", { method: "POST", body: formData });
    const data = await res.json();
    if (!data.ok) {
      statusEl.textContent = `Error: ${data.error}`;
      statusEl.className = "run-status error";
      return;
    }
    const meta = data.meta;
    statusEl.textContent =
      `Parsed ${meta.total_findings_parsed} findings, deduped to ${meta.groups_after_dedup}. ` +
      `Call graph: ${meta.call_graph_build.processed} files processed, ${meta.call_graph_build.skipped.length} failed. ` +
      (meta.hardening_checked ? "Hardening config checked." : "No kernel config provided.");
    statusEl.className = "run-status success";
    displayReport(data, `live trace — ${data.findings.length} findings`);
    runPanelBody.classList.add("collapsed");
    runPanelToggle.textContent = "\u25bc expand";
  } catch (err) {
    statusEl.textContent = `Request failed: ${err.message}`;
    statusEl.className = "run-status error";
  } finally {
    btnRunTrace.disabled = false;
    btnRunTrace.textContent = "RUN TRACE \u25b8";
  }
}

document.querySelectorAll(".filter-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".filter-btn").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    activeFilter = btn.dataset.filter;
    renderFindings();
  });
});

function escapeHtml(str) {
  const div = document.createElement("div");
  div.textContent = str == null ? "" : String(str);
  return div.innerHTML;
}

function renderSummary() {
  const counts = reportData.summary.by_verdict;
  document.getElementById("count-reachable").textContent = counts.REACHABLE || 0;
  document.getElementById("count-possibly").textContent = counts.POSSIBLY_REACHABLE || 0;
  document.getElementById("count-nopath").textContent = counts.NO_PATH_FOUND || 0;
  document.getElementById("count-unknown").textContent = counts.UNKNOWN || 0;
}

function renderFindings() {
  const container = document.getElementById("findings-container");
  const findings = reportData.findings.filter(
    (f) => activeFilter === "all" || f.reachability.verdict === activeFilter
  );

  if (!findings.length) {
    container.innerHTML = `<div class="empty-state">NO FINDINGS MATCH THIS FILTER</div>`;
    return;
  }

  container.innerHTML = findings.map((f) => renderCard(f)).join("");

  container.querySelectorAll(".finding-head").forEach((head) => {
    head.addEventListener("click", () => {
      head.nextElementSibling.classList.toggle("open");
    });
  });
}

// ---------------------------------------------------------------------------
// The signature: an animated circuit-trace diagram showing the call chain
// from entry point to flagged line, with a pulse traveling the path via
// native SVG SMIL animation (no extra libraries needed for this).
// ---------------------------------------------------------------------------
const VERDICT_COLOR = {
  REACHABLE: "#ff4757",
  POSSIBLY_REACHABLE: "#ffb454",
  NO_PATH_FOUND: "#2dd4a7",
  UNKNOWN: "#656b78",
};

function truncateLabel(label, max = 18) {
  if (label.length <= max) return label;
  return label.slice(0, max - 1) + "…";
}

function buildTraceSVG(path, verdict) {
  const color = VERDICT_COLOR[verdict] || VERDICT_COLOR.UNKNOWN;
  const nodeCount = path.length;
  const width = Math.max(320, nodeCount * 160);
  const spacing = width / (nodeCount + 1);
  const y = 58;

  const nodes = path.map((name, i) => ({ x: spacing * (i + 1), y, label: name }));
  const railD = nodes.map((n, i) => `${i === 0 ? "M" : "L"} ${n.x} ${n.y}`).join(" ");

  const lines = nodes
    .slice(0, -1)
    .map((n, i) => {
      const next = nodes[i + 1];
      return `<line x1="${n.x}" y1="${n.y}" x2="${next.x}" y2="${next.y}" stroke="${color}" stroke-width="1.5" opacity="0.35"/>`;
    })
    .join("");

  const nodeMarkers = nodes
    .map((n, i) => {
      const isEntry = i === 0;
      const isTarget = i === nodes.length - 1;
      const r = isEntry || isTarget ? 7 : 5;
      const fill = isTarget ? color : "#12151b";
      const tag = isEntry ? "ENTRY" : isTarget ? "FLAGGED LINE" : "";
      return `
        <circle cx="${n.x}" cy="${n.y}" r="${r}" fill="${fill}" stroke="${color}" stroke-width="2">
          <title>${escapeHtml(n.label)}</title>
        </circle>
        ${tag ? `<text x="${n.x}" y="${n.y - 16}" text-anchor="middle" class="trace-node-sub">${tag}</text>` : ""}
        <text x="${n.x}" y="${n.y + 24}" text-anchor="middle" class="trace-node-label">${escapeHtml(truncateLabel(n.label))}</text>
      `;
    })
    .join("");

  const pulse = `
    <circle r="4" fill="${color}">
      <animateMotion dur="2.2s" repeatCount="indefinite" path="${railD}"></animateMotion>
    </circle>
  `;

  return `
    <div style="overflow-x:auto;">
      <svg class="trace-svg" viewBox="0 0 ${width} 90" style="min-width:${width}px;">
        ${lines}
        ${nodeMarkers}
        ${pulse}
      </svg>
    </div>
  `;
}

function renderCard(f) {
  const verdict = f.reachability.verdict;
  const messages = f.messages.map((m) => `<li>${escapeHtml(m)}</li>`).join("");

  const traceHtml = f.reachability.path
    ? buildTraceSVG(f.reachability.path, verdict)
    : `<div class="trace-no-path">no resolved path — ${escapeHtml(f.reachability.default_privilege_note || "")}</div>`;

  const privChecks = f.privilege_checks_on_path.length
    ? f.privilege_checks_on_path
        .map((p) => `<div class="priv-check-row">${escapeHtml(p.function)}() — ${p.capability_checks.map(escapeHtml).join(", ")}</div>`)
        .join("")
    : `<div class="no-priv-note">no capable()/ns_capable() checks found along this path</div>`;

  const hardeningEntries = Object.entries(f.relevant_hardening || {});
  const hardeningHtml = hardeningEntries.length
    ? hardeningEntries
        .map(
          ([name, info]) => `
        <div class="hardening-row">
          <span>${escapeHtml(name)}<br><span class="hardening-desc">${escapeHtml(info.description)}</span></span>
          <span class="hardening-status ${info.enabled ? "on" : "off"}">${info.enabled ? "ENABLED" : "DISABLED"}</span>
        </div>`
        )
        .join("")
    : `<div class="no-hardening-note">no hardening flags checked, or none relevant to this category</div>`;

  return `
    <div class="finding-card v-${verdict}">
      <div class="finding-head">
        <div class="finding-loc">${escapeHtml(f.file)}:${f.line} <span class="fn">${escapeHtml(f.function || "?")}</span></div>
        <div class="finding-meta">
          <span class="badge">${escapeHtml(f.category)}</span>
          <span class="badge">${escapeHtml(f.tools.join(", "))}</span>
          <span class="verdict-tag v-${verdict}">${verdict.replace(/_/g, " ")}</span>
        </div>
      </div>
      <div class="finding-body">
        <div class="finding-section">
          <div class="finding-section-label">Messages (${f.finding_count})</div>
          <ul class="messages-list">${messages}</ul>
        </div>
        <div class="finding-section">
          <div class="finding-section-label">Trace to entry point</div>
          ${traceHtml}
        </div>
        <div class="finding-section">
          <div class="finding-section-label">Privilege checks on path</div>
          ${privChecks}
        </div>
        <div class="finding-section">
          <div class="finding-section-label">Relevant hardening options</div>
          ${hardeningHtml}
        </div>
      </div>
    </div>
  `;
}
