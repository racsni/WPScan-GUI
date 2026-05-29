"use strict";

// ── State ────────────────────────────────────────────────────────────────────
let _activeScanId  = null;
let _activeBfId    = null;
let _activeAutoId  = null;
let _activeMode    = "quick";
let _autoScroll   = true;
let _lineCount    = 0;
let _diffSel      = [];        // up to 2 scan IDs for compare
let _chartComp    = null;
let _chartPlug    = null;
let _chartTheme   = null;

const CHART_COLORS = {
  red:    "#da3633", green:  "#3fb950",
  yellow: "#d29922", cyan:   "#76e3ea",
  blue:   "#58a6ff", muted:  "#30363d",
};

// ── Socket.IO ────────────────────────────────────────────────────────────────
const socket = io({ transports: ["websocket", "polling"] });

socket.on("connect", () => {
  setBadge("connBadge", "connected", "● Connected");
  loadHistory();
  loadScheduleJobs();
  // Restore auto pentest state after reconnect
  if (_activeAutoId) {
    fetch(`/api/auto/${_activeAutoId}/status`)
      .then(r => r.json())
      .then(d => { if (!d.error) _restoreAutoPhases(d); })
      .catch(() => {});
  }
});
socket.on("disconnect", () => setBadge("connBadge", "disconnected", "● Disconnected"));

socket.on("scan_line", ({ id, line }) => {
  if (id === _activeScanId) appendLine(line);
});

socket.on("scan_progress", ({ id, pct, label }) => {
  if (id !== _activeScanId) return;
  show("progressWrap", true);
  const bar = $("progressBar");
  bar.style.width = pct + "%";
  bar.setAttribute("aria-valuenow", pct);
  $("progressLabel").textContent = `${label} — ${pct}%`;
});

socket.on("scan_status", ({ id, status, msg }) => {
  if (id !== _activeScanId) return;
  setStatusBadge(status);
  if (status === "done") {
    setStartBtn(false);
    show("stopBtn", false);
    showReportCard(id);
    toast("Scan complete — reports ready", "success");
    loadHistory();
    $("progressBar").classList.remove("progress-bar-animated", "progress-bar-striped");
  } else if (status === "stopped") {
    setStartBtn(false);
    show("stopBtn", false);
    show("progressWrap", false);
    toast("Scan stopped", "warning");
    loadHistory();
  } else if (status === "error") {
    setStartBtn(false);
    show("stopBtn", false);
    show("progressWrap", false);
    toast("Error: " + (msg || "unknown"), "danger");
    loadHistory();
  }
});

socket.on("scan_chart", (data) => {
  if (data.id !== _activeScanId) return;
  renderCharts(data);
});

socket.on("batch_progress", ({ batch_id, current, total, target }) => {
  show("batchStatus", true);
  $("batchLabel").textContent = target.replace(/^https?:\/\//, "");
  $("batchCount").textContent = `${current}/${total}`;
  $("batchBar").style.width = Math.round((current / total) * 100) + "%";
  loadHistory();
});

socket.on("batch_done", ({ total }) => {
  $("batchLabel").textContent = `All ${total} scans complete`;
  $("batchBar").style.width = "100%";
  $("batchStartBtn").disabled = false;
  toast(`Batch complete — ${total} scans`, "success");
  loadHistory();
});

socket.on("bf_line", ({ id, line }) => {
  if (id !== _activeBfId) return;
  const term = $("bfTerminal");
  const clean = (line || "").replace(/\r/g, "");
  const sp = document.createElement("span");
  sp.className = "tl" + _lineClass(clean);
  sp.textContent = clean;
  term.appendChild(sp);
  term.scrollTop = term.scrollHeight;
});

socket.on("bf_status", ({ id, status, msg }) => {
  if (id !== _activeBfId) return;
  if (status === "done") {
    show("bfStopBtn", false);
    $("bfStartBtn").disabled = false;
    toast("Brute force complete", "success");
  } else if (status === "error") {
    show("bfStopBtn", false);
    $("bfStartBtn").disabled = false;
    toast("BF error: " + (msg || ""), "danger");
  }
});

socket.on("scheduled_scan_started", ({ scan_id, target }) => {
  toast(`Scheduled scan started: ${target.replace(/^https?:\/\//, "")}`, "info");
  loadHistory();
  loadScheduleJobs();
});

socket.on("update_started", () => {
  $("updateTerminal").innerHTML = "";
  $("updateRunBtn").disabled = true;
});
socket.on("update_line", ({ line }) => {
  const term = $("updateTerminal");
  const sp   = document.createElement("span");
  sp.className = "tl";
  sp.textContent = line;
  term.appendChild(sp);
  term.scrollTop = term.scrollHeight;
});
socket.on("update_done", ({ exit_code, error }) => {
  $("updateRunBtn").disabled = false;
  if (error) {
    toast("Update failed: " + error, "danger");
  } else {
    toast("WPScan DB updated successfully", "success");
  }
});

socket.on("auto_progress", ({ id, phase, status, msg }) => {
  if (id !== _activeAutoId) return;
  const phaseEl = $("aphase-" + phase);
  const iconEl  = $("aphicon-" + phase);
  const msgEl   = $("aphmsg-" + phase);
  if (!phaseEl) return;
  phaseEl.className = "auto-phase aph-" + status;
  if (msgEl) msgEl.textContent = msg || "";
  const icons = {
    pending: '<i class="bi bi-circle text-muted"></i>',
    running: '<span class="spinner-border spinner-border-sm" style="width:.9rem;height:.9rem;border-width:2px;color:var(--accent)"></span>',
    done:    '<i class="bi bi-check-circle-fill" style="color:var(--green)"></i>',
    skipped: '<i class="bi bi-dash-circle" style="color:var(--muted)"></i>',
    stopped: '<i class="bi bi-stop-circle" style="color:var(--yellow)"></i>',
    error:   '<i class="bi bi-x-circle-fill" style="color:var(--red)"></i>',
  };
  if (iconEl) iconEl.innerHTML = icons[status] || icons.pending;
});

socket.on("auto_line", ({ id, line }) => {
  if (id !== _activeAutoId) return;
  const term = $("autoTerminal");
  if (!term) return;
  const clean = (line || "").replace(/\r/g, "");
  const sp = document.createElement("span");
  sp.className = "tl" + _lineClass(clean);
  sp.textContent = clean || "";
  if (!clean) sp.className = "tl tl-blank";
  term.appendChild(sp);
  term.scrollTop = term.scrollHeight;
  const cnt = $("autoLineCount");
  if (cnt) cnt.textContent = term.children.length + " lines";
});

socket.on("auto_done", ({ id, status }) => {
  if (id !== _activeAutoId) return;
  show("autoStopBtn", false);
  const btn = $("autoStartBtn");
  if (btn) { btn.disabled = false; btn.innerHTML = '<i class="bi bi-rocket-takeoff me-1"></i> Start Full Pentest'; }
  if (status === "done") {
    show("autoReportBtns", true);
    toast("Full Pentest complete — reports ready", "success");
  } else if (status === "stopped") {
    toast("Auto Pentest stopped", "warning");
  } else if (status === "error") {
    toast("Auto Pentest error", "danger");
  }
  loadHistory();
});

// ── Scan control ─────────────────────────────────────────────────────────────
function _genScanId() {
  return Math.random().toString(36).slice(2, 10) + Date.now().toString(36).slice(-4);
}

function startScan() {
  const urls = getTargetUrls("targetUrl");
  if (!urls.length) { toast("Adj meg legalább egy target URL-t", "danger"); return; }
  // Multiple URLs → route to Batch tab automatically
  if (urls.length > 1) {
    $("batchTargets").value = urls.join("\n");
    document.querySelector('[data-tab="batch"]')?.click();
    toast(`${urls.length} URL átirányítva a Batch fülre`, "info");
    return;
  }
  const target   = urls[0];
  const apiToken = $("apiToken").value.trim();
  const opts = {
    disable_tls:  $("optTls")?.checked       ?? false,
    force:        $("optForce")?.checked     ?? false,
    random_agent: $("optRandAgent")?.checked ?? false,
    proxy:        ($("optProxy")?.value || "").trim() || null,
  };

  if (!target) { toast("Please enter a target URL", "danger"); $("targetUrl").focus(); return; }

  clearTerminal();
  show("chartCard", false);
  show("progressWrap", false);
  const pb = $("progressBar");
  if (pb) { pb.style.width = "0%"; pb.classList.add("progress-bar-animated", "progress-bar-striped"); }

  // Generate ID client-side so _activeScanId is set BEFORE the fetch,
  // ensuring no scan_line events are missed due to the HTTP round-trip delay.
  const scanId = _genScanId();
  _activeScanId = scanId;
  setStartBtn(true);
  show("stopBtn", true);
  show("reportCard", false);
  setStatusBadge("starting");
  const smeta = $("scanMeta");
  if (smeta) smeta.textContent = `${target}  [${_activeMode}]`;
  appendLine(`[*] Target: ${target}`);
  appendLine(`[*] Mode:   ${_activeMode}`);
  appendLine("");

  fetch("/api/scan/start", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ target, mode: _activeMode, api_token: apiToken, opts, scan_id: scanId }),
  })
  .then(r => r.json())
  .then(data => {
    if (data.error) {
      toast(data.error, "danger");
      _activeScanId = null;
      setStartBtn(false);
      show("stopBtn", false);
      setStatusBadge("error");
      return;
    }
    // Server may have assigned a different ID; sync if so
    if (data.id !== scanId) {
      _activeScanId = data.id;
      appendLine(`[*] Scan ID: ${data.id}`);
    }
    setStatusBadge("running");
    loadHistory();
  })
  .catch(e => {
    toast("Error: " + e.message, "danger");
    _activeScanId = null;
    setStartBtn(false);
    show("stopBtn", false);
  });
}

function stopScan() {
  if (!_activeScanId) return;
  fetch(`/api/scan/${_activeScanId}/stop`, { method: "POST" })
    .then(() => toast("Stop signal sent", "warning"));
}

// ── Mode selection ───────────────────────────────────────────────────────────
function selectMode(mode) {
  _activeMode = mode;
  document.querySelectorAll(".mode-item").forEach(el =>
    el.classList.toggle("active", el.dataset.mode === mode));
}

// ── Terminal ─────────────────────────────────────────────────────────────────
function _lineClass(line) {
  if (!line) return " tl-blank";
  if (/^\[✓\]/.test(line)) return " tl-check";
  if (/^\[!\]/.test(line) || /\bVulnerabilit/i.test(line) || /\bRCE\b|\bSQLi\b/i.test(line)) return " tl-vuln";
  if (/^\[\+\]/.test(line)) return " tl-plus";
  if (/^\[i\]/.test(line)) return " tl-info";
  if (/^\[\*\]/.test(line)) return " tl-star";
  if (/^ \| URL:| \| Found By:| \| Version:| \| Location:/.test(line)) return " tl-url";
  if (/^[\s─_]+$/.test(line)) return " tl-sep";
  return "";
}

function appendLine(raw) {
  const term = $("terminal");
  const welcome = term.querySelector(".term-welcome");
  if (welcome) welcome.remove();

  // Strip stray \r characters left from CRLF
  const line = (raw || "").replace(/\r/g, "");

  if (!line) {
    const br = document.createElement("span");
    br.className = "tl tl-blank";
    term.appendChild(br);
  } else {
    const sp = document.createElement("span");
    sp.className = "tl" + _lineClass(line);
    sp.textContent = line;
    term.appendChild(sp);
  }

  _lineCount++;
  $("lineCount").textContent = `${_lineCount} lines`;
  if (_autoScroll) term.scrollTop = term.scrollHeight;
}

function clearTerminal() {
  $("terminal").innerHTML = "";
  _lineCount = 0;
  $("lineCount").textContent = "0 lines";
}

function clearAutoTerminal() {
  const t = $("autoTerminal");
  if (t) t.innerHTML = "";
  const c = $("autoLineCount");
  if (c) c.textContent = "0 lines";
}

function copyOutput() {
  const lines = [...$("terminal").querySelectorAll(".tl")].map(s => s.textContent).join("\n");
  navigator.clipboard.writeText(lines)
    .then(() => toast("Copied to clipboard", "success"))
    .catch(() => toast("Copy failed", "danger"));
}

function toggleAutoScroll() {
  _autoScroll = !_autoScroll;
  $("autoScrollBtn").style.color = _autoScroll ? "var(--accent)" : "";
  if (_autoScroll) $("terminal").scrollTop = $("terminal").scrollHeight;
}

// ── Charts ───────────────────────────────────────────────────────────────────
function renderCharts(data) {
  show("chartCard", true);

  // WP Version + status badge
  const ver    = data.wp_version || "Unknown";
  const status = data.wp_status  || "unknown";
  const vdVer  = $("vd-version");
  if (vdVer) vdVer.textContent = ver;
  const vdBadge = $("vd-version-badge");
  if (vdBadge) {
    const badgeMap = {
      insecure: ["INSECURE", "var(--red)"],
      outdated: ["OUTDATED", "var(--yellow)"],
      latest:   ["LATEST",   "var(--green)"],
    };
    const [lbl, clr] = badgeMap[status] || ["UNKNOWN", "var(--muted)"];
    vdBadge.textContent     = lbl;
    vdBadge.style.color     = clr;
    vdBadge.style.borderColor = clr;
  }

  // Numeric stats
  const vc = data.total_vulns || 0;
  const vdVulns = $("vd-vulns");
  if (vdVulns) { vdVulns.textContent = vc; vdVulns.style.color = vc > 0 ? "var(--red)" : "var(--green)"; }

  const pc = data.plugin_count ?? ((data.plugin_status?.[0] ?? 0) + (data.plugin_status?.[1] ?? 0));
  const tc = data.theme_count  ?? ((data.theme_status?.[0]  ?? 0) + (data.theme_status?.[1]  ?? 0));
  const el = $("vd-plugins");  if (el) el.textContent = pc;
  const el2 = $("vd-themes"); if (el2) el2.textContent = tc;
  const el3 = $("vd-users");  if (el3) el3.textContent = data.users ?? 0;
  const el4 = $("vd-interesting"); if (el4) el4.textContent = data.interesting_count ?? 0;

  // Breakdown bars
  const [cCore, cPlugins, cThemes] = data.vuln_components || [0, 0, 0];
  const maxC = Math.max(cCore, cPlugins, cThemes, 1);

  const setBar = (barId, numId, val) => {
    const bar = $(barId); const num = $(numId);
    if (bar) bar.style.width = Math.round((val / maxC) * 100) + "%";
    if (num) { num.textContent = val; num.style.color = val > 0 ? "var(--red)" : "var(--muted)"; }
  };
  setBar("vd-bar-core",    "vd-num-core",    cCore);
  setBar("vd-bar-plugins", "vd-num-plugins", cPlugins);
  setBar("vd-bar-themes",  "vd-num-themes",  cThemes);
}

// ── History ──────────────────────────────────────────────────────────────────
function loadHistory() {
  fetch("/api/history").then(r => r.json()).then(renderHistory).catch(() => {});
}

function renderHistory(items) {
  _populateExploitScanSel(items.filter(i => i.type === "wpscan"));
  const el = $("historyList");
  if (!items.length) { el.innerHTML = '<div class="history-empty">No scans yet</div>'; return; }

  const TYPE_LABEL = { wpscan:"WPScan", wp_tools:"WP Tools", exploit:"Exploit", bruteforce:"BruteForce" };
  const TYPE_COLOR = { wpscan:"#58a6ff", wp_tools:"#79c0ff", exploit:"#da3633", bruteforce:"#d29922" };

  el.innerHTML = items.map(item => {
    const tgt  = (item.target || (item.targets||[]).join(", ") || "—").replace(/^https?:\/\//, "");
    const time = item.started_at ? item.started_at.slice(11, 19) : "";
    const isSelA  = _diffSel[0] === item.id;
    const isSelB  = _diffSel[1] === item.id;
    const selCls  = isSelA ? " diff-sel-a" : isSelB ? " diff-sel-b" : "";
    const selMark = isSelA ? " [A]" : isSelB ? " [B]" : "";
    const tc      = TYPE_COLOR[item.type] || "#8b949e";
    const tl      = TYPE_LABEL[item.type] || item.type;

    let repBtns = "";
    if (item.type === "wpscan" && item.reports_ready) {
      repBtns = `<div class="hi-reports">
        <button class="hi-rep-btn" onclick="event.stopPropagation();histDl('${item.id}','json')">JSON</button>
        <button class="hi-rep-btn" onclick="event.stopPropagation();histDl('${item.id}','html')">HTML</button>
        <button class="hi-rep-btn" onclick="event.stopPropagation();histDl('${item.id}','pdf')">PDF</button>
        <button class="hi-rep-btn hi-rep-diff" onclick="event.stopPropagation();selectForDiff('${item.id}')">⇄ Compare</button>
      </div>`;
    } else if (item.type === "exploit" && item.status === "done") {
      repBtns = `<div class="hi-reports">
        <button class="hi-rep-btn" onclick="event.stopPropagation();window.open('/api/exploit/${item.id}/html','_blank')">HTML</button>
        <button class="hi-rep-btn" onclick="event.stopPropagation();window.open('/api/exploit/${item.id}/pdf','_blank')">PDF</button>
      </div>`;
    } else if (item.type === "wp_tools" && item.status === "done") {
      repBtns = `<div class="hi-reports">
        <button class="hi-rep-btn" onclick="event.stopPropagation();window.open('/api/wp/report/${item.id}/html','_blank')">HTML</button>
        <button class="hi-rep-btn" onclick="event.stopPropagation();window.open('/api/wp/report/${item.id}/pdf','_blank')">PDF</button>
      </div>`;
    }

    let extraBadge = "";
    if (item.type === "exploit" && item.confirmed > 0)
      extraBadge = `<span class="hi-badge" style="color:#f85149;">${item.confirmed} confirmed</span>`;
    if (item.type === "bruteforce" && item.credentials_found > 0)
      extraBadge = `<span class="hi-badge" style="color:#f85149;">${item.credentials_found} cred(s)</span>`;

    return `
      <div class="history-item${selCls}" onclick="restoreFromHistory('${item.id}')">
        <div class="hi-target">${tgt}${selMark}</div>
        <div class="hi-meta">
          <span class="hi-dot ${item.status}"></span>
          <span class="hi-type-badge" style="color:${tc};border-color:${tc};">${tl}</span>
          <span class="hi-mode">${item.mode_label || ""}</span>
          <span class="hi-time">${time}</span>
          ${extraBadge}
        </div>
        ${repBtns}
      </div>`;
  }).join("");
}

function restoreFromHistory(id) { _activeScanId = id; }

function histDl(id, fmt) { window.location.href = `/api/reports/${id}/${fmt}`; }

// ── Diff ─────────────────────────────────────────────────────────────────────
function selectForDiff(id) {
  if (_diffSel.includes(id)) {
    _diffSel = _diffSel.filter(x => x !== id);
  } else {
    _diffSel.push(id);
    if (_diffSel.length > 2) _diffSel.shift();
  }
  show("clearDiffBtn", _diffSel.length > 0);
  loadHistory();
  if (_diffSel.length === 2) runDiff(_diffSel[0], _diffSel[1]);
}

function clearDiffSel() {
  _diffSel = [];
  show("clearDiffBtn", false);
  loadHistory();
}

function runDiff(id1, id2) {
  fetch(`/api/diff/${id1}/${id2}`)
    .then(r => r.json())
    .then(d => {
      const modal = new bootstrap.Modal($("diffModal"));
      $("diffBody").innerHTML = buildDiffHtml(d);
      modal.show();
    })
    .catch(e => toast("Diff error: " + e.message, "danger"));
}

function buildDiffHtml(d) {
  const tag = (cls, txt) => `<span class="diff-tag diff-${cls}">${txt}</span>`;
  const row = (label, items, cls) =>
    items.length ? `<div class="diff-row">${tag(cls, cls === "add" ? "+" : "−")} <b>${label}:</b> ${items.join(", ")}</div>` : "";

  const vcDelta = d.vuln_delta;
  const vcHtml  = vcDelta === 0
    ? '<span class="text-muted">No change</span>'
    : vcDelta > 0
      ? `<span class="diff-tag diff-add">+${vcDelta} new vulnerabilities</span>`
      : `<span class="diff-tag diff-rem">${vcDelta} vulnerabilities resolved</span>`;

  const wpHtml = d.wp_version.changed
    ? `<span class="diff-tag diff-rem">${d.wp_version.before}</span> → <span class="diff-tag diff-add">${d.wp_version.after}</span>`
    : `<span class="text-muted">${d.wp_version.before} (unchanged)</span>`;

  return `
    <div class="diff-header">
      <div><b>Scan A:</b> ${d.scan1.target} <span class="text-muted small">${d.scan1.started_at?.slice(0,16)}</span></div>
      <div><b>Scan B:</b> ${d.scan2.target} <span class="text-muted small">${d.scan2.started_at?.slice(0,16)}</span></div>
    </div>
    <div class="diff-section">
      <div class="diff-section-title">Vulnerability Delta</div>
      ${vcHtml}
    </div>
    <div class="diff-section">
      <div class="diff-section-title">WordPress Version</div>
      ${wpHtml}
    </div>
    <div class="diff-section">
      <div class="diff-section-title">Plugins</div>
      ${row("Added", d.plugins.added, "add") || ""}
      ${row("Removed", d.plugins.removed, "rem") || ""}
      ${!d.plugins.added.length && !d.plugins.removed.length ? '<span class="text-muted">No changes</span>' : ""}
    </div>
    <div class="diff-section">
      <div class="diff-section-title">Themes</div>
      ${row("Added", d.themes.added, "add") || ""}
      ${row("Removed", d.themes.removed, "rem") || ""}
      ${!d.themes.added.length && !d.themes.removed.length ? '<span class="text-muted">No changes</span>' : ""}
    </div>
    <div class="diff-section">
      <div class="diff-section-title">Users</div>
      ${row("Added", d.users.added, "add") || ""}
      ${row("Removed", d.users.removed, "rem") || ""}
      ${!d.users.added.length && !d.users.removed.length ? '<span class="text-muted">No changes</span>' : ""}
    </div>`;
}

// ── Batch scan ───────────────────────────────────────────────────────────────
function startBatch() {
  const targets   = $("batchTargets").value.trim();
  const mode      = $("batchMode").value;
  const apiToken  = $("apiToken").value.trim();
  if (!targets) { toast("Enter at least one target URL", "danger"); return; }

  $("batchStartBtn").disabled = true;
  $("batchBar").style.width = "0%";

  fetch("/api/scan/batch", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ targets, mode, api_token: apiToken }),
  })
  .then(r => r.json())
  .then(data => {
    if (data.error) { toast(data.error, "danger"); $("batchStartBtn").disabled = false; return; }
    show("batchStatus", true);
    toast(`Batch started — ${data.total} targets`, "success");
  })
  .catch(e => { toast(e.message, "danger"); $("batchStartBtn").disabled = false; });
}

// ── Brute force ───────────────────────────────────────────────────────────────
function startBruteforce() {
  const targets   = getTargetUrls("bfTarget");
  const usernames = $("bfUsers").value.trim();
  const wordlist  = $("bfWordlist").value.trim();
  const apiToken  = $("apiToken").value.trim();
  if (!targets.length) { toast("Adj meg legalább egy target URL-t", "danger"); return; }

  $("bfTerminal").innerHTML = "";
  $("bfStartBtn").disabled = true;
  show("bfStopBtn", true);

  const _runBf = (idx) => {
    if (idx >= targets.length) {
      $("bfStartBtn").disabled = false;
      show("bfStopBtn", false);
      if (targets.length > 1) toast(`Brute force kész — ${targets.length} target`, "success");
      return;
    }
    const target = targets[idx];
    if (targets.length > 1) {
      const sep = document.createElement("span");
      sep.className = "tl tl-target-header";
      sep.textContent = `\n${"═".repeat(50)}\n  TARGET ${idx+1}/${targets.length}: ${target}\n${"═".repeat(50)}\n`;
      $("bfTerminal").appendChild(sep);
    }
    fetch("/api/bruteforce/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target, usernames, wordlist, api_token: apiToken }),
    })
    .then(r => r.json())
    .then(data => {
      if (data.error) { toast(data.error + ` (${target})`, "danger"); _runBf(idx + 1); return; }
      _activeBfId = data.id;
    })
    .catch(e => { toast(e.message, "danger"); $("bfStartBtn").disabled = false; show("bfStopBtn", false); });
  };
  _runBf(0);
}

function stopBruteforce() {
  if (!_activeBfId) return;
  fetch(`/api/bruteforce/${_activeBfId}/stop`, { method: "POST" })
    .then(() => toast("BF stop signal sent", "warning"));
}

// ── Scheduler ────────────────────────────────────────────────────────────────
function updateSchedHint() {
  const type = $("schedType").value;
  const hints = {
    once:   "Datetime — e.g. 2026-05-15T03:00",
    daily:  "Time (HH:MM) — e.g. 03:00",
    weekly: "Day + Time — e.g. monday 03:00",
  };
  $("schedValLabel").textContent = hints[type] || "Value";
  $("schedVal").placeholder = hints[type] || "";
}

function addScheduleJob() {
  const target = $("schedTarget").value.trim();
  const mode   = $("schedMode").value;
  const stype  = $("schedType").value;
  const sval   = $("schedVal").value.trim();
  const apiToken = $("apiToken").value.trim();
  if (!target || !sval) { toast("Fill in target and schedule value", "danger"); return; }

  fetch("/api/scheduler/jobs", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ target, mode, stype, sval, api_token: apiToken }),
  })
  .then(r => r.json())
  .then(data => {
    if (data.error) { toast(data.error, "danger"); return; }
    toast("Job scheduled", "success");
    loadScheduleJobs();
    $("schedTarget").value = "";
    $("schedVal").value    = "";
  })
  .catch(e => toast(e.message, "danger"));
}

function loadScheduleJobs() {
  fetch("/api/scheduler/jobs")
    .then(r => r.json())
    .then(renderSchedJobs)
    .catch(() => {});
}

function renderSchedJobs(jobs) {
  const el = $("schedJobs");
  if (!jobs.length) { el.innerHTML = '<div class="history-empty">No jobs scheduled</div>'; return; }
  el.innerHTML = jobs.map(j => {
    const next = j.next_run ? j.next_run.slice(0, 16).replace("T", " ") : "—";
    return `
      <div class="history-item">
        <div class="hi-target">${j.name}</div>
        <div class="hi-meta">
          <span class="hi-mode">Next: ${next}</span>
          <button class="hi-rep-btn ms-auto" onclick="deleteJob('${j.id}')">
            <i class="bi bi-trash"></i>
          </button>
        </div>
      </div>`;
  }).join("");
}

function deleteJob(jid) {
  fetch(`/api/scheduler/jobs/${jid}`, { method: "DELETE" })
    .then(r => r.json())
    .then(() => { toast("Job removed", "success"); loadScheduleJobs(); })
    .catch(e => toast(e.message, "danger"));
}

// ── DB Update ────────────────────────────────────────────────────────────────
let _updateModal = null;

function openUpdateModal() {
  if (!_updateModal) _updateModal = new bootstrap.Modal($("updateModal"));
  _updateModal.show();
}

function runUpdate() {
  fetch("/api/wpscan/update", { method: "POST" })
    .then(() => toast("Update started…", "info"))
    .catch(e => toast(e.message, "danger"));
}

// ── Reports ──────────────────────────────────────────────────────────────────
function download(fmt) {
  if (!_activeScanId) return;
  window.location.href = `/api/reports/${_activeScanId}/${fmt}`;
}

function showReportCard(scanId) {
  show("reportCard", true);
  $("reportMeta").textContent = `Scan ${scanId}`;
}

// ── Tabs ─────────────────────────────────────────────────────────────────────
document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll(".left-tab").forEach(btn => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".left-tab").forEach(b => b.classList.remove("active"));
      document.querySelectorAll(".tab-pane").forEach(p => p.classList.remove("active"));
      btn.classList.add("active");
      $("tab-" + btn.dataset.tab).classList.add("active");
    });
  });

  $("stopBtn")?.addEventListener("click", stopScan);
  loadToken();
  loadProxy();
  loadHistory();
  loadScheduleJobs();
  updateSchedHint();
});

// ── API Token + Quota ─────────────────────────────────────────────────────────
const TOKEN_KEY = "wpscan_api_token";
const PROXY_KEY = "wpscan_proxy";

function _syncTokenFields(val) {
  const ids = ["apiToken", "autoApiToken"];
  ids.forEach(id => { const el = $(id); if (el && !el.value.trim()) el.value = val; });
}

function loadToken() {
  const saved = localStorage.getItem(TOKEN_KEY) || "";
  if (saved) {
    const main = $("apiToken");
    if (main) main.value = saved;
    const auto = $("autoApiToken");
    if (auto && !auto.value.trim()) auto.value = saved;
    _updateTokenUI(true);
    fetchQuota(saved);
  }
}
function saveToken() {
  const val = $("apiToken").value.trim();
  if (val) {
    localStorage.setItem(TOKEN_KEY, val);
    _syncTokenFields(val);
    _updateTokenUI(true);
    toast("API token saved", "success");
    fetchQuota(val);
  } else {
    clearToken();
  }
}

function fetchQuota(token) {
  if (!token) token = localStorage.getItem(TOKEN_KEY) || "";
  if (!token) return;
  fetch(`/api/wpscan/quota?token=${encodeURIComponent(token)}`)
    .then(r => r.json())
    .then(data => {
      const badge = $("quotaBadge");
      if (!badge) return;
      if (data.error || data.requests_remaining === undefined) {
        badge.classList.add("d-none");
        return;
      }
      const remaining = data.requests_remaining;
      badge.textContent = `API: ${remaining} req left`;
      badge.className = `badge badge-quota ${remaining < 10 ? "quota-low" : remaining < 30 ? "quota-mid" : "quota-ok"}`;
    })
    .catch(() => {});
}

function saveProxy() {
  const val = ($("optProxy")?.value || "").trim();
  if (val) localStorage.setItem(PROXY_KEY, val);
  else localStorage.removeItem(PROXY_KEY);
}

function loadProxy() {
  const saved = localStorage.getItem(PROXY_KEY) || "";
  const el = $("optProxy");
  if (el && saved) el.value = saved;
}
function clearToken() {
  localStorage.removeItem(TOKEN_KEY);
  ["apiToken", "autoApiToken"].forEach(id => { const el = $(id); if (el) el.value = ""; });
  _updateTokenUI(false);
  toast("API token cleared", "secondary");
}
function onTokenInput() {
  const val = $("apiToken").value.trim();
  const btn = $("clearTokenBtn");
  if (btn) btn.classList.toggle("d-none", !val);
}
function _updateTokenUI(has) {
  $("tokenSavedBadge")?.classList.toggle("d-none", !has);
  const btn = $("clearTokenBtn");
  if (btn) btn.classList.toggle("d-none", !has);
}
function togglePwd() {
  const inp = $("apiToken"), ico = $("eyeIcon");
  if (inp.type === "password") { inp.type = "text";     ico.className = "bi bi-eye-slash"; }
  else                         { inp.type = "password"; ico.className = "bi bi-eye"; }
}

// ── Exploit Engine ───────────────────────────────────────────────────────────
let _activeExploitId = null;

socket.on("exploit_line", ({ id, line }) => {
  if (id !== _activeExploitId) return;
  const term = $("exploitTerminal");
  if (!term) return;
  const clean = (line || "").replace(/\r/g, "");
  const sp = document.createElement("span");
  sp.className = "tl" + _lineClass(clean);
  sp.textContent = clean;
  term.appendChild(sp);
  term.scrollTop = term.scrollHeight;
});

socket.on("exploit_result", (payload) => {
  if (payload.id !== _activeExploitId) return;
  if (payload.type === "exploit_summary") {
    _updateExploitSummary(payload);
  } else {
    appendExploitResult(payload);
  }
});

socket.on("exploit_status", ({ id, status }) => {
  if (id !== _activeExploitId) return;
  const badge = $("exploitStatusBadge");
  if (badge) {
    const lbl = { running:"● Running", done:"● Done", error:"● Error", stopped:"● Stopped" };
    badge.className = `badge badge-status ${status}`;
    badge.textContent = lbl[status] || status;
  }
  if (status === "done" || status === "error" || status === "stopped") {
    $("exploitRunBtn").disabled = false;
    show("exploitStopBtn", false);
    show("exploitPdfBtn", true);
    show("exploitHtmlBtn", true);
    // Collapse terminal so results are front and centre
    const term = $("exploitTerminal");
    const icon = $("exploitTermIcon");
    if (term) term.classList.add("d-none");
    if (icon) icon.className = "bi bi-chevron-down";
    if (status === "done") toast("Exploit Engine complete", "success");
  }
});

function runExploitEngine() {
  const targets = getTargetUrls("exploitTarget");
  const scan_id = $("exploitScanSel")?.value || "";
  if (!targets.length) { toast("Adj meg legalább egy target URL-t", "danger"); return; }

  show("exploitCard", true);
  $("exploitTerminal").innerHTML = "";
  $("exploitResults").innerHTML  = "";
  if ($("exploitResults")) $("exploitResults").removeAttribute("data-filter");
  show("exploitSummaryBar", false);
  show("exploitFilterBar", false);
  show("exploitPdfBtn", false);
  show("exploitHtmlBtn", false);
  // Re-expand terminal for the new run
  const _t = $("exploitTerminal"), _i = $("exploitTermIcon");
  if (_t) _t.classList.remove("d-none");
  if (_i) _i.className = "bi bi-chevron-up";
  // Reset filter buttons
  document.querySelectorAll(".exploit-filter-btn").forEach((b, i) => {
    b.className = "exploit-filter-btn" + (i === 0 ? " active" : "");
  });
  $("exploitRunBtn").disabled = true;
  show("exploitStopBtn", true);

  const badge = $("exploitStatusBadge");
  if (badge) { badge.className = "badge badge-status running"; badge.textContent = "● Running"; }

  const opts = { proxy: ($("optProxy")?.value || "").trim() || null };

  fetch("/api/exploit/run", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ targets, scan_id, opts }),
  })
  .then(r => r.json())
  .then(data => {
    if (data.error) {
      toast(data.error, "danger");
      $("exploitRunBtn").disabled = false;
      show("exploitStopBtn", false);
      return;
    }
    _activeExploitId = data.id;
    $("exploitPdfBtn").dataset.jobId  = data.id;
    $("exploitHtmlBtn").dataset.jobId = data.id;
  })
  .catch(e => {
    toast(e.message, "danger");
    $("exploitRunBtn").disabled = false;
    show("exploitStopBtn", false);
  });
}

function stopExploit() {
  if (!_activeExploitId) return;
  fetch(`/api/exploit/${_activeExploitId}/stop`, { method: "POST" })
    .then(() => toast("Stop signal sent", "warning"));
}

function clearExploitOutput() {
  $("exploitTerminal").innerHTML = "";
  $("exploitResults").innerHTML  = "";
  if ($("exploitResults")) $("exploitResults").removeAttribute("data-filter");
  show("exploitSummaryBar", false);
  show("exploitFilterBar", false);
  const term = $("exploitTerminal"), icon = $("exploitTermIcon");
  if (term) term.classList.remove("d-none");
  if (icon) icon.className = "bi bi-chevron-up";
}

function exploitFilter(btn, filter) {
  const results = $("exploitResults");
  if (results) results.dataset.filter = filter === "all" ? "" : filter;
  document.querySelectorAll(".exploit-filter-btn").forEach(b => {
    b.className = "exploit-filter-btn";
  });
  btn.className = "exploit-filter-btn active" + (filter !== "all" ? ` act-${filter}` : "");
}

function toggleExploitTerminal() {
  const term = $("exploitTerminal");
  const icon = $("exploitTermIcon");
  if (!term) return;
  const hidden = term.classList.toggle("d-none");
  if (icon) icon.className = hidden ? "bi bi-chevron-down" : "bi bi-chevron-up";
}

function downloadExploitPdf() {
  const jid = $("exploitPdfBtn")?.dataset.jobId || _activeExploitId;
  if (jid) window.location.href = `/api/exploit/${jid}/pdf`;
}

function downloadExploitHtml() {
  const jid = $("exploitHtmlBtn")?.dataset.jobId || _activeExploitId;
  if (jid) window.location.href = `/api/exploit/${jid}/html`;
}

function _updateExploitSummary(data) {
  show("exploitSummaryBar", true);
  show("exploitFilterBar", true);
  const c = data.confirmed       || 0;
  const p = data.potential       || 0;
  const n = data.not_exploitable || 0;
  const t = data.total           || 0;
  _animCount("esbConfirmed", c);
  _animCount("esbPotential", p);
  _animCount("esbClean",     n);
  _animCount("esbTotal",     t);
  const fc = $("efConfirmed"); if (fc) fc.textContent = c;
  const fp = $("efPotential"); if (fp) fp.textContent = p;
  const fn = $("efClean");     if (fn) fn.textContent = n;
  const fa = $("efAll");       if (fa) fa.textContent = t;
  const esbc = document.querySelector(".esb-item.confirmed");
  const esbp = document.querySelector(".esb-item.potential");
  if (esbc) esbc.classList.toggle("has-findings", c > 0);
  if (esbp) esbp.classList.toggle("has-findings", p > 0);
}

function _animCount(id, target) {
  const el = $(id);
  if (!el) return;
  const cur = parseInt(el.textContent) || 0;
  if (cur === target) return;
  let n = cur;
  const step = Math.max(1, Math.ceil(Math.abs(target - cur) / 18));
  const iv = setInterval(() => {
    n = n < target ? Math.min(n + step, target) : Math.max(n - step, target);
    el.textContent = n;
    if (n === target) clearInterval(iv);
  }, 28);
}

function appendExploitResult(data) {
  if (data.type !== "exploit_result") return;
  const el = $("exploitResults");
  if (!el) return;

  const status = data.status || "UNKNOWN";
  const sev    = (data.severity || "").toLowerCase();

  // NOT_EXPLOITABLE entries go into a single grouped card
  if (status === "NOT_EXPLOITABLE") {
    _appendToCleanGroup(el, data, sev);
    return;
  }

  const cve  = data.cve    ? `<span class="exploit-cve">${_esc(data.cve)}</span>`    : "";
  const plug = data.plugin ? `<span class="exploit-plugin">${_esc(data.plugin)}</span>` : "";

  const statusClass = {
    CONFIRMED: "exploit-confirmed",
    POTENTIAL: "exploit-potential",
    ERROR:     "exploit-error",
  }[status] || "";

  const statusIcon = { CONFIRMED: "✗", POTENTIAL: "⚠", ERROR: "!" }[status] || "?";

  const evidHtml = data.evidence
    ? `<div class="exploit-evidence"><pre>${_esc(data.evidence)}</pre></div>` : "";
  const hintHtml = data.hint
    ? `<div class="exploit-hint"><i class="bi bi-terminal me-1"></i><code>${_esc(data.hint)}</code></div>` : "";
  const fixHtml = data.fix
    ? `<div class="exploit-fix"><i class="bi bi-wrench me-1"></i>${_esc(data.fix)}</div>` : "";

  const hasBody  = !!(data.evidence || data.hint || data.fix);
  const chevron  = hasBody ? `<i class="bi bi-chevron-down exploit-collapse-icon"></i>` : "";
  const targetBadge = data.target
    ? `<span class="exploit-target-badge" title="${_esc(data.target)}">${_esc(data.target.replace(/^https?:\/\//, "").replace(/\/.*$/, ""))}</span>`
    : "";

  const card = document.createElement("div");
  card.className = `exploit-card ${statusClass}`;
  card.dataset.status = status;
  card.innerHTML = `
    <div class="exploit-card-header">
      <span class="exploit-status-icon">${statusIcon}</span>
      <span class="exploit-title">${_esc(data.title)}</span>
      <div class="exploit-badges">
        ${targetBadge}${cve}${plug}
        <span class="exploit-sev sev-${sev}">${data.severity || ""}</span>
        <span class="exploit-status-lbl">${status.replace("_", " ")}</span>
      </div>
      ${chevron}
    </div>
    ${evidHtml}${hintHtml}${fixHtml}`;

  if (hasBody) {
    card.querySelector(".exploit-card-header").addEventListener("click", () =>
      card.classList.toggle("collapsed")
    );
  }

  el.appendChild(card);
  card.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

function _appendToCleanGroup(el, data, sev) {
  let group = el.querySelector(".exploit-clean-group");
  if (!group) {
    group = document.createElement("div");
    group.className = "exploit-card exploit-clean exploit-clean-group";
    group.dataset.status = "NOT_EXPLOITABLE";
    group.innerHTML = `
      <div class="exploit-card-header">
        <span class="exploit-status-icon">✓</span>
        <span class="exploit-title">Not Exploitable <span class="clean-group-count">(0)</span></span>
        <div class="exploit-badges">
          <span class="exploit-status-lbl" style="background:rgba(63,185,80,.15);color:var(--green);">NOT EXPLOITABLE</span>
        </div>
        <i class="bi bi-chevron-down exploit-collapse-icon"></i>
      </div>
      <div class="clean-group-list d-none"></div>`;
    group.querySelector(".exploit-card-header").addEventListener("click", () => {
      const list = group.querySelector(".clean-group-list");
      const icon = group.querySelector(".exploit-collapse-icon");
      list.classList.toggle("d-none");
      icon.style.transform = list.classList.contains("d-none") ? "" : "rotate(180deg)";
    });
    el.appendChild(group);
  }

  const list    = group.querySelector(".clean-group-list");
  const countEl = group.querySelector(".clean-group-count");

  const item = document.createElement("div");
  item.className = "clean-item";
  const plugHtml = data.plugin ? `<span class="ci-plugin">${_esc(data.plugin)}</span>` : "";
  item.innerHTML = `
    <span class="ci-icon">✓</span>
    <span class="ci-title">${_esc(data.title)}</span>
    ${plugHtml}
    <span class="exploit-sev sev-${sev} ci-sev">${data.severity || ""}</span>`;
  list.appendChild(item);

  const n = list.querySelectorAll(".clean-item").length;
  if (countEl) countEl.textContent = `(${n})`;
}

function _esc(str) {
  return String(str)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;")
    .replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

function _populateExploitScanSel(items) {
  const sel = $("exploitScanSel");
  if (!sel) return;
  const done = items.filter(i => i.reports_ready);
  while (sel.options.length > 1) sel.remove(1);
  done.forEach(item => {
    const opt = document.createElement("option");
    opt.value       = item.id;
    opt.textContent = `${item.target.replace(/^https?:\/\//, "")} [${item.mode_label}] ${(item.started_at || "").slice(11, 19)}`;
    sel.appendChild(opt);
  });
}

// ── WP Tools ─────────────────────────────────────────────────────────────────
let _activeWpJobId = null;

socket.on("wp_line", ({ id, line }) => {
  if (id !== _activeWpJobId) return;
  const term = $("wpTerminal");
  if (!term) return;
  const clean = (line || "").replace(/\r/g, "");
  const sp = document.createElement("span");
  sp.className = "tl" + _lineClass(clean);
  sp.textContent = clean;
  term.appendChild(sp);
  term.scrollTop = term.scrollHeight;
});

socket.on("wp_result", (payload) => {
  if (payload.id !== _activeWpJobId) return;
  appendWpResult(payload);
});

socket.on("wp_status", ({ id, status, msg }) => {
  if (id !== _activeWpJobId) return;
  const badge = $("wpStatusBadge");
  if (badge) {
    const lbl = { running:"● Running", done:"● Done", error:"● Error", stopped:"● Stopped" };
    badge.className = `badge badge-status ${status}`;
    badge.textContent = lbl[status] || status;
  }
  if (status === "done" || status === "error" || status === "stopped") {
    show("wpStopBtn", false);
    $("wpRunAllBtn").disabled = false;
    document.querySelectorAll(".wp-tool-btn").forEach(b => b.disabled = false);
    if (status === "done") {
      toast("WP Tools complete", "success");
      const bar = $("wpReportBar");
      if (bar) { bar.style.display = "flex"; bar.dataset.jobId = id; }
    } else if (msg) {
      toast(msg, status === "error" ? "danger" : "warning");
    }
  }
});

function _wpSetRunning(running) {
  show("wpStopBtn", running);
  $("wpRunAllBtn").disabled = running;
  document.querySelectorAll(".wp-tool-btn").forEach(b => b.disabled = running);
  const badge = $("wpStatusBadge");
  if (badge) {
    badge.className = `badge badge-status ${running ? "running" : "idle"}`;
    badge.textContent = running ? "● Running" : "● Idle";
  }
}

function downloadWpHtml() {
  const bar = $("wpReportBar");
  const jid = bar?.dataset.jobId || _activeWpJobId;
  if (!jid) return;
  window.open(`/api/wp/report/${jid}/html`, "_blank");
}

function downloadWpPdf() {
  const bar = $("wpReportBar");
  const jid = bar?.dataset.jobId || _activeWpJobId;
  if (!jid) return;
  window.location.href = `/api/wp/report/${jid}/pdf`;
}

function _wpOpts() {
  return { proxy: ($("optProxy")?.value || "").trim() || null };
}

function runWpTool(key) {
  const targets = getTargetUrls("wpTarget");
  if (!targets.length) { toast("Adj meg legalább egy target URL-t", "danger"); return; }
  show("wpCard", true);
  $("wpTerminal").innerHTML = "";
  $("wpResults").innerHTML = "";
  const bar = $("wpReportBar");
  if (bar) bar.style.display = "none";
  _wpSetRunning(true);

  fetch(`/api/wp/run/${key}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ targets, opts: _wpOpts() }),
  })
  .then(r => r.json())
  .then(data => {
    if (data.error) { toast(data.error, "danger"); _wpSetRunning(false); return; }
    _activeWpJobId = data.id;
  })
  .catch(e => { toast(e.message, "danger"); _wpSetRunning(false); });
}

function runAllWpTools() {
  const targets = getTargetUrls("wpTarget");
  if (!targets.length) { toast("Adj meg legalább egy target URL-t", "danger"); return; }
  show("wpCard", true);
  $("wpTerminal").innerHTML = "";
  $("wpResults").innerHTML = "";
  const bar = $("wpReportBar");
  if (bar) bar.style.display = "none";
  _wpSetRunning(true);

  fetch("/api/wp/run", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ targets, opts: _wpOpts() }),
  })
  .then(r => r.json())
  .then(data => {
    if (data.error) { toast(data.error, "danger"); _wpSetRunning(false); return; }
    _activeWpJobId = data.id;
  })
  .catch(e => { toast(e.message, "danger"); _wpSetRunning(false); });
}

function stopWpJob() {
  if (!_activeWpJobId) return;
  fetch(`/api/wp/stop/${_activeWpJobId}`, { method: "POST" })
    .then(() => toast("Stop signal sent", "warning"));
}

function clearWpOutput() {
  $("wpTerminal").innerHTML = "";
  $("wpResults").innerHTML = "";
}

function appendWpResult(data) {
  const el = $("wpResults");
  if (!el) return;
  const block = document.createElement("div");
  block.className = "wp-result-block";
  switch (data.type) {
    case "rest_users": block.innerHTML = _wpRenderUsers(data);     break;
    case "xmlrpc":     block.innerHTML = _wpRenderXmlrpc(data);    break;
    case "hardening":  block.innerHTML = _wpRenderHardening(data); break;
    case "backup":     block.innerHTML = _wpRenderBackup(data);    break;
    case "headers":    block.innerHTML = _wpRenderHeaders(data);   break;
    case "recon":         block.innerHTML = _wpRenderRecon(data);       break;
    case "login_finder":  block.innerHTML = _wpRenderLoginFinder(data); break;
    default:              block.innerHTML = `<pre class="p-2" style="font-size:.72rem">${JSON.stringify(data, null, 2)}</pre>`;
  }
  el.appendChild(block);
  block.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

function _wpScoreColor(s) {
  return s >= 80 ? "var(--green)" : s >= 60 ? "var(--yellow)" : "var(--red)";
}

function _wpScoreRow(score, grade) {
  const c = _wpScoreColor(score);
  return `<div class="wp-score-row">
    <div class="wp-score-val" style="color:${c}">${score}/100</div>
    <div class="wp-score-grade" style="color:${c}">${grade}</div>
    <div class="wp-score-bar-wrap"><div class="wp-score-bar" style="width:${score}%;background:${c}"></div></div>
  </div>`;
}

function _wpRenderUsers(data) {
  const users = data.users || [];
  const title = `<div class="wp-result-title ${users.length ? "text-danger" : ""}"><i class="bi bi-people-fill me-2"></i>REST API Users${users.length ? " — " + users.length + " found" : ""}</div>`;
  if (!users.length) return title + `<div class="wp-finding pass"><i class="bi bi-check-circle me-1"></i>No users exposed via REST API or author enumeration</div>`;
  const rows = users.map(u =>
    `<tr><td>${u.id}</td><td><code>${u.slug}</code></td><td>${u.name}</td><td>${u.link ? `<a href="${u.link}" target="_blank" class="text-accent" rel="noopener">${u.link.replace(/^https?:\/\/[^/]+/, "") || "/"}</a>` : "—"}</td></tr>`
  ).join("");
  return title + `<table class="wp-table"><thead><tr><th>ID</th><th>Login</th><th>Display Name</th><th>Profile</th></tr></thead><tbody>${rows}</tbody></table>`;
}

function _wpRenderXmlrpc(data) {
  const title = `<div class="wp-result-title ${data.enabled ? "text-danger" : ""}"><i class="bi bi-code-slash me-2"></i>XML-RPC${data.enabled ? ` — ENABLED (${data.method_count || 0} methods)` : ""}</div>`;
  if (!data.enabled) {
    const msg = data.blocked ? "XML-RPC reachable but requests are blocked (403/405)" : "XML-RPC disabled / not found (404)";
    return title + `<div class="wp-finding pass"><i class="bi bi-check-circle me-1"></i>${msg}</div>`;
  }
  const danger = (data.dangerous || []);
  const dangerHtml = danger.length
    ? `<div class="wp-finding fail"><i class="bi bi-exclamation-triangle me-1"></i><b>Dangerous methods:</b> ${danger.map(m => `<code class="text-danger">${m}</code>`).join(" &nbsp;")}</div>`
    : "";
  return title + `<div class="wp-finding fail"><i class="bi bi-exclamation-triangle me-1"></i>XML-RPC is enabled — brute force amplification &amp; SSRF risk</div>${dangerHtml}`;
}

function _wpCheckRows(checks) {
  return checks.map(c => {
    const icon = c.status === "PASS" ? "✓" : c.status === "WARN" ? "⚠" : "✗";
    const cls  = c.status === "PASS" ? "pass" : c.status === "WARN" ? "warn" : "fail";
    const val  = c.value ? `<code class="ms-1 wp-hdr-val">${c.value.slice(0, 70)}${c.value.length > 70 ? "…" : ""}</code>` : "";
    const sev  = c.severity ? `<span class="wp-check-sev sev-${c.severity.toLowerCase()}">${c.severity}</span>` : "";
    return `<div class="wp-check-row ${cls}"><span class="wp-check-icon">${icon}</span><span class="wp-check-desc">${c.name || c.desc}</span>${val}${sev}</div>`;
  }).join("");
}

function _wpRenderHardening(data) {
  const checks = data.checks || [];
  return `<div class="wp-result-title"><i class="bi bi-shield-lock me-2"></i>Hardening Audit</div>
    ${_wpScoreRow(data.score, data.grade)}
    <div class="wp-check-list">${_wpCheckRows(checks)}</div>`;
}

function _wpRenderBackup(data) {
  const found = data.found || [];
  const title = `<div class="wp-result-title ${found.length ? "text-danger" : ""}"><i class="bi bi-file-zip me-2"></i>Backup Finder${found.length ? " — " + found.length + " exposed" : ""}</div>`;
  if (!found.length) return title + `<div class="wp-finding pass"><i class="bi bi-check-circle me-1"></i>No exposed backup or sensitive files found (checked ${data.checked || 0} patterns)</div>`;
  const rows = found.map(f =>
    `<div class="wp-finding fail"><i class="bi bi-exclamation-triangle me-1"></i><code>/${f.path}</code><span class="ms-2 text-muted small">[${f.status}] ${f.size} bytes — ${f.content_type}</span></div>`
  ).join("");
  return title + rows;
}

function _wpRenderHeaders(data) {
  const checks = data.checks || [];
  return `<div class="wp-result-title"><i class="bi bi-ui-checks me-2"></i>Security Headers</div>
    ${_wpScoreRow(data.score, data.grade)}
    <div class="wp-check-list">${_wpCheckRows(checks)}</div>`;
}

function _wpRenderRecon(data) {
  const items = data.discovered || [];
  const title = `<div class="wp-result-title"><i class="bi bi-diagram-3 me-2"></i>Sitemap / Recon${items.length ? " — " + items.length + " items" : ""}</div>`;
  if (!items.length) return title + `<div class="wp-finding pass">Nothing discovered</div>`;

  const section = (label, arr, icon) => {
    if (!arr.length) return "";
    const rows = arr.map(i => {
      const url = i.url && i.url.length > 72 ? i.url.slice(0, 72) + "…" : (i.url || "");
      const badge = i.http ? `<span class="wp-badge-status">${i.http}</span>` : "";
      return `<div class="wp-recon-row"><span class="wp-recon-type">${i.type}</span><code>${url}</code>${badge}</div>`;
    }).join("");
    return `<div class="wp-recon-section"><div class="wp-recon-hdr"><i class="bi bi-${icon} me-1"></i>${label} (${arr.length})</div>${rows}</div>`;
  };

  return title
    + section("robots.txt", items.filter(i => i.source === "robots.txt"), "file-text")
    + section("Sitemaps",   items.filter(i => i.source && i.source.includes("sitemap")), "map")
    + section("WP Path Probe", items.filter(i => i.source === "probe"), "hdd-network");
}

function _wpRenderLoginFinder(data) {
  const found = data.found || [];
  const loginPages = found.filter(f => f.is_login);
  const allHits    = found.filter(f => !f.is_login);

  const title = `<div class="wp-result-title ${loginPages.length ? "text-danger" : ""}"><i class="bi bi-door-open me-2"></i>Login Page Finder — checked ${data.checked || 0} paths</div>`;

  if (!found.length) {
    return title + `<div class="wp-finding pass"><i class="bi bi-check-circle me-1"></i>No accessible login pages found</div>`;
  }

  const confirmed = loginPages.map(f =>
    `<div class="wp-check-row fail">
      <span class="wp-check-icon">✗</span>
      <span class="wp-check-desc"><code>${f.path}</code></span>
      <span class="wp-hdr-val ms-1">[${f.status}]</span>
      ${f.url !== f.path ? `<span class="text-muted small ms-1">→ ${f.url}</span>` : ""}
      <span class="wp-check-sev sev-high">LOGIN</span>
    </div>`
  ).join("");

  const others = allHits.length
    ? `<div class="wp-check-row" style="color:var(--muted);font-size:.7rem;padding:.2rem .7rem">
        + ${allHits.length} reachable path(s) without login form
       </div>`
    : "";

  return title
    + (loginPages.length
        ? `<div class="wp-finding fail"><i class="bi bi-exclamation-triangle me-1"></i><b>${loginPages.length} confirmed login page(s) detected</b></div>`
        : `<div class="wp-finding pass"><i class="bi bi-check-circle me-1"></i>No login forms found in reachable pages</div>`)
    + `<div class="wp-check-list">${confirmed}${others}</div>`;
}

// ── UI helpers ────────────────────────────────────────────────────────────────
function $(id) { return document.getElementById(id); }

// ── URL List helpers ──────────────────────────────────────────────────────────
function toggleUrlList(id) {
  const panel = $(id + "-list");
  const btn   = document.querySelector(`[onclick="toggleUrlList('${id}')"]`);
  if (!panel) return;
  const showing = !panel.classList.contains("d-none");
  if (showing) {
    panel.classList.add("d-none");
    if (btn) btn.classList.remove("active");
    show(id + "-count", false);
  } else {
    panel.classList.remove("d-none");
    if (btn) btn.classList.add("active");
    // Copy single input value into textarea, splitting on whitespace if multiple URLs
    const singleVal = $(id)?.value?.trim();
    const ta = $(id + "-ta");
    if (ta && singleVal && !ta.value.trim()) {
      const parts = singleVal.split(/[\s,;]+/).filter(Boolean);
      ta.value = _normalizeUrls(parts).join("\n");
    }
    urlListUpdate(id);
  }
}

function _onTargetPaste(id) {
  const input = $(id);
  if (!input) return;
  const raw = input.value.trim();
  const parts = raw.split(/[\s,;\n\r]+/).filter(Boolean);
  const urls = _normalizeUrls(parts);
  if (urls.length === 0) return;
  if (urls.length === 1) {
    // Single URL: just normalize it in place
    input.value = urls[0];
  } else {
    // Multiple URLs: open the list panel and put them there
    input.value = urls[0];
    const panel = $(id + "-list");
    if (panel) {
      panel.classList.remove("d-none");
      const btn = document.querySelector(`[onclick="toggleUrlList('${id}')"]`);
      if (btn) btn.classList.add("active");
      const ta = $(id + "-ta");
      if (ta) { ta.value = urls.join("\n"); urlListUpdate(id); }
      show(id + "-count", true);
    }
    toast(`${urls.length} URL felismerve — lista módba váltva`, "info");
  }
}

function _normalizeUrls(lines) {
  return lines
    .map(u => u.trim().replace(/[,;]+$/, ""))
    .filter(Boolean)
    .map(u => {
      if (/^https?:\/\//i.test(u)) return u;
      // Accept bare domains, IPs, or anything with a dot/colon (port)
      if (/^[a-zA-Z0-9]/.test(u)) return "https://" + u;
      return null;
    })
    .filter(Boolean);
}

function getTargetUrls(id) {
  const panel = $(id + "-list");
  const listMode = panel && !panel.classList.contains("d-none");
  if (listMode) {
    const ta = $(id + "-ta");
    if (!ta) return [];
    return _normalizeUrls(ta.value.split("\n"));
  }
  const val = $(id)?.value?.trim() || "";
  if (!val) return [];
  // If the pasted value contains multiple URLs (whitespace/newline separated), split them
  const parts = val.split(/[\s,;]+/).filter(Boolean);
  return _normalizeUrls(parts);
}

function urlListUpdate(id) {
  const ta      = $(id + "-ta");
  const countEl = $(id + "-ta-count");
  const badge   = $(id + "-count");
  if (!ta) return;
  const urls = _normalizeUrls(ta.value.split("\n"));
  const n = urls.length;
  if (countEl) countEl.textContent = n + " URL";
  if (badge)   { badge.textContent = n + " URL"; badge.classList.toggle("d-none", n < 2); }
}

function urlListFromFile(input, id) {
  const file = input.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = e => {
    const ta = $(id + "-ta");
    if (ta) {
      ta.value = e.target.result.trim();
      urlListUpdate(id);
    }
  };
  reader.readAsText(file);
  input.value = "";
}

function urlListClear(id) {
  const ta = $(id + "-ta");
  if (ta) ta.value = "";
  urlListUpdate(id);
}

function show(id, visible) {
  const el = $(id);
  if (el) el.classList.toggle("d-none", !visible);
}

function setBadge(id, cls, text) {
  const el = $(id);
  if (!el) return;
  el.className = `badge badge-conn ${cls}`;
  el.textContent = text;
}

function setStatusBadge(status) {
  const el = $("statusBadge");
  if (!el) return;
  const lbl = { idle:"● Idle", running:"● Running", generating:"● Generating",
                done:"● Done", stopped:"● Stopped", error:"● Error", starting:"● Starting" };
  el.className = `badge badge-status ${status}`;
  el.textContent = lbl[status] || status;
}

function setStartBtn(scanning) {
  const btn = $("startBtn");
  if (!btn) return;
  btn.disabled = scanning;
  btn.innerHTML = scanning
    ? '<span class="spinner-border spinner-border-sm me-1"></span> Scanning…'
    : '<i class="bi bi-play-fill me-1"></i> Start Scan';
}

function toast(msg, type = "secondary") {
  const el = $("mainToast"), msgEl = $("toastMsg");
  if (!el || !msgEl) return;
  el.className = `toast align-items-center text-white border-0 bg-${type}`;
  msgEl.textContent = msg;
  bootstrap.Toast.getOrCreateInstance(el, { delay: 3000 }).show();
}

// ── Auto Pentest ──────────────────────────────────────────────────────────────
function _restoreAutoPhases(d) {
  const phases = d.phases || {};
  const icons = {
    pending: '<i class="bi bi-circle text-muted"></i>',
    running: '<span class="spinner-border spinner-border-sm" style="width:.9rem;height:.9rem;border-width:2px;color:var(--accent)"></span>',
    done:    '<i class="bi bi-check-circle-fill" style="color:var(--green)"></i>',
    skipped: '<i class="bi bi-dash-circle" style="color:var(--muted)"></i>',
    stopped: '<i class="bi bi-stop-circle" style="color:var(--yellow)"></i>',
    error:   '<i class="bi bi-x-circle-fill" style="color:var(--red)"></i>',
  };
  show("autoProgress", true);
  Object.entries(phases).forEach(([phase, info]) => {
    const ph = $("aphase-" + phase);
    if (ph) ph.className = "auto-phase aph-" + info.status;
    const ic = $("aphicon-" + phase);
    if (ic) ic.innerHTML = icons[info.status] || icons.pending;
    const mg = $("aphmsg-" + phase);
    if (mg) mg.textContent = info.msg || "";
  });
  // If completed, restore buttons and show reports
  if (d.status === "done" || d.status === "stopped" || d.status === "error") {
    show("autoStopBtn", false);
    const btn = $("autoStartBtn");
    if (btn) { btn.disabled = false; btn.innerHTML = '<i class="bi bi-rocket-takeoff me-1"></i> Start Full Pentest'; }
    if (d.status === "done") show("autoReportBtns", true);
  } else if (d.status === "running") {
    show("autoStopBtn", true);
    const btn = $("autoStartBtn");
    if (btn) { btn.disabled = true; btn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span> Running…'; }
  }
}

function startAutoScan() {
  const target = ($("autoTarget")?.value || "").trim();
  if (!target) { toast("Target URL required", "danger"); return; }

  const proxy      = ($("autoProxy")?.value || "").trim();
  const apiToken   = ($("autoApiToken")?.value || $("apiToken")?.value || "").trim();
  const mode       = $("autoWpscanMode")?.value || "full";
  const doBf       = $("autoDoBf")?.checked ?? true;
  const bfWordlist = ($("autoBfWordlist")?.value || "").trim();
  const bfUsers    = ($("autoBfUsernames")?.value || "").trim();

  const opts = {};
  if (proxy) opts.proxy = proxy;

  // Reset phase UI
  ["wpscan","wp_tools","exploit","bruteforce"].forEach(p => {
    const ph = $("aphase-" + p);
    if (ph) ph.className = "auto-phase";
    const ic = $("aphicon-" + p);
    if (ic) ic.innerHTML = '<i class="bi bi-circle text-muted"></i>';
    const mg = $("aphmsg-" + p);
    if (mg) mg.textContent = "";
  });
  show("autoProgress", true);
  show("autoReportBtns", false);
  // Show and clear the live terminal
  show("autoTerminalWrap", true);
  clearAutoTerminal();

  const btn = $("autoStartBtn");
  if (btn) { btn.disabled = true; btn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span> Running…'; }
  show("autoStopBtn", true);

  fetch("/api/auto/start", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      target, api_token: apiToken || null, opts,
      wpscan_mode: mode, do_bf: doBf,
      bf_wordlist: bfWordlist || null,
      bf_usernames: bfUsers || null,
    }),
  })
    .then(r => r.json())
    .then(d => {
      if (d.error) { toast(d.error, "danger"); return; }
      _activeAutoId = d.id;
      toast(`Auto Pentest started — ${target.replace(/^https?:\/\//, "")}`, "info");
    })
    .catch(e => toast("Error: " + e, "danger"));
}

function stopAutoScan() {
  if (!_activeAutoId) return;
  fetch(`/api/auto/${_activeAutoId}/stop`, { method: "POST" });
}
