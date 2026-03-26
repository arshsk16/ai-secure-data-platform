const contentEl = document.getElementById("content");
const fileInputEl = document.getElementById("fileInput");
const submitBtnEl = document.getElementById("submitBtn");

const maskEl = document.getElementById("mask");
const logAnalysisEl = document.getElementById("logAnalysis");
const blockHighRiskEl = document.getElementById("blockHighRisk");

const riskLevelEl = document.getElementById("riskLevel");
const riskScoreEl = document.getElementById("riskScore");
const riskProgressBarEl = document.getElementById("riskProgressBar");
const loadingRowEl = document.getElementById("loadingRow");
const findingsListEl = document.getElementById("findingsList");
const insightsListEl = document.getElementById("insightsList");
const errorBoxEl = document.getElementById("errorBox");
const logPreviewEl = document.getElementById("logPreview");

function clearResults() {
  findingsListEl.innerHTML = "";
  insightsListEl.innerHTML = "";
  riskLevelEl.textContent = "-";
  riskScoreEl.textContent = "-";
  if (riskLevelEl) {
    riskLevelEl.classList.remove("badge-low", "badge-medium", "badge-high", "badge-critical");
    riskLevelEl.classList.add("badge-low");
  }
  if (riskProgressBarEl) {
    riskProgressBarEl.style.width = "0%";
    const parent = riskProgressBarEl.parentElement;
    parent.classList.remove("risk-low", "risk-medium", "risk-high", "risk-critical");
  }
  if (loadingRowEl) {
    loadingRowEl.style.display = "none";
  }
  if (logPreviewEl) {
    logPreviewEl.textContent = "Submit to highlight risky lines.";
  }
  errorBoxEl.style.display = "none";
  errorBoxEl.textContent = "";
}

function setRiskProgress(riskLevel, riskScore) {
  const level = String(riskLevel || "low").toLowerCase();
  const scoreNum = Number(riskScore || 0);
  const pct = Math.max(0, Math.min(100, scoreNum));

  riskScoreEl.textContent = sanitizeForText(scoreNum);
  if (riskLevelEl) {
    const normalized = level;
    riskLevelEl.textContent = normalized;
    riskLevelEl.classList.remove("badge-low", "badge-medium", "badge-high", "badge-critical");
    if (normalized === "critical") riskLevelEl.classList.add("badge-critical");
    else if (normalized === "high") riskLevelEl.classList.add("badge-high");
    else if (normalized === "medium") riskLevelEl.classList.add("badge-medium");
    else riskLevelEl.classList.add("badge-low");
  }

  if (!riskProgressBarEl) return;

  const parent = riskProgressBarEl.parentElement;
  parent.classList.remove("risk-low", "risk-medium", "risk-high", "risk-critical");
  if (level === "critical") parent.classList.add("risk-critical");
  else if (level === "high") parent.classList.add("risk-high");
  else if (level === "medium") parent.classList.add("risk-medium");

  riskProgressBarEl.style.width = `${pct}%`;
}

function createWarnIcon() {
  const icon = document.createElement("span");
  icon.className = "warnIcon";
  icon.textContent = "!";
  icon.setAttribute("aria-hidden", "true");
  return icon;
}

function addFindingItem(f) {
  const li = document.createElement("li");
  const header = document.createElement("div");
  header.className = "itemHeader";

  const risk = String(f.risk || "low").toLowerCase();
  if (risk === "critical") {
    header.appendChild(createWarnIcon());
  }

  const type = sanitizeForText(f.type);
  header.appendChild(document.createTextNode(`${type} (risk: ${risk})`));

  li.appendChild(header);

  const details = `line ${sanitizeForText(f.line)}: ${sanitizeForText(f.value)}`;
  const muted = document.createElement("div");
  muted.className = "muted";
  muted.textContent = details;
  li.appendChild(muted);

  findingsListEl.appendChild(li);
}

function addInsightItem(text, { showCriticalIcon } = {}) {
  const li = document.createElement("li");
  const header = document.createElement("div");
  header.className = "itemHeader";

  if (showCriticalIcon) {
    header.appendChild(createWarnIcon());
  }

  header.appendChild(document.createTextNode(sanitizeForText(text)));
  li.appendChild(header);
  insightsListEl.appendChild(li);
}

function renderLogPreview(contentText, findings) {
  if (!logPreviewEl) return;
  logPreviewEl.innerHTML = "";

  const MAX_PREVIEW_LINES = 300;
  const normalized = String(contentText || "").replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const lines = normalized.split("\n");

  const riskyLines = new Map(); // lineNo -> risk
  for (const f of findings || []) {
    if (!f || typeof f !== "object") continue;
    const ln = Number(f.line);
    if (!Number.isFinite(ln) || ln < 1) continue;
    const r = String(f.risk || "low").toLowerCase();
    if (r === "low") continue;
    // critical overrides high/medium/low.
    const prev = riskyLines.get(ln);
    if (!prev || prev !== "critical") {
      if (r === "critical" || prev === undefined) riskyLines.set(ln, r);
      else if (prev === "low" && (r === "medium" || r === "high")) riskyLines.set(ln, r);
    }
  }

  const shown = Math.min(lines.length, MAX_PREVIEW_LINES);
  for (let i = 0; i < shown; i++) {
    const lineNo = i + 1;
    const text = lines[i];
    const div = document.createElement("div");
    div.className = "logPreview-line";
    if (riskyLines.has(lineNo)) div.classList.add("risky");

    const lnSpan = document.createElement("span");
    lnSpan.className = "lineNo";
    lnSpan.textContent = String(lineNo);

    const contentSpan = document.createElement("span");
    contentSpan.textContent = text;

    div.appendChild(lnSpan);
    div.appendChild(contentSpan);
    logPreviewEl.appendChild(div);
  }

  if (lines.length > MAX_PREVIEW_LINES) {
    const note = document.createElement("div");
    note.style.color = "var(--muted)";
    note.style.padding = "8px 10px";
    note.textContent = `Preview truncated to first ${MAX_PREVIEW_LINES} lines (show ${lines.length} total).`;
    logPreviewEl.appendChild(note);
  }
}

function sanitizeForText(s) {
  // Using textContent avoids HTML injection; this is just a safety fallback.
  return String(s ?? "");
}

async function readUploadedFile(file) {
  // Read as text with a conservative default encoding.
  return await file.text();
}

async function submit() {
  clearResults();
  submitBtnEl.disabled = true;
  if (loadingRowEl) {
    loadingRowEl.style.display = "flex";
  }

  try {
    const file = fileInputEl.files && fileInputEl.files.length ? fileInputEl.files[0] : null;
    const contentText =
      (file ? await readUploadedFile(file) : contentEl.value) || "";

    if (!contentText.trim()) {
      throw new Error("Please paste log/text content or upload a .log/.txt file.");
    }

    const payload = {
      input_type: "log",
      content: contentText,
      options: {
        mask: !!maskEl.checked,
        block_high_risk: !!blockHighRiskEl.checked,
        log_analysis: !!logAnalysisEl.checked,
      },
    };

    const resp = await fetch("/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });

    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      const msg = data && data.error ? data.error : `Request failed with status ${resp.status}`;
      throw new Error(msg);
    }

    const riskLevel = sanitizeForText(data.risk_level);
    riskLevelEl.textContent = riskLevel;
    setRiskProgress(data.risk_level, data.risk_score);

    const findings = Array.isArray(data.findings) ? data.findings : [];
    if (!findings.length) {
      const li = document.createElement("li");
      const main = document.createElement("div");
      main.textContent = "No findings";
      li.appendChild(main);
      const muted = document.createElement("div");
      muted.className = "muted";
      muted.textContent = "No sensitive patterns or risky data detected.";
      li.appendChild(muted);
      findingsListEl.appendChild(li);
    } else {
      for (const f of findings) {
        addFindingItem(f);
      }
    }

    // Highlight risky lines in the preview.
    renderLogPreview(contentText, findings);

    const insights = Array.isArray(data.insights) ? data.insights : [];
    const showCriticalIcon = String(data.risk_level || "").toLowerCase() === "critical";
    if (!insights.length) {
      const li = document.createElement("li");
      const main = document.createElement("div");
      main.textContent = "No insights";
      li.appendChild(main);
      const muted = document.createElement("div");
      muted.className = "muted";
      muted.textContent = "No additional context available.";
      li.appendChild(muted);
      insightsListEl.appendChild(li);
    } else {
      for (const ins of insights) {
        addInsightItem(ins, { showCriticalIcon });
      }
    }
  } catch (e) {
    errorBoxEl.style.display = "block";
    errorBoxEl.textContent = sanitizeForText(e && e.message ? e.message : e);
  } finally {
    submitBtnEl.disabled = false;
    if (loadingRowEl) {
      loadingRowEl.style.display = "none";
    }
  }
}

submitBtnEl.addEventListener("click", () => submit());

