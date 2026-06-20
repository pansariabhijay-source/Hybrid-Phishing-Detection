/* =========================================================
   PhishGuard — Main JS  (production build)
   ========================================================= */

"use strict";

// ── Module-level state ────────────────────────────────────
let _riskChart = null;
let _featureChart = null;
let _lastResult = null;

// ── Boot ──────────────────────────────────────────────────
document.addEventListener("DOMContentLoaded", () => {
  // URL input behaviour
  const input = document.getElementById("urlInput");
  const clearBtn = document.getElementById("clearBtn");

  if (input) {
    input.addEventListener("keydown", (e) => {
      if (e.key === "Enter") scanURL();
    });
    input.addEventListener("input", () => {
      if (clearBtn) clearBtn.style.display = input.value ? "flex" : "none";
    });
  }
  if (clearBtn) {
    clearBtn.addEventListener("click", () => {
      if (input) { input.value = ""; input.focus(); }
      clearBtn.style.display = "none";
    });
  }

  // Load history
  loadHistory();
});

// ── Sample URL helper ─────────────────────────────────────
function loadSample(url) {
  const input = document.getElementById("urlInput");
  if (!input) return;
  input.value = url;
  const clearBtn = document.getElementById("clearBtn");
  if (clearBtn) clearBtn.style.display = "flex";
  input.focus();
}

// ─────────────────────────────────────────────────────────
//  SCAN
// ─────────────────────────────────────────────────────────
async function scanURL() {
  const input = document.getElementById("urlInput");
  if (!input) return;
  const url = input.value.trim();

  if (!url) {
    showToast("Please enter a URL to scan.", "warn");
    input.focus();
    return;
  }

  setScanningState(true);
  hideResults();
  showSteps();

  try {
    // Step animation runs in parallel with the actual request
    const stepController = runStepAnimation();

    const response = await fetch("/api/predict", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });

    stepController.finish();

    const data = await response.json();

    if (!response.ok || data.error) {
      showToast(data.error || `Server error (${response.status})`, "error");
      return;
    }

    _lastResult = data;
    renderResults(data);
    loadHistory();

  } catch (err) {
    console.error(err);
    showToast("Network error — is the server running?", "error");
  } finally {
    setScanningState(false);
    hideSteps();
  }
}

// ── Step progress animation ───────────────────────────────
function runStepAnimation() {
  const steps = [1, 2, 3, 4];
  const delays = [0, 1200, 3000, 6000];   // ms — tuned to typical scan time

  const timers = [];
  let finished = false;

  steps.forEach((n, i) => {
    timers.push(setTimeout(() => {
      if (!finished) activateStep(n);
    }, delays[i]));
  });

  return {
    finish() {
      finished = true;
      timers.forEach(clearTimeout);
      steps.forEach(completeStep);
    },
  };
}

function activateStep(n) {
  const el = document.getElementById(`step${n}`);
  const status = document.getElementById(`step${n}-status`);
  if (!el || !status) return;
  el.classList.add("active");
  el.classList.remove("done");
  status.innerHTML = '<span class="spinner-sm"></span>';
  // Deactivate previous
  if (n > 1) {
    completeStep(n - 1);
  }
}

function completeStep(n) {
  const el = document.getElementById(`step${n}`);
  const status = document.getElementById(`step${n}-status`);
  if (!el || !status) return;
  el.classList.remove("active");
  el.classList.add("done");
  status.innerHTML = '<i class="fa-solid fa-check" style="color:var(--green)"></i>';
}

// ── UI state helpers ──────────────────────────────────────
function setScanningState(scanning) {
  const btn     = document.getElementById("scanBtn");
  const btnText = document.getElementById("scanBtnText");
  const loader  = document.getElementById("scanBtnLoader");
  const input   = document.getElementById("urlInput");

  if (btn)   btn.disabled = scanning;
  if (input) input.disabled = scanning;
  if (btnText) btnText.style.display = scanning ? "none"  : "flex";
  if (loader)  loader.style.display  = scanning ? "flex" : "none";
}

function showSteps() {
  const el = document.getElementById("scanSteps");
  if (!el) return;
  el.style.display = "flex";
  // Reset all steps
  [1,2,3,4].forEach(n => {
    const s = document.getElementById(`step${n}`);
    const st = document.getElementById(`step${n}-status`);
    if (s)  { s.classList.remove("active", "done"); }
    if (st) { st.innerHTML = '<span class="step-pending">—</span>'; }
  });
  activateStep(1);
}

function hideSteps() {
  const el = document.getElementById("scanSteps");
  if (el) el.style.display = "none";
}

function hideResults() {
  const el = document.getElementById("results");
  if (el) el.style.display = "none";
}

// ─────────────────────────────────────────────────────────
//  RENDER RESULTS
// ─────────────────────────────────────────────────────────
function renderResults(data) {
  const resultsEl = document.getElementById("results");
  if (!resultsEl) return;

  const prediction = data.prediction;           // "Secure" | "Suspicious" | "Phishing"
  const risk = Number(data.risk_score  || 0);
  const ml   = Number(data.ml_score   || 0);
  const lstm = Number(data.lstm_score  || 0);
  const cls  = prediction.toLowerCase();        // css class

  // ── Verdict banner ────────────────────────────────────
  const banner = document.getElementById("verdictBanner");
  if (banner) {
    banner.className = `verdict-banner ${cls}`;
  }

  const iconWrap = document.getElementById("verdictIcon");
  if (iconWrap) {
    const icons = {
      phishing:  "fa-triangle-exclamation",
      suspicious:"fa-circle-exclamation",
      secure:    "fa-shield-check",
    };
    iconWrap.innerHTML = `<i class="fa-solid ${icons[cls] || 'fa-question'}"></i>`;
  }

  setText("verdictLabel", prediction.toUpperCase());
  setText("verdictUrl",   data.url || "");
  setText("verdictScore", risk.toFixed(0));

  // ── Score cards ───────────────────────────────────────
  setText("mlScore",     ml.toFixed(1) + "%");
  setText("lstmScore",   lstm.toFixed(1) + "%");
  setText("hybridScore", risk.toFixed(1) + "%");

  // ── Gauge ─────────────────────────────────────────────
  renderGauge(risk, cls);

  // ── Feature importance ────────────────────────────────
  renderFeatureChart(data.feature_importance || {});

  // ── Threat intelligence ───────────────────────────────
  renderSSL(data.ssl || {}, data.ssl_status || "Unknown");
  renderWHOIS(data.domain_age || {});
  renderVT(data.virustotal || {});
  renderGSB(data.google_safe_browsing || {});

  // ── Threat signals ─────────────────────────────────────
  renderThreatSignals(data.threat_summary || {});

  // ── BPSO features ──────────────────────────────────────
  renderBPSO(data.bpso_features || []);

  // ── Scan meta ──────────────────────────────────────────
  setText("scanTime",      data.scan_time_ms ?? "—");
  setText("scanTimestamp", data.timestamp
    ? new Date(data.timestamp).toLocaleString()
    : "—"
  );

  resultsEl.style.display = "block";
  resultsEl.scrollIntoView({ behavior: "smooth", block: "start" });
}

// ── Gauge (doughnut) ──────────────────────────────────────
function renderGauge(score, cls) {
  const colours = { phishing: "#ef4444", suspicious: "#eab308", secure: "#22c55e" };
  const colour = colours[cls] || colours.secure;

  const ctx = document.getElementById("riskGauge");
  if (!ctx) return;

  if (_riskChart) { _riskChart.destroy(); _riskChart = null; }

  _riskChart = new Chart(ctx, {
    type: "doughnut",
    data: {
      datasets: [{
        data: [score, 100 - score],
        backgroundColor: [colour, "rgba(30,45,74,0.8)"],
        borderWidth: 0,
        borderRadius: 4,
      }],
    },
    options: {
      responsive: false,          // fixed size — must match canvas width/height attrs
      maintainAspectRatio: false,
      cutout: "78%",
      rotation: -90,
      circumference: 360,
      plugins: { tooltip: { enabled: false }, legend: { display: false } },
      animation: { duration: 800, easing: "easeOutQuart" },
    },
  });

  const label = document.querySelector(".gauge-center-label span:first-child");
  if (label) {
    label.textContent = score.toFixed(0);
    label.style.color = colour;
  }
}

// ── Feature importance chart ──────────────────────────────
function renderFeatureChart(importance) {
  const ctx = document.getElementById("featureChart");
  if (!ctx) return;

  if (_featureChart) { _featureChart.destroy(); _featureChart = null; }

  const sorted = Object.entries(importance)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10);

  if (!sorted.length) return;

  const labels = sorted.map(([k]) => k);
  const values = sorted.map(([, v]) => +(v * 100).toFixed(1));

  _featureChart = new Chart(ctx, {
    type: "bar",
    data: {
      labels,
      datasets: [{
        data: values,
        backgroundColor: "rgba(0, 170, 255, 0.18)",
        borderColor: "rgba(0, 170, 255, 0.7)",
        borderWidth: 1,
        borderRadius: 4,
      }],
    },
    options: {
      indexAxis: "y",
      plugins: {
        legend: { display: false },
        tooltip: {
          callbacks: {
            label: (ctx) => ` ${ctx.raw.toFixed(1)}% importance`,
          },
        },
      },
      scales: {
        x: {
          grid: { color: "rgba(30,45,74,0.8)" },
          ticks: { color: "#7a8ba3", font: { size: 11 } },
        },
        y: {
          grid: { display: false },
          ticks: { color: "#7a8ba3", font: { size: 10, family: "'JetBrains Mono'" } },
        },
      },
      animation: { duration: 600 },
    },
  });
}

// ── SSL card ──────────────────────────────────────────────
function renderSSL(ssl, fallbackStatus) {
  const valid = ssl.valid !== undefined ? ssl.valid : (fallbackStatus === "Valid SSL" || fallbackStatus === "Valid SSL Certificate");
  const status = ssl.status || fallbackStatus;
  const issuer = ssl.issuer ? `Issuer: ${ssl.issuer}` : "";

  const cardCls = valid ? "safe" : "danger";
  const badgeCls = valid ? "safe" : "danger";
  const badgeText = valid ? "Valid" : "Invalid";

  setIntelCard("sslCard", cardCls);
  setText("sslStatus", status);
  setText("sslIssuer", issuer);
  setIntelBadge("sslBadge", badgeCls, badgeText);
}

// ── WHOIS card ────────────────────────────────────────────
function renderWHOIS(whois) {
  const ageDays = whois.age_days;
  const created = whois.created;
  const reg = whois.registrar;

  let displayAge = "Unknown";
  let cls = "neutral";

  if (ageDays !== null && ageDays !== undefined) {
    if (ageDays < 30) {
      displayAge = `${ageDays} days (Very new!)`;
      cls = "danger";
    } else if (ageDays < 180) {
      displayAge = `${ageDays} days`;
      cls = "warn";
    } else {
      const years = Math.floor(ageDays / 365);
      displayAge = years >= 1 ? `${years} year${years > 1 ? "s" : ""}` : `${ageDays} days`;
      cls = "safe";
    }
  }

  const badgeMap = { safe: "Established", warn: "Young", danger: "New!", neutral: "Unknown" };

  setIntelCard("whoisCard", cls);
  setText("domainAge", displayAge);
  setText("domainRegistrar", created ? `Created: ${created}` : (reg || ""));
  setIntelBadge("whoisBadge", cls, badgeMap[cls]);
}

// ── VirusTotal card ───────────────────────────────────────
function renderVT(vt) {
  const mal = Number(vt.malicious ?? 0);
  const sus = Number(vt.suspicious ?? 0);
  const harm = Number(vt.harmless ?? 0);
  const und = Number(vt.undetected ?? 0);
  const error = vt.error;
  const note  = vt.note;

  let displayText, sub, cls, badge;

  if (error) {
    displayText = "Unavailable"; sub = error; cls = "neutral"; badge = "N/A";
  } else if (note === "Not analysed") {
    displayText = "Not analysed"; sub = "URL not yet in VT database"; cls = "neutral"; badge = "N/A";
  } else if (mal > 0) {
    displayText = `${mal} malicious engine${mal > 1 ? "s" : ""}`;
    sub = `${sus} suspicious · ${harm} clean`;
    cls = "danger"; badge = "Malicious";
  } else if (sus > 0) {
    displayText = `${sus} suspicious engine${sus > 1 ? "s" : ""}`;
    sub = `${harm} clean · ${und} undetected`;
    cls = "warn"; badge = "Suspicious";
  } else {
    displayText = harm > 0 ? `${harm} engines: clean` : "No detections";
    sub = und > 0 ? `${und} undetected` : "";
    cls = "safe"; badge = "Clean";
  }

  setIntelCard("vtCard", cls);
  setText("vtStatus", displayText);
  setText("vtDetails", sub);
  setIntelBadge("vtBadge", cls, badge);
}

// ── Google Safe Browsing card ─────────────────────────────
function renderGSB(gsb) {
  const status = gsb.status || "Unknown";
  const threatType = gsb.threat_type;

  let cls, badge, sub;

  switch (status) {
    case "Safe":
      cls = "safe"; badge = "Safe"; sub = "No threats found";
      break;
    case "Malicious":
      cls = "danger"; badge = "Blocked";
      sub = threatType ? `Threat: ${threatType.replace(/_/g, " ")}` : "Threat detected";
      break;
    case "Timeout":
      cls = "neutral"; badge = "Timeout"; sub = "Could not reach GSB";
      break;
    default:
      cls = "neutral"; badge = "Unknown"; sub = "";
  }

  setIntelCard("gsbCard", cls);
  setText("gsbStatus", status);
  setText("gsbDetails", sub);
  setIntelBadge("gsbBadge", cls, badge);
}

// ── Threat signals ────────────────────────────────────────
function renderThreatSignals(summary) {
  const wrap    = document.getElementById("threatSignalsWrap");
  const list    = document.getElementById("threatSignals");
  const threats = summary.threats_found || [];

  if (!wrap || !list) return;

  if (!threats.length) {
    wrap.style.display = "none";
    return;
  }

  wrap.style.display = "block";
  list.innerHTML = threats.map(t =>
    `<div class="threat-signal-item">
      <i class="fa-solid fa-triangle-exclamation"></i>
      <span>${escHtml(t)}</span>
    </div>`
  ).join("");
}

// ── BPSO features ─────────────────────────────────────────
function renderBPSO(features) {
  const grid  = document.getElementById("bpsoFeatures");
  const count = document.getElementById("bpsoCount");

  if (!grid) return;
  if (count) count.textContent = `${features.length} features`;

  grid.innerHTML = features.map(f =>
    `<span class="bpso-tag">${escHtml(f)}</span>`
  ).join("");
}

// ─────────────────────────────────────────────────────────
//  HISTORY
// ─────────────────────────────────────────────────────────
async function loadHistory() {
  const list = document.getElementById("historyList");
  if (!list) return;

  try {
    const res = await fetch("/api/history?limit=20");
    const data = await res.json();

    if (!Array.isArray(data) || !data.length) {
      list.innerHTML = `
        <div class="history-empty">
          <i class="fa-solid fa-magnifying-glass"></i>
          <span>No scans yet</span>
        </div>`;
      return;
    }

    list.innerHTML = data.map(item => {
      const cls = (item.prediction || "").toLowerCase();
      const shortUrl = shortenUrl(item.url || "");
      const risk = item.risk_score !== undefined ? Number(item.risk_score).toFixed(0) + "%" : "";
      return `
        <div class="history-item" onclick="loadHistoryItem('${escAttr(item.url)}')">
          <div class="history-dot ${cls}"></div>
          <div class="history-info">
            <div class="history-url">${escHtml(shortUrl)}</div>
            <div class="history-label ${cls}">${escHtml(item.prediction || "")}</div>
          </div>
          <div class="history-score">${risk}</div>
        </div>`;
    }).join("");
  } catch {
    // Silently ignore — history is non-critical
  }
}

function loadHistoryItem(url) {
  const input = document.getElementById("urlInput");
  if (!input) return;
  input.value = url;
  const clearBtn = document.getElementById("clearBtn");
  if (clearBtn) clearBtn.style.display = "flex";
  scanURL();
}

// ─────────────────────────────────────────────────────────
//  COPY REPORT
// ─────────────────────────────────────────────────────────
function copyResult() {
  if (!_lastResult) return;
  const r = _lastResult;
  const text = [
    `PhishGuard Scan Report`,
    `URL: ${r.url}`,
    `Verdict: ${r.prediction}`,
    `Risk Score: ${r.risk_score}%`,
    `ML Score: ${r.ml_score}%`,
    `LSTM Score: ${r.lstm_score}%`,
    `SSL: ${r.ssl_status || "Unknown"}`,
    `Domain Age: ${r.domain_age?.age_days != null ? r.domain_age.age_days + " days" : "Unknown"}`,
    `VirusTotal Malicious: ${r.virustotal?.malicious ?? "N/A"}`,
    `Google Safe Browsing: ${r.google_safe_browsing?.status ?? "Unknown"}`,
    `Scanned at: ${r.timestamp}`,
  ].join("\n");

  navigator.clipboard.writeText(text)
    .then(() => showToast("Report copied to clipboard!", "success"))
    .catch(() => showToast("Copy failed — try manually.", "error"));
}

// ─────────────────────────────────────────────────────────
//  TOAST
// ─────────────────────────────────────────────────────────
let _toastTimer = null;

function showToast(msg, type = "info") {
  const el = document.getElementById("toast");
  if (!el) return;

  const icons = { success: "fa-check-circle", error: "fa-circle-xmark", warn: "fa-triangle-exclamation", info: "fa-circle-info" };
  const colours = { success: "#22c55e", error: "#ef4444", warn: "#eab308", info: "#00aaff" };
  const icon = icons[type] || icons.info;
  const col  = colours[type] || colours.info;

  el.innerHTML = `<i class="fa-solid ${icon}" style="color:${col};margin-right:8px"></i>${escHtml(msg)}`;
  el.classList.add("show");

  if (_toastTimer) clearTimeout(_toastTimer);
  _toastTimer = setTimeout(() => el.classList.remove("show"), 3200);
}

// ─────────────────────────────────────────────────────────
//  HELPERS
// ─────────────────────────────────────────────────────────
function setText(id, val) {
  const el = document.getElementById(id);
  if (el) el.textContent = val ?? "";
}

function setIntelCard(id, cls) {
  const el = document.getElementById(id);
  if (el) el.className = `intel-card ${cls}`;
}

function setIntelBadge(id, cls, text) {
  const el = document.getElementById(id);
  if (el) {
    el.className = `intel-badge ${cls}`;
    el.textContent = text;
  }
}

function shortenUrl(url) {
  try {
    const u = new URL(url);
    return u.hostname + (u.pathname !== "/" ? u.pathname : "");
  } catch {
    return url.length > 40 ? url.slice(0, 40) + "…" : url;
  }
}

function escHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function escAttr(str) {
  return String(str ?? "").replace(/'/g, "\\'");
}
