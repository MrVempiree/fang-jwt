// fang-jwt — UI wiring. All token handling stays in this page.

import { analyzeJwt, buildSummary, formatDuration } from "./jwt.js";

const tokenInput = document.getElementById("token-input");
const errorBox = document.getElementById("error-box");
const results = document.getElementById("results");
const headerTable = document.getElementById("header-table");
const payloadTable = document.getElementById("payload-table");
const findingsList = document.getElementById("findings-list");
const findingsEmpty = document.getElementById("findings-empty");
const expiryStatus = document.getElementById("expiry-status");
const expiryCountdown = document.getElementById("expiry-countdown");
const summaryBox = document.getElementById("summary-box");
const copyStatus = document.getElementById("copy-status");

let countdownTimer = null;
let currentExp = null;

function base64UrlEncode(text) {
  return btoa(String.fromCharCode(...new TextEncoder().encode(text)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function makeSample(header, payload) {
  return `${base64UrlEncode(JSON.stringify(header))}.${base64UrlEncode(JSON.stringify(payload))}.c2lnbmF0dXJl`;
}

function weakSample() {
  const now = Math.floor(Date.now() / 1000);
  return makeSample(
    { alg: "none", kid: "../../keys/dev.key" },
    { sub: "42", role: "admin", password: "hunter2", iat: now - 86400 * 90, exp: now + 86400 * 365 },
  );
}

function strongSample() {
  const now = Math.floor(Date.now() / 1000);
  return makeSample(
    { alg: "RS256", typ: "JWT", kid: "2026-key-1" },
    { sub: "user-42", iss: "https://auth.example.com", aud: "api.example.com", iat: now - 60, exp: now + 900 },
  );
}

function claimRow(key, value) {
  const tr = document.createElement("tr");
  const th = document.createElement("th");
  th.scope = "row";
  th.textContent = key;
  const td = document.createElement("td");
  td.textContent = typeof value === "object" ? JSON.stringify(value) : String(value);
  tr.append(th, td);
  return tr;
}

function renderTable(tbody, obj) {
  tbody.replaceChildren(...Object.entries(obj).map(([k, v]) => claimRow(k, v)));
}

function stopCountdown() {
  if (countdownTimer !== null) {
    clearInterval(countdownTimer);
    countdownTimer = null;
  }
}

function renderExpiry(expiry, payload) {
  stopCountdown();
  currentExp = typeof payload.exp === "number" ? payload.exp : null;
  if (expiry.status === "none") {
    expiryStatus.textContent = "No exp claim — this token does not expire on its own.";
    expiryCountdown.textContent = "—";
    return;
  }
  const tick = () => {
    const remaining = currentExp - Math.floor(Date.now() / 1000);
    if (remaining <= 0) {
      expiryStatus.textContent = "Expired";
      expiryCountdown.textContent = `Expired ${formatDuration(-remaining)} ago`;
      stopCountdown();
    } else {
      expiryStatus.textContent = "Valid (not yet expired)";
      expiryCountdown.textContent = `Expires in ${formatDuration(remaining)}`;
    }
  };
  tick();
  countdownTimer = setInterval(tick, 1000);
}

function inspect() {
  errorBox.hidden = true;
  copyStatus.textContent = "";
  let analysis;
  try {
    analysis = analyzeJwt(tokenInput.value);
  } catch (err) {
    results.hidden = true;
    stopCountdown();
    errorBox.textContent = err.message;
    errorBox.hidden = false;
    return;
  }

  renderTable(headerTable, analysis.header);
  renderTable(payloadTable, analysis.payload);

  findingsList.replaceChildren(...analysis.findings.map((f) => {
    const li = document.createElement("li");
    li.className = `finding severity-${f.severity}`;
    const title = document.createElement("strong");
    title.textContent = `[${f.severity}] ${f.title}`;
    const detail = document.createElement("p");
    detail.textContent = f.detail;
    li.append(title, detail);
    return li;
  }));
  findingsEmpty.hidden = analysis.findings.length > 0;

  renderExpiry(analysis.expiry, analysis.payload);
  summaryBox.value = buildSummary(analysis);
  results.hidden = false;
}

document.getElementById("inspect-btn").addEventListener("click", inspect);
document.getElementById("sample-weak-btn").addEventListener("click", () => {
  tokenInput.value = weakSample();
  inspect();
});
document.getElementById("sample-strong-btn").addEventListener("click", () => {
  tokenInput.value = strongSample();
  inspect();
});
document.getElementById("clear-btn").addEventListener("click", () => {
  tokenInput.value = "";
  results.hidden = true;
  errorBox.hidden = true;
  stopCountdown();
});
document.getElementById("copy-btn").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(summaryBox.value);
    copyStatus.textContent = "Copied.";
  } catch {
    summaryBox.select();
    copyStatus.textContent = "Select and copy manually (clipboard unavailable).";
  }
});
