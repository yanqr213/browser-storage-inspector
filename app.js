const SAMPLE = JSON.stringify([
  { domain: "shop.internal.test", type: "localStorage", key: "cartDraft", value: "{\"items\":3}", expires: "" },
  { domain: "app.internal.test", type: "localStorage", key: "userEmail", value: "ada@team.test", expires: "" },
  { domain: "app.internal.test", type: "cookie", key: "session_token", value: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZGEifQ.signature", secure: false, httpOnly: false, sameSite: "Lax" },
  { domain: "analytics.internal.test", type: "sessionStorage", key: "debugPayload", value: "x".repeat(5000), expires: "" }
], null, 2);

let currentReport = StorageAudit.buildReport([]);
let deferredInstallPrompt = null;
const q = (selector) => document.querySelector(selector);

function selectedType() {
  return document.querySelector("input[name='input-type']:checked").value;
}

function runAudit() {
  try {
    const records = StorageAudit.parseInput(q("#input").value, selectedType());
    const results = StorageAudit.auditRecords(records);
    currentReport = StorageAudit.buildReport(results);
    renderReport();
    setStatus(`Audited ${records.length} item(s).`);
  } catch (error) {
    setStatus(error.message);
  }
}

function renderReport() {
  const summary = currentReport.summary;
  q("#items-count").textContent = summary.items;
  q("#total-size").textContent = StorageAudit.formatBytes(summary.bytes);
  q("#high-count").textContent = summary.high;
  q("#medium-count").textContent = summary.medium;
  q("#domain-list").innerHTML = Object.entries(summary.byDomain).map(([domain, item]) => `<li><strong>${escapeHtml(domain)}</strong><span>${item.items} item(s), ${StorageAudit.formatBytes(item.bytes)}, high ${item.high}</span></li>`).join("") || "<li><strong>No data</strong><span>Import storage to audit</span></li>";
  q("#results-body").innerHTML = currentReport.items.map((item) => `
    <tr>
      <td>${escapeHtml(item.domain)}</td>
      <td>${escapeHtml(item.type)}</td>
      <td><code>${escapeHtml(item.key)}</code></td>
      <td>${StorageAudit.formatBytes(item.sizeBytes)}</td>
      <td><span class="risk ${escapeHtml(item.riskLevel)}">${escapeHtml(item.riskLevel)}</span></td>
      <td>${escapeHtml(item.findings.join(", ") || "none")}</td>
      <td>${escapeHtml(item.recommendation)}</td>
    </tr>
  `).join("") || "<tr><td colspan=\"7\">No audit results yet.</td></tr>";
}

function setStatus(text) {
  q("#status").textContent = text;
}

function download(filename, content, type) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (char) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#039;" }[char]));
}

q("#audit-button").addEventListener("click", runAudit);
q("#sample-button").addEventListener("click", () => {
  q("#input").value = SAMPLE;
  document.querySelector("input[value='json']").checked = true;
  runAudit();
});
q("#clear-button").addEventListener("click", () => {
  q("#input").value = "";
  currentReport = StorageAudit.buildReport([]);
  renderReport();
  setStatus("Cleared.");
});
q("#file-input").addEventListener("change", async (event) => {
  const file = event.target.files[0];
  if (!file) return;
  q("#input").value = await file.text();
  if (file.name.endsWith(".csv")) document.querySelector("input[value='csv']").checked = true;
  else if (file.name.endsWith(".txt")) document.querySelector("input[value='cookie']").checked = true;
  else document.querySelector("input[value='json']").checked = true;
  runAudit();
  event.target.value = "";
});
q("#export-json").addEventListener("click", () => download("browser-storage-audit.json", StorageAudit.renderJson(currentReport), "application/json"));
q("#export-csv").addEventListener("click", () => download("browser-storage-audit.csv", StorageAudit.renderCsv(currentReport), "text/csv"));
q("#export-md").addEventListener("click", () => download("browser-storage-audit.md", StorageAudit.renderMarkdown(currentReport), "text/markdown"));

window.addEventListener("beforeinstallprompt", (event) => {
  event.preventDefault();
  deferredInstallPrompt = event;
  q("#install-button").hidden = false;
});
q("#install-button").addEventListener("click", async () => {
  if (!deferredInstallPrompt) return;
  deferredInstallPrompt.prompt();
  await deferredInstallPrompt.userChoice;
  deferredInstallPrompt = null;
  q("#install-button").hidden = true;
});

if ("serviceWorker" in navigator) {
  window.addEventListener("load", () => {
    navigator.serviceWorker.register("./sw.js").catch((error) => console.warn("Service worker registration failed.", error));
  });
}

renderReport();
