const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");

const StorageAudit = require("../storage-audit.js");

const ROOT = path.join(__dirname, "..");

test("parses JSON arrays", () => {
  const records = StorageAudit.parseInput(JSON.stringify([{ domain: "app.internal.test", key: "theme", value: "dark" }]), "json");
  assert.equal(records.length, 1);
  assert.equal(records[0].domain, "app.internal.test");
});

test("parses JSON objects as localStorage maps", () => {
  const records = StorageAudit.parseInput(JSON.stringify({ theme: "dark", draft: "ok" }), "json");
  assert.equal(records.length, 2);
  assert.equal(records[0].type, "localStorage");
  assert.deepEqual(records.map((item) => item.key).sort(), ["draft", "theme"]);
});

test("parses JSON items wrapper", () => {
  const records = StorageAudit.parseInput(JSON.stringify({ items: [{ domain: "shop.internal.test", key: "cart", value: "1" }] }), "json");
  assert.equal(records[0].key, "cart");
});

test("rejects invalid JSON clearly", () => {
  assert.throws(() => StorageAudit.parseInput("{broken", "json"), /Could not parse JSON input/);
});

test("parses CSV with quoted commas", () => {
  const csv = "domain,type,key,value\napp.internal.test,localStorage,note,\"hello, team\"";
  const records = StorageAudit.parseInput(csv, "csv");
  assert.equal(records[0].value, "hello, team");
});

test("parses cookie header pairs", () => {
  const records = StorageAudit.parseInput("session_id=abc; theme=dark", "cookie");
  assert.equal(records.length, 2);
  assert.equal(records[0].type, "cookie");
  assert.equal(records[1].key, "theme");
});

test("normalizes session storage aliases", () => {
  const record = StorageAudit.normalizeRecord({ domain: "app.internal.test", storage_type: "session", key: "debug", value: "1" });
  assert.equal(record.type, "sessionStorage");
});

test("detects email values", () => {
  const result = StorageAudit.auditRecord({ domain: "app.internal.test", type: "localStorage", key: "contact", value: "ada@team.test" }, "2026-06-08T00:00:00Z");
  assert.ok(result.findings.some((finding) => finding.code === "email"));
});

test("detects phone-like values", () => {
  const result = StorageAudit.auditRecord({ domain: "app.internal.test", type: "localStorage", key: "phone", value: "+1 415 555 0101" }, "2026-06-08T00:00:00Z");
  assert.ok(result.findings.some((finding) => finding.code === "phone"));
});

test("detects JWT-like values", () => {
  const result = StorageAudit.auditRecord({ domain: "app.internal.test", type: "localStorage", key: "session", value: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZGEifQ.signature" }, "2026-06-08T00:00:00Z");
  assert.ok(result.findings.some((finding) => finding.code === "jwt"));
  assert.equal(result.riskLevel, "high");
});

test("flags sensitive key names", () => {
  const result = StorageAudit.auditRecord({ domain: "app.internal.test", type: "localStorage", key: "api_secret", value: "redacted" }, "2026-06-08T00:00:00Z");
  assert.ok(result.findings.some((finding) => finding.code === "sensitive_key_name"));
});

test("flags large values", () => {
  const result = StorageAudit.auditRecord({ domain: "app.internal.test", type: "sessionStorage", key: "payload", value: "x".repeat(4097) }, "2026-06-08T00:00:00Z");
  assert.ok(result.findings.some((finding) => finding.code === "large_value"));
});

test("flags cookies without Secure", () => {
  const result = StorageAudit.auditRecord({ domain: "app.internal.test", type: "cookie", key: "theme", value: "dark", secure: false, httpOnly: false }, "2026-06-08T00:00:00Z");
  assert.ok(result.findings.some((finding) => finding.code === "cookie_not_secure"));
});

test("flags sensitive cookies without HttpOnly", () => {
  const result = StorageAudit.auditRecord({ domain: "app.internal.test", type: "cookie", key: "session_token", value: "abc", secure: true, httpOnly: false }, "2026-06-08T00:00:00Z");
  assert.ok(result.findings.some((finding) => finding.code === "cookie_missing_httponly"));
});

test("flags expired storage", () => {
  const result = StorageAudit.auditRecord({ domain: "app.internal.test", type: "localStorage", key: "promo", value: "old", expires: "2024-01-01T00:00:00Z" }, "2026-06-08T00:00:00Z");
  assert.ok(result.findings.some((finding) => finding.code === "expired"));
});

test("flags unknown domains", () => {
  const result = StorageAudit.auditRecord({ domain: "unknown", type: "localStorage", key: "theme", value: "dark" }, "2026-06-08T00:00:00Z");
  assert.ok(result.findings.some((finding) => finding.code === "unknown_domain"));
});

test("summarizes findings by domain", () => {
  const results = StorageAudit.auditRecords([
    { domain: "app.internal.test", type: "localStorage", key: "email", value: "ada@team.test" },
    { domain: "shop.internal.test", type: "localStorage", key: "theme", value: "dark" }
  ], "2026-06-08T00:00:00Z");
  const summary = StorageAudit.summarize(results);
  assert.equal(summary.items, 2);
  assert.equal(summary.byDomain["app.internal.test"].items, 1);
  assert.ok(summary.medium >= 1);
});

test("builds compact report items", () => {
  const results = StorageAudit.auditRecords([{ domain: "app.internal.test", type: "localStorage", key: "auth_token", value: "abc" }], "2026-06-08T00:00:00Z");
  const report = StorageAudit.buildReport(results);
  assert.equal(report.items[0].key, "auth_token");
  assert.ok(report.items[0].recommendation.length > 10);
});

test("renders JSON report", () => {
  const report = StorageAudit.buildReport([]);
  assert.deepEqual(JSON.parse(StorageAudit.renderJson(report)).summary, report.summary);
});

test("renders CSV with escaping", () => {
  const report = { items: [{ domain: "app.internal.test", type: "localStorage", key: "note", sizeBytes: 12, riskLevel: "none", riskScore: 0, findings: [], recommendation: "Keep, but document", expires: "" }] };
  const csv = StorageAudit.renderCsv(report);
  assert.match(csv, /"Keep, but document"/);
  assert.match(csv, /^domain,type,key,size_bytes/m);
});

test("renders Markdown with summary and rows", () => {
  const results = StorageAudit.auditRecords([{ domain: "app.internal.test", type: "localStorage", key: "userEmail", value: "ada@team.test" }], "2026-06-08T00:00:00Z");
  const markdown = StorageAudit.renderMarkdown(StorageAudit.buildReport(results));
  assert.match(markdown, /Browser Storage Audit/);
  assert.match(markdown, /app\.internal\.test/);
});

test("formats byte counts", () => {
  assert.equal(StorageAudit.formatBytes(12), "12 B");
  assert.equal(StorageAudit.formatBytes(1536), "1.5 KiB");
});

test("parses quoted CSV cells", () => {
  assert.deepEqual(StorageAudit.parseCsvLine('"a,b","c""d",e'), ["a,b", 'c"d', "e"]);
});

test("risk level thresholds are stable", () => {
  assert.equal(StorageAudit.riskLevel(0), "none");
  assert.equal(StorageAudit.riskLevel(5), "low");
  assert.equal(StorageAudit.riskLevel(20), "medium");
  assert.equal(StorageAudit.riskLevel(60), "high");
});

test("HTML wires the audit scripts and controls", () => {
  const html = fs.readFileSync(path.join(ROOT, "index.html"), "utf8");
  assert.match(html, /storage-audit\.js/);
  assert.match(html, /app\.js/);
  assert.match(html, /id="audit-button"/);
  assert.match(html, /id="export-md"/);
});

test("manifest declares installable PWA metadata", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, "manifest.webmanifest"), "utf8"));
  assert.equal(manifest.display, "standalone");
  assert.ok(manifest.icons.length >= 2);
});

test("service worker caches the application shell", () => {
  const sw = fs.readFileSync(path.join(ROOT, "sw.js"), "utf8");
  assert.match(sw, /browser-storage-inspector-v1/);
  assert.match(sw, /cache\.addAll\(APP_SHELL\)/);
  assert.match(sw, /caches\.match\("\.\/index\.html"\)/);
});
