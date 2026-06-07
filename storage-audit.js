(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.StorageAudit = factory();
  }
})(typeof self !== "undefined" ? self : this, function () {
  const PII_PATTERNS = [
    { code: "email", label: "Email address", re: /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i },
    { code: "phone", label: "Phone-like number", re: /\b(?:\+?\d[\s-]?){9,15}\b/ },
    { code: "jwt", label: "JWT-like token", re: /\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/ },
    { code: "credit_card", label: "Card-like number", re: /\b(?:\d[ -]*?){13,19}\b/ },
    { code: "secret_key", label: "Secret-like key", re: /\b(?:api[_-]?key|secret|token|password|passwd|auth)\b/i }
  ];
  const SENSITIVE_KEY_RE = /(^|[^a-z0-9])(token|secret|password|passwd|auth|session|jwt|credential|api[_-]?key|email|phone)([^a-z0-9]|$)/i;

  function parseInput(text, type) {
    const raw = String(text || "").trim();
    if (!raw) return [];
    if (type === "json" || looksLikeJson(raw)) return parseJson(raw);
    if (type === "csv") return parseCsv(raw);
    return parseCookieHeader(raw);
  }

  function parseJson(raw) {
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (error) {
      throw new Error("Could not parse JSON input.");
    }
    if (Array.isArray(parsed)) return parsed.map(normalizeRecord);
    if (parsed && typeof parsed === "object") {
      if (Array.isArray(parsed.items)) return parsed.items.map(normalizeRecord);
      return Object.entries(parsed).map(([key, value]) => normalizeRecord({ key, value, type: "localStorage" }));
    }
    throw new Error("JSON input must be an object, array, or {items: []}.");
  }

  function parseCsv(raw) {
    const lines = raw.split(/\r?\n/).filter(Boolean);
    if (!lines.length) return [];
    const headers = parseCsvLine(lines[0]).map((item) => item.trim());
    return lines.slice(1).map((line) => {
      const values = parseCsvLine(line);
      const row = {};
      headers.forEach((header, index) => {
        row[header] = values[index] || "";
      });
      return normalizeRecord(row);
    });
  }

  function parseCookieHeader(raw) {
    return raw.split(";").map((part) => {
      const index = part.indexOf("=");
      const key = index >= 0 ? part.slice(0, index).trim() : part.trim();
      const value = index >= 0 ? part.slice(index + 1).trim() : "";
      return normalizeRecord({ key, value, type: "cookie" });
    }).filter((item) => item.key);
  }

  function normalizeRecord(row) {
    const domain = stringValue(row.domain || row.host || row.origin);
    const key = stringValue(row.key || row.name);
    const value = row.value == null ? "" : String(row.value);
    const type = normalizeType(row.type || row.storage_type || row.kind);
    const expires = stringValue(row.expires || row.expiration || row.expires_at);
    return {
      domain: domain || "unknown",
      type,
      key,
      value,
      expires,
      path: stringValue(row.path),
      secure: boolValue(row.secure),
      httpOnly: boolValue(row.httpOnly || row.http_only),
      sameSite: stringValue(row.sameSite || row.same_site)
    };
  }

  function auditRecords(records, now) {
    const inspectedAt = now ? new Date(now) : new Date();
    return records.map((record) => auditRecord(record, inspectedAt));
  }

  function auditRecord(record, now) {
    const inspectedAt = now instanceof Date ? now : now ? new Date(now) : new Date();
    const findings = [];
    const sizeBytes = byteSize(record.key) + byteSize(record.value);
    const pii = detectPii(`${record.key}\n${record.value}`);
    pii.forEach((item) => findings.push({ code: item.code, severity: item.code === "jwt" || item.code === "secret_key" ? "high" : "medium", message: item.label }));
    if (SENSITIVE_KEY_RE.test(record.key)) findings.push({ code: "sensitive_key_name", severity: "high", message: "Storage key name looks sensitive." });
    if (sizeBytes > 4096) findings.push({ code: "large_value", severity: "medium", message: "Value is larger than 4 KiB." });
    if (record.type === "cookie" && !record.secure) findings.push({ code: "cookie_not_secure", severity: "medium", message: "Cookie is not marked secure." });
    if (record.type === "cookie" && !record.httpOnly && SENSITIVE_KEY_RE.test(record.key)) findings.push({ code: "cookie_missing_httponly", severity: "high", message: "Sensitive cookie is readable by JavaScript." });
    const expiry = parseExpiry(record.expires);
    if (expiry && expiry < inspectedAt) findings.push({ code: "expired", severity: "low", message: "Item appears expired." });
    if (!record.domain || record.domain === "unknown") findings.push({ code: "unknown_domain", severity: "low", message: "Domain or origin is missing." });
    const riskScore = Math.min(100, findings.reduce((sum, finding) => sum + severityPoints(finding.severity), 0));
    return {
      record,
      sizeBytes,
      findings,
      riskScore,
      riskLevel: riskLevel(riskScore),
      recommendation: recommendation(record, findings)
    };
  }

  function summarize(results) {
    const byDomain = {};
    results.forEach((result) => {
      const domain = result.record.domain || "unknown";
      const bucket = byDomain[domain] || { items: 0, bytes: 0, high: 0, medium: 0, low: 0 };
      bucket.items += 1;
      bucket.bytes += result.sizeBytes;
      result.findings.forEach((finding) => { bucket[finding.severity] += 1; });
      byDomain[domain] = bucket;
    });
    return {
      items: results.length,
      bytes: results.reduce((sum, item) => sum + item.sizeBytes, 0),
      high: results.reduce((sum, item) => sum + item.findings.filter((finding) => finding.severity === "high").length, 0),
      medium: results.reduce((sum, item) => sum + item.findings.filter((finding) => finding.severity === "medium").length, 0),
      low: results.reduce((sum, item) => sum + item.findings.filter((finding) => finding.severity === "low").length, 0),
      byDomain
    };
  }

  function buildReport(results) {
    return {
      summary: summarize(results),
      items: results.map((result) => ({
        domain: result.record.domain,
        type: result.record.type,
        key: result.record.key,
        sizeBytes: result.sizeBytes,
        riskLevel: result.riskLevel,
        riskScore: result.riskScore,
        findings: result.findings.map((finding) => finding.code),
        recommendation: result.recommendation,
        expires: result.record.expires
      }))
    };
  }

  function renderJson(report) {
    return JSON.stringify(report, null, 2);
  }

  function renderCsv(report) {
    const rows = [["domain", "type", "key", "size_bytes", "risk_level", "risk_score", "findings", "recommendation", "expires"]];
    report.items.forEach((item) => {
      rows.push([item.domain, item.type, item.key, item.sizeBytes, item.riskLevel, item.riskScore, item.findings.join("|"), item.recommendation, item.expires].map(csvCell));
    });
    return rows.map((row) => row.join(",")).join("\n") + "\n";
  }

  function renderMarkdown(report) {
    const lines = [
      "# Browser Storage Audit",
      "",
      "## Summary",
      "",
      `- Items: ${report.summary.items}`,
      `- Size: ${formatBytes(report.summary.bytes)}`,
      `- High findings: ${report.summary.high}`,
      `- Medium findings: ${report.summary.medium}`,
      `- Low findings: ${report.summary.low}`,
      "",
      "## Items",
      "",
      "| Domain | Type | Key | Size | Risk | Findings | Recommendation |",
      "| --- | --- | --- | ---: | --- | --- | --- |"
    ];
    report.items.forEach((item) => {
      lines.push(`| ${escapePipe(item.domain)} | ${escapePipe(item.type)} | ${escapePipe(item.key)} | ${formatBytes(item.sizeBytes)} | ${item.riskLevel} | ${escapePipe(item.findings.join(", "))} | ${escapePipe(item.recommendation)} |`);
    });
    return lines.join("\n") + "\n";
  }

  function recommendation(record, findings) {
    const codes = new Set(findings.map((finding) => finding.code));
    if (codes.has("jwt") || codes.has("secret_key") || codes.has("cookie_missing_httponly")) return "Move sensitive data server-side or use HttpOnly secure cookies.";
    if (codes.has("email") || codes.has("phone")) return "Minimize personal data and define retention.";
    if (codes.has("large_value")) return "Store only the minimum value or move bulk data to IndexedDB with retention.";
    if (codes.has("expired")) return "Remove expired storage during startup cleanup.";
    if (record.type === "cookie" && codes.has("cookie_not_secure")) return "Set Secure and SameSite attributes for cookies.";
    return "Keep with documented purpose and retention period.";
  }

  function detectPii(text) {
    return PII_PATTERNS.filter((pattern) => pattern.re.test(text));
  }

  function severityPoints(severity) {
    return severity === "high" ? 40 : severity === "medium" ? 20 : 5;
  }

  function riskLevel(score) {
    if (score >= 60) return "high";
    if (score >= 20) return "medium";
    if (score > 0) return "low";
    return "none";
  }

  function byteSize(text) {
    return new TextEncoder().encode(String(text || "")).length;
  }

  function formatBytes(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    return `${Math.round((bytes / 1024) * 10) / 10} KiB`;
  }

  function parseExpiry(value) {
    if (!value) return null;
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? null : date;
  }

  function looksLikeJson(text) {
    return text.startsWith("{") || text.startsWith("[");
  }

  function normalizeType(value) {
    const text = stringValue(value).toLowerCase();
    if (text.includes("session")) return "sessionStorage";
    if (text.includes("cookie")) return "cookie";
    return "localStorage";
  }

  function boolValue(value) {
    if (typeof value === "boolean") return value;
    return ["1", "true", "yes", "secure", "httponly"].includes(String(value || "").trim().toLowerCase());
  }

  function stringValue(value) {
    return value == null ? "" : String(value).trim();
  }

  function csvCell(value) {
    const text = String(value == null ? "" : value);
    return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
  }

  function parseCsvLine(line) {
    const values = [];
    let current = "";
    let quoted = false;
    for (let index = 0; index < line.length; index += 1) {
      const char = line[index];
      if (quoted && char === "\"" && line[index + 1] === "\"") {
        current += "\"";
        index += 1;
      } else if (char === "\"") {
        quoted = !quoted;
      } else if (char === "," && !quoted) {
        values.push(current);
        current = "";
      } else {
        current += char;
      }
    }
    values.push(current);
    return values;
  }

  function escapePipe(value) {
    return String(value == null ? "" : value).replace(/\|/g, "\\|").replace(/\n/g, " ");
  }

  return {
    parseInput,
    parseJson,
    parseCsv,
    parseCookieHeader,
    normalizeRecord,
    auditRecord,
    auditRecords,
    summarize,
    buildReport,
    renderJson,
    renderCsv,
    renderMarkdown,
    detectPii,
    riskLevel,
    formatBytes,
    parseCsvLine
  };
});
