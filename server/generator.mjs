function parseKv(input) {
  const out = {};
  for (const part of String(input || "").trim().split(/\s+/)) {
    const idx = part.indexOf("=");
    if (idx > 0) out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
  }
  return out;
}

export function generate({ input = "endpoint=https://report.example.com/csp maxBytes=8192" } = {}) {
  const kv = parseKv(input);
  const endpoint = kv.endpoint || "https://report.example.com/csp";
  const maxBytes = Number(kv.maxBytes || 8192);
  if (!endpoint.startsWith("https://") || !Number.isInteger(maxBytes) || maxBytes < 512 || maxBytes > 65536) {
    return { ok: false, error: "endpoint must use https:// and maxBytes must be 512..65536." };
  }
  const lines = [
    "export const REPORTING_HEADERS = {",
    "  \"Reporting-Endpoints\": " + JSON.stringify("csp-endpoint=\"" + endpoint + "\"") + ",",
    "  \"Content-Security-Policy-Report-Only\": \"default-src 'self'; report-to csp-endpoint; report-uri " + endpoint + "\",",
    "};",
    "export const MAX_REPORT_BYTES = " + maxBytes + ";",
    "",
    "export function sanitizeCspReport(raw) {",
    "  const r = raw?.[\"csp-report\"] || raw?.body || raw || {};",
    "  const pick = (k) => String(r[k] || \"\").replace(/[\\r\\n]/g, \" \").slice(0, 200);",
    "  return { blockedUri: pick(\"blocked-uri\") || pick(\"blockedURL\"), violatedDirective: pick(\"violated-directive\") || pick(\"effectiveDirective\"), documentUri: pick(\"document-uri\") || pick(\"documentURL\") };",
    "}",
  ];
  return { ok: true, endpoint, maxBytes, code: lines.join("\n") + "\n" };
}
