import path from "node:path";

const EXTS = new Set([".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".py", ".json", ".yml", ".yaml", ".xml", ".rels", ".html", ".conf"]);

export function isEligibleFile(filePath) {
  const norm = String(filePath || "").toLowerCase();
  const base = path.basename(norm);
  if (norm.endsWith(".d.ts") || norm.endsWith(".min.js") || base === "package-lock.json" || base === "last-scan.json") return false;
  return EXTS.has(path.extname(norm));
}

function codeLines(text, ext) {
  let src = String(text || "");
  const hashComment = ext === ".py" || ext === ".yml" || ext === ".yaml" || ext === ".conf";
  if (!hashComment) src = src.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "));
  return src.split(/\r?\n/).map((line) => (hashComment ? line.replace(/(^|\s)#.*$/, "$1") : line.replace(/(^|[^:"'\\])\/\/.*$/, "$1")));
}

export function scanText(rawText, fileLabel = "src/csp-report.ts") {
  const ext = path.extname(String(fileLabel).toLowerCase());
  const rawLines = String(rawText || "").split(/\r?\n/);
  const lines = codeLines(rawText, ext);
  const full = lines.join("\n");
  const findings = [];
  const push = (ruleId, severity, i, col, message, fixHint) => {
    findings.push({ ruleId, severity, file: fileLabel, line: i + 1, column: Math.max(1, col + 1), snippet: String(rawLines[i] || "").trim().slice(0, 140), message, fixHint });
  };

  for (let i = 0; i < lines.length; i += 1) {
    const code = lines[i];
    if (!code.trim()) continue;
    if (/report-uri\s+/.test(code) && !/report-to\s+/.test(full)) {
      push("CSPRPT_LEGACY_REPORT_URI_ONLY", "MEDIUM", i, 0,
        "Using deprecated report-uri without modern Reporting-Endpoints + report-to limits browser telemetry.",
        "Emit Reporting-Endpoints header alongside both report-to and report-uri.");
    }
    if (/(?:report-uri|Reporting-Endpoints).*http:\/\//i.test(code)) {
      push("CSPRPT_HTTP_PLAINTEXT_ENDPOINT", "HIGH", i, 0,
        "Security violation report endpoint uses plaintext http://, exposing page URLs in transit.",
        "Serve reporting collectors exclusively over HTTPS.");
    }
    if (/\/csp-report["']/.test(code) && !/limit|maxBytes/i.test(full)) {
      push("CSPRPT_UNBOUNDED_COLLECTOR_ENDPOINT", "HIGH", i, 0,
        "Public /csp-report collector omits a strict body-size cap, allowing log-flooding DoS.",
        "Enforce a tight byte limit (e.g. 8KB) and rate limit on report endpoints.");
    }
    if (/\/csp-report["']/.test(code) && /db\.insert\s*\(\s*req\.body|logger\.info\s*\(\s*req\.body/.test(lines.slice(i, i + 4).join(" "))) {
      push("CSPRPT_UNSANITIZED_RAW_REPORT_INGEST", "MEDIUM", i, 0,
        "Persisting raw untrusted req.body from /csp-report allows log/JSON injection and storage bloat.",
        "Extract and truncate an allowlist of CSP report fields.");
    }
    if (/Content-Security-Policy["']/.test(code) && !/Report-Only|Reporting-Endpoints/i.test(full)) {
      push("CSPRPT_MISSING_REPORTING_ENDPOINTS_HEADER", "LOW", i, 0,
        "CSP header omits Reporting-Endpoints header definition required by modern report-to.",
        "Add Reporting-Endpoints: csp-endpoint=\"https://...\" header.");
    }
  }
  return findings;
}
