import assert from "node:assert/strict";
import test from "node:test";
import { apply as applyPlugin } from "../index.mjs";
import { generate } from "../server/generator.mjs";
import { scanText } from "../server/scanner.mjs";

test("scanner catches all 5 CSP reporting flaws", () => {
  const dirty = [
    "res.setHeader('Content-Security-Policy', 'default-src none; report-uri http://r.example.com/csp');",
    "app.post('/csp-report', (req, res) => { db.insert(req.body); });",
  ].join("\n");
  const rules = new Set(scanText(dirty, "csp.ts").map((f) => f.ruleId));
  assert.equal(rules.size, 5);
  assert.equal(scanText("res.setHeader('Reporting-Endpoints', 'csp=\"https://r.example.com\"');\n", "ok.ts").length, 0);
});

test("generator enforces HTTPS reporting endpoint and sanitizes report fields", async () => {
  assert.equal(generate({ input: "endpoint=http://r.example.com/csp" }).ok, false);
  const res = generate({ input: "endpoint=https://r.example.com/csp maxBytes=4096" });
  assert.equal(res.ok, true);
  const mod = await import("data:text/javascript;base64," + Buffer.from(res.code).toString("base64"));
  const clean = mod.sanitizeCspReport({ "csp-report": { "blocked-uri": "https://evil.example.com\nX", "violated-directive": "script-src", extra: "drop" } });
  assert.equal(clean.blockedUri, "https://evil.example.com X");
  assert.equal("extra" in clean, false);
});

test("Cordis plugin owner gate works", async () => {
  const routes = []; const tools = new Map();
  applyPlugin({
    inject: (deps, fn) => {
      if (deps.includes("tools")) fn({ tools: { register: (t) => tools.set(t.name, t) } });
      if (deps.includes("webServer")) fn({ connection: { ownerId: "u1" }, webServer: { register: (r) => routes.push(r) } });
    },
  });
  let status = 0;
  const resMock = { headersSent: false, writeHead: (s) => { status = s; }, end: () => {} };
  await routes[0].handler({ method: "GET", url: "/dsh-csp-report-doctor/api/state", headers: {} }, resMock, { principal: { kind: "guest" } });
  assert.equal(status, 403);
  await routes[0].handler({ method: "GET", url: "/dsh-csp-report-doctor/api/state", headers: {} }, resMock, { principal: { kind: "owner" } });
  assert.equal(status, 200);
  assert.equal(tools.size, 2);
});
