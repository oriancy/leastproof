import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

test("LeastProof scanner enforces PREVIEW_LINE_LIMIT = 3 on Pro exports & diff while preserving PR badge copy", () => {
  const js = fs.readFileSync(path.join(ROOT, "site", "app.js"), "utf8");
  assert.ok(js.includes("const PREVIEW_LINE_LIMIT = 3"), "PREVIEW_LINE_LIMIT = 3 defined");
  assert.ok(js.includes("slicePreviewLines("), "slicePreviewLines helper used");
  assert.ok(js.includes("pro-export-gate"), "pro-export-gate present");
  assert.ok(js.includes("diff-export-gate"), "diff preview gated to 3 lines when locked");
  assert.ok(!js.includes("mdLines.slice(0, 26)"), "old 26-line free dossier leak removed");
  assert.ok(js.includes("lp-copy-pr-badge"), "Copy README Badge & PR Security Summary intact");
  assert.ok(js.includes("OriancyUnlockProviders.leastproof"), "dynamic local checklist provider registered");
});

test("waitlist.js v2 unlocks leastproof-iam-zero-trust-checklist-2026.md via Blob & prefills Polar customer_email", () => {
  const code = fs.readFileSync(path.join(ROOT, "site", "waitlist.js"), "utf8");
  assert.ok(!code.includes("innerHTML"), "waitlist.js must not use innerHTML");
  const sandbox = {
    window: { location: { origin: "https://leastproof.oriancy.com" } },
    URL,
    Blob,
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(code, sandbox);

  const api = sandbox.OriancyWaitlist;
  const pack = api.resolvePack({ dataset: { product: "leastproof", source: "leastproof-home" } });
  assert.equal(pack.filename, "leastproof-iam-zero-trust-checklist-2026.md");
  const polarUrl = api.buildPolarPrefillUrl(pack.polarUrl, "cloud@acme.io", "leastproof", "leastproof-home");
  assert.ok(polarUrl.startsWith("https://buy.polar.sh/polar_cl_aVvSk09UTJUH7xuHK78XNv6En7Li6XFvjGvg92V2XPQ"));
  assert.ok(polarUrl.includes("customer_email=cloud%40acme.io"));
  const payload = api.buildChecklistPayload(pack, "cloud@acme.io");
  assert.ok(payload.content.includes("iam:PassRole") && payload.content.includes("IMDSv2"));
});
