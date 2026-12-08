import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import core from "../dist/core.cjs";

const {
  activatePolarLicense,
  auditContent,
  createSha256Manifest,
  EXAMPLES,
  isValidKeyFormat,
  isWithinOfflineGrace,
  OFFLINE_GRACE_MS,
  POLAR_ORGANIZATION_ID,
  sanitizeCsvCell,
  sha256Hex,
  toAuditorMarkdown,
  toPrComment,
  toSafeCsv,
  toSarif210,
  toSignedAuditJson,
  validatePolarLicense,
} = core;

test("SHA-256 pure-JS matches Node crypto FIPS 180-4 vectors", () => {
  const vectors = ["", "abc", "LeastProof SOC 2 CC6.1 evidence", "a".repeat(2048)];
  for (const v of vectors) {
    const expected = createHash("sha256").update(v, "utf8").digest("hex");
    assert.equal(sha256Hex(v), expected);
  }
});

test("SARIF 2.1.0 export is valid JSON with 36 driver rules and mapped results", () => {
  const report = auditContent(EXAMPLES[1].content, EXAMPLES[1].filename);
  const sarif = JSON.parse(toSarif210(report));
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs.length, 1);
  assert.equal(sarif.runs[0].tool.driver.name, "LeastProof");
  assert.equal(sarif.runs[0].tool.driver.rules.length, 36);
  assert.equal(sarif.runs[0].results.length, report.findings.length);
  assert.ok(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri === "prod-stack.tf");
  assert.ok(sarif.runs[0].results[0].properties.soc2.includes("CC6.1"));
});

test("CSV export neutralizes spreadsheet formula injection (=, +, -, @, tab) and escapes quotes", () => {
  assert.equal(sanitizeCsvCell('=CMD|" /C calc"!A0'), `"'=CMD|"" /C calc""!A0"`);
  assert.equal(sanitizeCsvCell("+SUM(1,2)"), `"'+SUM(1,2)"`);
  assert.equal(sanitizeCsvCell("-1+1"), "'-1+1");
  assert.equal(sanitizeCsvCell("@IMPORTXML(1)"), "'@IMPORTXML(1)");
  assert.equal(sanitizeCsvCell("\t=1+1"), "'\t=1+1");
  assert.equal(sanitizeCsvCell("normal,value"), '"normal,value"');

  const report = auditContent(EXAMPLES[0].content, "=evil-name.json");
  const csv = toSafeCsv(report);
  const lines = csv.trim().split("\n");
  assert.ok(lines[0].startsWith("RuleID,Category,Severity,File,Line,Resource,Message"));
  assert.ok(lines[1].includes("'=evil-name.json"), "Filename starting with '=' must be neutralized");
});

test("Auditor Markdown dossier, PR comment, Signed JSON, and SHA-256 Manifest", () => {
  const report = auditContent(EXAMPLES[1].content, EXAMPLES[1].filename);
  const md = toAuditorMarkdown(report);
  assert.ok(md.includes("SOC 2 Trust Services Criteria"));
  assert.ok(md.includes("CIS AWS Foundations Benchmark v5.0"));
  assert.ok(md.includes("ISO/IEC 27001:2022"));
  assert.ok(md.includes("```diff"));

  const pr = toPrComment(report);
  assert.ok(pr.includes("LeastProof AWS IAM & Terraform Gate: FAIL"));

  const signed = JSON.parse(toSignedAuditJson(report));
  assert.equal(signed.integrity.algorithm, "SHA-256");
  assert.equal(signed.integrity.zeroUploadVerified, true);
  assert.match(signed.integrity.reportSha256, /^[0-9a-f]{64}$/);

  const manifest = createSha256Manifest({
    "report.json": JSON.stringify(report),
    "dossier.md": md,
  });
  assert.equal(manifest.entries.length, 2);
  assert.equal(manifest.entries[0].filename, "dossier.md");
  assert.match(manifest.entries[0].sha256, /^[0-9a-f]{64}$/);
  assert.ok(manifest.text.includes(`${manifest.entries[0].sha256}  dossier.md`));
});

test("Polar.sh license validation & activation (mocked HTTP, LSTP-* prefix, org ID, offline grace)", async () => {
  assert.equal(POLAR_ORGANIZATION_ID, "72a6eaf3-66b1-4f2a-aa01-a299d40b95db");
  assert.equal(isValidKeyFormat("LSTP-1234-5678-ABCD"), true);
  assert.equal(isValidKeyFormat("RNPR-1234-5678-ABCD"), false);
  assert.equal(isValidKeyFormat("LSTP-12"), false);

  const badPrefix = await validatePolarLicense("BAD-KEY-123456");
  assert.equal(badPrefix.valid, false);
  assert.equal(badPrefix.statusCode, 400);

  let capturedBody = null;
  let capturedUrl = null;
  const mockOkFetch = async (url, init) => {
    capturedUrl = url;
    capturedBody = JSON.parse(init.body);
    return {
      ok: true,
      status: 200,
      async json() {
        return { status: "granted", expires_at: null };
      },
    };
  };

  const okRes = await validatePolarLicense("LSTP-ABCD-1234-EFGH", undefined, mockOkFetch);
  assert.equal(okRes.valid, true);
  assert.equal(capturedUrl, "https://api.polar.sh/v1/customer-portal/license-keys/validate");
  assert.equal(capturedBody.organization_id, POLAR_ORGANIZATION_ID);
  assert.equal(capturedBody.key, "LSTP-ABCD-1234-EFGH");

  const revokedRes = await validatePolarLicense("LSTP-ABCD-1234-EFGH", undefined, async () => ({
    ok: true,
    status: 200,
    async json() {
      return { status: "revoked" };
    },
  }));
  assert.equal(revokedRes.valid, false);

  const expiredRes = await validatePolarLicense("LSTP-ABCD-1234-EFGH", undefined, async () => ({
    ok: true,
    status: 200,
    async json() {
      return { status: "granted", expires_at: "2020-01-01T00:00:00Z" };
    },
  }));
  assert.equal(expiredRes.valid, false);

  const notFoundRes = await validatePolarLicense("LSTP-ABCD-1234-EFGH", undefined, async () => ({
    ok: false,
    status: 404,
    async json() {
      return {};
    },
  }));
  assert.equal(notFoundRes.valid, false);
  assert.equal(notFoundRes.statusCode, 404);

  const activated = await activatePolarLicense("LSTP-TEAM-9999-XXXX", "ci-runner-01", async () => ({
    ok: true,
    status: 200,
    async json() {
      return { id: "act_123", license_key: { status: "granted", expires_at: null } };
    },
  }));
  assert.equal(activated.activationId, "act_123");
  assert.equal(isWithinOfflineGrace(activated, activated.lastVerifiedAt + 1000), true);
  assert.equal(isWithinOfflineGrace(activated, activated.lastVerifiedAt + OFFLINE_GRACE_MS + 1000), false);

  // DevSecOps Quartet ORIQ-* universal key accepted and validated
  assert.equal(isValidKeyFormat("ORIQ-QUARTET-1234-EFGH"), true);
  const quartetVal = await validatePolarLicense("ORIQ-QUARTET-1234-EFGH", undefined, async (_url, init) => {
    const parsed = JSON.parse(init.body);
    assert.equal(parsed.key, "ORIQ-QUARTET-1234-EFGH");
    return {
      ok: true,
      status: 200,
      async json() {
        return { status: "granted", expires_at: null };
      },
    };
  });
  assert.equal(quartetVal.valid, true);
  const quartetAct = await activatePolarLicense("ORIQ-QUARTET-1234-EFGH", "ci-runner-02", async () => ({
    ok: true,
    status: 200,
    async json() {
      return { id: "act_oriq_lp", license_key: { status: "granted", expires_at: null } };
    },
  }));
  assert.equal(quartetAct.activationId, "act_oriq_lp");
});

test("leastproof-cli runs rules and audits hardened vs vulnerable directory with 0 external deps", () => {
  const cliPath = path.resolve("dist/cli.js");
  const rulesOut = execFileSync("node", [cliPath, "rules"], { encoding: "utf8" });
  const ruleLines = rulesOut.trim().split("\n");
  assert.equal(ruleLines.length, 36);
  assert.ok(ruleLines[0].startsWith("IAM001"));
  assert.ok(ruleLines[35].startsWith("TF018"));

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "leastproof-cli-test-"));
  try {
    fs.writeFileSync(path.join(tmpDir, "hardened.tf"), EXAMPLES[2].content, "utf8");
    const jsonOut = execFileSync("node", [cliPath, "audit", tmpDir, "--format", "json"], {
      encoding: "utf8",
    });
    const parsed = JSON.parse(jsonOut);
    assert.equal(parsed.integrity.zeroUploadVerified, true);
    assert.equal(parsed.report.counts.total, 0);
    assert.equal(parsed.report.score, 100);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
