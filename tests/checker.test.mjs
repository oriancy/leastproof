import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const checker = require("../site/checker.js");

const SITE_DIR = path.resolve(process.cwd(), "site");

function extractJsonLd(html) {
  const blocks = [];
  for (const m of html.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)) {
    const parsed = JSON.parse(m[1]);
    if (Array.isArray(parsed["@graph"])) {
      blocks.push(parsed, ...parsed["@graph"]);
    } else if (Array.isArray(parsed)) {
      blocks.push(...parsed);
    } else {
      blocks.push(parsed);
    }
  }
  return blocks;
}

describe("LeastProof /checker.html 100% Client-Side IAM Wildcard & Privilege Escalation Checker", () => {
  it("Built-in samples: over-privileged JSON & wildcard Terraform trigger criticals, least-privilege scores 100/100", () => {
    const jsonRes = checker.analyzePolicy(checker.SAMPLES["iam-json"].content);
    assert.equal(jsonRes.ok, true);
    assert.equal(jsonRes.format, "json");
    assert.ok(jsonRes.score < 30, `Expected low score on over-privileged JSON, got ${jsonRes.score}`);
    const jsonChecks = new Set(jsonRes.findings.map((f) => f.checkId));
    for (const id of ["CHK-01", "CHK-03", "CHK-04", "CHK-05", "CHK-06", "CHK-07", "CHK-08"]) {
      assert.ok(jsonChecks.has(id), `Expected over-privileged JSON sample to trigger ${id}`);
    }

    const tfRes = checker.analyzePolicy(checker.SAMPLES["terraform-hcl"].content);
    assert.equal(tfRes.ok, true);
    assert.equal(tfRes.format, "terraform");
    assert.ok(tfRes.score < 30, `Expected low score on wildcard Terraform HCL, got ${tfRes.score}`);
    const tfChecks = new Set(tfRes.findings.map((f) => f.checkId));
    for (const id of ["CHK-02", "CHK-03", "CHK-05", "CHK-07", "CHK-09", "CHK-10"]) {
      assert.ok(tfChecks.has(id), `Expected wildcard Terraform sample to trigger ${id}`);
    }

    const cleanRes = checker.analyzePolicy(checker.SAMPLES["least-privilege"].content);
    assert.equal(cleanRes.ok, true);
    assert.equal(cleanRes.score, 100);
    assert.equal(cleanRes.grade, "PASS");
    assert.equal(cleanRes.findings.length, 0);
    assert.equal(cleanRes.passedChecks, 10);
  });

  it("Detects all 10 individual IAM vulnerability classes accurately with line numbers", () => {
    // CHK-01: Action "*:*"
    const r1 = checker.analyzePolicy(JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*:*", Resource: "*" }] }, null, 2));
    assert.ok(r1.findings.some((f) => f.checkId === "CHK-01" && f.line > 1));

    // CHK-02: Resource "*" on write action
    const r2 = checker.analyzePolicy(JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "dynamodb:PutItem", Resource: "*" }] }, null, 2));
    assert.ok(r2.findings.some((f) => f.checkId === "CHK-02"));

    // CHK-03: Unrestricted iam:PassRole
    const r3 = checker.analyzePolicy(JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "iam:PassRole", Resource: "arn:aws:iam::123456789012:role/app" }] }, null, 2));
    assert.ok(r3.findings.some((f) => f.checkId === "CHK-03"));

    // CHK-04: AttachUserPolicy escalation
    const r4 = checker.analyzePolicy(JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "iam:AttachUserPolicy", Resource: "*" }] }, null, 2));
    assert.ok(r4.findings.some((f) => f.checkId === "CHK-04"));

    // CHK-05: sts:AssumeRole without condition
    const r5 = checker.analyzePolicy(JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "sts:AssumeRole", Resource: "*" }] }, null, 2));
    assert.ok(r5.findings.some((f) => f.checkId === "CHK-05"));

    // CHK-06: s3:* on *
    const r6 = checker.analyzePolicy(JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "s3:*", Resource: "*" }] }, null, 2));
    assert.ok(r6.findings.some((f) => f.checkId === "CHK-06"));

    // CHK-07: kms:* / secretsmanager:* on *
    const r7 = checker.analyzePolicy(JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: ["kms:*", "secretsmanager:*"], Resource: "*" }] }, null, 2));
    assert.ok(r7.findings.some((f) => f.checkId === "CHK-07"));

    // CHK-08: NotResource Allow bypass
    const r8 = checker.analyzePolicy(JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "s3:GetObject", NotResource: "arn:aws:s3:::public-bucket/*" }] }, null, 2));
    assert.ok(r8.findings.some((f) => f.checkId === "CHK-08"));

    // CHK-09: Principal "*" cross-account trust
    const r9 = checker.analyzePolicy(JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Allow", Principal: { AWS: "*" }, Action: "sts:AssumeRole" }] }, null, 2));
    assert.ok(r9.findings.some((f) => f.checkId === "CHK-09"));

    // CHK-10: Wildcard service suffix ec2:* / iam:*
    const r10 = checker.analyzePolicy(`resource "aws_iam_policy" "x" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = ["ec2:*", "iam:*"]
        Resource = "*"
      }
    ]
  })
}`);
    assert.ok(r10.findings.some((f) => f.checkId === "CHK-10"));
  });

  it("Negative tests: Deny statements and properly guarded statements do not trigger false positives", () => {
    const denyOnly = checker.analyzePolicy(JSON.stringify({
      Version: "2012-10-17",
      Statement: [
        { Effect: "Deny", NotAction: "sts:GetCallerIdentity", Resource: "*" },
        { Effect: "Deny", Principal: "*", Action: "s3:*", Resource: "*" }
      ]
    }, null, 2));
    assert.equal(denyOnly.ok, true);
    assert.equal(denyOnly.score, 100);
    assert.equal(denyOnly.findings.length, 0);
  });

  it("site/checker.html has exact SEO metadata, 3 sample buttons, CI snippets, CTAs, strict CSP & matte v5.0 compliance", () => {
    const html = fs.readFileSync(path.join(SITE_DIR, "checker.html"), "utf8");
    const indexHtml = fs.readFileSync(path.join(SITE_DIR, "index.html"), "utf8");
    const sitemap = fs.readFileSync(path.join(SITE_DIR, "sitemap.xml"), "utf8");
    const llms = fs.readFileSync(path.join(SITE_DIR, "llms.txt"), "utf8");

    assert.ok(html.includes('<link rel="canonical" href="https://leastproof.oriancy.com/checker.html">'));
    assert.ok(html.includes('href="/favicon.ico"'));
    assert.ok(html.includes('content="https://leastproof.oriancy.com/og.png"'));
    assert.ok(html.includes("Load over-privileged AWS IAM JSON"));
    assert.ok(html.includes("Load wildcard Terraform HCL"));
    assert.ok(html.includes("Load least-privilege policy"));
    assert.ok(html.includes("npx leastproof@1.1.1"));
    assert.ok(html.includes("uses: oriancy/leastproof@v1"));
    assert.ok(html.includes('href="/go/pro"'));
    assert.ok(html.includes('href="/go/team"'));
    assert.ok(html.includes('<script src="/checker.js"></script>'));

    // Zero executable inline scripts (CSP script-src 'self')
    const scriptTags = [...html.matchAll(/<script\b([^>]*)>/gi)];
    for (const m of scriptTags) {
      const attrs = m[1];
      const isJsonLd = /type=["']application\/ld\+json["']/i.test(attrs);
      const hasSrc = /\bsrc=["']\/[^"']+["']/i.test(attrs);
      assert.ok(isJsonLd || hasSrc, `Disallowed inline <script${attrs}> violates strict CSP`);
    }

    // Zero neon glow / forbidden matte styles
    assert.equal(/radial-gradient|box-shadow|text-shadow|drop-shadow|feGaussianBlur/i.test(html), false, "Forbidden glow CSS detected in checker.html");

    // Valid WebApplication + FAQPage JSON-LD
    const ld = extractJsonLd(html);
    assert.ok(ld.some((b) => b["@type"] === "WebApplication" && b.url === "https://leastproof.oriancy.com/checker.html"));
    assert.ok(ld.some((b) => b["@type"] === "FAQPage" && Array.isArray(b.mainEntity) && b.mainEntity.length >= 4));

    // Discoverability across sitemap, llms.txt, and index.html
    assert.ok(sitemap.includes("https://leastproof.oriancy.com/checker.html"));
    assert.ok(llms.includes("https://leastproof.oriancy.com/checker.html"));
    assert.ok(indexHtml.includes('href="/checker.html"'));
  });

  it("autoFixPolicy hardens both vulnerable IAM JSON and Terraform HCL presets from <30/100 to 100/100 and exports valid SARIF 2.1.0", () => {
    assert.equal(typeof checker.autoFixPolicy, "function");
    assert.equal(typeof checker.buildSarif210, "function");

    for (const key of ["iam-json", "terraform-hcl"]) {
      const sample = checker.SAMPLES[key];
      const before = checker.analyzePolicy(sample.content);
      assert.equal(before.ok, true);
      assert.ok(before.score < 30, `Expected ${key} initial score < 30, got ${before.score}`);

      const fix = checker.autoFixPolicy(sample.content);
      assert.equal(fix.changed, true, `${key} must change on autoFixPolicy`);
      assert.ok(fix.changes.length >= 4, `Expected >= 4 fixes on ${key}, got ${fix.changes.length}`);
      assert.ok(fix.diffLines.some((d) => d.type === "removed"));
      assert.ok(fix.diffLines.some((d) => d.type === "added"));

      const after = checker.analyzePolicy(fix.fixed);
      assert.equal(after.ok, true, `Parse error after autoFixPolicy on ${key}: ${after.error}`);
      assert.equal(
        after.findings.length,
        0,
        `Expected 0 findings after autoFix on ${key}, remaining: ${after.findings.map((f) => f.checkId + ":" + f.message).join("; ")}`
      );
      assert.equal(after.score, 100, `Expected 100/100 on ${key}, got ${after.score}`);
      assert.equal(after.grade, "PASS");
      assert.equal(after.passedChecks, 10);

      const sarif = checker.buildSarif210(before, sample.label);
      assert.equal(sarif.version, "2.1.0");
      assert.equal(sarif.$schema, "https://json.schemastore.org/sarif-2.1.0.json");
      assert.equal(sarif.runs[0].tool.driver.name, "LeastProof");
      assert.equal(sarif.runs[0].results.length, before.findings.length);
    }

    const html = fs.readFileSync(path.join(SITE_DIR, "checker.html"), "utf8");
    for (const token of [
      'id="checker-preview-diff"',
      'id="checker-apply-fix"',
      'id="checker-copy-fixed"',
      'id="checker-download-sarif"',
      'id="checker-download-json"',
      'id="checker-print-report"',
      'href="/go/quartet"',
    ]) {
      assert.ok(html.includes(token), `LeastProof checker.html missing ${token}`);
    }

    const checkerJs = fs.readFileSync(path.join(SITE_DIR, "checker.js"), "utf8");
    assert.equal(checkerJs.includes("innerHTML"), false, "LeastProof checker.js must never use innerHTML");
  });

  it("autoFixPolicy never silently mutates a 100/100 S3 policy and explicitly labels example placeholder ARNs", () => {
    const cleanS3NoTls = JSON.stringify(
      {
        Version: "2012-10-17",
        Statement: [
          {
            Sid: "ScopedRead",
            Effect: "Allow",
            Action: ["s3:GetObject"],
            Resource: "arn:aws:s3:::my-real-bucket/reports/*",
          },
        ],
      },
      null,
      2,
    );
    const cleanAudit = checker.analyzePolicy(cleanS3NoTls);
    assert.equal(cleanAudit.score, 100);
    assert.equal(cleanAudit.findings.length, 0);

    const noOp = checker.autoFixPolicy(cleanS3NoTls);
    assert.equal(noOp.changed, false);
    assert.deepEqual(noOp.changes, []);
    assert.equal(noOp.fixed, cleanS3NoTls);

    const wildcardFix = checker.autoFixPolicy(checker.SAMPLES["iam-json"].content);
    assert.ok(
      wildcardFix.changes.some((c) => /replace with your/i.test(c.description)),
      "Auto-fix change descriptions must explicitly mark example ARNs as placeholders to replace",
    );
  });
});
