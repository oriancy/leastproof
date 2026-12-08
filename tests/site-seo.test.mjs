import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

const SITE_DIR = path.resolve(process.cwd(), "site");
const INDEXNOW_KEY = "a9f4c2e8b1d7406ea35f9c82d4e71b03";
const QUARTET_SOLO = "https://buy.polar.sh/polar_cl_xiP6MgTNEa7FvtiUf53Vh8FB3UvMM1QYjR0mH0VbT6Y";
const QUARTET_TEAM = "https://buy.polar.sh/polar_cl_hnJpkutnVnBghDVEi8mMHl9kWItLkTCf6kN440UiWh1";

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

describe("LeastProof Site SEO, Quartet Cross-Sell & IndexNow", () => {
  it("All 10 public pages + IndexNow key file exist", () => {
    const required = [
      "index.html",
      "aws-iam-policy-auditor.html",
      "terraform-security-scanner.html",
      "aws-s3-public-bucket-terraform-checker.html",
      "cis-aws-v5-soc2-cc61-checklist.html",
      "support.html",
      "privacy.html",
      "sitemap.xml",
      "llms.txt",
      "robots.txt",
      `${INDEXNOW_KEY}.txt`,
    ];
    for (const file of required) {
      assert.ok(fs.existsSync(path.join(SITE_DIR, file)), `Missing site/${file}`);
    }
    assert.equal(
      fs.readFileSync(path.join(SITE_DIR, `${INDEXNOW_KEY}.txt`), "utf8").trim(),
      INDEXNOW_KEY,
    );
  });

  it("Both new SEO pages include interactive 0-upload scripts, valid WebApplication + FAQPage JSON-LD, and canonical URLs", () => {
    const pages = [
      {
        file: "aws-s3-public-bucket-terraform-checker.html",
        canonical: "https://leastproof.oriancy.com/aws-s3-public-bucket-terraform-checker.html",
        snippet: "snippet-s3-vulnerable",
      },
      {
        file: "cis-aws-v5-soc2-cc61-checklist.html",
        canonical: "https://leastproof.oriancy.com/cis-aws-v5-soc2-cc61-checklist.html",
        snippet: "snippet-cis-vulnerable",
      },
    ];

    for (const p of pages) {
      const html = fs.readFileSync(path.join(SITE_DIR, p.file), "utf8");
      assert.ok(html.includes(`<link rel="canonical" href="${p.canonical}">`));
      assert.ok(html.includes(`data-initial-snippet="${p.snippet}"`));
      assert.ok(html.includes('<script src="/leastproof-bundle.js"></script>'));
      assert.ok(html.includes('<script src="/app.js"></script>'));
      const ld = extractJsonLd(html);
      assert.ok(ld.some((b) => b["@type"] === "WebApplication"));
      assert.ok(ld.some((b) => b["@type"] === "FAQPage" && Array.isArray(b.mainEntity) && b.mainEntity.length >= 3));
    }
  });

  it("index.html includes Quartet cross-sell ($139/$249 + 3 sibling tools), and sitemap.xml + llms.txt reference both new SEO pages", () => {
    const indexHtml = fs.readFileSync(path.join(SITE_DIR, "index.html"), "utf8");
    const sitemap = fs.readFileSync(path.join(SITE_DIR, "sitemap.xml"), "utf8");
    const llms = fs.readFileSync(path.join(SITE_DIR, "llms.txt"), "utf8");

    assert.ok(indexHtml.includes("Oriancy Local Security Quartet"));
    assert.ok(indexHtml.includes("https://stackguard.oriancy.com/"));
    assert.ok(indexHtml.includes("https://complyproof.oriancy.com/"));
    assert.ok(indexHtml.includes("https://runnerproof.oriancy.com/"));
    assert.ok(indexHtml.includes(QUARTET_SOLO));
    assert.ok(indexHtml.includes(QUARTET_TEAM));
    assert.ok(indexHtml.includes("https://oriancy.com/"));

    for (const content of [indexHtml, sitemap, llms]) {
      assert.ok(content.includes("aws-s3-public-bucket-terraform-checker.html"));
      assert.ok(content.includes("cis-aws-v5-soc2-cc61-checklist.html"));
    }
  });

  it("Wave 4 AWS IAM & Terraform remediation guides exist with TechArticle + FAQPage JSON-LD, embedded scanner, Polar CTAs, Quartet links, and sitemap/llms/index coverage", () => {
    const SOLO_CTA = "https://buy.polar.sh/polar_cl_aVvSk09UTJUH7xuHK78XNv6En7Li6XFvjGvg92V2XPQ";
    const TEAM_CTA = "https://buy.polar.sh/polar_cl_BhABroe9RZfE3dFfmO520Plj3qURLZp6IkR3v1hRPrs";
    const guides = [
      { file: "fix-aws-iam-passrole-privilege-escalation.html", snippet: "snippet-passrole-vuln" },
      { file: "fix-aws-iam-wildcard-action-resource.html", snippet: "snippet-wildcard-vuln" },
      { file: "fix-terraform-security-group-0000-ssh-rds.html", snippet: "snippet-sg-vuln" },
      { file: "fix-terraform-ec2-imdsv1-unencrypted-rds.html", snippet: "snippet-imdsv1-vuln" },
    ];
    const indexHtml = fs.readFileSync(path.join(SITE_DIR, "index.html"), "utf8");
    const sitemap = fs.readFileSync(path.join(SITE_DIR, "sitemap.xml"), "utf8");
    const llms = fs.readFileSync(path.join(SITE_DIR, "llms.txt"), "utf8");

    for (const g of guides) {
      const fullPath = path.join(SITE_DIR, g.file);
      assert.ok(fs.existsSync(fullPath), `Missing site/${g.file}`);
      const html = fs.readFileSync(fullPath, "utf8");
      assert.ok(html.includes(`<link rel="canonical" href="https://leastproof.oriancy.com/${g.file}">`), `Canonical mismatch in ${g.file}`);
      assert.ok(html.includes(`data-initial-snippet="${g.snippet}"`), `Missing initial snippet in ${g.file}`);
      assert.ok(html.includes('<script src="/leastproof-bundle.js"></script>'), `Missing bundle in ${g.file}`);
      assert.ok(html.includes('<script src="/app.js"></script>'), `Missing app.js in ${g.file}`);
      assert.ok(html.includes(SOLO_CTA), `Missing Solo CTA in ${g.file}`);
      assert.ok(html.includes(TEAM_CTA), `Missing Team CTA in ${g.file}`);
      assert.ok(html.includes(QUARTET_SOLO), `Missing Quartet Solo CTA in ${g.file}`);
      assert.ok(html.includes(QUARTET_TEAM), `Missing Quartet Team CTA in ${g.file}`);
      assert.ok(html.includes('data-cta="free-scan"'), `Missing hero free-scan CTA in ${g.file}`);
      assert.ok(html.includes('data-cta="paid-pro"'), `Missing hero paid-pro CTA in ${g.file}`);

      const ld = extractJsonLd(html);
      assert.ok(ld.some((b) => b["@type"] === "TechArticle"), `Missing TechArticle JSON-LD in ${g.file}`);
      assert.ok(ld.some((b) => b["@type"] === "FAQPage" && Array.isArray(b.mainEntity) && b.mainEntity.length >= 3), `Missing FAQPage JSON-LD in ${g.file}`);

      assert.ok(indexHtml.includes(g.file), `index.html missing link to ${g.file}`);
      assert.ok(sitemap.includes(`https://leastproof.oriancy.com/${g.file}`), `sitemap.xml missing ${g.file}`);
      assert.ok(llms.includes(`https://leastproof.oriancy.com/${g.file}`), `llms.txt missing ${g.file}`);
    }
  });
});
