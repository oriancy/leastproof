import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { auditFiles, LEASTPROOF_VERSION } from "../engine/auditor";
import {
  createSha256Manifest,
  toAuditorMarkdown,
  toPrComment,
  toSafeCsv,
  toSarif210,
  toSignedAuditJson,
} from "../exporters/exporters";
import {
  activatePolarLicense,
  isValidKeyFormat,
  isWithinOfflineGrace,
  type StoredLicenseState,
  validatePolarLicense,
} from "../licensing/polarLicense";
import { RULES_CATALOG } from "../rules/catalog";
import type { AuditFileInput, Severity } from "../types";

const IGNORED_DIRS = new Set([
  ".git",
  ".terraform",
  "node_modules",
  "dist",
  "build",
  "coverage",
  ".next",
]);

function licenseFilePath(): string {
  return path.join(os.homedir(), ".leastproof", "license.json");
}

function loadStoredLicense(): StoredLicenseState | null {
  try {
    const raw = fs.readFileSync(licenseFilePath(), "utf8");
    return JSON.parse(raw) as StoredLicenseState;
  } catch {
    return null;
  }
}

function saveStoredLicense(state: StoredLicenseState): void {
  const p = licenseFilePath();
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, JSON.stringify(state, null, 2), { mode: 0o600 });
}

function isTargetFile(filePath: string): boolean {
  const base = path.basename(filePath).toLowerCase();
  if (base.endsWith(".tf")) return true;
  if (base.endsWith(".json")) {
    if (
      base.includes("policy") ||
      base.includes("iam") ||
      base.includes("trust") ||
      base.includes("role") ||
      base.includes("scp")
    ) {
      return true;
    }
    try {
      const head = fs.readFileSync(filePath, "utf8").slice(0, 4096);
      return /"Statement"\s*:/.test(head);
    } catch {
      return false;
    }
  }
  return false;
}

function collectFiles(targetPath: string, rootBase: string): AuditFileInput[] {
  const results: AuditFileInput[] = [];
  const stat = fs.statSync(targetPath);

  if (stat.isFile()) {
    results.push({
      name: path.relative(rootBase, targetPath) || path.basename(targetPath),
      content: fs.readFileSync(targetPath, "utf8"),
    });
    return results;
  }

  const walk = (dir: string): void => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile() && isTargetFile(full)) {
        results.push({
          name: path.relative(rootBase, full),
          content: fs.readFileSync(full, "utf8"),
        });
      }
    }
  };
  walk(targetPath);
  return results;
}

async function ensureProLicense(explicitKey?: string): Promise<boolean> {
  const key = explicitKey ?? process.env.LEASTPROOF_LICENSE_KEY;
  if (key) {
    if (!isValidKeyFormat(key)) {
      throw new Error("Invalid LeastProof license key format (expected LSTP-...).");
    }
    const res = await validatePolarLicense(key);
    if (!res.valid) {
      throw new Error(`License validation failed: ${res.reason ?? "invalid key"}`);
    }
    return true;
  }

  const stored = loadStoredLicense();
  if (!stored) return false;
  if (isWithinOfflineGrace(stored)) return true;

  try {
    const res = await validatePolarLicense(stored.key, stored.activationId);
    if (res.valid) {
      stored.lastVerifiedAt = Date.now();
      stored.status = res.status === "active" ? "active" : "granted";
      saveStoredLicense(stored);
      return true;
    }
  } catch {
    return false;
  }
  return false;
}

function shouldFail(
  counts: { CRITICAL: number; HIGH: number; MEDIUM: number; LOW: number },
  failOn: string,
): boolean {
  const lvl = failOn.toLowerCase();
  if (lvl === "none") return false;
  if (lvl === "critical") return counts.CRITICAL > 0;
  if (lvl === "high") return counts.CRITICAL > 0 || counts.HIGH > 0;
  if (lvl === "medium") return counts.CRITICAL > 0 || counts.HIGH > 0 || counts.MEDIUM > 0;
  if (lvl === "low") return counts.CRITICAL + counts.HIGH + counts.MEDIUM + counts.LOW > 0;
  return counts.CRITICAL > 0 || counts.HIGH > 0;
}

function printHelp(): void {
  process.stdout.write(
    [
      `LeastProof CLI v${LEASTPROOF_VERSION} — Local AWS IAM & Terraform Least-Privilege Auditor`,
      "",
      "Usage:",
      "  leastproof-cli audit <file-or-dir> [options]",
      "  leastproof-cli activate <LSTP-...|ORIQ-...> [--label <machine-name>]",
      "  leastproof-cli rules",
      "",
      "Options:",
      "  --format <json|text|sarif|md|csv|pr-comment> Output format (default: json; Pro formats require LSTP-* key)",
      "  --out <dir>                               Write full Pro Auditor Pack + MANIFEST.sha256",
      "  --license <LSTP-...>                      Polar.sh Pro/Team license key (or env LEASTPROOF_LICENSE_KEY)",
      "  --fail-on <critical|high|medium|low|none> Exit code 1 threshold (default: high)",
      "",
    ].join("\n"),
  );
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const cmd = args[0];

  if (!cmd || cmd === "-h" || cmd === "--help") {
    printHelp();
    return;
  }

  if (cmd === "rules") {
    for (const r of RULES_CATALOG) {
      process.stdout.write(
        `${r.id} [${r.severity}] (${r.category}) ${r.title} | SOC2:${r.compliance.soc2.join("/")} | CIS:${r.compliance.cisAws.join("/")}\n`,
      );
    }
    return;
  }

  if (cmd === "activate") {
    const key = args[1];
    if (!key) {
      process.stderr.write("Error: missing license key. Usage: leastproof-cli activate LSTP-... / ORIQ-...\n");
      process.exit(2);
    }
    const labelIdx = args.indexOf("--label");
    const label = labelIdx !== -1 && args[labelIdx + 1] ? args[labelIdx + 1] : os.hostname();
    const state = await activatePolarLicense(key, label);
    saveStoredLicense(state);
    process.stdout.write(
      `Activated LeastProof license (${state.status}) for "${label}" with 14-day offline grace.\n`,
    );
    return;
  }

  if (cmd !== "audit") {
    process.stderr.write(`Unknown command: ${cmd}\n`);
    printHelp();
    process.exit(2);
  }

  const target = args[1];
  if (!target) {
    process.stderr.write("Error: missing target file or directory.\n");
    process.exit(2);
  }

  const getFlag = (flag: string): string | undefined => {
    const i = args.indexOf(flag);
    return i !== -1 && args[i + 1] ? args[i + 1] : undefined;
  };

  const format = (getFlag("--format") ?? "json").toLowerCase();
  const outDir = getFlag("--out");
  const licenseKey = getFlag("--license");
  const failOn = (getFlag("--fail-on") ?? "high").toLowerCase() as Lowercase<Severity> | "none";

  const resolved = path.resolve(target);
  const rootBase = fs.statSync(resolved).isDirectory() ? resolved : path.dirname(resolved);
  const files = collectFiles(resolved, rootBase);

  const needsPro =
    Boolean(outDir) ||
    format === "sarif" ||
    format === "md" ||
    format === "csv" ||
    format === "pr-comment";

  if (needsPro) {
    const licensed = await ensureProLicense(licenseKey);
    if (!licensed) {
      process.stderr.write(
        "Pro export (SARIF 2.1.0, Auditor Markdown, CSV, SHA-256 Manifest) requires a LeastProof Solo/Team license key (LSTP-...).\n" +
          "Activate with `leastproof-cli activate LSTP-...` or get a one-time license at https://leastproof.oriancy.com/\n",
      );
      process.exit(3);
    }
  }

  const report = auditFiles(files);

  if (outDir) {
    const absOut = path.resolve(outDir);
    fs.mkdirSync(absOut, { recursive: true });
    const artifacts: Record<string, string> = {
      "leastproof-report.json": toSignedAuditJson(report),
      "leastproof-results.sarif": toSarif210(report),
      "leastproof-auditor-dossier.md": toAuditorMarkdown(report),
      "leastproof-findings.csv": toSafeCsv(report),
      "leastproof-pr-comment.md": toPrComment(report),
    };
    for (const [name, content] of Object.entries(artifacts)) {
      fs.writeFileSync(path.join(absOut, name), content, "utf8");
    }
    const manifest = createSha256Manifest(artifacts);
    fs.writeFileSync(path.join(absOut, "MANIFEST.sha256"), manifest.text, "utf8");
    process.stdout.write(
      `Wrote Pro Auditor Pack (${Object.keys(artifacts).length} files + MANIFEST.sha256) to ${absOut}\n` +
        "Tip: Oriancy DevSecOps Quartet (StackGuard · RunnerProof · ComplyProof) — 100% local CLI tools → https://oriancy.com/#quartet-bundles\n",
    );
  } else if (format === "text") {
    const lines = [
      `LeastProof v${LEASTPROOF_VERSION} — ${report.filesScanned} file(s) · Score ${report.score}/100 (Grade ${report.grade})`,
      `Findings: ${report.counts.CRITICAL} critical, ${report.counts.HIGH} high, ${report.counts.MEDIUM} medium, ${report.counts.LOW} low`,
    ];
    for (const f of report.findings) {
      lines.push(`[${f.severity}] ${f.ruleId} ${f.file}:${f.line} — ${f.message}`);
    }
    const hasWorkflows = fs.existsSync(path.join(rootBase, ".github", "workflows"));
    lines.push(
      "",
      hasWorkflows
        ? "Tip: .github/workflows detected — audit GitHub Actions supply-chain & SHA pinning locally with RunnerProof (https://runnerproof.oriancy.com/)"
        : "Tip: Oriancy DevSecOps Quartet (StackGuard · RunnerProof · ComplyProof) — 100% local CLI tools → https://oriancy.com/#quartet-bundles",
    );
    process.stdout.write(lines.join("\n") + "\n");
  } else if (format === "sarif") {
    process.stdout.write(toSarif210(report) + "\n");
  } else if (format === "md") {
    process.stdout.write(toAuditorMarkdown(report));
  } else if (format === "csv") {
    process.stdout.write(toSafeCsv(report));
  } else if (format === "pr-comment") {
    process.stdout.write(toPrComment(report));
  } else {
    process.stdout.write(toSignedAuditJson(report) + "\n");
  }

  if (shouldFail(report.counts, failOn)) {
    process.exit(1);
  }
}

main().catch((err: unknown) => {
  const msg = err instanceof Error ? err.message : String(err);
  process.stderr.write(`LeastProof error: ${msg}\n`);
  process.exit(2);
});
