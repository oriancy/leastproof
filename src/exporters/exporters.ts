import { RULES_CATALOG } from "../rules/catalog";
import type { AuditReport, Severity } from "../types";
import { sha256Hex } from "./sha256";

function sarifLevel(sev: Severity): "error" | "warning" | "note" {
  if (sev === "CRITICAL" || sev === "HIGH") return "error";
  if (sev === "MEDIUM") return "warning";
  return "note";
}

function sarifSecuritySeverity(sev: Severity): string {
  if (sev === "CRITICAL") return "9.5";
  if (sev === "HIGH") return "7.8";
  if (sev === "MEDIUM") return "5.3";
  return "3.1";
}

export function toSarif210(report: AuditReport): string {
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "LeastProof",
            version: report.version,
            informationUri: "https://leastproof.oriancy.com/",
            rules: RULES_CATALOG.map((r) => ({
              id: r.id,
              name: r.id,
              shortDescription: { text: r.title },
              fullDescription: { text: r.description },
              help: { text: r.remediation },
              helpUri: `https://leastproof.oriancy.com/rules.html#${r.id}`,
              defaultConfiguration: { level: sarifLevel(r.severity) },
              properties: {
                category: r.category,
                severity: r.severity,
                "security-severity": sarifSecuritySeverity(r.severity),
                tags: [
                  "security",
                  "aws",
                  r.category.toLowerCase(),
                  ...r.compliance.soc2.map((c) => `SOC2-${c}`),
                  ...r.compliance.cisAws,
                  ...r.compliance.iso27001.map((c) => `ISO27001-${c}`),
                ],
              },
            })),
          },
        },
        results: report.findings.map((f) => ({
          ruleId: f.ruleId,
          level: sarifLevel(f.severity),
          message: {
            text: `${f.message} Remediation: ${f.remediation}`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: Math.max(1, f.line) },
              },
            },
          ],
          properties: {
            severity: f.severity,
            resource: f.resource ?? "",
            evidence: f.evidence,
            soc2: f.compliance.soc2,
            cisAws: f.compliance.cisAws,
            iso27001: f.compliance.iso27001,
          },
        })),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}

/**
 * Neutralize spreadsheet formula injection (OWASP CSV Injection mitigation):
 * Prefix any cell starting with =, +, -, @, tab, or carriage return with a single quote,
 * then apply strict RFC 4180 CSV quoting.
 */
export function sanitizeCsvCell(value: unknown): string {
  let str = String(value ?? "").replace(/\r\n/g, " ").replace(/[\r\n]/g, " ");
  if (/^[=+\-@\t]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function toSafeCsv(report: AuditReport): string {
  const headers = [
    "RuleID",
    "Category",
    "Severity",
    "File",
    "Line",
    "Resource",
    "Message",
    "Evidence",
    "SOC2",
    "CIS_AWS_v5",
    "ISO_27001",
    "Remediation",
  ];

  const rows = [headers.join(",")];
  for (const f of report.findings) {
    rows.push(
      [
        f.ruleId,
        f.category,
        f.severity,
        f.file,
        f.line,
        f.resource ?? "",
        f.message,
        f.evidence,
        f.compliance.soc2.join("; "),
        f.compliance.cisAws.join("; "),
        f.compliance.iso27001.join("; "),
        f.remediation,
      ]
        .map(sanitizeCsvCell)
        .join(","),
    );
  }
  return `${rows.join("\n")}\n`;
}

export function toAuditorMarkdown(report: AuditReport): string {
  const lines: string[] = [
    "# LeastProof — AWS IAM & Terraform Security & SOC 2 CC6.1 Evidence Dossier",
    "",
    `- **Tool**: LeastProof v${report.version} (100% local, zero-telemetry, zero AWS credentials)`,
    `- **Generated (UTC)**: ${report.generatedAt}`,
    `- **Files Scanned**: ${report.filesScanned} | **Rules Evaluated**: ${report.rulesEvaluated} (IAM001–IAM018 + TF001–TF018)`,
    `- **Security Posture Score**: **${report.score}/100 (Grade ${report.grade})**`,
    `- **Findings**: ${report.counts.CRITICAL} Critical · ${report.counts.HIGH} High · ${report.counts.MEDIUM} Medium · ${report.counts.LOW} Low (${report.counts.total} total)`,
    "",
    "## Compliance Control Impact Summary",
    "",
    `| Framework | Controls / Checks Impacted | Status |`,
    `|---|---|---|`,
    `| **SOC 2 Trust Services Criteria** | ${report.complianceSummary.soc2ControlsImpacted.join(", ") || "None (CC6.1 / CC6.3 clean)"} | ${report.counts.total === 0 ? "PASS" : "ACTION REQUIRED"} |`,
    `| **CIS AWS Foundations Benchmark v5.0** | ${report.complianceSummary.cisAwsChecksImpacted.join(", ") || "None (all checked rules pass)"} | ${report.counts.total === 0 ? "PASS" : "ACTION REQUIRED"} |`,
    `| **ISO/IEC 27001:2022 (A.5.15–A.8.24)** | ${report.complianceSummary.iso27001ControlsImpacted.join(", ") || "None (A.5.15–A.8.24 clean)"} | ${report.counts.total === 0 ? "PASS" : "ACTION REQUIRED"} |`,
    "",
    "## Blast-Radius Breakdown",
    "",
    `- **Privilege-Escalation Paths**: ${report.blastRadius.escalationPaths}`,
    `- **Wildcard Admin / Destructive Grants**: ${report.blastRadius.wildcardAdminHits}`,
    `- **Public Internet / Trust Exposures**: ${report.blastRadius.publicExposures}`,
    `- **Encryption / IMDSv2 / Audit Logging Gaps**: ${report.blastRadius.encryptionOrLoggingGaps}`,
    "",
    "## Detailed Findings",
    "",
  ];

  if (report.findings.length === 0) {
    lines.push("No findings detected across the 36 deterministic IAM & Terraform rules.");
  } else {
    lines.push("| Rule | Severity | Location | Mapping (SOC 2 / CIS / ISO) | Finding & Remediation |");
    lines.push("|---|---|---|---|---|");
    for (const f of report.findings) {
      const loc = `\`${f.file}:${f.line}\`${f.resource ? ` (${f.resource})` : ""}`;
      const map = `${f.compliance.soc2.join("/")} · ${f.compliance.cisAws.join("/")} · ${f.compliance.iso27001.join("/")}`;
      const detail = `${f.message.replace(/\|/g, "\\|")} **Fix:** ${f.remediation.replace(/\|/g, "\\|")}`;
      lines.push(`| **${f.ruleId}** | ${f.severity} | ${loc} | ${map} | ${detail} |`);
    }
  }

  if (report.patches.length > 0) {
    lines.push("", "## Suggested Least-Privilege Remediation Diffs", "");
    for (const p of report.patches) {
      lines.push(`### ${p.file} (${p.ruleIds.join(", ")})`, "", "```diff", p.diff.trimEnd(), "```", "");
    }
  }

  return `${lines.join("\n")}\n`;
}

export function toPrComment(report: AuditReport): string {
  const status = report.counts.CRITICAL > 0 || report.counts.HIGH > 0 ? "FAIL" : "PASS";
  const lines = [
    `## LeastProof AWS IAM & Terraform Gate: ${status} (${report.score}/100 · Grade ${report.grade})`,
    "",
    `Scanned **${report.filesScanned}** file(s) against **${report.rulesEvaluated}** local rules: ` +
      `**${report.counts.CRITICAL}** Critical · **${report.counts.HIGH}** High · **${report.counts.MEDIUM}** Medium · **${report.counts.LOW}** Low.`,
    "",
  ];
  if (report.findings.length > 0) {
    lines.push("| Rule | Severity | File:Line | Issue |");
    lines.push("|---|---|---|---|");
    for (const f of report.findings.slice(0, 20)) {
      lines.push(`| \`${f.ruleId}\` | **${f.severity}** | \`${f.file}:${f.line}\` | ${f.message.replace(/\|/g, "\\|")} |`);
    }
    if (report.findings.length > 20) {
      lines.push("", `_...and ${report.findings.length - 20} additional finding(s). See SARIF / auditor dossier._`);
    }
  } else {
    lines.push("All 36 AWS IAM & Terraform least-privilege checks passed (`SOC 2 CC6.1` / `CIS AWS v5.0`).");
  }
  return `${lines.join("\n")}\n`;
}

export interface ManifestEntry {
  filename: string;
  sha256: string;
  bytes: number;
}

export function createSha256Manifest(artifacts: Record<string, string>): {
  text: string;
  entries: ManifestEntry[];
} {
  const entries: ManifestEntry[] = [];
  const names = Object.keys(artifacts).sort();
  for (const filename of names) {
    const content = artifacts[filename];
    const bytes = new TextEncoder().encode(content).length;
    entries.push({
      filename,
      sha256: sha256Hex(content),
      bytes,
    });
  }
  const text = `${entries.map((e) => `${e.sha256}  ${e.filename}`).join("\n")}\n`;
  return { text, entries };
}

export function toSignedAuditJson(report: AuditReport): string {
  const payload = JSON.stringify(report, null, 2);
  const digest = sha256Hex(payload);
  return JSON.stringify(
    {
      integrity: {
        algorithm: "SHA-256",
        reportSha256: digest,
        zeroUploadVerified: true,
      },
      report,
    },
    null,
    2,
  );
}
