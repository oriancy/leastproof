export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export type RuleCategory = "IAM" | "TERRAFORM";

export interface ComplianceMapping {
  soc2: string[];
  cisAws: string[];
  iso27001: string[];
  pciDss: string[];
}

export interface RuleMeta {
  id: string;
  title: string;
  category: RuleCategory;
  severity: Severity;
  description: string;
  remediation: string;
  compliance: ComplianceMapping;
}

export interface Finding {
  ruleId: string;
  title: string;
  category: RuleCategory;
  severity: Severity;
  file: string;
  line: number;
  resource?: string;
  message: string;
  evidence: string;
  remediation: string;
  compliance: ComplianceMapping;
}

export interface AuditFileInput {
  name: string;
  content: string;
}

export interface RemediationPatch {
  file: string;
  ruleIds: string[];
  summary: string;
  diff: string;
}

export interface BlastRadiusSummary {
  escalationPaths: number;
  wildcardAdminHits: number;
  publicExposures: number;
  encryptionOrLoggingGaps: number;
}

export interface AuditReport {
  tool: "LeastProof";
  version: string;
  generatedAt: string;
  filesScanned: number;
  rulesEvaluated: number;
  score: number;
  grade: "A" | "B" | "C" | "D" | "F";
  counts: {
    CRITICAL: number;
    HIGH: number;
    MEDIUM: number;
    LOW: number;
    total: number;
  };
  blastRadius: BlastRadiusSummary;
  findings: Finding[];
  patches: RemediationPatch[];
  complianceSummary: {
    soc2ControlsImpacted: string[];
    cisAwsChecksImpacted: string[];
    iso27001ControlsImpacted: string[];
  };
}
