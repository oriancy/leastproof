import { RULES_CATALOG } from "../rules/catalog";
import { auditIamJsonFile, auditTerraformIamBlocks } from "../rules/iamRules";
import { auditTerraformFiles, type TerraformFileContext } from "../rules/tfRules";
import type { AuditFileInput, AuditReport, Finding } from "../types";
import { parseHclBlocks } from "./hclParser";
import { generateRemediationPatches } from "./patcher";

export const LEASTPROOF_VERSION = "1.1.0";

const SEVERITY_WEIGHT: Record<Finding["severity"], number> = {
  CRITICAL: 20,
  HIGH: 10,
  MEDIUM: 5,
  LOW: 2,
};

const SEVERITY_ORDER: Record<Finding["severity"], number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
};

function computeGrade(score: number): AuditReport["grade"] {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 65) return "C";
  if (score >= 45) return "D";
  return "F";
}

function isLikelyJson(name: string, content: string): boolean {
  const lower = name.toLowerCase();
  if (lower.endsWith(".json") && !lower.endsWith(".tf.json")) return true;
  const trimmed = content.trim();
  return trimmed.startsWith("{") && /"Statement"\s*:/.test(trimmed);
}

function isLikelyTerraform(name: string, content: string): boolean {
  const lower = name.toLowerCase();
  if (lower.endsWith(".tf")) return true;
  return /(?:^|\n)[ \t]*(?:resource|data|provider|module)[ \t]+"/.test(content);
}

export function auditFiles(files: AuditFileInput[]): AuditReport {
  const findings: Finding[] = [];
  const tfContexts: TerraformFileContext[] = [];

  for (const file of files) {
    const content = file.content ?? "";
    if (!content.trim()) continue;

    if (isLikelyJson(file.name, content)) {
      findings.push(...auditIamJsonFile(file.name, content));
    } else if (isLikelyTerraform(file.name, content)) {
      const parsed = parseHclBlocks(content);
      findings.push(...auditTerraformIamBlocks(file.name, parsed.blocks));
      tfContexts.push({ file: file.name, raw: content, blocks: parsed.blocks });
    } else {
      // Fallback: try IAM JSON first, then Terraform HCL
      const jsonFindings = auditIamJsonFile(file.name, content);
      if (jsonFindings.length > 0) {
        findings.push(...jsonFindings);
      } else {
        const parsed = parseHclBlocks(content);
        if (parsed.blocks.length > 0 || /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/.test(content)) {
          findings.push(...auditTerraformIamBlocks(file.name, parsed.blocks));
          tfContexts.push({ file: file.name, raw: content, blocks: parsed.blocks });
        }
      }
    }
  }

  if (tfContexts.length > 0) {
    findings.push(...auditTerraformFiles(tfContexts));
  }

  // Deduplicate identical (ruleId, file, line, resource) findings
  const seen = new Set<string>();
  const deduped: Finding[] = [];
  for (const f of findings) {
    const key = `${f.ruleId}|${f.file}|${f.line}|${f.resource ?? ""}|${f.evidence}`;
    if (seen.has(key)) continue;
    seen.add(key);
    deduped.push(f);
  }

  deduped.sort((a, b) => {
    const s = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    if (s !== 0) return s;
    const fc = a.file.localeCompare(b.file);
    if (fc !== 0) return fc;
    if (a.line !== b.line) return a.line - b.line;
    return a.ruleId.localeCompare(b.ruleId);
  });

  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, total: deduped.length };
  let penalty = 0;
  const soc2Set = new Set<string>();
  const cisSet = new Set<string>();
  const isoSet = new Set<string>();

  for (const f of deduped) {
    counts[f.severity] += 1;
    penalty += SEVERITY_WEIGHT[f.severity];
    f.compliance.soc2.forEach((c) => soc2Set.add(c));
    f.compliance.cisAws.forEach((c) => cisSet.add(c));
    f.compliance.iso27001.forEach((c) => isoSet.add(c));
  }

  const score = Math.max(0, 100 - penalty);

  const blastRadius = {
    escalationPaths: deduped.filter((f) =>
      ["IAM003", "IAM004", "IAM006", "IAM007", "IAM008"].includes(f.ruleId),
    ).length,
    wildcardAdminHits: deduped.filter((f) =>
      ["IAM001", "IAM002", "IAM009", "IAM013"].includes(f.ruleId),
    ).length,
    publicExposures: deduped.filter((f) =>
      ["IAM005", "TF002", "TF003", "TF004", "TF005", "TF006"].includes(f.ruleId),
    ).length,
    encryptionOrLoggingGaps: deduped.filter((f) =>
      ["IAM012", "IAM014", "TF007", "TF008", "TF009", "TF010", "TF011", "TF012", "TF013", "TF015", "TF016", "TF017", "TF018"].includes(
        f.ruleId,
      ),
    ).length,
  };

  return {
    tool: "LeastProof",
    version: LEASTPROOF_VERSION,
    generatedAt: new Date().toISOString(),
    filesScanned: files.filter((f) => f.content.trim().length > 0).length,
    rulesEvaluated: RULES_CATALOG.length,
    score,
    grade: computeGrade(score),
    counts,
    blastRadius,
    findings: deduped,
    patches: generateRemediationPatches(deduped),
    complianceSummary: {
      soc2ControlsImpacted: Array.from(soc2Set).sort(),
      cisAwsChecksImpacted: Array.from(cisSet).sort(),
      iso27001ControlsImpacted: Array.from(isoSet).sort(),
    },
  };
}

export function auditContent(content: string, filename = "policy.tf"): AuditReport {
  return auditFiles([{ name: filename, content }]);
}

export interface BuiltInExample {
  id: string;
  label: string;
  filename: string;
  description: string;
  content: string;
}

export const EXAMPLES: readonly BuiltInExample[] = [
  {
    id: "iam-overpermissive",
    label: "Over-Permissive AWS IAM Policy",
    filename: "ai-generated-iam-policy.json",
    description:
      "AI-generated IAM policy with Action *, PassRole escalation, unscoped KMS decrypt, destructive deletes & missing SecureTransport.",
    content: JSON.stringify(
      {
        Version: "2012-10-17",
        Statement: [
          {
            Sid: "FullAdminWildcard",
            Effect: "Allow",
            Action: ["*", "s3:*"],
            Resource: "*",
          },
          {
            Sid: "PassRoleAndLambdaEsc",
            Effect: "Allow",
            Action: ["iam:PassRole", "lambda:UpdateFunctionCode", "iam:AttachRolePolicy"],
            Resource: "*",
          },
          {
            Sid: "UnscopedSecretsAndDestroy",
            Effect: "Allow",
            Action: ["kms:Decrypt", "secretsmanager:GetSecretValue", "rds:DeleteDBInstance", "sts:AssumeRole"],
            Resource: "*",
          },
          {
            Sid: "PublicTrustFallback",
            Effect: "Allow",
            Principal: { AWS: "*" },
            Action: "sts:AssumeRole",
            Resource: "arn:aws:iam::123456789012:role/deploy-role",
          },
        ],
      },
      null,
      2,
    ),
  },
  {
    id: "terraform-vulnerable",
    label: "Vulnerable Terraform AWS Stack",
    filename: "prod-stack.tf",
    description:
      "Typical Terraform stack with unscoped GitHub OIDC trust, 0.0.0.0/0 SSH + Postgres SG, public unencrypted RDS, open S3 & IMDSv1 EC2.",
    content: `resource "aws_iam_role" "github_deploy" {
  name                 = "github-actions-prod-deploy"
  max_session_duration = 14400
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
        }
      }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "admin" {
  role       = aws_iam_role.github_deploy.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

resource "aws_security_group" "web_and_db" {
  name = "prod-sg"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_s3_bucket" "customer_exports" {
  bucket = "acme-prod-exports"
}

resource "aws_db_instance" "primary" {
  identifier              = "prod-postgres"
  engine                  = "postgres"
  publicly_accessible     = true
  storage_encrypted       = false
  deletion_protection     = false
  backup_retention_period = 1
}

resource "aws_instance" "worker" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.medium"
}

resource "aws_kms_key" "app" {
  description         = "App encryption key"
  enable_key_rotation = false
}

resource "aws_lb_listener" "https" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/prod/123"
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-2016-08"
}
`,
  },
  {
    id: "hardened-baseline",
    label: "Hardened Least-Privilege Config (0 findings)",
    filename: "hardened-soc2-cc61.tf",
    description:
      "SOC 2 CC6.1 & CIS AWS v5.0 hardened Terraform stack with scoped OIDC sub, permissions_boundary, private encrypted RDS, S3 PAB+SSE+Versioning, IMDSv2 & VPC Flow Logs.",
    content: `resource "aws_vpc" "prod" {
  cidr_block = "10.20.0.0/16"
}

resource "aws_flow_log" "prod_logs" {
  vpc_id          = aws_vpc.prod.id
  traffic_type    = "ALL"
  log_destination = aws_cloudwatch_log_group.vpc_flow.arn
}

resource "aws_kms_key" "prod" {
  description         = "SOC 2 CC6.1 customer-managed KMS key"
  enable_key_rotation = true
}

resource "aws_cloudwatch_log_group" "vpc_flow" {
  name              = "/aws/vpc/prod-flow"
  kms_key_id        = aws_kms_key.prod.arn
  retention_in_days = 365
}

resource "aws_iam_role" "github_ci" {
  name                 = "github-ci-least-privilege"
  permissions_boundary = "arn:aws:iam::123456789012:policy/OrgPermissionsBoundary"
  max_session_duration = 3600
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          "token.actions.githubusercontent.com:sub" = "repo:oriancy/infra:ref:refs/heads/main"
        }
      }
    }]
  })
}

resource "aws_s3_bucket" "artifacts" {
  bucket = "acme-hardened-artifacts"
}

resource "aws_s3_bucket_public_access_block" "artifacts" {
  bucket                  = aws_s3_bucket.artifacts.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.prod.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_versioning" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_db_instance" "prod" {
  identifier              = "prod-postgres"
  engine                  = "postgres"
  publicly_accessible     = false
  storage_encrypted       = true
  kms_key_id              = aws_kms_key.prod.arn
  deletion_protection     = true
  backup_retention_period = 14
}

resource "aws_instance" "worker" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.medium"

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    encrypted  = true
    kms_key_id = aws_kms_key.prod.arn
  }
}

resource "aws_cloudtrail" "org" {
  name                       = "org-audit-trail"
  s3_bucket_name             = aws_s3_bucket.artifacts.id
  enable_logging             = true
  is_multi_region_trail      = true
  enable_log_file_validation = true
}

resource "aws_lb_listener" "https" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/prod/123"
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
}
`,
  },
];
