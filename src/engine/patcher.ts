import type { Finding, RemediationPatch } from "../types";

/**
 * Generates deterministic, copy-ready least-privilege remediation diffs per file
 * based on detected IAM001–IAM018 and TF001–TF018 findings.
 */
export function generateRemediationPatches(findings: Finding[]): RemediationPatch[] {
  const byFile = new Map<string, Finding[]>();
  for (const f of findings) {
    const arr = byFile.get(f.file) ?? [];
    arr.push(f);
    byFile.set(f.file, arr);
  }

  const patches: RemediationPatch[] = [];

  for (const [file, fileFindings] of byFile.entries()) {
    const ruleIds = Array.from(new Set(fileFindings.map((f) => f.ruleId)));
    const hunks: string[] = [];

    if (ruleIds.includes("IAM001") || ruleIds.includes("IAM002")) {
      hunks.push(
        [
          "@@ IAM Least-Privilege Scoping (IAM001 / IAM002) @@",
          '- "Action": "*",',
          '- "Resource": "*"',
          '+ "Action": ["s3:GetObject", "s3:PutObject"],',
          '+ "Resource": "arn:aws:s3:::your-app-bucket/uploads/*",',
          '+ "Condition": { "Bool": { "aws:SecureTransport": "true" } }',
        ].join("\n"),
      );
    }

    if (ruleIds.includes("IAM003")) {
      hunks.push(
        [
          "@@ Restrict iam:PassRole Escalation Path (IAM003) @@",
          '- "Action": "iam:PassRole",',
          '- "Resource": "*"',
          '+ "Action": "iam:PassRole",',
          '+ "Resource": "arn:aws:iam::123456789012:role/app-worker-exec-role",',
          '+ "Condition": {',
          '+   "StringEquals": { "iam:PassedToService": "lambda.amazonaws.com" }',
          "+ }",
        ].join("\n"),
      );
    }

    if (ruleIds.includes("IAM006")) {
      hunks.push(
        [
          "@@ Pin GitHub Actions OIDC Trust Policy Subject (IAM006) @@",
          '+ "Condition": {',
          '+   "StringEquals": {',
          '+     "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",',
          '+     "token.actions.githubusercontent.com:sub": "repo:your-org/your-repo:ref:refs/heads/main"',
          "+   }",
          "+ }",
        ].join("\n"),
      );
    }

    if (ruleIds.includes("IAM005") || ruleIds.includes("IAM007")) {
      hunks.push(
        [
          "@@ Lock Down Trust Policy Principal & Confused Deputy Guard (IAM005 / IAM007) @@",
          '- "Principal": { "AWS": "*" }',
          '+ "Principal": { "AWS": "arn:aws:iam::123456789012:role/trusted-caller" },',
          '+ "Condition": { "StringEquals": { "sts:ExternalId": "your-unique-external-id" } }',
        ].join("\n"),
      );
    }

    if (ruleIds.includes("TF002") || ruleIds.includes("TF003") || ruleIds.includes("TF004")) {
      hunks.push(
        [
          "@@ Close Public 0.0.0.0/0 Security Group Ingress (TF002 / TF003 / TF004) @@",
          '- cidr_blocks = ["0.0.0.0/0"]',
          "+ security_groups = [aws_security_group.app_tier.id] # Private SG-to-SG only",
        ].join("\n"),
      );
    }

    if (ruleIds.includes("TF005") || ruleIds.includes("TF007") || ruleIds.includes("TF014")) {
      hunks.push(
        [
          "@@ Harden RDS Public Exposure, Encryption & Deletion Protection (TF005 / TF007 / TF014) @@",
          "- publicly_accessible = true",
          "- storage_encrypted   = false",
          "+ publicly_accessible     = false",
          "+ storage_encrypted       = true",
          "+ kms_key_id              = aws_kms_key.rds.arn",
          "+ deletion_protection     = true",
          "+ backup_retention_period = 14",
        ].join("\n"),
      );
    }

    if (ruleIds.includes("TF006") || ruleIds.includes("TF008") || ruleIds.includes("TF017")) {
      hunks.push(
        [
          "@@ Harden S3 Public Access Block, SSE-KMS & Versioning (TF006 / TF008 / TF017) @@",
          '+ resource "aws_s3_bucket_public_access_block" "this" {',
          "+   bucket                  = aws_s3_bucket.this.id",
          "+   block_public_acls       = true",
          "+   block_public_policy     = true",
          "+   ignore_public_acls      = true",
          "+   restrict_public_buckets = true",
          "+ }",
          '+ resource "aws_s3_bucket_server_side_encryption_configuration" "this" {',
          "+   bucket = aws_s3_bucket.this.id",
          "+   rule {",
          '+     apply_server_side_encryption_by_default { sse_algorithm = "aws:kms" }',
          "+     bucket_key_enabled = true",
          "+   }",
          "+ }",
          '+ resource "aws_s3_bucket_versioning" "this" {',
          "+   bucket = aws_s3_bucket.this.id",
          '+   versioning_configuration { status = "Enabled" }',
          "+ }",
        ].join("\n"),
      );
    }

    if (ruleIds.includes("TF009") || ruleIds.includes("TF010")) {
      hunks.push(
        [
          "@@ Enforce EC2 IMDSv2 & Encrypted EBS Root Volume (TF009 / TF010) @@",
          "+ metadata_options {",
          '+   http_endpoint               = "enabled"',
          '+   http_tokens                 = "required"',
          "+   http_put_response_hop_limit = 1",
          "+ }",
          "+ root_block_device {",
          "+   encrypted  = true",
          "+   kms_key_id = aws_kms_key.ebs.arn",
          "+ }",
        ].join("\n"),
      );
    }

    if (ruleIds.includes("TF011") || ruleIds.includes("TF012") || ruleIds.includes("TF013")) {
      hunks.push(
        [
          "@@ KMS Rotation, Multi-Region CloudTrail & TLS 1.2+ (TF011 / TF012 / TF013) @@",
          "+ enable_key_rotation        = true # aws_kms_key",
          "+ is_multi_region_trail      = true # aws_cloudtrail",
          "+ enable_log_file_validation = true # aws_cloudtrail",
          '+ ssl_policy                 = "ELBSecurityPolicy-TLS13-1-2-2021-06" # aws_lb_listener',
        ].join("\n"),
      );
    }

    if (hunks.length === 0) {
      hunks.push(
        [
          `@@ Targeted Remediations (${ruleIds.join(", ")}) @@`,
          ...fileFindings.slice(0, 4).map((f) => `+ # [${f.ruleId}] ${f.remediation}`),
        ].join("\n"),
      );
    }

    patches.push({
      file,
      ruleIds,
      summary: `Hardening patch covering ${ruleIds.join(", ")}`,
      diff: `--- a/${file}\n+++ b/${file}\n${hunks.join("\n\n")}\n`,
    });
  }

  return patches;
}
