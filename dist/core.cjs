"use strict";
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// src/index.ts
var index_exports = {};
__export(index_exports, {
  EXAMPLES: () => EXAMPLES,
  LEASTPROOF_VERSION: () => LEASTPROOF_VERSION,
  LICENSE_PREFIX: () => LICENSE_PREFIX,
  OFFLINE_GRACE_MS: () => OFFLINE_GRACE_MS,
  POLAR_API_BASE: () => POLAR_API_BASE,
  POLAR_ORGANIZATION_ID: () => POLAR_ORGANIZATION_ID,
  RULES_BY_ID: () => RULES_BY_ID,
  RULES_CATALOG: () => RULES_CATALOG,
  activatePolarLicense: () => activatePolarLicense,
  auditContent: () => auditContent,
  auditFiles: () => auditFiles,
  createSha256Manifest: () => createSha256Manifest,
  generateRemediationPatches: () => generateRemediationPatches,
  isValidKeyFormat: () => isValidKeyFormat,
  isWithinOfflineGrace: () => isWithinOfflineGrace,
  parseHclBlocks: () => parseHclBlocks,
  sanitizeCsvCell: () => sanitizeCsvCell,
  sha256Hex: () => sha256Hex,
  stripHclCommentsPreserveLines: () => stripHclCommentsPreserveLines,
  toAuditorMarkdown: () => toAuditorMarkdown,
  toPrComment: () => toPrComment,
  toSafeCsv: () => toSafeCsv,
  toSarif210: () => toSarif210,
  toSignedAuditJson: () => toSignedAuditJson,
  validatePolarLicense: () => validatePolarLicense
});
module.exports = __toCommonJS(index_exports);

// src/rules/catalog.ts
var RULES_CATALOG = [
  // =========================================================================
  // BLOCK A — AWS IAM JSON & Terraform IAM Policies (IAM001–IAM018 · 18 rules)
  // =========================================================================
  {
    id: "IAM001",
    title: "Full administrative wildcard (Action: '*' on Resource: '*')",
    category: "IAM",
    severity: "CRITICAL",
    description: "Allow statement grants all AWS actions ('*' or '*:*') across all resources ('*'), creating unrestricted account takeover risk.",
    remediation: "Replace '*' with explicit service actions and scoped resource ARNs limited to the workload's exact prefix or account.",
    compliance: {
      soc2: ["CC6.1", "CC6.3"],
      cisAws: ["CIS 1.16"],
      iso27001: ["A.5.15", "A.8.2"],
      pciDss: ["Req 7.2"]
    }
  },
  {
    id: "IAM002",
    title: "Dangerous service wildcard on all resources (iam:*, sts:*, kms:*, s3:*, ec2:*, organizations:*)",
    category: "IAM",
    severity: "CRITICAL",
    description: "Allow statement grants full control over a high-impact AWS service (e.g. iam:*, s3:*, kms:*, sts:*, ec2:*) across Resource '*'.",
    remediation: "Enumerate the exact minimum API calls required (e.g. s3:GetObject, s3:PutObject) and scope Resource to specific ARNs.",
    compliance: {
      soc2: ["CC6.1", "CC6.3"],
      cisAws: ["CIS 1.16"],
      iso27001: ["A.5.15", "A.8.2"],
      pciDss: ["Req 7.2"]
    }
  },
  {
    id: "IAM003",
    title: "Unscoped iam:PassRole privilege escalation path",
    category: "IAM",
    severity: "CRITICAL",
    description: "Allows iam:PassRole on Resource '*' or without an iam:PassedToService condition, enabling compute-based privilege escalation (Lambda/EC2/ECS/Glue).",
    remediation: "Restrict Resource to exact target role ARNs and add Condition StringEquals { 'iam:PassedToService': 'lambda.amazonaws.com' }.",
    compliance: {
      soc2: ["CC6.1", "CC6.3"],
      cisAws: ["CIS 1.16"],
      iso27001: ["A.5.15", "A.8.2"],
      pciDss: ["Req 7.2"]
    }
  },
  {
    id: "IAM004",
    title: "Direct IAM or Lambda privilege-escalation actions on wildcard resource",
    category: "IAM",
    severity: "CRITICAL",
    description: "Allows direct self-escalation actions (iam:CreatePolicyVersion, iam:SetDefaultPolicyVersion, iam:AttachUserPolicy, iam:AttachRolePolicy, iam:PutRolePolicy, iam:PutUserPolicy, iam:UpdateAssumeRolePolicy, iam:CreateAccessKey, lambda:UpdateFunctionCode) on unrestricted resources.",
    remediation: "Remove direct IAM mutation permissions from application roles or enforce a strict permissions boundary and scoped target ARNs.",
    compliance: {
      soc2: ["CC6.1", "CC6.3"],
      cisAws: ["CIS 1.16"],
      iso27001: ["A.5.15", "A.8.2"],
      pciDss: ["Req 7.2"]
    }
  },
  {
    id: "IAM005",
    title: "Public trust policy Principal '*' without organization or source ARN guard",
    category: "IAM",
    severity: "CRITICAL",
    description: "Trust or resource policy grants Principal '*' (or AWS: '*') without a constraining Condition (aws:PrincipalOrgID, aws:SourceArn, aws:SourceAccount).",
    remediation: "Specify exact AWS account/role ARNs as Principal or enforce aws:PrincipalOrgID / aws:SourceArn conditions.",
    compliance: {
      soc2: ["CC6.1", "CC6.6"],
      cisAws: ["CIS 1.16"],
      iso27001: ["A.5.15", "A.5.18"],
      pciDss: ["Req 7.2"]
    }
  },
  {
    id: "IAM006",
    title: "GitHub Actions OIDC trust policy missing strict 'sub' repository constraint",
    category: "IAM",
    severity: "CRITICAL",
    description: "Federated trust policy for token.actions.githubusercontent.com omits token.actions.githubusercontent.com:sub or uses an overly broad wildcard (repo:*), letting arbitrary GitHub repositories assume the AWS role.",
    remediation: "Add StringEquals or StringLike Condition on 'token.actions.githubusercontent.com:sub': 'repo:<org>/<repo>:ref:refs/heads/main' and 'aud': 'sts.amazonaws.com'.",
    compliance: {
      soc2: ["CC6.1", "CC6.6"],
      cisAws: ["CIS 1.16"],
      iso27001: ["A.5.15", "A.5.17"],
      pciDss: ["Req 7.2"]
    }
  },
  {
    id: "IAM007",
    title: "Cross-account sts:AssumeRole without ExternalId or Condition guard",
    category: "IAM",
    severity: "HIGH",
    description: "Allows sts:AssumeRole on Resource '*' or trusts an external AWS account without sts:ExternalId or MFA/Condition, exposing a Confused Deputy or lateral movement path.",
    remediation: "Scope sts:AssumeRole to exact target role ARNs and require sts:ExternalId or aws:MultiFactorAuthPresent in Condition.",
    compliance: {
      soc2: ["CC6.1", "CC6.6"],
      cisAws: ["CIS 1.16"],
      iso27001: ["A.5.15", "A.5.18"],
      pciDss: ["Req 7.2"]
    }
  },
  {
    id: "IAM008",
    title: "Permissive NotAction or NotResource combined with Effect: Allow",
    category: "IAM",
    severity: "HIGH",
    description: "Using NotAction or NotResource with Effect: Allow implicitly grants every current and future AWS action/resource except the listed exclusions.",
    remediation: "Replace Allow + NotAction/NotResource with an explicit Allow allowlist or pair NotAction exclusively with Effect: Deny.",
    compliance: {
      soc2: ["CC6.1", "CC6.3"],
      cisAws: ["CIS 1.16"],
      iso27001: ["A.5.15"],
      pciDss: ["Req 7.2"]
    }
  },
  {
    id: "IAM009",
    title: "Direct attachment of AWS AdministratorAccess / PowerUserAccess / IAMFullAccess",
    category: "IAM",
    severity: "HIGH",
    description: "Terraform attaches overly broad AWS-managed admin policies (AdministratorAccess, PowerUserAccess, IAMFullAccess) directly to a role, user, or group.",
    remediation: "Replace broad AWS-managed admin policies with custom least-privilege policies scoped to the workload.",
    compliance: {
      soc2: ["CC6.1", "CC6.3"],
      cisAws: ["CIS 1.16"],
      iso27001: ["A.5.15", "A.8.2"],
      pciDss: ["Req 7.2"]
    }
  },
  {
    id: "IAM010",
    title: "IAM policy attached directly to aws_iam_user instead of group or role",
    category: "IAM",
    severity: "HIGH",
    description: "Attaching inline or managed policies directly to individual IAM users causes permission sprawl and breaks role-based access control.",
    remediation: "Assign permissions through aws_iam_role (SSO/federation) or aws_iam_group_policy_attachment.",
    compliance: {
      soc2: ["CC6.1", "CC6.2"],
      cisAws: ["CIS 1.15"],
      iso27001: ["A.5.15", "A.5.18"],
      pciDss: ["Req 7.2"]
    }
  },
  {
    id: "IAM011",
    title: "Long-lived static IAM access key provisioned (aws_iam_access_key)",
    category: "IAM",
    severity: "HIGH",
    description: "Provisioning static aws_iam_access_key credentials creates persistent secrets prone to leak and rotation drift.",
    remediation: "Use IAM Roles Anywhere, GitHub/OIDC federation, or instance/task IAM roles instead of static access keys.",
    compliance: {
      soc2: ["CC6.1", "CC6.7"],
      cisAws: ["CIS 1.12", "CIS 1.14"],
      iso27001: ["A.5.17"],
      pciDss: ["Req 8.6"]
    }
  },
  {
    id: "IAM012",
    title: "Unscoped secrets or KMS decryption (kms:Decrypt / GetSecretValue / GetParameter) on '*'",
    category: "IAM",
    severity: "HIGH",
    description: "Allows decrypting any KMS key or reading any Secrets Manager/SSM secret across the entire account without resource ARN or Condition scoping.",
    remediation: "Scope Resource to the exact KMS key ARN or secret ARN prefix and restrict kms:ViaService when applicable.",
    compliance: {
      soc2: ["CC6.1", "CC6.7"],
      cisAws: ["CIS 1.16"],
      iso27001: ["A.5.15", "A.8.24"],
      pciDss: ["Req 3.5", "Req 7.2"]
    }
  },
  {
    id: "IAM013",
    title: "Unrestricted destructive actions (ec2:Delete*, rds:Delete*, s3:DeleteBucket) on '*'",
    category: "IAM",
    severity: "HIGH",
    description: "Allows irreversible deletion of cloud infrastructure, databases, or buckets on Resource '*' without MFA or Condition guard.",
    remediation: "Remove destructive wildcards from runtime roles or gate them behind explicit resource ARNs and aws:MultiFactorAuthPresent.",
    compliance: {
      soc2: ["CC6.1", "CC6.3"],
      cisAws: ["CIS 1.16"],
      iso27001: ["A.5.15", "A.8.2"],
      pciDss: ["Req 7.2"]
    }
  },
  {
    id: "IAM014",
    title: "Missing aws:SecureTransport TLS enforcement on S3 / data policy",
    category: "IAM",
    severity: "MEDIUM",
    description: "Policy grants S3 data access without requiring HTTPS via Condition Bool { 'aws:SecureTransport': 'true' } (or matching Deny statement).",
    remediation: "Add Condition Bool { 'aws:SecureTransport': 'true' } or a companion Deny statement where aws:SecureTransport is false.",
    compliance: {
      soc2: ["CC6.1", "CC6.7"],
      cisAws: ["CIS 2.1.1"],
      iso27001: ["A.8.24"],
      pciDss: ["Req 4.2"]
    }
  },
  {
    id: "IAM015",
    title: "Missing aws:MultiFactorAuthPresent on privileged human/admin policy",
    category: "IAM",
    severity: "MEDIUM",
    description: "Statement grants sensitive IAM/billing/production admin actions or user-targeted AssumeRole without requiring MFA (aws:MultiFactorAuthPresent).",
    remediation: "Add Condition Bool { 'aws:MultiFactorAuthPresent': 'true' } for human-assumable administrative roles.",
    compliance: {
      soc2: ["CC6.1", "CC6.6"],
      cisAws: ["CIS 1.10"],
      iso27001: ["A.5.17", "A.8.5"],
      pciDss: ["Req 8.4"]
    }
  },
  {
    id: "IAM016",
    title: "Broad bulk data read on Resource '*' or legacy/missing IAM policy Version",
    category: "IAM",
    severity: "MEDIUM",
    description: "IAM policy omits Version '2012-10-17' (legacy 2008-10-17 semantics) or allows bulk data actions (s3:GetObject, dynamodb:Scan, rds-db:connect, bedrock:InvokeModel) on Resource '*'.",
    remediation: 'Set "Version": "2012-10-17" and restrict data-plane actions to specific bucket prefixes, table ARNs, or foundation model ARNs.',
    compliance: {
      soc2: ["CC6.1"],
      cisAws: ["CIS 1.16"],
      iso27001: ["A.5.15"],
      pciDss: ["Req 7.2"]
    }
  },
  {
    id: "IAM017",
    title: "IAM role missing permissions_boundary or excessive max_session_duration (> 3600s)",
    category: "IAM",
    severity: "MEDIUM",
    description: "Terraform aws_iam_role configures an excessive session duration (> 1 hour) or defines a privileged role without a permissions_boundary.",
    remediation: "Attach a permissions_boundary ARN to delegatable roles and keep max_session_duration <= 3600 seconds.",
    compliance: {
      soc2: ["CC6.1", "CC6.3"],
      cisAws: ["CIS 1.16"],
      iso27001: ["A.5.15", "A.8.2"],
      pciDss: ["Req 7.2"]
    }
  },
  {
    id: "IAM018",
    title: "Weak AWS account password policy (aws_iam_account_password_policy)",
    category: "IAM",
    severity: "LOW",
    description: "Account password policy sets minimum_password_length < 14 or disables symbols/numbers/uppercase/lowercase requirements.",
    remediation: "Set minimum_password_length >= 14 and enable require_lowercase_characters, require_uppercase_characters, require_numbers, and require_symbols.",
    compliance: {
      soc2: ["CC6.1"],
      cisAws: ["CIS 1.8", "CIS 1.9"],
      iso27001: ["A.5.17"],
      pciDss: ["Req 8.3"]
    }
  },
  // =========================================================================
  // BLOCK B — Terraform AWS HCL Security & Compliance (TF001–TF018 · 18 rules)
  // =========================================================================
  {
    id: "TF001",
    title: "Hardcoded AWS access key (AKIA...) or plaintext secret in Terraform",
    category: "TERRAFORM",
    severity: "CRITICAL",
    description: "Terraform file embeds a hardcoded AWS access key ID (AKIA...), secret key, or literal database password instead of referencing Secrets Manager or a sensitive variable.",
    remediation: "Rotate the exposed credential immediately and source secrets via aws_secretsmanager_secret_version or ephemeral variables.",
    compliance: {
      soc2: ["CC6.1", "CC6.7"],
      cisAws: ["CIS 1.12"],
      iso27001: ["A.5.17", "A.8.24"],
      pciDss: ["Req 3.5", "Req 8.6"]
    }
  },
  {
    id: "TF002",
    title: "Security Group exposes SSH (22) or RDP (3389) to 0.0.0.0/0 or ::/0",
    category: "TERRAFORM",
    severity: "CRITICAL",
    description: "Ingress rule opens remote administration ports (22/SSH or 3389/RDP) to the entire internet.",
    remediation: "Restrict CIDR blocks to a private bastion/VPN range or eliminate SSH/RDP entirely using AWS Systems Manager Session Manager.",
    compliance: {
      soc2: ["CC6.1", "CC6.6"],
      cisAws: ["CIS 5.2", "CIS 5.3"],
      iso27001: ["A.8.20", "A.8.21"],
      pciDss: ["Req 1.2"]
    }
  },
  {
    id: "TF003",
    title: "Security Group exposes database/cache ports (5432, 3306, 6379, 27017, 9200) to internet",
    category: "TERRAFORM",
    severity: "CRITICAL",
    description: "Ingress rule opens a database or cache port (Postgres 5432, MySQL 3306, Redis 6379, MongoDB 27017, OpenSearch 9200) to 0.0.0.0/0 or ::/0.",
    remediation: "Allow database ingress exclusively from application Security Group IDs inside private VPC subnets.",
    compliance: {
      soc2: ["CC6.1", "CC6.6"],
      cisAws: ["CIS 5.2"],
      iso27001: ["A.8.20", "A.8.22"],
      pciDss: ["Req 1.3"]
    }
  },
  {
    id: "TF004",
    title: "Security Group allows all ports/protocols from 0.0.0.0/0 or ::/0",
    category: "TERRAFORM",
    severity: "CRITICAL",
    description: "Ingress rule sets protocol = '-1' or from_port = 0 / to_port = 0 (or 0..65535) open to the public internet.",
    remediation: "Specify explicit TCP/UDP ports (e.g. 443 on ALB only) and never open all ports to 0.0.0.0/0.",
    compliance: {
      soc2: ["CC6.1", "CC6.6"],
      cisAws: ["CIS 5.2"],
      iso27001: ["A.8.20"],
      pciDss: ["Req 1.2"]
    }
  },
  {
    id: "TF005",
    title: "RDS database configured with publicly_accessible = true",
    category: "TERRAFORM",
    severity: "CRITICAL",
    description: "aws_db_instance or aws_rds_cluster is exposed with a public IP address, expanding attack surface directly to the internet.",
    remediation: "Set publicly_accessible = false and place RDS instances in private VPC subnets.",
    compliance: {
      soc2: ["CC6.1", "CC6.6"],
      cisAws: ["CIS 2.3.3"],
      iso27001: ["A.8.20", "A.8.22"],
      pciDss: ["Req 1.3"]
    }
  },
  {
    id: "TF006",
    title: "S3 bucket public ACL or missing full Public Access Block",
    category: "TERRAFORM",
    severity: "CRITICAL",
    description: "S3 bucket uses a public ACL (public-read, public-read-write, authenticated-read) or lacks an aws_s3_bucket_public_access_block enabling all four flags.",
    remediation: "Set ACL to private (or BucketOwnerEnforced) and attach aws_s3_bucket_public_access_block with all 4 block/ignore/restrict flags set to true.",
    compliance: {
      soc2: ["CC6.1", "CC6.6"],
      cisAws: ["CIS 2.1.4"],
      iso27001: ["A.5.15", "A.8.20"],
      pciDss: ["Req 7.2"]
    }
  },
  {
    id: "TF007",
    title: "RDS database missing encryption at rest (storage_encrypted != true)",
    category: "TERRAFORM",
    severity: "HIGH",
    description: "aws_db_instance or aws_rds_cluster does not enable storage_encrypted = true.",
    remediation: "Set storage_encrypted = true and specify a customer-managed kms_key_id.",
    compliance: {
      soc2: ["CC6.1", "CC6.7"],
      cisAws: ["CIS 2.3.1"],
      iso27001: ["A.8.24"],
      pciDss: ["Req 3.5"]
    }
  },
  {
    id: "TF008",
    title: "S3 bucket missing server-side encryption (SSE-KMS / AES256)",
    category: "TERRAFORM",
    severity: "HIGH",
    description: "aws_s3_bucket has no associated aws_s3_bucket_server_side_encryption_configuration enforcing SSE-KMS or AES256.",
    remediation: "Add aws_s3_bucket_server_side_encryption_configuration with sse_algorithm = 'aws:kms' (or 'AES256') and bucket_key_enabled = true.",
    compliance: {
      soc2: ["CC6.1", "CC6.7"],
      cisAws: ["CIS 2.1.1"],
      iso27001: ["A.8.24"],
      pciDss: ["Req 3.5"]
    }
  },
  {
    id: "TF009",
    title: "EC2 instance or launch template allows IMDSv1 (http_tokens != 'required')",
    category: "TERRAFORM",
    severity: "HIGH",
    description: "aws_instance or aws_launch_template does not enforce IMDSv2 via metadata_options { http_tokens = 'required' }, leaving IAM role credentials vulnerable to SSRF.",
    remediation: "Add metadata_options { http_endpoint = 'enabled'; http_tokens = 'required'; http_put_response_hop_limit = 1 }.",
    compliance: {
      soc2: ["CC6.1", "CC6.6"],
      cisAws: ["CIS 5.6"],
      iso27001: ["A.5.17", "A.8.9"],
      pciDss: ["Req 2.2"]
    }
  },
  {
    id: "TF010",
    title: "EBS volume or EC2 root_block_device not encrypted",
    category: "TERRAFORM",
    severity: "HIGH",
    description: "aws_ebs_volume or EC2 root_block_device / ebs_block_device has encrypted = false or omits encryption.",
    remediation: "Set encrypted = true and reference a managed KMS key (kms_key_id) on every EBS volume and root_block_device.",
    compliance: {
      soc2: ["CC6.1", "CC6.7"],
      cisAws: ["CIS 2.2.1"],
      iso27001: ["A.8.24"],
      pciDss: ["Req 3.5"]
    }
  },
  {
    id: "TF011",
    title: "KMS key missing automatic key rotation (enable_key_rotation != true)",
    category: "TERRAFORM",
    severity: "HIGH",
    description: "aws_kms_key does not enable automatic annual cryptographic key rotation.",
    remediation: "Set enable_key_rotation = true on all symmetric customer-managed aws_kms_key resources.",
    compliance: {
      soc2: ["CC6.1", "CC6.7"],
      cisAws: ["CIS 3.6"],
      iso27001: ["A.8.24"],
      pciDss: ["Req 3.6"]
    }
  },
  {
    id: "TF012",
    title: "CloudTrail disabled, single-region, or missing log file validation",
    category: "TERRAFORM",
    severity: "HIGH",
    description: "aws_cloudtrail sets enable_logging = false, omits is_multi_region_trail = true, or omits enable_log_file_validation = true.",
    remediation: "Set enable_logging = true, is_multi_region_trail = true, include_global_service_events = true, and enable_log_file_validation = true.",
    compliance: {
      soc2: ["CC6.1", "CC7.2"],
      cisAws: ["CIS 3.1", "CIS 3.2"],
      iso27001: ["A.8.15"],
      pciDss: ["Req 10.2"]
    }
  },
  {
    id: "TF013",
    title: "Weak TLS protocol (< TLS 1.2) on ALB/NLB listener or CloudFront",
    category: "TERRAFORM",
    severity: "HIGH",
    description: "aws_lb_listener uses HTTP or a legacy SSL policy (< TLS 1.2), or aws_cloudfront_distribution sets minimum_protocol_version below TLSv1.2_2021.",
    remediation: "Use TLS 1.2+ policies (e.g. ELBSecurityPolicy-TLS13-1-2-2021-06 on ALB and TLSv1.2_2021 on CloudFront).",
    compliance: {
      soc2: ["CC6.1", "CC6.7"],
      cisAws: ["CIS 2.1.1"],
      iso27001: ["A.8.24"],
      pciDss: ["Req 4.2"]
    }
  },
  {
    id: "TF014",
    title: "RDS database missing deletion_protection = true or sufficient backup retention",
    category: "TERRAFORM",
    severity: "MEDIUM",
    description: "aws_db_instance or aws_rds_cluster has deletion_protection = false (or omitted) or backup_retention_period < 7 days.",
    remediation: "Enable deletion_protection = true and set backup_retention_period >= 7 for production databases.",
    compliance: {
      soc2: ["CC6.1", "A1.2"],
      cisAws: ["CIS 2.3.1"],
      iso27001: ["A.8.13"],
      pciDss: ["Req 9.5"]
    }
  },
  {
    id: "TF015",
    title: "VPC missing aws_flow_log network audit logging",
    category: "TERRAFORM",
    severity: "MEDIUM",
    description: "aws_vpc is defined without an associated aws_flow_log resource capturing rejected/all VPC traffic.",
    remediation: "Attach an aws_flow_log resource targeting CloudWatch Logs or an encrypted S3 bucket for each aws_vpc.",
    compliance: {
      soc2: ["CC6.1", "CC7.2"],
      cisAws: ["CIS 3.7"],
      iso27001: ["A.8.15", "A.8.20"],
      pciDss: ["Req 10.2"]
    }
  },
  {
    id: "TF016",
    title: "CloudWatch Log Group missing kms_key_id encryption or retention_in_days",
    category: "TERRAFORM",
    severity: "MEDIUM",
    description: "aws_cloudwatch_log_group omits kms_key_id encryption or retention_in_days (unbounded storage and missing encryption control).",
    remediation: "Set kms_key_id to a managed KMS key ARN and configure retention_in_days (e.g. 90 or 365).",
    compliance: {
      soc2: ["CC6.1", "CC6.7", "CC7.2"],
      cisAws: ["CIS 3.4"],
      iso27001: ["A.8.15", "A.8.24"],
      pciDss: ["Req 10.5"]
    }
  },
  {
    id: "TF017",
    title: "S3 bucket missing versioning (aws_s3_bucket_versioning)",
    category: "TERRAFORM",
    severity: "MEDIUM",
    description: "aws_s3_bucket lacks an aws_s3_bucket_versioning resource with status = 'Enabled', weakening ransomware and accidental-delete recovery.",
    remediation: "Add aws_s3_bucket_versioning with versioning_configuration { status = 'Enabled' }.",
    compliance: {
      soc2: ["CC6.1", "A1.2"],
      cisAws: ["CIS 2.1.3"],
      iso27001: ["A.8.13"],
      pciDss: ["Req 3.5"]
    }
  },
  {
    id: "TF018",
    title: "Lambda function with plaintext secret-like env vars or missing kms_key_arn",
    category: "TERRAFORM",
    severity: "LOW",
    description: "aws_lambda_function defines environment variables without kms_key_arn encryption or embeds secret/token/password literals directly in environment.variables.",
    remediation: "Encrypt Lambda environment variables with a customer-managed kms_key_arn and fetch secrets at runtime from AWS Secrets Manager.",
    compliance: {
      soc2: ["CC6.1", "CC6.7"],
      cisAws: ["CIS 1.12"],
      iso27001: ["A.5.17", "A.8.24"],
      pciDss: ["Req 3.5"]
    }
  }
];
var RULES_BY_ID = Object.fromEntries(
  RULES_CATALOG.map((r) => [r.id, r])
);

// src/engine/hclParser.ts
function stripHclCommentsPreserveLines(input) {
  const out = [];
  const n = input.length;
  let i = 0;
  let inString = false;
  let heredocTag = null;
  while (i < n) {
    const ch = input[i];
    const next = i + 1 < n ? input[i + 1] : "";
    if (heredocTag !== null) {
      const lineEnd = input.indexOf("\n", i);
      const end = lineEnd === -1 ? n : lineEnd + 1;
      const line = input.slice(i, end);
      out.push(line);
      if (line.trim() === heredocTag) {
        heredocTag = null;
      }
      i = end;
      continue;
    }
    if (inString) {
      out.push(ch);
      if (ch === "\\" && i + 1 < n) {
        out.push(next);
        i += 2;
        continue;
      }
      if (ch === '"') {
        inString = false;
      }
      i += 1;
      continue;
    }
    if (ch === '"') {
      inString = true;
      out.push(ch);
      i += 1;
      continue;
    }
    if (ch === "<" && next === "<") {
      const rest = input.slice(i);
      const m = rest.match(/^<<-?([A-Za-z_][A-Za-z0-9_]*)[ \t]*\r?\n/);
      if (m) {
        heredocTag = m[1];
        out.push(m[0]);
        i += m[0].length;
        continue;
      }
    }
    if (ch === "#" || ch === "/" && next === "/") {
      while (i < n && input[i] !== "\n") {
        i += 1;
      }
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < n) {
        if (input[i] === "*" && i + 1 < n && input[i + 1] === "/") {
          i += 2;
          break;
        }
        if (input[i] === "\n") out.push("\n");
        i += 1;
      }
      continue;
    }
    out.push(ch);
    i += 1;
  }
  return out.join("");
}
function lineNumberAt(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i += 1) {
    if (text[i] === "\n") line += 1;
  }
  return line;
}
function findMatchingBrace(text, openBraceIdx) {
  let depth = 0;
  let inString = false;
  let heredocTag = null;
  const n = text.length;
  for (let i = openBraceIdx; i < n; i += 1) {
    const ch = text[i];
    const next = i + 1 < n ? text[i + 1] : "";
    if (heredocTag !== null) {
      const lineEnd = text.indexOf("\n", i);
      const end = lineEnd === -1 ? n : lineEnd;
      const line = text.slice(i, end);
      if (line.trim() === heredocTag) {
        heredocTag = null;
      }
      i = end;
      continue;
    }
    if (inString) {
      if (ch === "\\" && i + 1 < n) {
        i += 1;
        continue;
      }
      if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') {
      inString = true;
      continue;
    }
    if (ch === "<" && next === "<") {
      const m = text.slice(i).match(/^<<-?([A-Za-z_][A-Za-z0-9_]*)[ \t]*\r?\n/);
      if (m) {
        heredocTag = m[1];
        i += m[0].length - 1;
        continue;
      }
    }
    if (ch === "{") depth += 1;
    else if (ch === "}") {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return -1;
}
function parseHclBlocks(rawContent) {
  const clean = stripHclCommentsPreserveLines(rawContent);
  const blocks = [];
  const headerRe = /(?:^|\n)[ \t]*(resource|data|module|variable|provider|locals)\b(?:[ \t]+"([^"]+)")?(?:[ \t]+"([^"]+)")?[ \t]*\{/g;
  let m;
  while ((m = headerRe.exec(clean)) !== null) {
    const openIdx = clean.indexOf("{", m.index + m[0].length - 1);
    if (openIdx === -1) continue;
    const closeIdx = findMatchingBrace(clean, openIdx);
    if (closeIdx === -1) continue;
    const kind = m[1];
    const type = kind === "resource" || kind === "data" ? m[2] ?? "" : kind;
    const name = kind === "resource" || kind === "data" ? m[3] ?? "" : m[2] ?? "";
    const startOffset = m[0].startsWith("\n") ? m.index + 1 : m.index;
    const startLine = lineNumberAt(clean, startOffset);
    const endLine = lineNumberAt(clean, closeIdx);
    const body = clean.slice(openIdx + 1, closeIdx);
    const raw = clean.slice(startOffset, closeIdx + 1);
    blocks.push({ kind, type, name, startLine, endLine, body, raw });
    headerRe.lastIndex = closeIdx + 1;
  }
  return { blocks, raw: clean };
}
function extractNestedBlocks(body, blockName, baseStartLine) {
  const results = [];
  const re = new RegExp(`(?:^|\\n)[ \\t]*${blockName}\\b[ \\t]*(?:"[^"]*"[ \\t]*)?\\{`, "g");
  let m;
  while ((m = re.exec(body)) !== null) {
    const openIdx = body.indexOf("{", m.index + m[0].length - 1);
    if (openIdx === -1) continue;
    const closeIdx = findMatchingBrace(body, openIdx);
    if (closeIdx === -1) continue;
    const lineOffset = lineNumberAt(body, m.index + (m[0].startsWith("\n") ? 1 : 0)) - 1;
    results.push({
      body: body.slice(openIdx + 1, closeIdx),
      line: baseStartLine + lineOffset
    });
    re.lastIndex = closeIdx + 1;
  }
  return results;
}
function getHclAttr(body, attrName) {
  const re = new RegExp(`(?:^|\\n)[ \\t]*${attrName}[ \\t]*=[ \\t]*([^\\n]+)`, "m");
  const m = body.match(re);
  if (!m) return null;
  const val = m[1].trim();
  if (val.startsWith('"') && val.endsWith('"') && val.length >= 2) {
    return val.slice(1, -1);
  }
  return val;
}
function getHclBool(body, attrName) {
  const val = getHclAttr(body, attrName);
  if (val === "true") return true;
  if (val === "false") return false;
  return null;
}
function getHclNumber(body, attrName) {
  const val = getHclAttr(body, attrName);
  if (val === null) return null;
  const num = Number(val);
  return Number.isFinite(num) ? num : null;
}
function getHclStringList(body, attrName) {
  const re = new RegExp(`(?:^|\\n)[ \\t]*${attrName}[ \\t]*=[ \\t]*\\[([\\s\\S]*?)\\]`, "m");
  const m = body.match(re);
  if (!m) return [];
  const items = [];
  const strRe = /"((?:\\.|[^"\\])*)"/g;
  let sm;
  while ((sm = strRe.exec(m[1])) !== null) {
    items.push(sm[1]);
  }
  return items;
}
function findLineInBody(body, pattern, baseStartLine) {
  const m = body.match(pattern);
  if (!m || m.index === void 0) return baseStartLine;
  return baseStartLine + lineNumberAt(body, m.index) - 1;
}
function extractEmbeddedJsonPolicies(body, baseStartLine) {
  const found = [];
  const heredocRe = /(?:^|\n)[ \t]*(policy|assume_role_policy)[ \t]*=[ \t]*<<-?([A-Za-z_][A-Za-z0-9_]*)[ \t]*\r?\n([\s\S]*?)\r?\n[ \t]*\2\b/g;
  let hm;
  while ((hm = heredocRe.exec(body)) !== null) {
    const line = baseStartLine + lineNumberAt(body, hm.index) - 1;
    found.push({ attr: hm[1], jsonText: hm[3].trim(), line });
  }
  const jeRe = /(?:^|\n)[ \t]*(policy|assume_role_policy)[ \t]*=[ \t]*jsonencode[ \t]*\([ \t]*\{/g;
  let jm;
  while ((jm = jeRe.exec(body)) !== null) {
    const openBrace = body.indexOf("{", jm.index + jm[0].length - 1);
    if (openBrace === -1) continue;
    const closeBrace = findMatchingBrace(body, openBrace);
    if (closeBrace === -1) continue;
    const hclObj = body.slice(openBrace, closeBrace + 1);
    const jsonLike = hclObjectToJson(hclObj);
    const line = baseStartLine + lineNumberAt(body, jm.index) - 1;
    found.push({ attr: jm[1], jsonText: jsonLike, line });
    jeRe.lastIndex = closeBrace + 1;
  }
  return found;
}
function hclObjectToJson(hcl) {
  let s = hcl;
  s = s.replace(/("(?:\\.|[^"\\])*")[ \t]*=/g, "$1:");
  s = s.replace(/(^|[\n{,])[ \t]*([A-Za-z_][A-Za-z0-9_:-]*)[ \t]*=/g, '$1 "$2":');
  s = s.replace(
    /:[ \t]*([a-zA-Z_][a-zA-Z0-9_]*\.[a-zA-Z0-9_.*-]+)(?=[ \t]*[,}\]\n])/g,
    ': "arn:aws:tf-ref:$1"'
  );
  s = s.replace(/("|true|false|\d|\]|\})[ \t]*\r?\n([ \t]*"[^"]+"\s*:)/g, "$1,\n$2");
  s = s.replace(/\}[ \t]*\r?\n([ \t]*\{)/g, "},\n$1");
  s = s.replace(/,([ \t\r\n]*[}\]])/g, "$1");
  return s;
}

// src/rules/iamRules.ts
function toStringArray(val) {
  if (typeof val === "string") return [val];
  if (Array.isArray(val)) return val.filter((v) => typeof v === "string");
  return [];
}
function makeFinding(ruleId, file, line, message, evidence, resource) {
  const meta = RULES_BY_ID[ruleId];
  return {
    ruleId: meta.id,
    title: meta.title,
    category: meta.category,
    severity: meta.severity,
    file,
    line,
    resource,
    message,
    evidence,
    remediation: meta.remediation,
    compliance: meta.compliance
  };
}
function conditionKeysLower(cond) {
  const map = /* @__PURE__ */ new Map();
  if (!cond || typeof cond !== "object") return map;
  for (const opObj of Object.values(cond)) {
    if (!opObj || typeof opObj !== "object") continue;
    for (const [k, v] of Object.entries(opObj)) {
      const lower = k.toLowerCase();
      const prev = map.get(lower) ?? [];
      if (Array.isArray(v)) prev.push(...v);
      else prev.push(v);
      map.set(lower, prev);
    }
  }
  return map;
}
function hasConditionKey(cond, key) {
  return conditionKeysLower(cond).has(key.toLowerCase());
}
function hasSecureTransportBoolTrue(cond) {
  const vals = conditionKeysLower(cond).get("aws:securetransport");
  if (!vals) return false;
  return vals.some((v) => v === true || String(v).toLowerCase() === "true");
}
function hasMfaPresent(cond) {
  const vals = conditionKeysLower(cond).get("aws:multifactorauthpresent");
  if (!vals) return false;
  return vals.some((v) => v === true || String(v).toLowerCase() === "true");
}
function hasPublicPrincipal(principal) {
  if (principal === "*") return true;
  if (principal && typeof principal === "object") {
    const obj = principal;
    const aws = toStringArray(obj.AWS);
    if (aws.some((p) => p.trim() === "*")) return true;
  }
  return false;
}
function getPrincipalStrings(principal) {
  if (typeof principal === "string") return [principal];
  if (!principal || typeof principal !== "object") return [];
  const out = [];
  for (const val of Object.values(principal)) {
    out.push(...toStringArray(val));
  }
  return out;
}
function isWildcardResource(resources) {
  return resources.some((r) => r.trim() === "*" || r.trim() === "arn:aws:*:*:*:*");
}
var DANGEROUS_SERVICE_WILDCARDS = /* @__PURE__ */ new Set([
  "iam:*",
  "sts:*",
  "kms:*",
  "s3:*",
  "ec2:*",
  "organizations:*",
  "lambda:*",
  "secretsmanager:*"
]);
var DIRECT_ESCALATION_ACTIONS = /* @__PURE__ */ new Set([
  "iam:createpolicyversion",
  "iam:setdefaultpolicyversion",
  "iam:attachuserpolicy",
  "iam:attachrolepolicy",
  "iam:attachgrouppolicy",
  "iam:putuserpolicy",
  "iam:putrolepolicy",
  "iam:putgrouppolicy",
  "iam:updateassumerolepolicy",
  "iam:createaccesskey",
  "iam:createloginprofile",
  "iam:updateloginprofile",
  "iam:addusertogroup",
  "lambda:updatefunctioncode"
]);
var COMPUTE_PASSROLE_COMPANIONS = /* @__PURE__ */ new Set([
  "lambda:createfunction",
  "lambda:updatefunctioncode",
  "ec2:runinstances",
  "ecs:runtask",
  "ecs:createservice",
  "glue:createdevendpoint",
  "sagemaker:createnotebookinstance",
  "cloudformation:createstack"
]);
var SECRETS_DECRYPT_ACTIONS = /* @__PURE__ */ new Set([
  "kms:decrypt",
  "secretsmanager:getsecretvalue",
  "ssm:getparameter",
  "ssm:getparameters",
  "ssm:getparametersbypath"
]);
var DESTRUCTIVE_ACTION_PATTERNS = [
  /^ec2:delete/i,
  /^ec2:terminate/i,
  /^rds:delete/i,
  /^s3:deletebucket$/i,
  /^dynamodb:deletetable$/i,
  /^kms:schedulekeydeletion$/i
];
var BULK_DATA_READ_ACTIONS = /* @__PURE__ */ new Set([
  "s3:getobject",
  "dynamodb:scan",
  "rds-db:connect",
  "bedrock:invokemodel",
  "bedrock:invokemodelwithresponsestream"
]);
function findStatementLine(rawText, stmt, baseLine) {
  const candidates = [];
  if (stmt.Sid) candidates.push(`"${stmt.Sid}"`);
  const acts = toStringArray(stmt.Action);
  if (acts[0]) candidates.push(`"${acts[0]}"`);
  if (stmt.NotAction) candidates.push("NotAction");
  if (stmt.NotResource) candidates.push("NotResource");
  for (const needle of candidates) {
    const idx = rawText.indexOf(needle);
    if (idx !== -1) {
      let line = baseLine;
      for (let i = 0; i < idx; i += 1) {
        if (rawText[i] === "\n") line += 1;
      }
      return line;
    }
  }
  return baseLine;
}
function auditIamDocument(doc, file, rawText, baseLine = 1, resourceLabel, options) {
  const findings = [];
  const checkVersion = options?.checkVersion ?? true;
  if (checkVersion && (!doc.Version || doc.Version === "2008-10-17")) {
    findings.push(
      makeFinding(
        "IAM016",
        file,
        baseLine,
        doc.Version ? `Legacy IAM policy Version "${doc.Version}" detected instead of "2012-10-17".` : 'IAM policy omits Version field (defaults to legacy "2008-10-17" semantics).',
        doc.Version ? `"Version": "${doc.Version}"` : "Missing Version field",
        resourceLabel
      )
    );
  }
  const rawStatements = doc.Statement ? Array.isArray(doc.Statement) ? doc.Statement : [doc.Statement] : [];
  const hasDenyInsecureTransport = rawStatements.some((st) => {
    if (String(st.Effect ?? "").toLowerCase() !== "deny") return false;
    const vals = conditionKeysLower(st.Condition).get("aws:securetransport");
    return Boolean(vals && vals.some((v) => v === false || String(v).toLowerCase() === "false"));
  });
  const allAllowedActionsLower = /* @__PURE__ */ new Set();
  for (const st of rawStatements) {
    if (String(st.Effect ?? "").toLowerCase() !== "allow") continue;
    for (const a of toStringArray(st.Action)) {
      allAllowedActionsLower.add(a.toLowerCase());
    }
  }
  for (const stmt of rawStatements) {
    const effect = String(stmt.Effect ?? "").toLowerCase();
    if (effect !== "allow") continue;
    const line = findStatementLine(rawText, stmt, baseLine);
    const actions = toStringArray(stmt.Action);
    const actionsLower = actions.map((a) => a.toLowerCase());
    const resources = toStringArray(stmt.Resource);
    const cond = stmt.Condition;
    const condKeys = conditionKeysLower(cond);
    const hasAnyCondition = condKeys.size > 0;
    const wildcardRes = isWildcardResource(resources);
    const principals = getPrincipalStrings(stmt.Principal);
    if (actionsLower.some((a) => a === "*" || a === "*:*") && wildcardRes) {
      findings.push(
        makeFinding(
          "IAM001",
          file,
          line,
          'Allow statement grants full administrative wildcard Action "*" on Resource "*".',
          'Action: "*", Resource: "*"',
          resourceLabel
        )
      );
    }
    const serviceWildcards = actionsLower.filter((a) => DANGEROUS_SERVICE_WILDCARDS.has(a));
    if (serviceWildcards.length > 0 && wildcardRes) {
      findings.push(
        makeFinding(
          "IAM002",
          file,
          line,
          `Dangerous service wildcard (${serviceWildcards.join(", ")}) granted on Resource "*".`,
          `Action: [${serviceWildcards.join(", ")}], Resource: "*"`,
          resourceLabel
        )
      );
    }
    const hasPassRole = actionsLower.includes("iam:passrole");
    if (hasPassRole) {
      const hasPassedToService = hasConditionKey(cond, "iam:passedtoservice");
      const hasComputeCompanion = Array.from(COMPUTE_PASSROLE_COMPANIONS).some(
        (c) => allAllowedActionsLower.has(c)
      );
      if (wildcardRes || hasComputeCompanion && !hasPassedToService) {
        findings.push(
          makeFinding(
            "IAM003",
            file,
            line,
            wildcardRes ? 'iam:PassRole granted on Resource "*" enables lateral privilege escalation.' : "iam:PassRole combined with compute execution without iam:PassedToService condition.",
            `iam:PassRole (Resource: ${resources.join(", ") || "none"})`,
            resourceLabel
          )
        );
      }
    }
    const directEsc = actionsLower.filter((a) => DIRECT_ESCALATION_ACTIONS.has(a));
    if (directEsc.length > 0 && (wildcardRes || resources.some((r) => r.endsWith(":*") || r.endsWith("/*")))) {
      findings.push(
        makeFinding(
          "IAM004",
          file,
          line,
          `Direct privilege-escalation action(s) (${directEsc.join(", ")}) permitted on broad resource.`,
          `Action: [${directEsc.join(", ")}], Resource: [${resources.join(", ")}]`,
          resourceLabel
        )
      );
    }
    if (hasPublicPrincipal(stmt.Principal)) {
      const hasOrgOrSourceGuard = hasConditionKey(cond, "aws:principalorgid") || hasConditionKey(cond, "aws:sourcearn") || hasConditionKey(cond, "aws:sourceaccount") || hasConditionKey(cond, "aws:sourcevpc") || hasConditionKey(cond, "aws:sourcevpce");
      if (!hasOrgOrSourceGuard) {
        findings.push(
          makeFinding(
            "IAM005",
            file,
            line,
            'Policy grants public Principal "*" without aws:PrincipalOrgID or aws:SourceArn guard.',
            'Principal: "*" (unrestricted)',
            resourceLabel
          )
        );
      }
    }
    const isGithubOidc = principals.some(
      (p) => p.toLowerCase().includes("token.actions.githubusercontent.com")
    );
    if (isGithubOidc) {
      const subVals = condKeys.get("token.actions.githubusercontent.com:sub");
      const subStrings = (subVals ?? []).map((v) => String(v).trim());
      const missingOrWildcardSub = subStrings.length === 0 || subStrings.some(
        (s) => s === "*" || s === "repo:*" || s === "repo:*/*" || s === "repo:*/*:*"
      );
      if (missingOrWildcardSub) {
        findings.push(
          makeFinding(
            "IAM006",
            file,
            line,
            "GitHub Actions OIDC trust policy omits or wildcards token.actions.githubusercontent.com:sub.",
            subStrings.length === 0 ? "Missing token.actions.githubusercontent.com:sub condition" : `Wildcard sub: ${subStrings.join(", ")}`,
            resourceLabel
          )
        );
      }
    }
    const hasAssumeRole = actionsLower.includes("sts:assumerole");
    if (hasAssumeRole) {
      const hasExternalId = hasConditionKey(cond, "sts:externalid");
      const hasMfa = hasMfaPresent(cond);
      const hasOrgGuard = hasConditionKey(cond, "aws:principalorgid");
      const hasExternalAccountPrincipal = principals.some(
        (p) => /^arn:aws:iam::\d{12}:(root|role\/|user\/)/i.test(p) || /^\d{12}$/.test(p)
      );
      if (wildcardRes && !hasAnyCondition) {
        findings.push(
          makeFinding(
            "IAM007",
            file,
            line,
            'sts:AssumeRole permitted on Resource "*" without Condition, MFA, or ExternalId.',
            'Action: "sts:AssumeRole", Resource: "*"',
            resourceLabel
          )
        );
      } else if (hasExternalAccountPrincipal && !hasExternalId && !hasMfa && !hasOrgGuard) {
        findings.push(
          makeFinding(
            "IAM007",
            file,
            line,
            "Cross-account sts:AssumeRole trust policy lacks sts:ExternalId, MFA, or aws:PrincipalOrgID.",
            `Principal: ${principals.join(", ")} without sts:ExternalId`,
            resourceLabel
          )
        );
      }
    }
    if (stmt.NotAction !== void 0 || stmt.NotResource !== void 0) {
      findings.push(
        makeFinding(
          "IAM008",
          file,
          line,
          `Effect: Allow combined with ${stmt.NotAction !== void 0 ? "NotAction" : "NotResource"} silently grants broad permissions.`,
          stmt.NotAction !== void 0 ? "Effect: Allow + NotAction" : "Effect: Allow + NotResource",
          resourceLabel
        )
      );
    }
    const secretActs = actionsLower.filter(
      (a) => SECRETS_DECRYPT_ACTIONS.has(a) || a === "ssm:getparameter*"
    );
    if (secretActs.length > 0 && wildcardRes && !hasAnyCondition) {
      findings.push(
        makeFinding(
          "IAM012",
          file,
          line,
          `Unscoped secret/KMS decryption (${secretActs.join(", ")}) allowed on Resource "*" without Condition.`,
          `Action: [${secretActs.join(", ")}], Resource: "*"`,
          resourceLabel
        )
      );
    }
    const destructiveActs = actionsLower.filter(
      (a) => DESTRUCTIVE_ACTION_PATTERNS.some((re) => re.test(a))
    );
    if (destructiveActs.length > 0 && wildcardRes && !hasAnyCondition) {
      findings.push(
        makeFinding(
          "IAM013",
          file,
          line,
          `Unrestricted destructive action(s) (${destructiveActs.join(", ")}) permitted on Resource "*" without MFA/Condition.`,
          `Action: [${destructiveActs.join(", ")}], Resource: "*"`,
          resourceLabel
        )
      );
    }
    const hasS3DataAction = actionsLower.some(
      (a) => a === "s3:*" || a === "s3:getobject" || a === "s3:putobject" || a === "s3:getobject*" || a === "s3:putobject*"
    );
    if (hasS3DataAction && !hasSecureTransportBoolTrue(cond) && !hasDenyInsecureTransport) {
      findings.push(
        makeFinding(
          "IAM014",
          file,
          line,
          'S3 data access statement lacks aws:SecureTransport = "true" condition (or Deny insecure transport guard).',
          `S3 actions [${actions.filter((a) => a.toLowerCase().startsWith("s3:")).join(", ")}] without aws:SecureTransport`,
          resourceLabel
        )
      );
    }
    const isHumanPrincipal = principals.some((p) => /:user\//i.test(p));
    const hasBillingOrOrgAdmin = actionsLower.some(
      (a) => a === "organizations:*" || a === "aws-portal:*" || a === "billing:*" || a === "iam:createuser" || a === "iam:deleteuser"
    );
    if (isHumanPrincipal && hasAssumeRole && !hasMfaPresent(cond) || hasBillingOrOrgAdmin && !hasMfaPresent(cond)) {
      findings.push(
        makeFinding(
          "IAM015",
          file,
          line,
          "Privileged human/admin statement does not enforce aws:MultiFactorAuthPresent = true.",
          isHumanPrincipal ? `Human principal ${principals.join(", ")} without MFA` : `Admin actions without aws:MultiFactorAuthPresent`,
          resourceLabel
        )
      );
    }
    const bulkReads = actionsLower.filter((a) => BULK_DATA_READ_ACTIONS.has(a));
    if (bulkReads.length > 0 && wildcardRes) {
      findings.push(
        makeFinding(
          "IAM016",
          file,
          line,
          `Bulk data access action(s) (${bulkReads.join(", ")}) permitted on Resource "*".`,
          `Action: [${bulkReads.join(", ")}], Resource: "*"`,
          resourceLabel
        )
      );
    }
  }
  return findings;
}
function auditIamJsonFile(file, content) {
  let parsed;
  try {
    parsed = JSON.parse(content);
  } catch {
    return [];
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return [];
  const doc = parsed;
  if (!doc.Statement) return [];
  return auditIamDocument(doc, file, content, 1, file, { checkVersion: true });
}
function parseIamPolicyDocumentDataBlock(block) {
  const statements = [];
  const stmtBlocks = extractNestedBlocks(block.body, "statement", block.startLine);
  for (const sb of stmtBlocks) {
    const effect = getHclAttr(sb.body, "effect") ?? "Allow";
    const sid = getHclAttr(sb.body, "sid") ?? void 0;
    const actions = getHclStringList(sb.body, "actions");
    const notActions = getHclStringList(sb.body, "not_actions");
    const resources = getHclStringList(sb.body, "resources");
    const notResources = getHclStringList(sb.body, "not_resources");
    const principalBlocks = extractNestedBlocks(sb.body, "principals", sb.line);
    let principal;
    for (const pb of principalBlocks) {
      const pType = getHclAttr(pb.body, "type") ?? "AWS";
      const ids = getHclStringList(pb.body, "identifiers");
      if (ids.length > 0) {
        principal = principal ?? {};
        principal[pType] = [...principal[pType] ?? [], ...ids];
      }
    }
    const condBlocks = extractNestedBlocks(sb.body, "condition", sb.line);
    let condition;
    for (const cb of condBlocks) {
      const test = getHclAttr(cb.body, "test") ?? "StringEquals";
      const variable = getHclAttr(cb.body, "variable");
      const values = getHclStringList(cb.body, "values");
      if (variable) {
        condition = condition ?? {};
        condition[test] = condition[test] ?? {};
        condition[test][variable] = values.length === 1 ? values[0] : values;
      }
    }
    const st = {
      Sid: sid,
      Effect: effect,
      ...actions.length > 0 ? { Action: actions } : {},
      ...notActions.length > 0 ? { NotAction: notActions } : {},
      ...resources.length > 0 ? { Resource: resources } : {},
      ...notResources.length > 0 ? { NotResource: notResources } : {},
      ...principal ? { Principal: principal } : {},
      ...condition ? { Condition: condition } : {}
    };
    statements.push(st);
  }
  return {
    Version: "2012-10-17",
    Statement: statements
  };
}
function auditTerraformIamBlocks(file, blocks) {
  const findings = [];
  for (const block of blocks) {
    const resLabel = `${block.type}.${block.name}`;
    if (block.kind === "resource" && (block.type === "aws_iam_policy" || block.type === "aws_iam_role_policy" || block.type === "aws_iam_user_policy" || block.type === "aws_iam_group_policy" || block.type === "aws_iam_role" || block.type === "aws_s3_bucket_policy")) {
      const embedded = extractEmbeddedJsonPolicies(block.body, block.startLine);
      for (const emb of embedded) {
        try {
          const doc = JSON.parse(emb.jsonText);
          if (doc && typeof doc === "object" && doc.Statement) {
            findings.push(
              ...auditIamDocument(doc, file, emb.jsonText, emb.line, resLabel, {
                checkVersion: true
              })
            );
          }
        } catch {
        }
      }
    }
    if (block.kind === "data" && block.type === "aws_iam_policy_document") {
      const doc = parseIamPolicyDocumentDataBlock(block);
      findings.push(
        ...auditIamDocument(doc, file, block.body, block.startLine, `data.${resLabel}`, {
          checkVersion: false
        })
      );
    }
    if (block.kind !== "resource") continue;
    if (block.type === "aws_iam_role_policy_attachment" || block.type === "aws_iam_user_policy_attachment" || block.type === "aws_iam_group_policy_attachment") {
      const policyArn = getHclAttr(block.body, "policy_arn") ?? "";
      const adminMatch = policyArn.match(/(AdministratorAccess|PowerUserAccess|IAMFullAccess)/i);
      if (adminMatch) {
        findings.push(
          makeFinding(
            "IAM009",
            file,
            findLineInBody(block.body, /policy_arn/, block.startLine),
            `Direct attachment of overly broad AWS managed policy ${adminMatch[1]}.`,
            `policy_arn = "${policyArn}"`,
            resLabel
          )
        );
      }
    }
    if (block.type === "aws_iam_user_policy" || block.type === "aws_iam_user_policy_attachment") {
      findings.push(
        makeFinding(
          "IAM010",
          file,
          block.startLine,
          `IAM policy attached directly to user via ${block.type} instead of a role or group.`,
          `resource "${block.type}" "${block.name}"`,
          resLabel
        )
      );
    }
    if (block.type === "aws_iam_access_key") {
      findings.push(
        makeFinding(
          "IAM011",
          file,
          block.startLine,
          "Static long-lived aws_iam_access_key provisioned in Terraform instead of OIDC or IAM roles.",
          `resource "aws_iam_access_key" "${block.name}"`,
          resLabel
        )
      );
    }
    if (block.type === "aws_iam_role") {
      const boundary = getHclAttr(block.body, "permissions_boundary");
      const maxDuration = getHclNumber(block.body, "max_session_duration");
      if (maxDuration !== null && maxDuration > 3600) {
        findings.push(
          makeFinding(
            "IAM017",
            file,
            findLineInBody(block.body, /max_session_duration/, block.startLine),
            `IAM role sets excessive max_session_duration = ${maxDuration}s (> 3600s).`,
            `max_session_duration = ${maxDuration}`,
            resLabel
          )
        );
      }
      if (!boundary) {
        findings.push(
          makeFinding(
            "IAM017",
            file,
            block.startLine,
            "IAM role does not define a permissions_boundary to cap maximum effective privileges.",
            `resource "aws_iam_role" "${block.name}" (no permissions_boundary)`,
            resLabel
          )
        );
      }
    }
    if (block.type === "aws_iam_account_password_policy") {
      const minLen = getHclNumber(block.body, "minimum_password_length");
      const reqLower = getHclBool(block.body, "require_lowercase_characters");
      const reqUpper = getHclBool(block.body, "require_uppercase_characters");
      const reqNum = getHclBool(block.body, "require_numbers");
      const reqSym = getHclBool(block.body, "require_symbols");
      const weakReasons = [];
      if (minLen === null || minLen < 14) weakReasons.push(`minimum_password_length=${minLen ?? "unset"} (< 14)`);
      if (reqLower === false) weakReasons.push("require_lowercase_characters=false");
      if (reqUpper === false) weakReasons.push("require_uppercase_characters=false");
      if (reqNum === false) weakReasons.push("require_numbers=false");
      if (reqSym === false) weakReasons.push("require_symbols=false");
      if (weakReasons.length > 0) {
        findings.push(
          makeFinding(
            "IAM018",
            file,
            block.startLine,
            `Weak AWS account password policy: ${weakReasons.join(", ")}.`,
            weakReasons.join("; "),
            resLabel
          )
        );
      }
    }
  }
  return findings;
}

// src/rules/tfRules.ts
function makeFinding2(ruleId, file, line, message, evidence, resource) {
  const meta = RULES_BY_ID[ruleId];
  return {
    ruleId: meta.id,
    title: meta.title,
    category: meta.category,
    severity: meta.severity,
    file,
    line,
    resource,
    message,
    evidence,
    remediation: meta.remediation,
    compliance: meta.compliance
  };
}
var ADMIN_PORTS = [22, 3389];
var DB_PORTS = [5432, 3306, 6379, 27017, 9200, 1433];
function isPublicCidr(cidrs) {
  return cidrs.some((c) => {
    const t = c.trim();
    return t === "0.0.0.0/0" || t === "::/0";
  });
}
function portRangeContains(fromPort, toPort, targetPort) {
  if (fromPort === null || toPort === null) return false;
  return fromPort <= targetPort && targetPort <= toPort;
}
function referencesResource(attrVal, resType, resName) {
  if (!attrVal) return false;
  return attrVal.includes(`${resType}.${resName}.`) || attrVal.includes(`${resType}.${resName}`);
}
var WEAK_ALB_SSL_POLICIES = /* @__PURE__ */ new Set([
  "ELBSecurityPolicy-2016-08",
  "ELBSecurityPolicy-TLS-1-0-2015-04",
  "ELBSecurityPolicy-TLS-1-1-2017-01",
  "ELBSecurityPolicy-FS-2018-06",
  "ELBSecurityPolicy-FS-1-1-2019-08"
]);
var WEAK_CLOUDFRONT_TLS = /* @__PURE__ */ new Set([
  "SSLv3",
  "TLSv1",
  "TLSv1_2016",
  "TLSv1.1_2016"
]);
function checkSecurityGroupIngress(file, resLabel, body, line, findings) {
  const cidrs = [
    ...getHclStringList(body, "cidr_blocks"),
    ...getHclStringList(body, "ipv6_cidr_blocks")
  ];
  const singleCidr4 = getHclAttr(body, "cidr_ipv4");
  const singleCidr6 = getHclAttr(body, "cidr_ipv6");
  if (singleCidr4) cidrs.push(singleCidr4);
  if (singleCidr6) cidrs.push(singleCidr6);
  if (!isPublicCidr(cidrs)) return;
  const fromPort = getHclNumber(body, "from_port");
  const toPort = getHclNumber(body, "to_port");
  const protocol = (getHclAttr(body, "protocol") ?? getHclAttr(body, "ip_protocol") ?? "").toLowerCase();
  const isAllPorts = protocol === "-1" || protocol === "all" || fromPort === 0 && toPort === 0 || fromPort === 0 && toPort === 65535;
  if (isAllPorts) {
    findings.push(
      makeFinding2(
        "TF004",
        file,
        line,
        `Security Group allows all ports/protocols (protocol=${protocol || "any"}, ports=${fromPort ?? "*"}..${toPort ?? "*"}) from ${cidrs.join(", ")}.`,
        `cidr=${cidrs.join(", ")}, protocol=${protocol || "-1"}`,
        resLabel
      )
    );
    return;
  }
  const hitAdmin = ADMIN_PORTS.filter((p) => portRangeContains(fromPort, toPort, p));
  if (hitAdmin.length > 0) {
    findings.push(
      makeFinding2(
        "TF002",
        file,
        line,
        `Security Group exposes admin port(s) ${hitAdmin.join(", ")} (SSH/RDP) to ${cidrs.join(", ")}.`,
        `ports ${fromPort}..${toPort} open to ${cidrs.join(", ")}`,
        resLabel
      )
    );
  }
  const hitDb = DB_PORTS.filter((p) => portRangeContains(fromPort, toPort, p));
  if (hitDb.length > 0) {
    findings.push(
      makeFinding2(
        "TF003",
        file,
        line,
        `Security Group exposes database/cache port(s) ${hitDb.join(", ")} to ${cidrs.join(", ")}.`,
        `ports ${fromPort}..${toPort} open to ${cidrs.join(", ")}`,
        resLabel
      )
    );
  }
}
function auditTerraformFiles(files) {
  const findings = [];
  const allResources = [];
  for (const ctx of files) {
    for (const block of ctx.blocks) {
      if (block.kind === "resource") {
        allResources.push({ file: ctx.file, block });
      }
    }
  }
  const s3PublicAccessBlocks = allResources.filter(
    (r) => r.block.type === "aws_s3_bucket_public_access_block"
  );
  const s3SseConfigs = allResources.filter(
    (r) => r.block.type === "aws_s3_bucket_server_side_encryption_configuration"
  );
  const s3VersioningConfigs = allResources.filter(
    (r) => r.block.type === "aws_s3_bucket_versioning"
  );
  const vpcFlowLogs = allResources.filter((r) => r.block.type === "aws_flow_log");
  for (const ctx of files) {
    const lines = ctx.raw.split(/\r?\n/);
    for (let idx = 0; idx < lines.length; idx += 1) {
      const lineText = lines[idx];
      const trimmed = lineText.trim();
      if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("//")) continue;
      if (/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/.test(lineText)) {
        findings.push(
          makeFinding2(
            "TF001",
            ctx.file,
            idx + 1,
            "Hardcoded AWS Access Key ID (AKIA/ASIA...) detected in Terraform file.",
            trimmed.replace(/(AKIA|ASIA)[0-9A-Z]{16}/g, "$1****************").slice(0, 100)
          )
        );
      } else if (/\b(aws_secret_access_key|secret_key|password|master_password)\s*=\s*"([^"${}][^"]{5,})"/.test(
        lineText
      ) && !/\$\{|var\.|local\.|data\.|random_password\./.test(lineText)) {
        const keyName = lineText.match(/\b(aws_secret_access_key|secret_key|password|master_password)\b/)?.[1] ?? "secret";
        findings.push(
          makeFinding2(
            "TF001",
            ctx.file,
            idx + 1,
            `Hardcoded literal value assigned to sensitive Terraform attribute "${keyName}".`,
            `${keyName} = "<redacted-literal>"`
          )
        );
      }
    }
  }
  for (const { file, block } of allResources) {
    const resLabel = `${block.type}.${block.name}`;
    if (block.type === "aws_security_group") {
      const ingresses = extractNestedBlocks(block.body, "ingress", block.startLine);
      for (const ing of ingresses) {
        checkSecurityGroupIngress(file, resLabel, ing.body, ing.line, findings);
      }
    }
    if (block.type === "aws_security_group_rule" || block.type === "aws_vpc_security_group_ingress_rule") {
      const ruleType = (getHclAttr(block.body, "type") ?? "ingress").toLowerCase();
      if (block.type === "aws_vpc_security_group_ingress_rule" || ruleType === "ingress") {
        checkSecurityGroupIngress(file, resLabel, block.body, block.startLine, findings);
      }
    }
    if (block.type === "aws_db_instance" || block.type === "aws_rds_cluster") {
      const pub = getHclBool(block.body, "publicly_accessible");
      if (pub === true) {
        findings.push(
          makeFinding2(
            "TF005",
            file,
            findLineInBody(block.body, /publicly_accessible/, block.startLine),
            `RDS resource ${resLabel} sets publicly_accessible = true.`,
            "publicly_accessible = true",
            resLabel
          )
        );
      }
      const encrypted = getHclBool(block.body, "storage_encrypted");
      if (encrypted !== true) {
        findings.push(
          makeFinding2(
            "TF007",
            file,
            findLineInBody(block.body, /storage_encrypted/, block.startLine),
            `RDS resource ${resLabel} does not enable storage_encrypted = true.`,
            encrypted === false ? "storage_encrypted = false" : "storage_encrypted omitted",
            resLabel
          )
        );
      }
      const delProt = getHclBool(block.body, "deletion_protection");
      const backupDays = getHclNumber(block.body, "backup_retention_period");
      if (delProt !== true || backupDays !== null && backupDays < 7) {
        const reasons = [];
        if (delProt !== true) reasons.push(delProt === false ? "deletion_protection = false" : "deletion_protection omitted");
        if (backupDays !== null && backupDays < 7) reasons.push(`backup_retention_period = ${backupDays} (< 7)`);
        findings.push(
          makeFinding2(
            "TF014",
            file,
            findLineInBody(block.body, /deletion_protection|backup_retention_period/, block.startLine),
            `RDS resource ${resLabel} lacks production durability guard: ${reasons.join(", ")}.`,
            reasons.join("; "),
            resLabel
          )
        );
      }
    }
    if (block.type === "aws_s3_bucket_acl") {
      const acl = (getHclAttr(block.body, "acl") ?? "").toLowerCase();
      if (acl === "public-read" || acl === "public-read-write" || acl === "authenticated-read") {
        findings.push(
          makeFinding2(
            "TF006",
            file,
            findLineInBody(block.body, /\bacl\b/, block.startLine),
            `S3 bucket ACL grants public access (acl = "${acl}").`,
            `acl = "${acl}"`,
            resLabel
          )
        );
      }
    }
    if (block.type === "aws_s3_bucket") {
      const legacyAcl = (getHclAttr(block.body, "acl") ?? "").toLowerCase();
      if (legacyAcl === "public-read" || legacyAcl === "public-read-write" || legacyAcl === "authenticated-read") {
        findings.push(
          makeFinding2(
            "TF006",
            file,
            findLineInBody(block.body, /\bacl\b/, block.startLine),
            `S3 bucket ${resLabel} sets public acl = "${legacyAcl}".`,
            `acl = "${legacyAcl}"`,
            resLabel
          )
        );
      }
      const matchedPab = s3PublicAccessBlocks.find(
        (p) => referencesResource(getHclAttr(p.block.body, "bucket"), "aws_s3_bucket", block.name)
      );
      if (!matchedPab) {
        findings.push(
          makeFinding2(
            "TF006",
            file,
            block.startLine,
            `S3 bucket ${resLabel} has no associated aws_s3_bucket_public_access_block resource.`,
            `Missing aws_s3_bucket_public_access_block for ${resLabel}`,
            resLabel
          )
        );
      } else {
        const bpa = getHclBool(matchedPab.block.body, "block_public_acls");
        const bpp = getHclBool(matchedPab.block.body, "block_public_policy");
        const ipa = getHclBool(matchedPab.block.body, "ignore_public_acls");
        const rpb = getHclBool(matchedPab.block.body, "restrict_public_buckets");
        if (bpa !== true || bpp !== true || ipa !== true || rpb !== true) {
          findings.push(
            makeFinding2(
              "TF006",
              matchedPab.file,
              matchedPab.block.startLine,
              `S3 Public Access Block for ${resLabel} does not enable all 4 public-blocking flags.`,
              "Incomplete aws_s3_bucket_public_access_block",
              `${matchedPab.block.type}.${matchedPab.block.name}`
            )
          );
        }
      }
      const hasInlineSse = /server_side_encryption_configuration\s*\{/.test(block.body);
      const hasLinkedSse = s3SseConfigs.some(
        (c) => referencesResource(getHclAttr(c.block.body, "bucket"), "aws_s3_bucket", block.name)
      );
      if (!hasInlineSse && !hasLinkedSse) {
        findings.push(
          makeFinding2(
            "TF008",
            file,
            block.startLine,
            `S3 bucket ${resLabel} lacks server-side encryption (aws_s3_bucket_server_side_encryption_configuration).`,
            `Missing SSE-KMS/AES256 configuration for ${resLabel}`,
            resLabel
          )
        );
      }
      const hasInlineVersioning = /versioning\s*\{[\s\S]*?enabled\s*=\s*true/.test(block.body);
      const hasLinkedVersioning = s3VersioningConfigs.some((v) => {
        if (!referencesResource(getHclAttr(v.block.body, "bucket"), "aws_s3_bucket", block.name)) {
          return false;
        }
        return /status\s*=\s*"Enabled"/i.test(v.block.body);
      });
      if (!hasInlineVersioning && !hasLinkedVersioning) {
        findings.push(
          makeFinding2(
            "TF017",
            file,
            block.startLine,
            `S3 bucket ${resLabel} does not enable versioning (aws_s3_bucket_versioning status = "Enabled").`,
            `Missing S3 versioning for ${resLabel}`,
            resLabel
          )
        );
      }
    }
    if (block.type === "aws_instance" || block.type === "aws_launch_template") {
      const metaBlocks = extractNestedBlocks(block.body, "metadata_options", block.startLine);
      const enforcesImdsV2 = metaBlocks.some(
        (mb) => (getHclAttr(mb.body, "http_tokens") ?? "").toLowerCase() === "required"
      );
      if (!enforcesImdsV2) {
        findings.push(
          makeFinding2(
            "TF009",
            file,
            metaBlocks[0]?.line ?? block.startLine,
            `${resLabel} allows IMDSv1 (metadata_options.http_tokens is not set to "required").`,
            metaBlocks.length === 0 ? "metadata_options omitted" : 'http_tokens != "required"',
            resLabel
          )
        );
      }
      if (block.type === "aws_instance") {
        const rootBlocks = extractNestedBlocks(block.body, "root_block_device", block.startLine);
        if (rootBlocks.length === 0) {
          findings.push(
            makeFinding2(
              "TF010",
              file,
              block.startLine,
              `EC2 instance ${resLabel} omits root_block_device { encrypted = true }.`,
              "root_block_device encryption unset",
              resLabel
            )
          );
        } else {
          for (const rb of rootBlocks) {
            if (getHclBool(rb.body, "encrypted") !== true) {
              findings.push(
                makeFinding2(
                  "TF010",
                  file,
                  rb.line,
                  `EC2 root_block_device on ${resLabel} does not enable encrypted = true.`,
                  "root_block_device encrypted != true",
                  resLabel
                )
              );
            }
          }
        }
      }
    }
    if (block.type === "aws_ebs_volume") {
      if (getHclBool(block.body, "encrypted") !== true) {
        findings.push(
          makeFinding2(
            "TF010",
            file,
            findLineInBody(block.body, /encrypted/, block.startLine),
            `EBS volume ${resLabel} does not set encrypted = true.`,
            "encrypted != true",
            resLabel
          )
        );
      }
    }
    if (block.type === "aws_kms_key") {
      if (getHclBool(block.body, "enable_key_rotation") !== true) {
        findings.push(
          makeFinding2(
            "TF011",
            file,
            findLineInBody(block.body, /enable_key_rotation/, block.startLine),
            `KMS key ${resLabel} does not enable automatic annual rotation (enable_key_rotation = true).`,
            "enable_key_rotation != true",
            resLabel
          )
        );
      }
    }
    if (block.type === "aws_cloudtrail") {
      const enabled = getHclBool(block.body, "enable_logging");
      const multiRegion = getHclBool(block.body, "is_multi_region_trail");
      const logVal = getHclBool(block.body, "enable_log_file_validation");
      const issues = [];
      if (enabled === false) issues.push("enable_logging = false");
      if (multiRegion !== true) issues.push("is_multi_region_trail != true");
      if (logVal !== true) issues.push("enable_log_file_validation != true");
      if (issues.length > 0) {
        findings.push(
          makeFinding2(
            "TF012",
            file,
            block.startLine,
            `CloudTrail ${resLabel} misconfigured: ${issues.join(", ")}.`,
            issues.join("; "),
            resLabel
          )
        );
      }
    }
    if (block.type === "aws_lb_listener" || block.type === "aws_alb_listener") {
      const proto = (getHclAttr(block.body, "protocol") ?? "").toUpperCase();
      const sslPolicy = getHclAttr(block.body, "ssl_policy") ?? "";
      const isRedirectToHttps = /type\s*=\s*"redirect"[\s\S]*?protocol\s*=\s*"HTTPS"/i.test(block.body);
      if (proto === "HTTP" && !isRedirectToHttps) {
        findings.push(
          makeFinding2(
            "TF013",
            file,
            findLineInBody(block.body, /protocol/, block.startLine),
            `Load balancer listener ${resLabel} accepts unencrypted HTTP without redirecting to HTTPS.`,
            'protocol = "HTTP" (no HTTPS redirect)',
            resLabel
          )
        );
      } else if ((proto === "HTTPS" || proto === "TLS") && (!sslPolicy || WEAK_ALB_SSL_POLICIES.has(sslPolicy) || /TLS-1-[01]/i.test(sslPolicy))) {
        findings.push(
          makeFinding2(
            "TF013",
            file,
            findLineInBody(block.body, /ssl_policy/, block.startLine),
            `Load balancer listener ${resLabel} uses weak or unset SSL policy "${sslPolicy || "unset"}" (< TLS 1.2).`,
            `ssl_policy = "${sslPolicy || "unset"}"`,
            resLabel
          )
        );
      }
    }
    if (block.type === "aws_cloudfront_distribution") {
      const certs = extractNestedBlocks(block.body, "viewer_certificate", block.startLine);
      for (const vc of certs) {
        const minProto = getHclAttr(vc.body, "minimum_protocol_version") ?? "";
        if (!minProto || WEAK_CLOUDFRONT_TLS.has(minProto)) {
          findings.push(
            makeFinding2(
              "TF013",
              file,
              vc.line,
              `CloudFront distribution ${resLabel} uses weak TLS protocol "${minProto || "default (< TLS 1.2)"}".`,
              `minimum_protocol_version = "${minProto || "unset"}"`,
              resLabel
            )
          );
        }
      }
    }
    if (block.type === "aws_vpc") {
      const hasFlowLog = vpcFlowLogs.some(
        (fl) => referencesResource(getHclAttr(fl.block.body, "vpc_id"), "aws_vpc", block.name)
      );
      if (!hasFlowLog) {
        findings.push(
          makeFinding2(
            "TF015",
            file,
            block.startLine,
            `VPC ${resLabel} has no associated aws_flow_log resource.`,
            `Missing aws_flow_log for ${resLabel}`,
            resLabel
          )
        );
      }
    }
    if (block.type === "aws_cloudwatch_log_group") {
      const kmsKey = getHclAttr(block.body, "kms_key_id");
      const retention = getHclNumber(block.body, "retention_in_days");
      const issues = [];
      if (!kmsKey) issues.push("kms_key_id missing");
      if (retention === null || retention <= 0) issues.push("retention_in_days missing");
      if (issues.length > 0) {
        findings.push(
          makeFinding2(
            "TF016",
            file,
            block.startLine,
            `CloudWatch Log Group ${resLabel} missing governance controls: ${issues.join(", ")}.`,
            issues.join("; "),
            resLabel
          )
        );
      }
    }
    if (block.type === "aws_lambda_function") {
      const envBlocks = extractNestedBlocks(block.body, "environment", block.startLine);
      if (envBlocks.length > 0) {
        const kmsArn = getHclAttr(block.body, "kms_key_arn");
        const hasSecretKeyName = /\b[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY)[A-Z0-9_]*\s*=\s*"[^"]+"/i.test(
          envBlocks[0].body
        );
        if (!kmsArn || hasSecretKeyName) {
          findings.push(
            makeFinding2(
              "TF018",
              file,
              envBlocks[0].line,
              hasSecretKeyName ? `Lambda ${resLabel} embeds plaintext secret-like environment variables.` : `Lambda ${resLabel} defines environment variables without kms_key_arn encryption.`,
              hasSecretKeyName ? "Secret-like literal in environment.variables" : "kms_key_arn omitted",
              resLabel
            )
          );
        }
      }
    }
  }
  return findings;
}

// src/engine/patcher.ts
function generateRemediationPatches(findings) {
  const byFile = /* @__PURE__ */ new Map();
  for (const f of findings) {
    const arr = byFile.get(f.file) ?? [];
    arr.push(f);
    byFile.set(f.file, arr);
  }
  const patches = [];
  for (const [file, fileFindings] of byFile.entries()) {
    const ruleIds = Array.from(new Set(fileFindings.map((f) => f.ruleId)));
    const hunks = [];
    if (ruleIds.includes("IAM001") || ruleIds.includes("IAM002")) {
      hunks.push(
        [
          "@@ IAM Least-Privilege Scoping (IAM001 / IAM002) @@",
          '- "Action": "*",',
          '- "Resource": "*"',
          '+ "Action": ["s3:GetObject", "s3:PutObject"],',
          '+ "Resource": "arn:aws:s3:::your-app-bucket/uploads/*",',
          '+ "Condition": { "Bool": { "aws:SecureTransport": "true" } }'
        ].join("\n")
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
          "+ }"
        ].join("\n")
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
          "+ }"
        ].join("\n")
      );
    }
    if (ruleIds.includes("IAM005") || ruleIds.includes("IAM007")) {
      hunks.push(
        [
          "@@ Lock Down Trust Policy Principal & Confused Deputy Guard (IAM005 / IAM007) @@",
          '- "Principal": { "AWS": "*" }',
          '+ "Principal": { "AWS": "arn:aws:iam::123456789012:role/trusted-caller" },',
          '+ "Condition": { "StringEquals": { "sts:ExternalId": "your-unique-external-id" } }'
        ].join("\n")
      );
    }
    if (ruleIds.includes("TF002") || ruleIds.includes("TF003") || ruleIds.includes("TF004")) {
      hunks.push(
        [
          "@@ Close Public 0.0.0.0/0 Security Group Ingress (TF002 / TF003 / TF004) @@",
          '- cidr_blocks = ["0.0.0.0/0"]',
          "+ security_groups = [aws_security_group.app_tier.id] # Private SG-to-SG only"
        ].join("\n")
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
          "+ backup_retention_period = 14"
        ].join("\n")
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
          "+ }"
        ].join("\n")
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
          "+ }"
        ].join("\n")
      );
    }
    if (ruleIds.includes("TF011") || ruleIds.includes("TF012") || ruleIds.includes("TF013")) {
      hunks.push(
        [
          "@@ KMS Rotation, Multi-Region CloudTrail & TLS 1.2+ (TF011 / TF012 / TF013) @@",
          "+ enable_key_rotation        = true # aws_kms_key",
          "+ is_multi_region_trail      = true # aws_cloudtrail",
          "+ enable_log_file_validation = true # aws_cloudtrail",
          '+ ssl_policy                 = "ELBSecurityPolicy-TLS13-1-2-2021-06" # aws_lb_listener'
        ].join("\n")
      );
    }
    if (hunks.length === 0) {
      hunks.push(
        [
          `@@ Targeted Remediations (${ruleIds.join(", ")}) @@`,
          ...fileFindings.slice(0, 4).map((f) => `+ # [${f.ruleId}] ${f.remediation}`)
        ].join("\n")
      );
    }
    patches.push({
      file,
      ruleIds,
      summary: `Hardening patch covering ${ruleIds.join(", ")}`,
      diff: `--- a/${file}
+++ b/${file}
${hunks.join("\n\n")}
`
    });
  }
  return patches;
}

// src/engine/auditor.ts
var LEASTPROOF_VERSION = "1.1.1";
var SEVERITY_WEIGHT = {
  CRITICAL: 20,
  HIGH: 10,
  MEDIUM: 5,
  LOW: 2
};
var SEVERITY_ORDER = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3
};
function computeGrade(score) {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 65) return "C";
  if (score >= 45) return "D";
  return "F";
}
function isLikelyJson(name, content) {
  const lower = name.toLowerCase();
  if (lower.endsWith(".json") && !lower.endsWith(".tf.json")) return true;
  const trimmed = content.trim();
  return trimmed.startsWith("{") && /"Statement"\s*:/.test(trimmed);
}
function isLikelyTerraform(name, content) {
  const lower = name.toLowerCase();
  if (lower.endsWith(".tf")) return true;
  return /(?:^|\n)[ \t]*(?:resource|data|provider|module)[ \t]+"/.test(content);
}
function auditFiles(files) {
  const findings = [];
  const tfContexts = [];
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
  const seen = /* @__PURE__ */ new Set();
  const deduped = [];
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
  const soc2Set = /* @__PURE__ */ new Set();
  const cisSet = /* @__PURE__ */ new Set();
  const isoSet = /* @__PURE__ */ new Set();
  for (const f of deduped) {
    counts[f.severity] += 1;
    penalty += SEVERITY_WEIGHT[f.severity];
    f.compliance.soc2.forEach((c) => soc2Set.add(c));
    f.compliance.cisAws.forEach((c) => cisSet.add(c));
    f.compliance.iso27001.forEach((c) => isoSet.add(c));
  }
  const score = Math.max(0, 100 - penalty);
  const blastRadius = {
    escalationPaths: deduped.filter(
      (f) => ["IAM003", "IAM004", "IAM006", "IAM007", "IAM008"].includes(f.ruleId)
    ).length,
    wildcardAdminHits: deduped.filter(
      (f) => ["IAM001", "IAM002", "IAM009", "IAM013"].includes(f.ruleId)
    ).length,
    publicExposures: deduped.filter(
      (f) => ["IAM005", "TF002", "TF003", "TF004", "TF005", "TF006"].includes(f.ruleId)
    ).length,
    encryptionOrLoggingGaps: deduped.filter(
      (f) => ["IAM012", "IAM014", "TF007", "TF008", "TF009", "TF010", "TF011", "TF012", "TF013", "TF015", "TF016", "TF017", "TF018"].includes(
        f.ruleId
      )
    ).length
  };
  return {
    tool: "LeastProof",
    version: LEASTPROOF_VERSION,
    generatedAt: (/* @__PURE__ */ new Date()).toISOString(),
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
      iso27001ControlsImpacted: Array.from(isoSet).sort()
    }
  };
}
function auditContent(content, filename = "policy.tf") {
  return auditFiles([{ name: filename, content }]);
}
var EXAMPLES = [
  {
    id: "iam-overpermissive",
    label: "Over-Permissive AWS IAM Policy",
    filename: "ai-generated-iam-policy.json",
    description: "AI-generated IAM policy with Action *, PassRole escalation, unscoped KMS decrypt, destructive deletes & missing SecureTransport.",
    content: JSON.stringify(
      {
        Version: "2012-10-17",
        Statement: [
          {
            Sid: "FullAdminWildcard",
            Effect: "Allow",
            Action: ["*", "s3:*"],
            Resource: "*"
          },
          {
            Sid: "PassRoleAndLambdaEsc",
            Effect: "Allow",
            Action: ["iam:PassRole", "lambda:UpdateFunctionCode", "iam:AttachRolePolicy"],
            Resource: "*"
          },
          {
            Sid: "UnscopedSecretsAndDestroy",
            Effect: "Allow",
            Action: ["kms:Decrypt", "secretsmanager:GetSecretValue", "rds:DeleteDBInstance", "sts:AssumeRole"],
            Resource: "*"
          },
          {
            Sid: "PublicTrustFallback",
            Effect: "Allow",
            Principal: { AWS: "*" },
            Action: "sts:AssumeRole",
            Resource: "arn:aws:iam::123456789012:role/deploy-role"
          }
        ]
      },
      null,
      2
    )
  },
  {
    id: "terraform-vulnerable",
    label: "Vulnerable Terraform AWS Stack",
    filename: "prod-stack.tf",
    description: "Typical Terraform stack with unscoped GitHub OIDC trust, 0.0.0.0/0 SSH + Postgres SG, public unencrypted RDS, open S3 & IMDSv1 EC2.",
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
`
  },
  {
    id: "hardened-baseline",
    label: "Hardened Least-Privilege Config (0 findings)",
    filename: "hardened-soc2-cc61.tf",
    description: "SOC 2 CC6.1 & CIS AWS v5.0 hardened Terraform stack with scoped OIDC sub, permissions_boundary, private encrypted RDS, S3 PAB+SSE+Versioning, IMDSv2 & VPC Flow Logs.",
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
`
  }
];

// src/exporters/sha256.ts
var K = new Uint32Array([
  1116352408,
  1899447441,
  3049323471,
  3921009573,
  961987163,
  1508970993,
  2453635748,
  2870763221,
  3624381080,
  310598401,
  607225278,
  1426881987,
  1925078388,
  2162078206,
  2614888103,
  3248222580,
  3835390401,
  4022224774,
  264347078,
  604807628,
  770255983,
  1249150122,
  1555081692,
  1996064986,
  2554220882,
  2821834349,
  2952996808,
  3210313671,
  3336571891,
  3584528711,
  113926993,
  338241895,
  666307205,
  773529912,
  1294757372,
  1396182291,
  1695183700,
  1986661051,
  2177026350,
  2456956037,
  2730485921,
  2820302411,
  3259730800,
  3345764771,
  3516065817,
  3600352804,
  4094571909,
  275423344,
  430227734,
  506948616,
  659060556,
  883997877,
  958139571,
  1322822218,
  1537002063,
  1747873779,
  1955562222,
  2024104815,
  2227730452,
  2361852424,
  2428436474,
  2756734187,
  3204031479,
  3329325298
]);
function rotr(x, n) {
  return x >>> n | x << 32 - n;
}
function utf8Bytes(str) {
  return new TextEncoder().encode(str);
}
function sha256Hex(input) {
  const bytes = typeof input === "string" ? utf8Bytes(input) : input;
  const bitLen = bytes.length * 8;
  const withOne = bytes.length + 1;
  const padZeroLen = (64 - (withOne + 8) % 64) % 64;
  const totalLen = withOne + padZeroLen + 8;
  const buf = new Uint8Array(totalLen);
  buf.set(bytes, 0);
  buf[bytes.length] = 128;
  const view = new DataView(buf.buffer);
  const highBits = Math.floor(bitLen / 4294967296);
  const lowBits = bitLen >>> 0;
  view.setUint32(totalLen - 8, highBits, false);
  view.setUint32(totalLen - 4, lowBits, false);
  let h0 = 1779033703;
  let h1 = 3144134277;
  let h2 = 1013904242;
  let h3 = 2773480762;
  let h4 = 1359893119;
  let h5 = 2600822924;
  let h6 = 528734635;
  let h7 = 1541459225;
  const w = new Uint32Array(64);
  for (let offset = 0; offset < totalLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ w[i - 15] >>> 3;
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ w[i - 2] >>> 10;
      w[i] = w[i - 16] + s0 + w[i - 7] + s1 >>> 0;
    }
    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;
    for (let i = 0; i < 64; i += 1) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = e & f ^ ~e & g;
      const temp1 = h + S1 + ch + K[i] + w[i] >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = a & b ^ a & c ^ b & c;
      const temp2 = S0 + maj >>> 0;
      h = g;
      g = f;
      f = e;
      e = d + temp1 >>> 0;
      d = c;
      c = b;
      b = a;
      a = temp1 + temp2 >>> 0;
    }
    h0 = h0 + a >>> 0;
    h1 = h1 + b >>> 0;
    h2 = h2 + c >>> 0;
    h3 = h3 + d >>> 0;
    h4 = h4 + e >>> 0;
    h5 = h5 + f >>> 0;
    h6 = h6 + g >>> 0;
    h7 = h7 + h >>> 0;
  }
  return [h0, h1, h2, h3, h4, h5, h6, h7].map((v) => v.toString(16).padStart(8, "0")).join("");
}

// src/exporters/exporters.ts
function sarifLevel(sev) {
  if (sev === "CRITICAL" || sev === "HIGH") return "error";
  if (sev === "MEDIUM") return "warning";
  return "note";
}
function sarifSecuritySeverity(sev) {
  if (sev === "CRITICAL") return "9.5";
  if (sev === "HIGH") return "7.8";
  if (sev === "MEDIUM") return "5.3";
  return "3.1";
}
function toSarif210(report) {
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
                  ...r.compliance.iso27001.map((c) => `ISO27001-${c}`)
                ]
              }
            }))
          }
        },
        results: report.findings.map((f) => ({
          ruleId: f.ruleId,
          level: sarifLevel(f.severity),
          message: {
            text: `${f.message} Remediation: ${f.remediation}`
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: Math.max(1, f.line) }
              }
            }
          ],
          properties: {
            severity: f.severity,
            resource: f.resource ?? "",
            evidence: f.evidence,
            soc2: f.compliance.soc2,
            cisAws: f.compliance.cisAws,
            iso27001: f.compliance.iso27001
          }
        }))
      }
    ]
  };
  return JSON.stringify(sarif, null, 2);
}
function sanitizeCsvCell(value) {
  let str = String(value ?? "").replace(/\r\n/g, " ").replace(/[\r\n]/g, " ");
  if (/^[=+\-@\t]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}
function toSafeCsv(report) {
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
    "Remediation"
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
        f.remediation
      ].map(sanitizeCsvCell).join(",")
    );
  }
  return `${rows.join("\n")}
`;
}
function toAuditorMarkdown(report) {
  const lines = [
    "# LeastProof \u2014 AWS IAM & Terraform Security & SOC 2 CC6.1 Evidence Dossier",
    "",
    `- **Tool**: LeastProof v${report.version} (100% local, zero-telemetry, zero AWS credentials)`,
    `- **Generated (UTC)**: ${report.generatedAt}`,
    `- **Files Scanned**: ${report.filesScanned} | **Rules Evaluated**: ${report.rulesEvaluated} (IAM001\u2013IAM018 + TF001\u2013TF018)`,
    `- **Security Posture Score**: **${report.score}/100 (Grade ${report.grade})**`,
    `- **Findings**: ${report.counts.CRITICAL} Critical \xB7 ${report.counts.HIGH} High \xB7 ${report.counts.MEDIUM} Medium \xB7 ${report.counts.LOW} Low (${report.counts.total} total)`,
    "",
    "## Compliance Control Impact Summary",
    "",
    `| Framework | Controls / Checks Impacted | Status |`,
    `|---|---|---|`,
    `| **SOC 2 Trust Services Criteria** | ${report.complianceSummary.soc2ControlsImpacted.join(", ") || "None (CC6.1 / CC6.3 clean)"} | ${report.counts.total === 0 ? "PASS" : "ACTION REQUIRED"} |`,
    `| **CIS AWS Foundations Benchmark v5.0** | ${report.complianceSummary.cisAwsChecksImpacted.join(", ") || "None (all checked rules pass)"} | ${report.counts.total === 0 ? "PASS" : "ACTION REQUIRED"} |`,
    `| **ISO/IEC 27001:2022 (A.5.15\u2013A.8.24)** | ${report.complianceSummary.iso27001ControlsImpacted.join(", ") || "None (A.5.15\u2013A.8.24 clean)"} | ${report.counts.total === 0 ? "PASS" : "ACTION REQUIRED"} |`,
    "",
    "## Blast-Radius Breakdown",
    "",
    `- **Privilege-Escalation Paths**: ${report.blastRadius.escalationPaths}`,
    `- **Wildcard Admin / Destructive Grants**: ${report.blastRadius.wildcardAdminHits}`,
    `- **Public Internet / Trust Exposures**: ${report.blastRadius.publicExposures}`,
    `- **Encryption / IMDSv2 / Audit Logging Gaps**: ${report.blastRadius.encryptionOrLoggingGaps}`,
    "",
    "## Detailed Findings",
    ""
  ];
  if (report.findings.length === 0) {
    lines.push("No findings detected across the 36 deterministic IAM & Terraform rules.");
  } else {
    lines.push("| Rule | Severity | Location | Mapping (SOC 2 / CIS / ISO) | Finding & Remediation |");
    lines.push("|---|---|---|---|---|");
    for (const f of report.findings) {
      const loc = `\`${f.file}:${f.line}\`${f.resource ? ` (${f.resource})` : ""}`;
      const map = `${f.compliance.soc2.join("/")} \xB7 ${f.compliance.cisAws.join("/")} \xB7 ${f.compliance.iso27001.join("/")}`;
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
  return `${lines.join("\n")}
`;
}
function toPrComment(report) {
  const status = report.counts.CRITICAL > 0 || report.counts.HIGH > 0 ? "FAIL" : "PASS";
  const lines = [
    `## LeastProof AWS IAM & Terraform Gate: ${status} (${report.score}/100 \xB7 Grade ${report.grade})`,
    "",
    `Scanned **${report.filesScanned}** file(s) against **${report.rulesEvaluated}** local rules: **${report.counts.CRITICAL}** Critical \xB7 **${report.counts.HIGH}** High \xB7 **${report.counts.MEDIUM}** Medium \xB7 **${report.counts.LOW}** Low.`,
    ""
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
  return `${lines.join("\n")}
`;
}
function createSha256Manifest(artifacts) {
  const entries = [];
  const names = Object.keys(artifacts).sort();
  for (const filename of names) {
    const content = artifacts[filename];
    const bytes = new TextEncoder().encode(content).length;
    entries.push({
      filename,
      sha256: sha256Hex(content),
      bytes
    });
  }
  const text = `${entries.map((e) => `${e.sha256}  ${e.filename}`).join("\n")}
`;
  return { text, entries };
}
function toSignedAuditJson(report) {
  const payload = JSON.stringify(report, null, 2);
  const digest = sha256Hex(payload);
  return JSON.stringify(
    {
      integrity: {
        algorithm: "SHA-256",
        reportSha256: digest,
        zeroUploadVerified: true
      },
      report
    },
    null,
    2
  );
}

// src/licensing/polarLicense.ts
var POLAR_ORGANIZATION_ID = "72a6eaf3-66b1-4f2a-aa01-a299d40b95db";
var POLAR_API_BASE = "https://api.polar.sh/v1/customer-portal/license-keys";
var LICENSE_PREFIX = "LSTP-";
var QUARTET_LICENSE_PREFIX = "ORIQ-";
var ACCEPTED_LICENSE_PREFIXES = [LICENSE_PREFIX, QUARTET_LICENSE_PREFIX];
var OFFLINE_GRACE_MS = 14 * 24 * 60 * 60 * 1e3;
function isActiveStatus(status) {
  return status === "granted" || status === "active";
}
function isValidKeyFormat(licenseKey) {
  const trimmed = licenseKey.trim();
  return trimmed.length >= 12 && ACCEPTED_LICENSE_PREFIXES.some(
    (prefix) => trimmed.toUpperCase().startsWith(prefix)
  ) && /^(?:LSTP|ORIQ)-[A-Z0-9-]{6,}$/i.test(trimmed);
}
async function validatePolarLicense(licenseKey, activationId, fetchFn = fetch) {
  const trimmed = licenseKey.trim();
  if (!isValidKeyFormat(trimmed)) {
    return {
      valid: false,
      statusCode: 400,
      reason: `Invalid license key format. Expected prefix ${LICENSE_PREFIX} or ${QUARTET_LICENSE_PREFIX}`
    };
  }
  const payload = {
    key: trimmed,
    organization_id: POLAR_ORGANIZATION_ID
  };
  if (activationId) {
    payload.activation_id = activationId;
  }
  const res = await fetchFn(`${POLAR_API_BASE}/validate`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  });
  if (!res.ok) {
    return {
      valid: false,
      statusCode: res.status,
      reason: `Polar validation returned HTTP ${res.status}`
    };
  }
  const data = await res.json();
  const status = data.status ?? data.license_key?.status;
  const expiresAt = data.expires_at ?? data.license_key?.expires_at ?? null;
  const expired = expiresAt ? Date.parse(expiresAt) < Date.now() : false;
  const valid = isActiveStatus(status) && !expired;
  return {
    valid,
    statusCode: res.status,
    status,
    expiresAt,
    reason: valid ? "License active" : expired ? "License expired" : `License status: ${String(status)}`
  };
}
async function activatePolarLicense(licenseKey, label, fetchFn = fetch) {
  const trimmed = licenseKey.trim();
  if (!isValidKeyFormat(trimmed)) {
    throw new Error(
      `Invalid license key format. Expected prefix ${LICENSE_PREFIX} or ${QUARTET_LICENSE_PREFIX}`
    );
  }
  const res = await fetchFn(`${POLAR_API_BASE}/activate`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      key: trimmed,
      organization_id: POLAR_ORGANIZATION_ID,
      label
    })
  });
  if (!res.ok) {
    throw new Error(
      `Polar license activation failed (HTTP ${res.status}). Check key or seat limit.`
    );
  }
  const data = await res.json();
  const status = data.license_key?.status ?? data.status ?? "granted";
  if (!isActiveStatus(status)) {
    throw new Error(`License key is not active (status: ${String(status)}).`);
  }
  return {
    key: trimmed,
    activationId: data.id,
    status: status === "active" ? "active" : "granted",
    lastVerifiedAt: Date.now(),
    expiresAt: data.license_key?.expires_at ?? data.expires_at ?? null,
    label
  };
}
function isWithinOfflineGrace(state, nowMs = Date.now()) {
  if (!isActiveStatus(state.status)) return false;
  if (state.expiresAt && Date.parse(state.expiresAt) < nowMs) return false;
  return nowMs - state.lastVerifiedAt <= OFFLINE_GRACE_MS;
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  EXAMPLES,
  LEASTPROOF_VERSION,
  LICENSE_PREFIX,
  OFFLINE_GRACE_MS,
  POLAR_API_BASE,
  POLAR_ORGANIZATION_ID,
  RULES_BY_ID,
  RULES_CATALOG,
  activatePolarLicense,
  auditContent,
  auditFiles,
  createSha256Manifest,
  generateRemediationPatches,
  isValidKeyFormat,
  isWithinOfflineGrace,
  parseHclBlocks,
  sanitizeCsvCell,
  sha256Hex,
  stripHclCommentsPreserveLines,
  toAuditorMarkdown,
  toPrComment,
  toSafeCsv,
  toSarif210,
  toSignedAuditJson,
  validatePolarLicense
});
