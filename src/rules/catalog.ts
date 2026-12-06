import type { RuleMeta } from "../types";

export const RULES_CATALOG: readonly RuleMeta[] = [
  // =========================================================================
  // BLOCK A — AWS IAM JSON & Terraform IAM Policies (IAM001–IAM018 · 18 rules)
  // =========================================================================
  {
    id: "IAM001",
    title: "Full administrative wildcard (Action: '*' on Resource: '*')",
    category: "IAM",
    severity: "CRITICAL",
    description:
      "Allow statement grants all AWS actions ('*' or '*:*') across all resources ('*'), creating unrestricted account takeover risk.",
    remediation:
      "Replace '*' with explicit service actions and scoped resource ARNs limited to the workload's exact prefix or account.",
    compliance: {
      soc2: ["CC6.1", "CC6.3"],
      cisAws: ["CIS 1.16"],
      iso27001: ["A.5.15", "A.8.2"],
      pciDss: ["Req 7.2"],
    },
  },
  {
    id: "IAM002",
    title: "Dangerous service wildcard on all resources (iam:*, sts:*, kms:*, s3:*, ec2:*, organizations:*)",
    category: "IAM",
    severity: "CRITICAL",
    description:
      "Allow statement grants full control over a high-impact AWS service (e.g. iam:*, s3:*, kms:*, sts:*, ec2:*) across Resource '*'.",
    remediation:
      "Enumerate the exact minimum API calls required (e.g. s3:GetObject, s3:PutObject) and scope Resource to specific ARNs.",
    compliance: {
      soc2: ["CC6.1", "CC6.3"],
      cisAws: ["CIS 1.16"],
      iso27001: ["A.5.15", "A.8.2"],
      pciDss: ["Req 7.2"],
    },
  },
  {
    id: "IAM003",
    title: "Unscoped iam:PassRole privilege escalation path",
    category: "IAM",
    severity: "CRITICAL",
    description:
      "Allows iam:PassRole on Resource '*' or without an iam:PassedToService condition, enabling compute-based privilege escalation (Lambda/EC2/ECS/Glue).",
    remediation:
      "Restrict Resource to exact target role ARNs and add Condition StringEquals { 'iam:PassedToService': 'lambda.amazonaws.com' }.",
    compliance: {
      soc2: ["CC6.1", "CC6.3"],
      cisAws: ["CIS 1.16"],
      iso27001: ["A.5.15", "A.8.2"],
      pciDss: ["Req 7.2"],
    },
  },
  {
    id: "IAM004",
    title: "Direct IAM or Lambda privilege-escalation actions on wildcard resource",
    category: "IAM",
    severity: "CRITICAL",
    description:
      "Allows direct self-escalation actions (iam:CreatePolicyVersion, iam:SetDefaultPolicyVersion, iam:AttachUserPolicy, iam:AttachRolePolicy, iam:PutRolePolicy, iam:PutUserPolicy, iam:UpdateAssumeRolePolicy, iam:CreateAccessKey, lambda:UpdateFunctionCode) on unrestricted resources.",
    remediation:
      "Remove direct IAM mutation permissions from application roles or enforce a strict permissions boundary and scoped target ARNs.",
    compliance: {
      soc2: ["CC6.1", "CC6.3"],
      cisAws: ["CIS 1.16"],
      iso27001: ["A.5.15", "A.8.2"],
      pciDss: ["Req 7.2"],
    },
  },
  {
    id: "IAM005",
    title: "Public trust policy Principal '*' without organization or source ARN guard",
    category: "IAM",
    severity: "CRITICAL",
    description:
      "Trust or resource policy grants Principal '*' (or AWS: '*') without a constraining Condition (aws:PrincipalOrgID, aws:SourceArn, aws:SourceAccount).",
    remediation:
      "Specify exact AWS account/role ARNs as Principal or enforce aws:PrincipalOrgID / aws:SourceArn conditions.",
    compliance: {
      soc2: ["CC6.1", "CC6.6"],
      cisAws: ["CIS 1.16"],
      iso27001: ["A.5.15", "A.5.18"],
      pciDss: ["Req 7.2"],
    },
  },
  {
    id: "IAM006",
    title: "GitHub Actions OIDC trust policy missing strict 'sub' repository constraint",
    category: "IAM",
    severity: "CRITICAL",
    description:
      "Federated trust policy for token.actions.githubusercontent.com omits token.actions.githubusercontent.com:sub or uses an overly broad wildcard (repo:*), letting arbitrary GitHub repositories assume the AWS role.",
    remediation:
      "Add StringEquals or StringLike Condition on 'token.actions.githubusercontent.com:sub': 'repo:<org>/<repo>:ref:refs/heads/main' and 'aud': 'sts.amazonaws.com'.",
    compliance: {
      soc2: ["CC6.1", "CC6.6"],
      cisAws: ["CIS 1.16"],
      iso27001: ["A.5.15", "A.5.17"],
      pciDss: ["Req 7.2"],
    },
  },
  {
    id: "IAM007",
    title: "Cross-account sts:AssumeRole without ExternalId or Condition guard",
    category: "IAM",
    severity: "HIGH",
    description:
      "Allows sts:AssumeRole on Resource '*' or trusts an external AWS account without sts:ExternalId or MFA/Condition, exposing a Confused Deputy or lateral movement path.",
    remediation:
      "Scope sts:AssumeRole to exact target role ARNs and require sts:ExternalId or aws:MultiFactorAuthPresent in Condition.",
    compliance: {
      soc2: ["CC6.1", "CC6.6"],
      cisAws: ["CIS 1.16"],
      iso27001: ["A.5.15", "A.5.18"],
      pciDss: ["Req 7.2"],
    },
  },
  {
    id: "IAM008",
    title: "Permissive NotAction or NotResource combined with Effect: Allow",
    category: "IAM",
    severity: "HIGH",
    description:
      "Using NotAction or NotResource with Effect: Allow implicitly grants every current and future AWS action/resource except the listed exclusions.",
    remediation:
      "Replace Allow + NotAction/NotResource with an explicit Allow allowlist or pair NotAction exclusively with Effect: Deny.",
    compliance: {
      soc2: ["CC6.1", "CC6.3"],
      cisAws: ["CIS 1.16"],
      iso27001: ["A.5.15"],
      pciDss: ["Req 7.2"],
    },
  },
  {
    id: "IAM009",
    title: "Direct attachment of AWS AdministratorAccess / PowerUserAccess / IAMFullAccess",
    category: "IAM",
    severity: "HIGH",
    description:
      "Terraform attaches overly broad AWS-managed admin policies (AdministratorAccess, PowerUserAccess, IAMFullAccess) directly to a role, user, or group.",
    remediation:
      "Replace broad AWS-managed admin policies with custom least-privilege policies scoped to the workload.",
    compliance: {
      soc2: ["CC6.1", "CC6.3"],
      cisAws: ["CIS 1.16"],
      iso27001: ["A.5.15", "A.8.2"],
      pciDss: ["Req 7.2"],
    },
  },
  {
    id: "IAM010",
    title: "IAM policy attached directly to aws_iam_user instead of group or role",
    category: "IAM",
    severity: "HIGH",
    description:
      "Attaching inline or managed policies directly to individual IAM users causes permission sprawl and breaks role-based access control.",
    remediation:
      "Assign permissions through aws_iam_role (SSO/federation) or aws_iam_group_policy_attachment.",
    compliance: {
      soc2: ["CC6.1", "CC6.2"],
      cisAws: ["CIS 1.15"],
      iso27001: ["A.5.15", "A.5.18"],
      pciDss: ["Req 7.2"],
    },
  },
  {
    id: "IAM011",
    title: "Long-lived static IAM access key provisioned (aws_iam_access_key)",
    category: "IAM",
    severity: "HIGH",
    description:
      "Provisioning static aws_iam_access_key credentials creates persistent secrets prone to leak and rotation drift.",
    remediation:
      "Use IAM Roles Anywhere, GitHub/OIDC federation, or instance/task IAM roles instead of static access keys.",
    compliance: {
      soc2: ["CC6.1", "CC6.7"],
      cisAws: ["CIS 1.12", "CIS 1.14"],
      iso27001: ["A.5.17"],
      pciDss: ["Req 8.6"],
    },
  },
  {
    id: "IAM012",
    title: "Unscoped secrets or KMS decryption (kms:Decrypt / GetSecretValue / GetParameter) on '*'",
    category: "IAM",
    severity: "HIGH",
    description:
      "Allows decrypting any KMS key or reading any Secrets Manager/SSM secret across the entire account without resource ARN or Condition scoping.",
    remediation:
      "Scope Resource to the exact KMS key ARN or secret ARN prefix and restrict kms:ViaService when applicable.",
    compliance: {
      soc2: ["CC6.1", "CC6.7"],
      cisAws: ["CIS 1.16"],
      iso27001: ["A.5.15", "A.8.24"],
      pciDss: ["Req 3.5", "Req 7.2"],
    },
  },
  {
    id: "IAM013",
    title: "Unrestricted destructive actions (ec2:Delete*, rds:Delete*, s3:DeleteBucket) on '*'",
    category: "IAM",
    severity: "HIGH",
    description:
      "Allows irreversible deletion of cloud infrastructure, databases, or buckets on Resource '*' without MFA or Condition guard.",
    remediation:
      "Remove destructive wildcards from runtime roles or gate them behind explicit resource ARNs and aws:MultiFactorAuthPresent.",
    compliance: {
      soc2: ["CC6.1", "CC6.3"],
      cisAws: ["CIS 1.16"],
      iso27001: ["A.5.15", "A.8.2"],
      pciDss: ["Req 7.2"],
    },
  },
  {
    id: "IAM014",
    title: "Missing aws:SecureTransport TLS enforcement on S3 / data policy",
    category: "IAM",
    severity: "MEDIUM",
    description:
      "Policy grants S3 data access without requiring HTTPS via Condition Bool { 'aws:SecureTransport': 'true' } (or matching Deny statement).",
    remediation:
      "Add Condition Bool { 'aws:SecureTransport': 'true' } or a companion Deny statement where aws:SecureTransport is false.",
    compliance: {
      soc2: ["CC6.1", "CC6.7"],
      cisAws: ["CIS 2.1.1"],
      iso27001: ["A.8.24"],
      pciDss: ["Req 4.2"],
    },
  },
  {
    id: "IAM015",
    title: "Missing aws:MultiFactorAuthPresent on privileged human/admin policy",
    category: "IAM",
    severity: "MEDIUM",
    description:
      "Statement grants sensitive IAM/billing/production admin actions or user-targeted AssumeRole without requiring MFA (aws:MultiFactorAuthPresent).",
    remediation:
      "Add Condition Bool { 'aws:MultiFactorAuthPresent': 'true' } for human-assumable administrative roles.",
    compliance: {
      soc2: ["CC6.1", "CC6.6"],
      cisAws: ["CIS 1.10"],
      iso27001: ["A.5.17", "A.8.5"],
      pciDss: ["Req 8.4"],
    },
  },
  {
    id: "IAM016",
    title: "Broad bulk data read on Resource '*' or legacy/missing IAM policy Version",
    category: "IAM",
    severity: "MEDIUM",
    description:
      "IAM policy omits Version '2012-10-17' (legacy 2008-10-17 semantics) or allows bulk data actions (s3:GetObject, dynamodb:Scan, rds-db:connect, bedrock:InvokeModel) on Resource '*'.",
    remediation:
      "Set \"Version\": \"2012-10-17\" and restrict data-plane actions to specific bucket prefixes, table ARNs, or foundation model ARNs.",
    compliance: {
      soc2: ["CC6.1"],
      cisAws: ["CIS 1.16"],
      iso27001: ["A.5.15"],
      pciDss: ["Req 7.2"],
    },
  },
  {
    id: "IAM017",
    title: "IAM role missing permissions_boundary or excessive max_session_duration (> 3600s)",
    category: "IAM",
    severity: "MEDIUM",
    description:
      "Terraform aws_iam_role configures an excessive session duration (> 1 hour) or defines a privileged role without a permissions_boundary.",
    remediation:
      "Attach a permissions_boundary ARN to delegatable roles and keep max_session_duration <= 3600 seconds.",
    compliance: {
      soc2: ["CC6.1", "CC6.3"],
      cisAws: ["CIS 1.16"],
      iso27001: ["A.5.15", "A.8.2"],
      pciDss: ["Req 7.2"],
    },
  },
  {
    id: "IAM018",
    title: "Weak AWS account password policy (aws_iam_account_password_policy)",
    category: "IAM",
    severity: "LOW",
    description:
      "Account password policy sets minimum_password_length < 14 or disables symbols/numbers/uppercase/lowercase requirements.",
    remediation:
      "Set minimum_password_length >= 14 and enable require_lowercase_characters, require_uppercase_characters, require_numbers, and require_symbols.",
    compliance: {
      soc2: ["CC6.1"],
      cisAws: ["CIS 1.8", "CIS 1.9"],
      iso27001: ["A.5.17"],
      pciDss: ["Req 8.3"],
    },
  },

  // =========================================================================
  // BLOCK B — Terraform AWS HCL Security & Compliance (TF001–TF018 · 18 rules)
  // =========================================================================
  {
    id: "TF001",
    title: "Hardcoded AWS access key (AKIA...) or plaintext secret in Terraform",
    category: "TERRAFORM",
    severity: "CRITICAL",
    description:
      "Terraform file embeds a hardcoded AWS access key ID (AKIA...), secret key, or literal database password instead of referencing Secrets Manager or a sensitive variable.",
    remediation:
      "Rotate the exposed credential immediately and source secrets via aws_secretsmanager_secret_version or ephemeral variables.",
    compliance: {
      soc2: ["CC6.1", "CC6.7"],
      cisAws: ["CIS 1.12"],
      iso27001: ["A.5.17", "A.8.24"],
      pciDss: ["Req 3.5", "Req 8.6"],
    },
  },
  {
    id: "TF002",
    title: "Security Group exposes SSH (22) or RDP (3389) to 0.0.0.0/0 or ::/0",
    category: "TERRAFORM",
    severity: "CRITICAL",
    description:
      "Ingress rule opens remote administration ports (22/SSH or 3389/RDP) to the entire internet.",
    remediation:
      "Restrict CIDR blocks to a private bastion/VPN range or eliminate SSH/RDP entirely using AWS Systems Manager Session Manager.",
    compliance: {
      soc2: ["CC6.1", "CC6.6"],
      cisAws: ["CIS 5.2", "CIS 5.3"],
      iso27001: ["A.8.20", "A.8.21"],
      pciDss: ["Req 1.2"],
    },
  },
  {
    id: "TF003",
    title: "Security Group exposes database/cache ports (5432, 3306, 6379, 27017, 9200) to internet",
    category: "TERRAFORM",
    severity: "CRITICAL",
    description:
      "Ingress rule opens a database or cache port (Postgres 5432, MySQL 3306, Redis 6379, MongoDB 27017, OpenSearch 9200) to 0.0.0.0/0 or ::/0.",
    remediation:
      "Allow database ingress exclusively from application Security Group IDs inside private VPC subnets.",
    compliance: {
      soc2: ["CC6.1", "CC6.6"],
      cisAws: ["CIS 5.2"],
      iso27001: ["A.8.20", "A.8.22"],
      pciDss: ["Req 1.3"],
    },
  },
  {
    id: "TF004",
    title: "Security Group allows all ports/protocols from 0.0.0.0/0 or ::/0",
    category: "TERRAFORM",
    severity: "CRITICAL",
    description:
      "Ingress rule sets protocol = '-1' or from_port = 0 / to_port = 0 (or 0..65535) open to the public internet.",
    remediation:
      "Specify explicit TCP/UDP ports (e.g. 443 on ALB only) and never open all ports to 0.0.0.0/0.",
    compliance: {
      soc2: ["CC6.1", "CC6.6"],
      cisAws: ["CIS 5.2"],
      iso27001: ["A.8.20"],
      pciDss: ["Req 1.2"],
    },
  },
  {
    id: "TF005",
    title: "RDS database configured with publicly_accessible = true",
    category: "TERRAFORM",
    severity: "CRITICAL",
    description:
      "aws_db_instance or aws_rds_cluster is exposed with a public IP address, expanding attack surface directly to the internet.",
    remediation:
      "Set publicly_accessible = false and place RDS instances in private VPC subnets.",
    compliance: {
      soc2: ["CC6.1", "CC6.6"],
      cisAws: ["CIS 2.3.3"],
      iso27001: ["A.8.20", "A.8.22"],
      pciDss: ["Req 1.3"],
    },
  },
  {
    id: "TF006",
    title: "S3 bucket public ACL or missing full Public Access Block",
    category: "TERRAFORM",
    severity: "CRITICAL",
    description:
      "S3 bucket uses a public ACL (public-read, public-read-write, authenticated-read) or lacks an aws_s3_bucket_public_access_block enabling all four flags.",
    remediation:
      "Set ACL to private (or BucketOwnerEnforced) and attach aws_s3_bucket_public_access_block with all 4 block/ignore/restrict flags set to true.",
    compliance: {
      soc2: ["CC6.1", "CC6.6"],
      cisAws: ["CIS 2.1.4"],
      iso27001: ["A.5.15", "A.8.20"],
      pciDss: ["Req 7.2"],
    },
  },
  {
    id: "TF007",
    title: "RDS database missing encryption at rest (storage_encrypted != true)",
    category: "TERRAFORM",
    severity: "HIGH",
    description:
      "aws_db_instance or aws_rds_cluster does not enable storage_encrypted = true.",
    remediation:
      "Set storage_encrypted = true and specify a customer-managed kms_key_id.",
    compliance: {
      soc2: ["CC6.1", "CC6.7"],
      cisAws: ["CIS 2.3.1"],
      iso27001: ["A.8.24"],
      pciDss: ["Req 3.5"],
    },
  },
  {
    id: "TF008",
    title: "S3 bucket missing server-side encryption (SSE-KMS / AES256)",
    category: "TERRAFORM",
    severity: "HIGH",
    description:
      "aws_s3_bucket has no associated aws_s3_bucket_server_side_encryption_configuration enforcing SSE-KMS or AES256.",
    remediation:
      "Add aws_s3_bucket_server_side_encryption_configuration with sse_algorithm = 'aws:kms' (or 'AES256') and bucket_key_enabled = true.",
    compliance: {
      soc2: ["CC6.1", "CC6.7"],
      cisAws: ["CIS 2.1.1"],
      iso27001: ["A.8.24"],
      pciDss: ["Req 3.5"],
    },
  },
  {
    id: "TF009",
    title: "EC2 instance or launch template allows IMDSv1 (http_tokens != 'required')",
    category: "TERRAFORM",
    severity: "HIGH",
    description:
      "aws_instance or aws_launch_template does not enforce IMDSv2 via metadata_options { http_tokens = 'required' }, leaving IAM role credentials vulnerable to SSRF.",
    remediation:
      "Add metadata_options { http_endpoint = 'enabled'; http_tokens = 'required'; http_put_response_hop_limit = 1 }.",
    compliance: {
      soc2: ["CC6.1", "CC6.6"],
      cisAws: ["CIS 5.6"],
      iso27001: ["A.5.17", "A.8.9"],
      pciDss: ["Req 2.2"],
    },
  },
  {
    id: "TF010",
    title: "EBS volume or EC2 root_block_device not encrypted",
    category: "TERRAFORM",
    severity: "HIGH",
    description:
      "aws_ebs_volume or EC2 root_block_device / ebs_block_device has encrypted = false or omits encryption.",
    remediation:
      "Set encrypted = true and reference a managed KMS key (kms_key_id) on every EBS volume and root_block_device.",
    compliance: {
      soc2: ["CC6.1", "CC6.7"],
      cisAws: ["CIS 2.2.1"],
      iso27001: ["A.8.24"],
      pciDss: ["Req 3.5"],
    },
  },
  {
    id: "TF011",
    title: "KMS key missing automatic key rotation (enable_key_rotation != true)",
    category: "TERRAFORM",
    severity: "HIGH",
    description:
      "aws_kms_key does not enable automatic annual cryptographic key rotation.",
    remediation:
      "Set enable_key_rotation = true on all symmetric customer-managed aws_kms_key resources.",
    compliance: {
      soc2: ["CC6.1", "CC6.7"],
      cisAws: ["CIS 3.6"],
      iso27001: ["A.8.24"],
      pciDss: ["Req 3.6"],
    },
  },
  {
    id: "TF012",
    title: "CloudTrail disabled, single-region, or missing log file validation",
    category: "TERRAFORM",
    severity: "HIGH",
    description:
      "aws_cloudtrail sets enable_logging = false, omits is_multi_region_trail = true, or omits enable_log_file_validation = true.",
    remediation:
      "Set enable_logging = true, is_multi_region_trail = true, include_global_service_events = true, and enable_log_file_validation = true.",
    compliance: {
      soc2: ["CC6.1", "CC7.2"],
      cisAws: ["CIS 3.1", "CIS 3.2"],
      iso27001: ["A.8.15"],
      pciDss: ["Req 10.2"],
    },
  },
  {
    id: "TF013",
    title: "Weak TLS protocol (< TLS 1.2) on ALB/NLB listener or CloudFront",
    category: "TERRAFORM",
    severity: "HIGH",
    description:
      "aws_lb_listener uses HTTP or a legacy SSL policy (< TLS 1.2), or aws_cloudfront_distribution sets minimum_protocol_version below TLSv1.2_2021.",
    remediation:
      "Use TLS 1.2+ policies (e.g. ELBSecurityPolicy-TLS13-1-2-2021-06 on ALB and TLSv1.2_2021 on CloudFront).",
    compliance: {
      soc2: ["CC6.1", "CC6.7"],
      cisAws: ["CIS 2.1.1"],
      iso27001: ["A.8.24"],
      pciDss: ["Req 4.2"],
    },
  },
  {
    id: "TF014",
    title: "RDS database missing deletion_protection = true or sufficient backup retention",
    category: "TERRAFORM",
    severity: "MEDIUM",
    description:
      "aws_db_instance or aws_rds_cluster has deletion_protection = false (or omitted) or backup_retention_period < 7 days.",
    remediation:
      "Enable deletion_protection = true and set backup_retention_period >= 7 for production databases.",
    compliance: {
      soc2: ["CC6.1", "A1.2"],
      cisAws: ["CIS 2.3.1"],
      iso27001: ["A.8.13"],
      pciDss: ["Req 9.5"],
    },
  },
  {
    id: "TF015",
    title: "VPC missing aws_flow_log network audit logging",
    category: "TERRAFORM",
    severity: "MEDIUM",
    description:
      "aws_vpc is defined without an associated aws_flow_log resource capturing rejected/all VPC traffic.",
    remediation:
      "Attach an aws_flow_log resource targeting CloudWatch Logs or an encrypted S3 bucket for each aws_vpc.",
    compliance: {
      soc2: ["CC6.1", "CC7.2"],
      cisAws: ["CIS 3.7"],
      iso27001: ["A.8.15", "A.8.20"],
      pciDss: ["Req 10.2"],
    },
  },
  {
    id: "TF016",
    title: "CloudWatch Log Group missing kms_key_id encryption or retention_in_days",
    category: "TERRAFORM",
    severity: "MEDIUM",
    description:
      "aws_cloudwatch_log_group omits kms_key_id encryption or retention_in_days (unbounded storage and missing encryption control).",
    remediation:
      "Set kms_key_id to a managed KMS key ARN and configure retention_in_days (e.g. 90 or 365).",
    compliance: {
      soc2: ["CC6.1", "CC6.7", "CC7.2"],
      cisAws: ["CIS 3.4"],
      iso27001: ["A.8.15", "A.8.24"],
      pciDss: ["Req 10.5"],
    },
  },
  {
    id: "TF017",
    title: "S3 bucket missing versioning (aws_s3_bucket_versioning)",
    category: "TERRAFORM",
    severity: "MEDIUM",
    description:
      "aws_s3_bucket lacks an aws_s3_bucket_versioning resource with status = 'Enabled', weakening ransomware and accidental-delete recovery.",
    remediation:
      "Add aws_s3_bucket_versioning with versioning_configuration { status = 'Enabled' }.",
    compliance: {
      soc2: ["CC6.1", "A1.2"],
      cisAws: ["CIS 2.1.3"],
      iso27001: ["A.8.13"],
      pciDss: ["Req 3.5"],
    },
  },
  {
    id: "TF018",
    title: "Lambda function with plaintext secret-like env vars or missing kms_key_arn",
    category: "TERRAFORM",
    severity: "LOW",
    description:
      "aws_lambda_function defines environment variables without kms_key_arn encryption or embeds secret/token/password literals directly in environment.variables.",
    remediation:
      "Encrypt Lambda environment variables with a customer-managed kms_key_arn and fetch secrets at runtime from AWS Secrets Manager.",
    compliance: {
      soc2: ["CC6.1", "CC6.7"],
      cisAws: ["CIS 1.12"],
      iso27001: ["A.5.17", "A.8.24"],
      pciDss: ["Req 3.5"],
    },
  },
];

export const RULES_BY_ID: Record<string, RuleMeta> = Object.fromEntries(
  RULES_CATALOG.map((r) => [r.id, r]),
);
