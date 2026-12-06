# Enterprise Cloud Security RFP & Questionnaire Answers (AWS IAM & Terraform)

Use these pre-drafted, audit-aligned answers for Enterprise customer security questionnaires (SIG Lite, CAIQ, Vanta/Drata questionnaires). Customize bracketed placeholders before submission.

1. **How do you enforce least-privilege access in AWS IAM?**
   All IAM policies and roles are defined as code in Terraform and audited prior to merge with deterministic static checks (`LeastProof` rules `IAM001–IAM018`) blocking `Action: "*"`, `iam:PassRole` escalation paths, direct IAM mutation wildcards, and broad AWS-managed admin attachments.
2. **Do you use long-lived static AWS access keys for CI/CD?**
   No. CI/CD workflows authenticate via short-lived GitHub Actions OIDC (`sts:AssumeRoleWithWebIdentity`) constrained by exact `token.actions.githubusercontent.com:sub` repository and branch conditions (`IAM006`, `IAM011`).
3. **How do you prevent privilege escalation via IAM roles?**
   Delegatable IAM roles enforce `permissions_boundary` limits, cap `max_session_duration` at `<= 3600s` (`IAM017`), and require `iam:PassedToService` conditions on any `iam:PassRole` grant (`IAM003`).
4. **How are cross-account trust relationships secured?**
   Cross-account `sts:AssumeRole` trust policies require explicit account principals plus `sts:ExternalId` or `aws:PrincipalOrgID` (`IAM005`, `IAM007`).
5. **Are IAM policies assigned to individual users?**
   No. Access is granted exclusively via SSO/federated roles or IAM groups (`IAM010`, CIS AWS 1.15).
6. **Is MFA enforced for privileged administrative actions?**
   Yes. Human administrative role assumptions require `aws:MultiFactorAuthPresent: "true"` (`IAM015`, CIS AWS 1.10).
7. **How is data encrypted at rest in AWS?**
   S3 buckets enforce SSE-KMS/AES256 (`TF008`), RDS databases enforce `storage_encrypted = true` (`TF007`), EBS volumes and EC2 root volumes enforce `encrypted = true` (`TF010`), CloudWatch logs enforce `kms_key_id` (`TF016`), and customer-managed KMS keys enable automatic annual rotation (`TF011`).
8. **How is data encrypted in transit?**
   S3 bucket policies enforce `aws:SecureTransport: "true"` (`IAM014`), and ALB/CloudFront listeners enforce TLS 1.2+ policies (`TF013`).
9. **How do you prevent accidental public exposure of S3 buckets and databases?**
   Every S3 bucket requires a complete `aws_s3_bucket_public_access_block` with all 4 flags enabled (`TF006`), RDS instances enforce `publicly_accessible = false` (`TF005`), and Security Groups block `0.0.0.0/0` / `::/0` on SSH/RDP (`TF002`), database ports (`TF003`), and all-port rules (`TF004`).
10. **How do you protect EC2 workloads against SSRF metadata credential theft?**
    All EC2 instances and launch templates enforce IMDSv2 (`metadata_options.http_tokens = "required"`, `TF009`, CIS AWS 5.6).
11. **How is cloud audit logging maintained?**
    Multi-region AWS CloudTrail with log file validation (`TF012`), VPC Flow Logs (`TF015`), and encrypted CloudWatch Log Groups with explicit retention policies (`TF016`) are verified on every infrastructure change.
12. **How do you protect production databases and storage against accidental deletion or ransomware?**
    RDS enforces `deletion_protection = true` and `backup_retention_period >= 7` days (`TF014`), and S3 buckets enable versioning (`TF017`).
13. **How do you prevent secrets from entering Terraform code?**
    Static pre-merge checks reject hardcoded AWS keys (`AKIA...`), plaintext passwords (`TF001`), and unencrypted secret-like Lambda environment variables (`TF018`).
14. **How do you produce verifiable evidence for SOC 2 CC6.1 / ISO 27001 audits?**
    Every release runs `leastproof-cli` locally with zero external upload, producing a SARIF 2.1.0 report, SOC 2 CC6.1 / CIS AWS v5.0 auditor Markdown dossier, formula-safe CSV export, and a `MANIFEST.sha256` integrity digest.
