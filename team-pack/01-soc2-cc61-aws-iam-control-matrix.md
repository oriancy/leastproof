# SOC 2 CC6.1 / CC6.3 ↔ CIS AWS Foundations Benchmark v5.0 ↔ ISO 27001:2022 Control Matrix

> **Product**: LeastProof Team Pack (`v1.0.0`) · **Vendor**: Oriancy (Sébastien Borne — EI)
> **Scope**: Automated pre-merge & local evidence generation for AWS IAM JSON policies and Terraform (`*.tf`) infrastructure code.

| Control Area | SOC 2 TSC | CIS AWS v5.0 | ISO 27001:2022 | PCI DSS v4.0.1 | LeastProof Rules | Auditor Evidence Artifact |
|---|---|---|---|---|---|---|
| Least-Privilege & Wildcard Elimination | CC6.1, CC6.3 | CIS 1.16 | A.5.15, A.8.2 | Req 7.2 | `IAM001`, `IAM002`, `IAM008`, `IAM009`, `IAM016` | `leastproof-auditor-dossier.md` + `MANIFEST.sha256` |
| Privilege-Escalation Prevention (`PassRole` / IAM Mutation) | CC6.1, CC6.3 | CIS 1.16 | A.5.15, A.8.2 | Req 7.2 | `IAM003`, `IAM004`, `IAM013`, `IAM017` | `leastproof-results.sarif` (GitHub Code Scanning) |
| Federation, OIDC & Cross-Account Trust Boundaries | CC6.1, CC6.6 | CIS 1.10, 1.16 | A.5.15, A.5.17, A.5.18 | Req 7.2, 8.4 | `IAM005`, `IAM006`, `IAM007`, `IAM015` | `leastproof-auditor-dossier.md` + `02-github-oidc-least-privilege-module.tf` |
| Credential Hygiene & Role-Based Assignment | CC6.1, CC6.2, CC6.7 | CIS 1.8, 1.12, 1.14, 1.15 | A.5.17, A.5.18 | Req 8.3, 8.6 | `IAM010`, `IAM011`, `IAM018`, `TF001` | `leastproof-findings.csv` |
| Network Perimeter & Public Exposure Prevention | CC6.1, CC6.6 | CIS 2.1.4, 2.3.3, 5.2, 5.3 | A.8.20, A.8.21, A.8.22 | Req 1.2, 1.3 | `TF002`, `TF003`, `TF004`, `TF005`, `TF006` | `leastproof-pr-comment.md` + `05-leastproof-pr-gate.yml` |
| Encryption at Rest & In Transit (KMS / S3 / RDS / EBS / TLS) | CC6.1, CC6.7 | CIS 2.1.1, 2.2.1, 2.3.1, 3.6 | A.8.24 | Req 3.5, 3.6, 4.2 | `IAM012`, `IAM014`, `TF007`, `TF008`, `TF010`, `TF011`, `TF013`, `TF018` | `leastproof-auditor-dossier.md` + `03-s3-rds-vpc-cis-v5-baseline.tf` |
| Compute Metadata Protection (IMDSv2) | CC6.1, CC6.6 | CIS 5.6 | A.5.17, A.8.9 | Req 2.2 | `TF009` | `leastproof-results.sarif` |
| Audit Logging, Retention & Resilience | CC6.1, CC7.2, A1.2 | CIS 2.1.3, 3.1, 3.2, 3.4, 3.7 | A.8.13, A.8.15 | Req 9.5, 10.2, 10.5 | `TF012`, `TF014`, `TF015`, `TF016`, `TF017` | `MANIFEST.sha256` + `leastproof-report.json` |

## Quarterly Auditor Handoff Procedure

1. Run `leastproof-cli audit ./infra --out ./evidence/q4-2026 --license "$LEASTPROOF_LICENSE_KEY"`.
2. Verify file integrity with `shasum -a 256 -c ./evidence/q4-2026/MANIFEST.sha256`.
3. Upload `leastproof-auditor-dossier.md`, `leastproof-findings.csv`, and `MANIFEST.sha256` to your SOC 2 / ISO 27001 evidence folder.
