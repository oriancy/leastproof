# LeastProof

100% local, zero-telemetry **AWS IAM JSON & Terraform (`*.tf`) Least-Privilege Auditor**, privilege-escalation detector, remediation diff generator, and **SOC 2 CC6.1 / CIS AWS Benchmark v5.0 / ISO 27001** evidence kit.

- **Live Browser Auditor (0-Upload, 0 AWS Credentials)**: https://leastproof.oriancy.com/
- **36 Deterministic Rules**: `IAM001–IAM018` (AWS IAM JSON, Trust Policies, GitHub OIDC `sub`, `iam:PassRole`, embedded Terraform IAM) + `TF001–TF018` (Security Groups, S3 PAB/SSE/Versioning, RDS, EC2 IMDSv2, EBS, KMS rotation, CloudTrail, TLS 1.2+, VPC Flow Logs, CloudWatch, Lambda).
- **Zero Runtime Dependencies**: Single-file Node.js `>= 20` CLI (`dist/cli.js`, ~68 KB) and browser bundle (`site/leastproof-bundle.js`, ~63 KB).
- **Pro / Team Exports (`LSTP-*` Polar.sh License)**: SARIF 2.1.0, SOC 2 CC6.1 / CIS AWS v5.0 Auditor Markdown Dossier, Formula-Injection-Safe CSV, PR Comment Markdown, and `MANIFEST.sha256`.

## Development & Verification

```bash
npm install
npm run typecheck
npm test
npm audit --omit=dev
```

## Publisher

Sébastien Borne — EI (d/b/a Oriancy) · SIREN 889 882 015 · Saint-Symphorien-d'Ozon, 69360, France · `support@oriancy.com` · https://oriancy.com/
