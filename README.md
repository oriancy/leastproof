# LeastProof

[![CI](https://github.com/oriancy/leastproof/actions/workflows/ci.yml/badge.svg)](https://github.com/oriancy/leastproof/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/leastproof.svg)](https://www.npmjs.com/package/leastproof)
[![License: MIT](https://img.shields.io/badge/License-MIT-1e3a5f.svg)](LICENSE)
[![Release: v1.1.2](https://img.shields.io/badge/Release-v1.1.2-1e3a5f.svg)](https://github.com/oriancy/leastproof/releases/tag/v1.1.2)
[![Rules: 36 IAM+TF](https://img.shields.io/badge/Rules-36%20IAM%20%2B%20Terraform-0f172a.svg)](https://leastproof.oriancy.com/rules.html)
[![Zero Telemetry](https://img.shields.io/badge/Egress-0%20bytes-brightgreen.svg)](https://leastproof.oriancy.com/#scanner)
[![Node.js >= 20](https://img.shields.io/badge/node-%3E%3D20-1f6f50.svg)](package.json)

**0-upload local AWS IAM JSON & Terraform (`*.tf`) least-privilege security auditor (`36` deterministic rules · SOC 2 CC6.1 / CIS AWS Benchmark v5.0 / ISO 27001).**

> **[Try Free 0-Upload Browser Scanner (All 36 Rules, 0 AWS Creds)](https://leastproof.oriancy.com/#scanner)** · **[Browse All 36 Rules (`/rules.html`)](https://leastproof.oriancy.com/rules.html)** · **[LeastProof vs AWS Access Analyzer & Checkov](https://leastproof.oriancy.com/leastproof-vs-aws-access-analyzer.html)** · **[Compare Free vs. Pro Pack](https://leastproof.oriancy.com/#pricing)**

*(0 bytes uploaded · 0 AWS credentials · verifiable `0` network requests during scan in DevTools)*

---

## Free (MIT Open Source) vs. Pro / Team Pack (One-Time License, Zero Subscription)

All 36 IAM and Terraform rules, cross-file correlation, the 0-upload browser auditor, and the local CLI are MIT-licensed and free to run with zero AWS credentials. Optional Pro and Team packs add SARIF 2.1.0, SOC 2 CC6.1 / CIS AWS v5.0 auditor evidence, and hardened Terraform modules under a one-time license.

| Capability | Free (MIT Open Source · `$0`) | Pro Solo (`$49` one-time) | Team SOC 2 CC6.1 (`$99` one-time) |
|---|:---:|:---:|:---:|
| All `36` rules (`IAM001–IAM018` + `TF001–TF018`) with cross-file correlation | Included | Included | Included |
| 0-upload browser auditor + remediation patch diff + SHA-256 JSON summary | Included | Included | Included |
| Local MIT CLI (`leastproof audit .`, 0 runtime deps) & GitHub Action | Included | Included | Included |
| SARIF 2.1.0 export for GitHub Code Scanning | — | Included | Included |
| SOC 2 CC6.1 / CIS AWS v5.0 / ISO 27001 Auditor Markdown + Safe CSV + `MANIFEST.sha256` | — | Included | Included |
| SOC 2 CC6.1 matrix, hardened GitHub OIDC & S3/RDS/VPC `.tf` modules, 14 RFP answers & PR gate | — | — | Included |
| Activations (workstations + CI runners, 14-day offline grace) | Unlimited (MIT) | 3 seats | 15 seats |

- **Free browser scanner:** [leastproof.oriancy.com/#scanner](https://leastproof.oriancy.com/#scanner)
- **Full tier details & Pro / Team licensing (`$49` Solo / `$99` Team):** [leastproof.oriancy.com/#pricing](https://leastproof.oriancy.com/#pricing)
- **Oriancy DevSecOps Quartet Bundle** ([StackGuard](https://github.com/oriancy/stackguard) + [ComplyProof](https://github.com/oriancy/complyproof) + [RunnerProof](https://github.com/oriancy/runnerproof) + LeastProof — all 4 CLIs & auditor packs, one-time): `$139` Solo (3 seats) / `$249` Team (15 seats) — details at [leastproof.oriancy.com/#pricing](https://leastproof.oriancy.com/#pricing).
- **Billing terms:** One-time license via Polar.sh (Merchant of Record, VAT/Sales Tax invoice, 14-day refund policy, zero recurring fees).

---

## Why LeastProof

- **Zero-install, zero-upload triage**: Drop AWS IAM JSON policies and Terraform (`*.tf`) files in your browser or run a 68 KB single-file Node.js CLI (`0` runtime npm dependencies, `0` Python runtime).
- **Cross-file Terraform correlation**: Links `aws_s3_bucket` across files (`storage.tf` ↔ `security.tf`) with `aws_s3_bucket_public_access_block`, SSE encryption, and versioning — and `aws_vpc` with `aws_flow_log` — plus audits embedded IAM inside `jsonencode({...})`, heredocs, and `aws_iam_policy_document`.
- **High-signal privilege escalation detection**: Catches `Action: "*"`, `iam:PassRole` + compute escalation without `iam:PassedToService`, direct IAM self-escalation (`CreatePolicyVersion`, `AttachRolePolicy`, `PutRolePolicy`), unscoped GitHub Actions OIDC `sub` claims, and Confused Deputy `sts:AssumeRole` trusts.

---

## 10-Second CLI Quickstart (Node.js >= 20 · Zero Runtime Deps)

```bash
# Audit AWS IAM JSON & Terraform (*.tf) files locally (0 AWS credentials, 0 uploads)
npx leastproof@1.1.1 audit .

# Or install globally via Homebrew (macOS / Linux)
brew install oriancy/tap/leastproof
```

### GitHub Action & `pre-commit`

Use the built-in `action.yml` in any workflow (Node 20 native, 0 external action dependencies):

```yaml
- name: LeastProof AWS IAM & Terraform Audit
  uses: oriancy/leastproof@v1 # pin to full 40-char commit SHA in production
  with:
    path: "."
    fail-on: "high"
    # Optional Pro inputs for SARIF upload:
    # sarif-file: "leastproof.sarif"
    # license-key: ${{ secrets.LEASTPROOF_LICENSE_KEY }}
```

Or enable shift-left scanning via `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/oriancy/leastproof
    rev: v1.1.2
    hooks:
      - id: leastproof
```

### Pro / Team License Commands (`LSTP-*` / `ORIQ-*`)

```bash
# Activate license key locally (14-day offline grace cache)
npx leastproof@1.1.1 activate LSTP-XXXX-XXXX-XXXX

# Export SARIF 2.1.0 for GitHub Code Scanning
npx leastproof@1.1.1 . --format sarif --out leastproof.sarif --fail-on high

# Export SOC 2 CC6.1 / CIS AWS v5.0 Auditor Pack (Markdown + Safe CSV + SARIF + JSON + MANIFEST.sha256)
npx leastproof@1.1.1 . --format pack --out ./soc2-cc61-evidence
```

---

## Engineering Guides & Live Documentation

- [LeastProof Live 0-Upload Auditor & Docs](https://leastproof.oriancy.com/)
- [AWS IAM Least-Privilege CI Gate With Zero AWS Keys (2026)](https://leastproof.oriancy.com/guides/aws-iam-least-privilege-ci-gate.html)
- [Terraform IAM Wildcard Audit Locally (Zero Uploads, Zero Plan)](https://leastproof.oriancy.com/guides/terraform-iam-wildcard-audit-local.html)
- [Complete 36-Rule Catalog (`IAM001–IAM018` + `TF001–TF018`)](https://leastproof.oriancy.com/rules.html)

---

## 36 Deterministic Rules (`IAM001–IAM018` + `TF001–TF018`)

| Category | Rule IDs | Coverage |
|---|---|---|
| **AWS IAM Least-Privilege & Escalation** | `IAM001–IAM018` | Full admin wildcard (`*:*`), `iam:PassRole` on `*` or paired with Lambda/EC2/ECS/Glue without `iam:PassedToService`, direct IAM mutation (`CreatePolicyVersion`, `AttachRolePolicy`, `PutRolePolicy`, `UpdateAssumeRolePolicy`), `lambda:UpdateFunctionCode`, public `Principal: "*"`, unscoped GitHub OIDC `token.actions.githubusercontent.com:sub`, cross-account `sts:AssumeRole` without `ExternalId`, `NotAction`/`NotResource`, unscoped `kms:Decrypt` / `secretsmanager:GetSecretValue`, destructive deletes, missing `aws:SecureTransport` / MFA / `permissions_boundary`, weak password policies |
| **Terraform AWS Perimeter & Crypto** | `TF001–TF018` | Hardcoded `AKIA` keys or plaintext DB passwords, Security Group `0.0.0.0/0` / `::/0` on SSH (22), RDP (3389), Postgres/MySQL/Redis/MongoDB or all ports (`-1`), publicly accessible RDS, unencrypted RDS / missing deletion protection, S3 public ACLs & cross-file missing Public Access Block / SSE / Versioning, EC2 IMDSv1 (`http_tokens != "required"`), unencrypted EBS, KMS keys without rotation, CloudTrail gaps, `< TLS 1.2` ALB/CloudFront policies, VPC without Flow Logs, unencrypted CloudWatch Logs, plaintext Lambda env secrets |

Full rule catalog: [leastproof.oriancy.com/rules.html](https://leastproof.oriancy.com/rules.html) · [IAM Rules (`IAM001–018`)](https://leastproof.oriancy.com/aws-iam-policy-auditor.html) · [Terraform Rules (`TF001–018`)](https://leastproof.oriancy.com/terraform-security-scanner.html)

---

## License & Publisher

Core engine & CLI are released under the [MIT License](LICENSE).

Published by [Oriancy](https://oriancy.com/) · [Legal notice](https://oriancy.com/legal.html) · `support@oriancy.com`
