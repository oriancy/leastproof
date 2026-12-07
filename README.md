# LeastProof

[![CI](https://github.com/sebastienborne42/leastproof/actions/workflows/ci.yml/badge.svg)](https://github.com/sebastienborne42/leastproof/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-1e3a5f.svg)](LICENSE)
[![Node.js >= 20](https://img.shields.io/badge/node-%3E%3D20-1f6f50.svg)](package.json)

**0-upload local AWS IAM JSON & Terraform (`*.tf`) least-privilege security auditor (`36` deterministic rules · SOC 2 CC6.1 / CIS AWS Benchmark v5.0 / ISO 27001).**

**[Try Free 0-Upload Browser Scanner → https://leastproof.oriancy.com/](https://leastproof.oriancy.com/)**  
*(0 bytes uploaded · 0 AWS credentials · verifiable `0` network requests during scan in DevTools)*

---

## Why LeastProof

- **Zero-install, zero-upload triage**: Drop AWS IAM JSON policies and Terraform (`*.tf`) files in your browser or run a 68 KB single-file Node.js CLI (`0` runtime npm dependencies, `0` Python runtime).
- **Cross-file Terraform correlation**: Links `aws_s3_bucket` across files (`storage.tf` ↔ `security.tf`) with `aws_s3_bucket_public_access_block`, SSE encryption, and versioning — and `aws_vpc` with `aws_flow_log` — plus audits embedded IAM inside `jsonencode({...})`, heredocs, and `aws_iam_policy_document`.
- **High-signal privilege escalation detection**: Catches `Action: "*"`, `iam:PassRole` + compute escalation without `iam:PassedToService`, direct IAM self-escalation (`CreatePolicyVersion`, `AttachRolePolicy`, `PutRolePolicy`), unscoped GitHub Actions OIDC `sub` claims, and Confused Deputy `sts:AssumeRole` trusts.

---

## 10-Second CLI Quickstart (Node.js >= 20 · Zero Runtime Deps)

```bash
git clone https://github.com/sebastienborne42/leastproof.git
cd leastproof
npm ci && npm run build

# Audit AWS IAM JSON & Terraform (*.tf) files locally
node dist/cli.js audit .

# Verify typecheck, full test suite, and zero prod vulnerabilities
npm run typecheck && npm test && npm audit --omit=dev
```

### GitHub Action & `pre-commit`

Use the built-in `action.yml` in any workflow (Node 20 native, 0 external action dependencies):

```yaml
- name: LeastProof AWS IAM & Terraform Audit
  uses: sebastienborne42/leastproof@v1 # pin to full 40-char commit SHA in production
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
  - repo: https://github.com/sebastienborne42/leastproof
    rev: v1.0.0
    hooks:
      - id: leastproof
```

With an optional Pro / Team license (`LSTP-*`):

```bash
# Activate license key locally (14-day offline grace cache)
node dist/cli.js activate LSTP-XXXX-XXXX-XXXX

# Export SARIF 2.1.0 for GitHub Code Scanning
node dist/cli.js . --format sarif --out leastproof.sarif --fail-on high

# Export SOC 2 CC6.1 / CIS AWS v5.0 Auditor Pack (Markdown + Safe CSV + SARIF + JSON + MANIFEST.sha256)
node dist/cli.js . --format pack --out ./soc2-cc61-evidence
```

---

## 36 Deterministic Rules (`IAM001–IAM018` + `TF001–TF018`)

| Category | Rule IDs | Coverage |
|---|---|---|
| **AWS IAM Least-Privilege & Escalation** | `IAM001–IAM018` | Full admin wildcard (`*:*`), `iam:PassRole` on `*` or paired with Lambda/EC2/ECS/Glue without `iam:PassedToService`, direct IAM mutation (`CreatePolicyVersion`, `AttachRolePolicy`, `PutRolePolicy`, `UpdateAssumeRolePolicy`), `lambda:UpdateFunctionCode`, public `Principal: "*"`, unscoped GitHub OIDC `token.actions.githubusercontent.com:sub`, cross-account `sts:AssumeRole` without `ExternalId`, `NotAction`/`NotResource`, unscoped `kms:Decrypt` / `secretsmanager:GetSecretValue`, destructive deletes, missing `aws:SecureTransport` / MFA / `permissions_boundary`, weak password policies |
| **Terraform AWS Perimeter & Crypto** | `TF001–TF018` | Hardcoded `AKIA` keys or plaintext DB passwords, Security Group `0.0.0.0/0` / `::/0` on SSH (22), RDP (3389), Postgres/MySQL/Redis/MongoDB or all ports (`-1`), publicly accessible RDS, unencrypted RDS / missing deletion protection, S3 public ACLs & cross-file missing Public Access Block / SSE / Versioning, EC2 IMDSv1 (`http_tokens != "required"`), unencrypted EBS, KMS keys without rotation, CloudTrail gaps, `< TLS 1.2` ALB/CloudFront policies, VPC without Flow Logs, unencrypted CloudWatch Logs, plaintext Lambda env secrets |

Full rule references: [IAM Rules (`IAM001–018`)](https://leastproof.oriancy.com/aws-iam-policy-auditor.html) · [Terraform Rules (`TF001–018`)](https://leastproof.oriancy.com/terraform-security-scanner.html)

---

## Free MIT Core vs. Pro Auditor Pack (One-Time · 0 Subscriptions)

| Capability | Free MIT Core & Browser (`$0`) | Pro Solo (`$49` one-time) | Team SOC 2 CC6.1 (`$99` one-time) |
|---|:---:|:---:|:---:|
| All `36` rules (`IAM001–IAM018` + `TF001–TF018`) with cross-file correlation | Yes | Yes | Yes |
| 0-upload browser auditor + remediation patch diff + signed SHA-256 JSON summary | Yes | Yes | Yes |
| Local MIT CLI (`node dist/cli.js .`, 68 KB single-file, 0 runtime deps) | Yes | Yes | Yes |
| SARIF 2.1.0 export for GitHub Code Scanning | — | Yes | Yes |
| SOC 2 CC6.1 / CIS AWS v5.0 / ISO 27001 Auditor Markdown + Safe CSV + `MANIFEST.sha256` | — | Yes | Yes |
| Activations (workstations + CI runners, 14-day offline grace) | Unlimited | 3 | 15 |
| SOC 2 CC6.1 matrix, hardened GitHub OIDC & S3/RDS/VPC `.tf` modules (`0` findings), 14 RFP answers & PR gate | — | — | Yes |
| **Checkout (Polar.sh, one-time)** | [Launch Web Scanner](https://leastproof.oriancy.com/) | [Buy Solo — $49](https://buy.polar.sh/polar_cl_aVvSk09UTJUH7xuHK78XNv6En7Li6XFvjGvg92V2XPQ) | [Buy Team — $99](https://buy.polar.sh/polar_cl_BhABroe9RZfE3dFfmO520Plj3qURLZp6IkR3v1hRPrs) |

**Oriancy Local DevSecOps Quartet Bundle** *(StackGuard + ComplyProof + RunnerProof + LeastProof — all 4 local CLIs & auditor packs on one-time licenses)*:
- **Quartet Solo (`$139`, save `$47`)**: https://buy.polar.sh/polar_cl_xiP6MgTNEa7FvtiUf53Vh8FB3UvMM1QYjR0mH0VbT6Y
- **Quartet Team (`$249`, save `$147`)**: https://buy.polar.sh/polar_cl_hnJpkutnVnBghDVEi8mMHl9kWItLkTCf6kN440UiWh1

---

## License & Publisher

Core engine & CLI are released under the [MIT License](LICENSE).

Published by [Oriancy](https://oriancy.com/) · [Legal notice](https://oriancy.com/legal.html) · `support@oriancy.com`
