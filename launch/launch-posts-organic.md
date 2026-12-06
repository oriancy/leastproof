# LeastProof — Organic Launch Pack (0 € · J0 → J+14)

> **Live URL**: https://leastproof.oriancy.com/
> **GitHub (MIT Core)**: https://github.com/sebastienborne42/leastproof
> **Products (Polar.sh LIVE — One-Time, 0 Subscriptions)**:
> - **Solo CLI (`$49`)**: https://buy.polar.sh/polar_cl_aVvSk09UTJUH7xuHK78XNv6En7Li6XFvjGvg92V2XPQ
> - **Team SOC 2 CC6.1 Pack (`$99`)**: https://buy.polar.sh/polar_cl_BhABroe9RZfE3dFfmO520Plj3qURLZp6IkR3v1hRPrs

---

## 1. Show HN (J+1)

- **Title (`72 chars <= 80`)**:
  `Show HN: LeastProof – 0-upload browser AWS IAM & Terraform SOC 2 auditor`
- **URL**: `https://leastproof.oriancy.com/`
- **Author First Comment (Honest, Anti-Hype, FOSS-Respectful)**:

> Hi HN,
>
> Checkov (Python) and Trivy (Go) are great open-source IaC scanners, and we use them too. The gap we kept hitting during fast PR reviews — especially on AI-generated Terraform (`*.tf`) and IAM JSON from Cursor/Claude/Copilot — was wanting a quick **0-upload browser auditor** where you can drop an IAM policy + Terraform stack without installing a 150 MB Python runtime, without wiring AWS credentials, and without pasting production ARNs into a third-party SaaS.
>
> So I built **LeastProof** (`https://leastproof.oriancy.com/`):
>
> - **100% client-side, 0 bytes uploaded**: Open DevTools Network and run any of the 3 built-in samples (or drop local `.tf` / `.json` files) — you will see `0` network requests during scans.
> - **36 deterministic rules (`IAM001–IAM018` + `TF001–TF018`)**: Catches `Action: "*"`, `iam:PassRole` + compute escalation without `iam:PassedToService`, direct IAM self-escalation (`CreatePolicyVersion`, `AttachRolePolicy`, `PutRolePolicy`, `lambda:UpdateFunctionCode`), GitHub Actions OIDC trust policies missing `token.actions.githubusercontent.com:sub`, cross-account `sts:AssumeRole` without `ExternalId`, `0.0.0.0/0` on SSH/RDP/Postgres/MySQL/Redis/MongoDB, public RDS, S3 buckets missing `public_access_block`/SSE/versioning (correlated across files), EC2 IMDSv1, unrotated KMS keys, CloudTrail gaps, and `< TLS 1.2` ALB/CloudFront listeners.
> - **Actionable output**: Generates a blast-radius summary, least-privilege patch diff, and signed SHA-256 JSON summary for free with zero login/email-gate.
>
> The MIT core engine & CLI are open source on GitHub (`https://github.com/sebastienborne42/leastproof`). For small AWS teams preparing SOC 2 CC6.1 / CIS AWS v5.0 audits who don't want $3k–$18k+/yr CSPM subscriptions, there's also an optional one-time (`$49` Solo / `$99` Team) zero-dependency single-file Node.js CLI (`leastproof-cli`, 68 KB) that scans full repos and exports SARIF 2.1.0, an auditor Markdown dossier, formula-safe CSV, and a `MANIFEST.sha256`.
>
> Feedback on false positives, missing Terraform/IAM escalation paths, or HCL edge cases is very welcome.

---

## 2. r/aws (J+3)

- **Title**:
  `Built a 0-upload browser auditor for AWS IAM JSON & Terraform (*.tf) — catches iam:PassRole escalation, unscoped GitHub OIDC sub, kms:Decrypt on * & CIS AWS v5.0 gaps`
- **Body**:

> We kept reviewing AI-assisted AWS IAM JSON policies and Terraform modules that looked fine at a glance until you noticed missing `token.actions.githubusercontent.com:sub` on a GitHub OIDC trust policy, `iam:PassRole` on `*` next to Lambda, or an S3 bucket without `aws_s3_bucket_public_access_block`.
>
> Because nobody wants to paste internal ARNs into a random web SaaS, I put together **LeastProof** (`https://leastproof.oriancy.com/`):
>
> - Runs **100% locally in your browser** (verifiable `0` network requests in DevTools, no AWS credentials needed).
> - **18 IAM rules (`IAM001–IAM018`)** covering wildcards, `iam:PassRole` escalation, direct IAM mutation actions, public `Principal: "*"`, GitHub OIDC `sub`, `sts:ExternalId`, `NotAction`/`NotResource`, `kms:Decrypt` on `*`, destructive deletes, `aws:SecureTransport`, MFA, `permissions_boundary`, and password policy.
> - **18 Terraform rules (`TF001–TF018`)** with cross-file correlation (S3 ↔ Public Access Block / SSE / Versioning, VPC ↔ Flow Logs), plus SG `0.0.0.0/0` admin/DB ports, RDS public/encryption/deletion protection, EC2 IMDSv2, EBS, KMS rotation, CloudTrail, TLS 1.2+, CloudWatch KMS, and Lambda env secrets.
> - Includes 3 one-click samples (including a hardened SOC 2 CC6.1 baseline with 0 findings) + copyable remediation diffs + SHA-256 JSON export for free (no login).
>
> Full IAM rule list: `https://leastproof.oriancy.com/aws-iam-policy-auditor.html`
> Happy to hear which AWS IAM edge cases you'd want added next.

---

## 3. r/terraform (J+4)

- **Title**:
  `Zero-upload browser Terraform (*.tf) security scanner with cross-file S3/VPC correlation + copyable least-privilege diffs`
- **Body**:

> If you want a fast sanity check on a Terraform module (`*.tf`) without installing Python/Checkov locally or sending HCL to a third-party server, I built a client-side HCL + IAM auditor: `https://leastproof.oriancy.com/`
>
> What makes it useful for day-to-day Terraform reviews:
> 1. **Cross-file correlation** — drop `storage.tf` and `security.tf` together and it links `aws_s3_bucket` with `aws_s3_bucket_public_access_block`, `aws_s3_bucket_server_side_encryption_configuration`, and `aws_s3_bucket_versioning` (and `aws_vpc` with `aws_flow_log`) without false positives.
> 2. **Audits embedded IAM inside HCL** — parses `jsonencode({...})`, `<<EOF` heredocs, and `data "aws_iam_policy_document"` blocks against all 18 IAM escalation/trust rules.
> 3. **18 Terraform AWS checks (`TF001–TF018`)** mapped to SOC 2 CC6.1, CIS AWS v5.0, and ISO 27001 (`https://leastproof.oriancy.com/terraform-security-scanner.html`).
> 4. **0 bytes uploaded** (everything executes in a 63 KB local JS bundle).
>
> Curious how it handles your real modules — let me know if any HCL syntax triggers a false positive.

---

## 4. r/devops (J+6)

- **Title**:
  `Passing SOC 2 CC6.1 on AWS IAM & Terraform without $18k/yr CSPM tools: 36 deterministic checks + free 0-upload browser scanner`
- **Body**:

> Small engineering teams (5–50 devs on AWS) preparing for SOC 2 Type I/II (`CC6.1`) usually hit a sharp pricing cliff: free OSS CLIs (`Checkov` / `Trivy`) give raw findings without auditor packaging, while commercial CSPM/IaC platforms (`Prowler Cloud`, `Snyk IaC`, `Prisma Cloud`, `Wiz`) jump straight to `$3k–$150k/yr`.
>
> I built **LeastProof** (`https://leastproof.oriancy.com/`) to bridge that gap:
> - **Free 0-upload browser scanner**: 36 deterministic AWS IAM + Terraform checks (`IAM001–IAM018`, `TF001–TF018`), blast-radius summary, remediation diffs, and SHA-256 JSON export with zero login.
> - **Optional one-time local CLI (`$49` Solo / `$99` Team)**: 68 KB single-file Node.js CLI with 0 runtime npm dependencies that outputs **SARIF 2.1.0** (GitHub Code Scanning), an **Auditor Markdown Dossier** mapped to SOC 2 CC6.1 / CIS AWS v5.0 / ISO 27001, formula-safe CSV, and a verifiable `MANIFEST.sha256`.
>
> If you've been through a SOC 2 CC6.1 audit on AWS recently, what evidence format did your auditor ask for most?

---

## 5. r/netsec (J+8)

- **Title**:
  `Deterministic static detection of AWS IAM privilege-escalation paths (PassRole, unscoped GitHub OIDC sub, NotAction, PolicyVersion) in 0-upload client-side JS`
- **Body**:

> Sharing a lightweight, purely static, zero-upload AWS IAM + Terraform auditor (`https://leastproof.oriancy.com/`) focused on high-signal privilege escalation and cloud perimeter misconfigurations:
>
> - **IAM escalation & trust rules (`IAM001–IAM018`)**: `Action: "*"` / service wildcards, `iam:PassRole` on `*` or paired with Lambda/EC2/ECS/Glue without `iam:PassedToService`, direct IAM mutation escalation (`iam:CreatePolicyVersion`, `iam:AttachRolePolicy`, `iam:PutRolePolicy`, `iam:UpdateAssumeRolePolicy`, `lambda:UpdateFunctionCode`), `Principal: "*"` without `aws:PrincipalOrgID`/`aws:SourceArn`, GitHub Actions OIDC missing `token.actions.githubusercontent.com:sub` (or wildcard `repo:*`), Confused Deputy `sts:AssumeRole` without `sts:ExternalId`, and `Effect: Allow` + `NotAction`/`NotResource`.
> - **Terraform AWS perimeter & crypto rules (`TF001–TF018`)**: Hardcoded `AKIA` keys/passwords, SG `0.0.0.0/0` / `::/0` on 22/3389/DB/all ports, public RDS, S3 public ACL/missing PAB/SSE/versioning, EC2 IMDSv1 (SSRF credential theft), unencrypted EBS, non-rotating KMS keys, CloudTrail gaps, `< TLS 1.2` ALB/CloudFront, and plaintext Lambda env secrets.
> - **Strict CSP + 0-telemetry**: `connect-src` is locked down and scanning sends 0 bytes over the network.
>
> Rule catalog: `https://leastproof.oriancy.com/aws-iam-policy-auditor.html` & `https://leastproof.oriancy.com/terraform-security-scanner.html`. Would appreciate technical critique on rule precision and missed escalation primitives.

---

## 6. Decision Thresholds — Kill / Park / Scale (`N=300` / `N=600`)

| Gate / Qualified Traffic | **KILL** (Archive / Zero Ongoing Effort) | **PARK** (0 €/mo Passive SEO Autopilot) | **SCALE** (80% Exploit + V2 Expansion) |
|---|---|---|---|
| **Gate 1 — `N = 300` qualified visitors** *(or J+30)* | `< 15%` scanner execution rate **AND** `0` Polar checkout clicks across HN + Reddit posts. | `>= 25%` scanner usage + `>= 10` Polar checkout clicks, but `0–1` sale (`< $50` gross) → test Oriancy SOC 2 Bundle (`RunnerProof + LeastProof`), then park in passive SEO. | `>= 3` sales (`>= $147` gross, `>= 1.0%` conv.) **OR** `>= 2` Team `$99` sales (`>= $198` gross) with positive technical feedback. |
| **Gate 2 — `N = 600` qualified visitors** *(or J+60)* | `0` cumulative sales despite 1 positioning/copy iteration → **KILL** (keep `0 €` static site as passive asset, remove from active backlog). | `$49–$399` cumulative (`1–5` sales) with growing organic SEO/GEO impressions → **PARK** (`0 €` infra, 1 annual CIS AWS rule refresh). | `>= $400/mo` run-rate (e.g. 4 Solo + 2 Team or 5 Team) → **SCALE**: ship V2 SEO pages (`/checkov-trivy-vs-leastproof/`, `/github-actions-aws-oidc-trust-policy-security/`), GCP IAM / Azure RBAC Terraform rules, and Oriancy SOC 2 Suite bundle (`$179`). |
