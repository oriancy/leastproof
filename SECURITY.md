# Security Policy — LeastProof

## Zero-Egress Architecture Guarantee

LeastProof is engineered as a **100% local, zero-telemetry static analyzer** (36 deterministic AWS IAM & Terraform rules (IAM001–IAM018, TF001–TF018)):

- **No source code, manifests, policies, or workflow files ever leave your machine or browser.**
- **Zero runtime npm dependencies** in the scanner core.
- Optional Pro/Team license keys validate solely against Polar.sh's public Customer Portal API (`POST https://api.polar.sh/v1/customer-portal/license-keys/validate`) with a 14-day offline grace period.
- Full security posture & CSP details: [oriancy.com/security.html](https://oriancy.com/security.html)

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.0.x` (latest `main`) | Yes |
| Older versions | No |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

1. Use **GitHub Private Vulnerability Reporting** (*Security → Advisories → Report a vulnerability*) on `sebastienborne42/leastproof`, **or**
2. Email **support@oriancy.com** with subject `[SECURITY] LeastProof: <short summary>`.

Include:
- Affected component (CLI, GitHub Action, browser scanner, or rule parser) and version.
- Minimal reproduction input and expected vs. actual behavior.
- Potential impact (e.g., ReDoS, parser bypass, false negative on critical rule, CSV/SARIF injection).

### Response SLA

- **Acknowledgement:** within 48 hours.
- **Triage & fix plan:** within 5 business days.
- **Coordinated disclosure:** credit in release notes once patched (unless you prefer anonymity).
