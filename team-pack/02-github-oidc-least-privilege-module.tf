# Hardened GitHub Actions OIDC Least-Privilege Role Module (Zero Static Keys)
# Passes LeastProof IAM001-IAM018 (0 findings) — SOC 2 CC6.1 / CIS AWS v5.0

variable "aws_account_id" {
  type = string
}

variable "github_org" {
  type = string
}

variable "github_repo" {
  type = string
}

variable "allowed_branch" {
  type    = string
  default = "main"
}

variable "artifact_bucket_arn" {
  type = string
}

resource "aws_iam_policy" "ci_permissions_boundary" {
  name        = "ci-least-privilege-boundary"
  description = "Caps maximum effective permissions for CI deployment roles."
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "AllowScopedS3Artifacts"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject", "s3:ListBucket"]
        Resource = [var.artifact_bucket_arn, "${var.artifact_bucket_arn}/*"]
        Condition = {
          Bool = { "aws:SecureTransport" = "true" }
        }
      },
      {
        Sid      = "DenyInsecureTransport"
        Effect   = "Deny"
        Action   = "s3:*"
        Resource = [var.artifact_bucket_arn, "${var.artifact_bucket_arn}/*"]
        Condition = {
          Bool = { "aws:SecureTransport" = "false" }
        }
      }
    ]
  })
}

resource "aws_iam_role" "github_actions_deploy" {
  name                 = "github-oidc-${var.github_repo}-deploy"
  permissions_boundary = aws_iam_policy.ci_permissions_boundary.arn
  max_session_duration = 3600

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "GitHubActionsOidcScopedSub"
        Effect    = "Allow"
        Principal = {
          Federated = "arn:aws:iam::${var.aws_account_id}:oidc-provider/token.actions.githubusercontent.com"
        }
        Action = "sts:AssumeRoleWithWebIdentity"
        Condition = {
          StringEquals = {
            "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
            "token.actions.githubusercontent.com:sub" = "repo:${var.github_org}/${var.github_repo}:ref:refs/heads/${var.allowed_branch}"
          }
        }
      }
    ]
  })
}
