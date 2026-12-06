import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import core from "../dist/core.cjs";

const { auditContent, EXAMPLES } = core;

function ruleIds(content, filename = "policy.json") {
  return new Set(auditContent(content, filename).findings.map((f) => f.ruleId));
}

test("Negative IAM001: Deny Action '*' on Resource '*' does not trigger IAM001", () => {
  const ids = ruleIds(JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Deny", Action: "*", Resource: "*" }] }));
  assert.ok(!ids.has("IAM001"));
});

test("Negative IAM002: Scoped s3:GetObject on bucket ARN does not trigger IAM002", () => {
  const ids = ruleIds(JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "s3:GetObject", Resource: "arn:aws:s3:::b/*" }] }));
  assert.ok(!ids.has("IAM002"));
});

test("Negative IAM003: iam:PassRole scoped to role ARN with PassedToService does not trigger IAM003", () => {
  const ids = ruleIds(JSON.stringify({
    Version: "2012-10-17",
    Statement: [{
      Effect: "Allow",
      Action: ["iam:PassRole", "lambda:CreateFunction"],
      Resource: "arn:aws:iam::123456789012:role/worker",
      Condition: { StringEquals: { "iam:PassedToService": "lambda.amazonaws.com" } },
    }],
  }));
  assert.ok(!ids.has("IAM003"));
});

test("Negative IAM004: lambda:UpdateFunctionCode scoped to exact function ARN does not trigger IAM004", () => {
  const ids = ruleIds(JSON.stringify({
    Version: "2012-10-17",
    Statement: [{ Effect: "Allow", Action: "lambda:UpdateFunctionCode", Resource: "arn:aws:lambda:us-east-1:123456789012:function:worker" }],
  }));
  assert.ok(!ids.has("IAM004"));
});

test("Negative IAM005: Principal '*' guarded by aws:PrincipalOrgID does not trigger IAM005", () => {
  const ids = ruleIds(JSON.stringify({
    Version: "2012-10-17",
    Statement: [{
      Effect: "Allow",
      Principal: "*",
      Action: "s3:GetObject",
      Resource: "arn:aws:s3:::org-bucket/*",
      Condition: { StringEquals: { "aws:PrincipalOrgID": "o-1234567890" }, Bool: { "aws:SecureTransport": "true" } },
    }],
  }));
  assert.ok(!ids.has("IAM005"));
});

test("Negative IAM006: GitHub OIDC trust policy with pinned repo sub does not trigger IAM006", () => {
  const ids = ruleIds(JSON.stringify({
    Version: "2012-10-17",
    Statement: [{
      Effect: "Allow",
      Principal: { Federated: "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" },
      Action: "sts:AssumeRoleWithWebIdentity",
      Condition: {
        StringEquals: {
          "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
          "token.actions.githubusercontent.com:sub": "repo:oriancy/leastproof:ref:refs/heads/main",
        },
      },
    }],
  }));
  assert.ok(!ids.has("IAM006"));
});

test("Negative IAM007: Cross-account sts:AssumeRole with sts:ExternalId does not trigger IAM007", () => {
  const ids = ruleIds(JSON.stringify({
    Version: "2012-10-17",
    Statement: [{
      Effect: "Allow",
      Principal: { AWS: "arn:aws:iam::999999999999:root" },
      Action: "sts:AssumeRole",
      Condition: { StringEquals: { "sts:ExternalId": "ext-unique-991" } },
    }],
  }));
  assert.ok(!ids.has("IAM007"));
});

test("Negative IAM008: Effect Deny with NotAction does not trigger IAM008", () => {
  const ids = ruleIds(JSON.stringify({
    Version: "2012-10-17",
    Statement: [{ Effect: "Deny", NotAction: ["iam:*"], Resource: "*" }],
  }));
  assert.ok(!ids.has("IAM008"));
});

test("Negative IAM009: Custom least-privilege role attachment does not trigger IAM009", () => {
  const ids = ruleIds(`resource "aws_iam_role_policy_attachment" "ok" { role = "app"; policy_arn = "arn:aws:iam::123456789012:policy/AppReadOnly" }`, "iam.tf");
  assert.ok(!ids.has("IAM009"));
});

test("Negative IAM010: Group policy attachment does not trigger IAM010", () => {
  const ids = ruleIds(`resource "aws_iam_group_policy_attachment" "ok" { group = "devs"; policy_arn = "arn:aws:iam::123456789012:policy/ReadOnly" }`, "iam.tf");
  assert.ok(!ids.has("IAM010"));
});

test("Negative IAM012: kms:Decrypt scoped to specific key ARN does not trigger IAM012", () => {
  const ids = ruleIds(JSON.stringify({
    Version: "2012-10-17",
    Statement: [{ Effect: "Allow", Action: "kms:Decrypt", Resource: "arn:aws:kms:us-east-1:123456789012:key/abc" }],
  }));
  assert.ok(!ids.has("IAM012"));
});

test("Negative IAM013: Destructive action scoped to exact ARN with MFA does not trigger IAM013", () => {
  const ids = ruleIds(JSON.stringify({
    Version: "2012-10-17",
    Statement: [{
      Effect: "Allow",
      Action: "s3:DeleteBucket",
      Resource: "arn:aws:s3:::ephemeral-scratch-bucket",
      Condition: { Bool: { "aws:MultiFactorAuthPresent": "true" } },
    }],
  }));
  assert.ok(!ids.has("IAM013"));
});

test("Negative IAM014: S3 policy with companion Deny SecureTransport=false does not trigger IAM014", () => {
  const ids = ruleIds(JSON.stringify({
    Version: "2012-10-17",
    Statement: [
      { Effect: "Allow", Action: "s3:GetObject", Resource: "arn:aws:s3:::prod/*" },
      { Effect: "Deny", Action: "s3:*", Resource: "arn:aws:s3:::prod/*", Condition: { Bool: { "aws:SecureTransport": "false" } } },
    ],
  }));
  assert.ok(!ids.has("IAM014"));
});

test("Negative IAM015: Human user AssumeRole with MFA present does not trigger IAM015", () => {
  const ids = ruleIds(JSON.stringify({
    Version: "2012-10-17",
    Statement: [{
      Effect: "Allow",
      Principal: { AWS: "arn:aws:iam::123456789012:user/admin" },
      Action: "sts:AssumeRole",
      Condition: { Bool: { "aws:MultiFactorAuthPresent": "true" } },
    }],
  }));
  assert.ok(!ids.has("IAM015"));
});

test("Negative IAM017: aws_iam_role with permissions_boundary and max_session_duration = 3600 is clean", () => {
  const ids = ruleIds(`resource "aws_iam_role" "clean" { name = "ok"\n permissions_boundary = aws_iam_policy.b.arn\n max_session_duration = 3600 }`, "role.tf");
  assert.ok(!ids.has("IAM017"));
});

test("Negative TF001: Commented AKIA example and var.db_password do not trigger TF001", () => {
  const ids = ruleIds(`
# Example only: AKIAIOSFODNN7EXAMPLE
resource "aws_db_instance" "ok" {
  password                = var.db_password
  publicly_accessible     = false
  storage_encrypted       = true
  deletion_protection     = true
  backup_retention_period = 14
}
`, "db.tf");
  assert.ok(!ids.has("TF001"));
});

test("Negative TF002: SSH restricted to private VPN CIDR 10.0.0.0/8 does not trigger TF002", () => {
  const ids = ruleIds(`resource "aws_security_group" "vpn" { ingress { from_port = 22\n to_port = 22\n protocol = "tcp"\n cidr_blocks = ["10.0.0.0/8"] } }`, "sg.tf");
  assert.ok(!ids.has("TF002"));
});

test("Negative TF003: Postgres 5432 restricted to private CIDR 10.20.0.0/16 does not trigger TF003", () => {
  const ids = ruleIds(`resource "aws_security_group" "db" { ingress { from_port = 5432\n to_port = 5432\n protocol = "tcp"\n cidr_blocks = ["10.20.0.0/16"] } }`, "sg.tf");
  assert.ok(!ids.has("TF003"));
});

test("Negative TF004: HTTPS port 443 open to 0.0.0.0/0 does not trigger TF002/TF003/TF004", () => {
  const ids = ruleIds(`resource "aws_security_group" "alb" { ingress { from_port = 443\n to_port = 443\n protocol = "tcp"\n cidr_blocks = ["0.0.0.0/0"] } }`, "sg.tf");
  assert.equal(ids.size, 0);
});

test("Negative TF006: Private S3 ACL does not trigger TF006", () => {
  const ids = ruleIds(`resource "aws_s3_bucket_acl" "priv" { bucket = "x"\n acl = "private" }`, "s3.tf");
  assert.ok(!ids.has("TF006"));
});

test("Negative TF010: Encrypted aws_ebs_volume does not trigger TF010", () => {
  const ids = ruleIds(`resource "aws_ebs_volume" "enc" { availability_zone = "us-east-1a"\n size = 20\n encrypted = true }`, "ebs.tf");
  assert.ok(!ids.has("TF010"));
});

test("Negative TF011: KMS key with enable_key_rotation = true does not trigger TF011", () => {
  const ids = ruleIds(`resource "aws_kms_key" "ok" { enable_key_rotation = true }`, "kms.tf");
  assert.ok(!ids.has("TF011"));
});

test("Negative TF012: Multi-region CloudTrail with log validation enabled is clean", () => {
  const ids = ruleIds(`resource "aws_cloudtrail" "ok" { enable_logging = true\n is_multi_region_trail = true\n enable_log_file_validation = true }`, "trail.tf");
  assert.ok(!ids.has("TF012"));
});

test("Negative TF013: HTTP listener redirecting to HTTPS and CloudFront TLSv1.2_2021 are clean", () => {
  const ids = ruleIds(`
resource "aws_lb_listener" "http_redirect" {
  protocol = "HTTP"
  default_action {
    type = "redirect"
    redirect { protocol = "HTTPS" }
  }
}
resource "aws_cloudfront_distribution" "cdn" {
  viewer_certificate { minimum_protocol_version = "TLSv1.2_2021" }
}
`, "tls.tf");
  assert.ok(!ids.has("TF013"));
});

test("Negative TF016: CloudWatch Log Group with kms_key_id and retention_in_days is clean", () => {
  const ids = ruleIds(`resource "aws_cloudwatch_log_group" "ok" { name = "/aws/ok"\n kms_key_id = aws_kms_key.k.arn\n retention_in_days = 90 }`, "logs.tf");
  assert.ok(!ids.has("TF016"));
});

test("Negative TF018: Lambda with kms_key_arn and non-secret env vars is clean", () => {
  const ids = ruleIds(`
resource "aws_lambda_function" "clean" {
  function_name = "worker"
  kms_key_arn   = aws_kms_key.k.arn
  environment {
    variables = {
      LOG_LEVEL = "info"
      REGION    = "us-east-1"
    }
  }
}
`, "lambda.tf");
  assert.ok(!ids.has("TF018"));
});

test("Heredoc IAM policy inside Terraform aws_iam_policy is parsed and audited", () => {
  const ids = ruleIds(`
resource "aws_iam_policy" "heredoc_bad" {
  name = "bad"
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "iam:PassRole",
      "Resource": "*"
    }
  ]
}
EOF
}
`, "heredoc.tf");
  assert.ok(ids.has("IAM003"));
});

test("CLI exits with code 1 on vulnerable fixture and code 3 when Pro format requested without license", () => {
  const cliPath = path.resolve("dist/cli.js");
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "leastproof-cli-exit-"));
  try {
    const badFile = path.join(tmpDir, "vuln.tf");
    fs.writeFileSync(badFile, EXAMPLES[1].content, "utf8");

    let exit1 = 0;
    try {
      execFileSync("node", [cliPath, "audit", badFile, "--format", "json"], { stdio: "pipe" });
    } catch (e) {
      exit1 = e.status;
    }
    assert.equal(exit1, 1);

    let exit3 = 0;
    try {
      execFileSync("node", [cliPath, "audit", badFile, "--format", "sarif"], {
        stdio: "pipe",
        env: { ...process.env, HOME: tmpDir, LEASTPROOF_LICENSE_KEY: "" },
      });
    } catch (e) {
      exit3 = e.status;
    }
    assert.equal(exit3, 3);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
