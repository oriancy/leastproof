import assert from "node:assert/strict";
import test from "node:test";
import core from "../dist/core.cjs";

const { auditContent, RULES_CATALOG } = core;

function ruleIds(content, filename = "policy.json") {
  return new Set(auditContent(content, filename).findings.map((f) => f.ruleId));
}

test("Catalog contains exactly 36 rules: IAM001-IAM018 and TF001-TF018", () => {
  assert.equal(RULES_CATALOG.length, 36);
  for (let i = 1; i <= 18; i += 1) {
    const iamId = `IAM${String(i).padStart(3, "0")}`;
    const tfId = `TF${String(i).padStart(3, "0")}`;
    assert.ok(RULES_CATALOG.some((r) => r.id === iamId), `Missing ${iamId}`);
    assert.ok(RULES_CATALOG.some((r) => r.id === tfId), `Missing ${tfId}`);
  }
});

test("IAM001 detects Action '*' on Resource '*'", () => {
  const ids = ruleIds(
    JSON.stringify({
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }],
    }),
  );
  assert.ok(ids.has("IAM001"));
});

test("IAM002 detects dangerous service wildcards (iam:*, s3:*, kms:*) on Resource '*'", () => {
  const ids = ruleIds(
    JSON.stringify({
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Action: ["s3:*", "kms:*"], Resource: "*" }],
    }),
  );
  assert.ok(ids.has("IAM002"));
});

test("IAM003 detects iam:PassRole on '*' and paired with lambda without PassedToService", () => {
  const ids1 = ruleIds(
    JSON.stringify({
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Action: "iam:PassRole", Resource: "*" }],
    }),
  );
  assert.ok(ids1.has("IAM003"));

  const ids2 = ruleIds(
    JSON.stringify({
      Version: "2012-10-17",
      Statement: [
        {
          Effect: "Allow",
          Action: ["iam:PassRole", "lambda:CreateFunction"],
          Resource: "arn:aws:iam::123456789012:role/worker",
        },
      ],
    }),
  );
  assert.ok(ids2.has("IAM003"));
});

test("IAM004 detects direct privilege-escalation actions (CreatePolicyVersion, AttachRolePolicy, PutRolePolicy, UpdateFunctionCode)", () => {
  const ids = ruleIds(
    JSON.stringify({
      Version: "2012-10-17",
      Statement: [
        {
          Effect: "Allow",
          Action: ["iam:CreatePolicyVersion", "iam:AttachRolePolicy", "iam:PutRolePolicy", "lambda:UpdateFunctionCode"],
          Resource: "*",
        },
      ],
    }),
  );
  assert.ok(ids.has("IAM004"));
});

test("IAM005 detects public Principal '*' without Condition guard", () => {
  const ids = ruleIds(
    JSON.stringify({
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Principal: "*", Action: "sts:AssumeRole" }],
    }),
    "trust.json",
  );
  assert.ok(ids.has("IAM005"));
});

test("IAM006 detects GitHub Actions OIDC trust policy missing sub or wildcard repo:*", () => {
  const missingSub = ruleIds(
    JSON.stringify({
      Version: "2012-10-17",
      Statement: [
        {
          Effect: "Allow",
          Principal: { Federated: "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" },
          Action: "sts:AssumeRoleWithWebIdentity",
          Condition: { StringEquals: { "token.actions.githubusercontent.com:aud": "sts.amazonaws.com" } },
        },
      ],
    }),
    "oidc-trust.json",
  );
  assert.ok(missingSub.has("IAM006"));

  const wildcardSub = ruleIds(
    JSON.stringify({
      Version: "2012-10-17",
      Statement: [
        {
          Effect: "Allow",
          Principal: { Federated: "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" },
          Action: "sts:AssumeRoleWithWebIdentity",
          Condition: { StringLike: { "token.actions.githubusercontent.com:sub": "repo:*" } },
        },
      ],
    }),
    "oidc-trust.json",
  );
  assert.ok(wildcardSub.has("IAM006"));
});

test("IAM007 detects sts:AssumeRole without ExternalId/Condition", () => {
  const ids = ruleIds(
    JSON.stringify({
      Version: "2012-10-17",
      Statement: [
        {
          Effect: "Allow",
          Principal: { AWS: "arn:aws:iam::999999999999:root" },
          Action: "sts:AssumeRole",
        },
      ],
    }),
    "cross-account.json",
  );
  assert.ok(ids.has("IAM007"));
});

test("IAM008 detects Allow + NotAction and Allow + NotResource", () => {
  const idsA = ruleIds(
    JSON.stringify({
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", NotAction: "iam:*", Resource: "arn:aws:s3:::my-bucket/*" }],
    }),
  );
  assert.ok(idsA.has("IAM008"));

  const idsR = ruleIds(
    JSON.stringify({
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Action: "s3:GetObject", NotResource: "arn:aws:s3:::secret/*" }],
    }),
  );
  assert.ok(idsR.has("IAM008"));
});

test("IAM009 detects AdministratorAccess attachment in Terraform", () => {
  const ids = ruleIds(
    `resource "aws_iam_role_policy_attachment" "bad" {
      role       = "app"
      policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
    }`,
    "iam.tf",
  );
  assert.ok(ids.has("IAM009"));
});

test("IAM010 detects policy attached directly to aws_iam_user", () => {
  const ids = ruleIds(
    `resource "aws_iam_user_policy_attachment" "direct" {
      user       = "alice"
      policy_arn = "arn:aws:iam::123456789012:policy/ReadOnly"
    }`,
    "iam.tf",
  );
  assert.ok(ids.has("IAM010"));
});

test("IAM011 detects static aws_iam_access_key provisioning", () => {
  const ids = ruleIds(
    `resource "aws_iam_access_key" "legacy" {
      user = "ci-bot"
    }`,
    "iam.tf",
  );
  assert.ok(ids.has("IAM011"));
});

test("IAM012 detects kms:Decrypt and secretsmanager:GetSecretValue on '*'", () => {
  const ids = ruleIds(
    JSON.stringify({
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Action: ["kms:Decrypt", "secretsmanager:GetSecretValue"], Resource: "*" }],
    }),
  );
  assert.ok(ids.has("IAM012"));
});

test("IAM013 detects unrestricted destructive actions on '*'", () => {
  const ids = ruleIds(
    JSON.stringify({
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Action: ["ec2:DeleteVolume", "rds:DeleteDBInstance", "s3:DeleteBucket"], Resource: "*" }],
    }),
  );
  assert.ok(ids.has("IAM013"));
});

test("IAM014 detects S3 data policy missing aws:SecureTransport", () => {
  const ids = ruleIds(
    JSON.stringify({
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Action: "s3:GetObject", Resource: "arn:aws:s3:::prod-bucket/*" }],
    }),
  );
  assert.ok(ids.has("IAM014"));
});

test("IAM015 detects missing aws:MultiFactorAuthPresent on human AssumeRole / org admin", () => {
  const ids = ruleIds(
    JSON.stringify({
      Version: "2012-10-17",
      Statement: [
        {
          Effect: "Allow",
          Principal: { AWS: "arn:aws:iam::123456789012:user/admin" },
          Action: "sts:AssumeRole",
        },
      ],
    }),
    "trust.json",
  );
  assert.ok(ids.has("IAM015"));
});

test("IAM016 detects legacy/missing Version and bulk data read on '*'", () => {
  const idsLegacy = ruleIds(
    JSON.stringify({
      Version: "2008-10-17",
      Statement: [{ Effect: "Allow", Action: "sqs:SendMessage", Resource: "arn:aws:sqs:us-east-1:123456789012:q" }],
    }),
  );
  assert.ok(idsLegacy.has("IAM016"));

  const idsBulk = ruleIds(
    JSON.stringify({
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Action: "dynamodb:Scan", Resource: "*" }],
    }),
  );
  assert.ok(idsBulk.has("IAM016"));
});

test("IAM017 detects aws_iam_role missing permissions_boundary or excessive max_session_duration", () => {
  const ids = ruleIds(
    `resource "aws_iam_role" "worker" {
      name                 = "worker"
      max_session_duration = 7200
    }`,
    "role.tf",
  );
  assert.ok(ids.has("IAM017"));
});

test("IAM018 detects weak aws_iam_account_password_policy", () => {
  const ids = ruleIds(
    `resource "aws_iam_account_password_policy" "strict" {
      minimum_password_length      = 8
      require_symbols              = false
      require_numbers              = true
      require_uppercase_characters = true
      require_lowercase_characters = true
    }`,
    "password.tf",
  );
  assert.ok(ids.has("IAM018"));
});

test("Hardened least-privilege IAM JSON policy produces 0 findings (0 false positives)", () => {
  const hardenedIam = JSON.stringify({
    Version: "2012-10-17",
    Statement: [
      {
        Sid: "ScopedS3UploadsWithTLS",
        Effect: "Allow",
        Action: ["s3:GetObject", "s3:PutObject"],
        Resource: "arn:aws:s3:::acme-prod-artifacts/releases/*",
        Condition: {
          Bool: { "aws:SecureTransport": "true" },
        },
      },
      {
        Sid: "ScopedKmsDecrypt",
        Effect: "Allow",
        Action: ["kms:Decrypt"],
        Resource: "arn:aws:kms:us-east-1:123456789012:key/11111111-2222-3333-4444-555555555555",
        Condition: {
          StringEquals: { "kms:ViaService": "s3.us-east-1.amazonaws.com" },
        },
      },
      {
        Sid: "ScopedPassRoleForLambda",
        Effect: "Allow",
        Action: ["iam:PassRole"],
        Resource: "arn:aws:iam::123456789012:role/app-lambda-exec",
        Condition: {
          StringEquals: { "iam:PassedToService": "lambda.amazonaws.com" },
        },
      },
    ],
  });
  const report = auditContent(hardenedIam, "hardened-iam.json");
  assert.equal(report.counts.total, 0);
  assert.equal(report.score, 100);
  assert.equal(report.grade, "A");
});

test("Hardened Terraform data.aws_iam_policy_document & password policy produce 0 findings", () => {
  const tf = `
resource "aws_iam_account_password_policy" "strict" {
  minimum_password_length      = 16
  require_lowercase_characters = true
  require_uppercase_characters = true
  require_numbers              = true
  require_symbols              = true
}

data "aws_iam_policy_document" "github_oidc" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = ["arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:oriancy/app:ref:refs/heads/main"]
    }
  }
}
`;
  const report = auditContent(tf, "hardened-iam.tf");
  assert.equal(report.counts.total, 0);
});
