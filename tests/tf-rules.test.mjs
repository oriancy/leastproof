import assert from "node:assert/strict";
import test from "node:test";
import core from "../dist/core.cjs";

const { auditContent, auditFiles, EXAMPLES } = core;

function tfRuleIds(hcl, filename = "main.tf") {
  return new Set(auditContent(hcl, filename).findings.map((f) => f.ruleId));
}

test("TF001 detects hardcoded AWS AKIA access key and plaintext RDS password", () => {
  const idsKey = tfRuleIds(`
provider "aws" {
  access_key = "AKIAIOSFODNN7EXAMPLE"
}
`);
  assert.ok(idsKey.has("TF001"));

  const idsPwd = tfRuleIds(`
resource "aws_db_instance" "db" {
  password                = "SuperSecretProdPwd99!"
  publicly_accessible     = false
  storage_encrypted       = true
  deletion_protection     = true
  backup_retention_period = 14
}
`);
  assert.ok(idsPwd.has("TF001"));
});

test("TF002 detects Security Group opening SSH (22) and RDP (3389) to 0.0.0.0/0 and ::/0", () => {
  const idsSsh = tfRuleIds(`
resource "aws_security_group" "ssh" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`);
  assert.ok(idsSsh.has("TF002"));

  const idsRdp = tfRuleIds(`
resource "aws_vpc_security_group_ingress_rule" "rdp" {
  from_port   = 3389
  to_port     = 3389
  ip_protocol = "tcp"
  cidr_ipv6   = "::/0"
}
`);
  assert.ok(idsRdp.has("TF002"));
});

test("TF003 detects Security Group opening database/cache ports (5432, 3306, 6379, 27017) to 0.0.0.0/0", () => {
  for (const port of [5432, 3306, 6379, 27017]) {
    const ids = tfRuleIds(`
resource "aws_security_group" "db" {
  ingress {
    from_port   = ${port}
    to_port     = ${port}
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`);
    assert.ok(ids.has("TF003"), `Expected TF003 for port ${port}`);
  }
});

test("TF004 detects Security Group allowing all ports/protocol -1 to 0.0.0.0/0", () => {
  const ids = tfRuleIds(`
resource "aws_security_group" "wide_open" {
  ingress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`);
  assert.ok(ids.has("TF004"));
});

test("TF005 detects RDS publicly_accessible = true", () => {
  const ids = tfRuleIds(`
resource "aws_db_instance" "pub" {
  publicly_accessible     = true
  storage_encrypted       = true
  deletion_protection     = true
  backup_retention_period = 14
}
`);
  assert.ok(ids.has("TF005"));
});

test("TF006 detects S3 public ACL and missing Public Access Block", () => {
  const idsAcl = tfRuleIds(`
resource "aws_s3_bucket_acl" "pub" {
  bucket = "x"
  acl    = "public-read"
}
`);
  assert.ok(idsAcl.has("TF006"));

  const idsNoPab = tfRuleIds(`
resource "aws_s3_bucket" "raw" {
  bucket = "raw-bucket"
}
`);
  assert.ok(idsNoPab.has("TF006"));
});

test("TF007 detects RDS storage_encrypted = false or omitted", () => {
  const ids = tfRuleIds(`
resource "aws_db_instance" "plain" {
  publicly_accessible     = false
  storage_encrypted       = false
  deletion_protection     = true
  backup_retention_period = 14
}
`);
  assert.ok(ids.has("TF007"));
});

test("TF008 detects S3 bucket missing SSE encryption", () => {
  const ids = tfRuleIds(`
resource "aws_s3_bucket" "unenc" {
  bucket = "unenc-bucket"
}
resource "aws_s3_bucket_public_access_block" "unenc" {
  bucket                  = aws_s3_bucket.unenc.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
`);
  assert.ok(ids.has("TF008"));
  assert.ok(!ids.has("TF006"));
});

test("TF009 detects EC2 IMDSv1 (missing or optional http_tokens)", () => {
  const ids = tfRuleIds(`
resource "aws_instance" "web" {
  ami           = "ami-123"
  instance_type = "t3.micro"
  metadata_options {
    http_tokens = "optional"
  }
  root_block_device {
    encrypted = true
  }
}
`);
  assert.ok(ids.has("TF009"));
  assert.ok(!ids.has("TF010"));
});

test("TF010 detects unencrypted EBS volume and EC2 root_block_device", () => {
  const idsEbs = tfRuleIds(`
resource "aws_ebs_volume" "data" {
  availability_zone = "us-east-1a"
  size              = 40
  encrypted         = false
}
`);
  assert.ok(idsEbs.has("TF010"));
});

test("TF011 detects KMS key missing enable_key_rotation = true", () => {
  const ids = tfRuleIds(`
resource "aws_kms_key" "main" {
  description         = "no rotation"
  enable_key_rotation = false
}
`);
  assert.ok(ids.has("TF011"));
});

test("TF012 detects CloudTrail disabled, single-region, or missing log validation", () => {
  const ids = tfRuleIds(`
resource "aws_cloudtrail" "audit" {
  name                       = "single-region"
  enable_logging             = false
  is_multi_region_trail      = false
  enable_log_file_validation = false
}
`);
  assert.ok(ids.has("TF012"));
});

test("TF013 detects weak TLS (< 1.2) on ALB listener and CloudFront", () => {
  const idsAlb = tfRuleIds(`
resource "aws_lb_listener" "tls" {
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-2016-08"
}
`);
  assert.ok(idsAlb.has("TF013"));

  const idsCf = tfRuleIds(`
resource "aws_cloudfront_distribution" "cdn" {
  viewer_certificate {
    minimum_protocol_version = "TLSv1.1_2016"
  }
}
`);
  assert.ok(idsCf.has("TF013"));
});

test("TF014 detects RDS missing deletion_protection or low backup_retention_period", () => {
  const ids = tfRuleIds(`
resource "aws_db_instance" "prod" {
  publicly_accessible     = false
  storage_encrypted       = true
  deletion_protection     = false
  backup_retention_period = 1
}
`);
  assert.ok(ids.has("TF014"));
});

test("TF015 detects aws_vpc without aws_flow_log", () => {
  const ids = tfRuleIds(`
resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}
`);
  assert.ok(ids.has("TF015"));
});

test("TF016 detects aws_cloudwatch_log_group missing kms_key_id or retention_in_days", () => {
  const ids = tfRuleIds(`
resource "aws_cloudwatch_log_group" "app" {
  name = "/aws/app/prod"
}
`);
  assert.ok(ids.has("TF016"));
});

test("TF017 detects aws_s3_bucket missing versioning", () => {
  const ids = tfRuleIds(`
resource "aws_s3_bucket" "logs" {
  bucket = "logs-bucket"
}
`);
  assert.ok(ids.has("TF017"));
});

test("TF018 detects aws_lambda_function with plaintext secret env var or missing kms_key_arn", () => {
  const ids = tfRuleIds(`
resource "aws_lambda_function" "api" {
  function_name = "api-handler"
  environment {
    variables = {
      STRIPE_API_KEY = "sk_live_placeholder"
    }
  }
}
`);
  assert.ok(ids.has("TF018"));
});

test("Cross-file Terraform correlation links S3 bucket in storage.tf with PAB/SSE/versioning in security.tf", () => {
  const report = auditFiles([
    {
      name: "storage.tf",
      content: `resource "aws_s3_bucket" "data" { bucket = "acme-data" }`,
    },
    {
      name: "security.tf",
      content: `
resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
resource "aws_s3_bucket_server_side_encryption_configuration" "data" {
  bucket = aws_s3_bucket.data.id
  rule { apply_server_side_encryption_by_default { sse_algorithm = "aws:kms" } }
}
resource "aws_s3_bucket_versioning" "data" {
  bucket = aws_s3_bucket.data.id
  versioning_configuration { status = "Enabled" }
}
`,
    },
  ]);
  assert.equal(report.counts.total, 0);
  assert.equal(report.filesScanned, 2);
});

test("Built-in Examples: vulnerable examples trigger criticals & hardened baseline has 0 findings", () => {
  assert.equal(EXAMPLES.length, 3);
  const iamReport = auditContent(EXAMPLES[0].content, EXAMPLES[0].filename);
  assert.ok(iamReport.counts.CRITICAL >= 4, `Expected >=4 criticals, got ${iamReport.counts.CRITICAL}`);
  assert.ok(iamReport.patches.length >= 1);

  const tfReport = auditContent(EXAMPLES[1].content, EXAMPLES[1].filename);
  assert.ok(tfReport.counts.CRITICAL >= 4, `Expected >=4 criticals, got ${tfReport.counts.CRITICAL}`);
  assert.ok(tfReport.counts.HIGH >= 4, `Expected >=4 highs, got ${tfReport.counts.HIGH}`);
  assert.ok(tfReport.patches.length >= 1);

  const hardenedReport = auditContent(EXAMPLES[2].content, EXAMPLES[2].filename);
  assert.equal(
    hardenedReport.counts.total,
    0,
    `Hardened baseline must have 0 findings, got: ${JSON.stringify(hardenedReport.findings)}`,
  );
  assert.equal(hardenedReport.score, 100);
  assert.equal(hardenedReport.grade, "A");
});
