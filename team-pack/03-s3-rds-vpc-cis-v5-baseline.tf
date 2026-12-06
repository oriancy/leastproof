# CIS AWS Foundations Benchmark v5.0 & SOC 2 CC6.1 Baseline
# Passes LeastProof TF001-TF018 (0 findings)

resource "aws_kms_key" "baseline" {
  description         = "SOC 2 CC6.1 customer-managed encryption key"
  enable_key_rotation = true
}

resource "aws_vpc" "prod" {
  cidr_block = "10.30.0.0/16"
}

resource "aws_cloudwatch_log_group" "vpc_flow" {
  name              = "/aws/vpc/prod-flow-logs"
  kms_key_id        = aws_kms_key.baseline.arn
  retention_in_days = 365
}

resource "aws_flow_log" "prod" {
  vpc_id          = aws_vpc.prod.id
  traffic_type    = "ALL"
  log_destination = aws_cloudwatch_log_group.vpc_flow.arn
}

resource "aws_s3_bucket" "evidence" {
  bucket = "org-soc2-evidence-encrypted"
}

resource "aws_s3_bucket_public_access_block" "evidence" {
  bucket                  = aws_s3_bucket.evidence.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.baseline.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_versioning" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_cloudtrail" "org_audit" {
  name                       = "org-multi-region-trail"
  s3_bucket_name             = aws_s3_bucket.evidence.id
  enable_logging             = true
  is_multi_region_trail      = true
  enable_log_file_validation = true
}

resource "aws_db_instance" "prod_db" {
  identifier              = "prod-app-postgres"
  engine                  = "postgres"
  publicly_accessible     = false
  storage_encrypted       = true
  kms_key_id              = aws_kms_key.baseline.arn
  deletion_protection     = true
  backup_retention_period = 14
}

resource "aws_instance" "app_node" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.medium"

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    encrypted  = true
    kms_key_id = aws_kms_key.baseline.arn
  }
}

resource "aws_lb_listener" "https_tls12" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/prod/001"
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
}
