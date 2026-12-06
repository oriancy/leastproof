import {
  extractNestedBlocks,
  findLineInBody,
  getHclAttr,
  getHclBool,
  getHclNumber,
  getHclStringList,
  type HclBlock,
} from "../engine/hclParser";
import type { Finding } from "../types";
import { RULES_BY_ID } from "./catalog";

export interface TerraformFileContext {
  file: string;
  raw: string;
  blocks: HclBlock[];
}

function makeFinding(
  ruleId: string,
  file: string,
  line: number,
  message: string,
  evidence: string,
  resource?: string,
): Finding {
  const meta = RULES_BY_ID[ruleId];
  return {
    ruleId: meta.id,
    title: meta.title,
    category: meta.category,
    severity: meta.severity,
    file,
    line,
    resource,
    message,
    evidence,
    remediation: meta.remediation,
    compliance: meta.compliance,
  };
}

const ADMIN_PORTS = [22, 3389];
const DB_PORTS = [5432, 3306, 6379, 27017, 9200, 1433];

function isPublicCidr(cidrs: string[]): boolean {
  return cidrs.some((c) => {
    const t = c.trim();
    return t === "0.0.0.0/0" || t === "::/0";
  });
}

function portRangeContains(fromPort: number | null, toPort: number | null, targetPort: number): boolean {
  if (fromPort === null || toPort === null) return false;
  return fromPort <= targetPort && targetPort <= toPort;
}

function referencesResource(attrVal: string | null, resType: string, resName: string): boolean {
  if (!attrVal) return false;
  return (
    attrVal.includes(`${resType}.${resName}.`) ||
    attrVal.includes(`${resType}.${resName}`)
  );
}

const WEAK_ALB_SSL_POLICIES = new Set([
  "ELBSecurityPolicy-2016-08",
  "ELBSecurityPolicy-TLS-1-0-2015-04",
  "ELBSecurityPolicy-TLS-1-1-2017-01",
  "ELBSecurityPolicy-FS-2018-06",
  "ELBSecurityPolicy-FS-1-1-2019-08",
]);

const WEAK_CLOUDFRONT_TLS = new Set([
  "SSLv3",
  "TLSv1",
  "TLSv1_2016",
  "TLSv1.1_2016",
]);

function checkSecurityGroupIngress(
  file: string,
  resLabel: string,
  body: string,
  line: number,
  findings: Finding[],
): void {
  const cidrs = [
    ...getHclStringList(body, "cidr_blocks"),
    ...getHclStringList(body, "ipv6_cidr_blocks"),
  ];
  const singleCidr4 = getHclAttr(body, "cidr_ipv4");
  const singleCidr6 = getHclAttr(body, "cidr_ipv6");
  if (singleCidr4) cidrs.push(singleCidr4);
  if (singleCidr6) cidrs.push(singleCidr6);

  if (!isPublicCidr(cidrs)) return;

  const fromPort = getHclNumber(body, "from_port");
  const toPort = getHclNumber(body, "to_port");
  const protocol = (getHclAttr(body, "protocol") ?? getHclAttr(body, "ip_protocol") ?? "").toLowerCase();

  // TF004: All ports / protocol -1 open to 0.0.0.0/0
  const isAllPorts =
    protocol === "-1" ||
    protocol === "all" ||
    (fromPort === 0 && toPort === 0) ||
    (fromPort === 0 && toPort === 65535);
  if (isAllPorts) {
    findings.push(
      makeFinding(
        "TF004",
        file,
        line,
        `Security Group allows all ports/protocols (protocol=${protocol || "any"}, ports=${fromPort ?? "*"}..${toPort ?? "*"}) from ${cidrs.join(", ")}.`,
        `cidr=${cidrs.join(", ")}, protocol=${protocol || "-1"}`,
        resLabel,
      ),
    );
    return;
  }

  // TF002: Admin ports SSH (22) or RDP (3389)
  const hitAdmin = ADMIN_PORTS.filter((p) => portRangeContains(fromPort, toPort, p));
  if (hitAdmin.length > 0) {
    findings.push(
      makeFinding(
        "TF002",
        file,
        line,
        `Security Group exposes admin port(s) ${hitAdmin.join(", ")} (SSH/RDP) to ${cidrs.join(", ")}.`,
        `ports ${fromPort}..${toPort} open to ${cidrs.join(", ")}`,
        resLabel,
      ),
    );
  }

  // TF003: Database / cache ports
  const hitDb = DB_PORTS.filter((p) => portRangeContains(fromPort, toPort, p));
  if (hitDb.length > 0) {
    findings.push(
      makeFinding(
        "TF003",
        file,
        line,
        `Security Group exposes database/cache port(s) ${hitDb.join(", ")} to ${cidrs.join(", ")}.`,
        `ports ${fromPort}..${toPort} open to ${cidrs.join(", ")}`,
        resLabel,
      ),
    );
  }
}

export function auditTerraformFiles(files: TerraformFileContext[]): Finding[] {
  const findings: Finding[] = [];

  // Cross-file indexes for resource correlation
  const allResources: Array<{ file: string; block: HclBlock }> = [];
  for (const ctx of files) {
    for (const block of ctx.blocks) {
      if (block.kind === "resource") {
        allResources.push({ file: ctx.file, block });
      }
    }
  }

  const s3PublicAccessBlocks = allResources.filter(
    (r) => r.block.type === "aws_s3_bucket_public_access_block",
  );
  const s3SseConfigs = allResources.filter(
    (r) => r.block.type === "aws_s3_bucket_server_side_encryption_configuration",
  );
  const s3VersioningConfigs = allResources.filter(
    (r) => r.block.type === "aws_s3_bucket_versioning",
  );
  const vpcFlowLogs = allResources.filter((r) => r.block.type === "aws_flow_log");

  // File-level secret scan (TF001)
  for (const ctx of files) {
    const lines = ctx.raw.split(/\r?\n/);
    for (let idx = 0; idx < lines.length; idx += 1) {
      const lineText = lines[idx];
      const trimmed = lineText.trim();
      if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("//")) continue;

      if (/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/.test(lineText)) {
        findings.push(
          makeFinding(
            "TF001",
            ctx.file,
            idx + 1,
            "Hardcoded AWS Access Key ID (AKIA/ASIA...) detected in Terraform file.",
            trimmed.replace(/(AKIA|ASIA)[0-9A-Z]{16}/g, "$1****************").slice(0, 100),
          ),
        );
      } else if (
        /\b(aws_secret_access_key|secret_key|password|master_password)\s*=\s*"([^"${}][^"]{5,})"/.test(
          lineText,
        ) &&
        !/\$\{|var\.|local\.|data\.|random_password\./.test(lineText)
      ) {
        const keyName = lineText.match(/\b(aws_secret_access_key|secret_key|password|master_password)\b/)?.[1] ?? "secret";
        findings.push(
          makeFinding(
            "TF001",
            ctx.file,
            idx + 1,
            `Hardcoded literal value assigned to sensitive Terraform attribute "${keyName}".`,
            `${keyName} = "<redacted-literal>"`,
          ),
        );
      }
    }
  }

  // Resource-level checks (TF002–TF018)
  for (const { file, block } of allResources) {
    const resLabel = `${block.type}.${block.name}`;

    // TF002 / TF003 / TF004: Security Groups & standalone ingress rules
    if (block.type === "aws_security_group") {
      const ingresses = extractNestedBlocks(block.body, "ingress", block.startLine);
      for (const ing of ingresses) {
        checkSecurityGroupIngress(file, resLabel, ing.body, ing.line, findings);
      }
    }
    if (
      block.type === "aws_security_group_rule" ||
      block.type === "aws_vpc_security_group_ingress_rule"
    ) {
      const ruleType = (getHclAttr(block.body, "type") ?? "ingress").toLowerCase();
      if (block.type === "aws_vpc_security_group_ingress_rule" || ruleType === "ingress") {
        checkSecurityGroupIngress(file, resLabel, block.body, block.startLine, findings);
      }
    }

    // TF005 / TF007 / TF014: RDS instances and clusters
    if (block.type === "aws_db_instance" || block.type === "aws_rds_cluster") {
      const pub = getHclBool(block.body, "publicly_accessible");
      if (pub === true) {
        findings.push(
          makeFinding(
            "TF005",
            file,
            findLineInBody(block.body, /publicly_accessible/, block.startLine),
            `RDS resource ${resLabel} sets publicly_accessible = true.`,
            "publicly_accessible = true",
            resLabel,
          ),
        );
      }

      const encrypted = getHclBool(block.body, "storage_encrypted");
      if (encrypted !== true) {
        findings.push(
          makeFinding(
            "TF007",
            file,
            findLineInBody(block.body, /storage_encrypted/, block.startLine),
            `RDS resource ${resLabel} does not enable storage_encrypted = true.`,
            encrypted === false ? "storage_encrypted = false" : "storage_encrypted omitted",
            resLabel,
          ),
        );
      }

      const delProt = getHclBool(block.body, "deletion_protection");
      const backupDays = getHclNumber(block.body, "backup_retention_period");
      if (delProt !== true || (backupDays !== null && backupDays < 7)) {
        const reasons: string[] = [];
        if (delProt !== true) reasons.push(delProt === false ? "deletion_protection = false" : "deletion_protection omitted");
        if (backupDays !== null && backupDays < 7) reasons.push(`backup_retention_period = ${backupDays} (< 7)`);
        findings.push(
          makeFinding(
            "TF014",
            file,
            findLineInBody(block.body, /deletion_protection|backup_retention_period/, block.startLine),
            `RDS resource ${resLabel} lacks production durability guard: ${reasons.join(", ")}.`,
            reasons.join("; "),
            resLabel,
          ),
        );
      }
    }

    // TF006: S3 Public ACL (explicit resource or legacy acl attribute)
    if (block.type === "aws_s3_bucket_acl") {
      const acl = (getHclAttr(block.body, "acl") ?? "").toLowerCase();
      if (acl === "public-read" || acl === "public-read-write" || acl === "authenticated-read") {
        findings.push(
          makeFinding(
            "TF006",
            file,
            findLineInBody(block.body, /\bacl\b/, block.startLine),
            `S3 bucket ACL grants public access (acl = "${acl}").`,
            `acl = "${acl}"`,
            resLabel,
          ),
        );
      }
    }

    // TF006 / TF008 / TF017: aws_s3_bucket correlations
    if (block.type === "aws_s3_bucket") {
      const legacyAcl = (getHclAttr(block.body, "acl") ?? "").toLowerCase();
      if (
        legacyAcl === "public-read" ||
        legacyAcl === "public-read-write" ||
        legacyAcl === "authenticated-read"
      ) {
        findings.push(
          makeFinding(
            "TF006",
            file,
            findLineInBody(block.body, /\bacl\b/, block.startLine),
            `S3 bucket ${resLabel} sets public acl = "${legacyAcl}".`,
            `acl = "${legacyAcl}"`,
            resLabel,
          ),
        );
      }

      const matchedPab = s3PublicAccessBlocks.find((p) =>
        referencesResource(getHclAttr(p.block.body, "bucket"), "aws_s3_bucket", block.name),
      );
      if (!matchedPab) {
        findings.push(
          makeFinding(
            "TF006",
            file,
            block.startLine,
            `S3 bucket ${resLabel} has no associated aws_s3_bucket_public_access_block resource.`,
            `Missing aws_s3_bucket_public_access_block for ${resLabel}`,
            resLabel,
          ),
        );
      } else {
        const bpa = getHclBool(matchedPab.block.body, "block_public_acls");
        const bpp = getHclBool(matchedPab.block.body, "block_public_policy");
        const ipa = getHclBool(matchedPab.block.body, "ignore_public_acls");
        const rpb = getHclBool(matchedPab.block.body, "restrict_public_buckets");
        if (bpa !== true || bpp !== true || ipa !== true || rpb !== true) {
          findings.push(
            makeFinding(
              "TF006",
              matchedPab.file,
              matchedPab.block.startLine,
              `S3 Public Access Block for ${resLabel} does not enable all 4 public-blocking flags.`,
              "Incomplete aws_s3_bucket_public_access_block",
              `${matchedPab.block.type}.${matchedPab.block.name}`,
            ),
          );
        }
      }

      // TF008: S3 SSE
      const hasInlineSse = /server_side_encryption_configuration\s*\{/.test(block.body);
      const hasLinkedSse = s3SseConfigs.some((c) =>
        referencesResource(getHclAttr(c.block.body, "bucket"), "aws_s3_bucket", block.name),
      );
      if (!hasInlineSse && !hasLinkedSse) {
        findings.push(
          makeFinding(
            "TF008",
            file,
            block.startLine,
            `S3 bucket ${resLabel} lacks server-side encryption (aws_s3_bucket_server_side_encryption_configuration).`,
            `Missing SSE-KMS/AES256 configuration for ${resLabel}`,
            resLabel,
          ),
        );
      }

      // TF017: S3 Versioning
      const hasInlineVersioning = /versioning\s*\{[\s\S]*?enabled\s*=\s*true/.test(block.body);
      const hasLinkedVersioning = s3VersioningConfigs.some((v) => {
        if (!referencesResource(getHclAttr(v.block.body, "bucket"), "aws_s3_bucket", block.name)) {
          return false;
        }
        return /status\s*=\s*"Enabled"/i.test(v.block.body);
      });
      if (!hasInlineVersioning && !hasLinkedVersioning) {
        findings.push(
          makeFinding(
            "TF017",
            file,
            block.startLine,
            `S3 bucket ${resLabel} does not enable versioning (aws_s3_bucket_versioning status = "Enabled").`,
            `Missing S3 versioning for ${resLabel}`,
            resLabel,
          ),
        );
      }
    }

    // TF009 / TF010: EC2 instance & launch template IMDSv2 + root_block_device encryption
    if (block.type === "aws_instance" || block.type === "aws_launch_template") {
      const metaBlocks = extractNestedBlocks(block.body, "metadata_options", block.startLine);
      const enforcesImdsV2 = metaBlocks.some(
        (mb) => (getHclAttr(mb.body, "http_tokens") ?? "").toLowerCase() === "required",
      );
      if (!enforcesImdsV2) {
        findings.push(
          makeFinding(
            "TF009",
            file,
            metaBlocks[0]?.line ?? block.startLine,
            `${resLabel} allows IMDSv1 (metadata_options.http_tokens is not set to "required").`,
            metaBlocks.length === 0 ? "metadata_options omitted" : 'http_tokens != "required"',
            resLabel,
          ),
        );
      }

      if (block.type === "aws_instance") {
        const rootBlocks = extractNestedBlocks(block.body, "root_block_device", block.startLine);
        if (rootBlocks.length === 0) {
          findings.push(
            makeFinding(
              "TF010",
              file,
              block.startLine,
              `EC2 instance ${resLabel} omits root_block_device { encrypted = true }.`,
              "root_block_device encryption unset",
              resLabel,
            ),
          );
        } else {
          for (const rb of rootBlocks) {
            if (getHclBool(rb.body, "encrypted") !== true) {
              findings.push(
                makeFinding(
                  "TF010",
                  file,
                  rb.line,
                  `EC2 root_block_device on ${resLabel} does not enable encrypted = true.`,
                  "root_block_device encrypted != true",
                  resLabel,
                ),
              );
            }
          }
        }
      }
    }

    // TF010: Standalone aws_ebs_volume
    if (block.type === "aws_ebs_volume") {
      if (getHclBool(block.body, "encrypted") !== true) {
        findings.push(
          makeFinding(
            "TF010",
            file,
            findLineInBody(block.body, /encrypted/, block.startLine),
            `EBS volume ${resLabel} does not set encrypted = true.`,
            "encrypted != true",
            resLabel,
          ),
        );
      }
    }

    // TF011: KMS key rotation
    if (block.type === "aws_kms_key") {
      if (getHclBool(block.body, "enable_key_rotation") !== true) {
        findings.push(
          makeFinding(
            "TF011",
            file,
            findLineInBody(block.body, /enable_key_rotation/, block.startLine),
            `KMS key ${resLabel} does not enable automatic annual rotation (enable_key_rotation = true).`,
            "enable_key_rotation != true",
            resLabel,
          ),
        );
      }
    }

    // TF012: CloudTrail logging, multi-region & log validation
    if (block.type === "aws_cloudtrail") {
      const enabled = getHclBool(block.body, "enable_logging");
      const multiRegion = getHclBool(block.body, "is_multi_region_trail");
      const logVal = getHclBool(block.body, "enable_log_file_validation");
      const issues: string[] = [];
      if (enabled === false) issues.push("enable_logging = false");
      if (multiRegion !== true) issues.push("is_multi_region_trail != true");
      if (logVal !== true) issues.push("enable_log_file_validation != true");
      if (issues.length > 0) {
        findings.push(
          makeFinding(
            "TF012",
            file,
            block.startLine,
            `CloudTrail ${resLabel} misconfigured: ${issues.join(", ")}.`,
            issues.join("; "),
            resLabel,
          ),
        );
      }
    }

    // TF013: Weak TLS (< 1.2) on ALB/NLB listener or CloudFront
    if (block.type === "aws_lb_listener" || block.type === "aws_alb_listener") {
      const proto = (getHclAttr(block.body, "protocol") ?? "").toUpperCase();
      const sslPolicy = getHclAttr(block.body, "ssl_policy") ?? "";
      const isRedirectToHttps = /type\s*=\s*"redirect"[\s\S]*?protocol\s*=\s*"HTTPS"/i.test(block.body);
      if (proto === "HTTP" && !isRedirectToHttps) {
        findings.push(
          makeFinding(
            "TF013",
            file,
            findLineInBody(block.body, /protocol/, block.startLine),
            `Load balancer listener ${resLabel} accepts unencrypted HTTP without redirecting to HTTPS.`,
            'protocol = "HTTP" (no HTTPS redirect)',
            resLabel,
          ),
        );
      } else if (
        (proto === "HTTPS" || proto === "TLS") &&
        (!sslPolicy || WEAK_ALB_SSL_POLICIES.has(sslPolicy) || /TLS-1-[01]/i.test(sslPolicy))
      ) {
        findings.push(
          makeFinding(
            "TF013",
            file,
            findLineInBody(block.body, /ssl_policy/, block.startLine),
            `Load balancer listener ${resLabel} uses weak or unset SSL policy "${sslPolicy || "unset"}" (< TLS 1.2).`,
            `ssl_policy = "${sslPolicy || "unset"}"`,
            resLabel,
          ),
        );
      }
    }
    if (block.type === "aws_cloudfront_distribution") {
      const certs = extractNestedBlocks(block.body, "viewer_certificate", block.startLine);
      for (const vc of certs) {
        const minProto = getHclAttr(vc.body, "minimum_protocol_version") ?? "";
        if (!minProto || WEAK_CLOUDFRONT_TLS.has(minProto)) {
          findings.push(
            makeFinding(
              "TF013",
              file,
              vc.line,
              `CloudFront distribution ${resLabel} uses weak TLS protocol "${minProto || "default (< TLS 1.2)"}".`,
              `minimum_protocol_version = "${minProto || "unset"}"`,
              resLabel,
            ),
          );
        }
      }
    }

    // TF015: VPC missing aws_flow_log
    if (block.type === "aws_vpc") {
      const hasFlowLog = vpcFlowLogs.some((fl) =>
        referencesResource(getHclAttr(fl.block.body, "vpc_id"), "aws_vpc", block.name),
      );
      if (!hasFlowLog) {
        findings.push(
          makeFinding(
            "TF015",
            file,
            block.startLine,
            `VPC ${resLabel} has no associated aws_flow_log resource.`,
            `Missing aws_flow_log for ${resLabel}`,
            resLabel,
          ),
        );
      }
    }

    // TF016: CloudWatch Log Group missing kms_key_id or retention_in_days
    if (block.type === "aws_cloudwatch_log_group") {
      const kmsKey = getHclAttr(block.body, "kms_key_id");
      const retention = getHclNumber(block.body, "retention_in_days");
      const issues: string[] = [];
      if (!kmsKey) issues.push("kms_key_id missing");
      if (retention === null || retention <= 0) issues.push("retention_in_days missing");
      if (issues.length > 0) {
        findings.push(
          makeFinding(
            "TF016",
            file,
            block.startLine,
            `CloudWatch Log Group ${resLabel} missing governance controls: ${issues.join(", ")}.`,
            issues.join("; "),
            resLabel,
          ),
        );
      }
    }

    // TF018: Lambda function env vars without kms_key_arn or plaintext secret-like keys
    if (block.type === "aws_lambda_function") {
      const envBlocks = extractNestedBlocks(block.body, "environment", block.startLine);
      if (envBlocks.length > 0) {
        const kmsArn = getHclAttr(block.body, "kms_key_arn");
        const hasSecretKeyName = /\b[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY)[A-Z0-9_]*\s*=\s*"[^"]+"/i.test(
          envBlocks[0].body,
        );
        if (!kmsArn || hasSecretKeyName) {
          findings.push(
            makeFinding(
              "TF018",
              file,
              envBlocks[0].line,
              hasSecretKeyName
                ? `Lambda ${resLabel} embeds plaintext secret-like environment variables.`
                : `Lambda ${resLabel} defines environment variables without kms_key_arn encryption.`,
              hasSecretKeyName ? "Secret-like literal in environment.variables" : "kms_key_arn omitted",
              resLabel,
            ),
          );
        }
      }
    }
  }

  return findings;
}
