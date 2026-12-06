import {
  extractEmbeddedJsonPolicies,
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

interface RawIamStatement {
  Sid?: string;
  Effect?: string;
  Action?: string | string[];
  NotAction?: string | string[];
  Resource?: string | string[];
  NotResource?: string | string[];
  Principal?: unknown;
  Condition?: Record<string, Record<string, unknown>>;
}

interface RawIamDocument {
  Version?: string;
  Statement?: RawIamStatement | RawIamStatement[];
}

function toStringArray(val: unknown): string[] {
  if (typeof val === "string") return [val];
  if (Array.isArray(val)) return val.filter((v): v is string => typeof v === "string");
  return [];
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

function conditionKeysLower(cond?: Record<string, Record<string, unknown>>): Map<string, unknown[]> {
  const map = new Map<string, unknown[]>();
  if (!cond || typeof cond !== "object") return map;
  for (const opObj of Object.values(cond)) {
    if (!opObj || typeof opObj !== "object") continue;
    for (const [k, v] of Object.entries(opObj)) {
      const lower = k.toLowerCase();
      const prev = map.get(lower) ?? [];
      if (Array.isArray(v)) prev.push(...v);
      else prev.push(v);
      map.set(lower, prev);
    }
  }
  return map;
}

function hasConditionKey(cond: Record<string, Record<string, unknown>> | undefined, key: string): boolean {
  return conditionKeysLower(cond).has(key.toLowerCase());
}

function hasSecureTransportBoolTrue(cond?: Record<string, Record<string, unknown>>): boolean {
  const vals = conditionKeysLower(cond).get("aws:securetransport");
  if (!vals) return false;
  return vals.some((v) => v === true || String(v).toLowerCase() === "true");
}

function hasMfaPresent(cond?: Record<string, Record<string, unknown>>): boolean {
  const vals = conditionKeysLower(cond).get("aws:multifactorauthpresent");
  if (!vals) return false;
  return vals.some((v) => v === true || String(v).toLowerCase() === "true");
}

function hasPublicPrincipal(principal: unknown): boolean {
  if (principal === "*") return true;
  if (principal && typeof principal === "object") {
    const obj = principal as Record<string, unknown>;
    const aws = toStringArray(obj.AWS);
    if (aws.some((p) => p.trim() === "*")) return true;
  }
  return false;
}

function getPrincipalStrings(principal: unknown): string[] {
  if (typeof principal === "string") return [principal];
  if (!principal || typeof principal !== "object") return [];
  const out: string[] = [];
  for (const val of Object.values(principal as Record<string, unknown>)) {
    out.push(...toStringArray(val));
  }
  return out;
}

function isWildcardResource(resources: string[]): boolean {
  return resources.some((r) => r.trim() === "*" || r.trim() === "arn:aws:*:*:*:*");
}

const DANGEROUS_SERVICE_WILDCARDS = new Set([
  "iam:*",
  "sts:*",
  "kms:*",
  "s3:*",
  "ec2:*",
  "organizations:*",
  "lambda:*",
  "secretsmanager:*",
]);

const DIRECT_ESCALATION_ACTIONS = new Set([
  "iam:createpolicyversion",
  "iam:setdefaultpolicyversion",
  "iam:attachuserpolicy",
  "iam:attachrolepolicy",
  "iam:attachgrouppolicy",
  "iam:putuserpolicy",
  "iam:putrolepolicy",
  "iam:putgrouppolicy",
  "iam:updateassumerolepolicy",
  "iam:createaccesskey",
  "iam:createloginprofile",
  "iam:updateloginprofile",
  "iam:addusertogroup",
  "lambda:updatefunctioncode",
]);

const COMPUTE_PASSROLE_COMPANIONS = new Set([
  "lambda:createfunction",
  "lambda:updatefunctioncode",
  "ec2:runinstances",
  "ecs:runtask",
  "ecs:createservice",
  "glue:createdevendpoint",
  "sagemaker:createnotebookinstance",
  "cloudformation:createstack",
]);

const SECRETS_DECRYPT_ACTIONS = new Set([
  "kms:decrypt",
  "secretsmanager:getsecretvalue",
  "ssm:getparameter",
  "ssm:getparameters",
  "ssm:getparametersbypath",
]);

const DESTRUCTIVE_ACTION_PATTERNS = [
  /^ec2:delete/i,
  /^ec2:terminate/i,
  /^rds:delete/i,
  /^s3:deletebucket$/i,
  /^dynamodb:deletetable$/i,
  /^kms:schedulekeydeletion$/i,
];

const BULK_DATA_READ_ACTIONS = new Set([
  "s3:getobject",
  "dynamodb:scan",
  "rds-db:connect",
  "bedrock:invokemodel",
  "bedrock:invokemodelwithresponsestream",
]);

function findStatementLine(rawText: string, stmt: RawIamStatement, baseLine: number): number {
  const candidates: string[] = [];
  if (stmt.Sid) candidates.push(`"${stmt.Sid}"`);
  const acts = toStringArray(stmt.Action);
  if (acts[0]) candidates.push(`"${acts[0]}"`);
  if (stmt.NotAction) candidates.push("NotAction");
  if (stmt.NotResource) candidates.push("NotResource");

  for (const needle of candidates) {
    const idx = rawText.indexOf(needle);
    if (idx !== -1) {
      let line = baseLine;
      for (let i = 0; i < idx; i += 1) {
        if (rawText[i] === "\n") line += 1;
      }
      return line;
    }
  }
  return baseLine;
}

export function auditIamDocument(
  doc: RawIamDocument,
  file: string,
  rawText: string,
  baseLine = 1,
  resourceLabel?: string,
  options?: { checkVersion?: boolean },
): Finding[] {
  const findings: Finding[] = [];
  const checkVersion = options?.checkVersion ?? true;

  // IAM016 (part 1): Missing or legacy Version
  if (checkVersion && (!doc.Version || doc.Version === "2008-10-17")) {
    findings.push(
      makeFinding(
        "IAM016",
        file,
        baseLine,
        doc.Version
          ? `Legacy IAM policy Version "${doc.Version}" detected instead of "2012-10-17".`
          : 'IAM policy omits Version field (defaults to legacy "2008-10-17" semantics).',
        doc.Version ? `"Version": "${doc.Version}"` : "Missing Version field",
        resourceLabel,
      ),
    );
  }

  const rawStatements = doc.Statement
    ? Array.isArray(doc.Statement)
      ? doc.Statement
      : [doc.Statement]
    : [];

  // Check if policy has a Deny SecureTransport=false guard (satisfies IAM014 for S3 policies)
  const hasDenyInsecureTransport = rawStatements.some((st) => {
    if (String(st.Effect ?? "").toLowerCase() !== "deny") return false;
    const vals = conditionKeysLower(st.Condition).get("aws:securetransport");
    return Boolean(vals && vals.some((v) => v === false || String(v).toLowerCase() === "false"));
  });

  // Collect all allowed actions across the policy for PassRole + compute correlation
  const allAllowedActionsLower = new Set<string>();
  for (const st of rawStatements) {
    if (String(st.Effect ?? "").toLowerCase() !== "allow") continue;
    for (const a of toStringArray(st.Action)) {
      allAllowedActionsLower.add(a.toLowerCase());
    }
  }

  for (const stmt of rawStatements) {
    const effect = String(stmt.Effect ?? "").toLowerCase();
    if (effect !== "allow") continue;

    const line = findStatementLine(rawText, stmt, baseLine);
    const actions = toStringArray(stmt.Action);
    const actionsLower = actions.map((a) => a.toLowerCase());
    const resources = toStringArray(stmt.Resource);
    const cond = stmt.Condition;
    const condKeys = conditionKeysLower(cond);
    const hasAnyCondition = condKeys.size > 0;
    const wildcardRes = isWildcardResource(resources);
    const principals = getPrincipalStrings(stmt.Principal);

    // IAM001: Full wildcard Action "*" + Resource "*"
    if (actionsLower.some((a) => a === "*" || a === "*:*") && wildcardRes) {
      findings.push(
        makeFinding(
          "IAM001",
          file,
          line,
          'Allow statement grants full administrative wildcard Action "*" on Resource "*".',
          'Action: "*", Resource: "*"',
          resourceLabel,
        ),
      );
    }

    // IAM002: Dangerous service wildcard on Resource "*"
    const serviceWildcards = actionsLower.filter((a) => DANGEROUS_SERVICE_WILDCARDS.has(a));
    if (serviceWildcards.length > 0 && wildcardRes) {
      findings.push(
        makeFinding(
          "IAM002",
          file,
          line,
          `Dangerous service wildcard (${serviceWildcards.join(", ")}) granted on Resource "*".`,
          `Action: [${serviceWildcards.join(", ")}], Resource: "*"`,
          resourceLabel,
        ),
      );
    }

    // IAM003: iam:PassRole on "*" or paired with compute without iam:PassedToService
    const hasPassRole = actionsLower.includes("iam:passrole");
    if (hasPassRole) {
      const hasPassedToService = hasConditionKey(cond, "iam:passedtoservice");
      const hasComputeCompanion = Array.from(COMPUTE_PASSROLE_COMPANIONS).some((c) =>
        allAllowedActionsLower.has(c),
      );
      if (wildcardRes || (hasComputeCompanion && !hasPassedToService)) {
        findings.push(
          makeFinding(
            "IAM003",
            file,
            line,
            wildcardRes
              ? 'iam:PassRole granted on Resource "*" enables lateral privilege escalation.'
              : "iam:PassRole combined with compute execution without iam:PassedToService condition.",
            `iam:PassRole (Resource: ${resources.join(", ") || "none"})`,
            resourceLabel,
          ),
        );
      }
    }

    // IAM004: Direct privilege-escalation actions on wildcard resource
    const directEsc = actionsLower.filter((a) => DIRECT_ESCALATION_ACTIONS.has(a));
    if (directEsc.length > 0 && (wildcardRes || resources.some((r) => r.endsWith(":*") || r.endsWith("/*")))) {
      findings.push(
        makeFinding(
          "IAM004",
          file,
          line,
          `Direct privilege-escalation action(s) (${directEsc.join(", ")}) permitted on broad resource.`,
          `Action: [${directEsc.join(", ")}], Resource: [${resources.join(", ")}]`,
          resourceLabel,
        ),
      );
    }

    // IAM005: Public Principal "*" without restrictive Condition
    if (hasPublicPrincipal(stmt.Principal)) {
      const hasOrgOrSourceGuard =
        hasConditionKey(cond, "aws:principalorgid") ||
        hasConditionKey(cond, "aws:sourcearn") ||
        hasConditionKey(cond, "aws:sourceaccount") ||
        hasConditionKey(cond, "aws:sourcevpc") ||
        hasConditionKey(cond, "aws:sourcevpce");
      if (!hasOrgOrSourceGuard) {
        findings.push(
          makeFinding(
            "IAM005",
            file,
            line,
            'Policy grants public Principal "*" without aws:PrincipalOrgID or aws:SourceArn guard.',
            'Principal: "*" (unrestricted)',
            resourceLabel,
          ),
        );
      }
    }

    // IAM006: GitHub Actions OIDC trust policy missing strict 'sub' constraint
    const isGithubOidc = principals.some((p) =>
      p.toLowerCase().includes("token.actions.githubusercontent.com"),
    );
    if (isGithubOidc) {
      const subVals = condKeys.get("token.actions.githubusercontent.com:sub");
      const subStrings = (subVals ?? []).map((v) => String(v).trim());
      const missingOrWildcardSub =
        subStrings.length === 0 ||
        subStrings.some(
          (s) => s === "*" || s === "repo:*" || s === "repo:*/*" || s === "repo:*/*:*",
        );
      if (missingOrWildcardSub) {
        findings.push(
          makeFinding(
            "IAM006",
            file,
            line,
            "GitHub Actions OIDC trust policy omits or wildcards token.actions.githubusercontent.com:sub.",
            subStrings.length === 0
              ? "Missing token.actions.githubusercontent.com:sub condition"
              : `Wildcard sub: ${subStrings.join(", ")}`,
            resourceLabel,
          ),
        );
      }
    }

    // IAM007: sts:AssumeRole without ExternalId or Condition/MFA
    const hasAssumeRole = actionsLower.includes("sts:assumerole");
    if (hasAssumeRole) {
      const hasExternalId = hasConditionKey(cond, "sts:externalid");
      const hasMfa = hasMfaPresent(cond);
      const hasOrgGuard = hasConditionKey(cond, "aws:principalorgid");
      const hasExternalAccountPrincipal = principals.some(
        (p) => /^arn:aws:iam::\d{12}:(root|role\/|user\/)/i.test(p) || /^\d{12}$/.test(p),
      );
      if (wildcardRes && !hasAnyCondition) {
        findings.push(
          makeFinding(
            "IAM007",
            file,
            line,
            'sts:AssumeRole permitted on Resource "*" without Condition, MFA, or ExternalId.',
            'Action: "sts:AssumeRole", Resource: "*"',
            resourceLabel,
          ),
        );
      } else if (hasExternalAccountPrincipal && !hasExternalId && !hasMfa && !hasOrgGuard) {
        findings.push(
          makeFinding(
            "IAM007",
            file,
            line,
            "Cross-account sts:AssumeRole trust policy lacks sts:ExternalId, MFA, or aws:PrincipalOrgID.",
            `Principal: ${principals.join(", ")} without sts:ExternalId`,
            resourceLabel,
          ),
        );
      }
    }

    // IAM008: Permissive NotAction or NotResource with Effect: Allow
    if (stmt.NotAction !== undefined || stmt.NotResource !== undefined) {
      findings.push(
        makeFinding(
          "IAM008",
          file,
          line,
          `Effect: Allow combined with ${stmt.NotAction !== undefined ? "NotAction" : "NotResource"} silently grants broad permissions.`,
          stmt.NotAction !== undefined ? "Effect: Allow + NotAction" : "Effect: Allow + NotResource",
          resourceLabel,
        ),
      );
    }

    // IAM012: Unscoped secrets / KMS decryption on "*" without Condition
    const secretActs = actionsLower.filter(
      (a) => SECRETS_DECRYPT_ACTIONS.has(a) || a === "ssm:getparameter*",
    );
    if (secretActs.length > 0 && wildcardRes && !hasAnyCondition) {
      findings.push(
        makeFinding(
          "IAM012",
          file,
          line,
          `Unscoped secret/KMS decryption (${secretActs.join(", ")}) allowed on Resource "*" without Condition.`,
          `Action: [${secretActs.join(", ")}], Resource: "*"`,
          resourceLabel,
        ),
      );
    }

    // IAM013: Unrestricted destructive actions on "*" without Condition
    const destructiveActs = actionsLower.filter((a) =>
      DESTRUCTIVE_ACTION_PATTERNS.some((re) => re.test(a)),
    );
    if (destructiveActs.length > 0 && wildcardRes && !hasAnyCondition) {
      findings.push(
        makeFinding(
          "IAM013",
          file,
          line,
          `Unrestricted destructive action(s) (${destructiveActs.join(", ")}) permitted on Resource "*" without MFA/Condition.`,
          `Action: [${destructiveActs.join(", ")}], Resource: "*"`,
          resourceLabel,
        ),
      );
    }

    // IAM014: Missing aws:SecureTransport on S3 data access statements
    const hasS3DataAction = actionsLower.some(
      (a) =>
        a === "s3:*" ||
        a === "s3:getobject" ||
        a === "s3:putobject" ||
        a === "s3:getobject*" ||
        a === "s3:putobject*",
    );
    if (hasS3DataAction && !hasSecureTransportBoolTrue(cond) && !hasDenyInsecureTransport) {
      findings.push(
        makeFinding(
          "IAM014",
          file,
          line,
          'S3 data access statement lacks aws:SecureTransport = "true" condition (or Deny insecure transport guard).',
          `S3 actions [${actions.filter((a) => a.toLowerCase().startsWith("s3:")).join(", ")}] without aws:SecureTransport`,
          resourceLabel,
        ),
      );
    }

    // IAM015: Missing aws:MultiFactorAuthPresent on human/admin statements
    const isHumanPrincipal = principals.some((p) => /:user\//i.test(p));
    const hasBillingOrOrgAdmin = actionsLower.some(
      (a) =>
        a === "organizations:*" ||
        a === "aws-portal:*" ||
        a === "billing:*" ||
        a === "iam:createuser" ||
        a === "iam:deleteuser",
    );
    if ((isHumanPrincipal && hasAssumeRole && !hasMfaPresent(cond)) || (hasBillingOrOrgAdmin && !hasMfaPresent(cond))) {
      findings.push(
        makeFinding(
          "IAM015",
          file,
          line,
          "Privileged human/admin statement does not enforce aws:MultiFactorAuthPresent = true.",
          isHumanPrincipal
            ? `Human principal ${principals.join(", ")} without MFA`
            : `Admin actions without aws:MultiFactorAuthPresent`,
          resourceLabel,
        ),
      );
    }

    // IAM016 (part 2): Broad bulk data read on Resource "*"
    const bulkReads = actionsLower.filter((a) => BULK_DATA_READ_ACTIONS.has(a));
    if (bulkReads.length > 0 && wildcardRes) {
      findings.push(
        makeFinding(
          "IAM016",
          file,
          line,
          `Bulk data access action(s) (${bulkReads.join(", ")}) permitted on Resource "*".`,
          `Action: [${bulkReads.join(", ")}], Resource: "*"`,
          resourceLabel,
        ),
      );
    }
  }

  return findings;
}

/**
 * Audit a standalone IAM JSON policy document (e.g. iam-policy.json, trust-policy.json).
 */
export function auditIamJsonFile(file: string, content: string): Finding[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch {
    return [];
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return [];
  const doc = parsed as RawIamDocument;
  if (!doc.Statement) return [];
  return auditIamDocument(doc, file, content, 1, file, { checkVersion: true });
}

/**
 * Convert Terraform `data "aws_iam_policy_document"` block into a synthetic IAM document
 * so all IAM JSON rules apply uniformly to HCL data sources.
 */
function parseIamPolicyDocumentDataBlock(block: HclBlock): RawIamDocument {
  const statements: RawIamStatement[] = [];
  const stmtBlocks = extractNestedBlocks(block.body, "statement", block.startLine);

  for (const sb of stmtBlocks) {
    const effect = getHclAttr(sb.body, "effect") ?? "Allow";
    const sid = getHclAttr(sb.body, "sid") ?? undefined;
    const actions = getHclStringList(sb.body, "actions");
    const notActions = getHclStringList(sb.body, "not_actions");
    const resources = getHclStringList(sb.body, "resources");
    const notResources = getHclStringList(sb.body, "not_resources");

    const principalBlocks = extractNestedBlocks(sb.body, "principals", sb.line);
    let principal: Record<string, string[]> | undefined;
    for (const pb of principalBlocks) {
      const pType = getHclAttr(pb.body, "type") ?? "AWS";
      const ids = getHclStringList(pb.body, "identifiers");
      if (ids.length > 0) {
        principal = principal ?? {};
        principal[pType] = [...(principal[pType] ?? []), ...ids];
      }
    }

    const condBlocks = extractNestedBlocks(sb.body, "condition", sb.line);
    let condition: Record<string, Record<string, unknown>> | undefined;
    for (const cb of condBlocks) {
      const test = getHclAttr(cb.body, "test") ?? "StringEquals";
      const variable = getHclAttr(cb.body, "variable");
      const values = getHclStringList(cb.body, "values");
      if (variable) {
        condition = condition ?? {};
        condition[test] = condition[test] ?? {};
        condition[test][variable] = values.length === 1 ? values[0] : values;
      }
    }

    const st: RawIamStatement = {
      Sid: sid,
      Effect: effect,
      ...(actions.length > 0 ? { Action: actions } : {}),
      ...(notActions.length > 0 ? { NotAction: notActions } : {}),
      ...(resources.length > 0 ? { Resource: resources } : {}),
      ...(notResources.length > 0 ? { NotResource: notResources } : {}),
      ...(principal ? { Principal: principal } : {}),
      ...(condition ? { Condition: condition } : {}),
    };
    statements.push(st);
  }

  return {
    Version: "2012-10-17",
    Statement: statements,
  };
}

/**
 * Audit Terraform IAM resources and embedded IAM JSON policies inside `*.tf` files.
 */
export function auditTerraformIamBlocks(file: string, blocks: HclBlock[]): Finding[] {
  const findings: Finding[] = [];

  for (const block of blocks) {
    const resLabel = `${block.type}.${block.name}`;

    // Embedded IAM JSON policies (heredocs + jsonencode)
    if (
      block.kind === "resource" &&
      (block.type === "aws_iam_policy" ||
        block.type === "aws_iam_role_policy" ||
        block.type === "aws_iam_user_policy" ||
        block.type === "aws_iam_group_policy" ||
        block.type === "aws_iam_role" ||
        block.type === "aws_s3_bucket_policy")
    ) {
      const embedded = extractEmbeddedJsonPolicies(block.body, block.startLine);
      for (const emb of embedded) {
        try {
          const doc = JSON.parse(emb.jsonText) as RawIamDocument;
          if (doc && typeof doc === "object" && doc.Statement) {
            findings.push(
              ...auditIamDocument(doc, file, emb.jsonText, emb.line, resLabel, {
                checkVersion: true,
              }),
            );
          }
        } catch {
          // Ignore non-JSON HCL dynamic expressions
        }
      }
    }

    // data "aws_iam_policy_document"
    if (block.kind === "data" && block.type === "aws_iam_policy_document") {
      const doc = parseIamPolicyDocumentDataBlock(block);
      findings.push(
        ...auditIamDocument(doc, file, block.body, block.startLine, `data.${resLabel}`, {
          checkVersion: false,
        }),
      );
    }

    if (block.kind !== "resource") continue;

    // IAM009: Admin managed policy attachment
    if (
      block.type === "aws_iam_role_policy_attachment" ||
      block.type === "aws_iam_user_policy_attachment" ||
      block.type === "aws_iam_group_policy_attachment"
    ) {
      const policyArn = getHclAttr(block.body, "policy_arn") ?? "";
      const adminMatch = policyArn.match(/(AdministratorAccess|PowerUserAccess|IAMFullAccess)/i);
      if (adminMatch) {
        findings.push(
          makeFinding(
            "IAM009",
            file,
            findLineInBody(block.body, /policy_arn/, block.startLine),
            `Direct attachment of overly broad AWS managed policy ${adminMatch[1]}.`,
            `policy_arn = "${policyArn}"`,
            resLabel,
          ),
        );
      }
    }

    // IAM010: Policy attached directly to aws_iam_user
    if (block.type === "aws_iam_user_policy" || block.type === "aws_iam_user_policy_attachment") {
      findings.push(
        makeFinding(
          "IAM010",
          file,
          block.startLine,
          `IAM policy attached directly to user via ${block.type} instead of a role or group.`,
          `resource "${block.type}" "${block.name}"`,
          resLabel,
        ),
      );
    }

    // IAM011: Static long-lived IAM access key
    if (block.type === "aws_iam_access_key") {
      findings.push(
        makeFinding(
          "IAM011",
          file,
          block.startLine,
          "Static long-lived aws_iam_access_key provisioned in Terraform instead of OIDC or IAM roles.",
          `resource "aws_iam_access_key" "${block.name}"`,
          resLabel,
        ),
      );
    }

    // IAM017: aws_iam_role missing permissions_boundary or excessive max_session_duration (> 3600)
    if (block.type === "aws_iam_role") {
      const boundary = getHclAttr(block.body, "permissions_boundary");
      const maxDuration = getHclNumber(block.body, "max_session_duration");
      if (maxDuration !== null && maxDuration > 3600) {
        findings.push(
          makeFinding(
            "IAM017",
            file,
            findLineInBody(block.body, /max_session_duration/, block.startLine),
            `IAM role sets excessive max_session_duration = ${maxDuration}s (> 3600s).`,
            `max_session_duration = ${maxDuration}`,
            resLabel,
          ),
        );
      }
      if (!boundary) {
        findings.push(
          makeFinding(
            "IAM017",
            file,
            block.startLine,
            "IAM role does not define a permissions_boundary to cap maximum effective privileges.",
            `resource "aws_iam_role" "${block.name}" (no permissions_boundary)`,
            resLabel,
          ),
        );
      }
    }

    // IAM018: Weak aws_iam_account_password_policy
    if (block.type === "aws_iam_account_password_policy") {
      const minLen = getHclNumber(block.body, "minimum_password_length");
      const reqLower = getHclBool(block.body, "require_lowercase_characters");
      const reqUpper = getHclBool(block.body, "require_uppercase_characters");
      const reqNum = getHclBool(block.body, "require_numbers");
      const reqSym = getHclBool(block.body, "require_symbols");

      const weakReasons: string[] = [];
      if (minLen === null || minLen < 14) weakReasons.push(`minimum_password_length=${minLen ?? "unset"} (< 14)`);
      if (reqLower === false) weakReasons.push("require_lowercase_characters=false");
      if (reqUpper === false) weakReasons.push("require_uppercase_characters=false");
      if (reqNum === false) weakReasons.push("require_numbers=false");
      if (reqSym === false) weakReasons.push("require_symbols=false");

      if (weakReasons.length > 0) {
        findings.push(
          makeFinding(
            "IAM018",
            file,
            block.startLine,
            `Weak AWS account password policy: ${weakReasons.join(", ")}.`,
            weakReasons.join("; "),
            resLabel,
          ),
        );
      }
    }
  }

  return findings;
}
