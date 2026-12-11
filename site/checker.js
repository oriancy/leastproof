/* LeastProof IAM Policy Wildcard & Privilege Escalation Checker — 100% client-side, 0 egress */
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) {
    module.exports = api;
  }
  if (typeof root !== "undefined") {
    root.LeastProofChecker = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const CHECK_CATALOG = [
    {
      id: "CHK-01",
      ruleId: "IAM001",
      ruleUrl: "/rules/iam001.html",
      title: "Full Admin Wildcard (Action: \"*\" / *:*)",
      severity: "CRITICAL",
      penalty: 30,
      cis: "CIS AWS v5.0 1.16 · SOC 2 CC6.1"
    },
    {
      id: "CHK-02",
      ruleId: "IAM002",
      ruleUrl: "/rules/iam002.html",
      title: "Resource: \"*\" on Write or Admin Actions",
      severity: "HIGH",
      penalty: 15,
      cis: "SOC 2 CC6.1 · ISO 27001 A.8.2"
    },
    {
      id: "CHK-03",
      ruleId: "IAM003",
      ruleUrl: "/rules/iam003.html",
      title: "Unrestricted iam:PassRole Privilege Escalation",
      severity: "CRITICAL",
      penalty: 20,
      cis: "MITRE T1078 · SOC 2 CC6.1"
    },
    {
      id: "CHK-04",
      ruleId: "IAM004",
      ruleUrl: "/rules/iam004.html",
      title: "Direct IAM Escalation (CreatePolicyVersion / AttachUserPolicy)",
      severity: "CRITICAL",
      penalty: 20,
      cis: "MITRE T1098 · SOC 2 CC6.1"
    },
    {
      id: "CHK-05",
      ruleId: "IAM007",
      ruleUrl: "/rules/iam007.html",
      title: "Unrestricted sts:AssumeRole Without Principal/Condition Guard",
      severity: "HIGH",
      penalty: 15,
      cis: "CIS AWS v5.0 1.16 · Confused Deputy"
    },
    {
      id: "CHK-06",
      ruleId: "IAM002",
      ruleUrl: "/rules/iam002.html",
      title: "Broad s3:* Wildcard on Resource \"*\"",
      severity: "CRITICAL",
      penalty: 15,
      cis: "SOC 2 CC6.1 · CIS AWS v5.0 2.1"
    },
    {
      id: "CHK-07",
      ruleId: "IAM012",
      ruleUrl: "/rules/iam012.html",
      title: "Unscoped kms:* / secretsmanager:* on Resource \"*\"",
      severity: "HIGH",
      penalty: 15,
      cis: "SOC 2 CC6.1 · CIS AWS v5.0 3.6"
    },
    {
      id: "CHK-08",
      ruleId: "IAM008",
      ruleUrl: "/rules/iam008.html",
      title: "NotAction / NotResource Allowlist Bypass",
      severity: "HIGH",
      penalty: 15,
      cis: "SOC 2 CC6.1 · AWS IAM Guardrails"
    },
    {
      id: "CHK-09",
      ruleId: "IAM005",
      ruleUrl: "/rules/iam005.html",
      title: "Cross-Account / Public Trust Policy (Principal: \"*\")",
      severity: "CRITICAL",
      penalty: 25,
      cis: "CIS AWS v5.0 1.16 · Public Trust"
    },
    {
      id: "CHK-10",
      ruleId: "IAM002",
      ruleUrl: "/rules/iam002.html",
      title: "Wildcard Service Suffix (ec2:* / iam:* / service:*)",
      severity: "HIGH",
      penalty: 12,
      cis: "SOC 2 CC6.1 · Least Privilege"
    }
  ];

  const ESCALATION_ACTIONS = new Set([
    "iam:createpolicyversion",
    "iam:setdefaultpolicyversion",
    "iam:attachuserpolicy",
    "iam:attachrolepolicy",
    "iam:attachgrouppolicy",
    "iam:putuserpolicy",
    "iam:putrolepolicy",
    "iam:putgrouppolicy",
    "iam:addusertogroup",
    "iam:updateassumerolepolicy",
    "iam:createaccesskey",
    "iam:createloginprofile",
    "iam:updateloginprofile",
    "lambda:updatefunctioncode",
    "lambda:addpermission"
  ]);

  const WRITE_ACTION_VERB_RE =
    /:(put|create|delete|update|modify|attach|detach|terminate|remove|destroy|write|revoke|grant|disable|enable|set|add|replace|import|schedule|cancel|invoke|run|start|stop|reboot|associate|disassociate|register|deregister|authorize|restore|reset|change|promote|publish|execute|pass)/i;

  const SAMPLES = {
    "iam-json": {
      label: "over-privileged-iam-policy.json",
      content: `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "FullAdminWildcard",
      "Effect": "Allow",
      "Action": "*",
      "Resource": "*"
    },
    {
      "Sid": "PassRoleAndIamEscalation",
      "Effect": "Allow",
      "Action": [
        "iam:PassRole",
        "iam:CreatePolicyVersion",
        "iam:AttachUserPolicy"
      ],
      "Resource": "*"
    },
    {
      "Sid": "UnrestrictedAssumeAndSecrets",
      "Effect": "Allow",
      "Action": [
        "sts:AssumeRole",
        "s3:*",
        "kms:*",
        "secretsmanager:*"
      ],
      "Resource": "*"
    },
    {
      "Sid": "NotActionBypass",
      "Effect": "Allow",
      "NotAction": "iam:DeleteAccountAlias",
      "Resource": "*"
    }
  ]
}`
    },
    "terraform-hcl": {
      label: "iam-wildcard-stack.tf",
      content: `resource "aws_iam_role" "ci_deployer" {
  name = "ci-deployer-role"

  assume_role_policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "PublicCrossAccountTrust",
      "Effect": "Allow",
      "Principal": "*",
      "Action": "sts:AssumeRole"
    }
  ]
}
EOF
}

data "aws_iam_policy_document" "app_wildcard" {
  statement {
    sid       = "ServiceWildcardsAndWrites"
    effect    = "Allow"
    actions   = ["ec2:*", "iam:*", "rds:DeleteDBInstance"]
    resources = ["*"]
  }

  statement {
    sid       = "UnscopedPassRoleAndSecrets"
    effect    = "Allow"
    actions   = ["iam:PassRole", "kms:Decrypt", "secretsmanager:GetSecretValue"]
    resources = ["*"]
  }
}`
    },
    "least-privilege": {
      label: "least-privilege-worker.json",
      content: `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ScopedArtifactReadWrite",
      "Effect": "Allow",
      "Action": [
        "s3:GetObject",
        "s3:PutObject"
      ],
      "Resource": "arn:aws:s3:::acme-prod-artifacts-123456789012/releases/*",
      "Condition": {
        "Bool": {
          "aws:SecureTransport": "true"
        }
      }
    },
    {
      "Sid": "ScopedKmsEncryptDecrypt",
      "Effect": "Allow",
      "Action": [
        "kms:Decrypt",
        "kms:GenerateDataKey"
      ],
      "Resource": "arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
    },
    {
      "Sid": "ScopedPassRoleToEcsOnly",
      "Effect": "Allow",
      "Action": "iam:PassRole",
      "Resource": "arn:aws:iam::123456789012:role/acme-ecs-task-role",
      "Condition": {
        "StringEquals": {
          "iam:PassedToService": "ecs-tasks.amazonaws.com"
        }
      }
    },
    {
      "Sid": "ScopedCrossAccountAssumeWithExternalId",
      "Effect": "Allow",
      "Action": "sts:AssumeRole",
      "Resource": "arn:aws:iam::987654321098:role/acme-readonly-audit",
      "Condition": {
        "StringEquals": {
          "sts:ExternalId": "acme-audit-2026-v1"
        }
      }
    }
  ]
}`
    }
  };

  function toArray(val) {
    if (val === undefined || val === null) return [];
    return Array.isArray(val) ? val : [val];
  }

  function isWildcardResource(r) {
    const s = String(r || "").trim();
    return s === "*" || s === "arn:aws:s3:::*" || s === "arn:aws:*:*:*:*" || /^arn:aws[^:]*:[^:]*:[^:]*:[^:]*:\*$/.test(s);
  }

  function hasAnyWildcardResource(resources) {
    return resources.some(isWildcardResource);
  }

  function flattenConditionKeys(condition) {
    const keys = [];
    if (!condition || typeof condition !== "object") return keys;
    if (Array.isArray(condition)) {
      for (const c of condition) {
        if (c && c.variable) keys.push(String(c.variable).toLowerCase());
      }
      return keys;
    }
    for (const op of Object.keys(condition)) {
      const inner = condition[op];
      if (inner && typeof inner === "object") {
        for (const k of Object.keys(inner)) {
          keys.push(String(k).toLowerCase());
        }
      }
    }
    return keys;
  }

  function hasPublicPrincipal(principal) {
    if (!principal) return false;
    if (typeof principal === "string") return principal.trim() === "*";
    if (Array.isArray(principal)) {
      return principal.some((p) => {
        if (typeof p === "string") return p.trim() === "*";
        if (p && typeof p === "object") {
          const ids = toArray(p.identifiers);
          return ids.some((id) => String(id).trim() === "*");
        }
        return false;
      });
    }
    if (typeof principal === "object") {
      for (const k of Object.keys(principal)) {
        const vals = toArray(principal[k]);
        if (vals.some((v) => String(v).trim() === "*")) return true;
      }
    }
    return false;
  }

  function offsetToLine(text, offset) {
    if (offset <= 0) return 1;
    let line = 1;
    const end = Math.min(offset, text.length);
    for (let i = 0; i < end; i++) {
      if (text.charCodeAt(i) === 10) line++;
    }
    return line;
  }

  function findMatchingBrace(text, openIndex, openChar, closeChar) {
    let depth = 0;
    let inStr = false;
    let esc = false;
    for (let i = openIndex; i < text.length; i++) {
      const ch = text[i];
      if (inStr) {
        if (esc) {
          esc = false;
        } else if (ch === "\\") {
          esc = true;
        } else if (ch === '"') {
          inStr = false;
        }
        continue;
      }
      if (ch === '"') {
        inStr = true;
      } else if (ch === openChar) {
        depth++;
      } else if (ch === closeChar) {
        depth--;
        if (depth === 0) return i;
      }
    }
    return -1;
  }

  function locateJsonStatementLines(jsonText, baseLine) {
    const lineOffsets = [];
    const stmtMatch = /"Statement"\s*:\s*(\[|\{)/.exec(jsonText);
    if (!stmtMatch) return lineOffsets;
    const startIdx = stmtMatch.index + stmtMatch[0].length - 1;
    if (stmtMatch[1] === "{") {
      const endIdx = findMatchingBrace(jsonText, startIdx, "{", "}");
      lineOffsets.push({
        startLine: baseLine + offsetToLine(jsonText, startIdx) - 1,
        raw: endIdx > startIdx ? jsonText.slice(startIdx, endIdx + 1) : jsonText.slice(startIdx)
      });
      return lineOffsets;
    }
    const arrEnd = findMatchingBrace(jsonText, startIdx, "[", "]");
    if (arrEnd === -1) return lineOffsets;
    let cursor = startIdx + 1;
    while (cursor < arrEnd) {
      const objStart = jsonText.indexOf("{", cursor);
      if (objStart === -1 || objStart >= arrEnd) break;
      const objEnd = findMatchingBrace(jsonText, objStart, "{", "}");
      if (objEnd === -1 || objEnd > arrEnd) break;
      lineOffsets.push({
        startLine: baseLine + offsetToLine(jsonText, objStart) - 1,
        raw: jsonText.slice(objStart, objEnd + 1)
      });
      cursor = objEnd + 1;
    }
    return lineOffsets;
  }

  function findLineInSnippet(snippet, baseLine, needleRegex) {
    if (!snippet) return baseLine;
    const m = needleRegex.exec(snippet);
    if (!m) return baseLine;
    return baseLine + offsetToLine(snippet, m.index) - 1;
  }

  function parseJsonPolicy(jsonText, baseLine, sourceLabel) {
    const parsed = JSON.parse(jsonText);
    const stmts = toArray(parsed && parsed.Statement);
    const locations = locateJsonStatementLines(jsonText, baseLine);
    return stmts
      .filter((s) => s && typeof s === "object")
      .map((s, idx) => {
        const loc = locations[idx] || { startLine: baseLine, raw: "" };
        return {
          sid: s.Sid || `Statement #${idx + 1}`,
          effect: String(s.Effect || "Allow"),
          actions: toArray(s.Action).map(String),
          notActions: toArray(s.NotAction).map(String),
          resources: toArray(s.Resource).map(String),
          notResources: toArray(s.NotResource).map(String),
          principal: s.Principal !== undefined ? s.Principal : null,
          condition: s.Condition || null,
          line: loc.startLine,
          raw: loc.raw,
          source: sourceLabel
        };
      });
  }

  function extractHclStringList(blockText, attrName) {
    const listRe = new RegExp(`\\b${attrName}\\s*=\\s*\\[([\\s\\S]*?)\\]`);
    const listMatch = listRe.exec(blockText);
    if (listMatch) {
      const out = [];
      for (const m of listMatch[1].matchAll(/"([^"]+)"/g)) {
        out.push(m[1]);
      }
      return { values: out, index: listMatch.index };
    }
    const singleRe = new RegExp(`\\b${attrName}\\s*=\\s*"([^"]+)"`);
    const singleMatch = singleRe.exec(blockText);
    if (singleMatch) {
      return { values: [singleMatch[1]], index: singleMatch.index };
    }
    return { values: [], index: -1 };
  }

  function parseTerraformStatements(tfText) {
    const statements = [];
    let parseErrors = [];

    // 1. Heredoc JSON blocks (<<EOF ... EOF, <<-POLICY ... POLICY)
    const heredocRe = /<<-?([A-Za-z0-9_]+)\r?\n([\s\S]*?)\r?\n[ \t]*\1\b/g;
    let hm;
    while ((hm = heredocRe.exec(tfText)) !== null) {
      const inner = hm[2];
      if (!inner.includes('"Statement"') && !inner.includes('"Action"')) continue;
      const innerStartOffset = hm.index + hm[0].indexOf("\n") + 1;
      const baseLine = offsetToLine(tfText, innerStartOffset);
      try {
        statements.push(...parseJsonPolicy(inner, baseLine, "Terraform heredoc JSON"));
      } catch (e) {
        parseErrors.push(`Malformed heredoc JSON near line ${baseLine}: ${e.message}`);
      }
    }

    // 2. data "aws_iam_policy_document" statement { ... } blocks
    const stmtHeaderRe = /\bstatement\s*\{/g;
    let sm;
    while ((sm = stmtHeaderRe.exec(tfText)) !== null) {
      const openIdx = sm.index + sm[0].length - 1;
      const closeIdx = findMatchingBrace(tfText, openIdx, "{", "}");
      if (closeIdx === -1) continue;
      const body = tfText.slice(openIdx, closeIdx + 1);
      const baseLine = offsetToLine(tfText, sm.index);

      const sidMatch = /\bsid\s*=\s*"([^"]+)"/.exec(body);
      const effectMatch = /\beffect\s*=\s*"([^"]+)"/.exec(body);
      const actions = extractHclStringList(body, "actions");
      const notActions = extractHclStringList(body, "not_actions");
      const resources = extractHclStringList(body, "resources");
      const notResources = extractHclStringList(body, "not_resources");

      // Parse principals { type = ... identifiers = [...] }
      const principals = [];
      const princRe = /\bprincipals\s*\{/g;
      let pm;
      while ((pm = princRe.exec(body)) !== null) {
        const pOpen = pm.index + pm[0].length - 1;
        const pClose = findMatchingBrace(body, pOpen, "{", "}");
        if (pClose === -1) continue;
        const pBody = body.slice(pOpen, pClose + 1);
        const typeM = /\btype\s*=\s*"([^"]+)"/.exec(pBody);
        const ids = extractHclStringList(pBody, "identifiers");
        principals.push({ type: typeM ? typeM[1] : "*", identifiers: ids.values });
      }

      // Parse condition { test = ... variable = ... values = [...] }
      const conditions = [];
      const condRe = /\bcondition\s*\{/g;
      let cm;
      while ((cm = condRe.exec(body)) !== null) {
        const cOpen = cm.index + cm[0].length - 1;
        const cClose = findMatchingBrace(body, cOpen, "{", "}");
        if (cClose === -1) continue;
        const cBody = body.slice(cOpen, cClose + 1);
        const varM = /\bvariable\s*=\s*"([^"]+)"/.exec(cBody);
        if (varM) conditions.push({ variable: varM[1] });
      }

      statements.push({
        sid: sidMatch ? sidMatch[1] : `Terraform statement @ line ${baseLine}`,
        effect: effectMatch ? effectMatch[1] : "Allow",
        actions: actions.values,
        notActions: notActions.values,
        resources: resources.values,
        notResources: notResources.values,
        principal: principals.length ? principals : null,
        condition: conditions.length ? conditions : null,
        line: baseLine,
        raw: body,
        source: "Terraform aws_iam_policy_document"
      });
    }

    // 3. jsonencode({ Statement = [ { ... } ] }) blocks
    const jeRe = /\bjsonencode\s*\(\s*\{/g;
    let jm;
    while ((jm = jeRe.exec(tfText)) !== null) {
      const openIdx = jm.index + jm[0].length - 1;
      const closeIdx = findMatchingBrace(tfText, openIdx, "{", "}");
      if (closeIdx === -1) continue;
      const body = tfText.slice(openIdx, closeIdx + 1);
      const stListMatch = /\bStatement\s*=\s*\[/.exec(body);
      if (!stListMatch) continue;
      const arrOpen = stListMatch.index + stListMatch[0].length - 1;
      const arrClose = findMatchingBrace(body, arrOpen, "[", "]");
      if (arrClose === -1) continue;
      let cursor = arrOpen + 1;
      while (cursor < arrClose) {
        const oStart = body.indexOf("{", cursor);
        if (oStart === -1 || oStart >= arrClose) break;
        const oEnd = findMatchingBrace(body, oStart, "{", "}");
        if (oEnd === -1 || oEnd > arrClose) break;
        const objRaw = body.slice(oStart, oEnd + 1);
        const baseLine = offsetToLine(tfText, openIdx + oStart);
        const sidM = /\bSid\s*=\s*"([^"]+)"/.exec(objRaw);
        const effM = /\bEffect\s*=\s*"([^"]+)"/.exec(objRaw);
        const act = extractHclStringList(objRaw, "Action");
        const notAct = extractHclStringList(objRaw, "NotAction");
        const res = extractHclStringList(objRaw, "Resource");
        const notRes = extractHclStringList(objRaw, "NotResource");
        const princStrM = /\bPrincipal\s*=\s*"([^"]+)"/.exec(objRaw);
        const princAws = extractHclStringList(objRaw, "AWS");
        const hasCond = /\bCondition\s*=\s*\{/.test(objRaw);
        const condKeys = [];
        if (hasCond) {
          for (const km of objRaw.matchAll(/"([a-zA-Z0-9_-]+:[a-zA-Z0-9_-]+)"\s*=/g)) {
            condKeys.push({ variable: km[1] });
          }
        }
        statements.push({
          sid: sidM ? sidM[1] : `jsonencode statement @ line ${baseLine}`,
          effect: effM ? effM[1] : "Allow",
          actions: act.values,
          notActions: notAct.values,
          resources: res.values,
          notResources: notRes.values,
          principal: princStrM ? princStrM[1] : princAws.values.length ? { AWS: princAws.values } : null,
          condition: condKeys.length ? condKeys : null,
          line: baseLine,
          raw: objRaw,
          source: "Terraform jsonencode()"
        });
        cursor = oEnd + 1;
      }
    }

    return { statements, parseErrors };
  }

  function detectFormat(input) {
    const trimmed = String(input || "").trim();
    if (!trimmed) return "empty";
    if (trimmed.startsWith("{") || trimmed.startsWith("[")) return "json";
    if (/\b(resource|data|module|locals|variable)\s+"|\bstatement\s*\{|\bjsonencode\s*\(/i.test(trimmed)) {
      return "terraform";
    }
    return "json";
  }

  function getLineExcerpt(lines, lineNum) {
    const idx = Math.max(0, Math.min(lines.length - 1, lineNum - 1));
    return (lines[idx] || "").trim().slice(0, 120);
  }

  function analyzePolicy(rawInput) {
    const text = String(rawInput || "");
    const lines = text.split(/\r?\n/);
    const format = detectFormat(text);

    if (format === "empty") {
      return {
        ok: false,
        format: "empty",
        error: "Paste an AWS IAM JSON policy or Terraform HCL block to run the 10-check local audit.",
        score: 0,
        grade: "EMPTY",
        statementsAnalyzed: 0,
        findings: [],
        checks: CHECK_CATALOG.map((c) => ({ ...c, status: "PENDING", count: 0 }))
      };
    }

    let statements = [];
    let parseError = null;

    if (format === "json") {
      try {
        statements = parseJsonPolicy(text, 1, "AWS IAM JSON");
      } catch (e) {
        parseError = `Invalid JSON syntax: ${e.message}. Fix JSON quotes/commas or paste Terraform HCL.`;
      }
    } else {
      const tfParsed = parseTerraformStatements(text);
      statements = tfParsed.statements;
      if (tfParsed.parseErrors.length && !statements.length) {
        parseError = tfParsed.parseErrors[0];
      }
    }

    if (parseError) {
      return {
        ok: false,
        format,
        error: parseError,
        score: 0,
        grade: "ERROR",
        statementsAnalyzed: 0,
        findings: [],
        checks: CHECK_CATALOG.map((c) => ({ ...c, status: "PENDING", count: 0 }))
      };
    }

    if (!statements.length) {
      return {
        ok: false,
        format,
        error:
          "No IAM Policy Statement blocks found. Provide an AWS IAM JSON document with \"Statement\" or Terraform HCL with aws_iam_policy_document / heredoc / jsonencode.",
        score: 0,
        grade: "EMPTY",
        statementsAnalyzed: 0,
        findings: [],
        checks: CHECK_CATALOG.map((c) => ({ ...c, status: "PENDING", count: 0 }))
      };
    }

    const findings = [];
    const triggeredIds = new Set();

    function addFinding(checkId, stmt, line, message, remediation, fixSnippet) {
      const meta = CHECK_CATALOG.find((c) => c.id === checkId);
      triggeredIds.add(checkId);
      findings.push({
        checkId: meta.id,
        ruleId: meta.ruleId,
        ruleUrl: meta.ruleUrl,
        title: meta.title,
        severity: meta.severity,
        cis: meta.cis,
        sid: stmt.sid,
        source: stmt.source,
        line,
        excerpt: getLineExcerpt(lines, line),
        message,
        remediation,
        fixSnippet
      });
    }

    for (const stmt of statements) {
      if (String(stmt.effect || "Allow").toLowerCase() !== "allow") {
        continue;
      }

      const actions = stmt.actions || [];
      const actionsLower = actions.map((a) => a.toLowerCase().trim());
      const resources = stmt.resources || [];
      const hasStarRes = hasAnyWildcardResource(resources);
      const condKeys = flattenConditionKeys(stmt.condition);

      // CHK-01: Action: "*" or "*:*"
      const fullWildcard = actionsLower.some((a) => a === "*" || a === "*:*");
      if (fullWildcard) {
        const line = findLineInSnippet(stmt.raw, stmt.line, /(?:"Action"|actions)\s*[:=]\s*[\[\s]*"\*(?::\*)?"/i);
        addFinding(
          "CHK-01",
          stmt,
          line,
          `Statement "${stmt.sid}" grants full wildcard Action ("*" / "*:*")${hasStarRes ? ' across Resource "*"' : ""}. Any compromised credential gets full AWS account control.`,
          "Replace \"*\" with explicit service:Action permissions scoped to exact resource ARNs.",
          `"Action": ["s3:GetObject", "dynamodb:GetItem"],\n"Resource": "arn:aws:s3:::prod-app-bucket/*"`
        );
      }

      // CHK-02: Resource: "*" on write/admin actions
      const writeActions = actions.filter((a) => {
        const low = a.toLowerCase();
        if (low === "*" || low === "*:*") return false;
        if (low.endsWith(":*")) return false;
        return WRITE_ACTION_VERB_RE.test(low);
      });
      if (hasStarRes && writeActions.length > 0) {
        const line = findLineInSnippet(stmt.raw, stmt.line, /(?:"Resource"|resources)\s*[:=]\s*[\[\s]*"\*"/i);
        addFinding(
          "CHK-02",
          stmt,
          line,
          `Statement "${stmt.sid}" pairs write/mutating action(s) (${writeActions.slice(0, 3).join(", ")}${writeActions.length > 3 ? ", ..." : ""}) with wildcard Resource "*".`,
          "Scope Resource to exact ARNs (account, region, resource prefix) or enforce aws:ResourceTag conditions.",
          `"Action": ["${writeActions[0]}"],\n"Resource": "arn:aws:rds:us-east-1:123456789012:db:staging-*"`
        );
      }

      // CHK-03: Unrestricted iam:PassRole
      const hasPassRole = actionsLower.some((a) => a === "iam:passrole" || a === "iam:pass*");
      const hasPassedToService = condKeys.includes("iam:passedtoservice");
      if (hasPassRole && (hasStarRes || !hasPassedToService)) {
        const line = findLineInSnippet(stmt.raw, stmt.line, /iam:PassRole/i);
        const why = hasStarRes && !hasPassedToService
          ? 'targets Resource "*" and omits the iam:PassedToService condition'
          : hasStarRes
            ? 'targets wildcard Resource "*" (can pass privileged admin roles)'
            : "omits the iam:PassedToService condition key";
        addFinding(
          "CHK-03",
          stmt,
          line,
          `Statement "${stmt.sid}" allows iam:PassRole and ${why}, enabling lateral privilege escalation via Lambda/EC2/ECS.`,
          "Pin Resource to explicit role ARNs and restrict iam:PassedToService to the intended AWS service principal.",
          `"Action": "iam:PassRole",\n"Resource": "arn:aws:iam::123456789012:role/app-worker",\n"Condition": { "StringEquals": { "iam:PassedToService": "ecs-tasks.amazonaws.com" } }`
        );
      }

      // CHK-04: Direct IAM escalation actions
      const foundEscalations = actions.filter((a) => ESCALATION_ACTIONS.has(a.toLowerCase()));
      const hasBoundaryGuard = condKeys.includes("iam:permissionsboundary");
      if (foundEscalations.length > 0 && (hasStarRes || !hasBoundaryGuard)) {
        const line = findLineInSnippet(
          stmt.raw,
          stmt.line,
          new RegExp(foundEscalations[0].replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "i")
        );
        addFinding(
          "CHK-04",
          stmt,
          line,
          `Statement "${stmt.sid}" grants direct privilege-escalation action(s): ${foundEscalations.join(", ")}. An attacker can self-assign AdministratorAccess.`,
          "Remove IAM policy-mutation permissions from workload policies or enforce an iam:PermissionsBoundary ARN condition.",
          `"Condition": { "ArnEquals": { "iam:PermissionsBoundary": "arn:aws:iam::123456789012:policy/OrgBoundary" } }`
        );
      }

      // CHK-05: sts:AssumeRole without Principal/Condition restriction
      const hasAssumeRole = actionsLower.some((a) => a === "sts:assumerole" || a === "sts:assume*");
      const hasTrustGuard = condKeys.some((k) =>
        [
          "sts:externalid",
          "aws:principalorgid",
          "aws:sourcearn",
          "aws:sourceaccount",
          "aws:multifactorauthpresent",
          "token.actions.githubusercontent.com:sub"
        ].includes(k)
      );
      if (hasAssumeRole && !hasTrustGuard && (hasStarRes || hasPublicPrincipal(stmt.principal) || resources.length === 0)) {
        const line = findLineInSnippet(stmt.raw, stmt.line, /sts:AssumeRole/i);
        addFinding(
          "CHK-05",
          stmt,
          line,
          `Statement "${stmt.sid}" permits sts:AssumeRole without a Condition guard (sts:ExternalId, aws:PrincipalOrgID, or MFA) or scoped target role ARN.`,
          "Restrict Resource to explicit target role ARNs and require sts:ExternalId or aws:PrincipalOrgID in Condition.",
          `"Action": "sts:AssumeRole",\n"Resource": "arn:aws:iam::987654321098:role/audit-readonly",\n"Condition": { "StringEquals": { "sts:ExternalId": "unique-tenant-id" } }`
        );
      }

      // CHK-06: s3:* on "*"
      const hasS3Wildcard = actionsLower.includes("s3:*");
      if (hasS3Wildcard && hasStarRes) {
        const line = findLineInSnippet(stmt.raw, stmt.line, /"s3:\*"/i);
        addFinding(
          "CHK-06",
          stmt,
          line,
          `Statement "${stmt.sid}" grants s3:* on Resource "*" — full read, overwrite, bucket policy mutation, and deletion across every S3 bucket in the account.`,
          "Replace s3:* with explicit object actions (s3:GetObject, s3:PutObject) on a single bucket ARN + aws:SecureTransport.",
          `"Action": ["s3:GetObject", "s3:PutObject"],\n"Resource": "arn:aws:s3:::prod-app-data/*",\n"Condition": { "Bool": { "aws:SecureTransport": "true" } }`
        );
      }

      // CHK-07: kms:* / secretsmanager:* (or decrypt/getsecret) on "*"
      const cryptoWildcards = actions.filter((a) => {
        const low = a.toLowerCase();
        return (
          low === "kms:*" ||
          low === "kms:decrypt" ||
          low === "secretsmanager:*" ||
          low === "secretsmanager:getsecretvalue"
        );
      });
      if (cryptoWildcards.length > 0 && hasStarRes) {
        const line = findLineInSnippet(
          stmt.raw,
          stmt.line,
          new RegExp(cryptoWildcards[0].replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "i")
        );
        addFinding(
          "CHK-07",
          stmt,
          line,
          `Statement "${stmt.sid}" grants ${cryptoWildcards.join(", ")} on Resource "*", exposing every KMS key or secret in the AWS account.`,
          "Pin Resource to explicit KMS key ARNs and Secrets Manager prefix ARNs owned by this service.",
          `"Action": ["kms:Decrypt", "secretsmanager:GetSecretValue"],\n"Resource": ["arn:aws:kms:us-east-1:123456789012:key/1234abcd-...", "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/app-*"]`
        );
      }

      // CHK-08: NotAction / NotResource with Allow
      if ((stmt.notActions && stmt.notActions.length > 0) || (stmt.notResources && stmt.notResources.length > 0)) {
        const usesNotAction = stmt.notActions && stmt.notActions.length > 0;
        const line = findLineInSnippet(stmt.raw, stmt.line, /(?:"NotAction"|"NotResource"|not_actions|not_resources)/i);
        addFinding(
          "CHK-08",
          stmt,
          line,
          `Statement "${stmt.sid}" combines Effect: Allow with ${usesNotAction ? "NotAction" : "NotResource"}, implicitly granting every other AWS service or future API.`,
          "Convert Allow + NotAction/NotResource to explicit Action/Resource allowlists, or use NotAction only inside Effect: Deny guardrails.",
          `"Effect": "Deny",\n"NotAction": ["s3:GetObject", "sts:GetCallerIdentity"],\n"Resource": "*"`
        );
      }

      // CHK-09: Cross-account / Public Principal: "*"
      const hasOrgGuard = condKeys.some((k) =>
        ["aws:principalorgid", "aws:sourcearn", "aws:sourceaccount", "aws:principalaccount", "aws:sourcevpce"].includes(k)
      );
      if (hasPublicPrincipal(stmt.principal) && !hasOrgGuard) {
        const line = findLineInSnippet(stmt.raw, stmt.line, /(?:"Principal"|principals|identifiers)[\s\S]{0,60}"\*"/i);
        addFinding(
          "CHK-09",
          stmt,
          line,
          `Statement "${stmt.sid}" sets Principal: "*" without an aws:PrincipalOrgID or aws:SourceArn Condition, exposing the role or resource to any AWS account.`,
          "Replace Principal: \"*\" with explicit AWS account/role ARNs or enforce aws:PrincipalOrgID.",
          `"Principal": { "AWS": "arn:aws:iam::123456789012:root" },\n"Condition": { "StringEquals": { "aws:PrincipalOrgID": "o-xxxxxxxxxx" } }`
        );
      }

      // CHK-10: Wildcard service suffix (ec2:*, iam:*, lambda:*, sts:*, rds:*, etc.)
      const serviceWildcards = actions.filter((a) => {
        const low = a.toLowerCase();
        if (!/^[a-z0-9-]+:\*$/.test(low)) return false;
        // Avoid duplicating CHK-06 / CHK-07 when resource is "*"
        if (hasStarRes && (low === "s3:*" || low === "kms:*" || low === "secretsmanager:*")) {
          return false;
        }
        return true;
      });
      if (serviceWildcards.length > 0) {
        const line = findLineInSnippet(
          stmt.raw,
          stmt.line,
          new RegExp(`"${serviceWildcards[0].replace("*", "\\*")}"`, "i")
        );
        addFinding(
          "CHK-10",
          stmt,
          line,
          `Statement "${stmt.sid}" uses broad service wildcard(s): ${serviceWildcards.join(", ")}. Service wildcards automatically inherit every destructive or newly launched AWS API.`,
          "Enumerate only the specific read/write verbs required (e.g., ec2:DescribeInstances, iam:GetRole).",
          `"Action": ["ec2:DescribeInstances", "ec2:DescribeSecurityGroups"],\n"Resource": "*"`
        );
      }
    }

    // Compute deterministic score (100 minus unique triggered rule penalties, clamped 0..100)
    let penaltySum = 0;
    const checks = CHECK_CATALOG.map((meta) => {
      const count = findings.filter((f) => f.checkId === meta.id).length;
      if (count > 0) penaltySum += meta.penalty;
      return {
        ...meta,
        status: count > 0 ? "FAIL" : "PASS",
        count
      };
    });

    const score = Math.max(0, Math.min(100, 100 - penaltySum));
    const criticalCount = findings.filter((f) => f.severity === "CRITICAL").length;
    const highCount = findings.filter((f) => f.severity === "HIGH").length;

    let grade = "PASS";
    if (score === 100) grade = "PASS";
    else if (score >= 70) grade = "HARDEN";
    else if (score >= 40) grade = "HIGH RISK";
    else grade = "CRITICAL";

    return {
      ok: true,
      format,
      error: null,
      score,
      grade,
      statementsAnalyzed: statements.length,
      criticalCount,
      highCount,
      passedChecks: checks.filter((c) => c.status === "PASS").length,
      totalChecks: CHECK_CATALOG.length,
      findings,
      checks
    };
  }

  function computeLineDiff(original, fixed) {
    const a = String(original || "").split(/\r?\n/);
    const b = String(fixed || "").split(/\r?\n/);
    const n = a.length;
    const m = b.length;
    if (n * m > 120000) {
      const out = [];
      const max = Math.max(n, m);
      for (let i = 0; i < max; i++) {
        if (i < n && i < m && a[i] === b[i]) out.push({ type: "context", text: a[i] });
        else {
          if (i < n) out.push({ type: "removed", text: a[i] });
          if (i < m) out.push({ type: "added", text: b[i] });
        }
      }
      return out;
    }
    const dp = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));
    for (let i = n - 1; i >= 0; i--) {
      for (let j = m - 1; j >= 0; j--) {
        if (a[i] === b[j]) dp[i][j] = dp[i + 1][j + 1] + 1;
        else dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1];
      }
    }
    const diff = [];
    let i = 0;
    let j = 0;
    while (i < n && j < m) {
      if (a[i] === b[j]) {
        diff.push({ type: "context", text: a[i] });
        i++;
        j++;
      } else if (dp[i + 1][j] >= dp[i][j + 1]) {
        diff.push({ type: "removed", text: a[i++] });
      } else {
        diff.push({ type: "added", text: b[j++] });
      }
    }
    while (i < n) diff.push({ type: "removed", text: a[i++] });
    while (j < m) diff.push({ type: "added", text: b[j++] });
    return diff;
  }

  function scopedArnForActions(actions) {
    const arns = [];
    const low = actions.map((a) => String(a || "").toLowerCase());
    if (low.some((a) => a.startsWith("s3:"))) arns.push("arn:aws:s3:::acme-prod-artifacts-123456789012/uploads/*");
    if (low.some((a) => a.startsWith("kms:"))) arns.push("arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab");
    if (low.some((a) => a.startsWith("secretsmanager:"))) arns.push("arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/app-*");
    if (low.some((a) => a === "iam:passrole" || a.startsWith("sts:assume"))) arns.push("arn:aws:iam::123456789012:role/app-worker-exec-role");
    if (low.some((a) => a.startsWith("rds:"))) arns.push("arn:aws:rds:us-east-1:123456789012:db:prod-app-db");
    if (low.some((a) => a.startsWith("dynamodb:"))) arns.push("arn:aws:dynamodb:us-east-1:123456789012:table/prod-app-table");
    if (arns.length === 0) arns.push("arn:aws:s3:::acme-prod-artifacts-123456789012/uploads/*");
    return arns.length === 1 ? arns[0] : arns;
  }

  function hardenActionList(rawActions, changes, sid) {
    const out = [];
    const seen = new Set();
    const pushUnique = (act) => {
      if (!seen.has(act)) {
        seen.add(act);
        out.push(act);
      }
    };
    for (const act of rawActions) {
      const s = String(act || "").trim();
      const low = s.toLowerCase();
      if (low === "*" || low === "*:*") {
        pushUnique("s3:GetObject");
        pushUnique("s3:PutObject");
        changes.push({
          checkId: "CHK-01",
          description: `Replaced full admin wildcard '${s}' in ${sid} with example scoped S3 actions (replace with your required actions and bucket ARN)`,
        });
        continue;
      }
      if (ESCALATION_ACTIONS.has(low)) {
        changes.push({ checkId: "CHK-04", description: `Removed direct IAM escalation action '${s}' from ${sid}` });
        continue;
      }
      if (low === "s3:*") {
        pushUnique("s3:GetObject");
        pushUnique("s3:PutObject");
        changes.push({ checkId: "CHK-06", description: `Replaced s3:* wildcard with explicit object actions in ${sid}` });
        continue;
      }
      if (low === "kms:*") {
        pushUnique("kms:Decrypt");
        changes.push({ checkId: "CHK-07", description: `Replaced kms:* wildcard with kms:Decrypt in ${sid}` });
        continue;
      }
      if (low === "secretsmanager:*") {
        pushUnique("secretsmanager:GetSecretValue");
        changes.push({ checkId: "CHK-07", description: `Replaced secretsmanager:* wildcard with secretsmanager:GetSecretValue in ${sid}` });
        continue;
      }
      if (/^[a-z0-9-]+:\*$/.test(low)) {
        const svc = low.split(":")[0];
        const safeMap = {
          ec2: "ec2:DescribeInstances",
          iam: "iam:GetRole",
          rds: "rds:DescribeDBInstances",
          lambda: "lambda:GetFunction",
          sts: "sts:GetCallerIdentity",
          dynamodb: "dynamodb:GetItem"
        };
        const replacement = safeMap[svc] || `${svc}:GetResource`;
        pushUnique(replacement);
        changes.push({ checkId: "CHK-10", description: `Replaced service wildcard '${s}' with '${replacement}' in ${sid}` });
        continue;
      }
      pushUnique(s);
    }
    return out;
  }

  function mergeCondition(stmt, operator, key, val) {
    if (!stmt.Condition || typeof stmt.Condition !== "object") {
      stmt.Condition = {};
    }
    if (!stmt.Condition[operator] || typeof stmt.Condition[operator] !== "object") {
      stmt.Condition[operator] = {};
    }
    stmt.Condition[operator][key] = val;
  }

  function hardenIamJsonDoc(doc, changes) {
    if (!doc || typeof doc !== "object") return doc;
    const clone = JSON.parse(JSON.stringify(doc));
    const stmts = Array.isArray(clone.Statement)
      ? clone.Statement
      : clone.Statement && typeof clone.Statement === "object"
        ? [clone.Statement]
        : [];

    for (let idx = 0; idx < stmts.length; idx++) {
      const stmt = stmts[idx];
      if (!stmt || typeof stmt !== "object") continue;
      if (String(stmt.Effect || "Allow").toLowerCase() === "deny") continue;
      const sid = stmt.Sid || `Statement[${idx}]`;
      const stmtChangesStart = changes.length;

      // CHK-08: Convert Allow + NotAction / NotResource to explicit allowlist
      if (stmt.NotAction !== undefined || stmt.NotResource !== undefined) {
        delete stmt.NotAction;
        delete stmt.NotResource;
        if (!stmt.Action) stmt.Action = ["s3:GetObject"];
        stmt.Resource = "arn:aws:s3:::acme-prod-artifacts-123456789012/exports/*";
        mergeCondition(stmt, "Bool", "aws:SecureTransport", "true");
        changes.push({
          checkId: "CHK-08",
          description: `Converted Allow + NotAction/NotResource bypass in ${sid} using example ARN acme-prod-artifacts-123456789012 (replace with your bucket ARN)`,
        });
      }

      // CHK-09: Lock down Principal: "*" or { AWS: "*" }
      const condKeys = flattenConditionKeys(stmt.Condition);
      const hasOrgGuard = condKeys.some((k) =>
        ["aws:principalorgid", "aws:sourcearn", "aws:sourceaccount", "aws:principalaccount", "aws:sourcevpce"].includes(k)
      );
      if (stmt.Principal !== undefined && hasPublicPrincipal(stmt.Principal) && !hasOrgGuard) {
        stmt.Principal = { AWS: "arn:aws:iam::123456789012:role/trusted-caller" };
        mergeCondition(stmt, "StringEquals", "aws:PrincipalOrgID", "o-exampleorgid");
        changes.push({
          checkId: "CHK-09",
          description: `Restricted public Principal "*" to example role ARN + aws:PrincipalOrgID in ${sid} (replace with your role ARN & org ID)`,
        });
      }

      // Harden actions (CHK-01, CHK-04, CHK-06, CHK-07, CHK-10)
      const rawActions = toArray(stmt.Action);
      const nextActions = hardenActionList(rawActions, changes, sid);
      if (nextActions.length === 0) {
        stmt.Action = ["s3:GetObject"];
      } else {
        stmt.Action = nextActions.length === 1 && !Array.isArray(stmt.Action) ? nextActions[0] : nextActions;
      }

      const actionsArr = toArray(stmt.Action);
      const actionsLow = actionsArr.map((a) => String(a || "").toLowerCase());
      const resourcesArr = toArray(stmt.Resource);
      const hasStarRes = hasAnyWildcardResource(resourcesArr);

      // CHK-03: Guard iam:PassRole
      if (actionsLow.includes("iam:passrole")) {
        if (hasStarRes || resourcesArr.length === 0) {
          stmt.Resource = "arn:aws:iam::123456789012:role/app-worker-exec-role";
        }
        const ck = flattenConditionKeys(stmt.Condition);
        if (!ck.includes("iam:passedtoservice")) {
          mergeCondition(stmt, "StringEquals", "iam:PassedToService", "lambda.amazonaws.com");
          changes.push({ checkId: "CHK-03", description: `Pinned iam:PassRole resource ARN + iam:PassedToService in ${sid}` });
        }
      }

      // CHK-05: Guard sts:AssumeRole
      if (actionsLow.some((a) => a === "sts:assumerole" || a === "sts:assume*")) {
        const ck = flattenConditionKeys(stmt.Condition);
        const hasTrust = ck.some((k) =>
          ["sts:externalid", "aws:principalorgid", "aws:sourcearn", "aws:sourceaccount", "aws:multifactorauthpresent", "token.actions.githubusercontent.com:sub"].includes(k)
        );
        if (!hasTrust) {
          mergeCondition(stmt, "StringEquals", "sts:ExternalId", "acme-external-id-2026");
          changes.push({ checkId: "CHK-05", description: `Added sts:ExternalId condition guard for sts:AssumeRole in ${sid}` });
        }
        if (hasStarRes) {
          stmt.Resource = "arn:aws:iam::987654321098:role/audit-readonly";
        }
      }

      // CHK-02 / CHK-06 / CHK-07: Scope remaining Resource: "*" on write/kms/secrets/s3 actions
      const latestRes = toArray(stmt.Resource);
      if (hasAnyWildcardResource(latestRes)) {
        const needsScoped = actionsLow.some(
          (a) =>
            WRITE_ACTION_VERB_RE.test(a) ||
            a.startsWith("kms:") ||
            a.startsWith("secretsmanager:") ||
            a.startsWith("s3:")
        );
        if (needsScoped) {
          const scoped = scopedArnForActions(actionsArr);
          stmt.Resource = scoped;
          const arnNote = toArray(scoped).some((r) => r.includes("acme-prod-artifacts-123456789012"))
            ? "example bucket ARN acme-prod-artifacts-123456789012 (replace with your bucket ARN)"
            : "example placeholder ARN(s) (replace with your resource ARN)";
          changes.push({ checkId: "CHK-02", description: `Scoped Resource "*" to ${arnNote} in ${sid}` });
        }
      }

      // Only add aws:SecureTransport TLS guard when this statement actually had a finding remediated (never mutate a clean 100/100 policy silently).
      if (
        changes.length > stmtChangesStart &&
        actionsLow.some((a) => a.startsWith("s3:")) &&
        !flattenConditionKeys(stmt.Condition).includes("aws:securetransport")
      ) {
        mergeCondition(stmt, "Bool", "aws:SecureTransport", "true");
        changes.push({ checkId: "CHK-06", description: `Enforced aws:SecureTransport=true TLS condition on hardened S3 statement ${sid}` });
      }
    }

    clone.Statement = Array.isArray(clone.Statement) ? stmts : stmts[0];
    return clone;
  }

  function hardenTerraformHcl(raw, changes) {
    let text = raw;

    // 1. Harden embedded heredoc IAM JSON blocks (<<EOF ... EOF)
    text = text.replace(/(<<-?([A-Za-z_][A-Za-z0-9_]*)\s*\n)([\s\S]*?)(\n[ \t]*\2\b)/g, (full, open, marker, body, close) => {
      const trimmedBody = body.trim();
      if (!trimmedBody.startsWith("{")) return full;
      try {
        const parsed = JSON.parse(trimmedBody);
        const fixedDoc = hardenIamJsonDoc(parsed, changes);
        return open + JSON.stringify(fixedDoc, null, 2) + close;
      } catch {
        return full;
      }
    });

    // 2. Harden statement { ... } blocks in data "aws_iam_policy_document"
    text = text.replace(/(\bstatement\s*\{)([\s\S]*?)(\n[ \t]*\})/g, (full, open, body, close) => {
      if (/\beffect\s*=\s*"Deny"/i.test(body)) return full;
      let nextBody = body;
      const sidMatch = body.match(/\bsid\s*=\s*"([^"]+)"/);
      const sid = sidMatch ? sidMatch[1] : "hcl_statement";

      // Convert not_actions / not_resources on Allow
      if (/\bnot_actions\s*=/.test(nextBody)) {
        nextBody = nextBody.replace(/\bnot_actions\s*=\s*\[[^\]]*\]/, 'actions   = ["s3:GetObject"]');
        changes.push({ checkId: "CHK-08", description: `Converted not_actions to explicit actions in ${sid}` });
      }
      if (/\bnot_resources\s*=/.test(nextBody)) {
        nextBody = nextBody.replace(/\bnot_resources\s*=\s*\[[^\]]*\]/, 'resources = ["arn:aws:s3:::acme-prod-artifacts-123456789012/*"]');
        changes.push({
          checkId: "CHK-08",
          description: `Converted not_resources to example bucket ARN acme-prod-artifacts-123456789012 in ${sid} (replace with your bucket ARN)`,
        });
      }

      // Restrict principals identifiers = ["*"]
      if (/\bidentifiers\s*=\s*\[\s*"\*"\s*\]/.test(nextBody)) {
        nextBody = nextBody.replace(
          /\bidentifiers\s*=\s*\[\s*"\*"\s*\]/,
          'identifiers = ["arn:aws:iam::123456789012:role/trusted-caller"]'
        );
        changes.push({ checkId: "CHK-09", description: `Restricted wildcard principal identifiers in ${sid}` });
      }

      // Harden actions = [ ... ]
      let parsedActions = [];
      nextBody = nextBody.replace(/(\bactions\s*=\s*\[)([^\]]*)(\])/, (_m, aOpen, aInner, aClose) => {
        const items = [...aInner.matchAll(/"([^"]+)"/g)].map((m) => m[1]);
        const hardened = hardenActionList(items, changes, sid);
        parsedActions = hardened.length ? hardened : ["s3:GetObject"];
        return aOpen + parsedActions.map((x) => `"${x}"`).join(", ") + aClose;
      });

      // Scope resources = ["*"]
      if (/\bresources\s*=\s*\[\s*"\*"\s*\]/.test(nextBody)) {
        const scoped = toArray(scopedArnForActions(parsedActions));
        nextBody = nextBody.replace(
          /\bresources\s*=\s*\[\s*"\*"\s*\]/,
          "resources = [" + scoped.map((r) => `"${r}"`).join(", ") + "]"
        );
        const arnNote = scoped.some((r) => r.includes("acme-prod-artifacts-123456789012"))
          ? "example bucket ARN acme-prod-artifacts-123456789012 (replace with your bucket ARN)"
          : "example placeholder ARN(s) (replace with your resource ARN)";
        changes.push({ checkId: "CHK-02", description: `Scoped resources = ["*"] to ${arnNote} in ${sid}` });
      }

      // Inject iam:PassedToService condition if iam:PassRole is present
      const lowActions = parsedActions.map((a) => a.toLowerCase());
      if (lowActions.includes("iam:passrole") && !/iam:PassedToService/i.test(nextBody)) {
        nextBody =
          nextBody.trimEnd() +
          '\n    condition {\n      test     = "StringEquals"\n      variable = "iam:PassedToService"\n      values   = ["lambda.amazonaws.com"]\n    }';
        changes.push({ checkId: "CHK-03", description: `Added iam:PassedToService condition to ${sid}` });
      }

      if (lowActions.some((a) => a === "sts:assumerole") && !/sts:ExternalId|aws:PrincipalOrgID/i.test(nextBody)) {
        nextBody =
          nextBody.trimEnd() +
          '\n    condition {\n      test     = "StringEquals"\n      variable = "sts:ExternalId"\n      values   = ["acme-external-id-2026"]\n    }';
        changes.push({ checkId: "CHK-05", description: `Added sts:ExternalId condition to ${sid}` });
      }

      return open + nextBody + close;
    });

    // 3. Harden inline jsonencode({ ... }) policies
    text = text.replace(/\bAction\s*=\s*\[([^\]]*)\]/g, (_m, inner) => {
      const items = [...inner.matchAll(/"([^"]+)"/g)].map((m) => m[1]);
      const hardened = hardenActionList(items, changes, "jsonencode");
      return "Action = [" + (hardened.length ? hardened : ["s3:GetObject"]).map((x) => `"${x}"`).join(", ") + "]";
    });
    text = text.replace(/\bResource\s*=\s*"\*"/g, () => {
      changes.push({
        checkId: "CHK-02",
        description: 'Scoped jsonencode Resource = "*" to example bucket ARN acme-prod-artifacts-123456789012 (replace with your bucket ARN)',
      });
      return 'Resource = "arn:aws:s3:::acme-prod-artifacts-123456789012/uploads/*"';
    });

    return text;
  }

  function autoFixPolicy(rawInput) {
    const original = String(rawInput || "");
    const format = detectFormat(original);
    const changes = [];
    let fixed = original;

    if (!original.trim()) {
      return { original, fixed, format, changed: false, changes, diffLines: [], unifiedDiff: "" };
    }

    const currentAudit = analyzePolicy(original);
    if (currentAudit.ok && currentAudit.score === 100 && currentAudit.findings.length === 0) {
      return { original, fixed: original, format, changed: false, changes: [], diffLines: [], unifiedDiff: "" };
    }

    if (format === "json") {
      try {
        const parsed = JSON.parse(original);
        const hardened = hardenIamJsonDoc(parsed, changes);
        fixed = changes.length > 0 ? JSON.stringify(hardened, null, 2) : original;
      } catch {
        return { original, fixed, format, changed: false, changes, diffLines: [], unifiedDiff: "" };
      }
    } else if (format === "terraform") {
      fixed = hardenTerraformHcl(original, changes);
      if (changes.length === 0) fixed = original;
    }

    const diffLines = computeLineDiff(original, fixed);
    const unifiedDiff =
      original === fixed
        ? ""
        : "--- a/policy\n+++ b/policy\n" +
          diffLines.map((dl) => (dl.type === "added" ? "+" : dl.type === "removed" ? "-" : " ") + dl.text).join("\n") +
          "\n";

    return {
      original,
      fixed,
      format,
      changed: fixed !== original,
      changes,
      diffLines,
      unifiedDiff
    };
  }

  function buildSarif210(res, artifactUri) {
    const uri = artifactUri || (res && res.format === "terraform" ? "main.tf" : "iam-policy.json");
    const findings = (res && res.findings) || [];
    const rules = CHECK_CATALOG.map((c) => ({
      id: c.ruleId,
      name: c.title.replace(/[^A-Za-z0-9]/g, ""),
      shortDescription: { text: c.title },
      helpUri: "https://leastproof.oriancy.com" + c.ruleUrl,
      defaultConfiguration: { level: c.severity === "CRITICAL" || c.severity === "HIGH" ? "error" : "warning" },
      properties: {
        tags: ["security", "aws-iam", c.id],
        "security-severity": c.severity === "CRITICAL" ? "9.0" : "7.5"
      }
    }));
    const results = findings.map((f) => ({
      ruleId: f.ruleId,
      level: f.severity === "CRITICAL" || f.severity === "HIGH" ? "error" : "warning",
      message: { text: f.message + " Remediation: " + f.remediation },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri },
            region: { startLine: Math.max(1, f.line || 1) }
          }
        }
      ]
    }));
    return {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "LeastProof",
              fullName: "LeastProof — Local AWS IAM & Terraform Least-Privilege Checker",
              version: "1.1.0",
              informationUri: "https://leastproof.oriancy.com/",
              rules
            }
          },
          results
        }
      ]
    };
  }

  function escapeHtml(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function initBrowserUI() {
    if (typeof document === "undefined") return;
    const inputEl = document.getElementById("checker-input");
    const runBtn = document.getElementById("checker-run");
    const clearBtn = document.getElementById("checker-clear");
    const fileLabelEl = document.getElementById("checker-file-label");
    const statusEl = document.getElementById("checker-status");
    const resultsSection = document.getElementById("checker-results");
    const summaryEl = document.getElementById("checker-summary");
    const matrixEl = document.getElementById("checker-matrix");
    const findingsEl = document.getElementById("checker-findings");
    const errorBox = document.getElementById("checker-error");
    const previewDiffBtn = document.getElementById("checker-preview-diff");
    const applyFixBtn = document.getElementById("checker-apply-fix");
    const copyFixedBtn = document.getElementById("checker-copy-fixed");
    const downloadSarifBtn = document.getElementById("checker-download-sarif");
    const downloadJsonBtn = document.getElementById("checker-download-json");
    const printReportBtn = document.getElementById("checker-print-report");
    const diffPanelEl = document.getElementById("checker-diff-panel");
    const bannerEl = document.getElementById("checker-autofix-banner");

    if (!inputEl || !runBtn || !resultsSection) return;

    let lastResult = null;
    let lastFix = null;
    let prevPolicy = null;
    let diffOpen = false;

    function domEl(tag, className, text) {
      const node = document.createElement(tag);
      if (className) node.className = className;
      if (typeof text === "string") node.textContent = text;
      return node;
    }

    function downloadLocal(filename, content, mime) {
      const blob = new Blob([content], { type: mime });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    }

    function renderDiff(res, fix) {
      if (!diffPanelEl) return;
      diffPanelEl.textContent = "";
      if (!diffOpen || !fix || !fix.changed || !res || !res.ok) {
        diffPanelEl.hidden = true;
        return;
      }
      const projected = analyzePolicy(fix.fixed);
      const head = domEl("div", "autofix-diff-head");
      head.appendChild(
        domEl(
          "strong",
          "",
          `Auto-Fix Diff (${fileLabelEl ? fileLabelEl.textContent : "policy"}) · ${res.score}/100 \u2192 ${projected.ok ? projected.score : 100}/100 (${fix.changes.length} least-privilege fixes)`
        )
      );
      const closeBtn = domEl("button", "btn btn-copy-sm", "Hide Diff");
      closeBtn.setAttribute("type", "button");
      closeBtn.addEventListener("click", () => {
        diffOpen = false;
        diffPanelEl.hidden = true;
        if (previewDiffBtn) previewDiffBtn.textContent = "Preview Auto-Fix Diff";
      });
      head.appendChild(closeBtn);
      diffPanelEl.appendChild(head);

      const scroll = domEl("div", "autofix-diff-scroll");
      for (const dl of fix.diffLines || []) {
        const cls =
          dl.type === "added"
            ? "diff-line diff-line-add"
            : dl.type === "removed"
              ? "diff-line diff-line-del"
              : "diff-line diff-line-ctx";
        const sign = dl.type === "added" ? "+" : dl.type === "removed" ? "-" : " ";
        const row = domEl("div", cls);
        row.appendChild(domEl("span", "diff-line-sign", sign));
        row.appendChild(domEl("span", "", dl.text));
        scroll.appendChild(row);
      }
      diffPanelEl.appendChild(scroll);
      diffPanelEl.hidden = false;
    }

    function updateAutofixControls(res) {
      lastResult = res;
      lastFix = res && res.ok ? autoFixPolicy(inputEl.value) : null;
      const canFix = !!(lastFix && lastFix.changed);
      if (previewDiffBtn) {
        previewDiffBtn.disabled = !canFix;
        previewDiffBtn.textContent = diffOpen && canFix ? "Hide Auto-Fix Diff" : "Preview Auto-Fix Diff";
      }
      if (applyFixBtn) applyFixBtn.disabled = !canFix;
      if (copyFixedBtn) copyFixedBtn.disabled = !inputEl.value.trim();
      if (downloadSarifBtn) downloadSarifBtn.disabled = !res || !res.ok;
      if (downloadJsonBtn) downloadJsonBtn.disabled = !res || !res.ok;
      renderDiff(res, lastFix);
    }

    function showBanner(beforeScore, afterScore, count) {
      if (!bannerEl) return;
      bannerEl.textContent = "";
      bannerEl.className = "autofix-banner";
      bannerEl.appendChild(
        domEl(
          "span",
          "",
          `Applied ${count} least-privilege IAM fixes locally: ${beforeScore}/100 \u2192 ${afterScore}/100 (0 bytes uploaded).`
        )
      );
      if (prevPolicy !== null) {
        const undoBtn = domEl("button", "btn btn-copy-sm", "Undo Fix");
        undoBtn.setAttribute("type", "button");
        undoBtn.addEventListener("click", () => {
          if (prevPolicy !== null) {
            inputEl.value = prevPolicy;
            prevPolicy = null;
            bannerEl.hidden = true;
            runAudit();
          }
        });
        bannerEl.appendChild(undoBtn);
      }
      bannerEl.hidden = false;
    }

    function makeEl(tag, className, text) {
      const node = document.createElement(tag);
      if (className) node.className = className;
      if (text !== undefined && text !== null) node.textContent = String(text);
      return node;
    }

    function renderResult(res) {
      if (!res.ok) {
        errorBox.hidden = false;
        errorBox.textContent = res.error;
        resultsSection.hidden = true;
        return;
      }

      errorBox.hidden = true;
      errorBox.textContent = "";
      resultsSection.hidden = false;

      const scoreClass =
        res.score === 100 ? "score-pass" : res.score >= 70 ? "score-harden" : res.score >= 40 ? "score-high" : "score-crit";

      const summaryFrag = document.createDocumentFragment();
      const boxScore = makeEl("div", "metric-box");
      boxScore.append(makeEl("div", "metric-label", "Least-Privilege Score"), makeEl("div", `metric-value ${scoreClass}`, `${res.score} / 100`));
      const boxPosture = makeEl("div", "metric-box");
      boxPosture.append(makeEl("div", "metric-label", "Posture"), makeEl("div", "metric-value", res.grade));
      const boxFindings = makeEl("div", "metric-box");
      const valFindings = makeEl("div", "metric-value");
      valFindings.append(
        `${res.findings.length} `,
        makeEl("span", "metric-sub", `(${res.criticalCount} crit · ${res.highCount} high)`),
      );
      boxFindings.append(makeEl("div", "metric-label", "Findings"), valFindings);
      const boxChecks = makeEl("div", "metric-box");
      boxChecks.append(makeEl("div", "metric-label", "Checks Passed"), makeEl("div", "metric-value", `${res.passedChecks} / ${res.totalChecks}`));
      summaryFrag.append(boxScore, boxPosture, boxFindings, boxChecks);
      summaryEl.replaceChildren(summaryFrag);

      const matrixFrag = document.createDocumentFragment();
      for (const c of res.checks) {
        const badgeCls = c.status === "PASS" ? "sev-PASS" : `sev-${c.severity}`;
        const label = c.status === "PASS" ? "PASS" : `${c.count} FAIL`;
        const row = makeEl("div", "check-pill-row");
        row.append(
          makeEl("span", `sev-badge ${badgeCls}`, label),
          makeEl("span", "check-pill-id", c.ruleId),
          makeEl("span", "check-pill-title", c.title),
        );
        matrixFrag.append(row);
      }
      matrixEl.replaceChildren(matrixFrag);

      const findingsFrag = document.createDocumentFragment();
      if (res.findings.length === 0) {
        const passItem = makeEl("div", "finding-item");
        passItem.style.borderLeftColor = "var(--green)";
        const passHead = makeEl("div", "finding-head");
        passHead.append(
          makeEl("span", "sev-badge sev-PASS", "PASS · 100/100"),
          makeEl("span", "finding-rule", "0 Critical or High IAM Escalation Risks Detected"),
        );
        const passMsg = makeEl("p", "finding-msg");
        passMsg.append(
          `All ${res.totalChecks} IAM wildcard and privilege-escalation checks passed across ${res.statementsAnalyzed} statement(s). Run `,
          makeEl("code", "", "npx leastproof@1.1.1 audit ."),
          " locally to validate all 36 IAM + Terraform rules in CI.",
        );
        passItem.append(passHead, passMsg);
        findingsFrag.append(passItem);
      } else {
        for (const f of res.findings) {
          const item = makeEl("article", `finding-item sev-border-${f.severity}`);
          const head = makeEl("div", "finding-head");
          const ruleLink = makeEl("a", "finding-rule", f.ruleId);
          ruleLink.href = f.ruleUrl;
          head.append(
            makeEl("span", `sev-badge sev-${f.severity}`, f.severity),
            ruleLink,
            makeEl("span", "finding-loc", `Line ${f.line} · ${f.sid} · ${f.source}`),
          );
          const msgP = makeEl("p", "finding-msg");
          msgP.append(makeEl("strong", "", `${f.title}:`), ` ${f.message}`);
          item.append(head, msgP);
          if (f.excerpt) {
            item.append(makeEl("pre", "code-block checker-excerpt", `Line ${f.line}: ${f.excerpt}`));
          }
          const fixP = makeEl("p", "finding-fix");
          fixP.append(makeEl("strong", "", "Least-privilege remediation:"), ` ${f.remediation}`);
          const tagRow = makeEl("div", "tag-row");
          tagRow.append(makeEl("span", "tag", f.checkId), makeEl("span", "tag", f.cis));
          item.append(fixP, makeEl("pre", "code-block checker-fix", f.fixSnippet), tagRow);
          findingsFrag.append(item);
        }
      }
      findingsEl.replaceChildren(findingsFrag);

      if (statusEl) {
        statusEl.textContent = `Scanned ${res.statementsAnalyzed} statement(s) (${res.format.toUpperCase()}) strictly in browser memory — 0 bytes sent.`;
      }
    }

    function runAudit() {
      const res = analyzePolicy(inputEl.value);
      renderResult(res);
      updateAutofixControls(res);
    }

    if (previewDiffBtn) {
      previewDiffBtn.addEventListener("click", () => {
        if (!lastFix || !lastFix.changed || !lastResult) return;
        diffOpen = !diffOpen;
        previewDiffBtn.textContent = diffOpen ? "Hide Auto-Fix Diff" : "Preview Auto-Fix Diff";
        renderDiff(lastResult, lastFix);
      });
    }

    if (applyFixBtn) {
      applyFixBtn.addEventListener("click", () => {
        if (!lastFix || !lastFix.changed || !lastResult || !lastResult.ok) return;
        const beforeScore = lastResult.score;
        const count = lastFix.changes.length;
        prevPolicy = inputEl.value;
        inputEl.value = lastFix.fixed;
        diffOpen = false;
        runAudit();
        showBanner(beforeScore, lastResult && lastResult.ok ? lastResult.score : 100, count);
      });
    }

    if (copyFixedBtn) {
      copyFixedBtn.addEventListener("click", async () => {
        const out = lastFix && lastFix.changed ? lastFix.fixed : inputEl.value;
        if (!out.trim()) return;
        const prev = copyFixedBtn.textContent;
        try {
          await navigator.clipboard.writeText(out);
          copyFixedBtn.textContent = "Copied!";
        } catch {
          copyFixedBtn.textContent = "Copy failed";
        }
        setTimeout(() => {
          copyFixedBtn.textContent = prev;
        }, 1600);
      });
    }

    if (downloadSarifBtn) {
      downloadSarifBtn.addEventListener("click", () => {
        if (!lastResult || !lastResult.ok) return;
        const label = fileLabelEl ? fileLabelEl.textContent : "policy.json";
        const sarif = buildSarif210(lastResult, label);
        downloadLocal("leastproof-report.sarif", JSON.stringify(sarif, null, 2), "application/sarif+json;charset=utf-8");
      });
    }

    if (downloadJsonBtn) {
      downloadJsonBtn.addEventListener("click", () => {
        if (!lastResult || !lastResult.ok) return;
        downloadLocal("leastproof-report.json", JSON.stringify(lastResult, null, 2), "application/json;charset=utf-8");
      });
    }

    if (printReportBtn) {
      printReportBtn.addEventListener("click", () => {
        if (typeof window !== "undefined" && typeof window.print === "function") {
          window.print();
        }
      });
    }

    document.querySelectorAll("[data-checker-sample]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const key = btn.getAttribute("data-checker-sample");
        const sample = SAMPLES[key];
        if (!sample) return;
        prevPolicy = null;
        diffOpen = false;
        if (bannerEl) bannerEl.hidden = true;
        inputEl.value = sample.content;
        if (fileLabelEl) fileLabelEl.textContent = sample.label;
        runAudit();
      });
    });

    runBtn.addEventListener("click", runAudit);

    if (clearBtn) {
      clearBtn.addEventListener("click", () => {
        prevPolicy = null;
        diffOpen = false;
        if (bannerEl) bannerEl.hidden = true;
        if (diffPanelEl) diffPanelEl.hidden = true;
        inputEl.value = "";
        if (fileLabelEl) fileLabelEl.textContent = "pasted-policy.json";
        resultsSection.hidden = true;
        errorBox.hidden = true;
        if (statusEl) statusEl.textContent = "";
        updateAutofixControls(null);
        inputEl.focus();
      });
    }

    document.querySelectorAll("[data-copy-target]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const targetId = btn.getAttribute("data-copy-target");
        const el = document.getElementById(targetId);
        if (!el) return;
        const text = el.textContent || "";
        try {
          await navigator.clipboard.writeText(text);
          const prev = btn.textContent;
          btn.textContent = "Copied";
          setTimeout(() => {
            btn.textContent = prev;
          }, 1600);
        } catch {
          btn.textContent = "Select & Copy";
        }
      });
    });

    // Auto-load over-privileged AWS IAM JSON sample on first paint for instant live proof
    inputEl.value = SAMPLES["iam-json"].content;
    if (fileLabelEl) fileLabelEl.textContent = SAMPLES["iam-json"].label;
    runAudit();
  }

  if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", initBrowserUI);
    } else {
      initBrowserUI();
    }
  }

  return {
    CHECK_CATALOG,
    SAMPLES,
    analyzePolicy,
    autoFixPolicy,
    buildSarif210,
    computeLineDiff,
    detectFormat
  };
});
