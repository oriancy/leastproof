export interface HclBlock {
  kind: "resource" | "data" | "module" | "variable" | "locals" | "provider";
  type: string;
  name: string;
  startLine: number;
  endLine: number;
  body: string;
  raw: string;
}

export interface HclParsedFile {
  blocks: HclBlock[];
  raw: string;
}

/**
 * Strip line and block comments while preserving exact newlines so line numbers stay accurate.
 * Avoids stripping inside quoted strings or heredocs.
 */
export function stripHclCommentsPreserveLines(input: string): string {
  const out: string[] = [];
  const n = input.length;
  let i = 0;
  let inString = false;
  let heredocTag: string | null = null;

  while (i < n) {
    const ch = input[i];
    const next = i + 1 < n ? input[i + 1] : "";

    if (heredocTag !== null) {
      // Read line by line until marker
      const lineEnd = input.indexOf("\n", i);
      const end = lineEnd === -1 ? n : lineEnd + 1;
      const line = input.slice(i, end);
      out.push(line);
      if (line.trim() === heredocTag) {
        heredocTag = null;
      }
      i = end;
      continue;
    }

    if (inString) {
      out.push(ch);
      if (ch === "\\" && i + 1 < n) {
        out.push(next);
        i += 2;
        continue;
      }
      if (ch === '"') {
        inString = false;
      }
      i += 1;
      continue;
    }

    if (ch === '"') {
      inString = true;
      out.push(ch);
      i += 1;
      continue;
    }

    // Heredoc start: <<EOF or <<-EOF
    if (ch === "<" && next === "<") {
      const rest = input.slice(i);
      const m = rest.match(/^<<-?([A-Za-z_][A-Za-z0-9_]*)[ \t]*\r?\n/);
      if (m) {
        heredocTag = m[1];
        out.push(m[0]);
        i += m[0].length;
        continue;
      }
    }

    // Line comment # or //
    if (ch === "#" || (ch === "/" && next === "/")) {
      while (i < n && input[i] !== "\n") {
        i += 1;
      }
      continue;
    }

    // Block comment /* ... */
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < n) {
        if (input[i] === "*" && i + 1 < n && input[i + 1] === "/") {
          i += 2;
          break;
        }
        if (input[i] === "\n") out.push("\n");
        i += 1;
      }
      continue;
    }

    out.push(ch);
    i += 1;
  }

  return out.join("");
}

function lineNumberAt(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i += 1) {
    if (text[i] === "\n") line += 1;
  }
  return line;
}

/**
 * Find matching closing brace index starting at the index of '{', respecting strings and heredocs.
 */
export function findMatchingBrace(text: string, openBraceIdx: number): number {
  let depth = 0;
  let inString = false;
  let heredocTag: string | null = null;
  const n = text.length;

  for (let i = openBraceIdx; i < n; i += 1) {
    const ch = text[i];
    const next = i + 1 < n ? text[i + 1] : "";

    if (heredocTag !== null) {
      const lineEnd = text.indexOf("\n", i);
      const end = lineEnd === -1 ? n : lineEnd;
      const line = text.slice(i, end);
      if (line.trim() === heredocTag) {
        heredocTag = null;
      }
      i = end;
      continue;
    }

    if (inString) {
      if (ch === "\\" && i + 1 < n) {
        i += 1;
        continue;
      }
      if (ch === '"') inString = false;
      continue;
    }

    if (ch === '"') {
      inString = true;
      continue;
    }

    if (ch === "<" && next === "<") {
      const m = text.slice(i).match(/^<<-?([A-Za-z_][A-Za-z0-9_]*)[ \t]*\r?\n/);
      if (m) {
        heredocTag = m[1];
        i += m[0].length - 1;
        continue;
      }
    }

    if (ch === "{") depth += 1;
    else if (ch === "}") {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return -1;
}

/**
 * Extract top-level HCL blocks (resource, data, module, variable, locals, provider).
 */
export function parseHclBlocks(rawContent: string): HclParsedFile {
  const clean = stripHclCommentsPreserveLines(rawContent);
  const blocks: HclBlock[] = [];
  const headerRe =
    /(?:^|\n)[ \t]*(resource|data|module|variable|provider|locals)\b(?:[ \t]+"([^"]+)")?(?:[ \t]+"([^"]+)")?[ \t]*\{/g;

  let m: RegExpExecArray | null;
  while ((m = headerRe.exec(clean)) !== null) {
    const openIdx = clean.indexOf("{", m.index + m[0].length - 1);
    if (openIdx === -1) continue;
    const closeIdx = findMatchingBrace(clean, openIdx);
    if (closeIdx === -1) continue;

    const kind = m[1] as HclBlock["kind"];
    const type = kind === "resource" || kind === "data" ? (m[2] ?? "") : kind;
    const name =
      kind === "resource" || kind === "data" ? (m[3] ?? "") : (m[2] ?? "");

    const startOffset = m[0].startsWith("\n") ? m.index + 1 : m.index;
    const startLine = lineNumberAt(clean, startOffset);
    const endLine = lineNumberAt(clean, closeIdx);
    const body = clean.slice(openIdx + 1, closeIdx);
    const raw = clean.slice(startOffset, closeIdx + 1);

    blocks.push({ kind, type, name, startLine, endLine, body, raw });
    headerRe.lastIndex = closeIdx + 1;
  }

  return { blocks, raw: clean };
}

/** Extract all nested named blocks like `ingress { ... }` or `metadata_options { ... }` from a body. */
export function extractNestedBlocks(
  body: string,
  blockName: string,
  baseStartLine: number,
): Array<{ body: string; line: number }> {
  const results: Array<{ body: string; line: number }> = [];
  const re = new RegExp(`(?:^|\\n)[ \\t]*${blockName}\\b[ \\t]*(?:"[^"]*"[ \\t]*)?\\{`, "g");
  let m: RegExpExecArray | null;
  while ((m = re.exec(body)) !== null) {
    const openIdx = body.indexOf("{", m.index + m[0].length - 1);
    if (openIdx === -1) continue;
    const closeIdx = findMatchingBrace(body, openIdx);
    if (closeIdx === -1) continue;
    const lineOffset = lineNumberAt(body, m.index + (m[0].startsWith("\n") ? 1 : 0)) - 1;
    results.push({
      body: body.slice(openIdx + 1, closeIdx),
      line: baseStartLine + lineOffset,
    });
    re.lastIndex = closeIdx + 1;
  }
  return results;
}

/** Read a scalar attribute value (string, boolean, or number) inside an HCL body. */
export function getHclAttr(body: string, attrName: string): string | null {
  const re = new RegExp(`(?:^|\\n)[ \\t]*${attrName}[ \\t]*=[ \\t]*([^\\n]+)`, "m");
  const m = body.match(re);
  if (!m) return null;
  const val = m[1].trim();
  if (val.startsWith('"') && val.endsWith('"') && val.length >= 2) {
    return val.slice(1, -1);
  }
  return val;
}

/** Read a boolean attribute from HCL body. */
export function getHclBool(body: string, attrName: string): boolean | null {
  const val = getHclAttr(body, attrName);
  if (val === "true") return true;
  if (val === "false") return false;
  return null;
}

/** Read a numeric attribute from HCL body. */
export function getHclNumber(body: string, attrName: string): number | null {
  const val = getHclAttr(body, attrName);
  if (val === null) return null;
  const num = Number(val);
  return Number.isFinite(num) ? num : null;
}

/** Extract string array literals like `cidr_blocks = ["0.0.0.0/0"]` or `actions = [...]`. */
export function getHclStringList(body: string, attrName: string): string[] {
  const re = new RegExp(`(?:^|\\n)[ \\t]*${attrName}[ \\t]*=[ \\t]*\\[([\\s\\S]*?)\\]`, "m");
  const m = body.match(re);
  if (!m) return [];
  const items: string[] = [];
  const strRe = /"((?:\\.|[^"\\])*)"/g;
  let sm: RegExpExecArray | null;
  while ((sm = strRe.exec(m[1])) !== null) {
    items.push(sm[1]);
  }
  return items;
}

/** Find line number of an attribute or pattern inside a block body. */
export function findLineInBody(body: string, pattern: RegExp, baseStartLine: number): number {
  const m = body.match(pattern);
  if (!m || m.index === undefined) return baseStartLine;
  return baseStartLine + lineNumberAt(body, m.index) - 1;
}

/**
 * Extract embedded JSON IAM policies from HCL heredocs (`<<EOF ... EOF`) or `jsonencode({...})`.
 */
export function extractEmbeddedJsonPolicies(
  body: string,
  baseStartLine: number,
): Array<{ jsonText: string; line: number; attr: string }> {
  const found: Array<{ jsonText: string; line: number; attr: string }> = [];

  // 1. Heredoc policies: policy = <<EOF ... EOF or assume_role_policy = <<-POLICY ... POLICY
  const heredocRe =
    /(?:^|\n)[ \t]*(policy|assume_role_policy)[ \t]*=[ \t]*<<-?([A-Za-z_][A-Za-z0-9_]*)[ \t]*\r?\n([\s\S]*?)\r?\n[ \t]*\2\b/g;
  let hm: RegExpExecArray | null;
  while ((hm = heredocRe.exec(body)) !== null) {
    const line = baseStartLine + lineNumberAt(body, hm.index) - 1;
    found.push({ attr: hm[1], jsonText: hm[3].trim(), line });
  }

  // 2. jsonencode({ ... })
  const jeRe = /(?:^|\n)[ \t]*(policy|assume_role_policy)[ \t]*=[ \t]*jsonencode[ \t]*\([ \t]*\{/g;
  let jm: RegExpExecArray | null;
  while ((jm = jeRe.exec(body)) !== null) {
    const openBrace = body.indexOf("{", jm.index + jm[0].length - 1);
    if (openBrace === -1) continue;
    const closeBrace = findMatchingBrace(body, openBrace);
    if (closeBrace === -1) continue;
    const hclObj = body.slice(openBrace, closeBrace + 1);
    const jsonLike = hclObjectToJson(hclObj);
    const line = baseStartLine + lineNumberAt(body, jm.index) - 1;
    found.push({ attr: jm[1], jsonText: jsonLike, line });
    jeRe.lastIndex = closeBrace + 1;
  }

  return found;
}

/**
 * Best-effort deterministic conversion of an HCL object literal inside `jsonencode({...})`
 * into valid JSON so the same IAM rule evaluator can audit it accurately.
 */
export function hclObjectToJson(hcl: string): string {
  // Replace bare identifier keys `Key = ` or `"Key" = ` with `"Key": `
  // and strip trailing commas before `}` or `]`.
  let s = hcl;
  // Convert `"key" = ` to `"key": `
  s = s.replace(/("(?:\\.|[^"\\])*")[ \t]*=/g, "$1:");
  // Convert bare `Identifier = ` (at start of line or after `{` or `,`) to `"Identifier": `
  s = s.replace(/(^|[\n{,])[ \t]*([A-Za-z_][A-Za-z0-9_:-]*)[ \t]*=/g, '$1 "$2":');
  // Replace HCL variable interpolations / bare references like aws_s3_bucket.x.arn with placeholder strings
  s = s.replace(
    /:[ \t]*([a-zA-Z_][a-zA-Z0-9_]*\.[a-zA-Z0-9_.*-]+)(?=[ \t]*[,}\]\n])/g,
    ': "arn:aws:tf-ref:$1"',
  );
  // Insert missing commas between adjacent object properties/blocks on separate lines
  s = s.replace(/("|true|false|\d|\]|\})[ \t]*\r?\n([ \t]*"[^"]+"\s*:)/g, "$1,\n$2");
  // Insert missing commas between adjacent objects in an array `}\n{`
  s = s.replace(/\}[ \t]*\r?\n([ \t]*\{)/g, "},\n$1");
  // Remove trailing commas before `}` or `]`
  s = s.replace(/,([ \t\r\n]*[}\]])/g, "$1");
  return s;
}
