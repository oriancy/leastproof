export { auditContent, auditFiles, EXAMPLES, LEASTPROOF_VERSION } from "./engine/auditor";
export { parseHclBlocks, stripHclCommentsPreserveLines } from "./engine/hclParser";
export { generateRemediationPatches } from "./engine/patcher";
export {
  createSha256Manifest,
  sanitizeCsvCell,
  toAuditorMarkdown,
  toPrComment,
  toSafeCsv,
  toSarif210,
  toSignedAuditJson,
} from "./exporters/exporters";
export { sha256Hex } from "./exporters/sha256";
export {
  activatePolarLicense,
  isValidKeyFormat,
  isWithinOfflineGrace,
  LICENSE_PREFIX,
  OFFLINE_GRACE_MS,
  POLAR_API_BASE,
  POLAR_ORGANIZATION_ID,
  validatePolarLicense,
} from "./licensing/polarLicense";
export { RULES_BY_ID, RULES_CATALOG } from "./rules/catalog";
export type {
  AuditFileInput,
  AuditReport,
  BlastRadiusSummary,
  ComplianceMapping,
  Finding,
  RemediationPatch,
  RuleCategory,
  RuleMeta,
  Severity,
} from "./types";
