export type SensitivityTier =
  | 'PUBLIC'
  | 'INTERNAL_OPS'
  | 'CONFIDENTIAL_PII'
  | 'RESTRICTED_SECRET';

export type MaskingStrategy =
  | 'NONE'
  | 'PARTIAL_LAST4'
  | 'EMAIL_MASK'
  | 'TOKEN_HASH_SHA256'
  | 'FULL_REDACT';

export type ReadAccessLevel = 'NONE' | 'MASKED' | 'RAW_WITH_AUDIT';
export type WriteAccessLevel = 'DENY' | 'SCOPED_EDIT' | 'FULL_EDIT';
export type ActionType = 'VIEW_MASKED' | 'REVEAL_RAW_PII' | 'EDIT_RECORD' | 'EXPORT_BULK' | 'MANAGE_SCHEMA' | 'RUN_ENRICHMENT';

export type RoleId =
  | 'platform_admin'
  | 'privacy_officer'
  | 'finance_ops'
  | 'support_ops'
  | 'security_auditor';

export interface RoleDefinition {
  id: RoleId;
  name: string;
  clearanceLevel: 1 | 2 | 3 | 4;
  description: string;
  canRevealRawPii: boolean;
  requiresAuditReason: boolean;
  canManageSchema: boolean;
  canExportBulk: boolean;
  canRunEnrichment: boolean;
  departmentScopeRestricted: boolean;
}

export interface TeamMember {
  id: string;
  fullName: string;
  email: string;
  roleId: RoleId;
  department: 'Security' | 'Finance' | 'Support' | 'Platform' | 'Audit';
  region: 'NA-East' | 'EU-West' | 'Global';
  mfaVerified: boolean;
  title: string;
}

export interface SchemaColumn {
  name: string;
  dataType: string;
  nullable: boolean;
  sensitivity: SensitivityTier;
  piiCategory?: string;
  maskingStrategy: MaskingStrategy;
  encryptedAtRest: boolean;
  vaultIsolated: boolean;
  description: string;
}

export interface SchemaTable {
  id: string;
  name: string;
  domain: string;
  description: string;
  rlsEnabled: boolean;
  rowScopeField: string;
  columns: SchemaColumn[];
}

export interface TableRolePolicy {
  id: string;
  tableId: string;
  roleId: RoleId;
  readLevel: ReadAccessLevel;
  writeLevel: WriteAccessLevel;
  allowedReadFields: string[];
  allowedEditFields: string[];
  rowScopeCondition: string;
  allowRawReveal: boolean;
}

export interface OperationalRecord {
  id: string;
  tableId: string;
  departmentOwner: 'Security' | 'Finance' | 'Support' | 'Platform' | 'Audit';
  region: 'NA-East' | 'EU-West';
  updatedAt: string;
  fields: Record<string, string | number | boolean | null>;
  enrichmentMeta?: {
    lastEnrichedAt: string;
    providersUsed: string[];
    confidenceScore: number;
    verificationStatus: 'VERIFIED' | 'PARTIAL' | 'PENDING';
  };
}

export interface FieldProjection {
  columnName: string;
  value: string | number | boolean | null;
  visibility: 'RAW' | 'MASKED' | 'REDACTED';
  sensitivity: SensitivityTier;
  editable: boolean;
}

export interface ProjectedRecord {
  id: string;
  tableId: string;
  departmentOwner: string;
  region: string;
  updatedAt: string;
  projectedFields: Record<string, FieldProjection>;
  canEditAny: boolean;
  canRevealRaw: boolean;
  enrichmentMeta?: OperationalRecord['enrichmentMeta'];
}

export interface AccessDecision {
  allowed: boolean;
  decision: 'ALLOW' | 'ALLOW_MASKED' | 'DENY';
  reason: string;
  matchedRuleId: string;
  missingRequirement?: string;
  editableFields: string[];
  visibleFields: string[];
}

export interface SecurityAuditEntry {
  id: string;
  timestamp: string;
  actorId: string;
  actorName: string;
  actorRole: RoleId;
  action: ActionType;
  targetTable: string;
  targetRecordId: string;
  decision: 'ALLOW' | 'ALLOW_MASKED' | 'DENY';
  reason: string;
  fieldsTouched: string[];
}

export interface PiiMatch {
  id: string;
  type: string;
  value: string;
  maskedValue: string;
  sensitivity: SensitivityTier;
  maskingStrategy: MaskingStrategy;
  confidence: number;
  line: number;
  fieldHint: string;
}

export interface EnrichmentStageResult {
  stage: string;
  status: 'COMPLETED' | 'SKIPPED' | 'BLOCKED' | 'RETRIED';
  latencyMs: number;
  summary: string;
  payloadPreview: Record<string, unknown>;
}

export interface EnrichmentRunResult {
  runId: string;
  startedAt: string;
  actorId: string;
  allowed: boolean;
  blockReason?: string;
  inputSummary: Record<string, string>;
  stages: EnrichmentStageResult[];
  mergedFields: Record<string, string>;
  confidenceScore: number;
  providersQueried: string[];
  recordIdCreatedOrUpdated?: string;
}
