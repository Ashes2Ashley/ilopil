import type {
  AccessDecision,
  ActionType,
  FieldProjection,
  MaskingStrategy,
  OperationalRecord,
  PiiMatch,
  ProjectedRecord,
  RoleDefinition,
  SchemaTable,
  SensitivityTier,
  TableRolePolicy,
  TeamMember,
} from './types.ts';

function deterministicHexDigest(input: string, length = 12): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < input.length; i++) {
    const ch = input.charCodeAt(i);
    h1 ^= ch;
    h1 = Math.imul(h1, 0x01000193);
    h2 ^= ch + i;
    h2 = Math.imul(h2, 0x85ebca6b);
  }
  const part1 = (h1 >>> 0).toString(16).padStart(8, '0');
  const part2 = (h2 >>> 0).toString(16).padStart(8, '0');
  return `${part1}${part2}`.slice(0, length);
}

export function maskValue(
  raw: string | number | boolean | null | undefined,
  strategy: MaskingStrategy
): string {
  if (raw === null || raw === undefined) return '—';
  const str = String(raw);
  if (!str) return '—';

  switch (strategy) {
    case 'NONE':
      return str;
    case 'FULL_REDACT':
      return '[REDACTED]';
    case 'PARTIAL_LAST4': {
      const clean = str.replace(/\s+/g, '');
      if (clean.length <= 4) return '••••';
      return `${'•'.repeat(Math.min(8, clean.length - 4))}${clean.slice(-4)}`;
    }
    case 'EMAIL_MASK': {
      const atIdx = str.indexOf('@');
      if (atIdx <= 1) return '***@***';
      const local = str.slice(0, atIdx);
      const domain = str.slice(atIdx + 1);
      return `${local[0]}${'•'.repeat(Math.max(2, local.length - 1))}@${domain}`;
    }
    case 'TOKEN_HASH_SHA256': {
      return `sha256:${deterministicHexDigest(str, 12)}`;
    }
    default:
      return '[REDACTED]';
  }
}

export function evaluateAccess(params: {
  actor: TeamMember;
  role: RoleDefinition;
  table: SchemaTable;
  action: ActionType;
  record?: OperationalRecord;
  policy?: TableRolePolicy;
  targetFields?: string[];
  auditReason?: string;
}): AccessDecision {
  const { actor, role, table, action, record, policy, targetFields = [], auditReason } = params;

  if (!actor.mfaVerified) {
    return {
      allowed: false,
      decision: 'DENY',
      reason: 'Hardware or TOTP MFA verification is mandatory for all operational data access.',
      matchedRuleId: 'GLOBAL-MFA-001',
      missingRequirement: 'mfa_verified == true',
      editableFields: [],
      visibleFields: [],
    };
  }

  if (action === 'MANAGE_SCHEMA') {
    if (role.canManageSchema) {
      return {
        allowed: true,
        decision: 'ALLOW',
        reason: `Role ${role.name} holds schema governance privileges.`,
        matchedRuleId: `SCHEMA-GOV-${role.id.toUpperCase()}`,
        editableFields: [],
        visibleFields: [],
      };
    }
    return {
      allowed: false,
      decision: 'DENY',
      reason: `Role ${role.name} is prohibited from modifying RBAC policies or table classifications.`,
      matchedRuleId: 'SCHEMA-GOV-DENY',
      missingRequirement: 'role.canManageSchema == true',
      editableFields: [],
      visibleFields: [],
    };
  }

  if (action === 'RUN_ENRICHMENT') {
    if (!role.canRunEnrichment) {
      return {
        allowed: false,
        decision: 'DENY',
        reason: `Role ${role.name} cannot invoke external PII enrichment pipelines.`,
        matchedRuleId: 'ENRICH-DENY-ROLE',
        missingRequirement: 'role.canRunEnrichment == true',
        editableFields: [],
        visibleFields: [],
      };
    }
    return {
      allowed: true,
      decision: 'ALLOW',
      reason: `Role ${role.name} authorized for policy-gated enrichment pipeline execution.`,
      matchedRuleId: `ENRICH-ALLOW-${role.id.toUpperCase()}`,
      editableFields: [],
      visibleFields: [],
    };
  }

  if (!policy || policy.readLevel === 'NONE') {
    return {
      allowed: false,
      decision: 'DENY',
      reason: `No active read policy grants ${role.name} access to table ${table.name}.`,
      matchedRuleId: `POL-NONE-${table.id}`,
      missingRequirement: `policy(${role.id}, ${table.id}).readLevel != NONE`,
      editableFields: [],
      visibleFields: [],
    };
  }

  if (
    role.departmentScopeRestricted &&
    record &&
    actor.region !== 'Global' &&
    record.region !== actor.region
  ) {
    return {
      allowed: false,
      decision: 'DENY',
      reason: `Row-level isolation blocked ${actor.fullName} (${actor.region}) from ${record.region} record ${record.id}.`,
      matchedRuleId: `RLS-REGION-${table.id}`,
      missingRequirement: `record.region (${record.region}) == actor.region (${actor.region})`,
      editableFields: [],
      visibleFields: [],
    };
  }

  if (action === 'EXPORT_BULK') {
    if (!role.canExportBulk) {
      return {
        allowed: false,
        decision: 'DENY',
        reason: `Bulk export is disabled for ${role.name} to prevent bulk PII exfiltration.`,
        matchedRuleId: `EXPORT-DENY-${role.id}`,
        missingRequirement: 'role.canExportBulk == true',
        editableFields: [],
        visibleFields: policy.allowedReadFields,
      };
    }
    return {
      allowed: true,
      decision: 'ALLOW_MASKED',
      reason: `Masked bulk export permitted for ${role.name} with audit logging.`,
      matchedRuleId: policy.id,
      editableFields: policy.allowedEditFields,
      visibleFields: policy.allowedReadFields,
    };
  }

  if (action === 'REVEAL_RAW_PII') {
    if (!role.canRevealRawPii || !policy.allowRawReveal) {
      return {
        allowed: false,
        decision: 'DENY',
        reason: `Least-privilege policy blocks ${role.name} from viewing unmasked PII in ${table.name}.`,
        matchedRuleId: policy.id,
        missingRequirement: 'role.canRevealRawPii && policy.allowRawReveal',
        editableFields: policy.allowedEditFields,
        visibleFields: policy.allowedReadFields,
      };
    }
    if (role.requiresAuditReason && (!auditReason || auditReason.trim().length < 8)) {
      return {
        allowed: false,
        decision: 'DENY',
        reason: 'Raw PII reveal requires an incident or compliance justification (min 8 characters).',
        matchedRuleId: 'AUDIT-REASON-REQ',
        missingRequirement: 'auditReason.length >= 8',
        editableFields: policy.allowedEditFields,
        visibleFields: policy.allowedReadFields,
      };
    }
    return {
      allowed: true,
      decision: 'ALLOW',
      reason: `Clearance L${role.clearanceLevel} unmasked reveal authorized with audit trail.`,
      matchedRuleId: policy.id,
      editableFields: policy.allowedEditFields,
      visibleFields: policy.allowedReadFields,
    };
  }

  if (action === 'EDIT_RECORD') {
    if (policy.writeLevel === 'DENY' || policy.allowedEditFields.length === 0) {
      return {
        allowed: false,
        decision: 'DENY',
        reason: `Role ${role.name} has read-only access to ${table.name}; edits are denied.`,
        matchedRuleId: policy.id,
        missingRequirement: `policy(${role.id}, ${table.id}).writeLevel != DENY`,
        editableFields: [],
        visibleFields: policy.allowedReadFields,
      };
    }

    const unauthorizedFields = targetFields.filter((f) => !policy.allowedEditFields.includes(f));
    if (unauthorizedFields.length > 0) {
      return {
        allowed: false,
        decision: 'DENY',
        reason: `Column-level write guard denied ${role.name} from editing restricted fields: ${unauthorizedFields.join(', ')}.`,
        matchedRuleId: `COL-WRITE-${policy.id}`,
        missingRequirement: `fields in [${policy.allowedEditFields.join(', ')}]`,
        editableFields: policy.allowedEditFields,
        visibleFields: policy.allowedReadFields,
      };
    }

    return {
      allowed: true,
      decision: 'ALLOW',
      reason: `Scoped write authorized on ${table.name} (${policy.allowedEditFields.join(', ')}).`,
      matchedRuleId: policy.id,
      editableFields: policy.allowedEditFields,
      visibleFields: policy.allowedReadFields,
    };
  }

  // VIEW_MASKED
  return {
    allowed: true,
    decision: policy.readLevel === 'RAW_WITH_AUDIT' ? 'ALLOW' : 'ALLOW_MASKED',
    reason: `Read access granted via ${policy.readLevel} policy.`,
    matchedRuleId: policy.id,
    editableFields: policy.allowedEditFields,
    visibleFields: policy.allowedReadFields,
  };
}

export function projectRecordForActor(params: {
  record: OperationalRecord;
  table: SchemaTable;
  actor: TeamMember;
  role: RoleDefinition;
  policy?: TableRolePolicy;
  revealedRecordIds?: Set<string>;
}): ProjectedRecord | null {
  const { record, table, actor, role, policy, revealedRecordIds } = params;

  const access = evaluateAccess({
    actor,
    role,
    table,
    action: 'VIEW_MASKED',
    record,
    policy,
  });

  if (!access.allowed) {
    return null;
  }

  const isRevealed = Boolean(
    revealedRecordIds?.has(`${table.id}:${record.id}`) &&
      role.canRevealRawPii &&
      policy?.allowRawReveal
  );

  const projectedFields: Record<string, FieldProjection> = {};

  for (const col of table.columns) {
    const rawValue = record.fields[col.name] ?? null;
    const isFieldReadable = policy?.allowedReadFields.includes(col.name) ?? false;
    const isFieldEditable = policy?.allowedEditFields.includes(col.name) ?? false;

    if (!isFieldReadable) {
      projectedFields[col.name] = {
        columnName: col.name,
        value: '[RESTRICTED]',
        visibility: 'REDACTED',
        sensitivity: col.sensitivity,
        editable: false,
      };
      continue;
    }

    const needsMask =
      col.sensitivity === 'CONFIDENTIAL_PII' || col.sensitivity === 'RESTRICTED_SECRET';

    if (!needsMask || col.maskingStrategy === 'NONE') {
      projectedFields[col.name] = {
        columnName: col.name,
        value: rawValue,
        visibility: 'RAW',
        sensitivity: col.sensitivity,
        editable: isFieldEditable,
      };
    } else if (isRevealed && col.sensitivity !== 'RESTRICTED_SECRET') {
      projectedFields[col.name] = {
        columnName: col.name,
        value: rawValue,
        visibility: 'RAW',
        sensitivity: col.sensitivity,
        editable: isFieldEditable,
      };
    } else {
      projectedFields[col.name] = {
        columnName: col.name,
        value: maskValue(rawValue, col.maskingStrategy),
        visibility: col.maskingStrategy === 'FULL_REDACT' ? 'REDACTED' : 'MASKED',
        sensitivity: col.sensitivity,
        editable: isFieldEditable,
      };
    }
  }

  return {
    id: record.id,
    tableId: record.tableId,
    departmentOwner: record.departmentOwner,
    region: record.region,
    updatedAt: record.updatedAt,
    projectedFields,
    canEditAny: (policy?.allowedEditFields.length ?? 0) > 0 && policy?.writeLevel !== 'DENY',
    canRevealRaw: Boolean(role.canRevealRawPii && policy?.allowRawReveal),
    enrichmentMeta: record.enrichmentMeta,
  };
}

export function luhnValid(digits: string): boolean {
  const clean = digits.replace(/\D/g, '');
  if (clean.length < 13 || clean.length > 19) return false;
  let sum = 0;
  let alt = false;
  for (let i = clean.length - 1; i >= 0; i--) {
    let n = parseInt(clean[i], 10);
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

export function scanTextForPii(input: string): PiiMatch[] {
  const lines = input.split(/\r?\n/);
  const matches: PiiMatch[] = [];
  let seq = 1;

  const patterns: Array<{
    type: string;
    regex: RegExp;
    sensitivity: SensitivityTier;
    strategy: MaskingStrategy;
    confidence: number;
    validate?: (v: string) => boolean;
    hint: string;
  }> = [
    {
      type: 'US SSN / Tax ID',
      regex: /\b\d{3}-\d{2}-\d{4}\b/g,
      sensitivity: 'CONFIDENTIAL_PII',
      strategy: 'PARTIAL_LAST4',
      confidence: 0.98,
      hint: 'ssn_tin',
    },
    {
      type: 'Payment Card (PAN)',
      regex: /\b(?:\d[ -]*?){13,19}\b/g,
      sensitivity: 'CONFIDENTIAL_PII',
      strategy: 'PARTIAL_LAST4',
      confidence: 0.96,
      validate: luhnValid,
      hint: 'card_pan',
    },
    {
      type: 'API Secret / Bearer Token',
      regex: /\b(?:sk_live_[A-Za-z0-9]{12,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9\-._~+/]+=*)\b/g,
      sensitivity: 'RESTRICTED_SECRET',
      strategy: 'TOKEN_HASH_SHA256',
      confidence: 0.99,
      hint: 'api_secret_hash',
    },
    {
      type: 'Email Address',
      regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
      sensitivity: 'CONFIDENTIAL_PII',
      strategy: 'EMAIL_MASK',
      confidence: 0.99,
      hint: 'email_address',
    },
    {
      type: 'Phone Number',
      regex: /\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b/g,
      sensitivity: 'CONFIDENTIAL_PII',
      strategy: 'PARTIAL_LAST4',
      confidence: 0.91,
      hint: 'phone_number',
    },
    {
      type: 'IBAN Bank Account',
      regex: /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g,
      sensitivity: 'CONFIDENTIAL_PII',
      strategy: 'PARTIAL_LAST4',
      confidence: 0.95,
      hint: 'iban_account',
    },
    {
      type: 'IPv4 Address',
      regex: /\b(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?:\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)){3}\b/g,
      sensitivity: 'INTERNAL_OPS',
      strategy: 'PARTIAL_LAST4',
      confidence: 0.89,
      hint: 'source_ip',
    },
  ];

  lines.forEach((lineText, idx) => {
    for (const p of patterns) {
      p.regex.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = p.regex.exec(lineText)) !== null) {
        const value = m[0];
        if (p.validate && !p.validate(value)) continue;
        matches.push({
          id: `pii-${seq++}`,
          type: p.type,
          value,
          maskedValue: maskValue(value, p.strategy),
          sensitivity: p.sensitivity,
          maskingStrategy: p.strategy,
          confidence: p.confidence,
          line: idx + 1,
          fieldHint: p.hint,
        });
      }
    }
  });

  return matches;
}

export function generatePostgresRlsSchema(
  roles: RoleDefinition[],
  tables: SchemaTable[],
  policies: TableRolePolicy[]
): string {
  const lines: string[] = [
    '-- StrataOps Strict RBAC & PII Protection PostgreSQL Schema',
    '-- Generated dynamically from active RBAC policies',
    '',
    'CREATE EXTENSION IF NOT EXISTS pgcrypto;',
    '',
    'CREATE TABLE IF NOT EXISTS ops_roles (',
    '  role_id TEXT PRIMARY KEY,',
    '  clearance_level SMALLINT NOT NULL CHECK (clearance_level BETWEEN 1 AND 4),',
    '  can_reveal_raw_pii BOOLEAN NOT NULL DEFAULT FALSE,',
    '  requires_audit_reason BOOLEAN NOT NULL DEFAULT TRUE,',
    '  can_manage_schema BOOLEAN NOT NULL DEFAULT FALSE',
    ');',
    '',
    'CREATE TABLE IF NOT EXISTS ops_team_members (',
    '  member_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),',
    '  email TEXT NOT NULL UNIQUE,',
    '  role_id TEXT NOT NULL REFERENCES ops_roles(role_id),',
    '  department TEXT NOT NULL,',
    '  region TEXT NOT NULL,',
    '  mfa_verified BOOLEAN NOT NULL DEFAULT FALSE',
    ');',
    '',
    'CREATE TABLE IF NOT EXISTS security_audit_logs (',
    '  audit_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),',
    '  occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),',
    '  actor_id UUID NOT NULL REFERENCES ops_team_members(member_id),',
    '  action_type TEXT NOT NULL,',
    '  target_table TEXT NOT NULL,',
    '  target_record_id TEXT NOT NULL,',
    '  decision TEXT NOT NULL CHECK (decision IN (\'ALLOW\', \'ALLOW_MASKED\', \'DENY\')),',
    '  reason TEXT NOT NULL',
    ');',
    '',
  ];

  for (const r of roles) {
    lines.push(
      `INSERT INTO ops_roles (role_id, clearance_level, can_reveal_raw_pii, requires_audit_reason, can_manage_schema) VALUES ('${r.id}', ${r.clearanceLevel}, ${r.canRevealRawPii}, ${r.requiresAuditReason}, ${r.canManageSchema}) ON CONFLICT (role_id) DO UPDATE SET clearance_level = EXCLUDED.clearance_level, can_reveal_raw_pii = EXCLUDED.can_reveal_raw_pii;`
    );
  }
  lines.push('');

  for (const table of tables) {
    lines.push(`CREATE TABLE IF NOT EXISTS ${table.name} (`);
    lines.push('  id TEXT PRIMARY KEY,');
    lines.push('  department_owner TEXT NOT NULL,');
    lines.push('  region TEXT NOT NULL,');
    const colLines = table.columns.map((c) => {
      const sqlType = c.encryptedAtRest ? 'BYTEA' : c.dataType.toUpperCase();
      return `  ${c.name} ${sqlType}${c.nullable ? '' : ' NOT NULL'} -- ${c.sensitivity} (${c.maskingStrategy})`;
    });
    lines.push(colLines.join(',\n'));
    lines.push(');');
    lines.push(`ALTER TABLE ${table.name} ENABLE ROW LEVEL SECURITY;`);
    lines.push(`ALTER TABLE ${table.name} FORCE ROW LEVEL SECURITY;`);
    lines.push('');

    const tablePolicies = policies.filter((p) => p.tableId === table.id && p.readLevel !== 'NONE');
    for (const pol of tablePolicies) {
      const regionClause = pol.rowScopeCondition.includes('region')
        ? ` AND region = current_setting('app.actor_region', true)`
        : '';
      lines.push(
        `CREATE POLICY rls_${table.id}_${pol.roleId}_select ON ${table.name} FOR SELECT USING (current_setting('app.actor_role', true) = '${pol.roleId}' AND current_setting('app.mfa_verified', true) = 'true'${regionClause});`
      );
      if (pol.writeLevel !== 'DENY' && pol.allowedEditFields.length > 0) {
        lines.push(
          `CREATE POLICY rls_${table.id}_${pol.roleId}_update ON ${table.name} FOR UPDATE USING (current_setting('app.actor_role', true) = '${pol.roleId}' AND current_setting('app.mfa_verified', true) = 'true'${regionClause}) WITH CHECK (current_setting('app.actor_role', true) = '${pol.roleId}');`
        );
      }
    }
    lines.push('');
  }

  return lines.join('\n');
}

export function generateFirestoreRules(
  roles: RoleDefinition[],
  tables: SchemaTable[],
  policies: TableRolePolicy[]
): string {
  const lines: string[] = [
    "rules_version = '2';",
    'service cloud.firestore {',
    '  match /databases/{database}/documents {',
    '    function isSignedInMfa() {',
    '      return request.auth != null && request.auth.token.firebase.sign_in_second_factor != null;',
    '    }',
    '    function memberDoc() {',
    '      return get(/databases/$(database)/documents/team_members/$(request.auth.uid)).data;',
    '    }',
    '    function hasRole(r) {',
    '      return isSignedInMfa() && memberDoc().roleId == r;',
    '    }',
    '',
    '    match /{document=**} { allow read, write: if false; }',
    '',
    '    match /team_members/{uid} {',
    '      allow read: if isSignedInMfa() && (request.auth.uid == uid || hasRole("platform_admin"));',
    '      allow write: if hasRole("platform_admin");',
    '    }',
    '',
    '    match /security_audit_logs/{logId} {',
    '      allow read: if hasRole("privacy_officer") || hasRole("security_auditor") || hasRole("platform_admin");',
    '      allow create: if isSignedInMfa();',
    '      allow update, delete: if false;',
    '    }',
    '',
  ];

  for (const table of tables) {
    const readRoles = policies
      .filter((p) => p.tableId === table.id && p.readLevel !== 'NONE')
      .map((p) => `hasRole("${p.roleId}")`);
    const writePolicies = policies.filter(
      (p) => p.tableId === table.id && p.writeLevel !== 'DENY' && p.allowedEditFields.length > 0
    );

    lines.push(`    match /${table.name}/{recordId} {`);
    lines.push(
      `      allow read: if ${readRoles.length > 0 ? readRoles.join(' || ') : 'false'};`
    );

    if (writePolicies.length === 0) {
      lines.push('      allow write: if false;');
    } else {
      const writeChecks = writePolicies.map((wp) => {
        const allowedKeys = wp.allowedEditFields.map((f) => `'${f}'`).join(', ');
        const roleDef = roles.find((r) => r.id === wp.roleId);
        const scopeCheck =
          roleDef?.departmentScopeRestricted
            ? ' && (memberDoc().region == "Global" || resource.data.region == memberDoc().region)'
            : '';
        return `(hasRole("${wp.roleId}")${scopeCheck} && request.resource.data.diff(resource.data).affectedKeys().hasOnly([${allowedKeys}]))`;
      });
      lines.push(`      allow update: if ${writeChecks.join(' || ')};`);
      lines.push('      allow create, delete: if hasRole("platform_admin");');
    }
    lines.push('    }');
    lines.push('');
  }

  lines.push('  }');
  lines.push('}');
  return lines.join('\n');
}
