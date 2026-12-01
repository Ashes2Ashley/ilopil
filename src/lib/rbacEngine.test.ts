import test from 'node:test';
import assert from 'node:assert/strict';
import {
  evaluateAccess,
  generateFirestoreRules,
  generatePostgresRlsSchema,
  maskValue,
  projectRecordForActor,
  scanTextForPii,
} from './rbacEngine.ts';
import { runEnrichmentPipeline } from './enrichmentEngine.ts';
import {
  SEED_POLICIES,
  SEED_RECORDS,
  SEED_ROLES,
  SEED_TABLES,
  SEED_TEAM_MEMBERS,
} from '../data/seedSecurityData.ts';

function getCtx(memberId: string, tableId: string) {
  const actor = SEED_TEAM_MEMBERS.find((m) => m.id === memberId)!;
  const role = SEED_ROLES.find((r) => r.id === actor.roleId)!;
  const table = SEED_TABLES.find((t) => t.id === tableId)!;
  const policy = SEED_POLICIES.find((p) => p.tableId === tableId && p.roleId === role.id);
  return { actor, role, table, policy };
}

test('maskValue applies partial, email, hash, and full redaction strategies', () => {
  assert.equal(maskValue('412-88-6789', 'PARTIAL_LAST4'), '•••••••6789');
  assert.equal(maskValue('claire.bennett@northstar.com', 'EMAIL_MASK'), 'c•••••••••••••@northstar.com');
  assert.equal(maskValue('450 Mission St', 'FULL_REDACT'), '[REDACTED]');
  assert.ok(maskValue('sk_live_secret_1234', 'TOKEN_HASH_SHA256').startsWith('sha256:'));
});

test('strict RBAC blocks Support Ops from revealing raw PII and cross-region records', () => {
  const { actor, role, table, policy } = getCtx('mem_jordan', 'operational_customers');
  const naRecord = SEED_RECORDS.find((r) => r.id === 'cust-1041')!;
  const euRecord = SEED_RECORDS.find((r) => r.id === 'cust-1042')!;

  // NA-East masked read succeeds
  const viewDecision = evaluateAccess({
    actor,
    role,
    table,
    action: 'VIEW_MASKED',
    record: naRecord,
    policy,
  });
  assert.equal(viewDecision.allowed, true);
  assert.equal(viewDecision.decision, 'ALLOW_MASKED');

  // EU-West cross-region read denied by row-level isolation
  const crossRegionDecision = evaluateAccess({
    actor,
    role,
    table,
    action: 'VIEW_MASKED',
    record: euRecord,
    policy,
  });
  assert.equal(crossRegionDecision.allowed, false);
  assert.equal(crossRegionDecision.decision, 'DENY');

  // Raw PII reveal denied for Support Ops
  const revealDecision = evaluateAccess({
    actor,
    role,
    table,
    action: 'REVEAL_RAW_PII',
    record: naRecord,
    policy,
    auditReason: 'Checking customer ticket',
  });
  assert.equal(revealDecision.allowed, false);
});

test('column-level write guard allows Finance Ops to update payout_status but blocks iban_account edits', () => {
  const { actor, role, table, policy } = getCtx('mem_elena', 'billing_ledger');
  const billRecord = SEED_RECORDS.find((r) => r.id === 'bill-2091')!;

  const allowedEdit = evaluateAccess({
    actor,
    role,
    table,
    action: 'EDIT_RECORD',
    record: billRecord,
    policy,
    targetFields: ['payout_status'],
  });
  assert.equal(allowedEdit.allowed, true);

  const blockedEdit = evaluateAccess({
    actor,
    role,
    table,
    action: 'EDIT_RECORD',
    record: billRecord,
    policy,
    targetFields: ['iban_account'],
  });
  assert.equal(blockedEdit.allowed, false);
  assert.match(blockedEdit.reason, /iban_account/);
});

test('Privacy Officer can reveal raw PII only when valid audit reason is provided', () => {
  const { actor, role, table, policy } = getCtx('mem_maya', 'operational_customers');
  const record = SEED_RECORDS.find((r) => r.id === 'cust-1041')!;

  const missingReason = evaluateAccess({
    actor,
    role,
    table,
    action: 'REVEAL_RAW_PII',
    record,
    policy,
    auditReason: 'short',
  });
  assert.equal(missingReason.allowed, false);

  const validReason = evaluateAccess({
    actor,
    role,
    table,
    action: 'REVEAL_RAW_PII',
    record,
    policy,
    auditReason: 'DSAR-2026-884 verification audit',
  });
  assert.equal(validReason.allowed, true);

  const projectedMasked = projectRecordForActor({
    record,
    table,
    actor,
    role,
    policy,
    revealedRecordIds: new Set(),
  });
  assert.equal(projectedMasked?.projectedFields.ssn_tin.visibility, 'MASKED');

  const projectedRevealed = projectRecordForActor({
    record,
    table,
    actor,
    role,
    policy,
    revealedRecordIds: new Set(['operational_customers:cust-1041']),
  });
  assert.equal(projectedRevealed?.projectedFields.ssn_tin.visibility, 'RAW');
  assert.equal(projectedRevealed?.projectedFields.ssn_tin.value, '412-88-6789');
});

test('scanTextForPii detects SSN, email, API secret, and Luhn-valid cards while rejecting invalid cards', () => {
  const sample = [
    'contact: alice@ops-vault.io',
    'ssn: 123-45-6789',
    'token: sk_live_9876543210abcdef',
    'valid_pan: 4532 8910 4421 7785',
    'bad_pan: 4532 8910 4421 7789',
  ].join('\n');

  const matches = scanTextForPii(sample);
  const types = matches.map((m) => m.type);
  assert.ok(types.includes('Email Address'));
  assert.ok(types.includes('US SSN / Tax ID'));
  assert.ok(types.includes('API Secret / Bearer Token'));
  assert.equal(matches.filter((m) => m.type === 'Payment Card (PAN)').length, 1);
});

test('schema generators produce PostgreSQL RLS policies and Firestore rules', () => {
  const sql = generatePostgresRlsSchema(SEED_ROLES, SEED_TABLES, SEED_POLICIES);
  assert.match(sql, /ENABLE ROW LEVEL SECURITY/);
  assert.match(sql, /CREATE POLICY rls_operational_customers_support_ops_select/);

  const rules = generateFirestoreRules(SEED_ROLES, SEED_TABLES, SEED_POLICIES);
  assert.match(rules, /rules_version = '2'/);
  assert.match(rules, /match \/operational_customers\/\{recordId\}/);
});

test('enrichment pipeline enforces RBAC gate and supports failover waterfall', () => {
  const auditor = SEED_TEAM_MEMBERS.find((m) => m.id === 'mem_devon')!;
  const auditorRole = SEED_ROLES.find((r) => r.id === auditor.roleId)!;

  const blocked = runEnrichmentPipeline({
    actor: auditor,
    role: auditorRole,
    input: { fullName: 'Test User', companyDomain: 'example.com' },
  });
  assert.equal(blocked.allowed, false);
  assert.equal(blocked.stages[0].status, 'BLOCKED');

  const admin = SEED_TEAM_MEMBERS.find((m) => m.id === 'mem_kai')!;
  const adminRole = SEED_ROLES.find((r) => r.id === admin.roleId)!;
  const succeeded = runEnrichmentPipeline({
    actor: admin,
    role: adminRole,
    input: {
      fullName: 'Nadia Vance',
      companyDomain: 'helixfreight.io',
      simulatePrimaryRateLimit: true,
    },
  });
  assert.equal(succeeded.allowed, true);
  assert.equal(succeeded.stages[1].status, 'RETRIED');
  assert.ok(succeeded.providersQueried.includes('Clearbit Enrichment Waterfall'));
  assert.equal(succeeded.mergedFields.email_address, 'nadia.vance@helixfreight.io');
});
