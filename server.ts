import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  evaluateAccess,
  projectRecordForActor,
  scanTextForPii,
} from './src/lib/rbacEngine.ts';
import { runEnrichmentPipeline } from './src/lib/enrichmentEngine.ts';
import {
  SEED_AUDIT_LOGS,
  SEED_POLICIES,
  SEED_RECORDS,
  SEED_ROLES,
  SEED_TABLES,
  SEED_TEAM_MEMBERS,
} from './src/data/seedSecurityData.ts';
import type {
  ActionType,
  OperationalRecord,
  ProjectedRecord,
  RoleDefinition,
  SchemaTable,
  SecurityAuditEntry,
  TableRolePolicy,
  TeamMember,
} from './src/lib/types.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DATA_DIR = path.resolve(__dirname, '.data');
const STATE_FILE = path.join(DATA_DIR, 'strataops_state.json');

interface PersistedState {
  roles: RoleDefinition[];
  teamMembers: TeamMember[];
  tables: SchemaTable[];
  policies: TableRolePolicy[];
  records: OperationalRecord[];
  auditLogs: SecurityAuditEntry[];
}

function loadState(): PersistedState {
  try {
    if (fs.existsSync(STATE_FILE)) {
      const raw = fs.readFileSync(STATE_FILE, 'utf8');
      const parsed = JSON.parse(raw) as PersistedState;
      if (parsed.roles && parsed.tables && parsed.policies && parsed.records) {
        return parsed;
      }
    }
  } catch {
    // Fall back to deterministic seed state
  }
  return {
    roles: structuredClone(SEED_ROLES),
    teamMembers: structuredClone(SEED_TEAM_MEMBERS),
    tables: structuredClone(SEED_TABLES),
    policies: structuredClone(SEED_POLICIES),
    records: structuredClone(SEED_RECORDS),
    auditLogs: structuredClone(SEED_AUDIT_LOGS),
  };
}

let state: PersistedState = loadState();
const activeReveals = new Set<string>(); // `${actorId}:${tableId}:${recordId}`

function saveState(): void {
  try {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    fs.writeFileSync(STATE_FILE, JSON.stringify(state, null, 2), 'utf8');
  } catch {
    // Non-fatal in read-only environments
  }
}

function appendAudit(entry: Omit<SecurityAuditEntry, 'id' | 'timestamp'>): SecurityAuditEntry {
  const full: SecurityAuditEntry = {
    ...entry,
    id: `aud-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
    timestamp: new Date().toISOString(),
  };
  state.auditLogs.unshift(full);
  state.auditLogs = state.auditLogs.slice(0, 100);
  saveState();
  return full;
}

function resolveActor(req: express.Request): { actor: TeamMember; role: RoleDefinition } {
  const actorId = String(req.header('x-ops-actor-id') || state.teamMembers[0].id);
  const actor = state.teamMembers.find((m) => m.id === actorId) ?? state.teamMembers[0];
  const role = state.roles.find((r) => r.id === actor.roleId) ?? state.roles[0];
  return { actor, role };
}

function buildProjectedRecords(actor: TeamMember, role: RoleDefinition): ProjectedRecord[] {
  const actorReveals = new Set<string>();
  for (const key of activeReveals) {
    const prefix = `${actor.id}:`;
    if (key.startsWith(prefix)) {
      actorReveals.add(key.slice(prefix.length));
    }
  }

  const out: ProjectedRecord[] = [];
  for (const record of state.records) {
    const table = state.tables.find((t) => t.id === record.tableId);
    if (!table) continue;
    const policy = state.policies.find((p) => p.tableId === table.id && p.roleId === role.id);
    const projected = projectRecordForActor({
      record,
      table,
      actor,
      role,
      policy,
      revealedRecordIds: actorReveals,
    });
    if (projected) {
      out.push(projected);
    }
  }
  return out;
}

async function createServer() {
  const app = express();
  app.use(express.json({ limit: '1mb' }));

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, service: 'strataops-rbac' });
  });

  app.get('/api/state', (req, res) => {
    const { actor, role } = resolveActor(req);
    const projectedRecords = buildProjectedRecords(actor, role);
    res.json({
      actor,
      role,
      roles: state.roles,
      teamMembers: state.teamMembers,
      tables: state.tables,
      policies: state.policies,
      records: projectedRecords,
      auditLogs: state.auditLogs,
    });
  });

  app.post('/api/records/:tableId/:recordId/reveal', (req, res) => {
    const { actor, role } = resolveActor(req);
    const { tableId, recordId } = req.params;
    const auditReason = typeof req.body?.reason === 'string' ? req.body.reason : '';

    const table = state.tables.find((t) => t.id === tableId);
    const record = state.records.find((r) => r.id === recordId && r.tableId === tableId);
    if (!table || !record) {
      return res.status(404).json({ error: 'Record not found.' });
    }

    const policy = state.policies.find((p) => p.tableId === table.id && p.roleId === role.id);
    const decision = evaluateAccess({
      actor,
      role,
      table,
      action: 'REVEAL_RAW_PII',
      record,
      policy,
      auditReason,
    });

    const auditEntry = appendAudit({
      actorId: actor.id,
      actorName: actor.fullName,
      actorRole: role.id,
      action: 'REVEAL_RAW_PII',
      targetTable: table.name,
      targetRecordId: record.id,
      decision: decision.decision,
      reason: decision.allowed ? auditReason.trim() : decision.reason,
      fieldsTouched: table.columns
        .filter((c) => c.sensitivity === 'CONFIDENTIAL_PII')
        .map((c) => c.name),
    });

    if (!decision.allowed) {
      return res.status(403).json({
        error: decision.reason,
        decision,
        auditEntry,
      });
    }

    activeReveals.add(`${actor.id}:${table.id}:${record.id}`);
    return res.json({
      decision,
      auditEntry,
      records: buildProjectedRecords(actor, role),
    });
  });

  app.post('/api/records/:tableId/:recordId/hide', (req, res) => {
    const { actor, role } = resolveActor(req);
    const { tableId, recordId } = req.params;
    activeReveals.delete(`${actor.id}:${tableId}:${recordId}`);
    return res.json({
      records: buildProjectedRecords(actor, role),
    });
  });

  app.patch('/api/records/:tableId/:recordId', (req, res) => {
    const { actor, role } = resolveActor(req);
    const { tableId, recordId } = req.params;
    const updates = req.body?.updates;

    if (!updates || typeof updates !== 'object' || Array.isArray(updates)) {
      return res.status(400).json({ error: 'Missing updates payload.' });
    }

    const table = state.tables.find((t) => t.id === tableId);
    const record = state.records.find((r) => r.id === recordId && r.tableId === tableId);
    if (!table || !record) {
      return res.status(404).json({ error: 'Record not found.' });
    }

    const validColNames = new Set(table.columns.map((c) => c.name));
    const targetFields = Object.keys(updates).filter((k) => validColNames.has(k));
    if (targetFields.length === 0) {
      return res.status(400).json({ error: 'No valid schema columns provided in update.' });
    }

    const policy = state.policies.find((p) => p.tableId === table.id && p.roleId === role.id);
    const decision = evaluateAccess({
      actor,
      role,
      table,
      action: 'EDIT_RECORD',
      record,
      policy,
      targetFields,
    });

    const auditEntry = appendAudit({
      actorId: actor.id,
      actorName: actor.fullName,
      actorRole: role.id,
      action: 'EDIT_RECORD',
      targetTable: table.name,
      targetRecordId: record.id,
      decision: decision.decision,
      reason: decision.reason,
      fieldsTouched: targetFields,
    });

    if (!decision.allowed) {
      return res.status(403).json({
        error: decision.reason,
        decision,
        auditEntry,
      });
    }

    for (const field of targetFields) {
      const col = table.columns.find((c) => c.name === field);
      const rawVal = updates[field];
      if (col?.dataType.startsWith('numeric')) {
        const parsedNum = Number(rawVal);
        if (!Number.isFinite(parsedNum)) {
          return res.status(400).json({ error: `Field ${field} must be numeric.` });
        }
        record.fields[field] = parsedNum;
      } else {
        record.fields[field] = String(rawVal).slice(0, 500);
      }
    }
    record.updatedAt = new Date().toISOString();
    saveState();

    return res.json({
      decision,
      auditEntry,
      records: buildProjectedRecords(actor, role),
    });
  });

  app.post('/api/simulate-access', (req, res) => {
    const memberId = String(req.body?.memberId || '');
    const tableId = String(req.body?.tableId || '');
    const recordId = String(req.body?.recordId || '');
    const action = String(req.body?.action || 'VIEW_MASKED') as ActionType;
    const targetFields = Array.isArray(req.body?.targetFields)
      ? req.body.targetFields.map(String)
      : [];
    const auditReason = typeof req.body?.auditReason === 'string' ? req.body.auditReason : '';

    const actor = state.teamMembers.find((m) => m.id === memberId);
    const table = state.tables.find((t) => t.id === tableId);
    if (!actor || !table) {
      return res.status(400).json({ error: 'Invalid actor or table selection.' });
    }
    const role = state.roles.find((r) => r.id === actor.roleId)!;
    const policy = state.policies.find((p) => p.tableId === table.id && p.roleId === role.id);
    const record = state.records.find((r) => r.id === recordId && r.tableId === table.id);

    const decision = evaluateAccess({
      actor,
      role,
      table,
      action,
      record,
      policy,
      targetFields,
      auditReason,
    });

    return res.json({ decision, actor, role, table: table.name });
  });

  app.patch('/api/policies/:policyId', (req, res) => {
    const { actor, role } = resolveActor(req);
    const { policyId } = req.params;
    const policyIndex = state.policies.findIndex((p) => p.id === policyId);
    if (policyIndex === -1) {
      return res.status(404).json({ error: 'Policy not found.' });
    }

    const existing = state.policies[policyIndex];
    const table = state.tables.find((t) => t.id === existing.tableId)!;

    const decision = evaluateAccess({
      actor,
      role,
      table,
      action: 'MANAGE_SCHEMA',
      policy: existing,
    });

    const auditEntry = appendAudit({
      actorId: actor.id,
      actorName: actor.fullName,
      actorRole: role.id,
      action: 'MANAGE_SCHEMA',
      targetTable: table.name,
      targetRecordId: policyId,
      decision: decision.decision,
      reason: decision.allowed
        ? `Updated ${existing.roleId} access policy on ${table.name}`
        : decision.reason,
      fieldsTouched: ['readLevel', 'writeLevel', 'allowRawReveal', 'allowedEditFields'],
    });

    if (!decision.allowed) {
      return res.status(403).json({
        error: decision.reason,
        decision,
        auditEntry,
      });
    }

    const patch = req.body ?? {};
    const updated: TableRolePolicy = {
      ...existing,
      readLevel: patch.readLevel ?? existing.readLevel,
      writeLevel: patch.writeLevel ?? existing.writeLevel,
      allowRawReveal:
        typeof patch.allowRawReveal === 'boolean' ? patch.allowRawReveal : existing.allowRawReveal,
      allowedReadFields: Array.isArray(patch.allowedReadFields)
        ? patch.allowedReadFields
        : existing.allowedReadFields,
      allowedEditFields: Array.isArray(patch.allowedEditFields)
        ? patch.allowedEditFields
        : existing.allowedEditFields,
    };

    state.policies[policyIndex] = updated;
    saveState();

    return res.json({
      policy: updated,
      policies: state.policies,
      records: buildProjectedRecords(actor, role),
      auditEntry,
    });
  });

  app.post('/api/scan', (req, res) => {
    const text = typeof req.body?.text === 'string' ? req.body.text : '';
    if (!text.trim()) {
      return res.status(400).json({ error: 'Provide operational text, JSON, or log content to scan.' });
    }
    const matches = scanTextForPii(text);
    return res.json({ matches });
  });

  app.post('/api/enrichment/run', (req, res) => {
    const { actor, role } = resolveActor(req);
    const fullName = typeof req.body?.fullName === 'string' ? req.body.fullName.trim() : '';
    const companyDomain =
      typeof req.body?.companyDomain === 'string' ? req.body.companyDomain.trim() : '';
    const email = typeof req.body?.email === 'string' ? req.body.email.trim() : '';
    const region = req.body?.region === 'EU-West' ? 'EU-West' : 'NA-East';
    const simulatePrimaryRateLimit = Boolean(req.body?.simulatePrimaryRateLimit);
    const ingestToVault = Boolean(req.body?.ingestToVault);

    if (!fullName && !email && !companyDomain) {
      return res
        .status(400)
        .json({ error: 'Provide at least a contact name, email, or company domain.' });
    }

    const result = runEnrichmentPipeline({
      actor,
      role,
      input: {
        fullName,
        companyDomain,
        email,
        region,
        simulatePrimaryRateLimit,
      },
    });

    const auditEntry = appendAudit({
      actorId: actor.id,
      actorName: actor.fullName,
      actorRole: role.id,
      action: 'RUN_ENRICHMENT',
      targetTable: 'operational_customers',
      targetRecordId: result.runId,
      decision: result.allowed ? 'ALLOW' : 'DENY',
      reason: result.allowed
        ? `Enriched contact via ${result.providersQueried.join(', ')} (confidence ${Math.round(result.confidenceScore * 100)}%)`
        : result.blockReason || 'Unauthorized enrichment attempt.',
      fieldsTouched: result.allowed ? ['email_address', 'phone_number', 'street_address'] : [],
    });

    if (!result.allowed) {
      return res.status(403).json({
        error: result.blockReason,
        result,
        auditEntry,
      });
    }

    if (ingestToVault) {
      const nextNum = 1041 + state.records.filter((r) => r.tableId === 'operational_customers').length;
      const newRecord: OperationalRecord = {
        id: `cust-${nextNum}`,
        tableId: 'operational_customers',
        departmentOwner: 'Support',
        region,
        updatedAt: new Date().toISOString(),
        fields: {
          account_id: `ACC-${nextNum}`,
          full_name: result.mergedFields.full_name,
          email_address: result.mergedFields.email_address,
          phone_number: result.mergedFields.phone_number,
          ssn_tin: null,
          street_address: result.mergedFields.street_address,
          account_tier: result.mergedFields.account_tier,
        },
        enrichmentMeta: {
          lastEnrichedAt: new Date().toISOString(),
          providersUsed: result.providersQueried,
          confidenceScore: result.confidenceScore,
          verificationStatus: 'VERIFIED',
        },
      };
      state.records.unshift(newRecord);
      result.recordIdCreatedOrUpdated = newRecord.id;
      saveState();
    }

    return res.json({
      result,
      auditEntry,
      records: buildProjectedRecords(actor, role),
    });
  });

  app.post('/api/reset-demo', (_req, res) => {
    state = {
      roles: structuredClone(SEED_ROLES),
      teamMembers: structuredClone(SEED_TEAM_MEMBERS),
      tables: structuredClone(SEED_TABLES),
      policies: structuredClone(SEED_POLICIES),
      records: structuredClone(SEED_RECORDS),
      auditLogs: structuredClone(SEED_AUDIT_LOGS),
    };
    activeReveals.clear();
    saveState();
    res.json({ ok: true });
  });

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(3000, '0.0.0.0', () => {
    console.log('StrataOps server listening on http://localhost:3000');
  });
}

createServer();
