import React, { useState } from 'react';
import { ShieldAlert, ShieldCheck } from 'lucide-react';
import type {
  AccessDecision,
  ActionType,
  RoleDefinition,
  SchemaTable,
  TableRolePolicy,
  TeamMember,
} from '../lib/types.ts';

interface RbacMatrixViewProps {
  tables: SchemaTable[];
  roles: RoleDefinition[];
  policies: TableRolePolicy[];
  teamMembers: TeamMember[];
  activeActor: TeamMember;
  onUpdatePolicy: (
    policyId: string,
    patch: Partial<TableRolePolicy>
  ) => Promise<{ ok: boolean; error?: string }>;
  onSimulateAccess: (payload: {
    memberId: string;
    tableId: string;
    recordId: string;
    action: ActionType;
    targetFields: string[];
    auditReason: string;
  }) => Promise<{ decision: AccessDecision } | null>;
}

const SAMPLE_RECORD_BY_TABLE: Record<string, Array<{ id: string; label: string }>> = {
  operational_customers: [
    { id: 'cust-1041', label: 'cust-1041 (NA-East · Claire Bennett)' },
    { id: 'cust-1042', label: 'cust-1042 (EU-West · Henrik Lindqvist)' },
  ],
  billing_ledger: [
    { id: 'bill-2091', label: 'bill-2091 (NA-East · $148,500)' },
    { id: 'bill-2092', label: 'bill-2092 (EU-West · $92,400)' },
  ],
  support_incidents: [
    { id: 'inc-3011', label: 'inc-3011 (NA-East · SEV-2)' },
    { id: 'inc-3012', label: 'inc-3012 (EU-West · SEV-1)' },
  ],
  api_credentials_vault: [
    { id: 'cred-4001', label: 'cred-4001 (NA-East · PeopleDataLabs)' },
  ],
};

export function RbacMatrixView({
  tables,
  roles,
  policies,
  teamMembers,
  activeActor,
  onUpdatePolicy,
  onSimulateAccess,
}: RbacMatrixViewProps) {
  const [selectedTableId, setSelectedTableId] = useState<string>(tables[0]?.id ?? '');
  const [policyFeedback, setPolicyFeedback] = useState<{
    type: 'success' | 'error';
    message: string;
  } | null>(null);

  // Simulator state
  const [simMemberId, setSimMemberId] = useState<string>('mem_jordan');
  const [simTableId, setSimTableId] = useState<string>('operational_customers');
  const [simRecordId, setSimRecordId] = useState<string>('cust-1042');
  const [simAction, setSimAction] = useState<ActionType>('REVEAL_RAW_PII');
  const [simField, setSimField] = useState<string>('ssn_tin');
  const [simReason, setSimReason] = useState<string>('');
  const [simResult, setSimResult] = useState<AccessDecision | null>(null);

  const selectedTable = tables.find((t) => t.id === selectedTableId) ?? tables[0];

  async function handleCycleRead(policy: TableRolePolicy) {
    const order: Array<TableRolePolicy['readLevel']> = ['NONE', 'MASKED', 'RAW_WITH_AUDIT'];
    const next = order[(order.indexOf(policy.readLevel) + 1) % order.length];
    const res = await onUpdatePolicy(policy.id, {
      readLevel: next,
      allowRawReveal: next === 'RAW_WITH_AUDIT',
    });
    if (!res.ok) {
      setPolicyFeedback({ type: 'error', message: res.error || 'Policy update denied.' });
    } else {
      setPolicyFeedback({
        type: 'success',
        message: `Updated ${policy.roleId} read level on ${policy.tableId} to ${next}.`,
      });
    }
  }

  async function handleToggleWrite(policy: TableRolePolicy) {
    const nextWrite = policy.writeLevel === 'DENY' ? 'SCOPED_EDIT' : 'DENY';
    const fallbackField = selectedTable?.columns[selectedTable.columns.length - 1]?.name;
    const nextEditFields =
      nextWrite === 'DENY'
        ? []
        : policy.allowedEditFields.length > 0
          ? policy.allowedEditFields
          : fallbackField
            ? [fallbackField]
            : [];
    const res = await onUpdatePolicy(policy.id, {
      writeLevel: nextWrite,
      allowedEditFields: nextEditFields,
    });
    if (!res.ok) {
      setPolicyFeedback({ type: 'error', message: res.error || 'Policy update denied.' });
    } else {
      setPolicyFeedback({
        type: 'success',
        message: `Updated ${policy.roleId} write guard on ${policy.tableId} to ${nextWrite}.`,
      });
    }
  }

  async function handleRunSimulation(e: React.FormEvent) {
    e.preventDefault();
    const res = await onSimulateAccess({
      memberId: simMemberId,
      tableId: simTableId,
      recordId: simRecordId,
      action: simAction,
      targetFields: simAction === 'EDIT_RECORD' ? [simField] : [],
      auditReason: simReason,
    });
    if (res) {
      setSimResult(res.decision);
    }
  }

  const simTable = tables.find((t) => t.id === simTableId) ?? tables[0];

  return (
    <div className="space-y-8">
      <div className="space-y-4">
        <div>
          <h2 className="font-display text-2xl font-semibold text-slate-900">
            Role-Based Access Control Matrix
          </h2>
          <p className="mt-1 text-sm text-slate-600">
            Active operator: <span className="font-medium text-slate-900">{activeActor.fullName}</span>.
            Only Platform Admins or Privacy Officers can modify schema rules; unauthorized roles
            receive HTTP 403 rejections.
          </p>
        </div>

        <div className="inline-flex flex-wrap items-center gap-1 p-1 bg-slate-100 rounded-lg">
          {tables.map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => setSelectedTableId(t.id)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                selectedTable?.id === t.id
                  ? 'bg-white text-slate-900 shadow-sm'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {t.name}
            </button>
          ))}
        </div>
      </div>

      {policyFeedback && (
        <div
          role="alert"
          className={`flex items-center justify-between gap-3 px-4 py-3 rounded-lg border text-xs ${
            policyFeedback.type === 'error'
              ? 'bg-red-50 border-red-200 text-red-800'
              : 'bg-emerald-50 border-emerald-200 text-emerald-800'
          }`}
        >
          <span>{policyFeedback.message}</span>
          <button
            type="button"
            onClick={() => setPolicyFeedback(null)}
            className="font-medium underline"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Role x Policy Grid */}
      {selectedTable && (
        <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
            <div>
              <h3 className="font-mono text-sm font-semibold text-slate-900">
                {selectedTable.name} · Role Policy Enforcement
              </h3>
              <p className="text-xs text-slate-500 mt-0.5">
                Click Read or Write cells to toggle enforcement levels on the live server.
              </p>
            </div>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-slate-500 font-medium">
                  <th className="py-3 px-4">Role</th>
                  <th className="py-3 px-3">Read Policy</th>
                  <th className="py-3 px-3">Write Policy</th>
                  <th className="py-3 px-3">Row Isolation Scope</th>
                  <th className="py-3 px-3">Readable Columns</th>
                  <th className="py-3 px-4">Editable Columns</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {roles.map((role) => {
                  const policy = policies.find(
                    (p) => p.tableId === selectedTable.id && p.roleId === role.id
                  );
                  if (!policy) return null;
                  return (
                    <tr key={role.id} className="hover:bg-slate-50/70">
                      <td className="py-3 px-4">
                        <div className="font-medium text-slate-900">{role.name}</div>
                        <div className="font-mono text-slate-400">L{role.clearanceLevel}</div>
                      </td>
                      <td className="py-3 px-3">
                        <button
                          type="button"
                          onClick={() => handleCycleRead(policy)}
                          aria-label={`Cycle read policy for ${role.name}`}
                          className={`px-2.5 py-1 rounded border font-mono text-xs font-medium whitespace-nowrap ${
                            policy.readLevel === 'RAW_WITH_AUDIT'
                              ? 'border-emerald-300 bg-emerald-50 text-emerald-800'
                              : policy.readLevel === 'MASKED'
                                ? 'border-amber-300 bg-amber-50 text-amber-800'
                                : 'border-red-300 bg-red-50 text-red-800'
                          }`}
                        >
                          {policy.readLevel}
                        </button>
                      </td>
                      <td className="py-3 px-3">
                        <button
                          type="button"
                          onClick={() => handleToggleWrite(policy)}
                          aria-label={`Toggle write policy for ${role.name}`}
                          className={`px-2.5 py-1 rounded border font-mono text-xs font-medium whitespace-nowrap ${
                            policy.writeLevel === 'DENY'
                              ? 'border-slate-300 bg-slate-100 text-slate-600'
                              : 'border-blue-300 bg-blue-50 text-blue-800'
                          }`}
                        >
                          {policy.writeLevel}
                        </button>
                      </td>
                      <td className="py-3 px-3 font-mono text-slate-600">
                        {policy.rowScopeCondition}
                      </td>
                      <td className="py-3 px-3 font-mono text-slate-700 max-w-xs">
                        {policy.allowedReadFields.length > 0
                          ? policy.allowedReadFields.join(', ')
                          : 'None'}
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-700">
                        {policy.allowedEditFields.length > 0
                          ? policy.allowedEditFields.join(', ')
                          : 'Read-only'}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Interactive Policy Decision Simulator */}
      <div className="bg-white border border-slate-200 rounded-lg p-6 space-y-5">
        <div>
          <h3 className="font-display text-base font-semibold text-slate-900">
            Access Decision Simulator
          </h3>
          <p className="text-xs text-slate-500 mt-0.5">
            Verify how the server evaluates specific team member, record, and column combinations.
          </p>
        </div>

        <form onSubmit={handleRunSimulation} className="grid grid-cols-1 md:grid-cols-5 gap-3 items-end">
          <div>
            <label htmlFor="sim-member" className="block text-xs font-medium text-slate-700 mb-1">
              Team Member
            </label>
            <select
              id="sim-member"
              value={simMemberId}
              onChange={(e) => setSimMemberId(e.target.value)}
              className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-2 text-xs text-slate-900"
            >
              {teamMembers.map((m) => (
                <option key={m.id} value={m.id}>
                  {m.fullName} ({m.roleId})
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="sim-table" className="block text-xs font-medium text-slate-700 mb-1">
              Target Table
            </label>
            <select
              id="sim-table"
              value={simTableId}
              onChange={(e) => {
                const nextTable = e.target.value;
                setSimTableId(nextTable);
                const firstRec = SAMPLE_RECORD_BY_TABLE[nextTable]?.[0]?.id ?? '';
                setSimRecordId(firstRec);
                const tbl = tables.find((t) => t.id === nextTable);
                setSimField(tbl?.columns[0]?.name ?? '');
              }}
              className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-2 text-xs text-slate-900"
            >
              {tables.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="sim-record" className="block text-xs font-medium text-slate-700 mb-1">
              Target Record
            </label>
            <select
              id="sim-record"
              value={simRecordId}
              onChange={(e) => setSimRecordId(e.target.value)}
              className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-2 text-xs text-slate-900"
            >
              {(SAMPLE_RECORD_BY_TABLE[simTableId] ?? []).map((r) => (
                <option key={r.id} value={r.id}>
                  {r.label}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="sim-action" className="block text-xs font-medium text-slate-700 mb-1">
              Operation
            </label>
            <select
              id="sim-action"
              value={simAction}
              onChange={(e) => setSimAction(e.target.value as ActionType)}
              className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-2 text-xs text-slate-900"
            >
              <option value="VIEW_MASKED">View Masked Record</option>
              <option value="REVEAL_RAW_PII">Reveal Unmasked PII</option>
              <option value="EDIT_RECORD">Edit Specific Column</option>
              <option value="EXPORT_BULK">Bulk Export Data</option>
              <option value="RUN_ENRICHMENT">Run PII Enrichment</option>
            </select>
          </div>

          <button
            type="submit"
            className="px-4 py-2 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-md whitespace-nowrap"
          >
            Evaluate Policy
          </button>

          {simAction === 'EDIT_RECORD' && simTable && (
            <div className="md:col-span-2">
              <label htmlFor="sim-field" className="block text-xs font-medium text-slate-700 mb-1">
                Column to Mutate
              </label>
              <select
                id="sim-field"
                value={simField}
                onChange={(e) => setSimField(e.target.value)}
                className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-2 text-xs text-slate-900"
              >
                {simTable.columns.map((c) => (
                  <option key={c.name} value={c.name}>
                    {c.name} ({c.sensitivity})
                  </option>
                ))}
              </select>
            </div>
          )}

          {simAction === 'REVEAL_RAW_PII' && (
            <div className="md:col-span-3">
              <label htmlFor="sim-reason" className="block text-xs font-medium text-slate-700 mb-1">
                Audit Justification (Optional for negative test)
              </label>
              <input
                id="sim-reason"
                type="text"
                value={simReason}
                onChange={(e) => setSimReason(e.target.value)}
                placeholder="e.g. DSAR-2026-441 verification"
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900"
              />
            </div>
          )}
        </form>

        {simResult && (
          <div
            className={`p-4 rounded-lg border text-xs space-y-2 ${
              simResult.allowed
                ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
                : 'bg-red-50 border-red-200 text-red-900'
            }`}
          >
            <div className="flex items-center gap-2 font-semibold">
              {simResult.allowed ? (
                <ShieldCheck className="h-4 w-4 text-emerald-700" />
              ) : (
                <ShieldAlert className="h-4 w-4 text-red-700" />
              )}
              <span>
                Decision: {simResult.decision} · Rule {simResult.matchedRuleId}
              </span>
            </div>
            <div>{simResult.reason}</div>
            {simResult.missingRequirement && (
              <div className="font-mono text-xs opacity-90">
                Failed Guard: {simResult.missingRequirement}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
