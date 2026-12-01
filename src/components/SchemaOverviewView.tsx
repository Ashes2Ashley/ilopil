import React, { useState } from 'react';
import type {
  RoleDefinition,
  SchemaTable,
  SecurityAuditEntry,
  TableRolePolicy,
} from '../lib/types.ts';

interface SchemaOverviewViewProps {
  tables: SchemaTable[];
  roles: RoleDefinition[];
  policies: TableRolePolicy[];
  auditLogs: SecurityAuditEntry[];
  onNavigateRecords: (tableId: string) => void;
  onNavigateMatrix: () => void;
}

const SENSITIVITY_LABELS: Record<string, string> = {
  PUBLIC: 'Public Key',
  INTERNAL_OPS: 'Internal Ops',
  CONFIDENTIAL_PII: 'Confidential PII',
  RESTRICTED_SECRET: 'Restricted Secret',
};

const SENSITIVITY_TEXT_CLASS: Record<string, string> = {
  PUBLIC: 'text-slate-600',
  INTERNAL_OPS: 'text-blue-700',
  CONFIDENTIAL_PII: 'text-amber-700 font-medium',
  RESTRICTED_SECRET: 'text-red-700 font-semibold',
};

export function SchemaOverviewView({
  tables,
  roles,
  policies,
  auditLogs,
  onNavigateRecords,
  onNavigateMatrix,
}: SchemaOverviewViewProps) {
  const [selectedTableId, setSelectedTableId] = useState<string>(tables[0]?.id ?? '');
  const selectedTable = tables.find((t) => t.id === selectedTableId) ?? tables[0];

  const totalColumns = tables.reduce((sum, t) => sum + t.columns.length, 0);
  const piiVaultColumns = tables.reduce(
    (sum, t) =>
      sum +
      t.columns.filter(
        (c) => c.sensitivity === 'CONFIDENTIAL_PII' || c.sensitivity === 'RESTRICTED_SECRET'
      ).length,
    0
  );
  const deniedCount = auditLogs.filter((l) => l.decision === 'DENY').length;

  return (
    <div className="space-y-8">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div className="max-w-2xl">
          <h2 className="font-display text-2xl font-semibold text-slate-900 headline-balance">
            Zero-Trust Data Security & Vault Isolation Schema
          </h2>
          <p className="mt-1.5 text-sm text-slate-600 leading-relaxed">
            Operational metadata is decoupled from encrypted PII vault attributes. Every read,
            unmasked reveal, and record mutation passes through MFA verification, row-level region
            isolation, and column-level RBAC enforcement.
          </p>
        </div>
        <button
          type="button"
          onClick={onNavigateMatrix}
          className="self-start px-4 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap shrink-0"
        >
          Configure RBAC Policies
        </button>
      </div>

      {/* 4-Column KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white border border-slate-200 rounded-lg p-4">
          <div className="text-xs font-medium text-slate-500">Protected Schema Tables</div>
          <div className="mt-2 font-mono text-2xl font-semibold text-slate-900 tabular-nums">
            {tables.length}
          </div>
          <div className="mt-1 text-xs text-slate-500">100% RLS enforced</div>
        </div>
        <div className="bg-white border border-slate-200 rounded-lg p-4">
          <div className="text-xs font-medium text-slate-500">Classified PII / Secret Fields</div>
          <div className="mt-2 font-mono text-2xl font-semibold text-amber-700 tabular-nums">
            {piiVaultColumns} / {totalColumns}
          </div>
          <div className="mt-1 text-xs text-slate-500">Encrypted & masked at rest</div>
        </div>
        <div className="bg-white border border-slate-200 rounded-lg p-4">
          <div className="text-xs font-medium text-slate-500">Active Role-Table Policies</div>
          <div className="mt-2 font-mono text-2xl font-semibold text-slate-900 tabular-nums">
            {policies.length}
          </div>
          <div className="mt-1 text-xs text-slate-500">{roles.length} clearance tiers</div>
        </div>
        <div className="bg-white border border-slate-200 rounded-lg p-4">
          <div className="text-xs font-medium text-slate-500">Blocked Unauthorized Attempts</div>
          <div className="mt-2 font-mono text-2xl font-semibold text-red-700 tabular-nums">
            {deniedCount}
          </div>
          <div className="mt-1 text-xs text-slate-500">Logged to immutable audit</div>
        </div>
      </div>

      {/* Entity Architecture + Column Classification Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <div className="xl:col-span-5 bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200">
            <h3 className="font-display text-base font-semibold text-slate-900">
              01. Protected Data Entities
            </h3>
            <p className="text-xs text-slate-500 mt-0.5">
              Select a table to inspect column sensitivity tiers and encryption controls.
            </p>
          </div>
          <div className="divide-y divide-slate-100">
            {tables.map((table) => {
              const piiCount = table.columns.filter(
                (c) =>
                  c.sensitivity === 'CONFIDENTIAL_PII' ||
                  c.sensitivity === 'RESTRICTED_SECRET'
              ).length;
              const isSelected = table.id === selectedTable?.id;
              return (
                <button
                  key={table.id}
                  type="button"
                  onClick={() => setSelectedTableId(table.id)}
                  className={`w-full text-left px-5 py-3.5 transition-colors ${
                    isSelected ? 'bg-blue-50/70' : 'hover:bg-slate-50'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-sm font-semibold text-slate-900">
                      {table.name}
                    </span>
                    <span className="text-xs text-slate-500 tabular-nums">
                      {table.columns.length} cols · {piiCount} protected
                    </span>
                  </div>
                  <div className="mt-1 text-xs text-slate-600">{table.domain}</div>
                </button>
              );
            })}
          </div>
        </div>

        <div className="xl:col-span-7 bg-white border border-slate-200 rounded-lg overflow-hidden">
          {selectedTable && (
            <>
              <div className="px-5 py-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h3 className="font-mono text-base font-semibold text-slate-900">
                    {selectedTable.name}
                  </h3>
                  <p className="text-xs text-slate-600 mt-0.5">
                    {selectedTable.description}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => onNavigateRecords(selectedTable.id)}
                  className="px-3 py-1.5 text-xs font-medium text-blue-700 bg-blue-50 hover:bg-blue-100 rounded-md whitespace-nowrap shrink-0"
                >
                  Inspect Records
                </button>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 bg-slate-50 text-slate-500 font-medium">
                      <th className="py-2.5 px-4">Column</th>
                      <th className="py-2.5 px-3">Type</th>
                      <th className="py-2.5 px-3">Classification</th>
                      <th className="py-2.5 px-3">Masking Strategy</th>
                      <th className="py-2.5 px-4 text-right">Storage Guard</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {selectedTable.columns.map((col) => (
                      <tr key={col.name} className="hover:bg-slate-50/70">
                        <td className="py-2.5 px-4 font-mono font-medium text-slate-900">
                          {col.name}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-slate-500">
                          {col.dataType}
                        </td>
                        <td className={`py-2.5 px-3 ${SENSITIVITY_TEXT_CLASS[col.sensitivity]}`}>
                          {SENSITIVITY_LABELS[col.sensitivity]}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-slate-700">
                          {col.maskingStrategy}
                        </td>
                        <td className="py-2.5 px-4 text-right text-slate-600">
                          {col.vaultIsolated
                            ? 'AES-256 Vault'
                            : col.encryptedAtRest
                              ? 'Column Encrypted'
                              : 'Standard'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </div>
      </div>

      {/* Role Hierarchy + Recent Immutable Security Audit Log */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <div className="xl:col-span-6 bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200">
            <h3 className="font-display text-base font-semibold text-slate-900">
              02. Role Clearance Hierarchy
            </h3>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-slate-500 font-medium">
                  <th className="py-2.5 px-4">Role</th>
                  <th className="py-2.5 px-3">Tier</th>
                  <th className="py-2.5 px-3">Raw PII</th>
                  <th className="py-2.5 px-3">Schema Admin</th>
                  <th className="py-2.5 px-4">Enrichment</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {roles.map((r) => (
                  <tr key={r.id} className="hover:bg-slate-50/70">
                    <td className="py-2.5 px-4 font-medium text-slate-900">{r.name}</td>
                    <td className="py-2.5 px-3 font-mono tabular-nums text-slate-600">
                      L{r.clearanceLevel}
                    </td>
                    <td className="py-2.5 px-3">
                      <span
                        className={
                          r.canRevealRawPii
                            ? 'text-emerald-700 font-medium'
                            : 'text-slate-500'
                        }
                      >
                        {r.canRevealRawPii ? 'Audited Reveal' : 'Masked Only'}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-slate-700">
                      {r.canManageSchema ? 'Allowed' : 'Denied'}
                    </td>
                    <td className="py-2.5 px-4 text-slate-700">
                      {r.canRunEnrichment ? 'Allowed' : 'Denied'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="xl:col-span-6 bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
            <h3 className="font-display text-base font-semibold text-slate-900">
              03. Immutable Security Audit Trail
            </h3>
            <span className="text-xs font-mono tabular-nums text-slate-500">
              {auditLogs.length} events
            </span>
          </div>
          <div className="divide-y divide-slate-100 max-h-72 overflow-y-auto">
            {auditLogs.slice(0, 8).map((log) => (
              <div key={log.id} className="px-5 py-3 text-xs space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <div className="font-medium text-slate-900">
                    {log.actorName} ·{' '}
                    <span className="font-mono text-slate-600">{log.action}</span>
                  </div>
                  <span
                    className={`font-mono font-semibold ${
                      log.decision === 'DENY'
                        ? 'text-red-700'
                        : log.decision === 'ALLOW_MASKED'
                          ? 'text-amber-700'
                          : 'text-emerald-700'
                    }`}
                  >
                    {log.decision}
                  </span>
                </div>
                <div className="text-slate-600">{log.reason}</div>
                <div className="text-slate-400 font-mono tabular-nums">
                  {log.targetTable} / {log.targetRecordId} ·{' '}
                  {new Date(log.timestamp).toLocaleTimeString()}
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
