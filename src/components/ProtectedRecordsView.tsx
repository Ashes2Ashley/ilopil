import React, { useState } from 'react';
import { Eye, EyeOff, Pencil, ShieldAlert } from 'lucide-react';
import type {
  ProjectedRecord,
  RoleDefinition,
  SchemaTable,
  TeamMember,
} from '../lib/types.ts';

interface ProtectedRecordsViewProps {
  tables: SchemaTable[];
  records: ProjectedRecord[];
  activeActor: TeamMember;
  activeRole: RoleDefinition;
  initialTableId?: string;
  onRevealPii: (
    tableId: string,
    recordId: string,
    reason: string
  ) => Promise<{ ok: boolean; error?: string }>;
  onHidePii: (tableId: string, recordId: string) => Promise<void>;
  onEditRecord: (
    tableId: string,
    recordId: string,
    updates: Record<string, string | number>
  ) => Promise<{ ok: boolean; error?: string }>;
}

export function ProtectedRecordsView({
  tables,
  records,
  activeActor,
  activeRole,
  initialTableId,
  onRevealPii,
  onHidePii,
  onEditRecord,
}: ProtectedRecordsViewProps) {
  const [selectedTableId, setSelectedTableId] = useState<string>(
    initialTableId || tables[0]?.id || ''
  );
  const [searchQuery, setSearchQuery] = useState('');
  const [alertMessage, setAlertMessage] = useState<{
    type: 'error' | 'success';
    text: string;
  } | null>(null);

  // Reveal dialog state
  const [revealTarget, setRevealTarget] = useState<ProjectedRecord | null>(null);
  const [revealReason, setRevealReason] = useState('');

  // Edit dialog state
  const [editTarget, setEditTarget] = useState<ProjectedRecord | null>(null);
  const [editDraft, setEditDraft] = useState<Record<string, string>>({});

  const selectedTable = tables.find((t) => t.id === selectedTableId) ?? tables[0];
  const tableRecords = records
    .filter((r) => r.tableId === selectedTable?.id)
    .filter((r) => {
      if (!searchQuery.trim()) return true;
      const q = searchQuery.toLowerCase();
      return (
        r.id.toLowerCase().includes(q) ||
        r.region.toLowerCase().includes(q) ||
        Object.values(r.projectedFields).some((f) =>
          String(f.value ?? '').toLowerCase().includes(q)
        )
      );
    });

  async function submitReveal(e: React.FormEvent) {
    e.preventDefault();
    if (!revealTarget) return;
    const targetId = revealTarget.id;
    const res = await onRevealPii(revealTarget.tableId, targetId, revealReason);
    setRevealTarget(null);
    setRevealReason('');
    if (!res.ok) {
      setAlertMessage({ type: 'error', text: res.error || 'Reveal denied.' });
    } else {
      setAlertMessage({
        type: 'success',
        text: `Unmasked PII unlocked for ${targetId} and logged to audit trail.`,
      });
    }
  }

  function openEditModal(record: ProjectedRecord) {
    const initial: Record<string, string> = {};
    for (const [k, proj] of Object.entries(record.projectedFields)) {
      initial[k] = String(proj.value ?? '');
    }
    setEditDraft(initial);
    setEditTarget(record);
  }

  async function submitEdit(e: React.FormEvent) {
    e.preventDefault();
    if (!editTarget || !selectedTable) return;
    const changed: Record<string, string> = {};
    for (const col of selectedTable.columns) {
      const orig = String(editTarget.projectedFields[col.name]?.value ?? '');
      const next = editDraft[col.name] ?? '';
      if (next !== orig) {
        changed[col.name] = next;
      }
    }
    if (Object.keys(changed).length === 0) {
      setEditTarget(null);
      return;
    }
    const res = await onEditRecord(editTarget.tableId, editTarget.id, changed);
    if (!res.ok) {
      setAlertMessage({ type: 'error', text: res.error || 'Edit denied by RBAC.' });
    } else {
      setAlertMessage({
        type: 'success',
        text: `Updated ${Object.keys(changed).join(', ')} on ${editTarget.id}.`,
      });
      setEditTarget(null);
    }
  }

  return (
    <div className="space-y-6">
      <div className="space-y-4">
        <div>
          <h2 className="font-display text-2xl font-semibold text-slate-900">
            Protected Records Explorer
          </h2>
          <p className="mt-1 text-sm text-slate-600">
            Viewing as <span className="font-medium text-slate-900">{activeActor.fullName}</span> (
            {activeRole.name} · {activeActor.region}). Switch active team members in the sidebar to
            verify row-level and column-level enforcement.
          </p>
        </div>

        <div className="inline-flex flex-wrap items-center gap-1 p-1 bg-slate-100 rounded-lg">
          {tables.map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => {
                setSelectedTableId(t.id);
                setAlertMessage(null);
              }}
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

      {alertMessage && (
        <div
          role="alert"
          className={`flex items-center justify-between gap-3 px-4 py-3 rounded-lg border text-xs ${
            alertMessage.type === 'error'
              ? 'bg-red-50 border-red-200 text-red-800'
              : 'bg-emerald-50 border-emerald-200 text-emerald-800'
          }`}
        >
          <div className="flex items-center gap-2">
            {alertMessage.type === 'error' && <ShieldAlert className="h-4 w-4 shrink-0" />}
            <span>{alertMessage.text}</span>
          </div>
          <button
            type="button"
            onClick={() => setAlertMessage(null)}
            className="font-medium underline shrink-0"
          >
            Dismiss
          </button>
        </div>
      )}

      <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
          <div className="text-xs text-slate-600 tabular-nums">
            Showing {tableRecords.length} accessible records in{' '}
            <span className="font-mono font-medium text-slate-900">{selectedTable?.name}</span>
          </div>
          <input
            type="search"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            aria-label="Filter visible records"
            placeholder="Filter visible fields or region..."
            className="w-full sm:w-64 rounded-md border border-slate-300 px-3 py-1.5 text-xs text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600"
          />
        </div>

        {tableRecords.length === 0 ? (
          <div className="p-10 text-center space-y-2">
            <div className="font-display text-sm font-semibold text-slate-900">
              No Accessible Records for {activeRole.name}
            </div>
            <p className="text-xs text-slate-500 max-w-md mx-auto">
              Either your active role lacks read authorization on {selectedTable?.name}, or row-level
              region isolation filtered out records outside {activeActor.region}.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-slate-500 font-medium">
                  <th className="py-2.5 px-3">Record</th>
                  {selectedTable?.columns.map((col) => (
                    <th key={col.name} className="py-2.5 px-2.5 font-mono">
                      {col.name}
                    </th>
                  ))}
                  <th className="py-2.5 px-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {tableRecords.map((rec) => {
                  const hasAnyRawReveal = Object.values(rec.projectedFields).some(
                    (f) =>
                      f.sensitivity === 'CONFIDENTIAL_PII' && f.visibility === 'RAW'
                  );
                  return (
                    <tr key={rec.id} className="hover:bg-slate-50/70">
                      <td className="py-3 px-3 whitespace-nowrap">
                        <div className="font-mono font-medium text-slate-900">{rec.id}</div>
                        <div className="text-[11px] text-slate-500">{rec.region}</div>
                      </td>
                      {selectedTable?.columns.map((col) => {
                        const cell = rec.projectedFields[col.name];
                        const displayVal =
                          typeof cell?.value === 'number' && col.name === 'settlement_usd'
                            ? `$${cell.value.toLocaleString('en-US', { minimumFractionDigits: 2 })}`
                            : String(cell?.value ?? '—');
                        return (
                          <td
                            key={col.name}
                            className={`py-3 px-2.5 font-mono tabular-nums max-w-[140px] truncate ${
                              cell?.visibility === 'REDACTED'
                                ? 'text-red-700'
                                : cell?.visibility === 'MASKED'
                                  ? 'text-amber-700'
                                  : 'text-slate-900'
                            }`}
                            title={displayVal}
                          >
                            {displayVal}
                          </td>
                        );
                      })}
                      <td className="py-3 px-3 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-2">
                          {hasAnyRawReveal ? (
                            <button
                              type="button"
                              onClick={() => onHidePii(rec.tableId, rec.id)}
                              className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded"
                            >
                              <EyeOff className="h-3.5 w-3.5" />
                              <span>Mask</span>
                            </button>
                          ) : (
                            <button
                              type="button"
                              onClick={() => {
                                setRevealTarget(rec);
                                setRevealReason('');
                              }}
                              className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-amber-800 bg-amber-50 hover:bg-amber-100 border border-amber-200 rounded"
                            >
                              <Eye className="h-3.5 w-3.5" />
                              <span>Reveal PII</span>
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => openEditModal(rec)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-slate-700 bg-white hover:bg-slate-100 border border-slate-300 rounded"
                          >
                            <Pencil className="h-3.5 w-3.5" />
                            <span>Edit</span>
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Reveal PII Audit Justification Modal */}
      {revealTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4">
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="reveal-modal-title"
            className="bg-white border border-slate-200 rounded-lg max-w-md w-full p-6 space-y-4 shadow-lg"
          >
            <div>
              <h3 id="reveal-modal-title" className="font-display text-base font-semibold text-slate-900">
                Request Unmasked PII Access
              </h3>
              <p className="text-xs text-slate-600 mt-1">
                Record <span className="font-mono font-medium">{revealTarget.id}</span> · Acting as{' '}
                <span className="font-medium">{activeActor.fullName}</span> ({activeRole.name}).
                Unauthorized attempts are rejected with HTTP 403 and logged.
              </p>
            </div>
            <form onSubmit={submitReveal} className="space-y-4">
              <div>
                <label htmlFor="reveal-reason" className="block text-xs font-medium text-slate-700 mb-1">
                  Compliance / Incident Ticket Justification
                </label>
                <input
                  id="reveal-reason"
                  type="text"
                  required
                  value={revealReason}
                  onChange={(e) => setRevealReason(e.target.value)}
                  placeholder="e.g. DSAR-2026-519 verification"
                  className="w-full rounded-md border border-slate-300 px-3 py-2 text-xs text-slate-900"
                />
              </div>
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setRevealTarget(null)}
                  className="px-3.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-md"
                >
                  Verify & Reveal
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Scoped Record Edit Modal */}
      {editTarget && selectedTable && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4">
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="edit-modal-title"
            className="bg-white border border-slate-200 rounded-lg max-w-lg w-full p-6 space-y-4 shadow-lg max-h-[90vh] overflow-y-auto"
          >
            <div>
              <h3 id="edit-modal-title" className="font-display text-base font-semibold text-slate-900">
                Edit Record {editTarget.id}
              </h3>
              <p className="text-xs text-slate-600 mt-1">
                Fields marked Read-Only are locked by {activeRole.name} policy; attempting to mutate
                restricted columns on the server returns HTTP 403.
              </p>
            </div>
            <form onSubmit={submitEdit} className="space-y-3">
              {selectedTable.columns.map((col) => {
                const proj = editTarget.projectedFields[col.name];
                const isEditable = proj?.editable ?? false;
                return (
                  <div key={col.name}>
                    <div className="flex items-center justify-between mb-1">
                      <label
                        htmlFor={`edit-${col.name}`}
                        className="font-mono text-xs font-medium text-slate-800"
                      >
                        {col.name}
                      </label>
                      <span className="text-xs text-slate-500">
                        {isEditable ? 'Editable' : 'Locked by RBAC'}
                      </span>
                    </div>
                    <input
                      id={`edit-${col.name}`}
                      type="text"
                      value={editDraft[col.name] ?? ''}
                      onChange={(e) =>
                        setEditDraft((prev) => ({ ...prev, [col.name]: e.target.value }))
                      }
                      disabled={!isEditable}
                      className={`w-full rounded-md border px-3 py-2 text-xs font-mono ${
                        isEditable
                          ? 'border-slate-300 bg-white text-slate-900'
                          : 'border-slate-200 bg-slate-100 text-slate-500 cursor-not-allowed'
                      }`}
                    />
                  </div>
                );
              })}
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setEditTarget(null)}
                  className="px-3.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-700 rounded-md"
                >
                  Save Authorized Changes
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
