import React, { useCallback, useEffect, useState } from 'react';
import { SidebarNav, type NavSection } from './components/SidebarNav.tsx';
import { TopBar } from './components/TopBar.tsx';
import { SchemaOverviewView } from './components/SchemaOverviewView.tsx';
import { RbacMatrixView } from './components/RbacMatrixView.tsx';
import { ProtectedRecordsView } from './components/ProtectedRecordsView.tsx';
import { EnrichmentPipelineView } from './components/EnrichmentPipelineView.tsx';
import { PiiClassifierView } from './components/PiiClassifierView.tsx';
import { SchemaExportView } from './components/SchemaExportView.tsx';
import type {
  AccessDecision,
  ActionType,
  EnrichmentRunResult,
  PiiMatch,
  ProjectedRecord,
  RoleDefinition,
  SchemaTable,
  SecurityAuditEntry,
  TableRolePolicy,
  TeamMember,
} from './lib/types.ts';

interface AppStateResponse {
  actor: TeamMember;
  role: RoleDefinition;
  roles: RoleDefinition[];
  teamMembers: TeamMember[];
  tables: SchemaTable[];
  policies: TableRolePolicy[];
  records: ProjectedRecord[];
  auditLogs: SecurityAuditEntry[];
}

export default function App() {
  const [activeSection, setActiveSection] = useState<NavSection>('overview');
  const [selectedRecordTableId, setSelectedRecordTableId] = useState<string | undefined>(undefined);
  const [actorId, setActorId] = useState<string>('mem_maya');
  const [state, setState] = useState<AppStateResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [mobileNavOpen, setMobileNavOpen] = useState<boolean>(false);

  const fetchState = useCallback(async (currentActorId: string) => {
    try {
      setLoadError(null);
      const res = await fetch('/api/state', {
        headers: { 'x-ops-actor-id': currentActorId },
      });
      if (!res.ok) {
        throw new Error(`Server returned ${res.status}`);
      }
      const data = (await res.json()) as AppStateResponse;
      setState(data);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Failed to load security state.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchState(actorId);
  }, [actorId, fetchState]);

  async function handleRevealPii(
    tableId: string,
    recordId: string,
    reason: string
  ): Promise<{ ok: boolean; error?: string }> {
    const res = await fetch(`/api/records/${tableId}/${recordId}/reveal`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-ops-actor-id': actorId,
      },
      body: JSON.stringify({ reason }),
    });
    const data = await res.json();
    if (!res.ok) {
      await fetchState(actorId);
      return { ok: false, error: data.error || 'Reveal denied.' };
    }
    setState((prev) =>
      prev
        ? {
            ...prev,
            records: data.records,
            auditLogs: [data.auditEntry, ...prev.auditLogs],
          }
        : prev
    );
    return { ok: true };
  }

  async function handleHidePii(tableId: string, recordId: string): Promise<void> {
    const res = await fetch(`/api/records/${tableId}/${recordId}/hide`, {
      method: 'POST',
      headers: { 'x-ops-actor-id': actorId },
    });
    if (res.ok) {
      const data = await res.json();
      setState((prev) => (prev ? { ...prev, records: data.records } : prev));
    }
  }

  async function handleEditRecord(
    tableId: string,
    recordId: string,
    updates: Record<string, string | number>
  ): Promise<{ ok: boolean; error?: string }> {
    const res = await fetch(`/api/records/${tableId}/${recordId}`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        'x-ops-actor-id': actorId,
      },
      body: JSON.stringify({ updates }),
    });
    const data = await res.json();
    if (!res.ok) {
      await fetchState(actorId);
      return { ok: false, error: data.error || 'Edit rejected by RBAC.' };
    }
    setState((prev) =>
      prev
        ? {
            ...prev,
            records: data.records,
            auditLogs: [data.auditEntry, ...prev.auditLogs],
          }
        : prev
    );
    return { ok: true };
  }

  async function handleUpdatePolicy(
    policyId: string,
    patch: Partial<TableRolePolicy>
  ): Promise<{ ok: boolean; error?: string }> {
    const res = await fetch(`/api/policies/${policyId}`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        'x-ops-actor-id': actorId,
      },
      body: JSON.stringify(patch),
    });
    const data = await res.json();
    if (!res.ok) {
      await fetchState(actorId);
      return { ok: false, error: data.error || 'Policy update denied.' };
    }
    setState((prev) =>
      prev
        ? {
            ...prev,
            policies: data.policies,
            records: data.records,
            auditLogs: [data.auditEntry, ...prev.auditLogs],
          }
        : prev
    );
    return { ok: true };
  }

  async function handleSimulateAccess(payload: {
    memberId: string;
    tableId: string;
    recordId: string;
    action: ActionType;
    targetFields: string[];
    auditReason: string;
  }): Promise<{ decision: AccessDecision } | null> {
    const res = await fetch('/api/simulate-access', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (!res.ok) return null;
    return res.json();
  }

  async function handleRunEnrichment(payload: {
    fullName: string;
    companyDomain: string;
    email: string;
    region: 'NA-East' | 'EU-West';
    simulatePrimaryRateLimit: boolean;
    ingestToVault: boolean;
  }): Promise<{ ok: boolean; result?: EnrichmentRunResult; error?: string }> {
    const res = await fetch('/api/enrichment/run', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-ops-actor-id': actorId,
      },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (res.ok) {
      setState((prev) =>
        prev
          ? {
              ...prev,
              records: data.records,
              auditLogs: [data.auditEntry, ...prev.auditLogs],
            }
          : prev
      );
      return { ok: true, result: data.result };
    }
    await fetchState(actorId);
    return { ok: false, result: data.result, error: data.error };
  }

  async function handleScanText(text: string): Promise<PiiMatch[]> {
    const res = await fetch('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text }),
    });
    if (!res.ok) return [];
    const data = await res.json();
    return data.matches ?? [];
  }

  if (loading && !state) {
    return (
      <div className="min-h-screen bg-slate-50 flex items-center justify-center p-6">
        <div className="w-full max-w-md bg-white border border-slate-200 rounded-lg p-6 space-y-3">
          <div className="h-4 w-40 bg-slate-200 rounded animate-pulse" />
          <div className="h-3 w-full bg-slate-100 rounded animate-pulse" />
          <div className="h-3 w-3/4 bg-slate-100 rounded animate-pulse" />
        </div>
      </div>
    );
  }

  if (loadError || !state) {
    return (
      <div className="min-h-screen bg-slate-50 flex items-center justify-center p-6">
        <div className="w-full max-w-md bg-white border border-red-200 rounded-lg p-6 space-y-3">
          <h1 className="font-display text-base font-semibold text-red-900">
            Security Engine Unavailable
          </h1>
          <p className="text-xs text-red-700">{loadError || 'Unable to load schema state.'}</p>
          <button
            type="button"
            onClick={() => fetchState(actorId)}
            className="px-4 py-2 text-xs font-medium text-white bg-slate-900 rounded-md"
          >
            Retry Connection
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen flex bg-slate-50 text-slate-900">
      <SidebarNav
        activeSection={activeSection}
        onSelectSection={setActiveSection}
        teamMembers={state.teamMembers}
        roles={state.roles}
        activeActor={state.actor}
        activeRole={state.role}
        onChangeActor={(id) => setActorId(id)}
        mobileOpen={mobileNavOpen}
        onCloseMobile={() => setMobileNavOpen(false)}
      />

      <div className="flex-1 min-w-0 flex flex-col">
        <TopBar
          activeSection={activeSection}
          onOpenMobileNav={() => setMobileNavOpen(true)}
          onExportSchema={() => setActiveSection('export')}
        />

        <main className="flex-1 px-4 lg:px-8 py-6 max-w-7xl w-full mx-auto">
          {activeSection === 'overview' && (
            <SchemaOverviewView
              tables={state.tables}
              roles={state.roles}
              policies={state.policies}
              auditLogs={state.auditLogs}
              onNavigateRecords={(tableId) => {
                setSelectedRecordTableId(tableId);
                setActiveSection('records');
              }}
              onNavigateMatrix={() => setActiveSection('rbac')}
            />
          )}

          {activeSection === 'rbac' && (
            <RbacMatrixView
              tables={state.tables}
              roles={state.roles}
              policies={state.policies}
              teamMembers={state.teamMembers}
              activeActor={state.actor}
              onUpdatePolicy={handleUpdatePolicy}
              onSimulateAccess={handleSimulateAccess}
            />
          )}

          {activeSection === 'records' && (
            <ProtectedRecordsView
              tables={state.tables}
              records={state.records}
              activeActor={state.actor}
              activeRole={state.role}
              initialTableId={selectedRecordTableId}
              onRevealPii={handleRevealPii}
              onHidePii={handleHidePii}
              onEditRecord={handleEditRecord}
            />
          )}

          {activeSection === 'enrichment' && (
            <EnrichmentPipelineView
              activeActor={state.actor}
              activeRole={state.role}
              onRunEnrichment={handleRunEnrichment}
              onNavigateRecords={() => {
                setSelectedRecordTableId('operational_customers');
                setActiveSection('records');
              }}
            />
          )}

          {activeSection === 'scanner' && (
            <PiiClassifierView onScanText={handleScanText} />
          )}

          {activeSection === 'export' && (
            <SchemaExportView
              roles={state.roles}
              tables={state.tables}
              policies={state.policies}
            />
          )}
        </main>
      </div>
    </div>
  );
}
