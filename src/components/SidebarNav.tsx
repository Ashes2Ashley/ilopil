import React from 'react';
import {
  Activity,
  Database,
  FileCode2,
  GitBranch,
  Lock,
  ScanSearch,
  ShieldCheck,
  X,
} from 'lucide-react';
import type { RoleDefinition, TeamMember } from '../lib/types.ts';

export type NavSection =
  | 'overview'
  | 'rbac'
  | 'records'
  | 'enrichment'
  | 'scanner'
  | 'export';

interface SidebarNavProps {
  activeSection: NavSection;
  onSelectSection: (section: NavSection) => void;
  teamMembers: TeamMember[];
  roles: RoleDefinition[];
  activeActor: TeamMember;
  activeRole: RoleDefinition;
  onChangeActor: (memberId: string) => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

const NAV_ITEMS: Array<{
  id: NavSection;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: 'overview', label: 'Schema Overview', icon: ShieldCheck },
  { id: 'rbac', label: 'RBAC Matrix', icon: Lock },
  { id: 'records', label: 'Protected Records', icon: Database },
  { id: 'enrichment', label: 'Enrichment Pipeline', icon: GitBranch },
  { id: 'scanner', label: 'PII Classifier', icon: ScanSearch },
  { id: 'export', label: 'Schema & DDL', icon: FileCode2 },
];

export function SidebarNav({
  activeSection,
  onSelectSection,
  teamMembers,
  roles,
  activeActor,
  activeRole,
  onChangeActor,
  mobileOpen,
  onCloseMobile,
}: SidebarNavProps) {
  const content = (
    <div className="flex h-full flex-col justify-between bg-white border-r border-slate-200 w-64">
      <div>
        <div className="flex items-center justify-between h-14 px-5 border-b border-slate-200">
          <span className="font-display text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0">
            StrataOps
          </span>
          <button
            type="button"
            onClick={onCloseMobile}
            aria-label="Close navigation"
            className="lg:hidden p-1.5 text-slate-500 hover:text-slate-900 rounded-md"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <nav aria-label="Primary navigation" className="px-3 py-4 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeSection === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  onSelectSection(item.id);
                  onCloseMobile();
                }}
                aria-current={active ? 'page' : undefined}
                className={`w-full flex items-center gap-3 px-3 py-2.5 text-sm font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  active
                    ? 'bg-slate-900 text-white'
                    : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>
      </div>

      <div className="p-4 border-t border-slate-200 bg-slate-50/70 space-y-3">
        <div>
          <label
            htmlFor="actor-switcher"
            className="block text-xs font-medium text-slate-600 mb-1.5"
          >
            Active Team Member
          </label>
          <select
            id="actor-switcher"
            value={activeActor.id}
            onChange={(e) => onChangeActor(e.target.value)}
            className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-2 text-xs font-medium text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600"
          >
            {teamMembers.map((member) => {
              const r = roles.find((role) => role.id === member.roleId);
              return (
                <option key={member.id} value={member.id}>
                  {member.fullName} — {r?.name ?? member.roleId}
                </option>
              );
            })}
          </select>
        </div>

        <div className="text-xs text-slate-600 space-y-1 pt-1">
          <div className="flex items-center justify-between">
            <span className="font-medium text-slate-900">{activeRole.name}</span>
            <span className="font-mono tabular-nums text-slate-500">
              L{activeRole.clearanceLevel}
            </span>
          </div>
          <div className="text-slate-500">
            {activeActor.department} · {activeActor.region} · MFA{' '}
            {activeActor.mfaVerified ? 'Verified' : 'Missing'}
          </div>
          <div className="flex items-center gap-1.5 pt-1 text-slate-500">
            <Activity className="h-3.5 w-3.5 text-slate-400" />
            <span>
              {activeRole.canRevealRawPii
                ? 'Raw PII reveal authorized'
                : 'PII masked by policy'}
            </span>
          </div>
        </div>
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden lg:block shrink-0 h-screen sticky top-0">
        {content}
      </aside>
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-slate-900/40"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <div className="relative z-10 h-full">{content}</div>
        </div>
      )}
    </>
  );
}
