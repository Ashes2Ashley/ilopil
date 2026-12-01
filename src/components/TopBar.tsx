import React from 'react';
import { Download, Menu } from 'lucide-react';
import type { NavSection } from './SidebarNav.tsx';

interface TopBarProps {
  activeSection: NavSection;
  onOpenMobileNav: () => void;
  onExportSchema: () => void;
}

const SECTION_TITLES: Record<NavSection, string> = {
  overview: 'Data Security Schema & Architecture',
  rbac: 'Role-Based Access Control Matrix',
  records: 'Protected Operational & PII Records',
  enrichment: 'Automated PII Enrichment Pipeline',
  scanner: 'Operational PII Classifier',
  export: 'Schema DDL & Rules Export',
};

export function TopBar({
  activeSection,
  onOpenMobileNav,
  onExportSchema,
}: TopBarProps) {
  return (
    <header className="h-14 bg-white border-b border-slate-200 px-4 lg:px-8 flex items-center justify-between gap-3 sm:gap-8 sticky top-0 z-30">
      <div className="flex items-center gap-2.5 min-w-0">
        <button
          type="button"
          onClick={onOpenMobileNav}
          aria-label="Open navigation menu"
          className="lg:hidden p-2 -ml-2 text-slate-600 hover:text-slate-900 rounded-md shrink-0"
        >
          <Menu className="h-5 w-5" />
        </button>
        <div className="flex items-center gap-2 text-sm min-w-0">
          <span className="hidden sm:inline text-slate-500 whitespace-nowrap shrink-0">
            Operations
          </span>
          <span className="hidden sm:inline text-slate-300" aria-hidden="true">
            /
          </span>
          <h1 className="font-display font-semibold text-slate-900 truncate">
            {SECTION_TITLES[activeSection]}
          </h1>
        </div>
      </div>

      <div className="flex items-center gap-3 shrink-0">
        <button
          type="button"
          onClick={onExportSchema}
          className="inline-flex items-center gap-1.5 px-3 sm:px-4 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-700 rounded-md transition-colors whitespace-nowrap shrink-0"
        >
          <Download className="h-3.5 w-3.5" />
          <span className="sm:hidden">Export</span>
          <span className="hidden sm:inline">Export Security Schema</span>
        </button>
      </div>
    </header>
  );
}
