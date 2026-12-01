import React, { useMemo, useState } from 'react';
import { Check, Copy, Download } from 'lucide-react';
import {
  generateFirestoreRules,
  generatePostgresRlsSchema,
} from '../lib/rbacEngine.ts';
import type { RoleDefinition, SchemaTable, TableRolePolicy } from '../lib/types.ts';

interface SchemaExportViewProps {
  roles: RoleDefinition[];
  tables: SchemaTable[];
  policies: TableRolePolicy[];
}

type ExportFormat = 'postgres' | 'firestore' | 'json';

export function SchemaExportView({
  roles,
  tables,
  policies,
}: SchemaExportViewProps) {
  const [format, setFormat] = useState<ExportFormat>('postgres');
  const [copied, setCopied] = useState(false);

  const generatedCode = useMemo(() => {
    if (format === 'postgres') {
      return generatePostgresRlsSchema(roles, tables, policies);
    }
    if (format === 'firestore') {
      return generateFirestoreRules(roles, tables, policies);
    }
    return JSON.stringify({ roles, tables, policies }, null, 2);
  }, [format, roles, tables, policies]);

  const filename =
    format === 'postgres'
      ? 'strataops-rbac-schema.sql'
      : format === 'firestore'
        ? 'firestore.rules'
        : 'strataops-security-blueprint.json';

  async function handleCopy() {
    await navigator.clipboard.writeText(generatedCode);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  }

  function handleDownload() {
    const blob = new Blob([generatedCode], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h2 className="font-display text-2xl font-semibold text-slate-900">
            Generated Security Schema & Policy Artifacts
          </h2>
          <p className="mt-1 text-sm text-slate-600">
            Synchronized automatically with live changes in the RBAC Access Matrix.
          </p>
        </div>

        <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg">
          <button
            type="button"
            onClick={() => setFormat('postgres')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              format === 'postgres'
                ? 'bg-white text-slate-900 shadow-sm'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            PostgreSQL DDL + RLS
          </button>
          <button
            type="button"
            onClick={() => setFormat('firestore')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              format === 'firestore'
                ? 'bg-white text-slate-900 shadow-sm'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Firestore Security Rules
          </button>
          <button
            type="button"
            onClick={() => setFormat('json')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              format === 'json'
                ? 'bg-white text-slate-900 shadow-sm'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            JSON Blueprint
          </button>
        </div>
      </div>

      <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between gap-3 bg-slate-50">
          <span className="font-mono text-xs font-medium text-slate-700">{filename}</span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={handleCopy}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md"
            >
              {copied ? <Check className="h-3.5 w-3.5 text-emerald-700" /> : <Copy className="h-3.5 w-3.5" />}
              <span>{copied ? 'Copied' : 'Copy'}</span>
            </button>
            <button
              type="button"
              onClick={handleDownload}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-md"
            >
              <Download className="h-3.5 w-3.5" />
              <span>Download {filename}</span>
            </button>
          </div>
        </div>
        <pre className="p-5 text-xs font-mono text-slate-800 overflow-x-auto max-h-[600px] leading-relaxed">
          {generatedCode}
        </pre>
      </div>
    </div>
  );
}
