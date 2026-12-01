import React, { useState } from 'react';
import { ArrowRight, Play, ShieldAlert, ShieldCheck } from 'lucide-react';
import { ENRICHMENT_PIPELINE_PROVIDERS } from '../lib/enrichmentEngine.ts';
import type { EnrichmentRunResult, RoleDefinition, TeamMember } from '../lib/types.ts';

interface EnrichmentPipelineViewProps {
  activeActor: TeamMember;
  activeRole: RoleDefinition;
  onRunEnrichment: (payload: {
    fullName: string;
    companyDomain: string;
    email: string;
    region: 'NA-East' | 'EU-West';
    simulatePrimaryRateLimit: boolean;
    ingestToVault: boolean;
  }) => Promise<{ ok: boolean; result?: EnrichmentRunResult; error?: string }>;
  onNavigateRecords: () => void;
}

const ARCHITECTURE_STAGES = [
  {
    step: '01',
    title: 'RBAC & PII Minimization Gate',
    subtitle: 'Pre-egress authorization & field scrubbing',
    detail:
      'Verifies RUN_ENRICHMENT role scope and MFA claim. Strips high-risk identifiers (SSN, IBAN, PAN) and SHA-256 hashes email keys before any external HTTP call leaves the VPC.',
  },
  {
    step: '02',
    title: 'Token-Bucket Queue & Idempotency',
    subtitle: 'Redis-backed rate control & DLQ replay',
    detail:
      'Enforces per-provider RPM quotas using distributed token buckets, deduplicates repeated lookups via 24h idempotency keys, and routes 429/503 responses through exponential backoff + jitter.',
  },
  {
    step: '03',
    title: 'External Provider Waterfall',
    subtitle: 'mTLS adapters & confidence threshold failover',
    detail:
      'Executes primary lookup (PeopleDataLabs + Twilio Lookup v2 + ZeroBounce MX). Automatically fails over to Clearbit Waterfall if primary rate limits trigger or confidence drops below 0.75.',
  },
  {
    step: '04',
    title: 'Validation & Encrypted Vault Write',
    subtitle: 'Schema normalization & RBAC masking',
    detail:
      'Validates RFC-5322 email, E.164 phone, and postal formats. Writes verified PII directly into AES-256 isolated vault columns while exposing masked values and confidence flags to Ops.',
  },
];

export function EnrichmentPipelineView({
  activeActor,
  activeRole,
  onRunEnrichment,
  onNavigateRecords,
}: EnrichmentPipelineViewProps) {
  const [fullName, setFullName] = useState('Nadia Vance');
  const [companyDomain, setCompanyDomain] = useState('helixfreight.io');
  const [email, setEmail] = useState('');
  const [region, setRegion] = useState<'NA-East' | 'EU-West'>('NA-East');
  const [simulateRateLimit, setSimulateRateLimit] = useState(false);
  const [ingestToVault, setIngestToVault] = useState(true);
  const [running, setRunning] = useState(false);
  const [lastRun, setLastRun] = useState<EnrichmentRunResult | null>(null);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setRunning(true);
    try {
      const res = await onRunEnrichment({
        fullName,
        companyDomain,
        email,
        region,
        simulatePrimaryRateLimit: simulateRateLimit,
        ingestToVault,
      });
      if (res.result) {
        setLastRun(res.result);
      }
    } finally {
      setRunning(false);
    }
  }

  return (
    <div className="space-y-8">
      <div className="max-w-3xl">
        <h2 className="font-display text-2xl font-semibold text-slate-900 headline-balance">
          Automated Contact & PII Enrichment Pipeline Architecture
        </h2>
        <p className="mt-1.5 text-sm text-slate-600 leading-relaxed">
          Multi-stage enrichment orchestrator that queries external verification APIs over mTLS,
          prevents sensitive PII egress via pre-flight scrubbing, and writes verified contact
          records directly into RBAC-protected vault tables.
        </p>
      </div>

      {/* 4-Stage Pipeline Flow */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
        {ARCHITECTURE_STAGES.map((st, idx) => (
          <div
            key={st.step}
            className="bg-white border border-slate-200 rounded-lg p-5 flex flex-col justify-between space-y-3"
          >
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="font-mono text-xs font-semibold text-blue-700">
                  Stage {st.step}
                </span>
                {idx < ARCHITECTURE_STAGES.length - 1 && (
                  <ArrowRight className="h-3.5 w-3.5 text-slate-400 hidden xl:block" />
                )}
              </div>
              <h3 className="font-display text-sm font-semibold text-slate-900">{st.title}</h3>
              <div className="text-xs font-medium text-slate-500">{st.subtitle}</div>
              <p className="text-xs text-slate-600 leading-relaxed">{st.detail}</p>
            </div>
          </div>
        ))}
      </div>

      {/* External API Provider Adapter Specification Table */}
      <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200">
          <h3 className="font-display text-base font-semibold text-slate-900">
            External API Provider Adapters & Egress Controls
          </h3>
          <p className="text-xs text-slate-500 mt-0.5">
            Strict egress allowlists ensure only minimum lookup keys leave the platform boundary.
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-slate-500 font-medium">
                <th className="py-2.5 px-4">Provider Adapter</th>
                <th className="py-2.5 px-3">Tier</th>
                <th className="py-2.5 px-3">Verification Capability</th>
                <th className="py-2.5 px-3">Permitted Egress Key</th>
                <th className="py-2.5 px-3 text-right">Quota / min</th>
                <th className="py-2.5 px-4">Retry & Failover Policy</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {ENRICHMENT_PIPELINE_PROVIDERS.map((p) => (
                <tr key={p.id} className="hover:bg-slate-50/70">
                  <td className="py-3 px-4 font-medium text-slate-900">{p.name}</td>
                  <td className="py-3 px-3 font-mono text-slate-600">{p.role}</td>
                  <td className="py-3 px-3 text-slate-600">{p.capability}</td>
                  <td className="py-3 px-3 font-mono text-amber-800">{p.egressField}</td>
                  <td className="py-3 px-3 text-right font-mono tabular-nums text-slate-700">
                    {p.rateLimitPerMin}
                  </td>
                  <td className="py-3 px-4 text-slate-600">{p.retryPolicy}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Interactive Live Pipeline Runner */}
      <div className="bg-white border border-slate-200 rounded-lg p-6 space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="font-display text-base font-semibold text-slate-900">
              Live Pipeline Execution Simulator
            </h3>
            <p className="text-xs text-slate-500 mt-0.5">
              Acting as <span className="font-medium text-slate-900">{activeActor.fullName}</span> (
              {activeRole.name}). Roles without RUN_ENRICHMENT (e.g. Finance Ops, Auditor) are
              blocked at Stage 01.
            </p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="grid grid-cols-1 md:grid-cols-4 gap-4 items-end">
          <div>
            <label htmlFor="enr-name" className="block text-xs font-medium text-slate-700 mb-1">
              Contact Full Name
            </label>
            <input
              id="enr-name"
              type="text"
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              className="w-full rounded-md border border-slate-300 px-3 py-2 text-xs text-slate-900"
            />
          </div>
          <div>
            <label htmlFor="enr-domain" className="block text-xs font-medium text-slate-700 mb-1">
              Company Domain
            </label>
            <input
              id="enr-domain"
              type="text"
              value={companyDomain}
              onChange={(e) => setCompanyDomain(e.target.value)}
              className="w-full rounded-md border border-slate-300 px-3 py-2 text-xs font-mono text-slate-900"
            />
          </div>
          <div>
            <label htmlFor="enr-email" className="block text-xs font-medium text-slate-700 mb-1">
              Seed Email (Optional)
            </label>
            <input
              id="enr-email"
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="Auto-resolved if blank"
              className="w-full rounded-md border border-slate-300 px-3 py-2 text-xs font-mono text-slate-900"
            />
          </div>
          <div>
            <label htmlFor="enr-region" className="block text-xs font-medium text-slate-700 mb-1">
              Target Vault Region
            </label>
            <select
              id="enr-region"
              value={region}
              onChange={(e) => setRegion(e.target.value as 'NA-East' | 'EU-West')}
              className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900"
            >
              <option value="NA-East">NA-East</option>
              <option value="EU-West">EU-West</option>
            </select>
          </div>

          <div className="md:col-span-3 flex flex-wrap items-center gap-5 pt-1">
            <label className="inline-flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
              <input
                type="checkbox"
                checked={simulateRateLimit}
                onChange={(e) => setSimulateRateLimit(e.target.checked)}
                className="rounded border-slate-300"
              />
              <span>Simulate Primary API 429 Rate Limit (Trigger Waterfall Failover)</span>
            </label>
            <label className="inline-flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
              <input
                type="checkbox"
                checked={ingestToVault}
                onChange={(e) => setIngestToVault(e.target.checked)}
                className="rounded border-slate-300"
              />
              <span>Ingest Verified PII into Protected Records Vault</span>
            </label>
          </div>

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={running}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-60 rounded-md whitespace-nowrap"
            >
              <Play className="h-3.5 w-3.5" />
              <span>{running ? 'Running Pipeline...' : 'Run Enrichment Pipeline'}</span>
            </button>
          </div>
        </form>

        {lastRun && (
          <div className="border-t border-slate-200 pt-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2 text-sm font-semibold">
                {lastRun.allowed ? (
                  <ShieldCheck className="h-4 w-4 text-emerald-700" />
                ) : (
                  <ShieldAlert className="h-4 w-4 text-red-700" />
                )}
                <span className={lastRun.allowed ? 'text-emerald-800' : 'text-red-800'}>
                  {lastRun.allowed
                    ? `Pipeline Run ${lastRun.runId} Completed · Confidence ${Math.round(lastRun.confidenceScore * 100)}%`
                    : `Pipeline Run ${lastRun.runId} Blocked`}
                </span>
              </div>
              {lastRun.recordIdCreatedOrUpdated && (
                <button
                  type="button"
                  onClick={onNavigateRecords}
                  className="text-xs font-medium text-blue-700 hover:underline"
                >
                  Inspect {lastRun.recordIdCreatedOrUpdated} in Protected Records
                </button>
              )}
            </div>

            {lastRun.blockReason && (
              <div className="p-3 rounded-md bg-red-50 border border-red-200 text-xs text-red-800">
                {lastRun.blockReason}
              </div>
            )}

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
              {lastRun.stages.map((st) => (
                <div
                  key={st.stage}
                  className="border border-slate-200 rounded-md p-4 bg-slate-50/50 space-y-2"
                >
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-semibold text-slate-900">{st.stage}</span>
                    <span
                      className={`font-mono font-medium tabular-nums ${
                        st.status === 'BLOCKED'
                          ? 'text-red-700'
                          : st.status === 'RETRIED'
                            ? 'text-amber-700'
                            : 'text-emerald-700'
                      }`}
                    >
                      {st.status} · {st.latencyMs}ms
                    </span>
                  </div>
                  <p className="text-xs text-slate-600">{st.summary}</p>
                  <pre className="p-2.5 rounded bg-white border border-slate-200 text-[11px] font-mono text-slate-700 overflow-x-auto">
                    {JSON.stringify(st.payloadPreview, null, 2)}
                  </pre>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
