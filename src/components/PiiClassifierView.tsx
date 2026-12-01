import React, { useState } from 'react';
import { ScanSearch } from 'lucide-react';
import type { PiiMatch } from '../lib/types.ts';

interface PiiClassifierViewProps {
  onScanText: (text: string) => Promise<PiiMatch[]>;
}

const SAMPLE_PAYLOAD = `{
  "event": "settlement_payout_retry",
  "merchant": "Northstar Logistics Corp",
  "contact_email": "claire.bennett@northstar-logistics.com",
  "callback_phone": "+1-415-890-3321",
  "tax_id": "412-88-6789",
  "payout_iban": "US64SVBKUS6S3300958879",
  "source_ip": "198.51.100.42",
  "auth_header": "sk_live_pdl_99184a7bc302f99a81e2"
}`;

export function PiiClassifierView({ onScanText }: PiiClassifierViewProps) {
  const [payloadText, setPayloadText] = useState(SAMPLE_PAYLOAD);
  const [matches, setMatches] = useState<PiiMatch[] | null>(null);
  const [scanning, setScanning] = useState(false);

  async function handleScan() {
    if (!payloadText.trim()) return;
    setScanning(true);
    try {
      const found = await onScanText(payloadText);
      setMatches(found);
    } finally {
      setScanning(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="max-w-2xl">
        <h2 className="font-display text-2xl font-semibold text-slate-900">
          Operational PII & Secret Classifier
        </h2>
        <p className="mt-1 text-sm text-slate-600">
          Scan raw operational JSON, CSV extracts, or server logs to classify sensitive fields and
          map them to the RBAC schema masking strategies before ingestion.
        </p>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <div className="xl:col-span-5 bg-white border border-slate-200 rounded-lg p-5 space-y-4">
          <div className="flex items-center justify-between">
            <label htmlFor="pii-payload-input" className="text-xs font-medium text-slate-700">
              Operational Payload / Log Extract
            </label>
            <button
              type="button"
              onClick={() => setPayloadText(SAMPLE_PAYLOAD)}
              className="text-xs text-blue-700 hover:underline"
            >
              Load Sample Payload
            </button>
          </div>
          <textarea
            id="pii-payload-input"
            rows={12}
            value={payloadText}
            onChange={(e) => setPayloadText(e.target.value)}
            className="w-full rounded-md border border-slate-300 p-3 text-xs font-mono text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600"
          />
          <button
            type="button"
            onClick={handleScan}
            disabled={scanning || !payloadText.trim()}
            className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 disabled:opacity-50 rounded-md"
          >
            <ScanSearch className="h-4 w-4" />
            <span>{scanning ? 'Classifying...' : 'Classify PII & Map Controls'}</span>
          </button>
        </div>

        <div className="xl:col-span-7 bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
            <h3 className="font-display text-sm font-semibold text-slate-900">
              Detected Sensitive Attributes
            </h3>
            {matches !== null && (
              <span className="font-mono text-xs tabular-nums text-slate-500">
                {matches.length} findings
              </span>
            )}
          </div>

          {matches === null ? (
            <div className="p-10 text-center text-xs text-slate-500">
              Run classification to inspect detected PII types, Luhn validation status, and
              recommended RBAC masking controls.
            </div>
          ) : matches.length === 0 ? (
            <div className="p-10 text-center text-xs text-emerald-700 font-medium">
              Zero sensitive PII or API secrets detected in payload. Safe for INTERNAL_OPS storage.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50 text-slate-500 font-medium">
                    <th className="py-2.5 px-4">Line</th>
                    <th className="py-2.5 px-3">Detected Type</th>
                    <th className="py-2.5 px-3">Schema Tier</th>
                    <th className="py-2.5 px-3">Masked Preview</th>
                    <th className="py-2.5 px-4">Recommended Column</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {matches.map((m) => (
                    <tr key={m.id} className="hover:bg-slate-50/70">
                      <td className="py-2.5 px-4 font-mono tabular-nums text-slate-500">
                        L{m.line}
                      </td>
                      <td className="py-2.5 px-3 font-medium text-slate-900">{m.type}</td>
                      <td
                        className={`py-2.5 px-3 font-medium ${
                          m.sensitivity === 'RESTRICTED_SECRET'
                            ? 'text-red-700'
                            : m.sensitivity === 'CONFIDENTIAL_PII'
                              ? 'text-amber-700'
                              : 'text-blue-700'
                        }`}
                      >
                        {m.sensitivity}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-slate-700">{m.maskedValue}</td>
                      <td className="py-2.5 px-4 font-mono text-slate-600">{m.fieldHint}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
