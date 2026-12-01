import type {
  EnrichmentRunResult,
  EnrichmentStageResult,
  RoleDefinition,
  TeamMember,
} from './types.ts';

export interface EnrichmentInput {
  recordId?: string;
  fullName?: string;
  companyDomain?: string;
  email?: string;
  phone?: string;
  region?: 'NA-East' | 'EU-West';
  simulatePrimaryRateLimit?: boolean;
}

export interface ProviderAdapterSpec {
  id: string;
  name: string;
  role: 'Primary' | 'Fallback';
  capability: string;
  egressField: string;
  rateLimitPerMin: number;
  p95LatencyMs: number;
  retryPolicy: string;
}

export const ENRICHMENT_PIPELINE_PROVIDERS: ProviderAdapterSpec[] = [
  {
    id: 'pdl_contact',
    name: 'PeopleDataLabs Contact API',
    role: 'Primary',
    capability: 'Executive & corporate contact resolution',
    egressField: 'sha256(email) + domain',
    rateLimitPerMin: 120,
    p95LatencyMs: 210,
    retryPolicy: 'Exponential backoff (250ms, 500ms, 1000ms) + jitter',
  },
  {
    id: 'clearbit_fallback',
    name: 'Clearbit Enrichment Waterfall',
    role: 'Fallback',
    capability: 'Fallback contact & org metadata resolution',
    egressField: 'email_domain + normalized_name',
    rateLimitPerMin: 60,
    p95LatencyMs: 280,
    retryPolicy: 'Triggered on 429/503 or confidence < 0.75',
  },
  {
    id: 'twilio_lookup',
    name: 'Twilio Lookup v2',
    role: 'Primary',
    capability: 'Carrier, line-type & E.164 phone verification',
    egressField: 'e164_phone',
    rateLimitPerMin: 300,
    p95LatencyMs: 145,
    retryPolicy: 'Circuit breaker opens after 5 consecutive 5xx',
  },
  {
    id: 'zerobounce_mx',
    name: 'ZeroBounce MX & SMTP Probe',
    role: 'Primary',
    capability: 'Deliverability & disposable domain screening',
    egressField: 'email_address',
    rateLimitPerMin: 240,
    p95LatencyMs: 190,
    retryPolicy: 'Token bucket queue + 30s DLQ replay',
  },
];

function deterministicHash(seed: string): number[] {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < seed.length; i++) {
    const ch = seed.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 0x01000193);
    h2 = Math.imul(h2 ^ (ch + i), 0x85ebca6b);
  }
  const u1 = h1 >>> 0;
  const u2 = h2 >>> 0;
  return [
    u1 & 0xff,
    (u1 >>> 8) & 0xff,
    (u1 >>> 16) & 0xff,
    (u1 >>> 24) & 0xff,
    u2 & 0xff,
    (u2 >>> 8) & 0xff,
    (u2 >>> 16) & 0xff,
    (u2 >>> 24) & 0xff,
  ];
}

function deterministicHex(seed: string, length = 16): string {
  const bytes = deterministicHash(seed);
  return bytes
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .slice(0, length);
}

function deterministicPhone(seed: string): string {
  const hash = deterministicHash(seed);
  const area = 200 + (hash[0] % 700);
  const mid = 200 + (hash[1] % 700);
  const tail = 1000 + ((hash[2] * 256 + hash[3]) % 8999);
  return `+1-${area}-${mid}-${tail}`;
}

export function runEnrichmentPipeline(params: {
  actor: TeamMember;
  role: RoleDefinition;
  input: EnrichmentInput;
}): EnrichmentRunResult {
  const { actor, role, input } = params;
  const runId = `enr_${deterministicHex(`${actor.id}:${Date.now()}:${input.email ?? ''}`, 8)}`;
  const startedAt = new Date().toISOString();

  if (!actor.mfaVerified || !role.canRunEnrichment) {
    return {
      runId,
      startedAt,
      actorId: actor.id,
      allowed: false,
      blockReason: !actor.mfaVerified
        ? 'MFA verification required before initiating external PII enrichment.'
        : `Role ${role.name} lacks RUN_ENRICHMENT authorization in the RBAC policy.`,
      inputSummary: {
        email: input.email ?? '',
        companyDomain: input.companyDomain ?? '',
      },
      stages: [
        {
          stage: '01. RBAC & Consent Gate',
          status: 'BLOCKED',
          latencyMs: 4,
          summary: `Blocked enrichment request for ${actor.fullName} (${role.name}).`,
          payloadPreview: {
            actorRole: role.id,
            canRunEnrichment: role.canRunEnrichment,
            mfaVerified: actor.mfaVerified,
          },
        },
      ],
      mergedFields: {},
      confidenceScore: 0,
      providersQueried: [],
    };
  }

  const normalizedDomain = (
    input.companyDomain ||
    (input.email?.includes('@') ? input.email.split('@')[1] : 'acme-ops.io')
  )
    .toLowerCase()
    .trim();

  const normalizedName = (input.fullName || 'Operations Contact').trim();
  const emailCandidate =
    input.email?.trim().toLowerCase() ||
    `${normalizedName.toLowerCase().replace(/[^a-z0-9]+/g, '.')}@${normalizedDomain}`;

  const emailHash = deterministicHex(emailCandidate, 16);
  const idempotencyKey = `idem_${emailHash}_${normalizedDomain}`;
  const resolvedPhone = input.phone?.trim() || deterministicPhone(emailCandidate);
  const region = input.region ?? 'NA-East';
  const resolvedAddress =
    region === 'EU-West'
      ? '42 Bishopsgate, Floor 6, London EC2N 4AH, UK'
      : '450 Mission St, Suite 1400, San Francisco, CA 94105';

  const stages: EnrichmentStageResult[] = [];
  const providersQueried: string[] = [];

  // Stage 1: RBAC & PII Minimization Gate
  stages.push({
    stage: '01. RBAC & PII Minimization Gate',
    status: 'COMPLETED',
    latencyMs: 11,
    summary: 'Verified RUN_ENRICHMENT scope, hashed email for egress lookup, stripped SSN/PAN fields.',
    payloadPreview: {
      actor: `${actor.fullName} (${role.id})`,
      idempotencyKey,
      scrubbedEgress: {
        email_sha256: emailHash,
        domain: normalizedDomain,
        strippedSensitiveFields: ['ssn_tin', 'iban_account', 'card_pan'],
      },
    },
  });

  // Stage 2: Queue & Rate Limiter
  stages.push({
    stage: '02. Token-Bucket Queue & Deduplication',
    status: input.simulatePrimaryRateLimit ? 'RETRIED' : 'COMPLETED',
    latencyMs: input.simulatePrimaryRateLimit ? 340 : 18,
    summary: input.simulatePrimaryRateLimit
      ? 'Primary bucket returned HTTP 429; backed off 320ms and routed to fallback waterfall.'
      : 'Acquired provider quota token (118/120 remaining); no duplicate in 24h Redis window.',
    payloadPreview: {
      queue: 'enrichment.contact.priority',
      rateLimitRemaining: input.simulatePrimaryRateLimit ? 0 : 118,
      backoffAppliedMs: input.simulatePrimaryRateLimit ? 320 : 0,
    },
  });

  // Stage 3: External Provider Waterfall
  if (input.simulatePrimaryRateLimit) {
    providersQueried.push('Clearbit Enrichment Waterfall', 'Twilio Lookup v2', 'ZeroBounce MX');
  } else {
    providersQueried.push('PeopleDataLabs Contact API', 'Twilio Lookup v2', 'ZeroBounce MX');
  }

  stages.push({
    stage: '03. External API Provider Waterfall',
    status: 'COMPLETED',
    latencyMs: 245,
    summary: `Queried ${providersQueried.join(' -> ')} via mTLS egress proxy.`,
    payloadPreview: {
      primaryProvider: input.simulatePrimaryRateLimit
        ? 'clearbit_fallback (429 failover)'
        : 'pdl_contact (200 OK)',
      emailDeliverability: 'valid_mx_verified',
      phoneCarrier: region === 'EU-West' ? 'Vodafone UK Mobile' : 'Verizon Business Wireless',
    },
  });

  // Stage 4: Validation & Encrypted Vault Write
  const confidenceScore = input.simulatePrimaryRateLimit ? 0.91 : 0.96;
  stages.push({
    stage: '04. Schema Validation & Vault Ingestion',
    status: 'COMPLETED',
    latencyMs: 27,
    summary:
      'Validated E.164 phone & RFC-5322 email; isolated raw PII into encrypted vault columns with RBAC masking.',
    payloadPreview: {
      targetTable: 'operational_customers',
      vaultEncryptedFields: ['email_address', 'phone_number', 'street_address'],
      operationalMetadataWritten: ['verification_status', 'confidence_score', 'last_enriched_at'],
      confidenceScore,
    },
  });

  return {
    runId,
    startedAt,
    actorId: actor.id,
    allowed: true,
    inputSummary: {
      fullName: normalizedName,
      companyDomain: normalizedDomain,
      email: emailCandidate,
    },
    stages,
    mergedFields: {
      full_name: normalizedName,
      email_address: emailCandidate,
      phone_number: resolvedPhone,
      street_address: resolvedAddress,
      account_tier: 'Enterprise',
    },
    confidenceScore,
    providersQueried,
    recordIdCreatedOrUpdated: input.recordId,
  };
}
