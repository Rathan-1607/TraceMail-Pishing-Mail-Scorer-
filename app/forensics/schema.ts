// Versioned Forensic Report Schema (v2) with legacy v1 compatibility.
// Pure TypeScript types and deterministic runtime guards — zero external dependencies.

export const REPORT_SCHEMA_VERSION = '2.0.0' as const
export const ANALYSIS_ENGINE_VERSION = 'tracemail-engine-2.0.0' as const

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical'
export type FindingCategory =
  | 'sender-identity'
  | 'authentication'
  | 'content-intent'
  | 'urgency'
  | 'url-indicator'
  | 'attachment'
  | 'ml-signal'
  | 'routing'
  | 'threat-intel'
  | 'integrity'
export type DetectionMethod = 'rule' | 'ml' | 'crypto' | 'dns' | 'static-binary' | 'threat-intel' | 'heuristic'
export type Provenance = 'local-header' | 'local-body' | 'local-file-bytes' | 'local-ml-model' | 'dns-live' | 'provider-api' | 'analyst-action' | 'demo-fixture'
export type ConfidenceLevel = 'low' | 'medium' | 'high' | 'indeterminate'

export interface ForensicFinding {
  id: string
  category: FindingCategory
  kind: string
  severity: Severity
  title: string
  detail: string
  evidenceRef: string
  method: DetectionMethod
  provenance: Provenance
  confidence: ConfidenceLevel
  weight: number
  ruleVersion: string
}

export type IpClass = 'ipv4-public' | 'ipv4-private' | 'ipv4-reserved' | 'ipv4-loopback' | 'ipv6-public' | 'ipv6-private' | 'ipv6-loopback' | 'ipv6-reserved' | 'invalid' | 'missing'

export interface NormalizedHop {
  host: string
  ip: string
  ipClass: IpClass
  code: string
  time: string
  isoTime: string | null
  rawHeader: string
}

export interface NormalizedHeader {
  name: string
  rawValue: string
  decodedValue: string
  index: number
}

export interface NormalizedUrl {
  raw: string
  sanitized: string // query params & fragments redacted for safe enrichment
  scheme: string
  hostname: string
  asciiHostname: string
  isPunycode: boolean
  isIpHost: boolean
  isShortener: boolean
}

export type AuthProtocolStatus =
  | 'reported-pass'
  | 'reported-fail'
  | 'reported-softfail'
  | 'reported-permerror'
  | 'reported-temperror'
  | 'reported-neutral'
  | 'reported-none'
  | 'verified-pass'
  | 'verified-fail'
  | 'indeterminate'
  | 'not-applicable'
  | 'unsupported'
  | 'temporary-error'

export interface ProtocolVerification {
  protocol: 'spf' | 'dkim' | 'dmarc' | 'arc'
  reportedStatus: AuthProtocolStatus
  verifiedStatus: AuthProtocolStatus
  domain: string | null
  evidenceSource: 'header-reported' | 'dns-and-crypto' | 'unavailable'
  dnsStatus: 'ok' | 'nxdomain' | 'no-record' | 'timeout' | 'error' | 'skipped-offline'
  verifiedAt: string | null
  details: string
  limitations: string[]
}

export interface AuthenticationReport {
  reportedRaw: Record<string, string>
  protocols: ProtocolVerification[]
  arcDetected: boolean
  arcHeadersCount: number
  dkimSignatureCount: number
}

export interface AttachmentFinding {
  code:
    | 'mime-type-mismatch'
    | 'suspicious-filename'
    | 'double-extension'
    | 'bidi-override'
    | 'executable-type'
    | 'macro-enabled'
    | 'encrypted-archive'
    | 'archive-limit'
    | 'oversized-part'
    | 'unsupported-format'
    | 'malformed-base64'
    | 'hash-reputation-known'
    | 'hash-reputation-unknown'
  severity: Severity
  detail: string
}

export interface AttachmentEvidence {
  id: string
  filename: string
  declaredMime: string
  detectedType: string
  extension: string
  sizeBytes: number
  sha256: string | null
  sha256Available: boolean
  encoding: string
  truncated: boolean
  encrypted: boolean
  metadata: Record<string, string>
  findings: AttachmentFinding[]
  reputationStatus: 'not-checked' | 'unknown' | 'clean' | 'suspicious' | 'malicious'
}

export type IndicatorType = 'domain' | 'url' | 'ip' | 'sha256' | 'message-id'

export interface ThreatIntelResult {
  indicatorType: IndicatorType
  indicatorValue: string // redacted URL or hash where appropriate
  provider: string
  lookupStatus: 'ok' | 'unavailable' | 'timeout' | 'rate-limited' | 'quota-exceeded' | 'error' | 'skipped-consent' | 'missing-api-key'
  reputation: 'clean' | 'suspicious' | 'malicious' | 'unknown'
  summary: string
  confidence: number | null
  retrievedAt: string
  expiresAt: string | null
  sourceRef: string | null
  error: string | null
}

export interface MlInferenceResult {
  modelVersion: string
  datasetVersion: string
  featureSchemaVersion: string
  modelSha256: string
  fallbackUsed: boolean
  fallbackReason: string | null
  predictedLabel: 'phishing' | 'legitimate' | 'uncertain'
  phishingProbability: number | null // calibrated probability ONLY when model card documents calibration
  rawScore: number
  confidence: ConfidenceLevel
  topFeatures: { feature: string; contribution: number }[]
  latencyMs: number
}

export interface ScoreBreakdown {
  heuristicScore: number
  mlContribution: number
  intelContribution: number
  combinedRisk: number
  evidenceCompleteness: number // 0..1 fraction of expected signals present
  verdict: 'Likely phishing' | 'Suspicious' | 'Inconclusive' | 'Few signals'
  note: string
}

export type AcquisitionMethod = 'file-upload' | 'paste-text' | 'demo-fixture' | 'legacy-import'

export interface EvidenceRecord {
  id: string
  investigationId: string
  acquisitionMethod: AcquisitionMethod
  acquiredAt: string
  originalFilename: string | null
  originalSizeBytes: number
  sha256: string | null
  originalBytesPreserved: boolean
  availabilityStatus: 'present-local' | 'metadata-only' | 'unavailable'
  engineVersion: string
}

export type CustodyEventType =
  | 'evidence_acquired'
  | 'analysis_executed'
  | 'reanalysis_executed'
  | 'report_generated'
  | 'report_exported'
  | 'cloud_archived'
  | 'analyst_review'
  | 'evidence_verified'
  | 'authorized_deletion'

export interface CustodyEvent {
  id: string
  investigationId: string
  evidenceId: string | null
  actorId: string
  actorKind: 'local-user' | 'authenticated-user' | 'system'
  eventType: CustodyEventType
  occurredAt: string
  timestampSource: 'client-reported' | 'server-generated'
  artifactId: string | null
  prevHash: string | null
  entryHash: string
  metadata: Record<string, string | number | boolean>
}

export interface CorrelationMatch {
  indicatorType: IndicatorType
  indicatorValue: string
  strength: 'strong' | 'moderate' | 'weak'
  reason: string
  isCommonProvider: boolean
}

export interface CampaignLink {
  caseId: string
  strength: 'strong' | 'moderate' | 'weak'
  confidence: ConfidenceLevel
  matches: CorrelationMatch[]
  temporalDeltaSeconds: number | null
  textSimilarity: number
  explanation: string
  reviewStatus: 'pending' | 'confirmed' | 'rejected'
}

export interface ForensicReportV2 {
  schemaVersion: typeof REPORT_SCHEMA_VERSION
  uuid: string
  id: number
  created: string
  demo: boolean
  subject: string
  from: string
  reply: string
  messageId: string | null
  headersSummary: NormalizedHeader[]
  hops: NormalizedHop[]
  urlsSanitized: NormalizedUrl[]
  attachments: AttachmentEvidence[]
  auth: AuthenticationReport
  findings: ForensicFinding[]
  ml: MlInferenceResult | null
  intel: ThreatIntelResult[]
  score: ScoreBreakdown
  warnings: string[]
  evidence: EvidenceRecord
  custodyChain: CustodyEvent[]
  reportSha256: string | null
  attribution: string
}

/** Detect legacy v1 report JSON (no schemaVersion) and safely normalize to v2 view. */
export function parseAnyReport(raw: unknown): ForensicReportV2 | null {
  if (!raw || typeof raw !== 'object') return null
  const r = raw as Record<string, unknown>
  if (r.schemaVersion === REPORT_SCHEMA_VERSION && typeof r.uuid === 'string') {
    if (r.forensic) {
      const nested = r.forensic as ForensicReportV2
      return nested.uuid === r.uuid && nested.schemaVersion === REPORT_SCHEMA_VERSION ? nested : null
    }
    return r as unknown as ForensicReportV2
  }
  // Legacy v1 compatibility adapter
  if (typeof r.uuid === 'string' && typeof r.risk === 'number') {
    const risk = Math.max(0, Math.min(100, Number(r.risk) || 0))
    const legacyFindings = Array.isArray(r.findings) ? r.findings : []
    const findings: ForensicFinding[] = legacyFindings.map((f, i) => {
      const fo = f as Record<string, unknown>
      const w = Number(fo.weight) || 0
      return {
        id: `legacy-${i + 1}`,
        category: 'content-intent',
        kind: String(fo.kind || 'unknown'),
        severity: w >= 22 ? 'high' : w >= 12 ? 'medium' : 'low',
        title: String(fo.title || 'Legacy finding'),
        detail: String(fo.detail || ''),
        evidenceRef: 'legacy-report-v1',
        method: fo.kind === 'spark' ? 'ml' : 'rule',
        provenance: 'local-body',
        confidence: 'medium',
        weight: w,
        ruleVersion: 'legacy-1.0',
      }
    })
    const authObj = (r.auth && typeof r.auth === 'object' ? r.auth : {}) as Record<string, string>
    const created = typeof r.created === 'string' ? r.created : new Date().toISOString()
    const digest = typeof r.digest === 'string' && r.digest ? r.digest : null
    const legacyHops = Array.isArray(r.hops) ? r.hops : []
    return {
      schemaVersion: REPORT_SCHEMA_VERSION,
      uuid: r.uuid,
      id: Number(r.id) || 0,
      created,
      demo: Boolean(r.demo),
      subject: String(r.subject || ''),
      from: String(r.from || ''),
      reply: String(r.reply || ''),
      messageId: null,
      headersSummary: [],
      hops: legacyHops.map(h => {
        const ho = h as Record<string, unknown>
        return {
          host: String(ho.host || 'Unknown host'),
          ip: String(ho.ip || ''),
          ipClass: 'missing' as IpClass,
          code: String(ho.code || ''),
          time: String(ho.time || ''),
          isoTime: null,
          rawHeader: '',
        }
      }),
      urlsSanitized: [],
      attachments: [],
      auth: {
        reportedRaw: authObj,
        protocols: (['spf', 'dkim', 'dmarc'] as const).map(p => ({
          protocol: p,
          reportedStatus: (authObj[p] ? `reported-${authObj[p]}` : 'indeterminate') as AuthProtocolStatus,
          verifiedStatus: 'indeterminate',
          domain: null,
          evidenceSource: 'header-reported',
          dnsStatus: 'skipped-offline',
          verifiedAt: null,
          details: `Imported from legacy v1 report (reported: ${authObj[p] || 'unknown'}).`,
          limitations: ['Legacy v1 reports do not contain independent DNS or cryptographic verification.'],
        })),
        arcDetected: false,
        arcHeadersCount: 0,
        dkimSignatureCount: 0,
      },
      findings,
      ml: null,
      intel: [],
      score: {
        heuristicScore: risk,
        mlContribution: 0,
        intelContribution: 0,
        combinedRisk: risk,
        evidenceCompleteness: 0.5,
        verdict: risk >= 65 ? 'Likely phishing' : risk >= 25 ? 'Suspicious' : 'Inconclusive',
        note: 'Migrated from legacy v1 report schema. Experimental score; not a probability.',
      },
      warnings: Array.isArray(r.warnings) ? r.warnings.map(String) : [],
      evidence: {
        id: `ev-${r.uuid}`,
        investigationId: r.uuid,
        acquisitionMethod: 'legacy-import',
        acquiredAt: created,
        originalFilename: null,
        originalSizeBytes: 0,
        sha256: digest,
        originalBytesPreserved: Boolean(digest),
        availabilityStatus: 'metadata-only',
        engineVersion: 'legacy-1.0',
      },
      custodyChain: [],
      reportSha256: null,
      attribution: 'IP Geolocation by DB-IP https://db-ip.com (CC BY 4.0, repacked IPv4).',
    }
  }
  return null
}
