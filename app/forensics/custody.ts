// Digital Evidence Chain of Custody & Deterministic Report Integrity.
// Threat model note: Client-side SHA-256 hash chaining detects accidental or casual tampering
// in exported JSON / local memory. It does NOT by itself establish legal immutability or
// replace WORM storage or hardware-backed digital signatures.

import type { AcquisitionMethod, CustodyEvent, CustodyEventType, EvidenceRecord, ForensicReportV2 } from './schema'

function uid(prefix: string): string {
  const raw = typeof globalThis.crypto?.randomUUID === 'function'
    ? globalThis.crypto.randomUUID()
    : `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`
  return `${prefix}-${raw}`
}

/** Deterministic canonical JSON serialization with lexicographically sorted object keys. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value)
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']'
  const obj = value as Record<string, unknown>
  const keys = Object.keys(obj).filter(k => obj[k] !== undefined).sort()
  return '{' + keys.map(k => JSON.stringify(k) + ':' + canonicalJson(obj[k])).join(',') + '}'
}

/** Compute SHA-256 hex digest using Web Crypto (works in browser, Worker, and Node 22+). */
export async function sha256Text(text: string): Promise<string> {
  const bytes = new TextEncoder().encode(text)
  return sha256Bytes(bytes)
}

export async function sha256Bytes(bytes: Uint8Array): Promise<string> {
  const sub = globalThis.crypto?.subtle
  if (!sub) throw new Error('Web Crypto SHA-256 is unavailable in this environment.')
  const copy = new Uint8Array(bytes.byteLength)
  copy.set(bytes)
  const buf = await sub.digest('SHA-256', copy)
  return Array.from(new Uint8Array(buf), b => b.toString(16).padStart(2, '0')).join('')
}

/** Compute deterministic SHA-256 fingerprint over report payload (excluding reportSha256 field itself). */
export async function computeReportSha256(report: ForensicReportV2): Promise<string> {
  const { reportSha256: _ignored, ...payload } = report
  return sha256Text(canonicalJson(payload))
}

/** Verify a report's embedded SHA-256 fingerprint against its canonicalized contents. */
export async function verifyReportIntegrity(report: ForensicReportV2): Promise<{
  ok: boolean
  expected: string | null
  actual: string
  reason: string
}> {
  const actual = await computeReportSha256(report)
  if (!report.reportSha256) {
    return { ok: false, expected: null, actual, reason: 'Report does not contain an embedded SHA-256 fingerprint.' }
  }
  const ok = report.reportSha256.toLowerCase() === actual.toLowerCase()
  return {
    ok,
    expected: report.reportSha256,
    actual,
    reason: ok ? 'Report fingerprint matches canonicalized contents.' : 'Integrity mismatch: report contents differ from recorded SHA-256.',
  }
}

/** Verify original file bytes against a recorded EvidenceRecord fingerprint. */
export async function verifyEvidenceBytes(record: EvidenceRecord, bytes: Uint8Array): Promise<{
  ok: boolean
  expected: string | null
  actual: string
  reason: string
}> {
  const actual = await sha256Bytes(bytes)
  if (!record.sha256 || !record.originalBytesPreserved) {
    return {
      ok: false,
      expected: record.sha256,
      actual,
      reason: 'No original-file SHA-256 fingerprint was preserved (e.g., pasted or edited text).',
    }
  }
  const ok = record.sha256.toLowerCase() === actual.toLowerCase()
  return {
    ok,
    expected: record.sha256,
    actual,
    reason: ok ? 'File bytes match original acquired SHA-256 fingerprint.' : 'Integrity mismatch: file bytes have been modified since acquisition.',
  }
}

export function createEvidenceRecord(params: {
  investigationId: string
  acquisitionMethod: AcquisitionMethod
  originalFilename: string | null
  originalSizeBytes: number
  sha256: string | null
  engineVersion: string
}): EvidenceRecord {
  const originalBytesPreserved = params.acquisitionMethod === 'file-upload' && Boolean(params.sha256)
  return {
    id: uid('ev'),
    investigationId: params.investigationId,
    acquisitionMethod: params.acquisitionMethod,
    acquiredAt: new Date().toISOString(),
    originalFilename: params.originalFilename,
    originalSizeBytes: params.originalSizeBytes,
    sha256: originalBytesPreserved ? params.sha256 : null,
    originalBytesPreserved,
    availabilityStatus: params.acquisitionMethod === 'demo-fixture' ? 'metadata-only' : 'present-local',
    engineVersion: params.engineVersion,
  }
}

async function hashCustodyPayload(event: Omit<CustodyEvent, 'entryHash'>): Promise<string> {
  return sha256Text(canonicalJson(event))
}

export async function appendCustodyEvent(
  chain: CustodyEvent[],
  params: {
    investigationId: string
    evidenceId: string | null
    actorId: string
    actorKind: CustodyEvent['actorKind']
    eventType: CustodyEventType
    artifactId?: string | null
    timestampSource?: CustodyEvent['timestampSource']
    metadata?: Record<string, string | number | boolean>
  },
): Promise<CustodyEvent[]> {
  const prevHash = chain.length ? chain[chain.length - 1].entryHash : null
  const base: Omit<CustodyEvent, 'entryHash'> = {
    id: uid('cev'),
    investigationId: params.investigationId,
    evidenceId: params.evidenceId,
    actorId: params.actorId,
    actorKind: params.actorKind,
    eventType: params.eventType,
    occurredAt: new Date().toISOString(),
    timestampSource: params.timestampSource ?? 'client-reported',
    artifactId: params.artifactId ?? null,
    prevHash,
    metadata: params.metadata ?? {},
  }
  const entryHash = await hashCustodyPayload(base)
  return [...chain, { ...base, entryHash }]
}

export async function createGenesisCustodyChain(params: {
  investigationId: string
  evidenceId: string
  actorId: string
  actorKind: CustodyEvent['actorKind']
  sha256: string | null
  acquisitionMethod: AcquisitionMethod
}): Promise<CustodyEvent[]> {
  let chain: CustodyEvent[] = []
  chain = await appendCustodyEvent(chain, {
    investigationId: params.investigationId,
    evidenceId: params.evidenceId,
    actorId: params.actorId,
    actorKind: params.actorKind,
    eventType: 'evidence_acquired',
    metadata: {
      acquisitionMethod: params.acquisitionMethod,
      hasOriginalFileHash: Boolean(params.sha256),
    },
  })
  chain = await appendCustodyEvent(chain, {
    investigationId: params.investigationId,
    evidenceId: params.evidenceId,
    actorId: 'tracemail-worker',
    actorKind: 'system',
    eventType: 'analysis_executed',
    metadata: { mode: 'local-first' },
  })
  chain = await appendCustodyEvent(chain, {
    investigationId: params.investigationId,
    evidenceId: params.evidenceId,
    actorId: 'tracemail-worker',
    actorKind: 'system',
    eventType: 'report_generated',
    metadata: { schema: '2.0.0' },
  })
  return chain
}

/** Verify the internal hash chain integrity of a sequence of CustodyEvents. */
export async function verifyCustodyChain(chain: CustodyEvent[]): Promise<{
  ok: boolean
  brokenAtIndex: number | null
  reason: string
}> {
  if (!chain.length) return { ok: true, brokenAtIndex: null, reason: 'Empty custody chain.' }
  let expectedPrev: string | null = null
  for (let i = 0; i < chain.length; i++) {
    const e = chain[i]
    if (e.prevHash !== expectedPrev) {
      return {
        ok: false,
        brokenAtIndex: i,
        reason: `Chain link broken at event ${i} (${e.id}): prevHash mismatch.`,
      }
    }
    const { entryHash, ...base } = e
    const computed = await hashCustodyPayload(base)
    if (computed !== entryHash) {
      return {
        ok: false,
        brokenAtIndex: i,
        reason: `Event hash mismatch at event ${i} (${e.id}): event data was modified.`,
      }
    }
    expectedPrev = entryHash
  }
  return { ok: true, brokenAtIndex: null, reason: `All ${chain.length} custody events verified.` }
}
