// Hardened Core Forensic Engine (v2).
// Wraps parsing, header/IDN/IP normalization, URL sanitization, bounded execution,
// AbortSignal cancellation, structured ForensicFinding v2 generation, and custody initialization.

import {
  ANALYSIS_ENGINE_VERSION,
  REPORT_SCHEMA_VERSION,
  type AcquisitionMethod,
  type AuthProtocolStatus,
  type ForensicFinding,
  type ForensicReportV2,
  type IpClass,
  type NormalizedHeader,
  type NormalizedHop,
  type NormalizedUrl,
} from './schema'
import { extractAttachmentsFromSource } from './attachments'
import { createEvidenceRecord, createGenesisCustodyChain, computeReportSha256 } from './custody'
import { evaluateReportedAuth } from './auth'

export const RULE_VERSION = 'rules-2.0.0'
const MAX_SOURCE_BYTES = 2 * 1024 * 1024
const MAX_HEADERS = 250
const MAX_URLS = 100
const MAX_HOPS = 60
const SHORTENERS = new Set(['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'rebrand.ly', 'rb.gy', 'shorturl.at'])

/** Classify IPv4 and IPv6 addresses into public, private, loopback, reserved, invalid, or missing. */
export function classifyIp(ip: string): IpClass {
  const s = (ip || '').trim().replace(/^\[|\]$/g, '').replace(/^IPv6:/i, '')
  if (!s) return 'missing'
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) {
    const oct = s.split('.').map(Number)
    if (oct.some(o => !Number.isInteger(o) || o < 0 || o > 255)) return 'invalid'
    const [a, b, c] = oct
    if (a === 127) return 'ipv4-loopback'
    if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return 'ipv4-private'
    if (
      a === 0 ||
      (a === 169 && b === 254) ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 192 && b === 0 && (c === 0 || c === 2)) ||
      (a === 198 && (b === 18 || b === 19)) ||
      (a === 198 && b === 51 && c === 100) ||
      (a === 203 && b === 0 && c === 113) ||
      a >= 224
    ) return 'ipv4-reserved'
    return 'ipv4-public'
  }
  if (s.includes(':') && /^[a-f0-9:]+$/i.test(s)) {
    const low = s.toLowerCase()
    if (low === '::1' || low === '0:0:0:0:0:0:0:1') return 'ipv6-loopback'
    if (low === '::' || /^fe[89ab]/i.test(low) || low.startsWith('2001:db8:') || low.startsWith('2001:0db8:') || low.startsWith('ff')) {
      return 'ipv6-reserved'
    }
    if (/^f[cd]/i.test(low)) return 'ipv6-private'
    return 'ipv6-public'
  }
  return 'invalid'
}

/** Normalize IDN / Unicode hostname safely without throwing. */
export function normalizeDomain(input: string): { display: string; ascii: string; isPunycode: boolean } {
  const cleaned = (input || '').trim().normalize('NFKC').toLowerCase().replace(/\.$/, '')
  if (!cleaned) return { display: '', ascii: '', isPunycode: false }
  try {
    const u = new URL('http://' + cleaned)
    const ascii = u.hostname.toLowerCase()
    return { display: cleaned, ascii, isPunycode: ascii.includes('xn--') }
  } catch {
    return { display: cleaned, ascii: cleaned, isPunycode: cleaned.includes('xn--') }
  }
}

/** Sanitize URLs so query parameters, fragments, and embedded credentials never leave the device. */
export function sanitizeUrl(raw: string): NormalizedUrl | null {
  try {
    const u = new URL(raw.trim())
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null
    const dom = normalizeDomain(u.hostname)
    const isIpHost = classifyIp(dom.ascii) !== 'invalid' && classifyIp(dom.ascii) !== 'missing'
    const isShortener = SHORTENERS.has(dom.ascii)
    const querySuffix = u.search ? '?[redacted]' : ''
    const sanitized = `${u.protocol}//${dom.ascii}${u.port ? ':' + u.port : ''}${u.pathname}${querySuffix}`
    return {
      raw: raw.trim(),
      sanitized,
      scheme: u.protocol.replace(':', ''),
      hostname: dom.display,
      asciiHostname: dom.ascii,
      isPunycode: dom.isPunycode,
      isIpHost,
      isShortener,
    }
  } catch {
    return null
  }
}

function decodeMimeWord(input: string): string {
  return input.replace(/=\?([^?\s]{1,50})\?([bq])\?([^?]{1,2000})\?=/gi, (_, cs, enc, val) => {
    try {
      const normalized = enc.toLowerCase() === 'q' ? val.replaceAll('_', ' ') : val
      let bytes: Uint8Array
      if (enc.toLowerCase() === 'b') {
        const bin = typeof atob === 'function' ? atob(normalized.replace(/\s/g, '')) : Buffer.from(normalized, 'base64').toString('binary')
        bytes = Uint8Array.from(bin, (c: string) => c.charCodeAt(0))
      } else {
        const q = normalized.replace(/=([0-9a-f]{2})/gi, (_m: string, h: string) => String.fromCharCode(parseInt(h, 16)))
        bytes = Uint8Array.from(q, (c: string) => c.charCodeAt(0))
      }
      return new TextDecoder(cs, { fatal: false }).decode(bytes)
    } catch {
      return val
    }
  })
}

/** Parse top-level RFC 5322 headers preserving repeated & folded fields without losing raw text. */
export function parseHeadersNormalized(rawSource: string): {
  rawHeaderBlock: string
  bodyRaw: string
  headers: NormalizedHeader[]
  byName: Map<string, NormalizedHeader[]>
  truncated: boolean
} {
  const norm = rawSource.replace(/\r\n?/g, '\n')
  const sep = norm.indexOf('\n\n')
  const rawHeaderBlock = sep < 0 ? norm : norm.slice(0, sep)
  const bodyRaw = sep < 0 ? '' : norm.slice(sep + 2)
  const unfoldedLines = rawHeaderBlock.replace(/\n[ \t]+/g, ' ').split('\n')
  const headers: NormalizedHeader[] = []
  const byName = new Map<string, NormalizedHeader[]>()
  let truncated = false

  for (const line of unfoldedLines) {
    if (headers.length >= MAX_HEADERS) { truncated = true; break }
    const m = /^([A-Za-z0-9-]+):[ \t]*(.*)$/.exec(line)
    if (!m) continue
    const name = m[1].toLowerCase()
    const rawValue = m[2]
    const entry: NormalizedHeader = {
      name,
      rawValue,
      decodedValue: decodeMimeWord(rawValue).normalize('NFKC'),
      index: headers.length,
    }
    headers.push(entry)
    const list = byName.get(name)
    if (list) list.push(entry)
    else byName.set(name, [entry])
  }

  const looksLikeEmail = ['from', 'to', 'received', 'subject', 'date', 'sender', 'message-id', 'return-path', 'reply-to', 'authentication-results', 'mime-version', 'content-type', 'dkim-signature', 'arc-authentication-results'].some(k => byName.has(k))
  if (!looksLikeEmail) {
    return { rawHeaderBlock: '', bodyRaw: norm, headers: [], byName: new Map(), truncated: false }
  }
  return { rawHeaderBlock, bodyRaw, headers, byName, truncated }
}

/** Extract normalized domain from an address header value (e.g. `Name <a@b.example>`). */
export function extractEmailDomain(addrHeader: string): { display: string; ascii: string } {
  const match = (addrHeader || '').match(/@([^\s>,;)]+)/g)?.at(-1)
  if (!match) return { display: '', ascii: '' }
  const norm = normalizeDomain(match.slice(1))
  return { display: norm.display, ascii: norm.ascii }
}

function parseHops(byName: Map<string, NormalizedHeader[]>, demo: boolean): NormalizedHop[] {
  const demoMap: Record<string, string> = { '192.0.2.8': 'US', '198.51.100.24': 'DE', '203.0.113.9': 'IN' }
  const received = (byName.get('received') || []).slice(0, MAX_HOPS).reverse()
  return received.map(h => {
    const raw = h.rawValue
    const fromPart = raw.split(/\sby\s/i)[0] || raw
    const ip =
      fromPart.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/)?.[0] ||
      fromPart.match(/\[(?:IPv6:)?([a-f\d:]+:[a-f\d:]+)\]/i)?.[1] ||
      ''
    const ipClass = classifyIp(ip)
    const host = /\bfrom\s+([^\s;(]+)/i.exec(fromPart)?.[1] || 'Unknown host'
    const time = raw.includes(';') ? raw.split(';').at(-1)!.trim() : ''
    const parsedTime = time ? Date.parse(time) : NaN
    const isoTime =
      Number.isFinite(parsedTime) && /(?:[+-]\d\d:?\d\d|Z|UTC|GMT)(?:\s*\([^)]*\))?$/i.test(time)
        ? new Date(parsedTime).toISOString()
        : null
    return {
      host,
      ip,
      ipClass,
      code: demo ? demoMap[ip] || '' : '',
      time,
      isoTime,
      rawHeader: raw.slice(0, 500),
    }
  })
}

function mapLegacySeverity(kind: string, weight: number): ForensicFinding['severity'] {
  if (weight >= 28) return 'critical'
  if (weight >= 20) return 'high'
  if (weight >= 10) return 'medium'
  if (weight > 0 || kind === 'spark') return 'low'
  return 'info'
}

function mapLegacyCategory(kind: string): ForensicFinding['category'] {
  switch (kind) {
    case 'user': return 'sender-identity'
    case 'shield': return 'authentication'
    case 'key': return 'content-intent'
    case 'clock': return 'urgency'
    case 'link': return 'url-indicator'
    case 'file': return 'attachment'
    case 'spark': return 'ml-signal'
    default: return 'content-intent'
  }
}

export interface LegacyLikeResult {
  uuid: string
  id: number
  subject: string
  from: string
  reply: string
  body: string
  headers: string
  urls: string[]
  files: string[]
  hops: { host: string; ip: string; code: string; time: string }[]
  auth: Record<string, string>
  risk: number
  verdict: string
  warnings: string[]
  demo: boolean
  digest: string
  created: string
  findings: { kind: string; weight: number; title: string; detail: string }[]
}

export interface EnrichOptions {
  rawSource: string
  legacyCase: LegacyLikeResult
  acquisitionMethod: AcquisitionMethod
  originalFilename?: string | null
  originalSizeBytes?: number
  actorId?: string
  signal?: AbortSignal
}

/** Upgrade a legacy analyzed email case into a strongly typed, versioned ForensicReportV2. */
export async function buildForensicReportV2(opts: EnrichOptions): Promise<ForensicReportV2> {
  if (opts.signal?.aborted) throw new Error('Analysis cancelled')
  const { legacyCase: c, rawSource } = opts
  const boundedSource = rawSource.slice(0, MAX_SOURCE_BYTES)
  const parsed = parseHeadersNormalized(boundedSource)
  const warnings = [...c.warnings]
  if (parsed.truncated) warnings.push(`Header inspection capped at ${MAX_HEADERS} entries`)

  const hops = parseHops(parsed.byName, c.demo).map((h, i) => ({
    ...h,
    // Keep geolocation country resolved by worker/ranges.gz when available
    code: c.hops[i]?.code || h.code,
  }))

  const urlsSanitized: NormalizedUrl[] = []
  const seenUrl = new Set<string>()
  for (const rawUrl of c.urls.slice(0, MAX_URLS)) {
    const nu = sanitizeUrl(rawUrl)
    if (nu && !seenUrl.has(nu.sanitized)) {
      seenUrl.add(nu.sanitized)
      urlsSanitized.push(nu)
    }
  }

  if (opts.signal?.aborted) throw new Error('Analysis cancelled')
  const attachments = await extractAttachmentsFromSource(boundedSource)

  const authReport = evaluateReportedAuth(parsed.byName, c.auth)

  const findings: ForensicFinding[] = c.findings.map((f, i) => ({
    id: `f-${c.id}-${i + 1}`,
    category: mapLegacyCategory(f.kind),
    kind: f.kind,
    severity: mapLegacySeverity(f.kind, f.weight),
    title: f.title,
    detail: f.detail,
    evidenceRef: f.kind === 'shield' ? 'header:authentication-results' : f.kind === 'user' ? 'header:from/reply-to' : f.kind === 'link' ? 'body:urls' : f.kind === 'file' ? 'mime:attachment' : 'body:text',
    method: f.kind === 'spark' ? 'ml' : 'rule',
    provenance: c.demo ? 'demo-fixture' : f.kind === 'spark' ? 'local-ml-model' : f.kind === 'shield' || f.kind === 'user' ? 'local-header' : 'local-body',
    confidence: f.kind === 'spark' ? 'low' : f.kind === 'shield' ? 'medium' : 'medium',
    weight: f.weight,
    ruleVersion: f.kind === 'spark' ? 'legacy-nb-1.0' : RULE_VERSION,
  }))

  // Add static attachment forensics findings (deduplicated against filename-only heuristic)
  let attBonus = 0
  for (const att of attachments) {
    for (const af of att.findings) {
      if (af.code === 'executable-type' || af.code === 'macro-enabled' || af.code === 'mime-type-mismatch' || af.code === 'double-extension' || af.code === 'bidi-override') {
        const w = af.severity === 'critical' ? 28 : af.severity === 'high' ? 18 : 8
        findings.push({
          id: `att-${att.id}-${af.code}`,
          category: 'attachment',
          kind: 'file',
          severity: af.severity,
          title: `Attachment ${af.code.replaceAll('-', ' ')}`,
          detail: `${att.filename}: ${af.detail}`,
          evidenceRef: `attachment:${att.id}${att.sha256 ? ` (sha256:${att.sha256.slice(0, 12)})` : ''}`,
          method: 'static-binary',
          provenance: 'local-file-bytes',
          confidence: af.code === 'mime-type-mismatch' ? 'high' : 'medium',
          weight: c.findings.some(x => x.kind === 'file') ? 0 : w,
          ruleVersion: RULE_VERSION,
        })
        if (!c.findings.some(x => x.kind === 'file')) attBonus += w
      }
    }
  }

  // Flag out-of-order Received timestamps when explicit timezones are present
  for (let i = 1; i < hops.length; i++) {
    const prev = hops[i - 1].isoTime ? Date.parse(hops[i - 1].isoTime!) : null
    const curr = hops[i].isoTime ? Date.parse(hops[i].isoTime!) : null
    if (prev !== null && curr !== null && curr < prev - 60_000) {
      findings.push({
        id: `hop-order-${i}`,
        category: 'routing',
        kind: 'clock',
        severity: 'low',
        title: 'Out-of-order relay timestamp',
        detail: `Hop ${i + 1} (${hops[i].host}) reports a time earlier than Hop ${i} (${hops[i - 1].host}). Clock skew or header forgery can cause this.`,
        evidenceRef: `header:received[${i}]`,
        method: 'heuristic',
        provenance: 'local-header',
        confidence: 'low',
        weight: 0,
        ruleVersion: RULE_VERSION,
      })
    }
  }

  // Completeness indicator (how much core forensic evidence is present)
  const completenessChecks = [
    parsed.headers.length > 0,
    Boolean(extractEmailDomain(c.from).ascii),
    Boolean(c.body.trim()),
    hops.length > 0,
    Object.values(c.auth).some(v => v !== 'unknown'),
  ]
  const evidenceCompleteness = completenessChecks.filter(Boolean).length / completenessChecks.length

  const heuristicScore = Math.min(100, c.risk + attBonus)
  const verdict: ForensicReportV2['score']['verdict'] =
    heuristicScore >= 65
      ? 'Likely phishing'
      : heuristicScore >= 25
        ? 'Suspicious'
        : !c.body.trim() || !extractEmailDomain(c.from).ascii || !Object.values(c.auth).includes('pass') || warnings.length > 0
          ? 'Inconclusive'
          : 'Few signals'

  const messageId = parsed.byName.get('message-id')?.[0]?.rawValue?.trim() || null
  const evidence = createEvidenceRecord({
    investigationId: c.uuid,
    acquisitionMethod: c.demo ? 'demo-fixture' : opts.acquisitionMethod,
    originalFilename: opts.originalFilename ?? null,
    originalSizeBytes: opts.originalSizeBytes ?? new TextEncoder().encode(rawSource).byteLength,
    sha256: c.demo ? null : c.digest || null,
    engineVersion: ANALYSIS_ENGINE_VERSION,
  })

  const actor = opts.actorId || 'local-analyst'
  const custodyChain = await createGenesisCustodyChain({
    investigationId: c.uuid,
    evidenceId: evidence.id,
    actorId: actor,
    actorKind: 'local-user',
    sha256: evidence.sha256,
    acquisitionMethod: evidence.acquisitionMethod,
  })

  const report: ForensicReportV2 = {
    schemaVersion: REPORT_SCHEMA_VERSION,
    uuid: c.uuid,
    id: c.id,
    created: c.created,
    demo: c.demo,
    subject: c.subject,
    from: c.from,
    reply: c.reply,
    messageId,
    headersSummary: parsed.headers.slice(0, 60),
    hops,
    urlsSanitized,
    attachments,
    auth: authReport,
    findings,
    ml: null,
    intel: [],
    score: {
      heuristicScore,
      mlContribution: 0,
      intelContribution: 0,
      combinedRisk: heuristicScore,
      evidenceCompleteness: Math.round(evidenceCompleteness * 100) / 100,
      verdict,
      note: 'Experimental heuristic score (0–100). Not a statistically calibrated phishing probability.',
    },
    warnings: [...new Set(warnings)],
    evidence,
    custodyChain,
    reportSha256: null,
    attribution: 'IP Geolocation by DB-IP https://db-ip.com (CC BY 4.0, repacked IPv4). Natural Earth land outlines.',
  }

  report.reportSha256 = await computeReportSha256(report)
  return report
}

export function authStatusToLabel(status: AuthProtocolStatus): string {
  return status.replace('reported-', 'Reported ').replace('verified-', 'Verified ').replaceAll('-', ' ')
}
