// Independent SPF, DKIM, DMARC, and ARC verification engine.
// Explicitly distinguishes reported Authentication-Results claims from independently verified DNS/crypto checks.
// Works offline: when DNS is disabled/unavailable, verification remains 'indeterminate' / 'skipped-offline'.

import type { AuthenticationReport, AuthProtocolStatus, NormalizedHeader, ProtocolVerification } from './schema'

export type DnsTxtResolver = (domain: string, signal?: AbortSignal) => Promise<{
  status: 'ok' | 'nxdomain' | 'no-record' | 'timeout' | 'error'
  records: string[]
}>

// Curated subset of multi-label public suffixes for organizational-domain alignment.
// Production deployments should refresh against the full Public Suffix List (publicsuffix.org).
const MULTI_LABEL_PSL = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk',
  'co.in', 'net.in', 'org.in', 'ac.in', 'gov.in', 'edu.in', 'res.in',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
  'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp',
  'com.br', 'org.br', 'co.nz', 'co.za', 'com.sg', 'com.cn',
])

export function getOrganizationalDomain(domain: string): string {
  const parts = domain.toLowerCase().replace(/\.$/, '').split('.').filter(Boolean)
  if (parts.length <= 2) return parts.join('.')
  const lastTwo = parts.slice(-2).join('.')
  if (MULTI_LABEL_PSL.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.')
  }
  return lastTwo
}

export function mapReportedStatus(raw: string | undefined): AuthProtocolStatus {
  const s = (raw || '').toLowerCase().trim()
  switch (s) {
    case 'pass': return 'reported-pass'
    case 'fail': return 'reported-fail'
    case 'softfail': return 'reported-softfail'
    case 'permerror': return 'reported-permerror'
    case 'temperror': return 'reported-temperror'
    case 'neutral': return 'reported-neutral'
    case 'none': return 'reported-none'
    default: return 'indeterminate'
  }
}

function extractDomain(val: string | undefined): string | null {
  if (!val) return null
  const m = val.match(/@([^\s>,;)]+)/g)?.at(-1)
  return m ? m.slice(1).toLowerCase().replace(/\.$/, '') : null
}

/** Parse RFC 6376 DKIM-Signature tag-value list. */
export function parseDkimSignature(headerVal: string): Record<string, string> {
  const tags: Record<string, string> = Object.create(null)
  for (const part of headerVal.split(';')) {
    const idx = part.indexOf('=')
    if (idx < 0) continue
    const k = part.slice(0, idx).trim().toLowerCase()
    const v = part.slice(idx + 1).trim()
    if (k) tags[k] = v
  }
  return tags
}

/** RFC 6376 canonicalization for message body (`simple` or `relaxed`). */
export function canonicalizeBody(body: string, mode: 'simple' | 'relaxed'): string {
  const crlf = body.replace(/\r?\n/g, '\r\n')
  if (mode === 'relaxed') {
    const lines = crlf
      .split('\r\n')
      .map(line => line.replace(/[ \t]+/g, ' ').replace(/[ \t]+$/, ''))
    while (lines.length && lines[lines.length - 1] === '') lines.pop()
    return lines.length ? lines.join('\r\n') + '\r\n' : ''
  }
  // simple canonicalization: trim trailing empty lines, ensure single trailing CRLF
  const trimmed = crlf.replace(/(\r\n)+$/, '')
  return trimmed.length ? trimmed + '\r\n' : '\r\n'
}

/** RFC 6376 canonicalization for a single header line. */
export function canonicalizeHeader(name: string, rawVal: string, mode: 'simple' | 'relaxed'): string {
  if (mode === 'relaxed') {
    const unfolded = rawVal.replace(/\r?\n[ \t]+/g, ' ').replace(/[ \t]+/g, ' ').trim()
    return `${name.toLowerCase().trim()}:${unfolded}`
  }
  return `${name}:${rawVal}`
}

function base64ToBytes(b64: string): Uint8Array {
  const clean = b64.replace(/\s+/g, '')
  if (typeof atob === 'function') {
    const bin = atob(clean)
    return Uint8Array.from(bin, ch => ch.charCodeAt(0))
  }
  const buf = Buffer.from(clean, 'base64')
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength)
}

function bytesToBase64(bytes: Uint8Array): string {
  if (typeof btoa === 'function') {
    let bin = ''
    for (const b of bytes) bin += String.fromCharCode(b)
    return btoa(bin)
  }
  return Buffer.from(bytes).toString('base64')
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength)
  copy.set(bytes)
  return copy.buffer
}

/** Build fast header-reported authentication snapshot (offline baseline). */
export function evaluateReportedAuth(
  byName: Map<string, NormalizedHeader[]>,
  legacyAuth: Record<string, string>,
): AuthenticationReport {
  const fromDomain = extractDomain(byName.get('from')?.[0]?.rawValue)
  const dkimHeaders = byName.get('dkim-signature') || []
  const arcCount =
    (byName.get('arc-seal')?.length || 0) +
    (byName.get('arc-message-signature')?.length || 0) +
    (byName.get('arc-authentication-results')?.length || 0)

  const protocols: ProtocolVerification[] = (['spf', 'dkim', 'dmarc'] as const).map(proto => {
    const reported = mapReportedStatus(legacyAuth[proto])
    const dkimDomain = proto === 'dkim' && dkimHeaders[0] ? parseDkimSignature(dkimHeaders[0].rawValue).d || null : null
    return {
      protocol: proto,
      reportedStatus: reported,
      verifiedStatus: 'indeterminate',
      domain: proto === 'dkim' ? dkimDomain || fromDomain : fromDomain,
      evidenceSource: legacyAuth[proto] && legacyAuth[proto] !== 'unknown' ? 'header-reported' : 'unavailable',
      dnsStatus: 'skipped-offline',
      verifiedAt: null,
      details: legacyAuth[proto] && legacyAuth[proto] !== 'unknown'
        ? `Header claims ${proto.toUpperCase()}=${legacyAuth[proto]}. Not independently verified (offline).`
        : `No ${proto.toUpperCase()} result reported in Authentication-Results header.`,
      limitations: [
        'Authentication-Results headers can be forged by senders or intermediaries.',
        'Enable independent DNS verification to validate current records and DKIM signatures.',
      ],
    }
  })

  if (arcCount > 0) {
    protocols.push({
      protocol: 'arc',
      reportedStatus: 'indeterminate',
      verifiedStatus: 'unsupported',
      domain: fromDomain,
      evidenceSource: 'header-reported',
      dnsStatus: 'skipped-offline',
      verifiedAt: null,
      details: `Detected ${arcCount} ARC header(s). ARC forwarding chain is reported only and not cryptographically validated.`,
      limitations: ['Full ARC chain validation is planned as a future enhancement.'],
    })
  }

  return {
    reportedRaw: { ...legacyAuth },
    protocols,
    arcDetected: arcCount > 0,
    arcHeadersCount: arcCount,
    dkimSignatureCount: dkimHeaders.length,
  }
}

/** Verify a DKIM-Signature cryptographically against raw message bytes using Web Crypto. */
export async function verifyDkimSignature(params: {
  rawSource: string
  resolver: DnsTxtResolver
  signal?: AbortSignal
}): Promise<ProtocolVerification> {
  const now = new Date().toISOString()
  const norm = params.rawSource.replace(/\r?\n/g, '\r\n')
  const sep = norm.indexOf('\r\n\r\n')
  const rawHead = sep < 0 ? norm : norm.slice(0, sep)
  const rawBody = sep < 0 ? '' : norm.slice(sep + 4)

  // Parse raw headers preserving original folding for `simple` canonicalization
  const headerEntries: { name: string; rawVal: string }[] = []
  const lines = rawHead.split('\r\n')
  for (const line of lines) {
    if (/^[ \t]/.test(line) && headerEntries.length) {
      headerEntries[headerEntries.length - 1].rawVal += '\r\n' + line
    } else {
      const idx = line.indexOf(':')
      if (idx > 0) {
        headerEntries.push({ name: line.slice(0, idx), rawVal: line.slice(idx + 1) })
      }
    }
  }

  const dkimEntry = headerEntries.find(e => e.name.toLowerCase() === 'dkim-signature')
  if (!dkimEntry) {
    return {
      protocol: 'dkim',
      reportedStatus: 'indeterminate',
      verifiedStatus: 'not-applicable',
      domain: null,
      evidenceSource: 'unavailable',
      dnsStatus: 'skipped-offline',
      verifiedAt: now,
      details: 'No DKIM-Signature header present in message source.',
      limitations: ['Cannot perform cryptographic DKIM verification without a DKIM-Signature header.'],
    }
  }

  const tags = parseDkimSignature(dkimEntry.rawVal.replace(/\r\n[ \t]+/g, ' '))
  const alg = (tags.a || '').toLowerCase()
  const domain = (tags.d || '').toLowerCase() || null
  const selector = tags.s || ''
  const bodyHashExpected = (tags.bh || '').replace(/\s+/g, '')
  const sigB64 = (tags.b || '').replace(/\s+/g, '')
  const signedFields = (tags.h || '').toLowerCase().split(':').map(s => s.trim()).filter(Boolean)
  const [hCanonRaw, bCanonRaw] = (tags.c || 'simple/simple').toLowerCase().split('/')
  const hCanon: 'simple' | 'relaxed' = hCanonRaw === 'relaxed' ? 'relaxed' : 'simple'
  const bCanon: 'simple' | 'relaxed' = bCanonRaw === 'relaxed' ? 'relaxed' : 'simple'

  if (!domain || !selector || !bodyHashExpected || !sigB64 || !signedFields.length) {
    return {
      protocol: 'dkim',
      reportedStatus: 'indeterminate',
      verifiedStatus: 'verified-fail',
      domain,
      evidenceSource: 'dns-and-crypto',
      dnsStatus: 'skipped-offline',
      verifiedAt: now,
      details: 'DKIM-Signature is missing required tags (d, s, bh, b, or h).',
      limitations: [],
    }
  }

  if (alg !== 'rsa-sha256') {
    return {
      protocol: 'dkim',
      reportedStatus: 'indeterminate',
      verifiedStatus: 'unsupported',
      domain,
      evidenceSource: 'dns-and-crypto',
      dnsStatus: 'skipped-offline',
      verifiedAt: now,
      details: `DKIM algorithm "${alg || 'unknown'}" is unsupported by local verifier (supported: rsa-sha256).`,
      limitations: ['Only rsa-sha256 is verified via Web Crypto in this version.'],
    }
  }

  // Step 1: Verify body hash (bh=)
  const canonBody = canonicalizeBody(rawBody, bCanon)
  const bhBuf = await globalThis.crypto.subtle.digest('SHA-256', toArrayBuffer(new TextEncoder().encode(canonBody)))
  const bhActual = bytesToBase64(new Uint8Array(bhBuf))
  if (bhActual !== bodyHashExpected) {
    return {
      protocol: 'dkim',
      reportedStatus: 'indeterminate',
      verifiedStatus: 'verified-fail',
      domain,
      evidenceSource: 'dns-and-crypto',
      dnsStatus: 'skipped-offline',
      verifiedAt: now,
      details: `Body hash mismatch for d=${domain}, s=${selector}. Message body was modified after signing.`,
      limitations: ['Pasted text, line-ending normalization, or mailing-list footers can invalidate bh=.'],
    }
  }

  // Step 2: Retrieve public key TXT record from DNS
  const dnsName = `${selector}._domainkey.${domain}`
  const dns = await params.resolver(dnsName, params.signal)
  if (dns.status === 'timeout' || dns.status === 'error') {
    return {
      protocol: 'dkim',
      reportedStatus: 'indeterminate',
      verifiedStatus: 'temporary-error',
      domain,
      evidenceSource: 'dns-and-crypto',
      dnsStatus: dns.status,
      verifiedAt: now,
      details: `DNS lookup failed for ${dnsName} (${dns.status}).`,
      limitations: ['Current DNS lookup could not be completed.'],
    }
  }
  const keyRec = dns.records.map(parseDkimSignature).find(t => t.p !== undefined)
  if (!keyRec || !keyRec.p) {
    return {
      protocol: 'dkim',
      reportedStatus: 'indeterminate',
      verifiedStatus: 'verified-fail',
      domain,
      evidenceSource: 'dns-and-crypto',
      dnsStatus: dns.status === 'ok' ? 'no-record' : dns.status,
      verifiedAt: now,
      details: keyRec && keyRec.p === ''
        ? `DKIM key at ${dnsName} has been revoked (empty p=).`
        : `No usable DKIM public key found at ${dnsName}.`,
      limitations: ['Selector keys may have rotated since original delivery.'],
    }
  }

  // Step 3: Build canonicalized signed header block (bottom-up per RFC 6376 §5.4.2)
  const used = new Set<number>()
  const headerLines: string[] = []
  for (const field of signedFields) {
    let foundIdx = -1
    for (let i = headerEntries.length - 1; i >= 0; i--) {
      if (!used.has(i) && headerEntries[i].name.toLowerCase() === field) {
        foundIdx = i
        break
      }
    }
    if (foundIdx >= 0) {
      used.add(foundIdx)
      headerLines.push(canonicalizeHeader(headerEntries[foundIdx].name, headerEntries[foundIdx].rawVal, hCanon))
    }
  }
  // Append DKIM-Signature itself with empty b= value (no trailing CRLF)
  const dkimWithoutB = dkimEntry.rawVal.replace(/(\bb\s*=\s*)[^;]+/i, '$1')
  headerLines.push(canonicalizeHeader(dkimEntry.name, dkimWithoutB, hCanon))
  const signedData = new TextEncoder().encode(headerLines.join('\r\n'))

  try {
    const spki = base64ToBytes(keyRec.p)
    const key = await globalThis.crypto.subtle.importKey(
      'spki',
      toArrayBuffer(spki),
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['verify'],
    )
    const valid = await globalThis.crypto.subtle.verify(
      'RSASSA-PKCS1-v1_5',
      key,
      toArrayBuffer(base64ToBytes(sigB64)),
      toArrayBuffer(signedData),
    )
    return {
      protocol: 'dkim',
      reportedStatus: 'indeterminate',
      verifiedStatus: valid ? 'verified-pass' : 'verified-fail',
      domain,
      evidenceSource: 'dns-and-crypto',
      dnsStatus: 'ok',
      verifiedAt: now,
      details: valid
        ? `Cryptographically verified RSA-SHA256 DKIM signature for d=${domain}, s=${selector}.`
        : `Invalid RSA-SHA256 signature for d=${domain}, s=${selector}. Signed headers or body were altered.`,
      limitations: ['Reflects current DNS public key; keys may differ from delivery time.'],
    }
  } catch (err) {
    return {
      protocol: 'dkim',
      reportedStatus: 'indeterminate',
      verifiedStatus: 'indeterminate',
      domain,
      evidenceSource: 'dns-and-crypto',
      dnsStatus: 'ok',
      verifiedAt: now,
      details: `Unable to import DKIM public key or verify signature: ${(err as Error).message}`,
      limitations: [],
    }
  }
}

function ipInIpv4Cidr(ip: string, cidr: string): boolean {
  const [net, bitsStr] = cidr.split('/')
  const bits = bitsStr === undefined ? 32 : Number(bitsStr)
  if (!Number.isInteger(bits) || bits < 0 || bits > 32) return false
  const toInt = (s: string) => {
    const parts = s.split('.').map(Number)
    if (parts.length !== 4 || parts.some(p => !Number.isInteger(p) || p < 0 || p > 255)) return null
    return ((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]
  }
  const ipN = toInt(ip), netN = toInt(net)
  if (ipN === null || netN === null) return false
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0
  return (ipN & mask) === (netN & mask)
}

function expandIpv6(ip: string): bigint | null {
  const clean = ip.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/^ipv6:/, '')
  if (!clean.includes(':') || !/^[0-9a-f:]+$/.test(clean)) return null
  const halves = clean.split('::')
  if (halves.length > 2) return null
  const left = halves[0] ? halves[0].split(':') : []
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : []
  const missing = 8 - (left.length + right.length)
  if ((halves.length === 1 && missing !== 0) || missing < 0) return null
  const groups = [...left, ...Array(missing).fill('0'), ...right]
  if (groups.length !== 8) return null
  let val = BigInt(0)
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null
    val = (val << BigInt(16)) | BigInt(parseInt(g, 16))
  }
  return val
}

function ipInIpv6Cidr(ip: string, cidr: string): boolean {
  const [net, bitsStr] = cidr.split('/')
  const bits = bitsStr === undefined ? 128 : Number(bitsStr)
  if (!Number.isInteger(bits) || bits < 0 || bits > 128) return false
  const ipV = expandIpv6(ip), netV = expandIpv6(net)
  if (ipV === null || netV === null) return false
  if (bits === 0) return true
  const shift = BigInt(128 - bits)
  return (ipV >> shift) === (netV >> shift)
}

/** Standards-aware SPF evaluation (RFC 7208) for IPv4 & IPv6 with strict 10-DNS-lookup limit. */
export async function verifySpf(params: {
  domain: string | null
  senderIp: string | null
  resolver: DnsTxtResolver
  signal?: AbortSignal
}): Promise<ProtocolVerification> {
  const now = new Date().toISOString()
  const isV4 = Boolean(params.senderIp && /^\d{1,3}(\.\d{1,3}){3}$/.test(params.senderIp))
  const isV6 = Boolean(params.senderIp && expandIpv6(params.senderIp) !== null)
  if (!params.domain || !params.senderIp || (!isV4 && !isV6)) {
    return {
      protocol: 'spf',
      reportedStatus: 'indeterminate',
      verifiedStatus: 'indeterminate',
      domain: params.domain,
      evidenceSource: 'unavailable',
      dnsStatus: 'skipped-offline',
      verifiedAt: now,
      details: 'Trustworthy SMTP sending IPv4/IPv6 or envelope domain is unavailable for historical SPF verification.',
      limitations: ['Received headers can be forged; SPF requires original connecting client IP from the receiving MTA.'],
    }
  }

  let lookups = 0
  async function evalDomain(dom: string): Promise<'pass' | 'fail' | 'softfail' | 'neutral' | 'none' | 'permerror' | 'temperror'> {
    if (++lookups > 10) return 'permerror'
    const dns = await params.resolver(dom, params.signal)
    if (dns.status === 'timeout' || dns.status === 'error') return 'temperror'
    const spfRecords = dns.records.filter(r => /^v=spf1(\s|$)/i.test(r.trim()))
    if (spfRecords.length === 0) return 'none'
    if (spfRecords.length > 1) return 'permerror'
    const terms = spfRecords[0].trim().split(/\s+/).slice(1)
    for (const rawTerm of terms) {
      const qChar = /^[+\-~?]/.test(rawTerm) ? rawTerm[0] : '+'
      const term = /^[+\-~?]/.test(rawTerm) ? rawTerm.slice(1) : rawTerm
      const outcome = qChar === '-' ? 'fail' : qChar === '~' ? 'softfail' : qChar === '?' ? 'neutral' : 'pass'
      if (/^ip4:/i.test(term) && isV4) {
        if (ipInIpv4Cidr(params.senderIp!, term.slice(4))) return outcome
      } else if (/^ip6:/i.test(term) && isV6) {
        if (ipInIpv6Cidr(params.senderIp!, term.slice(4))) return outcome
      } else if (/^include:/i.test(term)) {
        const res = await evalDomain(term.slice(8))
        if (res === 'pass') return outcome
        if (res === 'permerror' || res === 'temperror') return res
      } else if (/^redirect=/i.test(term)) {
        return evalDomain(term.slice(9))
      } else if (term.toLowerCase() === 'all') {
        return outcome
      }
    }
    return 'neutral'
  }

  const result = await evalDomain(params.domain)
  const verifiedStatus: AuthProtocolStatus =
    result === 'pass' ? 'verified-pass'
      : result === 'fail' || result === 'softfail' ? 'verified-fail'
        : result === 'temperror' ? 'temporary-error'
          : 'indeterminate'
  return {
    protocol: 'spf',
    reportedStatus: 'indeterminate',
    verifiedStatus,
    domain: params.domain,
    evidenceSource: 'dns-and-crypto',
    dnsStatus: result === 'temperror' ? 'error' : result === 'none' ? 'no-record' : 'ok',
    verifiedAt: now,
    details: `Current SPF record evaluation for ${params.domain} and IP ${params.senderIp}: ${result} (${lookups} DNS lookup(s)).`,
    limitations: [
      'SPF reflects current DNS records, not historical delivery-time records.',
      'Sender IP taken from headers may be forged without receiving-MTA context.',
      'Mechanisms a/mx/ptr/exists are not resolved by this lightweight evaluator.',
    ],
  }
}

/** Evaluate DMARC alignment (RFC 7489) against verified SPF/DKIM results and _dmarc TXT policy. */
export async function verifyDmarc(params: {
  fromDomain: string | null
  spf: ProtocolVerification
  dkim: ProtocolVerification
  resolver: DnsTxtResolver
  signal?: AbortSignal
}): Promise<ProtocolVerification> {
  const now = new Date().toISOString()
  if (!params.fromDomain) {
    return {
      protocol: 'dmarc',
      reportedStatus: 'indeterminate',
      verifiedStatus: 'indeterminate',
      domain: null,
      evidenceSource: 'unavailable',
      dnsStatus: 'skipped-offline',
      verifiedAt: now,
      details: 'Visible From domain missing; cannot evaluate DMARC alignment.',
      limitations: [],
    }
  }
  const org = getOrganizationalDomain(params.fromDomain)
  let dns = await params.resolver(`_dmarc.${params.fromDomain}`, params.signal)
  let queried = `_dmarc.${params.fromDomain}`
  if (dns.status !== 'ok' && org !== params.fromDomain) {
    dns = await params.resolver(`_dmarc.${org}`, params.signal)
    queried = `_dmarc.${org}`
  }
  if (dns.status === 'timeout' || dns.status === 'error') {
    return {
      protocol: 'dmarc',
      reportedStatus: 'indeterminate',
      verifiedStatus: 'temporary-error',
      domain: params.fromDomain,
      evidenceSource: 'dns-and-crypto',
      dnsStatus: dns.status,
      verifiedAt: now,
      details: `DNS lookup failed for ${queried}.`,
      limitations: [],
    }
  }
  const rec = dns.records.find(r => /^v=DMARC1\s*;/i.test(r.trim()))
  if (!rec) {
    return {
      protocol: 'dmarc',
      reportedStatus: 'indeterminate',
      verifiedStatus: 'indeterminate',
      domain: params.fromDomain,
      evidenceSource: 'dns-and-crypto',
      dnsStatus: 'no-record',
      verifiedAt: now,
      details: `No DMARC TXT policy published at ${queried}. Policy existence alone cannot pass DMARC.`,
      limitations: [],
    }
  }
  const tags = parseDkimSignature(rec)
  const policy = (tags.p || 'none').toLowerCase()
  const adkimStrict = (tags.adkim || 'r').toLowerCase() === 's'
  const aspfStrict = (tags.aspf || 'r').toLowerCase() === 's'

  const aligned = (candidate: string | null, strict: boolean) => {
    if (!candidate) return false
    const c = candidate.toLowerCase(), f = params.fromDomain!.toLowerCase()
    return strict ? c === f : getOrganizationalDomain(c) === getOrganizationalDomain(f)
  }

  const dkimAligned = params.dkim.verifiedStatus === 'verified-pass' && aligned(params.dkim.domain, adkimStrict)
  const spfAligned = params.spf.verifiedStatus === 'verified-pass' && aligned(params.spf.domain, aspfStrict)
  const pass = dkimAligned || spfAligned
  const anyFail = params.dkim.verifiedStatus === 'verified-fail' || params.spf.verifiedStatus === 'verified-fail'

  return {
    protocol: 'dmarc',
    reportedStatus: 'indeterminate',
    verifiedStatus: pass ? 'verified-pass' : anyFail ? 'verified-fail' : 'indeterminate',
    domain: params.fromDomain,
    evidenceSource: 'dns-and-crypto',
    dnsStatus: 'ok',
    verifiedAt: now,
    details: `DMARC policy (${queried}): p=${policy}; DKIM aligned=${dkimAligned}, SPF aligned=${spfAligned}.`,
    limitations: ['DNS policy reflects current records and cannot retroactively verify delivery-time state.'],
  }
}

/** Supabase Edge Function DNS TXT resolver adapter (calls `verify-auth` only when explicitly invoked). */
export function createEdgeDnsResolver(supabaseUrl: string, publishableKey: string, accessToken: string): DnsTxtResolver {
  return async (domain, signal) => {
    try {
      const res = await fetch(`${supabaseUrl}/functions/v1/verify-auth`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          apikey: publishableKey,
          Authorization: `Bearer ${accessToken}`,
        },
        body: JSON.stringify({ domain }),
        signal: signal ?? AbortSignal.timeout(8000),
      })
      if (!res.ok) return { status: 'error', records: [] }
      const json = await res.json() as { status?: string; records?: string[] }
      const status = (json.status === 'ok' || json.status === 'nxdomain' || json.status === 'no-record' || json.status === 'timeout')
        ? json.status
        : 'error'
      return { status, records: Array.isArray(json.records) ? json.records.map(String) : [] }
    } catch (e) {
      if ((e as Error)?.name === 'AbortError' || (e as Error)?.name === 'TimeoutError') {
        return { status: 'timeout', records: [] }
      }
      return { status: 'error', records: [] }
    }
  }
}
