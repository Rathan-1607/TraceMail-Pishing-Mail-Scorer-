// Authenticated Supabase Edge Function: `threat-intel` (v3 — Zero-Key Public First)
// Zero-API-key public providers (enabled by default):
//   - `rdap`          : Official IANA RDAP Bootstrap (https://data.iana.org/rdap/dns.json — 594 TLDs)
//   - `asn`           : Official RIPEstat Network Info API (public ASN & BGP prefix)
//   - `openphish`     : OpenPhish Community Feed (in-memory match ONLY; never visits suspicious URLs)
//   - `phishing-army` : Phishing Army Extended Blocklist (in-memory Set match; academic/non-commercial)
// Optional keyed providers (missing keys never block TraceMail):
//   - `virustotal`, `abuseipdb`, `otx`, `urlhaus`

import { createClient } from 'jsr:@supabase/supabase-js@2'

type ProviderId = 'rdap' | 'asn' | 'openphish' | 'phishing-army' | 'virustotal' | 'abuseipdb' | 'urlhaus' | 'otx'
type IndicatorType = 'domain' | 'url' | 'ip' | 'sha256'

const ALLOWED_PROVIDERS = new Set<ProviderId>(['rdap', 'asn', 'openphish', 'phishing-army', 'virustotal', 'abuseipdb', 'urlhaus', 'otx'])
const ALLOWED_ORIGINS = new Set([
  'http://127.0.0.1:4320',
  'http://localhost:4320',
  'http://localhost:3000',
  'http://127.0.0.1:3000',
])

const RATE_WINDOW_MS = 60_000
const RATE_MAX_PER_USER = 30
const CACHE_TTL_MS = 15 * 60_000
const IANA_TTL_MS = 24 * 60 * 60_000
const OPENPHISH_TTL_MS = 60 * 60_000
const PHISHING_ARMY_TTL_MS = 6 * 60 * 60_000

const rateBuckets = new Map<string, number[]>()
const cache = new Map<string, { payload: Record<string, unknown>; exp: number }>()

let ianaMapCache: { map: Map<string, string>; exp: number } | null = null
let openPhishCache: { hosts: Set<string>; urls: Set<string>; exp: number } | null = null
let phishingArmyCache: { domains: Set<string>; exp: number } | null = null

function corsHeaders(origin: string | null): Record<string, string> {
  const allowed = origin && (ALLOWED_ORIGINS.has(origin) || /^https:\/\/[a-z0-9-]+\.trycloudflare\.com$/i.test(origin))
  return {
    ...(allowed ? { 'Access-Control-Allow-Origin': origin!, 'Vary': 'Origin' } : {}),
    'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
  }
}

function isPrivateIp(ip: string): boolean {
  return /^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(ip) ||
    /^(::1|fc|fd|fe80|2001:db8)/i.test(ip)
}

function validateIndicator(type: IndicatorType, value: string): string | null {
  const v = value.trim()
  if (type === 'sha256') return /^[a-f0-9]{64}$/i.test(v) ? v.toLowerCase() : null
  if (type === 'ip') {
    if (!/^[0-9a-f.:]{3,45}$/i.test(v) || isPrivateIp(v)) return null
    return v
  }
  if (type === 'domain') {
    const clean = v.toLowerCase().replace(/\.$/, '')
    return /^[a-z0-9.-]+\.[a-z]{2,}$/.test(clean) && !clean.endsWith('.local') && !clean.endsWith('.internal') ? clean : null
  }
  if (type === 'url') {
    try {
      const u = new URL(v)
      if (u.protocol !== 'http:' && u.protocol !== 'https:') return null
      if (u.hostname === 'localhost' || isPrivateIp(u.hostname)) return null
      return `${u.protocol}//${u.hostname.toLowerCase()}${u.pathname}`
    } catch {
      return null
    }
  }
  return null
}

function checkRateLimit(userId: string): boolean {
  const now = Date.now()
  const arr = (rateBuckets.get(userId) || []).filter(t => now - t < RATE_WINDOW_MS)
  if (arr.length >= RATE_MAX_PER_USER) {
    rateBuckets.set(userId, arr)
    return false
  }
  arr.push(now)
  rateBuckets.set(userId, arr)
  return true
}

async function fetchWithTimeout(url: string, init: RequestInit = {}, timeoutMs = 6000): Promise<Response> {
  let lastErr: unknown
  for (let attempt = 0; attempt <= 1; attempt++) {
    try {
      return await fetch(url, {
        ...init,
        headers: { 'User-Agent': 'TraceMail-SIH26106/2.0', ...(init.headers || {}) },
        signal: AbortSignal.timeout(timeoutMs),
      })
    } catch (e) {
      lastErr = e
      if (attempt < 1) await new Promise(r => setTimeout(r, 250))
    }
  }
  throw lastErr
}

async function getIanaRdapBase(tld: string): Promise<string | null> {
  if (!ianaMapCache || ianaMapCache.exp < Date.now()) {
    const res = await fetchWithTimeout('https://data.iana.org/rdap/dns.json', { headers: { Accept: 'application/json' } }, 8000)
    if (!res.ok) return null
    const data = await res.json() as { services?: [string[], string[]][] }
    const map = new Map<string, string>()
    for (const [tlds, urls] of data.services || []) {
      const base = urls.find(u => u.startsWith('https://')) || urls[0]
      if (!base) continue
      const normalized = base.endsWith('/') ? base : base + '/'
      for (const t of tlds) map.set(t.toLowerCase(), normalized)
    }
    ianaMapCache = { map, exp: Date.now() + IANA_TTL_MS }
  }
  return ianaMapCache.map.get(tld.toLowerCase()) || null
}

async function getOpenPhishFeed(): Promise<{ hosts: Set<string>; urls: Set<string> } | null> {
  if (!openPhishCache || openPhishCache.exp < Date.now()) {
    const res = await fetchWithTimeout('https://raw.githubusercontent.com/openphish/public_feed/main/feed.txt', {}, 8000)
    if (!res.ok) return null
    const text = await res.text()
    const hosts = new Set<string>(), urls = new Set<string>()
    for (const line of text.split(/\r?\n/)) {
      const trimmed = line.trim()
      if (!trimmed.startsWith('http')) continue
      try {
        const u = new URL(trimmed)
        hosts.add(u.hostname.toLowerCase())
        urls.add(`${u.protocol}//${u.hostname.toLowerCase()}${u.pathname}`)
      } catch { /* skip malformed line */ }
    }
    openPhishCache = { hosts, urls, exp: Date.now() + OPENPHISH_TTL_MS }
  }
  return openPhishCache
}

async function getPhishingArmyDomains(): Promise<Set<string> | null> {
  if (!phishingArmyCache || phishingArmyCache.exp < Date.now()) {
    const res = await fetchWithTimeout('https://phishing.army/download/phishing_army_blocklist_extended.txt', {}, 10000)
    if (!res.ok) return null
    const text = await res.text()
    const domains = new Set<string>()
    for (const line of text.split(/\r?\n/)) {
      const d = line.trim().toLowerCase()
      if (!d || d.startsWith('#')) continue
      domains.add(d)
    }
    phishingArmyCache = { domains, exp: Date.now() + PHISHING_ARMY_TTL_MS }
  }
  return phishingArmyCache.domains
}

function json(status: number, body: Record<string, unknown>, origin: string | null) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json',
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'no-store',
      ...corsHeaders(origin),
    },
  })
}

async function queryProvider(provider: ProviderId, type: IndicatorType, value: string): Promise<Record<string, unknown>> {
  const now = new Date().toISOString()
  const expiresAt = new Date(Date.now() + CACHE_TTL_MS).toISOString()
  const base = { indicatorType: type, indicatorValue: value, provider, retrievedAt: now, expiresAt }

  // --- ZERO-KEY PUBLIC PROVIDER 1: Official IANA RDAP Bootstrap ---
  if (provider === 'rdap') {
    if (type !== 'domain') return { ...base, lookupStatus: 'unavailable', reputation: 'unknown', summary: 'RDAP supports domain indicators only.', confidence: null, sourceRef: null, error: null }
    const tld = value.split('.').at(-1) || ''
    const baseUrl = await getIanaRdapBase(tld)
    if (!baseUrl) return { ...base, lookupStatus: 'unavailable', reputation: 'unknown', summary: `No official IANA RDAP endpoint found for .${tld}.`, confidence: null, sourceRef: 'https://data.iana.org/rdap/dns.json', error: 'no-rdap-tld' }
    const rdapUrl = `${baseUrl}domain/${encodeURIComponent(value)}`
    const res = await fetchWithTimeout(rdapUrl, { headers: { Accept: 'application/rdap+json' } })
    const ct = res.headers.get('content-type') || ''
    if (res.status === 404) return { ...base, lookupStatus: 'ok', reputation: 'unknown', summary: `Domain not found in .${tld} RDAP registry.`, confidence: null, sourceRef: rdapUrl, error: null }
    if (!res.ok || !ct.includes('json')) return { ...base, lookupStatus: 'unavailable', reputation: 'unknown', summary: `Registry RDAP returned HTTP ${res.status}.`, confidence: null, sourceRef: rdapUrl, error: 'rdap-error' }
    const data = await res.json() as { events?: { eventAction?: string; eventDate?: string }[]; status?: string[] }
    const reg = data.events?.find(e => e.eventAction === 'registration')?.eventDate || 'unknown'
    return { ...base, lookupStatus: 'ok', reputation: 'unknown', summary: `Authoritative .${tld} RDAP registration date: ${reg}.`, confidence: null, sourceRef: rdapUrl, error: null }
  }

  // --- ZERO-KEY PUBLIC PROVIDER 2: RIPEstat ASN / Network Ownership ---
  if (provider === 'asn') {
    if (type !== 'ip') return { ...base, lookupStatus: 'unavailable', reputation: 'unknown', summary: 'RIPEstat ASN lookup supports public IP indicators only.', confidence: null, sourceRef: null, error: null }
    const url = `https://stat.ripe.net/data/network-info/data.json?resource=${encodeURIComponent(value)}`
    const res = await fetchWithTimeout(url, { headers: { Accept: 'application/json' } })
    if (!res.ok) return { ...base, lookupStatus: 'error', reputation: 'unknown', summary: `RIPEstat returned HTTP ${res.status}.`, confidence: null, sourceRef: url, error: `http-${res.status}` }
    const data = await res.json() as { data?: { asns?: string[]; prefix?: string } }
    const asns = data.data?.asns || []
    const prefix = data.data?.prefix || 'unknown'
    return {
      ...base,
      lookupStatus: 'ok',
      reputation: 'unknown',
      summary: asns.length ? `Announced by AS${asns.join(', AS')} (prefix ${prefix}). Ownership alone does not indicate safety.` : `No BGP origin ASN found for ${value}.`,
      confidence: null,
      sourceRef: url,
      error: null,
    }
  }

  // --- ZERO-KEY PUBLIC PROVIDER 3: OpenPhish Community Feed ---
  if (provider === 'openphish') {
    if (type !== 'domain' && type !== 'url') return { ...base, lookupStatus: 'unavailable', reputation: 'unknown', summary: 'OpenPhish checks domain/URL indicators only.', confidence: null, sourceRef: null, error: null }
    const feed = await getOpenPhishFeed()
    if (!feed) return { ...base, lookupStatus: 'error', reputation: 'unknown', summary: 'OpenPhish community feed temporarily unavailable.', confidence: null, sourceRef: null, error: 'feed-unavailable' }
    const host = type === 'url' ? new URL(value).hostname.toLowerCase() : value
    const hitUrl = type === 'url' && feed.urls.has(value)
    const hitHost = feed.hosts.has(host)
    return {
      ...base,
      lookupStatus: 'ok',
      reputation: hitUrl ? 'malicious' : hitHost ? 'suspicious' : 'unknown',
      summary: hitUrl
        ? `Exact match in OpenPhish community feed (active phishing URL).`
        : hitHost
          ? `Host (${host}) appears in OpenPhish community feed.`
          : `Not listed in current OpenPhish snapshot (${feed.urls.size} URLs). Unknown is NOT verified safe.`,
      confidence: hitUrl ? 0.9 : hitHost ? 0.7 : null,
      sourceRef: 'https://github.com/openphish/public_feed',
      error: null,
    }
  }

  // --- ZERO-KEY PUBLIC PROVIDER 4: Phishing Army Extended Blocklist ---
  if (provider === 'phishing-army') {
    if (type !== 'domain' && type !== 'url') return { ...base, lookupStatus: 'unavailable', reputation: 'unknown', summary: 'Phishing Army checks domain/URL indicators only.', confidence: null, sourceRef: null, error: null }
    const domains = await getPhishingArmyDomains()
    if (!domains) return { ...base, lookupStatus: 'error', reputation: 'unknown', summary: 'Phishing Army feed temporarily unavailable.', confidence: null, sourceRef: null, error: 'feed-unavailable' }
    const host = type === 'url' ? new URL(value).hostname.toLowerCase() : value
    const hit = domains.has(host)
    return {
      ...base,
      lookupStatus: 'ok',
      reputation: hit ? 'malicious' : 'unknown',
      summary: hit
        ? `Domain (${host}) matches Phishing Army blocklist.`
        : `Not listed in Phishing Army (${domains.size} domains). Unknown is NOT verified safe.`,
      confidence: hit ? 0.85 : null,
      sourceRef: 'https://phishing.army/',
      error: null,
    }
  }

  // --- OPTIONAL KEYED PROVIDERS ---
  if (provider === 'virustotal') {
    const key = Deno.env.get('VIRUSTOTAL_API_KEY')
    if (!key) return { ...base, lookupStatus: 'missing-api-key', reputation: 'unknown', summary: 'Optional VirusTotal key not configured.', confidence: null, sourceRef: null, error: 'missing-api-key' }
    const path = type === 'sha256' ? `/files/${value}` : type === 'ip' ? `/ip_addresses/${encodeURIComponent(value)}` : type === 'domain' ? `/domains/${encodeURIComponent(value)}` : null
    if (!path) return { ...base, lookupStatus: 'unavailable', reputation: 'unknown', summary: `Type ${type} not enabled on VirusTotal adapter.`, confidence: null, sourceRef: null, error: null }
    const res = await fetchWithTimeout(`https://www.virustotal.com/api/v3${path}`, { headers: { 'x-apikey': key } })
    if (res.status === 429) return { ...base, lookupStatus: 'rate-limited', reputation: 'unknown', summary: 'VirusTotal rate limit exceeded.', confidence: null, sourceRef: null, error: 'rate-limited' }
    if (!res.ok) return { ...base, lookupStatus: res.status === 404 ? 'ok' : 'error', reputation: 'unknown', summary: res.status === 404 ? 'No VirusTotal record (unknown is not safe).' : `VirusTotal HTTP ${res.status}`, confidence: null, sourceRef: null, error: res.status === 404 ? null : `http-${res.status}` }
    const data = await res.json() as { data?: { attributes?: { last_analysis_stats?: { malicious?: number; suspicious?: number; harmless?: number } } } }
    const st = data.data?.attributes?.last_analysis_stats || {}
    const mal = st.malicious || 0, sus = st.suspicious || 0
    return { ...base, lookupStatus: 'ok', reputation: mal >= 3 ? 'malicious' : mal > 0 || sus > 0 ? 'suspicious' : 'unknown', summary: `VirusTotal: malicious=${mal}, suspicious=${sus}, harmless=${st.harmless || 0}.`, confidence: null, sourceRef: `https://www.virustotal.com/gui/search/${encodeURIComponent(value)}`, error: null }
  }

  if (provider === 'abuseipdb') {
    const key = Deno.env.get('ABUSEIPDB_API_KEY')
    if (!key) return { ...base, lookupStatus: 'missing-api-key', reputation: 'unknown', summary: 'Optional AbuseIPDB key not configured.', confidence: null, sourceRef: null, error: 'missing-api-key' }
    if (type !== 'ip') return { ...base, lookupStatus: 'unavailable', reputation: 'unknown', summary: 'AbuseIPDB supports IP indicators only.', confidence: null, sourceRef: null, error: null }
    const res = await fetchWithTimeout(`https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(value)}&maxAgeInDays=90`, { headers: { Key: key, Accept: 'application/json' } })
    if (res.status === 429) return { ...base, lookupStatus: 'rate-limited', reputation: 'unknown', summary: 'AbuseIPDB rate limit exceeded.', confidence: null, sourceRef: null, error: 'rate-limited' }
    if (!res.ok) return { ...base, lookupStatus: 'error', reputation: 'unknown', summary: `AbuseIPDB HTTP ${res.status}`, confidence: null, sourceRef: null, error: `http-${res.status}` }
    const data = await res.json() as { data?: { abuseConfidenceScore?: number; totalReports?: number } }
    const score = data.data?.abuseConfidenceScore ?? 0
    return { ...base, lookupStatus: 'ok', reputation: score >= 60 ? 'malicious' : score >= 20 ? 'suspicious' : 'unknown', summary: `AbuseIPDB confidence ${score}% (${data.data?.totalReports ?? 0} reports, 90d).`, confidence: score / 100, sourceRef: `https://www.abuseipdb.com/check/${encodeURIComponent(value)}`, error: null }
  }

  if (provider === 'otx') {
    const key = Deno.env.get('OTX_API_KEY')
    return { ...base, lookupStatus: key ? 'unavailable' : 'missing-api-key', reputation: 'unknown', summary: key ? 'OTX adapter awaiting activation.' : 'Optional OTX key not configured.', confidence: null, sourceRef: null, error: key ? null : 'missing-api-key' }
  }

  const uhKey = Deno.env.get('URLHAUS_AUTH_KEY')
  return { ...base, lookupStatus: uhKey ? 'unavailable' : 'missing-api-key', reputation: 'unknown', summary: uhKey ? 'URLhaus adapter awaiting activation.' : 'Optional URLhaus key not configured.', confidence: null, sourceRef: null, error: uhKey ? null : 'missing-api-key' }
}

Deno.serve(async (req: Request) => {
  const origin = req.headers.get('Origin')
  if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: corsHeaders(origin) })
  if (req.method !== 'POST') return json(405, { error: 'method-not-allowed' }, origin)
  const authHeader = req.headers.get('Authorization')
  if (!authHeader) return json(401, { error: 'unauthorized' }, origin)

  const supa = createClient(
    Deno.env.get('SUPABASE_URL') ?? '',
    Deno.env.get('SUPABASE_ANON_KEY') ?? '',
    { global: { headers: { Authorization: authHeader } } },
  )
  const { data: userData, error: userErr } = await supa.auth.getUser()
  if (userErr || !userData.user) return json(401, { error: 'unauthorized' }, origin)
  if (!checkRateLimit(userData.user.id)) return json(429, { error: 'rate-limited' }, origin)

  let body: { provider?: string; indicatorType?: string; value?: string }
  try {
    body = await req.json()
  } catch {
    return json(400, { error: 'invalid-json' }, origin)
  }

  const provider = body.provider as ProviderId
  const type = body.indicatorType as IndicatorType
  if (!ALLOWED_PROVIDERS.has(provider) || !['domain', 'url', 'ip', 'sha256'].includes(type) || typeof body.value !== 'string') {
    return json(400, { error: 'invalid-request' }, origin)
  }

  const safeValue = validateIndicator(type, body.value)
  if (!safeValue) return json(400, { error: 'indicator-rejected' }, origin)

  const cacheKey = `${provider}:${type}:${safeValue}`
  const hit = cache.get(cacheKey)
  if (hit && hit.exp > Date.now()) return json(200, hit.payload, origin)

  try {
    const result = await queryProvider(provider, type, safeValue)
    if (result.lookupStatus === 'ok') cache.set(cacheKey, { payload: result, exp: Date.now() + CACHE_TTL_MS })
    console.log(JSON.stringify({ fn: 'threat-intel', provider, type, status: result.lookupStatus }))
    return json(200, result, origin)
  } catch (err) {
    console.error(JSON.stringify({ fn: 'threat-intel', provider, type, error: (err as Error).name }))
    return json(502, {
      indicatorType: type,
      indicatorValue: safeValue,
      provider,
      lookupStatus: 'error',
      reputation: 'unknown',
      summary: 'Upstream provider request failed.',
      confidence: null,
      retrievedAt: new Date().toISOString(),
      expiresAt: null,
      sourceRef: null,
      error: 'upstream-error',
    }, origin)
  }
})
