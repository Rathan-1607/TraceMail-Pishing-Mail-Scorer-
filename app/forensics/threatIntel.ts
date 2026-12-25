// Modular Threat Intelligence Engine (provider-independent adapter interface).
// Privacy guarantees:
// - Enrichment is OFF by default and requires explicit user consent.
// - Never sends full email bodies, headers, or raw attachments (only sanitized URLs, domains, public IPs, or SHA-256 hashes).
// - All privileged provider API keys stay strictly inside the authenticated Supabase Edge Function (`threat-intel`).

import type { IndicatorType, ThreatIntelResult } from './schema'

export type ThreatIntelProviderId = 'rdap' | 'asn' | 'openphish' | 'phishing-army' | 'virustotal' | 'abuseipdb' | 'urlhaus' | 'otx'

export interface ThreatIntelQuery {
  indicatorType: IndicatorType
  value: string
  providers?: ThreatIntelProviderId[]
  signal?: AbortSignal
}

export interface ThreatIntelProviderAdapter {
  id: ThreatIntelProviderId
  supportedTypes: IndicatorType[]
  lookup(indicatorType: IndicatorType, value: string, signal?: AbortSignal): Promise<ThreatIntelResult>
}

export interface ThreatIntelOptions {
  consentGranted: boolean
  adapters: ThreatIntelProviderAdapter[]
  cacheTtlMs?: number
  timeoutMs?: number
  maxRetries?: number
  minIntervalMs?: number
}

const DEFAULT_TTL_MS = 15 * 60 * 1000
const DEFAULT_TIMEOUT_MS = 7000
const DEFAULT_MAX_RETRIES = 2

/** Strip query params, fragments, and credentials before any URL leaves the device. */
export function prepareIndicatorForEnrichment(type: IndicatorType, rawValue: string): string | null {
  const v = (rawValue || '').trim()
  if (!v) return null
  if (type === 'sha256') return /^[a-f0-9]{64}$/i.test(v) ? v.toLowerCase() : null
  if (type === 'ip') {
    if (/^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(v)) return null
    if (/^(::1|fc|fd|fe80|2001:db8)/i.test(v)) return null
    return v
  }
  if (type === 'domain') {
    const clean = v.toLowerCase().replace(/\.$/, '')
    return /^[a-z0-9.-]+\.[a-z]{2,}$/.test(clean) ? clean : null
  }
  if (type === 'url') {
    try {
      const u = new URL(v)
      if (u.protocol !== 'http:' && u.protocol !== 'https:') return null
      return `${u.protocol}//${u.hostname.toLowerCase()}${u.pathname}`
    } catch {
      return null
    }
  }
  return null
}

/** Describe exact metadata that will leave the device for explicit consent UI. */
export function summarizeEnrichmentDisclosure(queries: { indicatorType: IndicatorType; value: string }[]): {
  domains: string[]
  urlsRedacted: string[]
  publicIps: string[]
  hashes: string[]
  excluded: string[]
} {
  const domains: string[] = [], urlsRedacted: string[] = [], publicIps: string[] = [], hashes: string[] = []
  for (const q of queries) {
    const clean = prepareIndicatorForEnrichment(q.indicatorType, q.value)
    if (!clean) continue
    if (q.indicatorType === 'domain') domains.push(clean)
    else if (q.indicatorType === 'url') urlsRedacted.push(clean)
    else if (q.indicatorType === 'ip') publicIps.push(clean)
    else if (q.indicatorType === 'sha256') hashes.push(clean)
  }
  return {
    domains: [...new Set(domains)],
    urlsRedacted: [...new Set(urlsRedacted)],
    publicIps: [...new Set(publicIps)],
    hashes: [...new Set(hashes)],
    excluded: ['Email body', 'Raw headers', 'Sender/recipient display names', 'URL query parameters & tokens', 'Raw attachment bytes'],
  }
}

export class ThreatIntelEngine {
  private cache = new Map<string, { result: ThreatIntelResult; expiresAtMs: number }>()
  private inflight = new Map<string, Promise<ThreatIntelResult>>()
  private lastCallAt = 0

  constructor(private readonly opts: ThreatIntelOptions) {}

  private cacheKey(provider: string, type: IndicatorType, value: string): string {
    return `${provider}:${type}:${value}`
  }

  private async waitRateSlot(minIntervalMs: number): Promise<void> {
    if (minIntervalMs <= 0) return
    const wait = this.lastCallAt + minIntervalMs - Date.now()
    if (wait > 0) await new Promise(r => setTimeout(r, wait))
    this.lastCallAt = Date.now()
  }

  private async callWithRetry(
    adapter: ThreatIntelProviderAdapter,
    type: IndicatorType,
    value: string,
    signal?: AbortSignal,
  ): Promise<ThreatIntelResult> {
    const maxRetries = this.opts.maxRetries ?? DEFAULT_MAX_RETRIES
    const timeoutMs = this.opts.timeoutMs ?? DEFAULT_TIMEOUT_MS
    let lastError: string | null = null

    for (let attempt = 0; attempt <= maxRetries; attempt++) {
      if (signal?.aborted) {
        return {
          indicatorType: type,
          indicatorValue: value,
          provider: adapter.id,
          lookupStatus: 'error',
          reputation: 'unknown',
          summary: 'Lookup cancelled by user.',
          confidence: null,
          retrievedAt: new Date().toISOString(),
          expiresAt: null,
          sourceRef: null,
          error: 'aborted',
        }
      }
      await this.waitRateSlot(this.opts.minIntervalMs ?? 0)
      const controller = new AbortController()
      const timer = setTimeout(() => controller.abort(), timeoutMs)
      const linkAbort = () => controller.abort()
      signal?.addEventListener('abort', linkAbort, { once: true })
      try {
        const res = await adapter.lookup(type, value, controller.signal)
        clearTimeout(timer)
        signal?.removeEventListener('abort', linkAbort)
        if (res.lookupStatus === 'rate-limited' || res.lookupStatus === 'quota-exceeded' || res.lookupStatus === 'missing-api-key') {
          return res
        }
        return res
      } catch (e) {
        clearTimeout(timer)
        signal?.removeEventListener('abort', linkAbort)
        const isAbort = (e as Error)?.name === 'AbortError' || (e as Error)?.name === 'TimeoutError'
        lastError = isAbort ? 'timeout' : (e as Error)?.message || 'network-error'
        if (attempt < maxRetries && !signal?.aborted) {
          await new Promise(r => setTimeout(r, 150 * Math.pow(2, attempt)))
        }
      }
    }

    return {
      indicatorType: type,
      indicatorValue: value,
      provider: adapter.id,
      lookupStatus: lastError === 'timeout' ? 'timeout' : 'error',
      reputation: 'unknown',
      summary: `Provider ${adapter.id} unavailable (${lastError}). Unknown reputation is not treated as safe.`,
      confidence: null,
      retrievedAt: new Date().toISOString(),
      expiresAt: null,
      sourceRef: null,
      error: lastError,
    }
  }

  async lookup(query: ThreatIntelQuery): Promise<ThreatIntelResult[]> {
    const cleanValue = prepareIndicatorForEnrichment(query.indicatorType, query.value)
    if (!cleanValue) return []

    const eligible = this.opts.adapters.filter(
      a => a.supportedTypes.includes(query.indicatorType) && (!query.providers || query.providers.includes(a.id)),
    )
    if (!this.opts.consentGranted) {
      return eligible.map(a => ({
        indicatorType: query.indicatorType,
        indicatorValue: cleanValue,
        provider: a.id,
        lookupStatus: 'skipped-consent',
        reputation: 'unknown',
        summary: 'External enrichment skipped because explicit user consent is disabled.',
        confidence: null,
        retrievedAt: new Date().toISOString(),
        expiresAt: null,
        sourceRef: null,
        error: null,
      }))
    }

    const ttlMs = this.opts.cacheTtlMs ?? DEFAULT_TTL_MS
    const results: ThreatIntelResult[] = []

    for (const adapter of eligible) {
      const key = this.cacheKey(adapter.id, query.indicatorType, cleanValue)
      const cached = this.cache.get(key)
      if (cached && cached.expiresAtMs > Date.now()) {
        results.push(cached.result)
        continue
      }
      let pending = this.inflight.get(key)
      if (!pending) {
        pending = this.callWithRetry(adapter, query.indicatorType, cleanValue, query.signal)
          .then(res => {
            if (res.lookupStatus === 'ok') {
              const expMs = res.expiresAt ? Date.parse(res.expiresAt) : Date.now() + ttlMs
              this.cache.set(key, { result: res, expiresAtMs: Number.isFinite(expMs) ? expMs : Date.now() + ttlMs })
            }
            return res
          })
          .finally(() => { this.inflight.delete(key) })
        this.inflight.set(key, pending)
      }
      results.push(await pending)
    }

    return results
  }

  clearCache() {
    this.cache.clear()
  }
}

/** Supabase Edge Function adapter: calls `threat-intel` with user's JWT; provider API keys never reach the browser. */
export function createEdgeThreatIntelAdapter(params: {
  id: ThreatIntelProviderId
  supportedTypes: IndicatorType[]
  supabaseUrl: string
  publishableKey: string
  accessToken: string
}): ThreatIntelProviderAdapter {
  return {
    id: params.id,
    supportedTypes: params.supportedTypes,
    async lookup(indicatorType, value, signal) {
      const res = await fetch(`${params.supabaseUrl}/functions/v1/threat-intel`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          apikey: params.publishableKey,
          Authorization: `Bearer ${params.accessToken}`,
        },
        body: JSON.stringify({ provider: params.id, indicatorType, value }),
        signal,
      })
      if (res.status === 429) {
        return {
          indicatorType,
          indicatorValue: value,
          provider: params.id,
          lookupStatus: 'rate-limited',
          reputation: 'unknown',
          summary: `Rate limit reached for ${params.id}. Retry later.`,
          confidence: null,
          retrievedAt: new Date().toISOString(),
          expiresAt: null,
          sourceRef: null,
          error: 'rate-limited',
        }
      }
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`)
      }
      return (await res.json()) as ThreatIntelResult
    },
  }
}
