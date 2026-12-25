// Explainable Phishing Campaign Correlation Engine.
// Differentiates strong vs weak indicators and filters common public providers
// so shared infrastructure (e.g. gmail.com, outlook.com, cloudflare.net) does NOT falsely merge unrelated cases.

import type { CampaignLink, CorrelationMatch, ForensicReportV2 } from './schema'

// Common public mail, SaaS, URL-shortener, and CDN infrastructure domains (never strong campaign signals alone).
export const COMMON_INFRASTRUCTURE_DOMAINS = new Set([
  'gmail.com', 'googlemail.com', 'google.com', 'googleapis.com',
  'outlook.com', 'hotmail.com', 'live.com', 'office.com', 'office365.com', 'microsoft.com',
  'yahoo.com', 'ymail.com', 'icloud.com', 'me.com', 'proton.me', 'protonmail.com',
  'zoho.com', 'aol.com', 'gmx.com', 'fastmail.com',
  'amazonaws.com', 'cloudfront.net', 'azure.com', 'windows.net', 'cloudflare.net',
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'youtube.com', 'linkedin.com', 'facebook.com',
])

// Well-known public DNS / RFC 5737 doc IPs excluded from strong campaign linking.
const COMMON_IPS = new Set(['8.8.8.8', '8.8.4.4', '1.1.1.1', '1.0.0.1', '9.9.9.9'])

export interface CampaignDecision {
  caseA: string
  caseB: string
  status: 'confirmed' | 'rejected'
  analystId: string
  decidedAt: string
  note?: string
}

function domainOf(addr: string): string {
  const m = (addr || '').match(/@([^\s>,;)]+)/g)?.at(-1)
  return m ? m.slice(1).toLowerCase().replace(/\.$/, '') : ''
}

function tokenSet(text: string): Set<string> {
  return new Set((text || '').toLowerCase().match(/[a-z0-9]{4,}/g) || [])
}

function jaccard(a: Set<string>, b: Set<string>): number {
  if (!a.size || !b.size) return 0
  let inter = 0
  for (const t of a) if (b.has(t)) inter++
  return inter / (a.size + b.size - inter)
}

export function extractCorrelationKeys(r: ForensicReportV2): {
  hashes: Set<string>
  messageIds: Set<string>
  urls: Set<string>
  domains: Set<string>
  ips: Set<string>
  subjectTokens: Set<string>
} {
  const hashes = new Set<string>()
  for (const a of r.attachments) if (a.sha256) hashes.add(a.sha256.toLowerCase())

  const messageIds = new Set<string>()
  if (r.messageId) messageIds.add(r.messageId.toLowerCase())

  const urls = new Set<string>()
  const domains = new Set<string>()
  for (const u of r.urlsSanitized) {
    urls.add(u.sanitized)
    if (u.asciiHostname) domains.add(u.asciiHostname)
  }
  for (const addr of [r.from, r.reply]) {
    const d = domainOf(addr)
    if (d) domains.add(d)
  }

  const ips = new Set<string>()
  for (const h of r.hops) {
    if (h.ip && (h.ipClass === 'ipv4-public' || h.ipClass === 'ipv6-public')) ips.add(h.ip)
  }

  return { hashes, messageIds, urls, domains, ips, subjectTokens: tokenSet(r.subject) }
}

/** Correlate a target report against all eligible reports (demo only matches demo). */
export function correlateReport(
  target: ForensicReportV2,
  all: ForensicReportV2[],
  decisions: CampaignDecision[] = [],
): CampaignLink[] {
  const kt = extractCorrelationKeys(target)
  const targetTime = Date.parse(target.created)
  const links: CampaignLink[] = []

  for (const other of all) {
    if (other.uuid === target.uuid || other.demo !== target.demo) continue
    const ko = extractCorrelationKeys(other)
    const matches: CorrelationMatch[] = []

    for (const h of kt.hashes) {
      if (ko.hashes.has(h)) {
        matches.push({
          indicatorType: 'sha256',
          indicatorValue: h,
          strength: 'strong',
          reason: 'Identical attachment SHA-256 hash across both investigations.',
          isCommonProvider: false,
        })
      }
    }
    for (const m of kt.messageIds) {
      if (ko.messageIds.has(m)) {
        matches.push({
          indicatorType: 'message-id',
          indicatorValue: m,
          strength: 'strong',
          reason: 'Identical Message-ID header (possible duplicate or forwarded copy).',
          isCommonProvider: false,
        })
      }
    }
    for (const u of kt.urls) {
      if (ko.urls.has(u)) {
        const host = (() => { try { return new URL(u).hostname } catch { return '' } })()
        const common = COMMON_INFRASTRUCTURE_DOMAINS.has(host)
        matches.push({
          indicatorType: 'url',
          indicatorValue: u,
          strength: common ? 'weak' : 'strong',
          reason: common
            ? `Shared URL on common provider (${host}); weak signal alone.`
            : `Exact matching sanitized URL (${u}).`,
          isCommonProvider: common,
        })
      }
    }
    for (const d of kt.domains) {
      if (ko.domains.has(d)) {
        const common = COMMON_INFRASTRUCTURE_DOMAINS.has(d)
        matches.push({
          indicatorType: 'domain',
          indicatorValue: d,
          strength: common ? 'weak' : 'strong',
          reason: common
            ? `Shared public/common provider domain (${d}); insufficient to link a campaign alone.`
            : `Shared non-common domain (${d}).`,
          isCommonProvider: common,
        })
      }
    }
    for (const ip of kt.ips) {
      if (ko.ips.has(ip)) {
        const common = COMMON_IPS.has(ip)
        matches.push({
          indicatorType: 'ip',
          indicatorValue: ip,
          strength: common ? 'weak' : 'moderate',
          reason: common
            ? `Shared public infrastructure IP (${ip}).`
            : `Shared public relay IP (${ip}); shared hosting can also cause this.`,
          isCommonProvider: common,
        })
      }
    }

    const strongCount = matches.filter(m => m.strength === 'strong').length
    const moderateCount = matches.filter(m => m.strength === 'moderate').length
    const similarity = Math.round(jaccard(kt.subjectTokens, ko.subjectTokens) * 100) / 100
    const otherTime = Date.parse(other.created)
    const temporalDeltaSeconds = Number.isFinite(targetTime) && Number.isFinite(otherTime)
      ? Math.round(Math.abs(targetTime - otherTime) / 1000)
      : null

    // Prevent unrelated cases that share ONLY common public providers from merging!
    const hasMeaningfulLink = strongCount > 0 || moderateCount > 0
    if (!hasMeaningfulLink) continue

    const strength: CampaignLink['strength'] = strongCount > 0 ? 'strong' : 'moderate'
    const confidence: CampaignLink['confidence'] =
      strongCount >= 2 || (strongCount >= 1 && similarity >= 0.4)
        ? 'high'
        : strongCount === 1 || moderateCount >= 2
          ? 'medium'
          : 'low'

    const decision = decisions.find(
      d => (d.caseA === target.uuid && d.caseB === other.uuid) || (d.caseA === other.uuid && d.caseB === target.uuid),
    )

    const topReasons = matches
      .filter(m => !m.isCommonProvider)
      .slice(0, 3)
      .map(m => `${m.indicatorType}:${m.indicatorValue}`)
      .join(', ')

    links.push({
      caseId: other.uuid,
      strength,
      confidence,
      matches,
      temporalDeltaSeconds,
      textSimilarity: similarity,
      explanation: `Linked via ${topReasons}${similarity >= 0.35 ? ` (subject similarity ${Math.round(similarity * 100)}%)` : ''}.`,
      reviewStatus: decision?.status ?? 'pending',
    })
  }

  return links.sort((a, b) => {
    const score = (l: CampaignLink) => (l.strength === 'strong' ? 3 : l.strength === 'moderate' ? 2 : 1)
    return score(b) - score(a) || b.textSimilarity - a.textSimilarity
  })
}
