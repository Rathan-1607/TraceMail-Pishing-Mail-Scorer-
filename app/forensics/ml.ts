// Local-first ML inference engine (loads trained TF-IDF + Logistic Regression hybrid artifact).
// Verifies artifact SHA-256 integrity before scoring and falls back gracefully to rules on error.
// Note: Model rawScore is NOT claimed to be a calibrated real-world probability.

import type { ForensicReportV2, MlInferenceResult, ScoreBreakdown } from './schema'
import { sha256Text } from './custody'

export interface ModelArtifact {
  modelVersion: string
  datasetVersion: string
  featureSchemaVersion: string
  trainedAt: string
  algorithm: string
  syntheticBenchmarkOnly: boolean
  calibrated: boolean
  tokenizerVersion?: string
  stopWords?: string[]
  recommendedThreshold?: number
  structFeatures: string[]
  vocab: Record<string, number>
  idf: number[]
  weights: { text: number[]; struct: number[]; bias: number }
  sha256: string
}

function tokenize(text: string, artifact?: ModelArtifact): string[] {
  if (artifact?.tokenizerVersion === 'v2-stop-3to20') {
    const stop = new Set(artifact.stopWords || [])
    const cleaned = (text || '')
      .replace(/https?:\/\/\S+/gi, ' ')
      .replace(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi, ' ')
      .replace(/\b20\d{2}\b/g, ' ')
    const words = (cleaned.toLowerCase().match(/[a-z]{3,20}/g) || []).filter(w => !stop.has(w))
    const out = [...words]
    for (let i = 0; i < words.length - 1; i++) out.push(words[i] + '_' + words[i + 1])
    return out
  }
  const words = (text || '').toLowerCase().match(/[a-z]{2,}/g) || []
  const out = [...words]
  for (let i = 0; i < words.length - 1; i++) out.push(words[i] + '_' + words[i + 1])
  return out
}

const sigmoid = (z: number) => z >= 0 ? 1 / (1 + Math.exp(-z)) : Math.exp(z) / (1 + Math.exp(z))

export async function verifyModelIntegrity(artifact: ModelArtifact): Promise<boolean> {
  try {
    const { sha256, ...core } = artifact
    const computed = await sha256Text(JSON.stringify(core))
    return computed === sha256
  } catch {
    return false
  }
}

/** Extract normalized structured features from a ForensicReportV2 for hybrid ML inference. */
export function extractStructuredFeatures(report: ForensicReportV2, bodyText: string): Record<string, number> {
  const text = `${report.subject} ${bodyText}`
  const replyMismatch = report.findings.some(f => f.title.toLowerCase().includes('reply address mismatch')) ? 1 : 0
  const authFailCount = Object.values(report.auth.reportedRaw).filter(v => ['fail', 'softfail', 'permerror'].includes(v)).length
  const hasCredentialReq = report.findings.some(f => f.category === 'content-intent') ? 1 : 0
  const hasUrgency = report.findings.some(f => f.category === 'urgency') ? 1 : 0
  const hasObscuredUrl = report.urlsSanitized.some(u => u.isIpHost || u.isPunycode || u.isShortener) ? 1 : 0
  const hasActiveAttachment = report.attachments.some(a =>
    a.findings.some(f => f.code === 'executable-type' || f.code === 'macro-enabled' || f.code === 'mime-type-mismatch'),
  ) ? 1 : 0
  const fromDom = (report.from.match(/@([^\s>,;)]+)/g)?.at(-1) || '').slice(1).toLowerCase()
  const extCount = report.urlsSanitized.filter(u => fromDom && u.asciiHostname !== fromDom && !u.asciiHostname.endsWith('.' + fromDom)).length
  const externalLinkRatio = report.urlsSanitized.length ? Math.min(1, extCount / report.urlsSanitized.length) : (/https?:\/\//i.test(text) ? 0.5 : 0)

  return {
    replyMismatch,
    authFailCount,
    hasCredentialReq,
    hasUrgency,
    hasObscuredUrl,
    hasActiveAttachment,
    externalLinkRatio,
  }
}

export function runLocalInference(
  artifact: ModelArtifact,
  text: string,
  struct: Record<string, number>,
): MlInferenceResult {
  const t0 = typeof performance !== 'undefined' ? performance.now() : Date.now()
  const counts = new Map<number, number>()
  const invVocab = new Map<number, string>()
  for (const [k, v] of Object.entries(artifact.vocab)) invVocab.set(v, k)

  for (const tok of tokenize(text, artifact)) {
    if (!Object.hasOwn(artifact.vocab, tok)) continue
    const idx = artifact.vocab[tok]
    counts.set(idx, (counts.get(idx) || 0) + 1)
  }

  const sparse: [number, number][] = []
  let normSq = 0
  for (const [idx, c] of counts) {
    const val = (1 + Math.log(c)) * artifact.idf[idx]
    sparse.push([idx, val])
    normSq += val * val
  }
  const norm = Math.sqrt(normSq) || 1
  let z = artifact.weights.bias
  const contributions: { feature: string; contribution: number }[] = []

  for (const [idx, rawV] of sparse) {
    const v = rawV / norm
    const c = artifact.weights.text[idx] * v
    z += c
    if (Math.abs(c) > 0.02) {
      contributions.push({ feature: `tok:${invVocab.get(idx) || idx}`, contribution: Math.round(c * 1000) / 1000 })
    }
  }
  for (let k = 0; k < artifact.structFeatures.length; k++) {
    const key = artifact.structFeatures[k]
    const v = Number(struct[key] || 0)
    const c = artifact.weights.struct[k] * v
    z += c
    if (Math.abs(c) > 0.02) {
      contributions.push({ feature: `sig:${key}`, contribution: Math.round(c * 1000) / 1000 })
    }
  }

  const rawScore = sigmoid(z)
  const elapsed = (typeof performance !== 'undefined' ? performance.now() : Date.now()) - t0
  const posThr = artifact.recommendedThreshold ?? 0.65
  const negThr = Math.min(0.35, posThr * 0.6)
  const predictedLabel: MlInferenceResult['predictedLabel'] =
    rawScore >= posThr ? 'phishing' : rawScore <= negThr ? 'legitimate' : 'uncertain'
  const confidence: MlInferenceResult['confidence'] =
    rawScore >= Math.max(0.8, posThr + 0.2) || rawScore <= 0.15 ? 'high' : rawScore >= posThr || rawScore <= negThr ? 'medium' : 'low'

  return {
    modelVersion: artifact.modelVersion,
    datasetVersion: artifact.datasetVersion,
    featureSchemaVersion: artifact.featureSchemaVersion,
    modelSha256: artifact.sha256,
    fallbackUsed: false,
    fallbackReason: null,
    predictedLabel,
    // Explicitly null unless model calibration is validated against real-world data.
    phishingProbability: artifact.calibrated ? Math.round(rawScore * 1000) / 1000 : null,
    rawScore: Math.round(rawScore * 1000) / 1000,
    confidence,
    topFeatures: contributions.sort((a, b) => Math.abs(b.contribution) - Math.abs(a.contribution)).slice(0, 6),
    latencyMs: Math.round(elapsed * 1000) / 1000,
  }
}

export function createFallbackMlResult(reason: string): MlInferenceResult {
  return {
    modelVersion: 'fallback-rule-only',
    datasetVersion: 'none',
    featureSchemaVersion: 'none',
    modelSha256: '',
    fallbackUsed: true,
    fallbackReason: reason,
    predictedLabel: 'uncertain',
    phishingProbability: null,
    rawScore: 0.5,
    confidence: 'indeterminate',
    topFeatures: [],
    latencyMs: 0,
  }
}

/**
 * Hybrid Evidence Fusion (avoids double-counting correlated rule + ML + intel signals).
 * - Rule score remains the primary explainable signal.
 * - ML contributes at most +12 points beyond the legacy rule baseline when confident.
 * - Confirmed malicious threat-intel hits add up to +25 points (unknown intel adds 0).
 */
export function fuseEvidenceScores(report: ForensicReportV2, ml: MlInferenceResult | null): ScoreBreakdown {
  // Remove legacy inline NB contribution when replacing with the v2 hybrid model
  const legacySparkWeight = report.findings.filter(f => f.ruleVersion === 'legacy-nb-1.0').reduce((s, f) => s + f.weight, 0)
  const baseHeuristic = Math.max(0, Math.min(100, report.score.heuristicScore - (ml && !ml.fallbackUsed ? legacySparkWeight : 0)))

  let mlContribution = 0
  if (ml && !ml.fallbackUsed && ml.predictedLabel === 'phishing') {
    // Bounded incremental contribution to prevent double-counting structured signals already scored by rules
    mlContribution = Math.round(Math.min(12, Math.max(0, (ml.rawScore - 0.5) * 24)))
  }

  const maliciousHits = report.intel.filter(i => i.lookupStatus === 'ok' && i.reputation === 'malicious').length
  const suspiciousHits = report.intel.filter(i => i.lookupStatus === 'ok' && i.reputation === 'suspicious').length
  const intelContribution = Math.min(25, maliciousHits * 18 + suspiciousHits * 8)

  const combinedRisk = Math.min(100, Math.round(baseHeuristic + mlContribution + intelContribution))
  const verdict: ScoreBreakdown['verdict'] =
    combinedRisk >= 65
      ? 'Likely phishing'
      : combinedRisk >= 25
        ? 'Suspicious'
        : report.score.evidenceCompleteness < 0.8 || report.warnings.length > 0
          ? 'Inconclusive'
          : 'Few signals'

  return {
    heuristicScore: baseHeuristic,
    mlContribution,
    intelContribution,
    combinedRisk,
    evidenceCompleteness: report.score.evidenceCompleteness,
    verdict,
    note: 'Hybrid score combines rule-based evidence, bounded ML signal (non-calibrated), and verified threat-intel hits. Not a statistical probability.',
  }
}

let cachedArtifact: Promise<ModelArtifact | null> | null = null

export async function loadBrowserModelArtifact(): Promise<ModelArtifact | null> {
  if (typeof fetch !== 'function') return null
  if (!cachedArtifact) {
    cachedArtifact = (async () => {
      try {
        const res = await fetch('/ml-model.json', { signal: AbortSignal.timeout(5000) })
        if (!res.ok) return null
        const art = (await res.json()) as ModelArtifact
        const ok = await verifyModelIntegrity(art)
        if (!ok) return null
        return art
      } catch {
        return null
      }
    })()
  }
  const pending = cachedArtifact
  if (!(await pending) && cachedArtifact === pending) cachedArtifact = null
  return pending
}
