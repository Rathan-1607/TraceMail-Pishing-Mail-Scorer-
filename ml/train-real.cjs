#!/usr/bin/env node
/**
 * TraceMail Real-World Phishing Classifier Training & Evaluation Pipeline
 *
 * Authorized public corpora (downloaded strictly OUTSIDE Git and OneDrive):
 *   1. Jose Nazario Phishing Corpus (CC-BY-4.0, https://monkey.org/~jose/phishing/)
 *      - Confirmed hand-classified phishing, raw mbox with full headers/bodies/links/attachment metadata
 *      - Temporal split: older years (2005, 2021-2023) -> train, 2024 -> val, 2025 -> out-of-time test
 *   2. Apache SpamAssassin Public Corpus (public benchmark, https://spamassassin.apache.org/old/publiccorpus/)
 *      - easy_ham, easy_ham_2, hard_ham -> legitimate (label=0)
 *      - spam, spam_2 -> ordinary non-phishing spam (label=0, reported SEPARATELY!)
 *      - Note: Never fed into any live mail system (per corpus README warning).
 *
 * Safety: Never opens links, never executes attachments, never sends email content externally.
 * Storage: %LOCALAPPDATA%\tracemail-ml-data (outside Git & synced OneDrive workspace).
 * Output: Writes CANDIDATE artifact to ml/candidate/model.json — NEVER overwrites ml/model.json automatically.
 */
'use strict'

const fs = require('node:fs')
const path = require('node:path')
const os = require('node:os')
const crypto = require('node:crypto')
const { execFileSync } = require('node:child_process')

const ROOT = path.resolve(__dirname, '..')
const { analyze } = require(path.join(ROOT, 'SIH26106', 'engine.js'))

const DATA_DIR = path.join(process.env.LOCALAPPDATA || os.tmpdir(), 'tracemail-ml-data')
const NAZARIO_DIR = path.join(DATA_DIR, 'nazario')
const SA_DIR = path.join(DATA_DIR, 'spamassassin')
const CAND_DIR = path.join(__dirname, 'candidate')
const BASELINE_MODEL_PATH = path.join(__dirname, 'baseline', 'model.json')

const MODEL_VERSION = 'tm-logreg-tfidf-2.0.0-real'
const DATASET_VERSION = 'nazario-ccby4-2021-2025+spamassassin-2003'
const FEATURE_SCHEMA_VERSION = 'fs-1.0.0'

const STRUCT_KEYS = [
  'replyMismatch',
  'authFailCount',
  'hasCredentialReq',
  'hasUrgency',
  'hasObscuredUrl',
  'hasActiveAttachment',
  'externalLinkRatio',
]

// Confirmed phishing archives (CC-BY-4.0)
const NAZARIO_FILES = [
  { name: 'phishing1.mbox', era: '2005' },
  { name: 'phishing-2021', era: '2021' },
  { name: 'phishing-2022', era: '2022' },
  { name: 'phishing-2023', era: '2023' },
  { name: 'phishing-2024', era: '2024' },
  { name: 'phishing-2025', era: '2025' },
]

// Apache SpamAssassin archives
const SA_FILES = [
  { file: '20030228_easy_ham.tar.bz2', dir: 'easy_ham', kind: 'easy_ham' },
  { file: '20030228_easy_ham_2.tar.bz2', dir: 'easy_ham_2', kind: 'easy_ham' },
  { file: '20030228_hard_ham.tar.bz2', dir: 'hard_ham', kind: 'hard_ham' },
  { file: '20030228_spam.tar.bz2', dir: 'spam', kind: 'spam' },
  { file: '20030228_spam_2.tar.bz2', dir: 'spam_2', kind: 'spam' },
]

// Shortcut tokens/patterns unique to specific collection pipelines — stripped from text!
const SHORTCUT_PATTERNS = [
  /\bspamassassin\.taint\.org\b/gi,
  /\bx-spam-[a-z-]+:\s*[^\n]*/gi,
  /\bmonkey\.org\b/gi,
  /\bjose\s*nazario\b|\bjose\b|\bnazario\b/gi,
  /\b(?:ilug|razor-users|rpm-list|exmh-users|exmh-workers|exmh|secprog|fork|zzzzteana|zzzz|spamassassin-talk|satalk|sadev|spambayes|listmaster|mailman|majordomo)\b/gi,
  /\b(?:use\s+perl|freshmeat|slashdot|sourceforge)\b/gi,
  /\b(?:url_date|change_preferences|remove_subject|subject_line)\b/gi,
  /\bmailing\s+list\b[^\n]{0,80}/gi,
  /\[(?:ilug|razor|rpm|exmh|spambayes|zzzz|fork|sa-talk)\]/gi,
  /\b(?:unsubscribe|list-unsubscribe|mailing-list)\b[^\n]{0,60}/gi,
]

// Deterministic PRNG
function rng(seed) {
  let a = seed >>> 0
  return () => {
    a |= 0; a = (a + 0x6d2b79f5) | 0
    let t = Math.imul(a ^ (a >>> 15), 1 | a)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

async function downloadFile(url, dest) {
  if (fs.existsSync(dest) && fs.statSync(dest).size > 1000) return false
  console.log(`  Downloading ${path.basename(dest)}...`)
  let lastErr
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const res = await fetch(url, {
        headers: { 'User-Agent': 'TraceMail-SIH26106-Academic/2.0' },
        signal: AbortSignal.timeout(120_000),
      })
      if (!res.ok) throw new Error(`HTTP ${res.status} downloading ${url}`)
      const buf = Buffer.from(await res.arrayBuffer())
      fs.writeFileSync(dest, buf)
      return true
    } catch (e) {
      lastErr = e
      if (attempt < 2) {
        console.log(`    Retry ${attempt + 1} for ${path.basename(dest)} (${e.message})...`)
        await new Promise(r => setTimeout(r, 1500 * Math.pow(2, attempt)))
      }
    }
  }
  throw lastErr
}

/** Split a standard mbox file into individual raw message strings (bounded per message). */
function splitMbox(raw, maxPerMsg = 150_000) {
  const msgs = []
  const lines = raw.split(/\r?\n/)
  let cur = []
  let len = 0
  for (const line of lines) {
    if (line.startsWith('From ') && cur.length > 0 && /\d{4}$/.test(line.trim())) {
      msgs.push(cur.join('\n'))
      cur = []
      len = 0
      continue
    }
    if (cur.length === 0 && line.startsWith('From ')) continue
    if (len < maxPerMsg) {
      cur.push(line)
      len += line.length + 1
    }
  }
  if (cur.length > 0) msgs.push(cur.join('\n'))
  return msgs
}

/** Strip collection/filter shortcut headers before passing raw email to TraceMail parser. */
function stripShortcutHeaders(raw) {
  const norm = raw.replace(/\r\n?/g, '\n')
  const sep = norm.indexOf('\n\n')
  if (sep < 0) return raw
  const head = norm.slice(0, sep)
  const body = norm.slice(sep + 2)
  const unfolded = head.replace(/\n[ \t]+/g, ' ').split('\n')
  const kept = unfolded.filter(line => !/^(x-spam|x-razor|x-pyzor|x-dcc|x-virus|x-bogofilter|x-mailman|x-beenthere|x-loop|list-|precedence:|delivered-to:|x-original-to:|envelope-to:|x-envelope-|x-fetchmail|x-uid|x-status|status:|x-mozilla)/i.test(line))
  return kept.join('\n') + '\n\n' + body
}

function cleanTextForMl(subject, body) {
  let text = `${subject || ''} ${body || ''}`.slice(0, 12_000)
  for (const re of SHORTCUT_PATTERNS) text = text.replace(re, ' ')
  // Remove URLs & raw emails so tokens focus on language semantics, not dataset domains
  text = text
    .replace(/https?:\/\/\S+/gi, ' urltok ')
    .replace(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi, ' emailtok ')
    .replace(/\b20\d{2}\b/g, ' ') // strip years (2002 vs 2025 shortcut!)
    .replace(/\b(?:199\d|jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)\b/gi, ' ')
    .replace(/\s+/g, ' ')
    .trim()
  return text
}

/** Build a campaign/template group key for leakage-free splitting. */
function campaignGroupKey(source, subject, urls, body) {
  const subjStem = (subject || '').toLowerCase()
    .replace(/^(re|fwd|fw):\s*/g, '')
    .replace(/[^a-z]+/g, ' ')
    .trim()
    .split(/\s+/)
    .slice(0, 6)
    .join('_')
  const bodyStem = body.toLowerCase().replace(/[^a-z]+/g, ' ').trim().slice(0, 80)
  const firstHost = (() => {
    try { return urls[0] ? new URL(urls[0]).hostname.toLowerCase().replace(/^www\./, '') : '' } catch { return '' }
  })()
  const raw = subjStem.length >= 10 ? `${source}:s:${subjStem}` : firstHost ? `${source}:h:${firstHost}` : `${source}:b:${bodyStem}`
  return crypto.createHash('sha1').update(raw).digest('hex').slice(0, 12)
}

function extractRecord(rawEmail, meta) {
  const cleaned = stripShortcutHeaders(rawEmail)
  let parsed
  try {
    parsed = analyze(cleaned, null, false)
  } catch {
    return null
  }
  const hasHeaders = Boolean(parsed.headers && parsed.headers.length > 0)
  const hasBody = Boolean(parsed.body && parsed.body.trim().length > 15)
  if (!hasBody) return null

  const mlText = cleanTextForMl(parsed.subject, parsed.body)
  if (mlText.length < 25) return null

  // Exact + near-duplicate signature (lowercased normalized first 300 chars)
  const dedupKey = crypto.createHash('sha256')
    .update(mlText.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim().slice(0, 300))
    .digest('hex')
    .slice(0, 20)

  const fromDom = (parsed.from.match(/@([^\s>,;)]+)/g)?.at(-1) || '').slice(1).toLowerCase()
  const hosts = parsed.urls.map(u => { try { return new URL(u).hostname.toLowerCase() } catch { return '' } }).filter(Boolean)
  const extCount = hosts.filter(h => fromDom && h !== fromDom && !h.endsWith('.' + fromDom)).length
  const authFailCount = Object.values(parsed.auth).filter(v => ['fail', 'softfail', 'permerror'].includes(v)).length
  const hasActiveAttachment = parsed.files.some(f => /\.(exe|vbs|js|scr|hta|cmd|bat|docm|xlsm|lnk|ps1)$/i.test(f)) ? 1 : 0
  const hasObscuredUrl = parsed.findings.some(f => f.title === 'Obscured destination') ? 1 : 0
  const hasCredentialReq = parsed.findings.some(f => f.kind === 'key') ? 1 : 0
  const hasUrgency = parsed.findings.some(f => f.kind === 'clock') ? 1 : 0
  const replyMismatch = parsed.findings.some(f => f.title === 'Reply address mismatch') ? 1 : 0
  const externalLinkRatio = hosts.length ? Math.min(1, extCount / hosts.length) : 0

  // Rules-only score (excluding legacy inline Naïve Bayes 'spark' finding!)
  const rulesOnlyScore = Math.min(100, parsed.findings.filter(f => f.kind !== 'spark').reduce((s, f) => s + f.weight, 0))

  return {
    source: meta.source,
    era: meta.era,
    kind: meta.kind, // 'phishing' | 'easy_ham' | 'hard_ham' | 'spam'
    label: meta.kind === 'phishing' ? 1 : 0,
    hasHeaders,
    hasLinks: parsed.urls.length > 0,
    hasAttachments: parsed.files.length > 0,
    dedupKey,
    group: campaignGroupKey(meta.source, parsed.subject, parsed.urls, mlText),
    text: mlText,
    rulesOnlyScore,
    features: {
      replyMismatch,
      authFailCount,
      hasCredentialReq,
      hasUrgency,
      hasObscuredUrl,
      hasActiveAttachment,
      externalLinkRatio,
    },
  }
}

const STOP = new Set(['the','and','for','that','this','with','you','are','from','your','have','will','not','but','can','all','was','has','been','our','more','one','out','get','about','they','there','would','which','when','what','who','their','them','just','also','into','than','then','only','over','some','other','very','could','should','may','now','like','time','new','use','emailtok','urltok','jose','nazario','exmh','cvs','rpm','apt','url','date','zzzz','perl','debian','redhat','mailman','listmaster','taint','monkey','org','com','net','http','https','www','nbsp','amp','quot','font','face','size','color','width','height','style','border','align','cellpadding','cellspacing','bgcolor','div','span','table','body','html','head','meta','center','href','src','img','alt','dear','hello','regards','thanks','thank'])
function tokenize(text) {
  const words = (text || '').toLowerCase().match(/[a-z]{3,20}/g) || []
  const filtered = words.filter(w => !STOP.has(w))
  const out = [...filtered]
  for (let i = 0; i < filtered.length - 1; i++) {
    out.push(filtered[i] + '_' + filtered[i + 1])
  }
  return out
}

function buildVocabAndIdf(trainRows, minDf = 8, maxVocab = 1200) {
  const df = new Map()
  for (const r of trainRows) {
    const seen = new Set(tokenize(r.text))
    for (const t of seen) df.set(t, (df.get(t) || 0) + 1)
  }
  const kept = [...df.entries()]
    .filter(([, c]) => c >= minDf && c < trainRows.length * 0.85)
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, maxVocab)
  const vocab = Object.create(null)
  const idf = []
  const N = trainRows.length
  kept.forEach(([tok, c], i) => {
    vocab[tok] = i
    idf.push(Math.log((N + 1) / (c + 1)) + 1)
  })
  return { vocab, idf }
}

function vectorize(row, vocab, idf) {
  const counts = new Map()
  for (const t of tokenize(row.text)) {
    if (!Object.hasOwn(vocab, t)) continue
    const idx = vocab[t]
    counts.set(idx, (counts.get(idx) || 0) + 1)
  }
  const sparse = []
  let normSq = 0
  for (const [idx, c] of counts) {
    const v = (1 + Math.log(c)) * idf[idx]
    sparse.push([idx, v])
    normSq += v * v
  }
  const norm = Math.sqrt(normSq) || 1
  for (const e of sparse) e[1] /= norm
  const struct = STRUCT_KEYS.map(k => Number(row.features[k] || 0))
  return { sparse, struct }
}

const sigmoid = z => z >= 0 ? 1 / (1 + Math.exp(-z)) : Math.exp(z) / (1 + Math.exp(z))

function scoreArtifact(artifact, row) {
  const counts = new Map()
  for (const t of tokenize(row.text)) {
    if (!Object.hasOwn(artifact.vocab, t)) continue
    const idx = artifact.vocab[t]
    counts.set(idx, (counts.get(idx) || 0) + 1)
  }
  let normSq = 0
  const entries = []
  for (const [idx, c] of counts) {
    const v = (1 + Math.log(c)) * artifact.idf[idx]
    entries.push([idx, v])
    normSq += v * v
  }
  const norm = Math.sqrt(normSq) || 1
  let z = artifact.weights.bias
  for (const [idx, v] of entries) z += artifact.weights.text[idx] * (v / norm)
  for (let k = 0; k < artifact.structFeatures.length; k++) {
    z += artifact.weights.struct[k] * Number(row.features[artifact.structFeatures[k]] || 0)
  }
  return sigmoid(z)
}

function trainLogReg(trainRows, vocab, idf) {
  const dimT = idf.length
  const wText = new Float64Array(dimT)
  const wStruct = new Float64Array(STRUCT_KEYS.length)
  let bias = 0
  const rand = rng(20261225)
  const cached = trainRows.map(r => ({ y: r.label, ...vectorize(r, vocab, idf) }))

  // Class weighting so phishing & non-phishing contribute balanced gradient updates
  const posCount = cached.filter(x => x.y === 1).length
  const negCount = cached.length - posCount
  const posW = negCount > 0 && posCount > 0 ? Math.min(3, negCount / posCount) : 1

  const lr0 = 0.25, l2 = 0.004, epochs = 30
  for (let ep = 0; ep < epochs; ep++) {
    for (let i = cached.length - 1; i > 0; i--) {
      const j = Math.floor(rand() * (i + 1))
      ;[cached[i], cached[j]] = [cached[j], cached[i]]
    }
    const step = lr0 / (1 + ep * 0.08)
    for (const ex of cached) {
      let z = bias
      for (const [i, v] of ex.sparse) z += wText[i] * v
      for (let k = 0; k < wStruct.length; k++) z += wStruct[k] * ex.struct[k]
      const cw = ex.y === 1 ? posW : 1
      const err = (sigmoid(z) - ex.y) * cw
      for (const [i, v] of ex.sparse) wText[i] -= step * (err * v + l2 * wText[i])
      for (let k = 0; k < wStruct.length; k++) wStruct[k] -= step * (err * ex.struct[k] + l2 * wStruct[k])
      bias -= step * err
    }
  }
  return {
    wText: Array.from(wText, x => Math.round(x * 1e4) / 1e4),
    wStruct: Array.from(wStruct, x => Math.round(x * 1e4) / 1e4),
    bias: Math.round(bias * 1e4) / 1e4,
  }
}

const r4 = x => Math.round(x * 1e4) / 1e4

function computeMetrics(rows, scores, threshold) {
  let tp = 0, fp = 0, tn = 0, fn = 0
  const byKind = { phishing: { n: 0, flagged: 0 }, easy_ham: { n: 0, flagged: 0 }, hard_ham: { n: 0, flagged: 0 }, spam: { n: 0, flagged: 0 } }
  const pairs = []
  for (let i = 0; i < rows.length; i++) {
    const r = rows[i], s = scores[i], pred = s >= threshold ? 1 : 0
    if (r.label === 1 && pred === 1) tp++
    else if (r.label === 0 && pred === 1) fp++
    else if (r.label === 0 && pred === 0) tn++
    else fn++
    if (byKind[r.kind]) {
      byKind[r.kind].n++
      if (pred === 1) byKind[r.kind].flagged++
    }
    pairs.push({ y: r.label, s })
  }
  const precision = tp + fp ? tp / (tp + fp) : 0
  const recall = tp + fn ? tp / (tp + fn) : 0
  const f1 = precision + recall ? (2 * precision * recall) / (precision + recall) : 0
  const fpr = fp + tn ? fp / (fp + tn) : 0
  const fnr = fn + tp ? fn / (fn + tp) : 0
  const accuracy = rows.length ? (tp + tn) / rows.length : 0

  pairs.sort((a, b) => b.s - a.s)
  const totalPos = tp + fn
  let cumTp = 0, cumFp = 0, ap = 0, prevR = 0
  for (const p of pairs) {
    if (p.y === 1) cumTp++; else cumFp++
    const pr = cumTp / (cumTp + cumFp)
    const rc = totalPos ? cumTp / totalPos : 0
    ap += pr * (rc - prevR)
    prevR = rc
  }

  return {
    samples: rows.length,
    threshold: r4(threshold),
    confusionMatrix: { tp, fp, tn, fn },
    accuracy: r4(accuracy),
    precision: r4(precision),
    recall: r4(recall),
    f1: r4(f1),
    fpr: r4(fpr),
    fnr: r4(fnr),
    prAuc: r4(ap),
    byKind: Object.fromEntries(Object.entries(byKind).map(([k, v]) => [k, { ...v, rate: v.n ? r4(v.flagged / v.n) : null }])),
  }
}

function fuseFinalScore(rulesOnlyScore, mlRawScore) {
  const mlContribution = mlRawScore >= 0.65 ? Math.round(Math.min(12, Math.max(0, (mlRawScore - 0.5) * 24))) : 0
  return Math.min(100, rulesOnlyScore + mlContribution)
}

async function main() {
  fs.mkdirSync(NAZARIO_DIR, { recursive: true })
  fs.mkdirSync(SA_DIR, { recursive: true })
  fs.mkdirSync(CAND_DIR, { recursive: true })

  console.log(`Raw dataset storage (outside Git & OneDrive): ${DATA_DIR}`)
  console.log('\n1. Acquiring authorized public corpora...')
  for (const f of NAZARIO_FILES) {
    await downloadFile(`https://monkey.org/~jose/phishing/${f.name}`, path.join(NAZARIO_DIR, f.name))
  }
  for (const f of SA_FILES) {
    const dest = path.join(SA_DIR, f.file)
    await downloadFile(`https://spamassassin.apache.org/old/publiccorpus/${f.file}`, dest)
    const dirPath = path.join(SA_DIR, f.dir)
    if (!fs.existsSync(dirPath)) {
      console.log(`  Extracting ${f.file}...`)
      execFileSync('tar', ['-xjf', dest, '-C', SA_DIR], { stdio: 'inherit' })
    }
  }

  console.log('\n2. Parsing real emails through TraceMail engine (no links opened, no attachments executed)...')
  const rawRecords = []
  const sourceStats = {}

  for (const f of NAZARIO_FILES) {
    const raw = fs.readFileSync(path.join(NAZARIO_DIR, f.name), 'latin1')
    const msgs = splitMbox(raw)
    let kept = 0, withHeaders = 0, withLinks = 0, withAtt = 0
    for (const m of msgs) {
      const rec = extractRecord(m, { source: `nazario-${f.era}`, era: f.era, kind: 'phishing' })
      if (!rec) continue
      rawRecords.push(rec); kept++
      if (rec.hasHeaders) withHeaders++
      if (rec.hasLinks) withLinks++
      if (rec.hasAttachments) withAtt++
    }
    sourceStats[`nazario-${f.era}`] = { rawMessages: msgs.length, parsed: kept, withHeaders, withLinks, withAttachments: withAtt }
  }

  for (const f of SA_FILES) {
    const dirPath = path.join(SA_DIR, f.dir)
    const files = fs.readdirSync(dirPath).filter(n => !n.startsWith('cmds'))
    let kept = 0, withHeaders = 0, withLinks = 0, withAtt = 0
    for (const file of files) {
      const full = path.join(dirPath, file)
      if (!fs.statSync(full).isFile()) continue
      const rec = extractRecord(fs.readFileSync(full, 'latin1'), { source: `sa-${f.dir}`, era: '2002-2003', kind: f.kind })
      if (!rec) continue
      rawRecords.push(rec); kept++
      if (rec.hasHeaders) withHeaders++
      if (rec.hasLinks) withLinks++
      if (rec.hasAttachments) withAtt++
    }
    sourceStats[`sa-${f.dir}`] = { rawMessages: files.length, parsed: kept, withHeaders, withLinks, withAttachments: withAtt }
  }

  // Deduplicate globally
  const seenDedup = new Set()
  const unique = []
  for (const r of rawRecords) {
    if (seenDedup.has(r.dedupKey)) continue
    seenDedup.add(r.dedupKey)
    unique.push(r)
  }
  console.log(`Parsed: ${rawRecords.length} | Unique after deduplication: ${unique.length}`)

  // Group-aware + TEMPORAL split:
  //   - Phishing 2025 is HELD OUT strictly for out-of-time TEST evaluation!
  //   - Phishing 2024 is assigned strictly to VALIDATION!
  //   - Phishing 2005 + 2021-2023 split 80% train / 20% in-time test by campaign group!
  //   - SpamAssassin easy_ham, hard_ham, spam split 60% train / 20% val / 20% test by campaign group!
  const rand = rng(9911)
  const groupAssign = new Map()
  const saGroups = [...new Set(unique.filter(r => r.label === 0).map(r => r.group))]
  for (let i = saGroups.length - 1; i > 0; i--) {
    const j = Math.floor(rand() * (i + 1))
    ;[saGroups[i], saGroups[j]] = [saGroups[j], saGroups[i]]
  }
  saGroups.forEach((g, i) => {
    const frac = i / saGroups.length
    groupAssign.set(g, frac < 0.6 ? 'train' : frac < 0.8 ? 'val' : 'test')
  })

  const phOldGroups = [...new Set(unique.filter(r => r.label === 1 && !['2024', '2025'].includes(r.era)).map(r => r.group))]
  for (let i = phOldGroups.length - 1; i > 0; i--) {
    const j = Math.floor(rand() * (i + 1))
    ;[phOldGroups[i], phOldGroups[j]] = [phOldGroups[j], phOldGroups[i]]
  }
  phOldGroups.forEach((g, i) => {
    groupAssign.set(g, i / phOldGroups.length < 0.82 ? 'train' : 'test_intime')
  })

  const train = [], val = [], test = [], testOot = []
  for (const r of unique) {
    if (r.label === 1 && r.era === '2025') { testOot.push(r); continue }
    if (r.label === 1 && r.era === '2024') { val.push(r); continue }
    const bucket = groupAssign.get(r.group) || 'train'
    if (bucket === 'train') train.push(r)
    else if (bucket === 'val') val.push(r)
    else test.push(r)
  }

  // Build final combined test set (held-out SA ham/hard_ham/spam + held-out phishing 2025 out-of-time!)
  const testCombined = [...test.filter(r => r.label === 0), ...testOot]

  // Verify ZERO campaign-group leakage between train and testCombined
  const trGroups = new Set(train.map(r => r.group))
  for (const r of testCombined) {
    if (trGroups.has(r.group)) throw new Error(`Campaign group leakage detected: ${r.group}`)
  }

  const countByKind = arr => arr.reduce((a, r) => (a[r.kind] = (a[r.kind] || 0) + 1, a), {})
  console.log('Splits (zero campaign leakage):')
  console.log('  TRAIN        :', train.length, countByKind(train))
  console.log('  VAL (2024)   :', val.length, countByKind(val))
  console.log('  TEST (in-tm) :', test.length, countByKind(test))
  console.log('  TEST (2025)  :', testCombined.length, countByKind(testCombined))

  // Fit vocab & IDF strictly on TRAIN ONLY
  console.log('\n3. Training candidate TF-IDF + Logistic Regression hybrid on TRAIN ONLY...')
  const { vocab, idf } = buildVocabAndIdf(train, 10, 1200)
  const trained = trainLogReg(train, vocab, idf)

  const corePayload = {
    modelVersion: MODEL_VERSION,
    datasetVersion: DATASET_VERSION,
    featureSchemaVersion: FEATURE_SCHEMA_VERSION,
    trainedAt: new Date().toISOString(),
    algorithm: 'logistic-regression-l2-tfidf-hybrid',
    syntheticBenchmarkOnly: false,
    calibrated: false, // Intentionally disabled pending independent calibration validation
    tokenizerVersion: 'v2-stop-3to20',
    stopWords: [...STOP],
    structFeatures: STRUCT_KEYS,
    vocab,
    idf: idf.map(x => Math.round(x * 1e4) / 1e4),
    weights: { text: trained.wText, struct: trained.wStruct, bias: trained.bias },
  }
  let candidate = { ...corePayload, sha256: '' }

  // Tune standalone threshold on VALIDATION ONLY (maximizing F1 subject to FPR <= 0.05)
  const valScores = val.map(r => scoreArtifact(candidate, r))
  let bestThr = 0.5, bestF1 = -1
  for (let t = 0.3; t <= 0.9; t += 0.025) {
    const m = computeMetrics(val, valScores, t)
    if (m.fpr <= 0.05 && m.f1 > bestF1) { bestF1 = m.f1; bestThr = r4(t) }
  }
  if (bestF1 < 0) bestThr = 0.65
  const finalCore = { ...corePayload, recommendedThreshold: bestThr }
  const sha256 = crypto.createHash('sha256').update(JSON.stringify(finalCore)).digest('hex')
  candidate = { ...finalCore, sha256 }

  // Top learned weights for shortcut audit!
  const invVocab = Object.entries(vocab).sort((a, b) => a[1] - b[1]).map(([k]) => k)
  const textWeightPairs = trained.wText.map((w, i) => ({ token: invVocab[i], weight: w }))
  const topPhishTokens = [...textWeightPairs].sort((a, b) => b.weight - a.weight).slice(0, 15)
  const topLegitTokens = [...textWeightPairs].sort((a, b) => a.weight - b.weight).slice(0, 15)
  const structWeights = Object.fromEntries(STRUCT_KEYS.map((k, i) => [k, trained.wStruct[i]]))

  // Load current baseline model
  const baseline = JSON.parse(fs.readFileSync(BASELINE_MODEL_PATH, 'utf8'))

  // Evaluate ALL 4 systems on held-out TEST (2025 out-of-time phishing + held-out SA) AND in-time TEST
  const t0 = performance.now()
  const candTestScores = testCombined.map(r => scoreArtifact(candidate, r))
  const candLatencyMs = r4((performance.now() - t0) / Math.max(1, testCombined.length))
  const baseTestScores = testCombined.map(r => scoreArtifact(baseline, r))
  const ruleTestScores = testCombined.map(r => r.rulesOnlyScore / 100)

  const candInTimeScores = test.map(r => scoreArtifact(candidate, r))
  const baseInTimeScores = test.map(r => scoreArtifact(baseline, r))

  const candCombinedScores = testCombined.map((r, i) => fuseFinalScore(r.rulesOnlyScore, candTestScores[i]) / 100)
  const baseCombinedScores = testCombined.map((r, i) => fuseFinalScore(r.rulesOnlyScore, baseTestScores[i]) / 100)

  const candMetricsOot = computeMetrics(testCombined, candTestScores, bestThr)
  const baseMetricsOot = computeMetrics(testCombined, baseTestScores, 0.65)
  const rulesMetricsOot = computeMetrics(testCombined, ruleTestScores, 0.25) // TraceMail Review >= 25
  const rulesHighOot = computeMetrics(testCombined, ruleTestScores, 0.65) // TraceMail High Risk >= 65

  const candCombined25 = computeMetrics(testCombined, candCombinedScores, 0.25)
  const candCombined65 = computeMetrics(testCombined, candCombinedScores, 0.65)
  const baseCombined25 = computeMetrics(testCombined, baseCombinedScores, 0.25)
  const baseCombined65 = computeMetrics(testCombined, baseCombinedScores, 0.65)

  const candMetricsInTime = computeMetrics(test, candInTimeScores, bestThr)
  const baseMetricsInTime = computeMetrics(test, baseInTimeScores, 0.65)

  // Save candidate separately (NEVER overwrites ml/model.json!)
  fs.writeFileSync(path.join(CAND_DIR, 'model.json'), JSON.stringify(candidate))
  const candSize = fs.statSync(path.join(CAND_DIR, 'model.json')).size
  const baseSize = fs.statSync(BASELINE_MODEL_PATH).size

  const report = {
    generatedAt: new Date().toISOString(),
    dataDirOutsideSync: DATA_DIR,
    sourceStats,
    totalParsed: rawRecords.length,
    totalUnique: unique.length,
    classCounts: countByKind(unique),
    splits: {
      train: { total: train.length, byKind: countByKind(train) },
      val: { total: val.length, byKind: countByKind(val) },
      testInTime: { total: test.length, byKind: countByKind(test) },
      testOutOfTime2025: { total: testCombined.length, byKind: countByKind(testCombined) },
    },
    validationTunedThreshold: bestThr,
    artifactSizes: { baselineBytes: baseSize, candidateBytes: candSize },
    candidateAvgLatencyMs: candLatencyMs,
    candidateSha256: sha256,
    standalone_OOT_2025: {
      baselineSyntheticModel_t065: baseMetricsOot,
      rulesOnly_Review_t25: rulesMetricsOot,
      rulesOnly_High_t65: rulesHighOot,
      candidateRealModel_tuned: candMetricsOot,
    },
    standalone_InTime: {
      baselineSyntheticModel_t065: baseMetricsInTime,
      candidateRealModel_tuned: candMetricsInTime,
    },
    finalCombinedScore_OOT_2025: {
      baselineCombined_Review25: baseCombined25,
      baselineCombined_High65: baseCombined65,
      candidateCombined_Review25: candCombined25,
      candidateCombined_High65: candCombined65,
    },
    shortcutAudit: {
      topPhishingTokens: topPhishTokens,
      topLegitTokens: topLegitTokens,
      structWeights,
    },
    caveats: [
      'Domain/era shift: SpamAssassin ham & ordinary spam are from 2002-2003, while Nazario phishing spans 2005 and 2021-2025.',
      'Even after stripping X-Spam-*, List-*, mailing-list tags, years, URLs, and emails, stylistic era differences remain.',
      'Ordinary commercial spam is kept label=0 (non-phishing) and measured separately.',
      'Probabilities are NOT calibrated (calibrated: false; phishingProbability: null).',
    ],
  }
  fs.writeFileSync(path.join(CAND_DIR, 'evaluation.json'), JSON.stringify(report, null, 2))

  console.log('\n=== RESULTS: STANDALONE CLASSIFIER (2025 Out-Of-Time Phishing + Held-Out SA) ===')
  for (const [k, m] of Object.entries(report.standalone_OOT_2025)) {
    console.log(`  ${k}: thr=${m.threshold} prec=${m.precision} rec=${m.recall} f1=${m.f1} fpr=${m.fpr} fnr=${m.fnr} prAuc=${m.prAuc} | easy_ham=${m.byKind.easy_ham.rate} hard_ham=${m.byKind.hard_ham.rate} spam=${m.byKind.spam.rate} phish=${m.byKind.phishing.rate}`)
  }
  console.log('\n=== RESULTS: STANDALONE CLASSIFIER (In-Time 2005/2021-2023 Test) ===')
  for (const [k, m] of Object.entries(report.standalone_InTime)) {
    console.log(`  ${k}: thr=${m.threshold} prec=${m.precision} rec=${m.recall} f1=${m.f1} fpr=${m.fpr} fnr=${m.fnr} prAuc=${m.prAuc}`)
  }
  console.log('\n=== RESULTS: FINAL COMBINED TRACMAIL SCORE (2025 Out-Of-Time) ===')
  for (const [k, m] of Object.entries(report.finalCombinedScore_OOT_2025)) {
    console.log(`  ${k}: prec=${m.precision} rec=${m.recall} f1=${m.f1} fpr=${m.fpr} fnr=${m.fnr} | easy_ham=${m.byKind.easy_ham.rate} hard_ham=${m.byKind.hard_ham.rate} spam=${m.byKind.spam.rate} phish=${m.byKind.phishing.rate}`)
  }
  console.log(`\nCandidate size: ${candSize} bytes (baseline: ${baseSize} bytes) | Avg inference: ${candLatencyMs} ms/msg`)
  console.log('Top phishing tokens:', topPhishTokens.slice(0, 10).map(x => `${x.token}(${x.weight})`).join(', '))
  console.log('Top legit tokens   :', topLegitTokens.slice(0, 10).map(x => `${x.token}(${x.weight})`).join(', '))
  console.log('Struct weights     :', JSON.stringify(structWeights))
}

main().catch(e => { console.error(e); process.exitCode = 1 })
