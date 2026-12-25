#!/usr/bin/env node
/**
 * TraceMail Reproducible ML Pipeline (Phase 3)
 *
 * IMPORTANT DATA TRANSPARENCY:
 * This workspace does not include licensed external corpora (SpamAssassin, Enron, Nazario).
 * Therefore this script trains and evaluates against a transparently labelled SYNTHETIC
 * multi-family benchmark corpus (`ml/corpus.json` if supplied, or built-in generator)
 * that explicitly distinguishes:
 *   - phishing (label = 1)
 *   - legitimate work/transactional email (label = 0)
 *   - general commercial spam / marketing (label = 0 — NOT phishing!)
 *
 * Replace `ml/corpus.json` with your preprocessed licensed public dataset using the schema:
 *   [{ id, group, kind: "phishing"|"legitimate"|"spam", text, features: {...} }]
 * and re-run `node ml/train.cjs` to produce updated metrics and artifacts.
 */
'use strict'

const fs = require('node:fs')
const path = require('node:path')
const crypto = require('node:crypto')

const OUT_DIR = __dirname
const MODEL_PATH = path.join(OUT_DIR, 'model.json')
const EVAL_PATH = path.join(OUT_DIR, 'evaluation.json')
const CORPUS_PATH = path.join(OUT_DIR, 'corpus.json')

const MODEL_VERSION = 'tm-logreg-tfidf-1.0.0'
const DATASET_VERSION = 'synthetic-multifamily-v1.0.0'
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

// Deterministic Mulberry32 PRNG for reproducible splits & training
function rng(seed) {
  let a = seed >>> 0
  return () => {
    a |= 0; a = (a + 0x6d2b79f5) | 0
    let t = Math.imul(a ^ (a >>> 15), 1 | a)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

function tokenize(text) {
  const words = (text || '').toLowerCase().match(/[a-z]{2,}/g) || []
  const out = [...words]
  for (let i = 0; i < words.length - 1; i++) out.push(words[i] + '_' + words[i + 1])
  return out
}

function buildSyntheticCorpus() {
  const rows = []
  let idx = 0
  const add = (group, kind, text, f) => {
    rows.push({
      id: `syn-${String(++idx).padStart(3, '0')}`,
      group,
      kind,
      label: kind === 'phishing' ? 1 : 0,
      text,
      features: {
        replyMismatch: f.replyMismatch || 0,
        authFailCount: f.authFailCount || 0,
        hasCredentialReq: f.hasCredentialReq || 0,
        hasUrgency: f.hasUrgency || 0,
        hasObscuredUrl: f.hasObscuredUrl || 0,
        hasActiveAttachment: f.hasActiveAttachment || 0,
        externalLinkRatio: f.externalLinkRatio || 0,
      },
    })
  }

  // --- PHISHING FAMILIES (grouped so related campaigns stay in the same split!) ---
  const phishGroups = [
    ['ph-sso', [
      'Urgent IT notice verify campus SSO password immediately to prevent mailbox suspension',
      'Action required your university single sign on credentials expire within 24 hours confirm login',
      'Final warning IT helpdesk disabled your email portal restore access by entering password and otp',
      'Mandatory security reset validate account passcode before midnight to keep campus inbox open',
      'Automated alert unusual sign in attempt confirm your university username and password now',
      'System migration verify mailbox credentials at the secure login page today to avoid loss',
    ]],
    ['ph-bank', [
      'Security alert unusual wire activity confirm online banking details and cvv to unlock card',
      'Your debit card has been temporarily blocked verify pin and one time passcode immediately',
      'Final notice bank account KYC expired submit identity number and banking login to restore access',
      'Refund pending enter your bank account number routing code and password to receive deposit',
      'Fraud department detected unauthorized login validate debit card details within two hours',
      'Account restriction notice confirm netbanking credentials and otp code right away',
    ]],
    ['ph-invoice', [
      'Overdue invoice attached open macro enabled document immediately to avoid late penalty fees',
      'Urgent remittance advice confidential wire transfer requested before end of business today',
      'Updated vendor banking instructions remit payment to the new account shown in attached sheet',
      'Past due billing statement final warning settle invoice now or service access will be suspended',
      'Executive request purchase digital gift cards discreetly and reply with redemption codes now',
      'Payroll discrepancy review attached payment form enable content and confirm employee credentials',
    ]],
    ['ph-parcel', [
      'Delivery failed customs duty unpaid pay small fee now via short link to release your parcel',
      'Courier exception update shipping address and card details immediately to reschedule package',
      'Warehouse hold notice confirm phone otp and billing zip code before package is returned today',
      'Express shipping suspended verify payment information within 12 hours to avoid return',
      'Track awaiting parcel incomplete address submit card cvv to confirm redelivery fee',
      'Postal notification locked shipment click shortened url to confirm account and delivery slot',
    ]],
    ['ph-cloud', [
      'Shared document encrypted sign in with your work email password to view confidential contract',
      'Your cloud storage quota reached 99 percent verify credentials now or files will be deleted',
      'New voicemail message waiting open attached html portal and enter office password to listen',
      'Compliance signature required authenticate using corporate email login to open agreement',
      'Security certificate expired re-verify mailbox settings and enter your two factor passcode',
      'IT policy upgrade submit recovery email and password immediately to keep shared drive access',
    ]],
    ['ph-hard-edge', [
      'Quick question from director are you available to review an urgent wire approval link',
      'Notice regarding your tax rebate claim update profile before Friday deadline via portal',
      'Password update notice please check the revised link below rather than replying here',
      'Account review scheduled verify ownership using the temporary link in this note',
      'HR benefits enrollment closing tonight login to external benefits portal with credentials',
      'Important compliance notice review attached xlsm workbook before manager sign off',
    ]],
  ]
  for (const [g, texts] of phishGroups) {
    texts.forEach((t, i) => {
      const hard = g === 'ph-hard-edge'
      add(g, 'phishing', t, {
        replyMismatch: hard ? (i % 2) : 1,
        authFailCount: hard ? (i % 2 === 0 ? 1 : 0) : (i % 3 === 0 ? 2 : 1),
        hasCredentialReq: /password|credential|otp|cvv|pin|passcode|login|bank|gift card|kyc/i.test(t) ? 1 : 0,
        hasUrgency: /urgent|immediately|final|within|midnight|tonight|today|now|overdue|suspended|blocked|deadline/i.test(t) ? 1 : 0,
        hasObscuredUrl: /short|portal|link|url|bit/i.test(t) ? (i % 2) : 0,
        hasActiveAttachment: /macro|xlsm|html|attached/i.test(t) ? (i % 2) : 0,
        externalLinkRatio: hard ? 0.5 : 1,
      })
    })
  }

  // --- LEGITIMATE WORK / TRANSACTIONAL FAMILIES (including hard negatives!) ---
  const legitGroups = [
    ['lg-academic', [
      'Weekly department meeting agenda and room schedule for Thursday afternoon',
      'Lecture slides and reading list updated on the course portal before Friday class',
      'Library reminder your borrowed textbook is due next Monday please return or renew',
      'Semester examination timetable published check your registered courses on campus site',
      'Lab safety orientation checklist attached please read before entering the electronics room',
      'Thanks for presenting your capstone progress draft notes are included in this message',
    ]],
    ['lg-ops', [
      'Scheduled maintenance completed normally no action is needed from engineering teams',
      'Pull request review requested for authentication helper refactor unit tests passing',
      'Monthly infrastructure cost summary generated budget variance within expected threshold',
      'Release notes version 2.4 deployed to staging please verify your assigned smoke checks',
      'Incident postmortem document ready for Friday retrospective feedback welcome in thread',
      'Quarterly access audit reminder confirm your team roster inside the internal console',
    ]],
    ['lg-hard-neg', [
      'Security reminder never share your password otp or security code with anyone over email',
      'Your password was changed successfully from your own device contact IT only if unexpected',
      'Urgent team update today meeting moved from 3pm to 4pm in conference room B',
      'Bank statement available inside the official app do not click links asking for your pin',
      'Invoice paid receipt attached thank you for your prompt settlement of our consulting fee',
      'Two factor authentication enabled successfully for your account keep backup codes offline',
    ]],
    ['lg-logistics', [
      'Order shipped confirmation your parcel has left the warehouse estimated arrival Tuesday',
      'Appointment confirmation dental checkup scheduled for tomorrow at ten thirty morning',
      'Flight itinerary receipt booking confirmed terminal two boarding opens forty minutes prior',
      'Refund processed thank you funds usually settle to the original card in five business days',
      'Hotel reservation confirmation check in begins at three pm free cancellation until Monday',
      'Subscription renewal receipt thank you for continuing your annual software plan',
    ]],
    ['lg-collab', [
      'Draft project proposal attached let me know if any section needs clearer milestones',
      'Here are the minutes from our Tuesday planning call including action item owners',
      'Coffee catch up next week works for me send a calendar invite when you decide the time',
      'Design feedback looks crisp minor spacing adjustment requested on the mobile drawer',
      'Onboarding welcome guide for new interns please bring photo id to reception on Monday',
      'Holiday office hours schedule support coverage rotates across the regional desks',
    ]],
  ]
  for (const [g, texts] of legitGroups) {
    texts.forEach((t, i) => {
      add(g, 'legitimate', t, {
        replyMismatch: 0,
        authFailCount: g === 'lg-hard-neg' && i === 2 ? 1 : 0, // realistic single SPF hiccup on legitimate mail
        hasCredentialReq: 0,
        hasUrgency: /urgent|today|tomorrow/i.test(t) && g === 'lg-hard-neg' ? 1 : 0,
        hasObscuredUrl: 0,
        hasActiveAttachment: 0,
        externalLinkRatio: /portal|official|app/i.test(t) ? 0.2 : 0,
      })
    })
  }

  // --- GENERAL COMMERCIAL SPAM (NOT phishing! Label = 0 to prevent spam==phishing bias!) ---
  const spamGroups = [
    ['sp-promo', [
      'Weekend flash sale save fifty percent on running shoes and hoodies unsubscribe anytime',
      'Limited time offer free shipping on all summer gadgets browse the catalog today',
      'Newsletter top ten productivity apps and discounts curated for our subscribers',
      'Clearance event up to forty percent off kitchen appliances while stocks last',
      'Special birthday coupon enjoy twenty percent off your next bookstore purchase online',
      'Weekly deal digest headphones monitors and keyboards discounted this week only',
    ]],
    ['sp-events', [
      'Join our free webinar on cloud cost optimization live Q and A this Wednesday evening',
      'Early bird tickets ending soon register for the developer summit in Bengaluru',
      'Exclusive invite attend our product showcase virtual booth and download brochure',
      'Reminder marketing workshop starts tomorrow explore analytics templates with our speakers',
      'New podcast episode available listen to founders discuss hiring and remote culture',
      'Annual survey share your opinion about our newsletter content for future topics',
    ]],
  ]
  for (const [g, texts] of spamGroups) {
    texts.forEach(t => {
      add(g, 'spam', t, {
        replyMismatch: 0,
        authFailCount: 0,
        hasCredentialReq: 0,
        hasUrgency: /limited time|ending soon|flash sale|tomorrow/i.test(t) ? 1 : 0,
        hasObscuredUrl: 0,
        hasActiveAttachment: 0,
        externalLinkRatio: 0.6,
      })
    })
  }

  return rows
}

function deduplicate(rows) {
  const seen = new Set()
  return rows.filter(r => {
    const key = r.text.toLowerCase().replace(/\s+/g, ' ').trim()
    if (seen.has(key)) return false
    seen.add(key)
    return true
  })
}

/** Group-aware stratified split so no campaign group ever spans train/val/test. */
function splitByGroup(rows, seed = 20261224) {
  const rand = rng(seed)
  const byGroup = new Map()
  for (const r of rows) {
    if (!byGroup.has(r.group)) byGroup.set(r.group, [])
    byGroup.get(r.group).push(r)
  }
  const phishGroups = [], nonPhishGroups = []
  for (const [g, items] of byGroup) {
    if (items[0].label === 1) phishGroups.push(g)
    else nonPhishGroups.push(g)
  }
  const shuffle = arr => {
    for (let i = arr.length - 1; i > 0; i--) {
      const j = Math.floor(rand() * (i + 1))
      ;[arr[i], arr[j]] = [arr[j], arr[i]]
    }
    return arr
  }
  shuffle(phishGroups); shuffle(nonPhishGroups)

  const assign = groups => {
    const testCount = Math.max(1, Math.round(groups.length * 0.25))
    const valCount = Math.max(1, Math.round(groups.length * 0.17))
    return {
      test: new Set(groups.slice(0, testCount)),
      val: new Set(groups.slice(testCount, testCount + valCount)),
      train: new Set(groups.slice(testCount + valCount)),
    }
  }
  const pSplit = assign(phishGroups)
  const nSplit = assign(nonPhishGroups)

  const train = [], val = [], test = []
  for (const r of rows) {
    if (pSplit.test.has(r.group) || nSplit.test.has(r.group)) test.push(r)
    else if (pSplit.val.has(r.group) || nSplit.val.has(r.group)) val.push(r)
    else train.push(r)
  }
  return { train, val, test }
}

function buildVocabAndIdf(trainRows, minDf = 2, maxVocab = 800) {
  const df = new Map()
  for (const r of trainRows) {
    const unique = new Set(tokenize(r.text))
    for (const t of unique) df.set(t, (df.get(t) || 0) + 1)
  }
  const kept = [...df.entries()]
    .filter(([, count]) => count >= minDf)
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, maxVocab)
  const vocab = {}
  const idf = []
  const N = trainRows.length
  kept.forEach(([tok, count], i) => {
    vocab[tok] = i
    idf.push(Math.log((N + 1) / (count + 1)) + 1)
  })
  return { vocab, idf }
}

function vectorize(row, vocab, idf) {
  const counts = new Map()
  const toks = tokenize(row.text)
  for (const t of toks) {
    if (vocab[t] !== undefined) counts.set(vocab[t], (counts.get(vocab[t]) || 0) + 1)
  }
  const sparse = []
  let normSq = 0
  for (const [idx, c] of counts) {
    const v = (1 + Math.log(c)) * idf[idx]
    sparse.push([idx, v])
    normSq += v * v
  }
  const norm = Math.sqrt(normSq) || 1
  for (const entry of sparse) entry[1] /= norm
  const struct = STRUCT_KEYS.map(k => Number(row.features?.[k] || 0))
  return { sparse, struct }
}

const sigmoid = z => z >= 0 ? 1 / (1 + Math.exp(-z)) : Math.exp(z) / (1 + Math.exp(z))

function trainLogReg(trainRows, vocab, idf, opts = {}) {
  const lr = opts.lr ?? 0.35
  const l2 = opts.l2 ?? 0.015
  const epochs = opts.epochs ?? 80
  const dimT = idf.length
  const wText = new Float64Array(dimT)
  const wStruct = new Float64Array(STRUCT_KEYS.length)
  let bias = 0
  const rand = rng(42)

  const cached = trainRows.map(r => ({ y: r.label, ...vectorize(r, vocab, idf) }))
  for (let ep = 0; ep < epochs; ep++) {
    // Fisher-Yates shuffle each epoch
    for (let i = cached.length - 1; i > 0; i--) {
      const j = Math.floor(rand() * (i + 1))
      ;[cached[i], cached[j]] = [cached[j], cached[i]]
    }
    const step = lr / (1 + ep * 0.02)
    for (const ex of cached) {
      let z = bias
      for (const [i, v] of ex.sparse) z += wText[i] * v
      for (let k = 0; k < wStruct.length; k++) z += wStruct[k] * ex.struct[k]
      const err = sigmoid(z) - ex.y
      for (const [i, v] of ex.sparse) wText[i] -= step * (err * v + l2 * wText[i])
      for (let k = 0; k < wStruct.length; k++) wStruct[k] -= step * (err * ex.struct[k] + l2 * wStruct[k])
      bias -= step * err
    }
  }
  return {
    wText: Array.from(wText, x => Math.round(x * 1e5) / 1e5),
    wStruct: Array.from(wStruct, x => Math.round(x * 1e5) / 1e5),
    bias: Math.round(bias * 1e5) / 1e5,
  }
}

function trainMultinomialNB(trainRows, vocab) {
  const V = Object.keys(vocab).length
  const counts = [new Float64Array(V), new Float64Array(V)]
  const totals = [0, 0]
  const docCount = [0, 0]
  for (const r of trainRows) {
    const c = r.label
    docCount[c]++
    for (const t of tokenize(r.text)) {
      const idx = vocab[t]
      if (idx === undefined) continue
      counts[c][idx]++
      totals[c]++
    }
  }
  const prior = Math.log((docCount[1] + 1) / (docCount[0] + 1))
  const logRatio = new Float64Array(V)
  for (let i = 0; i < V; i++) {
    const p1 = (counts[1][i] + 1) / (totals[1] + V)
    const p0 = (counts[0][i] + 1) / (totals[0] + V)
    logRatio[i] = Math.log(p1 / p0)
  }
  return { prior, logRatio }
}

// Legacy inline 36-sample Naive Bayes baseline from SIH26106/engine.js
const LEGACY_EXAMPLES = [
  ['weekly team meeting schedule','can you review the draft','class notes and library hours','your monthly statement is available','project report for review','thanks for attending the conference','campus timetable and exam dates','appointment confirmation for tomorrow','please find the attached agenda','lunch menu and weekly events','password changed successfully','never share your password or security code','your parcel has arrived','payment received thank you','here are the minutes from our meeting','invoice paid and receipt attached','deadline for project proposals','your refund has been processed'],
  ['urgent account suspension warning','verify identity immediately to avoid closure','confirm banking details immediately','your login expires today','unusual activity verify credentials','final warning account disabled','claim your cash prize now','payment overdue immediate action required','unlock your account now','update your kyc urgently','urgent request for gift cards','confirm your password to restore access','provide your otp for refund','send bank transfer immediately','confidential wire payment request','last chance to claim reward','sign in now to prevent suspension','your mailbox access will be blocked'],
]
function createLegacyNb() {
  const tok = s => s.toLowerCase().match(/[a-z]{3,}/g) || []
  const vocab = new Set(LEGACY_EXAMPLES.flat().flatMap(tok))
  const stats = LEGACY_EXAMPLES.map(group => {
    const t = tok(group.join(' ')), freq = new Map()
    for (const w of t) freq.set(w, 1 + (freq.get(w) || 0))
    return w => Math.log((1 + (freq.get(w) || 0)) / (t.length + vocab.size))
  })
  return text => {
    const feats = [...new Set(tok(text).filter(t => vocab.has(t)))]
    return sigmoid(feats.reduce((n, w) => n + stats[1](w) - stats[0](w), 0) - 1.2)
  }
}

function evaluate(rows, scoreFn, threshold = 0.5) {
  let tp = 0, fp = 0, tn = 0, fn = 0
  const scored = []
  const t0 = performance.now()
  for (const r of rows) {
    const s = scoreFn(r)
    const pred = s >= threshold ? 1 : 0
    if (r.label === 1 && pred === 1) tp++
    else if (r.label === 0 && pred === 1) fp++
    else if (r.label === 0 && pred === 0) tn++
    else fn++
    scored.push({ id: r.id, group: r.group, kind: r.kind, label: r.label, score: Math.round(s * 1e4) / 1e4, text: r.text })
  }
  const latencyMs = (performance.now() - t0) / Math.max(1, rows.length)
  const precision = tp + fp ? tp / (tp + fp) : 0
  const recall = tp + fn ? tp / (tp + fn) : 0
  const f1 = precision + recall ? (2 * precision * recall) / (precision + recall) : 0
  const accuracy = rows.length ? (tp + tn) / rows.length : 0
  const fpr = fp + tn ? fp / (fp + tn) : 0
  const fnr = fn + tp ? fn / (fn + tp) : 0

  // Average precision (PR-AUC)
  const sorted = [...scored].sort((a, b) => b.score - a.score)
  const totalPos = tp + fn
  let cumTp = 0, cumFp = 0, ap = 0, prevRecall = 0
  for (const s of sorted) {
    if (s.label === 1) cumTp++
    else cumFp++
    const p = cumTp / (cumTp + cumFp)
    const r = totalPos ? cumTp / totalPos : 0
    ap += p * (r - prevRecall)
    prevRecall = r
  }

  return {
    samples: rows.length,
    threshold,
    confusionMatrix: { tp, fp, tn, fn },
    accuracy: round4(accuracy),
    precision: round4(precision),
    recall: round4(recall),
    f1: round4(f1),
    fpr: round4(fpr),
    fnr: round4(fnr),
    prAuc: round4(ap),
    avgLatencyMs: round4(latencyMs),
    falsePositives: scored.filter(s => s.label === 0 && s.score >= threshold),
    falseNegatives: scored.filter(s => s.label === 1 && s.score < threshold),
  }
}

const round4 = x => Math.round(x * 1e4) / 1e4

function main() {
  let corpus
  let datasetSource = 'built-in synthetic multi-family corpus'
  if (fs.existsSync(CORPUS_PATH)) {
    corpus = JSON.parse(fs.readFileSync(CORPUS_PATH, 'utf8'))
    datasetSource = 'ml/corpus.json'
  } else {
    corpus = buildSyntheticCorpus()
    fs.writeFileSync(CORPUS_PATH, JSON.stringify(corpus, null, 2))
  }

  const deduped = deduplicate(corpus)
  const { train, val, test } = splitByGroup(deduped)

  // Verify zero campaign-group leakage!
  const trainG = new Set(train.map(r => r.group))
  const valG = new Set(val.map(r => r.group))
  const testG = new Set(test.map(r => r.group))
  for (const g of testG) {
    if (trainG.has(g) || valG.has(g)) throw new Error(`Group leakage detected: ${g}`)
  }

  const { vocab, idf } = buildVocabAndIdf(train, 2, 800)
  const lr = trainLogReg(train, vocab, idf)
  const nb = trainMultinomialNB(train, vocab)
  const legacyNb = createLegacyNb()

  const scoreLr = r => {
    const v = vectorize(r, vocab, idf)
    let z = lr.bias
    for (const [i, x] of v.sparse) z += lr.wText[i] * x
    for (let k = 0; k < lr.wStruct.length; k++) z += lr.wStruct[k] * v.struct[k]
    return sigmoid(z)
  }
  const scoreNb = r => {
    let z = nb.prior
    for (const t of tokenize(r.text)) {
      const idx = vocab[t]
      if (idx !== undefined) z += nb.logRatio[idx]
    }
    return sigmoid(z)
  }
  const scoreLegacy = r => legacyNb(r.text)

  const evalResults = {
    datasetVersion: DATASET_VERSION,
    datasetSource,
    syntheticBenchmarkOnly: datasetSource.includes('synthetic') || datasetSource === 'ml/corpus.json',
    warning: 'Metrics below are measured on the synthetic multi-family benchmark in ml/corpus.json. Do NOT interpret these as real-world production phishing accuracy.',
    splitCounts: {
      totalRaw: corpus.length,
      totalDeduplicated: deduped.length,
      train: train.length,
      val: val.length,
      test: test.length,
      trainGroups: [...trainG],
      valGroups: [...valG],
      testGroups: [...testG],
    },
    classDistribution: {
      phishing: deduped.filter(r => r.kind === 'phishing').length,
      legitimate: deduped.filter(r => r.kind === 'legitimate').length,
      spamNonPhishing: deduped.filter(r => r.kind === 'spam').length,
    },
    models: {
      legacyInlineNb: evaluate(test, scoreLegacy, 0.5),
      multinomialNb: evaluate(test, scoreNb, 0.5),
      logisticRegressionHybrid: evaluate(test, scoreLr, 0.5),
    },
    validationLr: evaluate(val, scoreLr, 0.5),
  }

  const corePayload = {
    modelVersion: MODEL_VERSION,
    datasetVersion: DATASET_VERSION,
    featureSchemaVersion: FEATURE_SCHEMA_VERSION,
    trainedAt: new Date().toISOString(),
    algorithm: 'logistic-regression-l2-tfidf-hybrid',
    syntheticBenchmarkOnly: true,
    calibrated: false,
    structFeatures: STRUCT_KEYS,
    vocab,
    idf: idf.map(x => Math.round(x * 1e5) / 1e5),
    weights: {
      text: lr.wText,
      struct: lr.wStruct,
      bias: lr.bias,
    },
    evaluationSummary: {
      testAccuracy: evalResults.models.logisticRegressionHybrid.accuracy,
      testPrecision: evalResults.models.logisticRegressionHybrid.precision,
      testRecall: evalResults.models.logisticRegressionHybrid.recall,
      testF1: evalResults.models.logisticRegressionHybrid.f1,
      testPrAuc: evalResults.models.logisticRegressionHybrid.prAuc,
    },
  }
  const sha256 = crypto.createHash('sha256').update(JSON.stringify(corePayload)).digest('hex')
  const artifact = { ...corePayload, sha256 }

  fs.writeFileSync(MODEL_PATH, JSON.stringify(artifact))
  evalResults.artifactSizeBytes = fs.statSync(MODEL_PATH).size
  evalResults.modelSha256 = sha256
  fs.writeFileSync(EVAL_PATH, JSON.stringify(evalResults, null, 2))

  console.log('Trained & evaluated TraceMail ML models (synthetic benchmark):')
  for (const [name, m] of Object.entries(evalResults.models)) {
    console.log(`  ${name}: acc=${m.accuracy} prec=${m.precision} rec=${m.recall} f1=${m.f1} fpr=${m.fpr} fnr=${m.fnr} prAuc=${m.prAuc} lat=${m.avgLatencyMs}ms`)
  }
  console.log(`Artifact: ${MODEL_PATH} (${evalResults.artifactSizeBytes} bytes, sha256=${sha256.slice(0, 16)}…)`)
}

main()
