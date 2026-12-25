// Comprehensive automated test suite for TraceMail Forensics v2 (Phases 1–7).
// Compiles app/forensics/*.ts into a temporary directory via local TypeScript before executing tests.
'use strict'

const { execFileSync } = require('node:child_process')
const fs = require('node:fs')
const path = require('node:path')
const os = require('node:os')
const crypto = require('node:crypto')
const assert = require('node:assert/strict')
const test = require('node:test')

const ROOT = path.resolve(__dirname, '..')
const TMP = path.join(os.tmpdir(), 'tracemail-forensics-test-' + process.pid)

// Compile pure TS forensic modules cleanly for Node execution
const tscBin = path.join(ROOT, 'node_modules', 'typescript', 'bin', 'tsc')
const tsFiles = fs.readdirSync(path.join(ROOT, 'app', 'forensics'))
  .filter(f => f.endsWith('.ts'))
  .map(f => path.join(ROOT, 'app', 'forensics', f))

execFileSync(process.execPath, [
  tscBin,
  '--outDir', TMP,
  '--module', 'commonjs',
  '--moduleResolution', 'node',
  '--target', 'ES2022',
  '--esModuleInterop',
  '--strict',
  '--skipLibCheck',
  ...tsFiles,
], { stdio: 'inherit' })

process.on('exit', () => {
  try { fs.rmSync(TMP, { recursive: true, force: true }) } catch {}
})

const schema = require(path.join(TMP, 'schema.js'))
const engine = require(path.join(TMP, 'engine.js'))
const attachments = require(path.join(TMP, 'attachments.js'))
const auth = require(path.join(TMP, 'auth.js'))
const ml = require(path.join(TMP, 'ml.js'))
const ti = require(path.join(TMP, 'threatIntel.js'))
const campaign = require(path.join(TMP, 'campaign.js'))
const custody = require(path.join(TMP, 'custody.js'))
const legacyEngine = require(path.join(ROOT, 'SIH26106', 'engine.js'))

function makeLegacy(raw, id, digest = '') {
  const res = legacyEngine.analyze(raw, null, false)
  return { ...res, id, uuid: crypto.randomUUID(), digest, created: new Date().toISOString() }
}

// ---------- Phase 1: Hardening & Legacy Compatibility ----------
test('IP classification covers IPv4, IPv6, private, loopback, reserved and public', () => {
  assert.equal(engine.classifyIp('8.8.8.8'), 'ipv4-public')
  assert.equal(engine.classifyIp('10.2.3.4'), 'ipv4-private')
  assert.equal(engine.classifyIp('172.20.0.1'), 'ipv4-private')
  assert.equal(engine.classifyIp('192.168.1.10'), 'ipv4-private')
  assert.equal(engine.classifyIp('127.0.0.1'), 'ipv4-loopback')
  assert.equal(engine.classifyIp('192.0.2.8'), 'ipv4-reserved')
  assert.equal(engine.classifyIp('203.0.113.9'), 'ipv4-reserved')
  assert.equal(engine.classifyIp('100.64.0.1'), 'ipv4-reserved')
  assert.equal(engine.classifyIp('::1'), 'ipv6-loopback')
  assert.equal(engine.classifyIp('fd00::1'), 'ipv6-private')
  assert.equal(engine.classifyIp('2001:db8::1'), 'ipv6-reserved')
  assert.equal(engine.classifyIp('2606:4700:4700::1111'), 'ipv6-public')
  assert.equal(engine.classifyIp('999.1.1.1'), 'invalid')
  assert.equal(engine.classifyIp(''), 'missing')
})

test('URL sanitization strips sensitive query parameters and detects punycode/shorteners', () => {
  const u = engine.sanitizeUrl('https://bit.ly/reset?token=SUPERSECRET123&uid=99#frag')
  assert.ok(u)
  assert.equal(u.isShortener, true)
  assert.equal(u.sanitized.includes('SUPERSECRET123'), false)
  assert.equal(u.sanitized, 'https://bit.ly/reset?[redacted]')
  const p = engine.sanitizeUrl('https://xn--pypal-4ve.example/login')
  assert.equal(p.isPunycode, true)
  assert.equal(engine.sanitizeUrl('javascript:alert(1)'), null)
})

test('Legacy v1 report migrates cleanly via parseAnyReport', () => {
  const legacy = {
    uuid: crypto.randomUUID(),
    id: 7,
    subject: 'Old report',
    from: 'a@example.org',
    reply: '',
    hops: [{ host: 'mx.example.org', ip: '8.8.8.8', code: 'US', time: '' }],
    auth: { spf: 'pass', dkim: 'unknown', dmarc: 'unknown' },
    risk: 40,
    findings: [{ kind: 'clock', weight: 10, title: 'Urgent', detail: 'Deadline' }],
    warnings: [],
    demo: false,
    digest: 'a'.repeat(64),
    created: '2026-12-01T00:00:00Z',
  }
  const v2 = schema.parseAnyReport(legacy)
  assert.equal(v2.schemaVersion, '2.0.0')
  assert.equal(v2.score.combinedRisk, 40)
  assert.equal(v2.findings[0].id, 'legacy-1')
  assert.equal(v2.auth.protocols[0].reportedStatus, 'reported-pass')
  assert.equal(v2.auth.protocols[0].verifiedStatus, 'indeterminate')
})

test('Legitimate email produces v2 report with versioned findings and abort support', async () => {
  const raw = 'From: team@campus.example\nSubject: Weekly meeting\nAuthentication-Results: mx; spf=pass; dkim=pass; dmarc=pass\n\nSee you Thursday.'
  const leg = makeLegacy(raw, 1)
  const v2 = await engine.buildForensicReportV2({ rawSource: raw, legacyCase: leg, acquisitionMethod: 'paste-text' })
  assert.equal(v2.schemaVersion, '2.0.0')
  assert.equal(v2.score.verdict, 'Few signals')
  assert.equal(v2.evidence.originalBytesPreserved, false)
  assert.equal(v2.evidence.sha256, null)
  assert.ok(v2.reportSha256 && v2.reportSha256.length === 64)
  const ctrl = new AbortController(); ctrl.abort()
  await assert.rejects(() => engine.buildForensicReportV2({ rawSource: raw, legacyCase: leg, acquisitionMethod: 'paste-text', signal: ctrl.signal }), /cancelled/i)
})

// ---------- Phase 2: Threat Intelligence Engine ----------
test('ThreatIntelEngine skips network when consent is false and caches/deduplicates when enabled', async () => {
  let calls = 0
  const adapter = {
    id: 'virustotal',
    supportedTypes: ['domain', 'ip', 'sha256', 'url'],
    async lookup(type, value) {
      calls++
      return {
        indicatorType: type,
        indicatorValue: value,
        provider: 'virustotal',
        lookupStatus: 'ok',
        reputation: 'unknown',
        summary: 'Not found (unknown is not safe).',
        confidence: null,
        retrievedAt: new Date().toISOString(),
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
        sourceRef: null,
        error: null,
      }
    },
  }
  const offEngine = new ti.ThreatIntelEngine({ consentGranted: false, adapters: [adapter] })
  const skipped = await offEngine.lookup({ indicatorType: 'domain', value: 'bad.example' })
  assert.equal(calls, 0)
  assert.equal(skipped[0].lookupStatus, 'skipped-consent')

  const onEngine = new ti.ThreatIntelEngine({ consentGranted: true, adapters: [adapter], maxRetries: 1 })
  // Private IP must never be queried externally
  assert.deepEqual(await onEngine.lookup({ indicatorType: 'ip', value: '192.168.1.5' }), [])
  assert.equal(calls, 0)

  // Duplicate lookups use cache
  const [r1, r2] = await Promise.all([
    onEngine.lookup({ indicatorType: 'domain', value: 'check.example' }),
    onEngine.lookup({ indicatorType: 'domain', value: 'check.example' }),
  ])
  assert.equal(calls, 1)
  assert.equal(r1[0].reputation, 'unknown')
  assert.equal(r2[0].reputation, 'unknown')
})

test('ThreatIntelEngine handles provider timeouts gracefully without crashing', async () => {
  const slow = {
    id: 'abuseipdb',
    supportedTypes: ['ip'],
    lookup: (_t, _v, signal) => new Promise((_res, rej) => {
      signal.addEventListener('abort', () => {
        const e = new Error('aborted'); e.name = 'AbortError'; rej(e)
      })
    }),
  }
  const eng = new ti.ThreatIntelEngine({ consentGranted: true, adapters: [slow], timeoutMs: 40, maxRetries: 0 })
  const res = await eng.lookup({ indicatorType: 'ip', value: '8.8.8.8' })
  assert.equal(res[0].lookupStatus, 'timeout')
  assert.equal(res[0].reputation, 'unknown')
})

// ---------- Phase 3: Real ML Pipeline & Local Inference ----------
test('Serialized ML model passes integrity check, runs fast local inference, and rejects tampered weights', async () => {
  const art = JSON.parse(fs.readFileSync(path.join(ROOT, 'ml', 'model.json'), 'utf8'))
  assert.equal(await ml.verifyModelIntegrity(art), true)
  const tampered = { ...art, weights: { ...art.weights, bias: art.weights.bias + 9 } }
  assert.equal(await ml.verifyModelIntegrity(tampered), false)

  const pred = ml.runLocalInference(art, 'Urgent notice verify password and banking credentials immediately', {
    replyMismatch: 1, authFailCount: 2, hasCredentialReq: 1, hasUrgency: 1, hasObscuredUrl: 1, hasActiveAttachment: 0, externalLinkRatio: 1,
  })
  assert.equal(pred.predictedLabel, 'phishing')
  assert.equal(pred.phishingProbability, null) // honestly uncalibrated
  assert.ok(pred.latencyMs < 50)

  const raw = 'From: a@bad.example\nReply-To: b@other.example\nSubject: Urgent verify\n\nVerify password now'
  const v2 = await engine.buildForensicReportV2({ rawSource: raw, legacyCase: makeLegacy(raw, 2), acquisitionMethod: 'paste-text' })
  const fused = ml.fuseEvidenceScores(v2, pred)
  assert.ok(fused.combinedRisk >= fused.heuristicScore)
  assert.ok(fused.mlContribution <= 12)
})

// ---------- Phase 4: Independent SPF / DKIM / DMARC Verification ----------
test('Real RSA-2048 DKIM signature passes on unmodified mail and fails on tampered body', async () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })
  const spkiB64 = publicKey.export({ type: 'spki', format: 'der' }).toString('base64')

  const body = 'Hello team,\r\nThis is a signed test message.\r\n'
  const canonBody = auth.canonicalizeBody(body, 'relaxed')
  const bh = crypto.createHash('sha256').update(canonBody).digest('base64')

  const fromLine = 'From: alice@signed.example'
  const subjLine = 'Subject: Quarterly Update'
  const dkimPrefix = `v=1; a=rsa-sha256; c=relaxed/relaxed; d=signed.example; s=sel1; h=from:subject; bh=${bh}; b=`
  const signingInput = [
    auth.canonicalizeHeader('From', ' alice@signed.example', 'relaxed'),
    auth.canonicalizeHeader('Subject', ' Quarterly Update', 'relaxed'),
    auth.canonicalizeHeader('DKIM-Signature', ' ' + dkimPrefix, 'relaxed'),
  ].join('\r\n')

  const sig = crypto.createSign('RSA-SHA256').update(signingInput).sign(privateKey, 'base64')
  const fullMsg = `${fromLine}\r\n${subjLine}\r\nDKIM-Signature: ${dkimPrefix}${sig}\r\n\r\n${body}`

  const resolver = async name => {
    if (name === 'sel1._domainkey.signed.example') {
      return { status: 'ok', records: [`v=DKIM1; k=rsa; p=${spkiB64}`] }
    }
    return { status: 'no-record', records: [] }
  }

  const passRes = await auth.verifyDkimSignature({ rawSource: fullMsg, resolver })
  assert.equal(passRes.verifiedStatus, 'verified-pass')

  const tamperedMsg = fullMsg.replace('signed test message', 'TAMPERED message')
  const failRes = await auth.verifyDkimSignature({ rawSource: tamperedMsg, resolver })
  assert.equal(failRes.verifiedStatus, 'verified-fail')
})

test('SPF evaluates IPv4 & IPv6 CIDR, enforces 10-lookup limit, and handles missing context', async () => {
  const resolver = async domain => {
    if (domain === 'good.example') return { status: 'ok', records: ['v=spf1 ip4:203.0.113.0/24 ip6:2001:db8:abcd::/48 -all'] }
    if (domain === 'loop.example') return { status: 'ok', records: ['v=spf1 include:loop.example -all'] }
    return { status: 'no-record', records: [] }
  }
  assert.equal((await auth.verifySpf({ domain: 'good.example', senderIp: '203.0.113.42', resolver })).verifiedStatus, 'verified-pass')
  assert.equal((await auth.verifySpf({ domain: 'good.example', senderIp: '198.51.100.5', resolver })).verifiedStatus, 'verified-fail')
  assert.equal((await auth.verifySpf({ domain: 'good.example', senderIp: '2001:db8:abcd::12', resolver })).verifiedStatus, 'verified-pass')
  assert.equal((await auth.verifySpf({ domain: 'good.example', senderIp: '2001:db8:ffff::12', resolver })).verifiedStatus, 'verified-fail')
  assert.equal((await auth.verifySpf({ domain: 'loop.example', senderIp: '1.2.3.4', resolver })).verifiedStatus, 'indeterminate')
  assert.equal((await auth.verifySpf({ domain: 'good.example', senderIp: null, resolver })).verifiedStatus, 'indeterminate')
})

test('DMARC distinguishes organizational alignment and forged reported headers', async () => {
  const resolver = async d => d === '_dmarc.campus.ac.in'
    ? { status: 'ok', records: ['v=DMARC1; p=reject; adkim=r; aspf=r'] }
    : { status: 'no-record', records: [] }
  const passDkim = { protocol: 'dkim', reportedStatus: 'indeterminate', verifiedStatus: 'verified-pass', domain: 'mail.campus.ac.in', evidenceSource: 'dns-and-crypto', dnsStatus: 'ok', verifiedAt: '', details: '', limitations: [] }
  const failSpf = { protocol: 'spf', reportedStatus: 'indeterminate', verifiedStatus: 'verified-fail', domain: 'evil.example', evidenceSource: 'dns-and-crypto', dnsStatus: 'ok', verifiedAt: '', details: '', limitations: [] }
  const res = await auth.verifyDmarc({ fromDomain: 'alerts.campus.ac.in', spf: failSpf, dkim: passDkim, resolver })
  assert.equal(res.verifiedStatus, 'verified-pass')

  // Policy existence alone without passing SPF/DKIM cannot pass DMARC
  const noPass = await auth.verifyDmarc({ fromDomain: 'alerts.campus.ac.in', spf: failSpf, dkim: { ...passDkim, verifiedStatus: 'indeterminate' }, resolver })
  assert.equal(noPass.verifiedStatus, 'verified-fail')

  // Forged Authentication-Results header never produces verified-pass
  const forged = engine.parseHeadersNormalized('From: ceo@bank.example\nAuthentication-Results: fake; spf=pass; dkim=pass; dmarc=pass\n\nHi')
  const rep = auth.evaluateReportedAuth(forged.byName, { spf: 'pass', dkim: 'pass', dmarc: 'pass' })
  assert.equal(rep.protocols[0].reportedStatus, 'reported-pass')
  assert.equal(rep.protocols[0].verifiedStatus, 'indeterminate')
})

// ---------- Phase 5: Static Attachment Forensics ----------
test('Detects MIME/magic-byte mismatch, double extension, RTLO spoof, and encrypted ZIP safely', async () => {
  // Synthetic harmless MZ header bytes (NOT malware!)
  const fakeExeB64 = Buffer.from('MZ\x90\x00FAKE_TEST_BYTES_ONLY').toString('base64')
  const a1 = await attachments.analyzeSingleAttachment({
    id: 'att-1',
    filename: 'invoice.pdf.exe',
    declaredMime: 'application/pdf',
    encoding: 'base64',
    rawContent: fakeExeB64,
  })
  assert.equal(a1.detectedType, 'application/x-dosexec')
  assert.ok(a1.findings.some(f => f.code === 'mime-type-mismatch'))
  assert.ok(a1.findings.some(f => f.code === 'double-extension'))
  assert.ok(a1.sha256 && a1.sha256.length === 64)

  // RTLO Unicode filename spoof
  const a2 = await attachments.analyzeSingleAttachment({
    id: 'att-2',
    filename: 'report\u202Efdp.js',
    declaredMime: 'text/plain',
    encoding: '7bit',
    rawContent: 'safe text',
  })
  assert.ok(a2.findings.some(f => f.code === 'bidi-override'))

  // Minimal synthetic ZIP local header with general-purpose encrypted flag bit (0x01)
  const zipHeader = Buffer.alloc(36)
  zipHeader.writeUInt32LE(0x04034b50, 0)
  zipHeader.writeUInt16LE(0x0001, 6) // encrypted bit
  zipHeader.writeUInt16LE(6, 26)
  zipHeader.write('a.docx', 30)
  const zMeta = attachments.inspectZipMetadata(new Uint8Array(zipHeader))
  assert.equal(zMeta.encrypted, true)
  assert.equal(zMeta.entries, 1)

  // Malformed base64 does not crash
  const bad = await attachments.analyzeSingleAttachment({
    id: 'att-3', filename: 'broken.bin', declaredMime: 'application/octet-stream', encoding: 'base64', rawContent: '!!!NOTBASE64!!!',
  })
  assert.ok(bad.findings.some(f => f.code === 'malformed-base64'))
})

// ---------- Phase 6: Phishing Campaign Correlation ----------
test('Correlates strong shared indicators and ignores common public providers alone', async () => {
  const raw1 = 'From: help@phish-kit.example\nMessage-ID: <m1@kit>\n\nVisit https://phish-kit.example/login'
  const raw2 = 'From: support@other.example\nMessage-ID: <m2@other>\n\nVisit https://phish-kit.example/login'
  const r1 = await engine.buildForensicReportV2({ rawSource: raw1, legacyCase: makeLegacy(raw1, 1), acquisitionMethod: 'paste-text' })
  const r2 = await engine.buildForensicReportV2({ rawSource: raw2, legacyCase: makeLegacy(raw2, 2), acquisitionMethod: 'paste-text' })
  const links = campaign.correlateReport(r1, [r1, r2])
  assert.equal(links.length, 1)
  assert.equal(links[0].strength, 'strong')

  // Unrelated cases sharing only gmail.com must NOT auto-link
  const g1 = 'From: alice@gmail.com\n\nLunch tomorrow?'
  const g2 = 'From: bob@gmail.com\n\nFlight itinerary'
  const gr1 = await engine.buildForensicReportV2({ rawSource: g1, legacyCase: makeLegacy(g1, 3), acquisitionMethod: 'paste-text' })
  const gr2 = await engine.buildForensicReportV2({ rawSource: g2, legacyCase: makeLegacy(g2, 4), acquisitionMethod: 'paste-text' })
  assert.equal(campaign.correlateReport(gr1, [gr1, gr2]).length, 0)
})

// ---------- Phase 7: Digital Evidence Chain of Custody ----------
test('Verifies original file bytes, report integrity, and tamper-evident custody chain', async () => {
  const fileBytes = new TextEncoder().encode('From: test@campus.example\nSubject: Original\n\nBody')
  const origHash = await custody.sha256Bytes(fileBytes)
  const raw = new TextDecoder().decode(fileBytes)
  const v2 = await engine.buildForensicReportV2({
    rawSource: raw,
    legacyCase: makeLegacy(raw, 1, origHash),
    acquisitionMethod: 'file-upload',
    originalFilename: 'orig.eml',
    originalSizeBytes: fileBytes.byteLength,
  })
  assert.equal((await custody.verifyEvidenceBytes(v2.evidence, fileBytes)).ok, true)
  assert.equal((await custody.verifyEvidenceBytes(v2.evidence, new TextEncoder().encode('MODIFIED'))).ok, false)

  assert.equal((await custody.verifyReportIntegrity(v2)).ok, true)
  assert.equal((await custody.verifyReportIntegrity({ ...v2, subject: 'TAMPERED' })).ok, false)

  assert.equal((await custody.verifyCustodyChain(v2.custodyChain)).ok, true)
  const brokenChain = v2.custodyChain.map((e, i) => i === 1 ? { ...e, eventType: 'authorized_deletion' } : e)
  assert.equal((await custody.verifyCustodyChain(brokenChain)).ok, false)
})
