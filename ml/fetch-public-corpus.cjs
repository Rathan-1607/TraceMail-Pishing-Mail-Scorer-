#!/usr/bin/env node
/**
 * Reproducible Apache SpamAssassin Public Corpus fetcher & sanitizer.
 * License: Apache / Public corpus (https://spamassassin.apache.org/old/publiccorpus/)
 *
 * IMPORTANT:
 * - Downloads archives to gitignored `ml/.cache/` (never committed to Git).
 * - Extracts headers + plain text only; NEVER executes attachments or follows links.
 * - SpamAssassin provides `easy_ham` (legitimate) and `spam` (commercial/non-phishing spam).
 *   Do NOT relabel general spam as phishing! Pair with a licensed phishing corpus for full training.
 */
'use strict'

const fs = require('node:fs')
const path = require('node:path')
const { execFileSync } = require('node:child_process')

const CACHE_DIR = path.join(__dirname, '.cache')
const OUT_FILE = path.join(CACHE_DIR, 'spamassassin-sanitized.json')
const BASE = 'https://spamassassin.apache.org/old/publiccorpus/'
const ARCHIVES = [
  { file: '20030228_easy_ham.tar.bz2', dir: 'easy_ham', kind: 'legitimate', groupPrefix: 'sa-ham' },
  { file: '20030228_spam.tar.bz2', dir: 'spam', kind: 'spam', groupPrefix: 'sa-spam' },
]

const MAX_PER_CLASS = 300

async function downloadIfMissing(url, dest) {
  if (fs.existsSync(dest)) return
  const res = await fetch(url, { headers: { 'User-Agent': 'TraceMail-SIH26106-Academic/2.0' }, signal: AbortSignal.timeout(30_000) })
  if (!res.ok) throw new Error(`HTTP ${res.status} fetching ${url}`)
  const buf = Buffer.from(await res.arrayBuffer())
  fs.writeFileSync(dest, buf)
}

function sanitizeMessage(raw) {
  const norm = raw.replace(/\r\n?/g, '\n')
  const sep = norm.indexOf('\n\n')
  const head = sep < 0 ? '' : norm.slice(0, sep)
  const body = (sep < 0 ? norm : norm.slice(sep + 2))
    .replace(/<[^<>]{1,2048}>/g, ' ')
    .replace(/https?:\/\/\S+/gi, ' [url] ')
    .replace(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi, ' [email] ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 1200)
  const subj = (/^Subject:\s*(.*)$/im.exec(head)?.[1] || '').slice(0, 200)
  return `${subj} ${body}`.trim()
}

async function main() {
  fs.mkdirSync(CACHE_DIR, { recursive: true })
  const rows = []
  for (const arc of ARCHIVES) {
    const dest = path.join(CACHE_DIR, arc.file)
    console.log(`Fetching ${arc.file}...`)
    await downloadIfMissing(BASE + arc.file, dest)
    const targetDir = path.join(CACHE_DIR, arc.dir)
    if (!fs.existsSync(targetDir)) {
      execFileSync('tar', ['-xjf', dest, '-C', CACHE_DIR], { stdio: 'inherit' })
    }
    const files = fs.readdirSync(targetDir)
      .filter(f => !f.startsWith('cmds') && fs.statSync(path.join(targetDir, f)).isFile())
      .slice(0, MAX_PER_CLASS)
    files.forEach((f, i) => {
      const raw = fs.readFileSync(path.join(targetDir, f), 'latin1')
      const text = sanitizeMessage(raw)
      if (text.length < 20) return
      rows.push({
        id: `${arc.groupPrefix}-${String(i + 1).padStart(4, '0')}`,
        group: `${arc.groupPrefix}-${Math.floor(i / 25)}`,
        kind: arc.kind,
        label: 0, // Neither easy_ham nor commercial spam is phishing
        text,
        features: {
          replyMismatch: 0,
          authFailCount: 0,
          hasCredentialReq: 0,
          hasUrgency: /\b(urgent|immediately|limited time|act now)\b/i.test(text) ? 1 : 0,
          hasObscuredUrl: 0,
          hasActiveAttachment: 0,
          externalLinkRatio: /\[url\]/.test(text) ? 0.5 : 0,
        },
      })
    })
  }
  fs.writeFileSync(OUT_FILE, JSON.stringify(rows, null, 2))
  console.log(`Saved ${rows.length} sanitized public corpus samples to ${OUT_FILE}`)
  console.log('NOTE: Combine with a licensed phishing email corpus before setting label=1 samples.')
}

main().catch(e => { console.error(e.message); process.exitCode = 1 })
