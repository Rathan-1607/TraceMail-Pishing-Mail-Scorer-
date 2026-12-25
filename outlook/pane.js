import {buildForensicReportV2} from './forensics/engine'
import {
  loadBrowserModelArtifact, runLocalInference, extractStructuredFeatures,
  fuseEvidenceScores, createFallbackMlResult,
} from './forensics/ml'

const byId = id => document.getElementById(id)
const status = byId('status')
const retry = byId('retry')
const report = byId('report')
const limit = 2 * 1024 * 1024
let active

// Only render message-derived values as text. Never load remote message resources.
function element(tag, text) {
  const node = document.createElement(tag)
  node.textContent = text
  return node
}

function render(result) {
  const {score, subject, from, findings, ml, hops, auth, warnings} = result
  byId('subject').textContent = subject || '(No subject)'
  byId('sender').textContent = from || 'Sender unavailable'
  byId('risk').textContent = String(score.combinedRisk)
  byId('verdict').textContent = score.verdict
  report.style.setProperty('--score', score.combinedRisk >= 65 ? '#d95063' : score.combinedRisk >= 25 ? '#ba7314' : 'var(--purple)')
  document.querySelector('meter').value = score.combinedRisk
  byId('advice').textContent = score.combinedRisk >= 65
    ? 'Avoid links and attachments. Report this email to your security team.'
    : 'Verify unexpected requests through a trusted channel. The score is experimental.'
  const evidence = byId('findings')
  evidence.replaceChildren()
  for (const finding of findings) {
    if (!ml.fallbackUsed && finding.ruleVersion === 'legacy-nb-1.0') continue
    const row = element('details', '')
    row.append(element('summary', finding.title), element('p', finding.detail))
    evidence.append(row)
  }
  if (score.mlContribution) evidence.append(element('p', 'The local model added ' + score.mlContribution + ' points.'))
  if (!evidence.childElementCount) evidence.append(element('p', 'No scoring signals found.'))
  byId('warnings').textContent = [...warnings, ...(ml.fallbackUsed ? ['Model unavailable. Showing rule-based results.'] : [])].join(' · ')
  const protocols = byId('auth')
  protocols.replaceChildren()
  for (const key of ['spf','dkim','dmarc']) {
    protocols.append(element('dt', key.toUpperCase()), element('dd', auth.reportedRaw[key] || 'unknown'))
  }
  const route = byId('route')
  route.replaceChildren()
  for (const hop of hops) {
    const row = element('li', hop.host)
    row.append(element('span', [hop.ip, hop.code, hop.time].filter(Boolean).join(' · ')))
    route.append(row)
  }
  byId('routeNote').textContent = hops.length
    ? 'Received headers can be forged. Countries describe relays and are approximate.'
    : 'No Received headers found.'
  report.hidden = false
  status.hidden = true
}

function clearScan() {
  if (active) {
    clearTimeout(active.timeout)
    active.worker?.terminate()
    active = null
  }
  report.hidden = true
  for (const id of ['subject','sender','findings','auth','route','warnings','verdict','risk','advice','routeNote']) byId(id).replaceChildren()
  document.querySelector('meter').value = 0
  status.hidden = false
}

function notice(message, canRetry = true) {
  clearScan()
  status.textContent = message
  retry.hidden = !canRetry
}

function current(scan) {
  if (active !== scan) return false
  if (scan.id !== Office.context.mailbox.item?.itemId) {
    notice('The selected message changed. Analyze the current email to continue.')
    return false
  }
  return true
}

async function analyze(scan, encoded) {
  if (!current(scan)) return
  if (typeof encoded !== 'string' || !encoded.trim()) throw Error()
  if (encoded.length > Math.ceil(limit / 3) * 4) return tooLarge()
  const binary = atob(encoded)
  if (binary.length > limit) return tooLarge()
  const bytes = Uint8Array.from(binary, char => char.charCodeAt(0))
  const raw = new TextDecoder().decode(bytes)
  if (!raw.trim() || raw.includes('\0')) throw Error()
  const hash = await crypto.subtle.digest('SHA-256', bytes)
  const digest = Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, '0')).join('')
  if (!current(scan)) return
  const worker = scan.worker = new Worker('/analyzer.js')
  worker.onerror = () => {
    if (current(scan)) notice('The local analyzer could not start. Restart the Outlook server and retry.')
  }
  worker.onmessage = async ({data}) => {
    if (!current(scan)) return
    if (data.stage) {
      status.textContent = data.stage + '…'
      return
    }
    worker.terminate()
    if (data.error) return notice(data.error)
    try {
      status.textContent = 'Checking attachments and scoring…'
      const item = {...data.result, id: 1}
      const v2 = await buildForensicReportV2({
        rawSource: raw, legacyCase: item, acquisitionMethod: 'file-upload',
        originalFilename: 'outlook.eml', originalSizeBytes: bytes.length, actorId: 'outlook-addin',
      })
      const model = await loadBrowserModelArtifact()
      v2.ml = model
        ? runLocalInference(model, item.subject + ' ' + item.body, extractStructuredFeatures(v2, item.body))
        : createFallbackMlResult('Model unavailable or failed integrity verification.')
      v2.score = fuseEvidenceScores(v2, v2.ml)
      if (!current(scan)) return
      clearTimeout(scan.timeout)
      render(v2)
      active = null
      retry.hidden = false
    } catch {
      if (current(scan)) notice('Analysis could not finish. Try again or open the .eml in TraceMail.')
    }
  }
  worker.postMessage({raw, digest, demo:false})
}

function tooLarge() {
  notice('This message exceeds the 2 MB limit. For a partial check, paste a smaller excerpt in the main TraceMail app.', false)
}

function start() {
  clearScan()
  retry.hidden = true
  const item = Office.context.mailbox.item
  if (!item) return notice('Open an email in Outlook and try again.')
  if (!Office.context.requirements.isSetSupported('Mailbox','1.14') || typeof item.getAsFileAsync !== 'function') {
    return notice('This Outlook version cannot read the original email. Try Outlook on the web or use New analysis in TraceMail to open an .eml file.', false)
  }
  status.textContent = 'Reading the selected email…'
  const scan = active = {id:item.itemId}
  scan.timeout = setTimeout(() => {
    if (current(scan)) notice('The analysis timed out. Try again or open the .eml in TraceMail.')
  }, 30000)
  try {
    item.getAsFileAsync(result => {
      if (!current(scan)) return
      if (result.status !== Office.AsyncResultStatus.Succeeded) {
        return notice('Outlook could not provide this email. Check access to the message and try again.')
      }
      analyze(scan, result.value).catch(() => {
        if (current(scan)) notice('Outlook returned unreadable message data. Try again or use the original .eml.')
      })
    })
  } catch {
    notice('Outlook could not read the message. Reopen it and try again.')
  }
}

retry.onclick = start
window.addEventListener('pagehide', clearScan)
const startup = setTimeout(() => notice('Outlook did not respond. Reopen TraceMail from an email in Outlook.', false), 15000)
async function connect() {
  const info = await Office.onReady()
  clearTimeout(startup)
  if (info.host !== Office.HostType.Outlook) return notice('Open a message in Outlook and choose Apps → TraceMail.', false)
  const mailbox = Office.context.mailbox
  // This pane isn't pinnable. Some Outlook clients only allow ItemChanged
  // registration for pinned panes. Recheck the item ID on each callback too.
  try {
    mailbox.addHandlerAsync(Office.EventType.ItemChanged, () => {
      notice('The selected email changed. Click below to analyze it.')
    }, () => {})
  } catch {
    // Older clients still get the capability check and manual upload guidance.
  }
  start()
}
connect().catch(() => notice('Unable to connect to Outlook. Check that Office.js is available and reopen the panel.', false))
  .finally(() => clearTimeout(startup))
