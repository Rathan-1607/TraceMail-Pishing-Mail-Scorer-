// Safe static attachment forensics.
// NEVER executes attachments, enables macros, renders active content, or uploads bytes externally.

import type { AttachmentEvidence, AttachmentFinding } from './schema'

export const MAX_ATTACHMENTS = 25
export const MAX_DECODED_BYTES = 2 * 1024 * 1024 // 2 MB per attachment cap
export const MAX_TOTAL_ATTACHMENT_BYTES = 8 * 1024 * 1024 // 8 MB total cap
export const MAX_ARCHIVE_ENTRIES = 100

const EXECUTABLE_EXT = /\.(exe|dll|msi|scr|com|pif|bat|cmd|ps1|vbs|vbe|js|jse|wsf|wsh|hta|lnk|jar|app|sh|cpl|reg)$/i
const MACRO_EXT = /\.(docm|xlsm|pptm|dotm|xltm|potm|xlam|ppam)$/i
const ARCHIVE_EXT = /\.(zip|rar|7z|tar|gz|bz2|xz|iso|img|cab)$/i
const BIDI_CHARS = /[\u202A-\u202E\u2066-\u2069\u200E\u200F]/
const DOUBLE_EXT = /\.(pdf|docx?|xlsx?|pptx?|txt|jpe?g|png|gif|csv)\.(exe|scr|bat|cmd|vbs|js|hta|lnk|ps1|msi|com|pif|zip|jar|docm|xlsm)$/i

async function sha256Hex(bytes: Uint8Array): Promise<string | null> {
  try {
    const sub = globalThis.crypto?.subtle
    if (!sub) return null
    const copy = new Uint8Array(bytes.byteLength)
    copy.set(bytes)
    const digest = await sub.digest('SHA-256', copy)
    return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('')
  } catch {
    return null
  }
}

export function decodeBase64Bounded(input: string, maxBytes = MAX_DECODED_BYTES): {
  bytes: Uint8Array
  truncated: boolean
  malformed: boolean
} {
  const cleaned = input.replace(/\s+/g, '')
  if (!cleaned) return { bytes: new Uint8Array(0), truncated: false, malformed: false }
  const maxChars = Math.ceil((maxBytes / 3) * 4) + 4
  const truncated = cleaned.length > maxChars
  const slice = truncated ? cleaned.slice(0, maxChars - (maxChars % 4)) : cleaned
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(slice)) {
    return { bytes: new Uint8Array(0), truncated: false, malformed: true }
  }
  try {
    if (typeof atob === 'function') {
      const bin = atob(slice)
      const len = Math.min(bin.length, maxBytes)
      const out = new Uint8Array(len)
      for (let i = 0; i < len; i++) out[i] = bin.charCodeAt(i)
      return { bytes: out, truncated: truncated || bin.length > maxBytes, malformed: false }
    }
    // Node fallback
    const buf = Buffer.from(slice, 'base64')
    const out = new Uint8Array(buf.buffer, buf.byteOffset, Math.min(buf.length, maxBytes))
    return { bytes: new Uint8Array(out), truncated: truncated || buf.length > maxBytes, malformed: false }
  } catch {
    return { bytes: new Uint8Array(0), truncated: false, malformed: true }
  }
}

export function decodeQuotedPrintableBytes(input: string, maxBytes = MAX_DECODED_BYTES): {
  bytes: Uint8Array
  truncated: boolean
} {
  const unfolded = input.replace(/=\r?\n/g, '')
  const out: number[] = []
  let truncated = false
  for (let i = 0; i < unfolded.length; i++) {
    if (out.length >= maxBytes) { truncated = true; break }
    if (unfolded[i] === '=' && /^[0-9a-f]{2}$/i.test(unfolded.slice(i + 1, i + 3))) {
      out.push(parseInt(unfolded.slice(i + 1, i + 3), 16))
      i += 2
    } else {
      const code = unfolded.charCodeAt(i)
      if (code < 128) out.push(code)
      else {
        const enc = new TextEncoder().encode(unfolded[i])
        for (const b of enc) {
          if (out.length >= maxBytes) { truncated = true; break }
          out.push(b)
        }
      }
    }
  }
  return { bytes: new Uint8Array(out), truncated }
}

/** Detect common file types via magic bytes only (no execution or decompression). */
export function detectMagicType(bytes: Uint8Array): string {
  if (bytes.length === 0) return 'empty'
  const h = (offset: number) => bytes[offset] ?? -1
  const ascii = (start: number, len: number) =>
    String.fromCharCode(...bytes.slice(start, start + len))

  if (h(0) === 0x4d && h(1) === 0x5a) return 'application/x-dosexec' // PE/MZ executable
  if (h(0) === 0x7f && h(1) === 0x45 && h(2) === 0x4c && h(3) === 0x46) return 'application/x-elf'
  if ((h(0) === 0xfe && h(1) === 0xed && h(2) === 0xfa && (h(3) === 0xce || h(3) === 0xcf)) ||
      (h(0) === 0xcf && h(1) === 0xfa && h(2) === 0xed && h(3) === 0xfe)) return 'application/x-mach-binary'
  if (ascii(0, 5) === '%PDF-') return 'application/pdf'
  if (h(0) === 0x50 && h(1) === 0x4b && (h(2) === 0x03 || h(2) === 0x05 || h(2) === 0x07)) return 'application/zip'
  if (ascii(0, 6) === 'Rar!\x1a\x07') return 'application/x-rar-compressed'
  if (h(0) === 0x37 && h(1) === 0x7a && h(2) === 0xbc && h(3) === 0xaf && h(4) === 0x27 && h(5) === 0x1c) return 'application/x-7z-compressed'
  if (h(0) === 0x1f && h(1) === 0x8b) return 'application/gzip'
  if (h(0) === 0xd0 && h(1) === 0xcf && h(2) === 0x11 && h(3) === 0xe0) return 'application/x-ole-storage' // legacy DOC/XLS/PPT/MSI
  if (h(0) === 0x89 && h(1) === 0x50 && h(2) === 0x4e && h(3) === 0x47) return 'image/png'
  if (h(0) === 0xff && h(1) === 0xd8 && h(2) === 0xff) return 'image/jpeg'
  if (ascii(0, 6) === 'GIF87a' || ascii(0, 6) === 'GIF89a') return 'image/gif'
  if (ascii(0, 4) === 'RIFF' && ascii(8, 4) === 'WEBP') return 'image/webp'
  if (ascii(0, 2) === '#!') return 'text/x-script'
  // Check printable UTF-8 text heuristic (first 512 bytes)
  const sample = bytes.slice(0, Math.min(512, bytes.length))
  let control = 0
  for (const b of sample) {
    if (b === 0) return 'application/octet-stream'
    if (b < 0x09 || (b > 0x0d && b < 0x20)) control++
  }
  if (control === 0) {
    const head = new TextDecoder('utf-8', { fatal: false }).decode(sample).trimStart().toLowerCase()
    if (head.startsWith('<!doctype html') || head.startsWith('<html') || head.startsWith('<script')) return 'text/html'
    if (head.startsWith('<svg') || (head.startsWith('<?xml') && head.includes('<svg'))) return 'image/svg+xml'
    if (head.startsWith('<?xml')) return 'application/xml'
    return 'text/plain'
  }
  return 'application/octet-stream'
}

/** Inspect local ZIP headers ONLY (no decompression!) for encryption flag and entry count. */
export function inspectZipMetadata(bytes: Uint8Array): {
  entries: number
  encrypted: boolean
  hasMacroEntry: boolean
  limitHit: boolean
  suspiciousRatio: boolean
} {
  let offset = 0
  let entries = 0
  let encrypted = false
  let hasMacroEntry = false
  let limitHit = false
  let suspiciousRatio = false
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)

  while (offset + 30 <= bytes.length) {
    const sig = dv.getUint32(offset, true)
    if (sig !== 0x04034b50) break // Local file header signature
    if (entries >= MAX_ARCHIVE_ENTRIES) { limitHit = true; break }
    entries++
    const flags = dv.getUint16(offset + 6, true)
    const compSize = dv.getUint32(offset + 18, true)
    const uncompSize = dv.getUint32(offset + 22, true)
    const nameLen = dv.getUint16(offset + 26, true)
    const extraLen = dv.getUint16(offset + 28, true)
    if ((flags & 0x01) !== 0) encrypted = true
    if (compSize > 0 && uncompSize / compSize > 100 && uncompSize > 50 * 1024 * 1024) {
      suspiciousRatio = true
    }
    const nameStart = offset + 30
    const nameEnd = nameStart + nameLen
    if (nameEnd > bytes.length) break
    const name = new TextDecoder('utf-8', { fatal: false }).decode(bytes.slice(nameStart, nameEnd))
    if (/vbaproject\.bin$/i.test(name)) hasMacroEntry = true
    const next = nameEnd + extraLen + compSize
    if (next <= offset) break
    offset = next
  }
  return { entries, encrypted, hasMacroEntry, limitHit, suspiciousRatio }
}

/** Extract harmless ASCII metadata hints from PDF headers without parsing scripts. */
export function inspectPdfMetadata(bytes: Uint8Array): Record<string, string> {
  const head = new TextDecoder('latin1').decode(bytes.slice(0, Math.min(32768, bytes.length)))
  const meta: Record<string, string> = {}
  const ver = /^%PDF-(\d+\.\d+)/.exec(head)?.[1]
  if (ver) meta.pdfVersion = ver
  if (/\/JavaScript\b|\/JS\b/.test(head)) meta.containsJsToken = 'true'
  if (/\/OpenAction\b|\/AA\b/.test(head)) meta.containsAutoActionToken = 'true'
  if (/\/Launch\b/.test(head)) meta.containsLaunchToken = 'true'
  if (/\/Encrypt\b/.test(head)) meta.encrypted = 'true'
  const producer = /\/Producer\s*\(([^()]{1,120})\)/.exec(head)?.[1]
  if (producer) meta.producer = producer.replace(/[^\x20-\x7e]/g, '').slice(0, 80)
  return meta
}

function typesCompatible(declared: string, detected: string): boolean {
  const d = declared.split(';')[0].trim().toLowerCase()
  if (!d || d === 'application/octet-stream' || detected === 'application/octet-stream' || detected === 'empty') return true
  if (d === detected) return true
  // OOXML containers are ZIP files underneath
  if (detected === 'application/zip' && /openxmlformats|ms-office|epub|vnd\.oasis\.opendocument|java-archive/i.test(d)) return true
  if (detected === 'application/x-ole-storage' && /msword|ms-excel|ms-powerpoint|x-msi/i.test(d)) return true
  if (detected === 'text/plain' && /^(text\/|application\/(json|xml|csv|javascript))/i.test(d)) return true
  if (detected === 'application/xml' && /(xml|svg)/i.test(d)) return true
  if (detected === 'image/svg+xml' && /svg|xml/i.test(d)) return true
  return false
}

export async function analyzeSingleAttachment(params: {
  id: string
  filename: string
  declaredMime: string
  encoding: string
  rawContent: string
  remainingBudget?: number
}): Promise<AttachmentEvidence> {
  const findings: AttachmentFinding[] = []
  const metadata: Record<string, string> = {}
  const budget = Math.min(MAX_DECODED_BYTES, Math.max(0, params.remainingBudget ?? MAX_DECODED_BYTES))
  const declaredMime = (params.declaredMime || 'application/octet-stream').split(';')[0].trim().toLowerCase()
  const enc = (params.encoding || '7bit').trim().toLowerCase()
  const filename = (params.filename || 'unnamed').slice(0, 260)
  const extMatch = /(\.[a-z0-9]{1,12})$/i.exec(filename.replace(/[\u202A-\u202E\u2066-\u2069]/g, ''))
  const extension = extMatch ? extMatch[1].toLowerCase() : ''

  let bytes: Uint8Array
  let truncated = false
  if (enc === 'base64') {
    const r = decodeBase64Bounded(params.rawContent, budget)
    bytes = r.bytes
    truncated = r.truncated
    if (r.malformed) findings.push({ code: 'malformed-base64', severity: 'low', detail: 'Attachment base64 body could not be cleanly decoded.' })
  } else if (enc === 'quoted-printable') {
    const r = decodeQuotedPrintableBytes(params.rawContent, budget)
    bytes = r.bytes
    truncated = r.truncated
  } else {
    const encoded = new TextEncoder().encode(params.rawContent)
    truncated = encoded.byteLength > budget
    bytes = encoded.slice(0, budget)
  }

  if (truncated) {
    findings.push({ code: 'oversized-part', severity: 'medium', detail: `Attachment exceeded bounded decoding limit (${budget} bytes) and was truncated for safe inspection.` })
  }

  const detectedType = detectMagicType(bytes)
  const sha256 = truncated ? null : await sha256Hex(bytes)

  // Filename anomaly checks
  if (BIDI_CHARS.test(filename)) {
    findings.push({ code: 'bidi-override', severity: 'high', detail: 'Filename contains Unicode bidirectional control characters that can disguise its real extension.' })
  }
  if (DOUBLE_EXT.test(filename)) {
    findings.push({ code: 'double-extension', severity: 'high', detail: 'Filename uses a double extension commonly used to disguise executable or archive files.' })
  }
  if (EXECUTABLE_EXT.test(filename)) {
    findings.push({ code: 'executable-type', severity: 'high', detail: `Filename extension (${extension}) suggests executable or script content. Never run untrusted attachments.` })
  } else if (MACRO_EXT.test(filename)) {
    findings.push({ code: 'macro-enabled', severity: 'high', detail: `Filename extension (${extension}) indicates a macro-enabled Office document. Files were not opened.` })
  }
  if (/\s{5,}\./.test(filename)) {
    findings.push({ code: 'suspicious-filename', severity: 'medium', detail: 'Filename contains padded whitespace before its extension.' })
  }

  // Magic-byte vs declared MIME mismatch
  if (!typesCompatible(declaredMime, detectedType)) {
    const sev = detectedType === 'application/x-dosexec' || detectedType === 'application/x-elf' ? 'critical' : 'high'
    findings.push({
      code: 'mime-type-mismatch',
      severity: sev,
      detail: `Declared MIME type (${declaredMime}) does not match detected magic-byte file type (${detectedType}).`,
    })
  }
  if ((detectedType === 'application/x-dosexec' || detectedType === 'application/x-elf' || detectedType === 'application/x-mach-binary') &&
      !EXECUTABLE_EXT.test(filename)) {
    findings.push({
      code: 'executable-type',
      severity: 'critical',
      detail: `Binary content (${detectedType}) is disguised under a non-executable filename extension (${extension || 'none'}).`,
    })
  }

  let encrypted = false
  if (detectedType === 'application/zip') {
    const z = inspectZipMetadata(bytes)
    metadata.zipEntries = String(z.entries)
    if (z.encrypted) {
      encrypted = true
      findings.push({ code: 'encrypted-archive', severity: 'medium', detail: 'ZIP archive contains encrypted entries; content inspection skipped.' })
    }
    if (z.hasMacroEntry) {
      findings.push({ code: 'macro-enabled', severity: 'high', detail: 'OOXML/ZIP container lists a vbaProject.bin macro stream (not executed).' })
    }
    if (z.limitHit || z.suspiciousRatio) {
      findings.push({ code: 'archive-limit', severity: 'medium', detail: 'Archive reached entry-count or compression-ratio safety guard (decompression not attempted).' })
    }
  } else if (detectedType === 'application/pdf') {
    const pm = inspectPdfMetadata(bytes)
    Object.assign(metadata, pm)
    if (pm.encrypted === 'true') {
      encrypted = true
      findings.push({ code: 'encrypted-archive', severity: 'low', detail: 'PDF contains an /Encrypt dictionary; encrypted streams not inspected.' })
    }
    if (pm.containsJsToken === 'true' || pm.containsLaunchToken === 'true') {
      findings.push({ code: 'suspicious-filename', severity: 'medium', detail: 'PDF header exposes JavaScript or Launch action tokens (static text scan only; not executed).' })
    }
  } else if (detectedType === 'application/x-rar-compressed' || detectedType === 'application/x-7z-compressed') {
    findings.push({ code: 'unsupported-format', severity: 'low', detail: `Static inspection of ${detectedType} internals is not supported.` })
  } else if (ARCHIVE_EXT.test(filename) && detectedType !== 'application/gzip' && detectedType !== 'application/zip') {
    metadata.note = 'Archive extension without matching magic signature.'
  }

  return {
    id: params.id,
    filename,
    declaredMime,
    detectedType,
    extension,
    sizeBytes: bytes.byteLength,
    sha256,
    sha256Available: Boolean(sha256),
    encoding: enc,
    truncated,
    encrypted,
    metadata,
    findings,
    reputationStatus: 'not-checked',
  }
}

/** Walk a normalized MIME message safely and extract bounded attachment metadata + bytes. */
export async function extractAttachmentsFromSource(rawSource: string, maxDepth = 7): Promise<AttachmentEvidence[]> {
  const results: AttachmentEvidence[] = []
  let totalBytes = 0
  let visited = 0

  function splitPart(s: string): { headers: Record<string, string[]>; body: string } {
    const norm = s.replace(/\r\n?/g, '\n')
    const sep = norm.indexOf('\n\n')
    const head = sep < 0 ? norm : norm.slice(0, sep)
    const body = sep < 0 ? '' : norm.slice(sep + 2)
    const headers: Record<string, string[]> = Object.create(null)
    for (const line of head.replace(/\n[ \t]+/g, ' ').split('\n')) {
      const m = /^([\w-]+):[ \t]*(.*)$/.exec(line)
      if (m) (headers[m[1].toLowerCase()] ??= []).push(m[2])
    }
    return { headers, body }
  }

  async function walk(raw: string, depth: number): Promise<void> {
    if (depth > maxDepth || ++visited > 120 || results.length >= MAX_ATTACHMENTS) return
    const { headers, body } = splitPart(raw)
    const ctype = headers['content-type']?.[0] || 'text/plain'
    const disp = headers['content-disposition']?.[0] || ''
    const enc = headers['content-transfer-encoding']?.[0] || '7bit'
    const nameMatch = /(?:file)?name\*?\s*=\s*(?:UTF-8''|"?([^";\n]+))/i.exec(disp + ';' + ctype)
    const rawName = nameMatch?.[1] || ''
    const isAttachment = /^attachment/i.test(disp.trim()) || (Boolean(rawName) && !/^multipart\//i.test(ctype))

    if (isAttachment) {
      const remaining = Math.max(0, MAX_TOTAL_ATTACHMENT_BYTES - totalBytes)
      const ev = await analyzeSingleAttachment({
        id: `att-${results.length + 1}`,
        filename: rawName.trim() || `attachment-${results.length + 1}`,
        declaredMime: ctype,
        encoding: enc,
        rawContent: body,
        remainingBudget: remaining,
      })
      totalBytes += ev.sizeBytes
      results.push(ev)
      return
    }
    if (/^multipart\//i.test(ctype)) {
      const boundary = /boundary\s*=\s*"?([^";\s]+)/i.exec(ctype)?.[1]
      if (!boundary) return
      const parts = body.split('--' + boundary, 102).slice(1)
      for (const part of parts) {
        if (part.startsWith('--') || results.length >= MAX_ATTACHMENTS) break
        await walk(part.replace(/^[ \t]*\r?\n/, ''), depth + 1)
      }
    }
  }

  await walk(rawSource, 0)
  return results
}
