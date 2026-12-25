# Attachment Forensics, Campaign Correlation, Custody & Security

## Static Attachment Forensics (`app/forensics/attachments.ts`)
- **Zero execution:** Attachments are never executed, opened, rendered, decompressed, or uploaded.
- **Bounded limits:** Max `25` attachments, `2 MB` decoded per file, `8 MB` total, `100` ZIP local headers.
- **Magic-byte detection:** PE/MZ, ELF, Mach-O, PDF, ZIP, RAR, 7z, GZIP, OLE, PNG, JPEG, GIF, WebP, SVG, HTML, XML, script shebangs.
- **Anomaly checks:** MIME/type mismatch, double extensions, Unicode bidi/RTLO spoofing, padded whitespace, macro-enabled Office extensions and `vbaProject.bin` ZIP entries, encrypted ZIP/PDF flags, PDF `/JavaScript` / `/Launch` tokens, suspicious compression ratio guards, and Web Crypto SHA-256 hashing.

## Phishing Campaign Correlation (`app/forensics/campaign.ts`)
- **Strong indicators:** Shared attachment SHA-256, identical `Message-ID`, exact sanitized URL (non-common domain), shared non-common sender/reply/link domain.
- **Moderate indicators:** Shared public relay IP.
- **Weak indicators (never link alone):** Common public providers (`gmail.com`, `outlook.com`, `yahoo.com`, `cloudflare.net`, `googleapis.com`, etc.) and common DNS IPs (`8.8.8.8`, `1.1.1.1`).
- Supports `pending`, `confirmed`, and `rejected` analyst review decisions and temporal/Jaccard context.
- Persistent storage schema defined in `public.campaigns` and `public.campaign_cases` (`202612240001_forensics_v2.sql`).

## Digital Evidence Chain of Custody (`app/forensics/custody.ts`)
- Distinguishes `file-upload` (original bytes preserved with SHA-256) from `paste-text` / `demo-fixture` (no original-file hash).
- Deterministic sorted-key canonical JSON serialization + SHA-256 report fingerprint (`verifyReportIntegrity`).
- Hash-chained `CustodyEvent` log (`prevHash → entryHash`) with `verifyCustodyChain` and explicit `timestampSource` (`client-reported` vs `server-generated`).
- **Threat model limitation:** Client-side hash chains detect casual/accidental edits in exported JSON. Even database append-only grants (`SELECT`/`INSERT` only on `public.evidence_events`) do not stop a database superuser or establish legal admissibility without WORM storage and hardware-backed signing keys.

## Security & Privacy Summary (`SECURITY.md`)
- XSS/HTML/SVG injection avoided by rendering untrusted bodies/headers strictly inside `<pre>` text nodes and never using `dangerouslySetInnerHTML`.
- Strict HTTP headers in `scripts/serve.cjs`: `nosniff`, `no-referrer`, `X-Frame-Options: DENY`.
- Composite same-owner foreign keys + owner RLS across all 10 v2 tables; zero `anon` privileges.
- No third-party API keys or signing keys in frontend bundles or `.env.local`.
