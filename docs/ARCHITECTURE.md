# TraceMail Forensics v2 — Architecture

## Design Philosophy
TraceMail extends the existing SIH26106 local-first prototype incrementally without replacing its Next.js static export, Web Worker analyzer, React/Radix UI, Motion/GSAP animations, Three.js globe, React Flow graph, or Supabase private report vault.

## Logical Layers
1. **Input Layer:** `.eml`/`.txt` files (≤ 2 MB), pasted source, or fictional demo fixture (`app/demo.json`).
2. **Local Forensic Engine (`app/forensics/`):**
   - `schema.ts`: Versioned `ForensicReportV2` (`2.0.0`), `ForensicFinding`, and legacy v1 migration (`parseAnyReport`).
   - `engine.ts`: Header/IDN normalization, IPv4/IPv6 classification, URL query-param redaction, bounded parsing, `AbortSignal` cancellation.
   - `attachments.ts`: Safe static MIME attachment inspection (bounded decode, magic-byte check, mismatch/double-extension/RTLO/encrypted-ZIP detection, SHA-256).
   - `auth.ts`: Independent SPF (RFC 7208), DKIM (`rsa-sha256` Web Crypto + RFC 6376 canonicalization), DMARC alignment (RFC 7489 + curated multi-label PSL), and ARC header awareness.
   - `ml.ts`: Local TF-IDF + Logistic Regression hybrid inference (`public/ml-model.json`) with SHA-256 artifact verification and non-double-counting evidence fusion.
   - `custody.ts`: Deterministic canonical JSON, SHA-256 evidence/report fingerprinting, and tamper-evident hash-chained `CustodyEvent` log.
   - `campaign.ts`: Explainable campaign correlation filtering common public providers.
3. **Optional Enrichment Layer (`app/forensics/threatIntel.ts` + Supabase Edge Functions):**
   - `supabase/functions/threat-intel/index.ts`: Authenticated proxy for VirusTotal, AbuseIPDB, RDAP, OTX, and URLhaus (server-side secrets, anti-SSRF allowlist, per-user rate limit, TTL cache, backoff).
   - `supabase/functions/verify-auth/index.ts`: Authenticated DoH TXT lookup proxy for SPF/DKIM/DMARC.
   - Enrichment is **OFF by default** and never transmits raw email bodies, headers, query parameters, or attachment bytes.
4. **Persistent Layer (`supabase/migrations/202612240001_forensics_v2.sql`):**
   - Non-destructive additive schema preserving `public.reports` and private `case-reports` bucket.
   - 10 owner-isolated RLS tables with composite same-owner foreign keys and append-only `evidence_events`.
5. **Output Layer (`app/Evidence.tsx`, `app/Route.tsx`, `app/Globe.tsx`, `app/Graph.tsx`, `app/Cloud.tsx`):**
   - Adds `Attachments` and `Integrity` tabs plus reported-vs-verified authentication distinction.
