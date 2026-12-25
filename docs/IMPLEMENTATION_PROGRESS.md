# TraceMail (SIH26106) — Implementation Progress

Last updated: 2026-12-24 (IST)

## Hosted Deployment & Live Verification Status

| Component | Target | Status |
| --- | --- | --- |
| Hosted Supabase project | `TraceMail` (`kleywejriqdysxrgexyq`, `ap-south-1` Mumbai, Postgres `17.12.0.010`) | **Implemented, deployed and live-verified** |
| Legacy v1 migration | `20261222000158` (`tracemail_private_vault`) | **Preserved untouched** (`public.reports` intact, `0` rows) |
| Forensics v2 migration | `202612240001_forensics_v2` (10 tables) | **Implemented, deployed and live-verified** (all 11 tables RLS enabled, `anon_select: false`, `evidence_events` append-only) |
| Edge Function `threat-intel` | `a234f72e-e312-48f0-adcd-6dba5984aaac` (v2, `verify_jwt: true`) | **Implemented, deployed and live-verified** (`401` unauth, CORS allowlist verified; Verisign RDAP active; paid/keyed APIs awaiting secrets) |
| Edge Function `verify-auth` | `e4463fc9-3682-45f9-b7e6-ee347225d162` (v1, `verify_jwt: true`) | **Implemented, deployed and live-verified** (`401` unauth, CORS allowlist verified) |
| Auth Verification Engine | `app/forensics/auth.ts` (IPv4 + IPv6 SPF, RSA-2048 DKIM, DMARC PSL) | **Implemented and locally verified** |
| Static Attachment Forensics | `app/forensics/attachments.ts` + `Attachments` tab | **Implemented and locally verified** |
| Campaign Correlation | `app/forensics/campaign.ts` + `public.campaigns` / `campaign_cases` | **Implemented, deployed and locally verified** |
| Digital Evidence Custody | `app/forensics/custody.ts` + `public.evidence_records` / `evidence_events` | **Implemented, deployed and locally verified** (client hash chain + DB append-only; WORM/server signing not deployed) |
| ML Pipeline & Local Inference | `ml/train.cjs` + `app/forensics/ml.ts` (`tm-logreg-tfidf-1.0.0`) | **Implemented and locally verified** *(synthetic benchmark only — not production accuracy)* |

## Security Verification (Live Mumbai Project)
- Anonymous REST queries against **all 11 tables** returned HTTP `401`.
- Private `case-reports` Storage bucket hidden from anonymous listing (`true`).
- Both Edge Functions returned HTTP `401` without JWT, `204` with `Access-Control-Allow-Origin: http://127.0.0.1:4320` on valid preflight, and omitted CORS header for `https://evil.example`.
- `out/` frontend bundle scan found **zero** server secret keys (`sb_secret_` match was `@supabase/supabase-js` prefix check code).
- Supabase Security Advisor: 1 `WARN` — **Leaked Password Protection Disabled** (toggle in Dashboard → Auth → Password Security).

## Remaining Actions Requiring User Credentials / Decisions
1. **Optional Threat Intel API keys** (set via `supabase secrets set` or Dashboard → Edge Functions → Secrets):
   - `VIRUSTOTAL_API_KEY` — register at https://www.virustotal.com/gui/join-us
   - `ABUSEIPDB_API_KEY` — register at https://www.abuseipdb.com/register
   - `OTX_API_KEY` — register at https://otx.alienvault.com/
   - `URLHAUS_AUTH_KEY` — register at https://auth.abuse.ch/
2. **Real-world ML dataset:** `spamassassin.apache.org/old/publiccorpus/` is reachable (HTTP `200`) for ham & non-phishing spam, and needs paired licensed phishing mail (e.g., Nazario / academic phishing corpus) before claiming real-world phishing accuracy.
3. **Authenticated 2-user E2E test:** Requires two real/test Supabase Auth user sessions (no test account credentials are stored in the repo).
4. **Supabase Auth setting:** Enable Leaked Password Protection in the Supabase Dashboard.
5. **Server-side signing / WORM storage:** Required if legally immutable chain-of-custody attestation is needed.
