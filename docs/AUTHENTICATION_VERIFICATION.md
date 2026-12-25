# Authentication Verification (SPF, DKIM, DMARC, ARC)

- Module: [app/forensics/auth.ts](file:///c:/Users/Rathan.R/OneDrive/Documents/phishing/app/forensics/auth.ts)
- Edge proxy: [supabase/functions/verify-auth/index.ts](file:///c:/Users/Rathan.R/OneDrive/Documents/phishing/supabase/functions/verify-auth/index.ts)

## Core Distinction
Every protocol exposes **both** `reportedStatus` (untrusted claim parsed from `Authentication-Results`) and `verifiedStatus` (result of live DNS + cryptographic validation). Forged `Authentication-Results` headers **never** produce `verified-pass`.

## Capabilities
- **DKIM (`verifyDkimSignature`):** Real RFC 6376 `relaxed/relaxed` and `simple/simple` canonicalization, SHA-256 body hash (`bh=`) verification, and Web Crypto `RSASSA-PKCS1-v1_5` (`rsa-sha256`) public key verification against `<selector>._domainkey.<domain>` TXT records. Tested with a real RSA-2048 keypair (`tests/forensics.test.cjs`).
- **SPF (`verifySpf`):** RFC 7208 IPv4 **and IPv6** CIDR matching, `include:` / `redirect=` recursion, qualifiers (`+`, `-`, `~`, `?`), and strict **10-DNS-lookup `permerror` cap**.
- **DMARC (`verifyDmarc`):** RFC 7489 relaxed/strict alignment with a curated multi-label public suffix helper (`co.uk`, `ac.in`, `gov.in`, `com.au`, etc.). Policy existence alone never passes DMARC.
- **ARC:** Detects `ARC-Seal`, `ARC-Message-Signature`, and `ARC-Authentication-Results` headers and marks validation as `unsupported` (reported only).

## Limitations
- DNS records reflect **current** state, not delivery-time state.
- Historical SPF requires trustworthy connecting-client IP from the receiving MTA; pasted headers can be forged.
- `ed25519-sha256` DKIM, `a/mx/ptr/exists` SPF mechanisms, and cryptographic ARC chain verification are not yet implemented.
- Full Public Suffix List (PSL) should be refreshed periodically for production deployments.
