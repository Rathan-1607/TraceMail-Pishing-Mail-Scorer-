// Authenticated Supabase Edge Function: `verify-auth`
// Performs strict read-only DNS TXT lookups via Cloudflare DoH for SPF / DKIM / DMARC verification.
// Never accepts arbitrary URLs, IP addresses, or internal hostnames (anti-SSRF).

import { createClient } from 'jsr:@supabase/supabase-js@2'

const DOMAIN_RE = /^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,63}$/i
const ALLOWED_ORIGINS = new Set([
  'http://127.0.0.1:4320',
  'http://localhost:4320',
  'http://localhost:3000',
  'http://127.0.0.1:3000',
])

function corsHeaders(origin: string | null): Record<string, string> {
  const allowed = origin && (ALLOWED_ORIGINS.has(origin) || /^https:\/\/[a-z0-9-]+\.trycloudflare\.com$/i.test(origin))
  return {
    ...(allowed ? { 'Access-Control-Allow-Origin': origin!, 'Vary': 'Origin' } : {}),
    'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
  }
}

function json(status: number, body: Record<string, unknown>, origin: string | null) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json',
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'no-store',
      ...corsHeaders(origin),
    },
  })
}

Deno.serve(async (req: Request) => {
  const origin = req.headers.get('Origin')
  if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: corsHeaders(origin) })
  if (req.method !== 'POST') return json(405, { error: 'method-not-allowed' }, origin)
  const authHeader = req.headers.get('Authorization')
  if (!authHeader) return json(401, { error: 'unauthorized' }, origin)

  const supa = createClient(
    Deno.env.get('SUPABASE_URL') ?? '',
    Deno.env.get('SUPABASE_ANON_KEY') ?? '',
    { global: { headers: { Authorization: authHeader } } },
  )
  const { data: userData, error: userErr } = await supa.auth.getUser()
  if (userErr || !userData.user) return json(401, { error: 'unauthorized' }, origin)

  let body: { domain?: string }
  try {
    body = await req.json()
  } catch {
    return json(400, { error: 'invalid-json' }, origin)
  }

  const domain = (body.domain || '').trim().toLowerCase().replace(/\.$/, '')
  if (!DOMAIN_RE.test(domain) || domain.endsWith('.local') || domain.endsWith('.internal')) {
    return json(400, { status: 'error', records: [] }, origin)
  }

  try {
    const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=TXT`
    const res = await fetch(url, {
      headers: { Accept: 'application/dns-json' },
      signal: AbortSignal.timeout(6000),
    })
    if (!res.ok) return json(200, { status: 'error', records: [] }, origin)
    const data = await res.json() as { Status?: number; Answer?: { type?: number; data?: string }[] }
    if (data.Status === 3) return json(200, { status: 'nxdomain', records: [] }, origin)
    const records = (data.Answer || [])
      .filter(a => a.type === 16 && typeof a.data === 'string')
      .map(a => a.data!.replace(/^"|"$/g, '').replace(/"\s+"/g, ''))
    return json(200, { status: records.length ? 'ok' : 'no-record', records }, origin)
  } catch (e) {
    const timeout = (e as Error)?.name === 'AbortError' || (e as Error)?.name === 'TimeoutError'
    return json(200, { status: timeout ? 'timeout' : 'error', records: [] }, origin)
  }
})
