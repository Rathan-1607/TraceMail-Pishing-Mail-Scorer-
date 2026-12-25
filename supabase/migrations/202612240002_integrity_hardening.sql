-- TraceMail Forensics v2.1 — Server-side Evidence Integrity Hardening.
-- Additive & non-destructive. Uses pgcrypto (already installed v1.3) for server-side SHA-256 hash chaining.
-- Zero paid services or external accounts required.

-- 1. Optional idempotency/replay-protection nonce on evidence_events
alter table public.evidence_events
  add column if not exists client_nonce text check (client_nonce is null or length(client_nonce) between 1 and 128);

create unique index if not exists idx_evidence_events_replay
  on public.evidence_events(investigation_id, event_type, client_nonce)
  where client_nonce is not null;

-- 2. Server-controlled trigger enforcing timestamp, actor identity, prev_hash & SHA-256 entry_hash
create or replace function public.enforce_evidence_event_integrity()
returns trigger
language plpgsql
security invoker
set search_path = public, extensions
as $$
declare
  last_hash text;
  canonical text;
begin
  -- Prevent backdating/forging timestamps or spoofing another actor
  new.occurred_at := now();
  new.actor_id := coalesce(auth.uid(), new.owner_id);

  -- Serialize chain appends per investigation within the transaction
  perform pg_advisory_xact_lock(hashtextextended(new.investigation_id::text, 0));

  select e.entry_hash
    into last_hash
    from public.evidence_events e
   where e.owner_id = new.owner_id
     and e.investigation_id = new.investigation_id
   order by e.occurred_at desc, e.id desc
   limit 1;

  new.prev_hash := last_hash;
  canonical := concat_ws('|',
    coalesce(new.prev_hash, 'GENESIS'),
    new.investigation_id::text,
    coalesce(new.evidence_id::text, ''),
    new.actor_id::text,
    new.event_type,
    to_char(new.occurred_at at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
    coalesce(new.event_metadata::text, '{}')
  );
  new.entry_hash := encode(extensions.digest(convert_to(canonical, 'UTF8'), 'sha256'), 'hex');
  return new;
end;
$$;

revoke execute on function public.enforce_evidence_event_integrity() from public, anon;

drop trigger if exists trg_evidence_event_integrity on public.evidence_events;
create trigger trg_evidence_event_integrity
  before insert on public.evidence_events
  for each row execute function public.enforce_evidence_event_integrity();

-- 3. Automatic server-side updated_at timestamps for mutable tables
create or replace function public.touch_updated_at()
returns trigger
language plpgsql
security invoker
set search_path = public
as $$
begin
  new.updated_at := now();
  return new;
end;
$$;

revoke execute on function public.touch_updated_at() from public, anon;

drop trigger if exists trg_investigations_updated_at on public.investigations;
create trigger trg_investigations_updated_at
  before update on public.investigations
  for each row execute function public.touch_updated_at();

drop trigger if exists trg_campaigns_updated_at on public.campaigns;
create trigger trg_campaigns_updated_at
  before update on public.campaigns
  for each row execute function public.touch_updated_at();

-- 4. Allow zero-key public threat-intelligence feeds in intelligence_results.provider
alter table public.intelligence_results
  drop constraint if exists intelligence_results_provider_check;
alter table public.intelligence_results
  add constraint intelligence_results_provider_check
  check (provider in ('virustotal','abuseipdb','urlhaus','otx','rdap','asn','openphish','phishing-army'));
