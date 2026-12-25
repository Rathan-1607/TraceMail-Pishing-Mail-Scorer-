-- TraceMail Forensics v2 — Non-destructive additive migration.
-- Preserves existing public.reports table and case-reports storage bucket completely untouched.
-- Enforces strict owner-scoped RLS and SAME-OWNER composite foreign keys to prevent cross-tenant links.
--
-- Rollback (only if no v2 data must be retained):
--   drop table if exists public.report_versions, public.evidence_events, public.evidence_records,
--     public.campaign_cases, public.campaigns, public.attachment_evidence,
--     public.authentication_verifications, public.intelligence_results,
--     public.threat_indicators, public.investigations cascade;

create table if not exists public.investigations (
  id uuid primary key,
  owner_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  risk_score smallint not null check (risk_score between 0 and 100),
  risk_classification text not null check (risk_classification in ('Likely phishing','Suspicious','Inconclusive','Few signals')),
  report_schema_version text not null default '2.0.0',
  model_version text,
  analysis_engine_version text not null default 'tracemail-engine-2.0.0',
  report_reference text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (id, owner_id)
);

create table if not exists public.threat_indicators (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  investigation_id uuid not null,
  indicator_type text not null check (indicator_type in ('domain','url','ip','sha256','message-id')),
  normalized_value text not null check (length(normalized_value) between 1 and 2048),
  evidence_reference text,
  created_at timestamptz not null default now(),
  unique (id, owner_id),
  foreign key (investigation_id, owner_id) references public.investigations(id, owner_id) on delete cascade
);

create table if not exists public.intelligence_results (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  indicator_id uuid not null,
  provider text not null check (provider in ('virustotal','abuseipdb','urlhaus','otx','rdap','asn','openphish','phishing-army')),
  lookup_status text not null,
  reputation text not null check (reputation in ('clean','suspicious','malicious','unknown')),
  normalized_result jsonb not null default '{}'::jsonb,
  retrieved_at timestamptz not null default now(),
  expires_at timestamptz,
  foreign key (indicator_id, owner_id) references public.threat_indicators(id, owner_id) on delete cascade
);

create table if not exists public.authentication_verifications (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  investigation_id uuid not null,
  protocol text not null check (protocol in ('spf','dkim','dmarc','arc')),
  reported_status text not null,
  verified_status text not null,
  evidence jsonb not null default '{}'::jsonb,
  limitations text[] not null default array[]::text[],
  verified_at timestamptz not null default now(),
  foreign key (investigation_id, owner_id) references public.investigations(id, owner_id) on delete cascade
);

create table if not exists public.attachment_evidence (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  investigation_id uuid not null,
  filename text not null check (length(filename) <= 512),
  declared_mime text not null,
  detected_type text not null,
  size_bytes bigint not null check (size_bytes >= 0),
  sha256 text check (sha256 is null or sha256 ~ '^[0-9a-f]{64}$'),
  findings jsonb not null default '[]'::jsonb,
  created_at timestamptz not null default now(),
  foreign key (investigation_id, owner_id) references public.investigations(id, owner_id) on delete cascade
);

create table if not exists public.campaigns (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  review_status text not null default 'pending' check (review_status in ('pending','confirmed','rejected')),
  confidence_status text not null default 'low' check (confidence_status in ('low','medium','high','indeterminate')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (id, owner_id)
);

create table if not exists public.campaign_cases (
  campaign_id uuid not null,
  investigation_id uuid not null,
  owner_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  correlation_evidence jsonb not null default '[]'::jsonb,
  review_status text not null default 'pending' check (review_status in ('pending','confirmed','rejected')),
  created_at timestamptz not null default now(),
  primary key (campaign_id, investigation_id),
  foreign key (campaign_id, owner_id) references public.campaigns(id, owner_id) on delete cascade,
  foreign key (investigation_id, owner_id) references public.investigations(id, owner_id) on delete cascade
);

create table if not exists public.evidence_records (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  investigation_id uuid not null,
  evidence_type text not null check (evidence_type in ('file-upload','paste-text','demo-fixture','legacy-import')),
  sha256 text check (sha256 is null or sha256 ~ '^[0-9a-f]{64}$'),
  acquisition_method text not null,
  acquired_at timestamptz not null default now(),
  size_bytes bigint not null check (size_bytes >= 0),
  availability_status text not null check (availability_status in ('present-local','metadata-only','unavailable')),
  unique (id, owner_id),
  foreign key (investigation_id, owner_id) references public.investigations(id, owner_id) on delete cascade
);

-- Append-oriented audit log: authenticated users can SELECT and INSERT only (NO UPDATE / NO DELETE).
-- Note: database owners/service_role still retain admin privileges; true immutability requires WORM storage.
create table if not exists public.evidence_events (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  investigation_id uuid not null,
  evidence_id uuid,
  actor_id uuid not null default auth.uid(),
  event_type text not null check (event_type in (
    'evidence_acquired','analysis_executed','reanalysis_executed','report_generated',
    'report_exported','cloud_archived','analyst_review','evidence_verified','authorized_deletion'
  )),
  occurred_at timestamptz not null default now(),
  prev_hash text,
  entry_hash text not null,
  event_metadata jsonb not null default '{}'::jsonb,
  foreign key (investigation_id, owner_id) references public.investigations(id, owner_id) on delete cascade,
  foreign key (evidence_id, owner_id) references public.evidence_records(id, owner_id) on delete set null
);

create table if not exists public.report_versions (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  investigation_id uuid not null,
  version integer not null check (version >= 1),
  storage_reference text not null,
  sha256 text not null check (sha256 ~ '^[0-9a-f]{64}$'),
  schema_version text not null default '2.0.0',
  created_at timestamptz not null default now(),
  unique (investigation_id, version),
  foreign key (investigation_id, owner_id) references public.investigations(id, owner_id) on delete cascade
);

-- Enable RLS and lock down grants on every new user-data table.
do $$
declare
  t text;
  all_tables text[] := array[
    'investigations','threat_indicators','intelligence_results',
    'authentication_verifications','attachment_evidence','campaigns',
    'campaign_cases','evidence_records','evidence_events','report_versions'
  ];
begin
  foreach t in array all_tables loop
    execute format('alter table public.%I enable row level security', t);
    execute format('revoke all on public.%I from anon, authenticated', t);
    execute format('create policy %I on public.%I for select to authenticated using ((select auth.uid()) = owner_id)', t || '_read_own', t);
    execute format('create policy %I on public.%I for insert to authenticated with check ((select auth.uid()) = owner_id)', t || '_insert_own', t);
  end loop;
end $$;

-- Mutable tables (investigations, campaigns, campaign_cases) allow owner-scoped update/delete.
grant select, insert, update, delete on public.investigations, public.campaigns, public.campaign_cases to authenticated;
create policy investigations_update_own on public.investigations for update to authenticated using ((select auth.uid()) = owner_id) with check ((select auth.uid()) = owner_id);
create policy investigations_delete_own on public.investigations for delete to authenticated using ((select auth.uid()) = owner_id);
create policy campaigns_update_own on public.campaigns for update to authenticated using ((select auth.uid()) = owner_id) with check ((select auth.uid()) = owner_id);
create policy campaigns_delete_own on public.campaigns for delete to authenticated using ((select auth.uid()) = owner_id);
create policy campaign_cases_update_own on public.campaign_cases for update to authenticated using ((select auth.uid()) = owner_id) with check ((select auth.uid()) = owner_id);
create policy campaign_cases_delete_own on public.campaign_cases for delete to authenticated using ((select auth.uid()) = owner_id);

-- Supporting read/insert tables (cascade-deleted with investigation).
grant select, insert on public.threat_indicators, public.intelligence_results,
  public.authentication_verifications, public.attachment_evidence,
  public.evidence_records, public.report_versions to authenticated;

-- Audit log is strictly append-oriented for authenticated users (NO UPDATE, NO DELETE grants or policies).
grant select, insert on public.evidence_events to authenticated;

-- Query-driven indexes.
create index if not exists idx_investigations_owner_created on public.investigations(owner_id, created_at desc);
create index if not exists idx_indicators_owner_type_val on public.threat_indicators(owner_id, indicator_type, normalized_value);
create index if not exists idx_indicators_investigation on public.threat_indicators(investigation_id);
create index if not exists idx_intel_indicator_exp on public.intelligence_results(indicator_id, expires_at desc);
create index if not exists idx_attachments_sha256 on public.attachment_evidence(owner_id, sha256) where sha256 is not null;
create index if not exists idx_campaign_cases_inv on public.campaign_cases(owner_id, investigation_id);
create index if not exists idx_evidence_events_inv on public.evidence_events(owner_id, investigation_id, occurred_at asc);
create index if not exists idx_report_versions_inv on public.report_versions(owner_id, investigation_id, version desc);
