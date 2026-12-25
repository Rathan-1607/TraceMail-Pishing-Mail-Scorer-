// Local PGlite verification for Supabase migration 202612240001_forensics_v2.sql.
// Tests coexistence with legacy v1 vault, owner RLS, cross-owner FK prevention,
// append-only audit log enforcement, and anonymous denial.
'use strict'

const { PGlite } = require('@electric-sql/pglite')
const fs = require('node:fs')
const assert = require('node:assert/strict')
const crypto = require('node:crypto')

;(async () => {
  const db = new PGlite()
  await db.exec(`
    create role authenticated; create role anon;
    create schema auth; create schema storage;
    create table auth.users(id uuid primary key);
    create function auth.uid() returns uuid language sql stable as $$select current_setting('request.uid')::uuid$$;
    create table storage.buckets(id text,name text,public boolean,file_size_limit bigint,allowed_mime_types text[]);
    create table storage.objects(bucket_id text,name text);
    alter table storage.objects enable row level security;
    create function storage.foldername(text) returns text[] language sql immutable as $$select string_to_array($1,'/')$$;
    grant usage on schema auth,storage to authenticated;
    grant select,insert,delete on storage.objects to authenticated;
    create publication supabase_realtime;
  `)

  // Apply BOTH v1 and v2 migrations in order
  await db.exec(fs.readFileSync('supabase/migrations/202612220001_vault.sql', 'utf8'))
  await db.exec(fs.readFileSync('supabase/migrations/202612240001_forensics_v2.sql', 'utf8'))

  const userA = crypto.randomUUID()
  const userB = crypto.randomUUID()
  const invA = crypto.randomUUID()
  const invB = crypto.randomUUID()
  const hashA = 'a'.repeat(64)

  await db.exec(`insert into auth.users values ('${userA}'),('${userB}'); set role authenticated; set request.uid='${userA}';`)

  // Legacy v1 reports table continues working
  await db.query('insert into public.reports(id,score) values ($1,85)', [crypto.randomUUID()])
  assert.equal((await db.query('select * from public.reports')).rows.length, 1)

  // User A populates full v2 investigation graph
  await db.query(
    `insert into public.investigations(id,risk_score,risk_classification,model_version) values ($1,90,'Likely phishing','tm-logreg-tfidf-1.0.0')`,
    [invA],
  )
  const indA = (await db.query(
    `insert into public.threat_indicators(investigation_id,indicator_type,normalized_value) values ($1,'domain','phish.example') returning id`,
    [invA],
  )).rows[0].id
  await db.query(
    `insert into public.intelligence_results(indicator_id,provider,lookup_status,reputation) values ($1,'virustotal','ok','unknown')`,
    [indA],
  )
  await db.query(
    `insert into public.authentication_verifications(investigation_id,protocol,reported_status,verified_status) values ($1,'dkim','reported-pass','indeterminate')`,
    [invA],
  )
  await db.query(
    `insert into public.attachment_evidence(investigation_id,filename,declared_mime,detected_type,size_bytes,sha256) values ($1,'a.pdf','application/pdf','application/pdf',100,$2)`,
    [invA, hashA],
  )
  const campA = (await db.query(`insert into public.campaigns(review_status,confidence_status) values ('pending','high') returning id`)).rows[0].id
  await db.query(`insert into public.campaign_cases(campaign_id,investigation_id) values ($1,$2)`, [campA, invA])
  const evA = (await db.query(
    `insert into public.evidence_records(investigation_id,evidence_type,sha256,acquisition_method,size_bytes,availability_status) values ($1,'file-upload',$2,'file-upload',500,'metadata-only') returning id`,
    [invA, hashA],
  )).rows[0].id
  await db.query(
    `insert into public.evidence_events(investigation_id,evidence_id,event_type,entry_hash) values ($1,$2,'evidence_acquired',$3)`,
    [invA, evA, 'b'.repeat(64)],
  )
  await db.query(
    `insert into public.report_versions(investigation_id,version,storage_reference,sha256) values ($1,1,'case-reports/a/1.json',$2)`,
    [invA, 'c'.repeat(64)],
  )

  // Audit log must be append-only: UPDATE & DELETE rejected for authenticated user!
  await assert.rejects(db.query(`update public.evidence_events set event_type='analyst_review'`), /permission denied/)
  await assert.rejects(db.query(`delete from public.evidence_events`), /permission denied/)

  // Switch to User B: ZERO rows visible across ALL v2 tables
  await db.exec(`set request.uid='${userB}';`)
  const v2Tables = [
    'investigations', 'threat_indicators', 'intelligence_results',
    'authentication_verifications', 'attachment_evidence', 'campaigns',
    'campaign_cases', 'evidence_records', 'evidence_events', 'report_versions',
  ]
  for (const t of v2Tables) {
    assert.equal((await db.query(`select * from public.${t}`)).rows.length, 0, `Leak detected on ${t}`)
  }

  // Cross-owner FK attack blocked: User B cannot link indicator or event to User A's investigation
  await db.query(
    `insert into public.investigations(id,risk_score,risk_classification) values ($1,20,'Inconclusive')`,
    [invB],
  )
  await assert.rejects(
    db.query(`insert into public.threat_indicators(investigation_id,indicator_type,normalized_value) values ($1,'domain','spoof.example')`, [invA]),
    /foreign key|row-level security/i,
  )
  await assert.rejects(
    db.query(`insert into public.campaign_cases(campaign_id,investigation_id) values ($1,$2)`, [campA, invB]),
    /foreign key|row-level security/i,
  )

  // Anonymous role denied across ALL v2 tables
  await db.exec(`reset role; set role anon;`)
  for (const t of v2Tables) {
    await assert.rejects(db.query(`select * from public.${t}`), /permission denied/)
  }

  console.log('TraceMail v2 PostgreSQL migration, RLS, cross-owner FK, and append-only audit tests passed (10 tables verified)')
  await db.close()
})().catch(e => { console.error(e); process.exitCode = 1 })
