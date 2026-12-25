const {PGlite}=require('@electric-sql/pglite')
const assert=require('node:assert/strict')
;(async()=>{
const db=new PGlite()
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
await db.exec(require('fs').readFileSync('supabase/migrations/202612220001_vault.sql','utf8'))
const a=crypto.randomUUID(),b=crypto.randomUUID()
await db.exec("insert into auth.users values ('"+a+"'),('"+b+"');set role authenticated;set request.uid='"+a+"'")
await db.query('insert into reports(id,score) values ($1,90)',[crypto.randomUUID()])
await db.query("insert into storage.objects values ('case-reports',$1)",[a+'/file.json'])
for(const table of ['reports','storage.objects'])assert.equal((await db.query('select * from '+table)).rows.length,1)
await db.exec("set request.uid='"+b+"'")
for(const table of ['reports','storage.objects'])assert.equal((await db.query('select * from '+table)).rows.length,0)
await assert.rejects(db.query('insert into reports(id,owner_id,score) values ($1,$2,20)',[crypto.randomUUID(),a]),/row-level security/)
await assert.rejects(db.query("insert into storage.objects values ('case-reports',$1)",[a+'/file.json']),/row-level security/)
await db.exec("reset role;set role anon")
await assert.rejects(db.query("select * from reports"),/permission denied/)
console.log('Postgres policy checks passed with local auth and storage fixtures')
await db.close()
})().catch(e=>{console.error(e.message);process.exitCode=1})
