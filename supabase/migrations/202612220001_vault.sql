create table public.reports (
 id uuid primary key,
 owner_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
 score smallint not null check (score between 0 and 100),
 created_at timestamptz not null default now()
);
alter table public.reports enable row level security;
revoke all on public.reports from anon,authenticated;
grant select,insert on public.reports to authenticated;
create policy read_own on public.reports for select to authenticated using ((select auth.uid())=owner_id);
create policy save_own on public.reports for insert to authenticated with check ((select auth.uid())=owner_id);
insert into storage.buckets (id,name,public,file_size_limit,allowed_mime_types)
 values ('case-reports','case-reports',false,5242880,array['application/json']);
create policy private_reports_read on storage.objects for select to authenticated
 using (bucket_id='case-reports' and (storage.foldername(name))[1]=(select auth.uid()::text));
create policy private_reports_write on storage.objects for insert to authenticated
 with check (bucket_id='case-reports' and (storage.foldername(name))[1]=(select auth.uid()::text));
create policy private_reports_cleanup on storage.objects for delete to authenticated
 using (bucket_id='case-reports' and (storage.foldername(name))[1]=(select auth.uid()::text));
alter publication supabase_realtime add table public.reports;
create index reports_owner_created on public.reports(owner_id,created_at desc);
