create table if not exists public.penseras_scans (
 id uuid primary key default gen_random_uuid(), user_id uuid not null references auth.users(id) on delete cascade,
 created_at timestamptz not null default now(), result jsonb not null
);
create index if not exists penseras_scans_owner on public.penseras_scans(user_id,created_at);
alter table public.penseras_scans enable row level security;
revoke all on public.penseras_scans from anon;
grant select,insert,delete on public.penseras_scans to authenticated;
create policy "own reads" on public.penseras_scans for select to authenticated using (auth.uid()=user_id);
create policy "own inserts" on public.penseras_scans for insert to authenticated with check (auth.uid()=user_id);
create policy "own deletes" on public.penseras_scans for delete to authenticated using (auth.uid()=user_id);
