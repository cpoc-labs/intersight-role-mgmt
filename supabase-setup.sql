-- Intersight Role Manager (web) - database setup
-- Run this ONCE in Supabase -> SQL Editor -> New query -> Run (use a NEW, dedicated Supabase project).
-- Then edit and run the "create first admin" line at the bottom.
--
-- SECURITY MODEL
--   * Nobody can read or write anything without signing in: the "anon" role (what the public website key gives) has NO privileges on any table.
--   * A signed-in person also needs a row in public.profiles (created only by an admin). A stranger who somehow creates an auth user gets nothing.
--   * Intersight private keys live in public.account_secrets, ENCRYPTED (AES-GCM, key held only as an Edge Function secret).
--     That table has RLS on, no policy and no grants: browsers (any role) can never read it. Only the Edge Function (service role) can.
--   * The browser never signs Intersight requests and never holds a private key. The Edge Function signs them server-side.
--   * Three app roles: admin (everything, users, key reveal, logs), operator (works with accounts, no key reveal / no user admin),
--     viewer (read only).
--   * The activity log is written by the database (triggers / server functions), is readable by admins only, and nobody can edit or delete entries.

create extension if not exists pgcrypto with schema extensions;

-- ============ tables ============
create table public.profiles (
  id           uuid primary key references auth.users(id) on delete cascade,
  username     text not null,
  display_name text not null default '',
  role         text not null check (role in ('admin','operator','viewer')),
  active       boolean not null default true,
  created_at   timestamptz not null default now()
);
create unique index profiles_username_lower on public.profiles (lower(username));

-- one row per Intersight account: identity + everything the app learned about it (no secret in here)
create table public.accounts (
  id                uuid primary key default gen_random_uuid(),
  name              text not null check (char_length(name) between 1 and 120),
  auto_name         boolean not null default true,                       -- name follows the Intersight account name
  host              text not null default 'intersight.com' check (host ~ '^[a-z0-9.-]{3,100}$'),
  key_id            text not null unique check (key_id ~ '^[0-9a-f]{24}/[0-9a-f]{24}/[0-9a-f]{24}$'),   -- accountMoid/userMoid/keyMoid (an identifier, not a secret)
  never_expires     boolean not null default false,
  manual_expiry     date,
  api_expiry        timestamptz,                                         -- expiry reported by Intersight, when it reports one
  info              jsonb not null default '{}'::jsonb,                  -- account name/id, key owner, key purpose/status, license ...
  last_connected_at timestamptz,
  created_by        uuid references public.profiles(id) on delete set null,
  created_at        timestamptz not null default now(),
  updated_at        timestamptz not null default now()
);

-- the encrypted private key. Browsers can NEVER read this table.
create table public.account_secrets (
  account_id     uuid primary key references public.accounts(id) on delete cascade,
  private_key_enc text not null,
  saved_by       uuid references public.profiles(id) on delete set null,
  saved_at       timestamptz not null default now()
);

create table public.usage_tracking (
  account_id uuid primary key references public.accounts(id) on delete cascade,
  in_use     boolean not null default false,
  customer   text not null default '' check (char_length(customer) <= 200),
  in_use_by  text not null default '' check (char_length(in_use_by) <= 200),
  start_date date,
  end_date   date,
  notes      text not null default '' check (char_length(notes) <= 2000),
  updated_at timestamptz not null default now(),
  updated_by uuid references public.profiles(id) on delete set null,
  check (start_date is null or end_date is null or end_date >= start_date)
);

create table public.role_templates (
  id             bigint generated always as identity primary key,
  name           text not null unique check (char_length(name) between 1 and 120),
  description    text not null default '' check (char_length(description) <= 1000),
  roles          jsonb not null default '[]'::jsonb check (jsonb_typeof(roles) = 'array'),
  endpoint_roles jsonb not null default '[]'::jsonb check (jsonb_typeof(endpoint_roles) = 'array'),
  source_account text not null default '',
  created_by     uuid references public.profiles(id) on delete set null,
  created_at     timestamptz not null default now(),
  updated_by     uuid references public.profiles(id) on delete set null,
  updated_at     timestamptz not null default now()
);

-- small shared settings (the list of roles known from the connected accounts)
create table public.app_settings (
  key        text primary key check (key in ('role_catalog')),
  value      jsonb not null,
  updated_at timestamptz not null default now()
);

-- history of what was done to each account (push role, add / remove users, clean-ups ...)
create table public.account_tasks (
  id           bigint generated always as identity primary key,
  account_id   uuid references public.accounts(id) on delete set null,
  account_name text not null default '',
  kind         text not null check (kind in ('push_role','add_users','remove_permission','edit_permissions','delete_users','cleanup_ended','auto_clean','copy_template')),
  status       text not null check (status in ('ok','failed','partial')),
  summary      text not null default '',
  detail       jsonb not null default '{}'::jsonb,
  actor_id     uuid,
  actor        text not null default 'system',
  created_at   timestamptz not null default now()
);
create index account_tasks_acc_idx on public.account_tasks (account_id, created_at desc);

create table public.activity_logs (
  id         bigint generated always as identity primary key,
  created_at timestamptz not null default now(),
  actor_id   uuid,
  actor      text not null default 'system',
  action     text not null,
  target     text not null default '',
  details    text not null default '',
  ip         text,
  agent      text,
  hits       integer not null default 1,
  last_seen  timestamptz
);
create index activity_logs_created_idx on public.activity_logs (created_at desc);
create index activity_logs_ip_idx on public.activity_logs (ip);

-- ============ helper functions ============
-- the role of the person calling (null = not allowed in at all)
create or replace function public.my_role() returns text
language sql stable security definer set search_path = public as $$
  select role from public.profiles where id = auth.uid() and active
$$;
revoke execute on function public.my_role() from public, anon;
grant execute on function public.my_role() to authenticated;

create or replace function public._touch() returns trigger language plpgsql as $$
begin new.updated_at := now(); return new; end $$;
create trigger accounts_touch       before update on public.accounts       for each row execute function public._touch();
create trigger usage_tracking_touch before update on public.usage_tracking for each row execute function public._touch();
create trigger role_templates_touch before update on public.role_templates for each row execute function public._touch();

-- who made the change (cannot be spoofed from the browser)
create or replace function public._stamp_actor() returns trigger language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is not null then
    if tg_table_name = 'role_templates' then
      if tg_op = 'INSERT' then new.created_by := auth.uid(); end if;
      new.updated_by := auth.uid();
    else new.updated_by := auth.uid(); end if;
  end if;
  return new;
end $$;
create trigger role_templates_stamp before insert or update on public.role_templates for each row execute function public._stamp_actor();
create trigger usage_tracking_stamp before insert or update on public.usage_tracking for each row execute function public._stamp_actor();
revoke execute on function public._stamp_actor() from public, anon, authenticated;
revoke execute on function public._touch() from public, anon, authenticated;

-- ============ row level security: everything locked, then opened only for signed-in people with a role ============
alter table public.profiles        enable row level security;
alter table public.accounts        enable row level security;
alter table public.account_secrets enable row level security;
alter table public.usage_tracking  enable row level security;
alter table public.role_templates  enable row level security;
alter table public.app_settings    enable row level security;
alter table public.account_tasks   enable row level security;
alter table public.activity_logs   enable row level security;

revoke all on public.profiles, public.accounts, public.account_secrets, public.usage_tracking, public.role_templates,
              public.app_settings, public.account_tasks, public.activity_logs from anon, authenticated;
revoke all on all sequences in schema public from anon, authenticated;

-- profiles: you read your own; admins read all. Writes only through the admin_* functions below.
grant select on public.profiles to authenticated;
create policy profiles_read on public.profiles for select to authenticated using (id = auth.uid() or public.my_role() = 'admin');

-- accounts: everyone with a role reads (no secret is in this table); operators/admins rename and set expiry flags; admins delete.
-- Creating an account (needs the private key) and refreshing its info are done by the Edge Function only.
grant select on public.accounts to authenticated;
grant update (name, auto_name, never_expires, manual_expiry) on public.accounts to authenticated;
grant delete on public.accounts to authenticated;
create policy accounts_read   on public.accounts for select to authenticated using (public.my_role() is not null);
create policy accounts_update on public.accounts for update to authenticated using (public.my_role() in ('admin','operator')) with check (public.my_role() in ('admin','operator'));
create policy accounts_delete on public.accounts for delete to authenticated using (public.my_role() = 'admin');

-- account_secrets: RLS on, NO policy, NO grant => no browser role can ever read or write it. (service role = Edge Function only)

grant select, insert, update on public.usage_tracking to authenticated;
create policy track_read  on public.usage_tracking for select to authenticated using (public.my_role() is not null);
create policy track_write on public.usage_tracking for insert to authenticated with check (public.my_role() in ('admin','operator'));
create policy track_upd   on public.usage_tracking for update to authenticated using (public.my_role() in ('admin','operator')) with check (public.my_role() in ('admin','operator'));

grant select, insert, update, delete on public.role_templates to authenticated;
create policy tpl_read  on public.role_templates for select to authenticated using (public.my_role() is not null);
create policy tpl_ins   on public.role_templates for insert to authenticated with check (public.my_role() in ('admin','operator'));
create policy tpl_upd   on public.role_templates for update to authenticated using (public.my_role() in ('admin','operator')) with check (public.my_role() in ('admin','operator'));
create policy tpl_del   on public.role_templates for delete to authenticated using (public.my_role() in ('admin','operator'));

grant select, insert, update on public.app_settings to authenticated;
create policy set_read on public.app_settings for select to authenticated using (public.my_role() is not null);
create policy set_ins  on public.app_settings for insert to authenticated with check (public.my_role() in ('admin','operator'));
create policy set_upd  on public.app_settings for update to authenticated using (public.my_role() in ('admin','operator')) with check (public.my_role() in ('admin','operator'));

-- task history: everyone with a role reads; rows are written only by record_task() so the actor cannot be faked
grant select on public.account_tasks to authenticated;
create policy tasks_read on public.account_tasks for select to authenticated using (public.my_role() is not null);

-- activity log: admins read; nobody can insert / update / delete from a browser (immutable)
grant select on public.activity_logs to authenticated;
create policy logs_admin_read on public.activity_logs for select to authenticated
  using (public.my_role() = 'admin' and created_at > now() - interval '90 days');

-- ============ activity log writers ============
create or replace function public._client_ip() returns text
language plpgsql stable set search_path = public as $$
declare h json; v text;
begin
  begin h := nullif(current_setting('request.headers', true), '')::json; exception when others then return null; end;
  if h is null then return null; end if;
  v := coalesce(nullif(btrim(h->>'cf-connecting-ip'), ''), nullif(btrim(h->>'x-real-ip'), ''),
                nullif(btrim(split_part(coalesce(h->>'x-forwarded-for', ''), ',', 1)), ''));
  if v is null then return null; end if;
  begin perform v::inet; exception when others then return null; end;
  return v;
end $$;
create or replace function public._client_agent() returns text
language plpgsql stable set search_path = public as $$
declare h json;
begin
  begin h := nullif(current_setting('request.headers', true), '')::json; exception when others then return null; end;
  if h is null then return null; end if;
  return nullif(left(coalesce(h->>'user-agent', ''), 200), '');
end $$;

create or replace function public._log(p_action text, p_target text, p_details text, p_actor text default null) returns void
language plpgsql security definer set search_path = public as $$
declare uid uuid := auth.uid(); who text;
begin
  if p_actor is not null then who := p_actor;
  elsif uid is not null then
    select coalesce(nullif(display_name, ''), username) into who from public.profiles where id = uid;
  end if;
  insert into public.activity_logs (actor_id, actor, action, target, details, ip, agent)
  values (uid, coalesce(who, 'system'), p_action, left(coalesce(p_target, ''), 200), left(coalesce(p_details, ''), 600),
          public._client_ip(), public._client_agent());
  delete from public.activity_logs where created_at < now() - interval '90 days';     -- 90-day retention
end $$;
revoke execute on function public._log(text, text, text, text) from public, anon, authenticated;

-- used ONLY by the Edge Function (service role): it logs who did what with the stored keys, with the caller's address
create or replace function public.service_log(p_uid uuid, p_action text, p_target text, p_details text, p_ip text default null, p_agent text default null) returns void
language plpgsql security definer set search_path = public as $$
declare who text;
begin
  if p_uid is not null then select coalesce(nullif(display_name, ''), username) into who from public.profiles where id = p_uid; end if;
  insert into public.activity_logs (actor_id, actor, action, target, details, ip, agent)
  values (p_uid, coalesce(who, 'system'), left(p_action, 60), left(coalesce(p_target, ''), 200), left(coalesce(p_details, ''), 600),
          left(p_ip, 64), left(p_agent, 200));
  delete from public.activity_logs where created_at < now() - interval '90 days';
end $$;
revoke execute on function public.service_log(uuid, text, text, text, text, text) from public, anon, authenticated;
grant execute on function public.service_log(uuid, text, text, text, text, text) to service_role;

-- events only the browser can see
create or replace function public.log_event(p_action text, p_target text default '', p_details text default '') returns void
language plpgsql security definer set search_path = public as $$
begin
  if public.my_role() is null then return; end if;
  if p_action not in ('login', 'logout', 'password.change', 'app.open', 'idle.logout') then return; end if;
  perform public._log(p_action, p_target, p_details);
end $$;
revoke execute on function public.log_event(text, text, text) from public, anon;
grant execute on function public.log_event(text, text, text) to authenticated;

-- a failed sign-in (called by the login page). At most 20 per address per hour.
create or replace function public.log_login_failed() returns void
language plpgsql volatile security definer set search_path = public as $$
declare v_ip text := public._client_ip();
begin
  if v_ip is null then return; end if;
  if (select count(*) from public.activity_logs l where l.action = 'login.failed' and l.ip = v_ip and l.created_at > now() - interval '1 hour') >= 20 then return; end if;
  perform public._log('login.failed', '', 'wrong username or password', 'Visitor');
end $$;
revoke execute on function public.log_login_failed() from public;
grant execute on function public.log_login_failed() to anon, authenticated;

-- task history writer (the actor comes from the session, not from the browser)
create or replace function public.record_task(p_account uuid, p_kind text, p_status text, p_summary text, p_detail jsonb default '{}'::jsonb) returns void
language plpgsql security definer set search_path = public as $$
declare uid uuid := auth.uid(); who text; an text;
begin
  if coalesce(public.my_role(), '') not in ('admin', 'operator') then raise exception 'Not allowed'; end if;
  select coalesce(nullif(display_name, ''), username) into who from public.profiles where id = uid;
  select name into an from public.accounts where id = p_account;
  insert into public.account_tasks (account_id, account_name, kind, status, summary, detail, actor_id, actor)
  values (p_account, coalesce(an, ''), p_kind, p_status, left(coalesce(p_summary, ''), 600), coalesce(p_detail, '{}'::jsonb), uid, coalesce(who, 'system'));
  perform public._log('task.' || p_kind, coalesce(an, ''), p_status || ': ' || left(coalesce(p_summary, ''), 400));
  delete from public.account_tasks where created_at < now() - interval '365 days';
end $$;
revoke execute on function public.record_task(uuid, text, text, text, jsonb) from public, anon;
grant execute on function public.record_task(uuid, text, text, text, jsonb) to authenticated;

-- ============ automatic audit of changes ============
create or replace function public._audit() returns trigger
language plpgsql security definer set search_path = public as $$
declare d text; an text; uname text;
begin
  if tg_table_name = 'accounts' then
    if tg_op = 'UPDATE' then
      d := concat_ws('; ',
        case when new.name is distinct from old.name then 'name: ' || old.name || ' -> ' || new.name end,
        case when new.never_expires is distinct from old.never_expires then 'never expires: ' || new.never_expires end,
        case when new.manual_expiry is distinct from old.manual_expiry then 'manual expiry: ' || coalesce(old.manual_expiry::text, 'none') || ' -> ' || coalesce(new.manual_expiry::text, 'none') end);
      if d <> '' then perform public._log('account.update', new.name, d); end if;
    elsif tg_op = 'DELETE' then
      perform public._log('account.delete', old.name, 'account and its stored key removed');
    end if;
    return null;
  elsif tg_table_name = 'usage_tracking' then
    select name into an from public.accounts where id = coalesce(new.account_id, old.account_id);
    if an is null then return null; end if;      -- the account itself is being deleted
    if tg_op = 'INSERT' then
      perform public._log('tracking.create', an, concat_ws('; ', 'customer: ' || nullif(new.customer, ''), 'in use: ' || new.in_use, 'end: ' || new.end_date));
    else
      d := concat_ws('; ',
        case when new.in_use is distinct from old.in_use then 'in use: ' || old.in_use || ' -> ' || new.in_use end,
        case when new.customer is distinct from old.customer then 'customer: ' || coalesce(nullif(old.customer, ''), 'none') || ' -> ' || coalesce(nullif(new.customer, ''), 'none') end,
        case when new.in_use_by is distinct from old.in_use_by then 'in use by changed' end,
        case when new.start_date is distinct from old.start_date then 'start: ' || coalesce(old.start_date::text, 'none') || ' -> ' || coalesce(new.start_date::text, 'none') end,
        case when new.end_date is distinct from old.end_date then 'end: ' || coalesce(old.end_date::text, 'none') || ' -> ' || coalesce(new.end_date::text, 'none') end,
        case when new.notes is distinct from old.notes then 'notes edited' end);
      if d <> '' then perform public._log('tracking.update', an, d); end if;
    end if;
    return null;
  elsif tg_table_name = 'role_templates' then
    if tg_op = 'INSERT' then
      perform public._log('template.create', new.name, jsonb_array_length(new.roles) || ' roles');
    elsif tg_op = 'UPDATE' then
      d := concat_ws('; ',
        case when new.name is distinct from old.name then 'name: ' || old.name || ' -> ' || new.name end,
        case when new.roles is distinct from old.roles then 'roles: ' || jsonb_array_length(old.roles) || ' -> ' || jsonb_array_length(new.roles) end,
        case when new.description is distinct from old.description then 'description edited' end);
      if d <> '' then perform public._log('template.update', new.name, d); end if;
    else
      perform public._log('template.delete', old.name, '');
    end if;
    return null;
  elsif tg_table_name = 'profiles' then
    if tg_op = 'INSERT' then
      perform public._log('user.create', new.username, 'role ' || new.role);
    elsif tg_op = 'UPDATE' then
      d := concat_ws('; ',
        case when new.role is distinct from old.role then 'role: ' || old.role || ' -> ' || new.role end,
        case when new.active is distinct from old.active then case when new.active then 'enabled' else 'disabled' end end,
        case when new.display_name is distinct from old.display_name then 'name changed' end);
      if d <> '' then perform public._log('user.update', new.username, d); end if;
    else
      perform public._log('user.delete', old.username, 'role ' || old.role);
    end if;
    return null;
  end if;
  return null;
end $$;
revoke execute on function public._audit() from public, anon, authenticated;
create trigger audit_accounts        after update or delete           on public.accounts        for each row execute function public._audit();
create trigger audit_usage_tracking  after insert or update           on public.usage_tracking  for each row execute function public._audit();
create trigger audit_role_templates  after insert or update or delete on public.role_templates  for each row execute function public._audit();
create trigger audit_profiles        after insert or update or delete on public.profiles        for each row execute function public._audit();

-- ============ user administration (admin only) ============
create or replace function public._create_auth_user(p_username text, p_password text) returns uuid
language plpgsql security definer set search_path = public as $$
declare uid uuid := gen_random_uuid(); em text;
begin
  if p_username !~ '^[A-Za-z0-9._-]{3,32}$' then raise exception 'Username must be 3-32 characters: letters, numbers, . _ -'; end if;
  if p_password is null or length(p_password) < 12 then raise exception 'Password must be at least 12 characters'; end if;
  if exists (select 1 from public.profiles where lower(username) = lower(p_username)) then raise exception 'Username already exists'; end if;
  em := lower(p_username) || '@ism.example.com';
  insert into auth.users (instance_id, id, aud, role, email, encrypted_password, email_confirmed_at,
      raw_app_meta_data, raw_user_meta_data, created_at, updated_at,
      confirmation_token, recovery_token, email_change_token_new, email_change,
      email_change_token_current, phone_change, phone_change_token, reauthentication_token)
  values ('00000000-0000-0000-0000-000000000000', uid, 'authenticated', 'authenticated', em,
      extensions.crypt(p_password, extensions.gen_salt('bf')), now(),
      '{"provider":"email","providers":["email"]}', '{}', now(), now(),
      '', '', '', '', '', '', '', '');
  insert into auth.identities (id, user_id, provider_id, identity_data, provider, last_sign_in_at, created_at, updated_at)
  values (gen_random_uuid(), uid, uid::text,
      jsonb_build_object('sub', uid::text, 'email', em, 'email_verified', true), 'email', now(), now(), now());
  return uid;
end $$;
revoke execute on function public._create_auth_user(text, text) from public, anon, authenticated;

create or replace function public.admin_list_users() returns table (id uuid, username text, display_name text, role text, active boolean, created_at timestamptz)
language plpgsql stable security definer set search_path = public as $$
begin
  if coalesce(public.my_role(), '') <> 'admin' then raise exception 'Admin only'; end if;
  return query select p.id, p.username, p.display_name, p.role, p.active, p.created_at from public.profiles p order by lower(p.username);
end $$;

create or replace function public.admin_create_user(p_username text, p_display text, p_password text, p_role text) returns void
language plpgsql security definer set search_path = public as $$
declare uid uuid;
begin
  if coalesce(public.my_role(), '') <> 'admin' then raise exception 'Admin only'; end if;
  if p_role not in ('admin','operator','viewer') then raise exception 'Invalid role'; end if;
  uid := public._create_auth_user(p_username, p_password);
  insert into public.profiles (id, username, display_name, role)
  values (uid, btrim(p_username), left(coalesce(nullif(btrim(p_display), ''), btrim(p_username)), 60), p_role);
end $$;

create or replace function public.admin_update_user(p_id uuid, p_role text default null, p_display text default null, p_password text default null, p_active boolean default null) returns void
language plpgsql security definer set search_path = public as $$
declare cur public.profiles; admins int;
begin
  if coalesce(public.my_role(), '') <> 'admin' then raise exception 'Admin only'; end if;
  select * into cur from public.profiles where id = p_id;
  if not found then raise exception 'User not found'; end if;
  select count(*) into admins from public.profiles where role = 'admin' and active;
  if p_role is not null then
    if p_role not in ('admin','operator','viewer') then raise exception 'Invalid role'; end if;
    if cur.role = 'admin' and cur.active and p_role <> 'admin' and admins <= 1 then raise exception 'Cannot demote the last admin'; end if;
    update public.profiles set role = p_role where id = p_id;
  end if;
  if p_active is not null then
    if cur.role = 'admin' and cur.active and not p_active and admins <= 1 then raise exception 'Cannot disable the last admin'; end if;
    update public.profiles set active = p_active where id = p_id;
    if not p_active then delete from auth.sessions where user_id = p_id; end if;
  end if;
  if p_display is not null then
    update public.profiles set display_name = left(coalesce(nullif(btrim(p_display), ''), cur.username), 60) where id = p_id;
  end if;
  if p_password is not null and p_password <> '' then
    if length(p_password) < 12 then raise exception 'Password must be at least 12 characters'; end if;
    update auth.users set encrypted_password = extensions.crypt(p_password, extensions.gen_salt('bf')), updated_at = now() where id = p_id;
    delete from auth.sessions where user_id = p_id;
    perform public._log('user.password_reset', cur.username, '');
  end if;
end $$;

create or replace function public.admin_delete_user(p_id uuid) returns void
language plpgsql security definer set search_path = public as $$
declare cur public.profiles;
begin
  if coalesce(public.my_role(), '') <> 'admin' then raise exception 'Admin only'; end if;
  if p_id = auth.uid() then raise exception 'You cannot delete your own account'; end if;
  select * into cur from public.profiles where id = p_id;
  if not found then raise exception 'User not found'; end if;
  if cur.role = 'admin' and cur.active and (select count(*) from public.profiles where role = 'admin' and active) <= 1 then raise exception 'Cannot delete the last admin'; end if;
  delete from auth.users where id = p_id;
end $$;

revoke execute on function public.admin_list_users() from public, anon;
revoke execute on function public.admin_create_user(text, text, text, text) from public, anon;
revoke execute on function public.admin_update_user(uuid, text, text, text, boolean) from public, anon;
revoke execute on function public.admin_delete_user(uuid) from public, anon;
grant execute on function public.admin_list_users() to authenticated;
grant execute on function public.admin_create_user(text, text, text, text) to authenticated;
grant execute on function public.admin_update_user(uuid, text, text, text, boolean) to authenticated;
grant execute on function public.admin_delete_user(uuid) to authenticated;

-- ============ first admin ============
create or replace function public.bootstrap_admin(p_username text, p_password text, p_display text default '') returns void
language plpgsql security definer set search_path = public as $$
declare uid uuid;
begin
  if p_password like 'CHANGE-ME%' then raise exception 'Edit the placeholder: put your own admin password (12+ characters) in the last line'; end if;
  if exists (select 1 from public.profiles) then raise exception 'Setup already completed'; end if;
  uid := public._create_auth_user(p_username, p_password);
  insert into public.profiles (id, username, display_name, role)
  values (uid, btrim(p_username), left(coalesce(nullif(btrim(p_display), ''), btrim(p_username)), 60), 'admin');
end $$;
revoke execute on function public.bootstrap_admin(text, text, text) from public, anon, authenticated;

-- Recovery: set a new password for ANY user (e.g. a locked-out admin). Only the database owner can run it, from the SQL Editor
-- (it is not reachable from the website). Ends that user's sessions and writes an entry in the activity log.
create or replace function public.set_user_password(p_username text, p_password text) returns void
language plpgsql security definer set search_path = public as $$
declare uid uuid;
begin
  if p_password is null or length(p_password) < 12 then raise exception 'Password must be at least 12 characters'; end if;
  if p_password like 'CHANGE-ME%' then raise exception 'Edit the placeholder password first'; end if;
  select id into uid from public.profiles where lower(username) = lower(p_username);
  if uid is null then raise exception 'User not found'; end if;
  update auth.users set encrypted_password = extensions.crypt(p_password, extensions.gen_salt('bf')), updated_at = now() where id = uid;
  delete from auth.sessions where user_id = uid;
  insert into public.activity_logs (actor, action, target, details) values ('database', 'user.password_reset', p_username, 'set from the SQL Editor');
end $$;
revoke execute on function public.set_user_password(text, text) from public, anon, authenticated;

-- No password is stored in this file. The commands to create the first admin and to reset a password are in README.md
-- (section "Admin password commands"): run them later, in the SQL Editor, with your own values.

-- The Edge Function uses the service role: make sure it can reach the tables (harmless if already granted).
grant usage on schema public to service_role;
grant all on all tables in schema public to service_role;
grant all on all sequences in schema public to service_role;
