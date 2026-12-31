-- CISUM: thông báo cho quản lý khi có lịch chờ duyệt. Chạy lại không sao, không đụng tới lịch đã đặt.
create extension if not exists pg_net;
create table if not exists public.cisum_push (
  endpoint text primary key check (endpoint like 'https://%' and length(endpoint) < 2000),
  user_id uuid not null references auth.users(id) on delete cascade,
  p256dh text not null check (length(p256dh) < 200), auth text not null check (length(auth) < 100),
  created_at timestamptz not null default now());
create table if not exists public.cisum_vapid (id int primary key default 1 check (id = 1), jwk jsonb not null, pub text not null);
create table if not exists public.cisum_notified (
  booking_id uuid primary key references public.cisum_bookings(id) on delete cascade, at timestamptz not null default now());
alter table public.cisum_push enable row level security;
alter table public.cisum_vapid enable row level security;
alter table public.cisum_notified enable row level security;
revoke all on public.cisum_push, public.cisum_vapid, public.cisum_notified from anon, authenticated;
grant select, delete on public.cisum_push to service_role;
grant select, insert on public.cisum_vapid, public.cisum_notified to service_role;
grant select on public.cisum_bookings, public.cisum_staff to service_role;

create or replace function public.cisum_push_save(p_endpoint text, p_p256dh text, p_auth text) returns boolean
language plpgsql security definer set search_path = '' as $$
begin
  if not public.cisum_is_staff() then raise exception 'chưa có quyền'; end if;
  insert into public.cisum_push (endpoint, user_id, p256dh, auth) values (p_endpoint, auth.uid(), p_p256dh, p_auth)
  on conflict (endpoint) do update set user_id = excluded.user_id, p256dh = excluded.p256dh, auth = excluded.auth;
  return true;
end $$;
create or replace function public.cisum_push_drop(p_endpoint text) returns boolean
language sql security definer set search_path = '' as $$
  delete from public.cisum_push where endpoint = p_endpoint and user_id = auth.uid(); select true $$;
revoke execute on function public.cisum_push_save(text, text, text), public.cisum_push_drop(text) from public, anon;
grant execute on function public.cisum_push_save(text, text, text), public.cisum_push_drop(text) to authenticated;

-- Báo lỗi thì bỏ qua: khách vẫn đặt được lịch dù thông báo hỏng.
create or replace function public.cisum_ping() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  begin
    perform net.http_post(url := 'https://xzvzccxunrkwcqzprhet.supabase.co/functions/v1/cisum-notify',
      body := jsonb_build_object('id', new.id), headers := '{"Content-Type": "application/json", "apikey": "sb_publishable_nlLBNqxVvvScaoItaAjF5Q_7Y1bP4lR"}'::jsonb);
  exception when others then raise warning 'cisum_ping: %', sqlerrm;
  end;
  return new;
end $$;
revoke execute on function public.cisum_ping() from public, anon, authenticated;
drop trigger if exists cisum_ping on public.cisum_bookings;
create trigger cisum_ping after insert on public.cisum_bookings for each row when (new.status = 'pending') execute function public.cisum_ping();
select 'XONG' as ket_qua, (select count(*) from pg_extension where extname = 'pg_net') as pg_net;
