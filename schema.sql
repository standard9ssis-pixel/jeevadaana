create table profiles(
  id uuid primary key references auth.users on delete cascade,
  name text not null, age int not null check(age between 18 and 65),
  bg text not null check(bg in ('O-','O+','A-','A+','B-','B+','AB-','AB+')),
  city text not null, phone text not null check(phone ~ '^[0-9]{10}$'),
  share_phone boolean not null default false, available boolean not null default true,
  last_donation date check(last_donation <= current_date), lives int not null default 0);

create table requests(
  id bigint generated always as identity primary key,
  by_user uuid not null default auth.uid() references auth.users on delete cascade,
  patient text not null, bg text not null check(bg in ('O-','O+','A-','A+','B-','B+','AB-','AB+')),
  units int not null check(units between 1 and 10), hospital text not null, city text not null,
  phone text not null check(phone ~ '^[0-9]{10}$'),
  urgency text not null check(urgency in ('Critical','Moderate')), note text,
  status int not null default 0, donor uuid references profiles on delete set null,
  created_at timestamptz not null default now());
create index on requests(status, city);

alter table profiles enable row level security;
alter table requests enable row level security;
create policy own on profiles for all to authenticated using(id=auth.uid()) with check(id=auth.uid());
create policy see on requests for select to authenticated using(true);
create policy add on requests for insert to authenticated with check(by_user=auth.uid());
create policy cancel on requests for delete to authenticated using(by_user=auth.uid() and status<3);

revoke all on profiles, requests from anon, authenticated;
grant select on profiles, requests to authenticated;
grant insert(id,name,age,bg,city,phone,share_phone,available,last_donation),
      update(id,name,age,bg,city,phone,share_phone,available,last_donation) on profiles to authenticated;
grant insert(patient,bg,units,hospital,city,phone,urgency,note), delete on requests to authenticated;

create function compatible(d text, r text) returns boolean language sql immutable as $$
  select (d not like '%A%' or r like '%A%') and (d not like '%B%' or r like '%B%')
     and (d like '%-' or r like '%+') $$;

create function find_donors(need text, place text)
returns table(name text, bg text, city text, phone text)
language sql security definer set search_path=public as $$
  select name, bg, city, case when share_phone then phone end from profiles
  where available and id<>auth.uid() and compatible(bg,need) and lower(city)=lower(trim(place))
    and (last_donation is null or last_donation <= current_date-90) $$;

create function my_donors() returns table(request_id bigint, name text, phone text)
language sql security definer set search_path=public as $$
  select r.id, p.name, p.phone from requests r join profiles p on p.id=r.donor
  where r.by_user=auth.uid() $$;

create function advance(rid bigint) returns void
language plpgsql security definer set search_path=public as $$
declare r requests; me profiles;
begin
  select * into r from requests where id=rid for update;
  select * into me from profiles where id=auth.uid();
  if r.status=0 and r.by_user<>auth.uid() and me.available and compatible(me.bg,r.bg)
     and (me.last_donation is null or me.last_donation<=current_date-90) then
    update requests set status=1, donor=me.id where id=rid;
  elsif r.status=1 and r.donor=auth.uid() then
    update requests set status=2 where id=rid;
  elsif r.status=2 and r.by_user=auth.uid() then
    update requests set status=3 where id=rid;
    update profiles set last_donation=current_date, lives=lives+1 where id=r.donor;
  else
    raise exception 'Not allowed: check your eligibility, blood group and the request status';
  end if;
end $$;

revoke execute on function find_donors(text,text), my_donors(), advance(bigint) from public, anon;
grant execute on function find_donors(text,text), my_donors(), advance(bigint) to authenticated;

alter publication supabase_realtime add table requests;
