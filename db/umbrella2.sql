-- 두 번째 우산 앱: umbrella.sql 과 같은 구조를 복제해 기록과 비밀번호를 따로 둔다.
do $m$
declare f record; d text;
begin
  create schema umb2;
  revoke all on schema umb2 from public;
  create table umb2.settings(like umb.settings including all);
  create table umb2.sessions(like umb.sessions including all);
  create table umb2.rentals(like umb.rentals including all);
  alter table umb2.settings enable row level security;
  alter table umb2.sessions enable row level security;
  alter table umb2.rentals enable row level security;
  insert into umb2.settings default values;
  for f in select p.oid from pg_proc p where p.pronamespace='umb'::regnamespace or (p.pronamespace='public'::regnamespace and p.proname in('umb_state','umb_login','umb_act')) order by p.pronamespace='public'::regnamespace, p.proname desc loop
    d := pg_get_functiondef(f.oid);
    d := replace(replace(replace(d,'umb.','umb2.'),'umb_','umb2_'),'''umb:','''umb2:');
    -- 누구나 보는 대여 기록: 학생은 학년까지만 보인다
    d := replace(d, '''rented'',(select', '''log'',(select coalesce(jsonb_agg(jsonb_build_object(''no'',l.no,''who'',case l.kind when ''student'' then l.grade||''학년 학생'' else ''교직원'' end,''at'',l.rented_at,''back'',l.returned_at) order by l.rented_at desc),''[]'') from (select * from umb2.rentals order by returned_at is null desc, rented_at desc limit 30) l),
    ''rented'',(select');
    execute d;
  end loop;
end $m$;
revoke all on all functions in schema umb2 from public;
revoke all on function public.umb2_state, public.umb2_login, public.umb2_act from public;
grant execute on function public.umb2_state, public.umb2_login, public.umb2_act to anon, authenticated;
