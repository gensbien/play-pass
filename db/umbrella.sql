-- 양심톡톡: 플레이 패스와 같은 데이터베이스를 쓰지만 표와 비밀번호는 따로 둔다.
-- private.sha / ip / hits / hit 는 db/schema.sql 에 있다.
create schema umb;
revoke all on schema umb from public;
create table umb.settings(id boolean primary key default true check(id), pw_hash text, setup_hash text, total int not null default 15 check(total between 1 and 60));
create table umb.sessions(token_hash text primary key, expires_at timestamptz not null);
create table umb.rentals(id uuid primary key default gen_random_uuid(), no int not null, kind text not null check(kind in('student','staff')), grade int, class int, num int, dept text not null, owner text not null, rented_at timestamptz not null default now(), returned_at timestamptz);
create unique index rentals_one_per_umbrella on umb.rentals(no) where returned_at is null;
create unique index rentals_one_per_student on umb.rentals(grade,class,num) where returned_at is null and kind='student';
alter table umb.settings enable row level security;
alter table umb.sessions enable row level security;
alter table umb.rentals enable row level security;
insert into umb.settings default values;

create function umb.is_staff(tok text) returns boolean language sql stable set search_path='' as $$
  select exists(select 1 from umb.sessions where token_hash=private.sha(coalesce(tok,'')) and expires_at>now()) $$;

create function public.umb_state(p_token text, p_device text) returns jsonb language plpgsql stable security definer set search_path='' as $$
declare s umb.settings; st boolean := umb.is_staff(p_token); dev text := private.sha(coalesce(p_device,'')); o jsonb;
begin
  select * into s from umb.settings;
  o := jsonb_build_object('staff',st,'needsSetup',s.pw_hash is null,'total',s.total,
    'rented',(select coalesce(jsonb_agg(jsonb_build_object('no',r.no,'at',r.rented_at,'mine',r.owner=dev) order by r.no),'[]') from umb.rentals r where r.returned_at is null));
  if st then o := o || jsonb_build_object('records',(select coalesce(jsonb_agg(jsonb_build_object('id',r.id,'no',r.no,'kind',r.kind,'grade',r.grade,'class',r.class,'num',r.num,'dept',r.dept,'at',r.rented_at,'back',r.returned_at) order by r.rented_at desc),'[]')
    from (select * from umb.rentals order by returned_at is null desc, rented_at desc limit 500) r)); end if;
  return o;
end $$;

create function public.umb_login(p_secret text, p_code text) returns jsonb language plpgsql security definer set search_path='' as $$
declare s umb.settings; k text := 'umb:login:'||private.ip(); tok text;
begin
  delete from private.attempts where at < now()-interval '1 day';
  delete from umb.sessions where expires_at < now();
  if private.hits(k,'10 minutes')>=8 then return '{"ok":false,"error":"여러 번 틀려서 잠시 잠겼습니다. 10분 뒤 다시 시도해 주세요."}'; end if;
  if length(coalesce(p_secret,'')) not between 8 and 72 then return '{"ok":false,"error":"비밀번호는 8자리 이상입니다."}'; end if;
  select * into s from umb.settings where id for update;
  if s.pw_hash is null then
    if s.setup_hash is null or private.sha(upper(btrim(coalesce(p_code,''))))<>s.setup_hash then
      perform private.hit(k); return '{"ok":false,"error":"최초 설정 코드가 올바르지 않습니다."}'; end if;
    update umb.settings set pw_hash=extensions.crypt(p_secret,extensions.gen_salt('bf',10)), setup_hash=null where id;
  elsif extensions.crypt(p_secret,s.pw_hash)<>s.pw_hash then
    perform private.hit(k); return '{"ok":false,"error":"교직원 비밀번호가 일치하지 않습니다."}';
  end if;
  delete from private.attempts where key=k;
  tok := encode(extensions.gen_random_bytes(32),'hex');
  insert into umb.sessions values(private.sha(tok),now()+interval '12 hours');
  return jsonb_build_object('ok',true,'token',tok);
end $$;

create function umb.act(p_token text, p_device text, p_action text, a jsonb) returns text language plpgsql set search_path='' as $$
declare st boolean := umb.is_staff(p_token); dev text; s umb.settings; r umb.rentals; n int; g int; c int; m int; d text; k text;
begin
  if length(coalesce(p_device,''))<16 or length(a::text)>2000 then return '잘못된 요청입니다.'; end if;
  dev := private.sha(p_device);
  if p_action='logout' then delete from umb.sessions where token_hash=private.sha(coalesce(p_token,'')); return null; end if;
  select * into s from umb.settings where id for update;  -- 한 번에 하나씩 처리해 중복 대여를 막음
  delete from umb.rentals where returned_at < now()-interval '30 days';

  if p_action='rent' then
    k := 'umb:rent:'||private.ip();
    if not st then
      if private.hits(k,'10 minutes')>=60 then return '요청이 너무 많습니다. 잠시 뒤 다시 시도해 주세요.'; end if;
      perform private.hit(k);
    end if;
    n := (a->>'no')::int; g := (a->>'grade')::int; c := (a->>'class')::int; m := (a->>'num')::int;
    if n is null or n<1 or n>s.total then return '우산 번호를 골라 주세요.'; end if;
    if a->>'kind'='student' then
      if g is null or c is null or m is null or g not between 1 and 6 or c not between 1 and 10 or m not between 1 and 40 then return '학년, 반, 번호를 확인해 주세요.'; end if;
      d := g||'학년 '||c||'반 '||m||'번';
      if exists(select 1 from umb.rentals where returned_at is null and kind='student' and grade=g and class=c and num=m) then return '이미 빌린 우산이 있습니다. 먼저 반납해 주세요.'; end if;
    elsif a->>'kind'='staff' then
      m := null;
      if g is not null and c is not null then
        if g not between 1 and 6 or c not between 1 and 10 then return '담당 학년과 반을 확인해 주세요.'; end if;
        d := g||'학년 '||c||'반 담임';
      else
        g := null; c := null; d := left(btrim(coalesce(a->>'dept','')),20);
        if d='' then return '소속이나 업무를 입력해 주세요.'; end if;
      end if;
    else return '잘못된 요청입니다.'; end if;
    if exists(select 1 from umb.rentals where returned_at is null and no=n) then return '이 우산은 방금 다른 사람이 빌렸습니다. 다른 우산을 골라 주세요.'; end if;
    insert into umb.rentals(no,kind,grade,class,num,dept,owner) values(n,a->>'kind',g,c,m,d,dev);
  elsif p_action='return' then
    n := (a->>'no')::int;
    select * into r from umb.rentals where returned_at is null and no=n;
    if r.id is null then return '이 우산은 대여 중이 아니거나 이미 반납되었습니다.'; end if;
    if not (st or r.owner=dev) then
      k := 'umb:return:'||private.ip();
      if private.hits(k,'10 minutes')>=20 then return '여러 번 맞지 않아 잠시 잠겼습니다. 선생님께 말씀해 주세요.'; end if;
      if r.kind='staff' then return '교직원이 빌린 우산입니다. 빌린 기기에서 반납하거나 교직원 로그인 후 반납해 주세요.'; end if;
      if (a->>'grade')::int is distinct from r.grade or (a->>'class')::int is distinct from r.class or (a->>'num')::int is distinct from r.num then
        perform private.hit(k); return '빌린 사람의 학년, 반, 번호와 맞지 않습니다.'; end if;
    end if;
    update umb.rentals set returned_at=now() where id=r.id;
  elsif not st then return '교직원 로그인이 필요합니다.';
  elsif p_action='total' then
    n := (a->>'total')::int;
    if n is null or n not between 1 and 60 then return '우산 수는 1개부터 60개까지 정할 수 있습니다.'; end if;
    if exists(select 1 from umb.rentals where returned_at is null and no>n) then return '그 번호보다 큰 우산이 아직 대여 중입니다. 먼저 반납 처리해 주세요.'; end if;
    update umb.settings set total=n where id;
  elsif p_action='clear' then
    delete from umb.rentals where returned_at is not null;
  elsif p_action='password' then
    if length(coalesce(a->>'next','')) not between 8 and 72 then return '새 비밀번호는 8자리 이상으로 정해 주세요.'; end if;
    if private.hits('umb:pw','10 minutes')>=5 then return '여러 번 틀려서 잠시 잠겼습니다.'; end if;
    if extensions.crypt(coalesce(a->>'current',''),s.pw_hash)<>s.pw_hash then perform private.hit('umb:pw'); return '현재 비밀번호가 일치하지 않습니다.'; end if;
    update umb.settings set pw_hash=extensions.crypt(a->>'next',extensions.gen_salt('bf',10)) where id;
    delete from umb.sessions where token_hash<>private.sha(p_token);
  else return '잘못된 요청입니다.'; end if;
  return null;
exception when invalid_text_representation or numeric_value_out_of_range then return '입력한 내용을 확인해 주세요.';
end $$;

create function public.umb_act(p_token text, p_device text, p_action text, p_args jsonb) returns jsonb language plpgsql security definer set search_path='' as $$
declare e text;
begin
  e := umb.act(p_token,p_device,p_action,coalesce(p_args,'{}'));
  return jsonb_build_object('ok',e is null,'error',e,'state',public.umb_state(p_token,p_device));
end $$;
revoke all on all functions in schema umb from public;
revoke all on function public.umb_state, public.umb_login, public.umb_act from public;
grant execute on function public.umb_state, public.umb_login, public.umb_act to anon, authenticated;
