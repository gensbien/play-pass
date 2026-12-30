create schema if not exists private;
revoke all on schema private from public;
create extension if not exists pgcrypto with schema extensions;

create table private.settings(
  id boolean primary key default true check(id), rev bigint not null default 1,
  admin_hash text, setup_hash text, invite_code text not null,
  override_mode text not null default 'auto' check(override_mode in('auto','force_allow','force_block')),
  student_hours text not null default '08:30 ~ 15:30', citizen_hours text not null default '15:30 ~ 20:00',
  emergency jsonb);
create table private.staff(id uuid primary key default gen_random_uuid(), name text not null unique, grade text not null, pin_hash text not null, created_at timestamptz not null default now());
create table private.sessions(token_hash text primary key, role text not null check(role in('teacher','admin')), staff_id uuid references private.staff on delete cascade, expires_at timestamptz not null);
create index on private.sessions(staff_id);
create table private.attempts(id bigint generated always as identity primary key, key text not null, at timestamptz not null default now());
create index on private.attempts(key, at);
create table private.bookings(id uuid primary key default gen_random_uuid(), date date not null, slot text not null, zone text not null, holder text not null, purpose text not null, role text not null, status text not null check(status in('pending','approved','rejected')), checked_in boolean not null default false, owner text not null, created_at timestamptz not null default now());
create index on private.bookings(date);
create table private.notices(id uuid primary key default gen_random_uuid(), category text not null, target text not null, status text not null, pinned boolean not null, important boolean not null, start_date date not null, end_date date, views int not null default 0, title text not null, body text not null, author text not null default '관리자', created_at timestamptz not null default now());
create table private.notice_reads(notice_id uuid references private.notices on delete cascade, reader text, primary key(notice_id, reader));
create table private.inquiries(id uuid primary key default gen_random_uuid(), type text not null, sender text not null, role text not null, content text not null, resolved boolean not null default false, created_at timestamptz not null default now());
create table private.logs(id uuid primary key default gen_random_uuid(), actor text not null, action text not null, detail text not null, created_at timestamptz not null default now());
create table private.notifications(id uuid primary key default gen_random_uuid(), audience text not null, type text not null, title text not null, body text not null, visible_from date, created_at timestamptz not null default now());
create table private.equipment(id int primary key, name text not null, total int not null, borrowed int not null default 0, check(borrowed between 0 and total));
create table private.chats(id uuid primary key default gen_random_uuid(), channel text not null, sender text not null, grade text not null, dm_to text, body text not null, created_at timestamptz not null default now());
create table private.citizen_groups(id uuid primary key default gen_random_uuid(), name text not null, headcount int not null, prior_agreed boolean not null, approved boolean not null default false, created_at timestamptz not null default now());
do $$ declare t text; begin
  for t in select tablename from pg_tables where schemaname='private' loop execute format('alter table private.%I enable row level security', t); end loop; end $$;

create function private.sha(t text) returns text language sql immutable set search_path='' as $$ select encode(extensions.digest(t,'sha256'),'hex') $$;
create function private.today() returns date language sql stable set search_path='' as $$ select (now() at time zone 'Asia/Seoul')::date $$;
create function private.ts(t timestamptz) returns text language sql immutable set search_path='' as $$ select to_char(t at time zone 'Asia/Seoul','YYYY-MM-DD HH24:MI') $$;
create function private.txt(a jsonb, k text, n int) returns text language sql immutable set search_path='' as $$ select left(btrim(coalesce(a->>k,'')), n) $$;
create function private.ip() returns text language sql stable set search_path='' as $$
  select coalesce(h->>'cf-connecting-ip', btrim(split_part(h->>'x-forwarded-for',',',1)), '?') from (select nullif(current_setting('request.headers',true),'')::json h) x $$;
create function private.hits(k text, w interval) returns bigint language sql stable set search_path='' as $$ select count(*) from private.attempts where key=k and at>now()-w $$;
create function private.hit(k text) returns void language sql set search_path='' as $$ insert into private.attempts(key) values(k) $$;
create function private.new_code() returns text language sql volatile set search_path='' as $$
  select string_agg(substr('ABCDEFGHJKMNPQRSTUVWXYZ23456789', 1 + get_byte(b,i) % 31, 1),'') from (select extensions.gen_random_bytes(8) b) x, generate_series(0,7) i $$;
create function private.who(tok text, out role text, out name text, out grade text) language plpgsql stable set search_path='' as $$
begin
  select s.role, coalesce(t.name,'관리자'), coalesce(t.grade,'관리') into role,name,grade
  from private.sessions s left join private.staff t on t.id=s.staff_id
  where s.token_hash=private.sha(coalesce(tok,'')) and s.expires_at>now();
  role := coalesce(role,'guest');
end $$;
create function private.notify(aud text, ty text, ti text, bo text, vf date default null) returns void language sql set search_path='' as $$
  insert into private.notifications(audience,type,title,body,visible_from) values(aud,ty,ti,bo,vf) $$;
create function private.log(who text, act text, det text) returns void language sql set search_path='' as $$
  insert into private.logs(actor,action,detail) values(who,act,det) $$;

create function public.pp_state(p_token text, p_device text, p_guest text, p_rev bigint) returns jsonb
language plpgsql stable security definer set search_path='' as $$
declare w record; s private.settings; dev text := private.sha(coalesce(p_device,'')); td date := private.today();
  g text := case when p_guest='citizen' then 'citizen' else 'student' end; r text; staff boolean; adm boolean; out jsonb;
begin
  select * into w from private.who(p_token);
  select * into s from private.settings;
  staff := w.role in('teacher','admin'); adm := w.role='admin'; r := case when staff then w.role else g end;
  out := jsonb_build_object('role',w.role,'name',w.name,'grade',w.grade,'rev',s.rev,'day',td);
  if p_rev = s.rev then return out || '{"changed":false}'; end if;
  out := out || jsonb_build_object('changed',true,'needsSetup',s.admin_hash is null,'overrideMode',s.override_mode,
    'facilityConfig',jsonb_build_object('studentHours',s.student_hours,'citizenHours',s.citizen_hours),
    'emergencyBroadcast',s.emergency,
    'bookings',(select coalesce(jsonb_agg(jsonb_build_object('id',b.id,'date',b.date,'slot',b.slot,'zone',b.zone,
        'holder',case when staff or b.owner=dev or b.role in('teacher','admin') then b.holder when b.role='citizen' then '시민 단체 예약' else '학생 예약' end,
        'purpose',case when staff or b.owner=dev or b.role in('teacher','admin') then b.purpose else '체육 활동' end,
        'role',b.role,'status',b.status,'checkedIn',b.checked_in,'mine',b.owner=dev) order by b.date desc, b.slot, b.created_at),'[]')
      from private.bookings b where b.date >= case when staff then td-180 else td end and (staff or b.owner=dev or b.status<>'rejected')),
    'notices',(select coalesce(jsonb_agg(jsonb_build_object('id',n.id,'category',n.category,'targetRole',n.target,'status',n.status,'pinned',n.pinned,'important',n.important,
        'startDate',n.start_date,'endDate',coalesce(n.end_date::text,''),'views',n.views,'title',n.title,'body',n.body,'author',n.author,'time',private.ts(n.created_at),
        'readCount',case when adm then (select count(*) from private.notice_reads x where x.notice_id=n.id) end) order by n.created_at desc),'[]')
      from private.notices n where adm or (n.status<>'unpublished' and n.start_date<=td and (n.end_date is null or n.end_date>=td) and n.target in('all',r))),
    'notifications',(select coalesce(jsonb_agg(to_jsonb(x) order by x.ts desc),'[]') from (
        select f.id,f.type,f.title,f.body,private.ts(f.created_at) as time,extract(epoch from f.created_at) as ts from private.notifications f
        where (f.visible_from is null or f.visible_from<=td) and (f.audience in('all',r,'device:'||dev) or (staff and f.audience='staff') or (adm and f.audience in('student','citizen','teacher')))
        order by f.created_at desc limit 40) x));
  if staff then
    out := out || jsonb_build_object(
      'registeredTeachers',(select coalesce(jsonb_agg(jsonb_build_object('id',t.id,'name',t.name,'grade',t.grade) order by t.name),'[]') from private.staff t),
      'equipmentItems',(select coalesce(jsonb_agg(to_jsonb(e) order by e.id),'[]') from private.equipment e),
      'chatMessages',(select coalesce(jsonb_agg(jsonb_build_object('id',c.id,'channel',c.channel,'sender',c.sender,'grade',c.grade,'to',c.dm_to,'text',c.body,'time',private.ts(c.created_at)) order by c.created_at),'[]')
        from (select * from private.chats c where c.dm_to is null or w.name in(c.dm_to,c.sender) order by c.created_at desc limit 200) c));
  end if;
  if adm then
    out := out || jsonb_build_object('adminTeacherCode',s.invite_code,
      'citizenGroups',(select coalesce(jsonb_agg(jsonb_build_object('id',c.id,'groupName',c.name,'headcount',c.headcount,'priorAgreed',c.prior_agreed,'approved',c.approved) order by c.created_at desc),'[]') from private.citizen_groups c),
      'inquiries',(select coalesce(jsonb_agg(jsonb_build_object('id',i.id,'type',i.type,'sender',i.sender,'role',i.role,'content',i.content,'resolved',i.resolved,'time',private.ts(i.created_at)) order by i.created_at desc),'[]') from (select * from private.inquiries order by created_at desc limit 300) i),
      'adminLogs',(select coalesce(jsonb_agg(jsonb_build_object('id',l.id,'actor',l.actor,'action',l.action,'detail',l.detail,'time',private.ts(l.created_at)) order by l.created_at desc),'[]') from (select * from private.logs order by created_at desc limit 50) l));
  end if;
  return out;
end $$;

create function public.pp_login(p_kind text, p_name text, p_grade text, p_secret text, p_code text) returns jsonb
language plpgsql security definer set search_path='' as $$
declare s private.settings; t private.staff; nm text := btrim(coalesce(p_name,'')); k text; tok text; rl text; 
begin
  delete from private.attempts where at < now()-interval '1 day';
  delete from private.sessions where expires_at < now();
  k := 'login:'||private.ip()||':'||case when p_kind='teacher' then nm else coalesce(p_kind,'') end;
  if private.hits(k,'10 minutes')>=5 or private.hits('login:'||private.ip(),'10 minutes')>=60 then
    return '{"ok":false,"error":"여러 번 틀려서 잠시 잠겼습니다. 10분 뒤 다시 시도해 주세요."}'; end if;
  if length(coalesce(p_secret,''))>72 or length(nm)>24 then return '{"ok":false,"error":"입력한 내용이 너무 깁니다."}'; end if;
  select * into s from private.settings for update;
  if p_kind='setup' then
    if s.admin_hash is not null then return '{"ok":false,"error":"관리자 비밀번호가 이미 등록되어 있습니다."}'; end if;
    if s.setup_hash is null or private.sha(upper(btrim(coalesce(p_code,'')))) <> s.setup_hash then
      perform private.hit(k); perform private.hit('login:'||private.ip()); return '{"ok":false,"error":"최초 설정 코드가 올바르지 않습니다."}'; end if;
    if length(coalesce(p_secret,''))<8 then return '{"ok":false,"error":"관리자 비밀번호는 8자리 이상으로 정해 주세요."}'; end if;
    update private.settings set admin_hash=extensions.crypt(p_secret,extensions.gen_salt('bf',10)), setup_hash=null, rev=rev+1 where id;
    rl := 'admin';
  elsif p_kind='admin' then
    if s.admin_hash is null or extensions.crypt(coalesce(p_secret,''),s.admin_hash)<>s.admin_hash then
      perform private.hit(k); perform private.hit('login:'||private.ip()); return '{"ok":false,"error":"관리자 비밀번호가 일치하지 않습니다."}'; end if;
    rl := 'admin';
  elsif p_kind='register' then
    if upper(btrim(coalesce(p_code,'')))<>s.invite_code then
      perform private.hit(k); perform private.hit('login:'||private.ip()); return '{"ok":false,"error":"학교 초대코드가 올바르지 않습니다."}'; end if;
    if nm='' or nm='관리자' or nm like '%::%' then return '{"ok":false,"error":"사용할 수 없는 성함입니다."}'; end if;
    if coalesce(p_grade,'') not in('1','2','3','4','5','6','전담') then return '{"ok":false,"error":"담당 학년을 선택해 주세요."}'; end if;
    if length(coalesce(p_secret,''))<6 then return '{"ok":false,"error":"비밀번호는 6자리 이상으로 정해 주세요."}'; end if;
    insert into private.staff(name,grade,pin_hash) values(nm,p_grade,extensions.crypt(p_secret,extensions.gen_salt('bf',10))) on conflict(name) do nothing returning * into t;
    if t.id is null then return '{"ok":false,"error":"이미 등록된 성함입니다. 비밀번호를 잊으셨다면 관리자에게 계정 해제를 요청해 주세요."}'; end if;
    update private.settings set rev=rev+1 where id; rl := 'teacher';
  elsif p_kind='teacher' then
    select * into t from private.staff where name=nm;
    if t.id is null or extensions.crypt(coalesce(p_secret,''),t.pin_hash)<>t.pin_hash then
      perform private.hit(k); perform private.hit('login:'||private.ip()); return '{"ok":false,"error":"등록되지 않았거나 비밀번호가 일치하지 않습니다."}'; end if;
    rl := 'teacher';
  else return '{"ok":false,"error":"잘못된 요청입니다."}'; end if;
  delete from private.attempts where key=k;
  tok := encode(extensions.gen_random_bytes(32),'hex');
  insert into private.sessions values(private.sha(tok),rl,t.id,now()+interval '12 hours');
  return jsonb_build_object('ok',true,'token',tok,'role',rl,'name',coalesce(t.name,'관리자'),'grade',coalesce(t.grade,'관리'));
end $$;

create function private.act(p_token text, p_device text, p_guest text, p_action text, a jsonb) returns text
language plpgsql set search_path='' as $$
declare w record; dev text; staff boolean; adm boolean; g text := case when p_guest='citizen' then 'citizen' else 'student' end;
  b private.bookings; n private.notices; i private.inquiries; c private.citizen_groups; t private.staff; st text; x text; y text; d date; d2 date; k text; td date := private.today();
  zones text[] := array['중앙 필드','트랙 · 조회대 구역','축구 골대 구역','운동장 전체 (독점)'];
  slots text[] := array['1교시 (09:00~09:40)','2교시 (09:50~10:30)','3교시 (10:50~11:30)','4교시 (11:40~12:20)','점심시간 (12:20~13:20)','5교시 (13:20~14:00)','6교시 (14:10~14:50)','방과 후 (15:30~17:30)'];
  denied text := '권한이 없습니다. 다시 로그인해 주세요.'; gone text := '이미 삭제되었거나 찾을 수 없는 항목입니다.';
begin
  if length(coalesce(p_device,''))<16 then return '잘못된 요청입니다.'; end if;
  if length(a::text)>8000 then return '입력한 내용이 너무 깁니다.'; end if;
  dev := private.sha(p_device);
  select * into w from private.who(p_token); staff := w.role in('teacher','admin'); adm := w.role='admin';

  if p_action='logout' then delete from private.sessions where token_hash=private.sha(coalesce(p_token,'')); return null; end if;

  if not staff then
    k := 'write:'||private.ip();
    if private.hits(k,'10 minutes')>=300 then return '요청이 너무 많습니다. 잠시 뒤 다시 시도해 주세요.'; end if;
    perform private.hit(k);
  end if;

  if p_action='notice_read' then
    select * into n from private.notices where id=(a->>'id')::uuid;
    if n.id is null then return gone; end if;
    if not adm and (n.status='unpublished' or n.start_date>td or n.end_date<td or n.target not in('all',case when staff then w.role else g end)) then return gone; end if;
    insert into private.notice_reads values(n.id,dev) on conflict do nothing;
    if found then update private.notices set views=views+1 where id=n.id; end if;
    return null;
  end if;

  update private.settings set rev=rev+1 where id;  -- 모든 변경을 한 줄로 세워 중복 예약을 막음

  case p_action
  when 'book' then
    x:=private.txt(a,'holder',24); y:=private.txt(a,'purpose',30); d:=(a->>'date')::date;
    if x='' or y='' then return '학급과 활동 내용을 입력해 주세요.'; end if;
    if not (a->>'zone')=any(zones) or not (a->>'slot')=any(slots) then return '시간과 구역을 선택해 주세요.'; end if;
    if d<td or d>td+6 then return '오늘부터 7일 안의 날짜만 예약할 수 있습니다.'; end if;
    if (d + substring(a->>'slot' from '~(\d\d:\d\d)')::time) at time zone 'Asia/Seoul' < now() then return '이미 지난 시간은 예약할 수 없습니다.'; end if;
    if not staff and (select count(*) from private.bookings where owner=dev and status='pending' and date>=td)>=3 then return '승인 대기 중인 예약이 3건 있습니다. 승인된 뒤 다시 신청해 주세요.'; end if;
    if exists(select 1 from private.bookings q where q.date=d and q.slot=a->>'slot' and q.status<>'rejected' and (q.zone=a->>'zone' or q.zone=zones[4] or a->>'zone'=zones[4])) then return '선택하신 시간과 구역에 이미 예약이 있습니다.'; end if;
    insert into private.bookings(date,slot,zone,holder,purpose,role,status,owner) values(d,a->>'slot',a->>'zone',x,y,case when staff then w.role else g end,case when staff then 'approved' else 'pending' end,dev);
    perform private.notify('staff','booking','예약 신청 ('||x||')',d||' '||(a->>'slot')||' · '||(a->>'zone')||' ('||y||')');
  when 'booking_status' then
    if not staff then return denied; end if;
    if coalesce(a->>'status','') not in('approved','rejected') then return '잘못된 요청입니다.'; end if;
    update private.bookings set status=a->>'status' where id=(a->>'id')::uuid and status='pending' returning * into b;
    if b.id is null then return '이미 처리된 예약입니다.'; end if;
    st := case b.status when 'approved' then '예약 승인' else '예약 거절' end;
    perform private.notify('device:'||b.owner,'booking',st||' ('||b.holder||')',b.date||' '||b.slot||case b.status when 'approved' then ' 이용이 승인되었습니다.' else ' 예약이 반려되었습니다.' end);
    perform private.log(w.name,st,b.date||' '||b.slot||' · '||b.holder);
  when 'booking_cancel' then
    delete from private.bookings where id=(a->>'id')::uuid and (staff or owner=dev) returning * into b;
    if b.id is null then return '본인이 신청한 예약만 취소할 수 있습니다.'; end if;
    if staff then
      perform private.log(w.name,'예약 취소',b.date||' '||b.slot||' · '||b.holder);
      if b.owner<>dev then perform private.notify('device:'||b.owner,'booking','예약 취소 ('||b.holder||')',b.date||' '||b.slot||' 예약이 취소되었습니다.'); end if;
    end if;
  when 'booking_zone' then
    if not adm then return denied; end if;
    if not (a->>'zone')=any(zones) then return '구역을 선택해 주세요.'; end if;
    select * into b from private.bookings where id=(a->>'id')::uuid;
    if b.id is null then return gone; end if;
    if b.status<>'rejected' and exists(select 1 from private.bookings q where q.id<>b.id and q.date=b.date and q.slot=b.slot and q.status<>'rejected' and (q.zone=a->>'zone' or q.zone=zones[4] or a->>'zone'=zones[4])) then return '그 구역에는 이미 다른 예약이 있습니다.'; end if;
    update private.bookings set zone=a->>'zone' where id=b.id;
    perform private.log(w.name,'예약 구역 변경',b.holder||' ('||b.date||' '||b.slot||') → '||(a->>'zone'));
  when 'checkin' then
    update private.bookings set checked_in=true where id=(a->>'id')::uuid and (staff or owner=dev) and status='approved' and date=td returning * into b;
    if b.id is null then return '승인된 오늘 예약만, 신청한 기기나 선생님이 확인할 수 있습니다.'; end if;
    perform private.notify('staff','checkin','이용 확인 ('||b.holder||')',b.zone||' 현장 출석이 확인되었습니다.');
  when 'notice_save' then
    if not adm then return denied; end if;
    x:=private.txt(a,'title',80); y:=private.txt(a,'body',1000);
    if x='' or y='' then return '제목과 내용을 입력해 주세요.'; end if;
    if coalesce(a->>'targetRole','') not in('all','student','citizen','teacher','admin') or coalesce(a->>'status','') not in('published','scheduled','unpublished')
      or coalesce(a->>'category','') not in('일반 공지','중요 공지','긴급 공지','시설 이용 안내','예약 관련 안내','행사 및 일정 안내') then return '공지 설정을 확인해 주세요.'; end if;
    d:=coalesce(nullif(a->>'startDate','')::date,td); d2:=nullif(a->>'endDate','')::date;
    if d2<d then return '종료일이 시작일보다 빠릅니다.'; end if;
    if nullif(a->>'id','') is not null then
      update private.notices set category=a->>'category',target=a->>'targetRole',status=a->>'status',pinned=coalesce((a->>'pinned')::boolean,false),important=coalesce((a->>'important')::boolean,false),start_date=d,end_date=d2,title=x,body=y where id=(a->>'id')::uuid;
      if not found then return gone; end if;
      perform private.log(w.name,'공지사항 수정',x);
    else
      insert into private.notices(category,target,status,pinned,important,start_date,end_date,title,body) values(a->>'category',a->>'targetRole',a->>'status',coalesce((a->>'pinned')::boolean,false),coalesce((a->>'important')::boolean,false),d,d2,x,y);
      perform private.log(w.name,'공지사항 등록',x);
      if a->>'status'<>'unpublished' and coalesce((a->>'notify')::boolean,false) then perform private.notify(a->>'targetRole','notice','['||(a->>'category')||'] '||x,'새 공지가 등록되었습니다.',d); end if;
      if a->>'category'='긴급 공지' and a->>'status'='published' and a->>'targetRole'='all' and d<=td then
        update private.settings set emergency=jsonb_build_object('id',gen_random_uuid(),'message','['||x||'] '||y,'sender',w.name,'time',private.ts(now())) where id; end if;
    end if;
  when 'notice_toggle' then
    if not adm then return denied; end if;
    if a->>'field'='pinned' then update private.notices set pinned=not pinned where id=(a->>'id')::uuid returning * into n;
    else update private.notices set status=case when status='unpublished' then 'published' else 'unpublished' end where id=(a->>'id')::uuid returning * into n; end if;
    if n.id is null then return gone; end if;
    perform private.log(w.name,case when a->>'field'='pinned' then case when n.pinned then '공지 상단 고정' else '공지 고정 해제' end when n.status='unpublished' then '공지 게시 취소' else '공지 게시' end,n.title);
  when 'notice_delete' then
    if not adm then return denied; end if;
    delete from private.notices where id=(a->>'id')::uuid returning * into n;
    if n.id is null then return gone; end if;
    perform private.log(w.name,'공지사항 삭제',n.title);
  when 'facility' then
    if not adm then return denied; end if;
    x:=private.txt(a,'studentHours',20); y:=private.txt(a,'citizenHours',20);
    if x !~ '^([01]\d|2[0-3]):[0-5]\d\s*~\s*([01]\d|2[0-3]):[0-5]\d$' or y !~ '^([01]\d|2[0-3]):[0-5]\d\s*~\s*([01]\d|2[0-3]):[0-5]\d$' then return '시간은 08:30 ~ 15:30 처럼 입력해 주세요.'; end if;
    if coalesce(a->>'overrideMode','') not in('auto','force_allow','force_block') then return '운영 상태를 선택해 주세요.'; end if;
    update private.settings set student_hours=x,citizen_hours=y,override_mode=a->>'overrideMode' where id;
    perform private.log(w.name,'시설 운영 설정 변경','학생('||x||'), 시민('||y||'), 상태('||(a->>'overrideMode')||')');
  when 'override' then
    if not staff then return denied; end if;
    if coalesce(a->>'mode','') not in('auto','force_allow','force_block') then return '운영 상태를 선택해 주세요.'; end if;
    update private.settings set override_mode=a->>'mode' where id;
    perform private.log(w.name,'개방 상태 변경',case a->>'mode' when 'auto' then '자동 판독' when 'force_allow' then '개방 허용' else '출입 통제' end);
  when 'emergency' then
    if not staff then return denied; end if;
    x:=private.txt(a,'message',120); if x='' then return '안내 문구를 입력해 주세요.'; end if;
    update private.settings set emergency=jsonb_build_object('id',gen_random_uuid(),'message',x,'sender',w.name,'time',private.ts(now())) where id;
    perform private.notify('all','emergency','긴급 안내',x); perform private.log(w.name,'긴급 알림 발송',x);
  when 'emergency_clear' then
    if not staff then return denied; end if;
    update private.settings set emergency=null where id; perform private.log(w.name,'긴급 알림 해제','활성 긴급 공지 해제');
  when 'inquiry' then
    x:=private.txt(a,'sender',20); y:=private.txt(a,'content',120);
    if x='' or y='' then return '학급과 내용을 입력해 주세요.'; end if;
    if coalesce(a->>'type','') not in('이용 문의','시설 파손 신고','예약 변경 요청') then return '문의 유형을 선택해 주세요.'; end if;
    insert into private.inquiries(type,sender,role,content) values(a->>'type',x,case when staff then w.role else g end,y);
    perform private.notify('admin','inquiry','새 문의 접수 ('||(a->>'type')||')',x||': '||y);
  when 'inquiry_toggle' then
    if not adm then return denied; end if;
    update private.inquiries set resolved=not resolved where id=(a->>'id')::uuid returning * into i;
    if i.id is null then return gone; end if;
    perform private.log(w.name,case when i.resolved then '문의 처리 완료' else '문의 미처리 전환' end,'['||i.type||'] '||i.sender);
  when 'citizen' then
    x:=private.txt(a,'groupName',30); if x='' then return '단체명을 입력해 주세요.'; end if;
    insert into private.citizen_groups(name,headcount,prior_agreed) values(x,least(200,greatest(1,(a->>'headcount')::int)),coalesce((a->>'priorAgreed')::boolean,false)) returning * into c;
    perform private.notify('admin','citizen','시민 단체 등록 ('||x||')','인원 '||c.headcount||'명 · '||case when c.prior_agreed then '사전 협의 완료' else '사전 협의 확인 필요' end);
  when 'citizen_toggle' then
    if not adm then return denied; end if;
    update private.citizen_groups set approved=not approved where id=(a->>'id')::uuid returning * into c;
    if c.id is null then return gone; end if;
    perform private.log(w.name,case when c.approved then '시민 단체 승인' else '시민 단체 승인 취소' end,c.name);
  when 'chat' then
    if not staff then return denied; end if;
    x:=private.txt(a,'text',150); y:=a->>'channel'; if x='' then return '내용을 입력해 주세요.'; end if;
    if y in('all','low','mid','high') then insert into private.chats(channel,sender,grade,body) values(y,w.name,w.grade,x);
    else
      y:=a->>'to'; if y is null or y=w.name or not (y='관리자' or exists(select 1 from private.staff where name=y)) then return '받는 선생님을 선택해 주세요.'; end if;
      insert into private.chats(channel,sender,grade,dm_to,body) values('dm',w.name,w.grade,y,x);
    end if;
  when 'equipment' then
    if not staff then return denied; end if;
    update private.equipment set borrowed=borrowed+case when a->>'dir'='out' then 1 else -1 end where id=(a->>'id')::int and borrowed+case when a->>'dir'='out' then 1 else -1 end between 0 and total;
    if not found then return '더 이상 바꿀 수 없는 수량입니다.'; end if;
  when 'invite' then
    if not adm then return denied; end if;
    update private.settings set invite_code=private.new_code() where id; perform private.log(w.name,'교사 초대코드 재발급','기존 코드 만료');
  when 'staff_grade' then
    if not adm then return denied; end if;
    if coalesce(a->>'grade','') not in('1','2','3','4','5','6','전담') then return '담당 학년을 선택해 주세요.'; end if;
    update private.staff set grade=a->>'grade' where id=(a->>'id')::uuid returning * into t; if t.id is null then return gone; end if;
    perform private.log(w.name,'교사 담당 변경',t.name||' → '||t.grade);
  when 'staff_remove' then
    if not adm then return denied; end if;
    delete from private.staff where id=(a->>'id')::uuid returning * into t; if t.id is null then return gone; end if;
    perform private.log(w.name,'교사 권한 해제',t.name||' 계정 삭제');
  when 'admin_password' then
    if not adm then return denied; end if;
    if length(coalesce(a->>'next','')) not between 8 and 72 then return '새 비밀번호는 8자리 이상으로 정해 주세요.'; end if;
    if private.hits('pw',interval '10 minutes')>=5 then return '여러 번 틀려서 잠시 잠겼습니다.'; end if;
    if (select extensions.crypt(coalesce(a->>'current',''),admin_hash)<>admin_hash from private.settings) then perform private.hit('pw'); return '현재 비밀번호가 일치하지 않습니다.'; end if;
    update private.settings set admin_hash=extensions.crypt(a->>'next',extensions.gen_salt('bf',10)) where id;
    delete from private.sessions where role='admin' and token_hash<>private.sha(p_token);
    perform private.log(w.name,'관리자 비밀번호 변경','다른 기기 로그인 해제');
  else return '잘못된 요청입니다.';
  end case;
  return null;
exception when invalid_text_representation or invalid_datetime_format or datetime_field_overflow or numeric_value_out_of_range then return '입력한 내용을 확인해 주세요.';
end $$;

create function public.pp_act(p_token text, p_device text, p_guest text, p_action text, p_args jsonb) returns jsonb
language plpgsql security definer set search_path='' as $$
declare e text;
begin
  e := private.act(p_token,p_device,p_guest,p_action,coalesce(p_args,'{}'));
  return jsonb_build_object('ok',e is null,'error',e,'state',public.pp_state(case when p_action='logout' then null else p_token end,p_device,p_guest,0));
end $$;

revoke all on all functions in schema private from public;
revoke all on function public.pp_state, public.pp_login, public.pp_act from public;
grant execute on function public.pp_state, public.pp_login, public.pp_act to anon, authenticated;

insert into private.settings(invite_code) values(private.new_code());
insert into private.equipment(id,name,total) values(1,'피구공 (소프트)',16),(2,'축구공 (4호)',14),(3,'티볼 세트',4),(4,'팀 조끼 (10벌)',6);
insert into private.notices(category,target,status,pinned,important,start_date,title,body,author) values('시설 이용 안내','all','published',true,true,private.today(),'운동장 이용 전 준비운동 및 안전 수칙 안내','운동장 이용 전 가벼운 준비운동을 실시하고, 축구 골대에 매달리지 않도록 주의해 주세요.','체육안전부');
