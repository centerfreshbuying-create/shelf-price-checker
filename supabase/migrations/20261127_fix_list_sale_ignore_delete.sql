-- To fix list: show sale vs regular price, Ignore and Delete from the list, Ignored and Deleted tabs.
-- Deleted items can be restored for 30 days; after that they are gone for good (stay out of every list).

create table if not exists public.pc_deleted (
  area_id uuid not null references public.pc_areas(id) on delete cascade,
  my_key text not null,
  owner uuid not null,
  name text,
  deleted_by uuid,
  deleted_at timestamptz not null default now(),
  purged boolean not null default false,
  primary key (area_id, my_key)
);
alter table public.pc_deleted enable row level security;
revoke all on public.pc_deleted from anon, authenticated;

-- rebuild keeps deleted items out, and carries each store's regular price ("r") so sales can be shown
create or replace function public.pc_compare_build(p_area uuid)
 returns void language plpgsql security definer set search_path to '' set statement_timeout to '300s'
as $function$
declare v_mine uuid;
begin
  perform public.pc_items_build(p_area);
  select id into v_mine from public.pc_stores where area_id = p_area and is_mine limit 1;
  delete from public.pc_compare where area_id = p_area;
  if v_mine is null then return; end if;
  insert into public.pc_compare (area_id, my_key, owner, barcode, name, size, image_url, url, my_price, low_price, low_store, n_stores, diff, verdict, stores)
  select p_area, m.key, m.owner, m.barcode, m.name, m.size, m.image_url, m.url, m.price,
    a.low, (a.stores->0->>'s')::uuid, coalesce(a.n, 0), m.price - a.low,
    case when exists (select 1 from public.pc_deleted d where d.area_id = p_area and d.my_key = m.key) then 'deleted'
         when exists (select 1 from public.pc_ignore g where g.area_id = p_area and g.my_key = m.key) then 'ignored'
         when a.low is null then 'alone' when m.price > a.low then 'higher' when m.price < a.low then 'cheaper' else 'same' end,
    coalesce(a.stores, '[]')
  from public.pc_catalog m
  left join lateral (
    select min(c.price) low, count(*)::int n,
      jsonb_agg(jsonb_build_object('s', x.store_id, 'p', c.price, 'r', c.reg_price, 'n', c.name, 'k', x.kind, 'u', c.url) order by c.price) stores
    from public.pc_match x
    join public.pc_stores s on s.id = x.store_id and s.area_id = p_area and s.enabled
    join public.pc_catalog c on c.store_id = x.store_id and c.key = x.key
    where x.my_key = m.key
  ) a on true
  where m.store_id = v_mine;
end $function$;

-- p_tab: todo | fixed | ignored | deleted
create or replace function public.pc_fix_list(p_area uuid, p_min_pct numeric, p_tab text, p_q text, p_limit integer, p_offset integer)
 returns jsonb language plpgsql stable security definer set search_path to ''
as $function$
declare v_org uuid := (select public.pc_org()); v_min numeric := least(greatest(coalesce(p_min_pct, 50), 0), 100000);
  v_q text := replace(replace(replace(coalesce(p_q, ''), '\', ''), '%', ''), '_', ''); v_mine uuid; v_out jsonb;
begin
  if v_org is null or not public.pc_can_area(p_area) then raise exception 'You don''t have this location.'; end if;
  select id into v_mine from public.pc_stores where area_id = p_area and is_mine limit 1;
  with base as (
    select c.my_key, c.barcode, c.name, c.size, c.image_url, c.my_price, c.low_price, c.low_store, c.diff, c.stores, c.verdict,
      case when c.my_price > 0 and c.low_price > 0 then round(c.diff / c.my_price * 100) end pct,
      f.fixed_at, f.my_price fixed_my, nullif(f.low_price, 'Infinity') fixed_low,
      (f.my_key is not null and c.low_price >= f.low_price) hidden,
      g.created_at ignored_at, d.deleted_at, d.purged
    from public.pc_compare c
    left join public.pc_fixed f on f.area_id = c.area_id and f.my_key = c.my_key and f.owner = v_org
    left join public.pc_ignore g on g.area_id = c.area_id and g.my_key = c.my_key and g.owner = v_org
    left join public.pc_deleted d on d.area_id = c.area_id and d.my_key = c.my_key and d.owner = v_org
    where c.area_id = p_area and c.owner = v_org
      and (v_q = '' or case when v_q ~ '^\d{4,}$' then c.barcode like '%' || v_q || '%' else c.name ilike '%' || v_q || '%' end)
  ), hi as (
    select * from base b where b.deleted_at is null and b.verdict = 'higher' and b.low_price > 0 and b.my_price > 0
  ), pick as (
    select * from hi b where p_tab in ('todo', 'fixed') and case when p_tab = 'fixed' then b.hidden else not b.hidden and b.pct >= v_min end
    union all select * from base b where p_tab = 'ignored' and b.deleted_at is null and b.ignored_at is not null
    union all select * from base b where p_tab = 'deleted' and b.deleted_at is not null and not b.purged
  ), page as (
    select * from pick
    order by case p_tab when 'fixed' then extract(epoch from fixed_at) when 'ignored' then extract(epoch from ignored_at) when 'deleted' then extract(epoch from deleted_at) end desc nulls last,
      pct desc nulls last, my_key
    limit least(greatest(coalesce(p_limit, 100), 1), 500) offset greatest(coalesce(p_offset, 0), 0)
  ), rows as (
    -- add each store's regular price fresh from its catalog, so a sale shows as "Sale $2.00 · Reg $4.99"
    select p.*, (select mc.reg_price from public.pc_catalog mc where mc.store_id = v_mine and mc.key = p.my_key) my_reg,
      (select coalesce(jsonb_agg(e || jsonb_build_object('r', cat.reg_price)), '[]'::jsonb)
         from jsonb_array_elements(case when jsonb_typeof(p.stores) = 'array' then p.stores else '[]'::jsonb end) e
         left join public.pc_match m on m.store_id = (e->>'s')::uuid and m.my_key = p.my_key
         left join public.pc_catalog cat on cat.store_id = m.store_id and cat.key = m.key) stores2,
      greatest(0, 30 - floor(extract(epoch from now() - p.deleted_at) / 86400))::int days_left
    from page p
  )
  select jsonb_build_object(
    'todo', (select count(*) from hi b where not b.hidden and b.pct >= v_min),
    'fixed', (select count(*) from hi b where b.hidden),
    'back', (select count(*) from hi b where not b.hidden and b.fixed_low < 'Infinity' and b.pct >= v_min),
    'ignored', (select count(*) from base b where b.deleted_at is null and b.ignored_at is not null),
    'deleted', (select count(*) from base b where b.deleted_at is not null and not b.purged),
    'rows', coalesce((select jsonb_agg(to_jsonb(r) - 'stores2' - 'purged' || jsonb_build_object('stores', r.stores2)) from rows r), '[]'::jsonb))
  into v_out;
  return v_out;
end $function$;

-- delete from the lists (p_on = true) or restore (false); restore only while inside the 30 days
create or replace function public.pc_delete_item(p_area uuid, p_key text, p_on boolean)
 returns void language plpgsql security definer set search_path to ''
as $function$
declare v_org uuid := (select public.pc_org()); c public.pc_compare;
begin
  if v_org is null or not public.pc_can_area(p_area) then raise exception 'You don''t have this location.'; end if;
  select * into c from public.pc_compare where area_id = p_area and my_key = p_key and owner = v_org;
  if not found then raise exception 'Item not found.'; end if;
  if p_on then
    insert into public.pc_deleted (area_id, my_key, owner, name, deleted_by) values (p_area, p_key, v_org, c.name, auth.uid())
    on conflict (area_id, my_key) do update set deleted_at = now(), deleted_by = excluded.deleted_by, purged = false, name = excluded.name;
    update public.pc_compare set verdict = 'deleted' where area_id = p_area and my_key = p_key and owner = v_org;
  else
    delete from public.pc_deleted where area_id = p_area and my_key = p_key and owner = v_org and not purged;
    if not found then raise exception 'This item was deleted more than 30 days ago and can''t be restored.'; end if;
    update public.pc_compare set verdict = case
        when exists (select 1 from public.pc_ignore g where g.area_id = p_area and g.my_key = p_key) then 'ignored'
        when low_price is null then 'alone' when my_price > low_price then 'higher' when my_price < low_price then 'cheaper' else 'same' end
    where area_id = p_area and my_key = p_key and owner = v_org;
  end if;
end $function$;
revoke all on function public.pc_delete_item(uuid, text, boolean) from public, anon;
grant execute on function public.pc_delete_item(uuid, text, boolean) to authenticated;

-- ignoring or un-ignoring must never bring a deleted item back
create or replace function public.pc_ignore_item(p_area uuid, p_key text, p_on boolean)
 returns void language plpgsql security definer set search_path to ''
as $function$
declare v_org uuid := (select public.pc_org());
begin
  if v_org is null or not public.pc_can_area(p_area) then raise exception 'You don''t have this location.'; end if;
  if not exists (select 1 from public.pc_compare where area_id = p_area and my_key = p_key and owner = v_org) then raise exception 'Item not found.'; end if;
  if p_on then
    insert into public.pc_ignore (area_id, my_key, owner) values (p_area, p_key, v_org) on conflict do nothing;
    update public.pc_compare set verdict = 'ignored' where area_id = p_area and my_key = p_key and owner = v_org and verdict <> 'deleted';
  else
    delete from public.pc_ignore where area_id = p_area and my_key = p_key and owner = v_org;
    update public.pc_compare set verdict = case when low_price is null then 'alone' when my_price > low_price then 'higher' when my_price < low_price then 'cheaper' else 'same' end
    where area_id = p_area and my_key = p_key and owner = v_org and verdict <> 'deleted';
  end if;
end $function$;

-- nightly: anything deleted more than 30 days ago can no longer be restored (it stays out of every list)
create or replace function public.pc_deleted_purge() returns int language sql security definer set search_path to '' as $$
  with u as (update public.pc_deleted set purged = true where not purged and deleted_at < now() - interval '30 days' returning 1) select count(*)::int from u;
$$;
revoke all on function public.pc_deleted_purge() from public, anon, authenticated;
do $$ begin
  if exists (select 1 from pg_extension where extname = 'pg_cron') then
    perform cron.unschedule(jobid) from cron.job where jobname = 'pc-deleted-purge';
    perform cron.schedule('pc-deleted-purge', '40 8 * * *', 'select public.pc_deleted_purge()');
  end if;
end $$;
