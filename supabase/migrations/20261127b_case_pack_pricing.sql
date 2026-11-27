-- Case / pack pricing: compare like for like when one store sells a 12-pack and another sells singles.
-- pc_products.my_pack: how many units your selling price is for (e.g. 12 for "$16.99 a case of 12").
-- pc_prices.pack: how many units a store's price is for, when entered by hand.
-- Each store's price is turned into "the same amount you sell" (e) before finding the lowest.

alter table public.pc_products add column if not exists my_pack int check (my_pack between 1 and 1000);
alter table public.pc_prices add column if not exists pack int check (pack between 1 and 1000);

-- A store's price, restated for the number of units your price is for.
-- When only one side's pack count is known, the sizes of the two prices decide whether it's the same pack:
-- a price at least half of the other one is taken as the same pack; a much smaller one is a single unit.
create or replace function public.pc_equiv(p_my numeric, p_my_n int, p_price numeric, p_n int)
 returns numeric language sql immutable set search_path to ''
as $$
  select round(case
    when p_price is null then null
    when coalesce(p_my_n, 1) > 1 and coalesce(p_n, 1) > 1 then p_price * p_my_n / p_n
    when coalesce(p_n, 1) > 1 then case when p_my is not null and p_my >= p_price * 0.5 then p_price else p_price / p_n end
    when coalesce(p_my_n, 1) > 1 then case when p_my is null or p_price >= p_my * 0.5 then p_price else p_price * p_my_n end
    else p_price end, 2)
$$;

alter table public.pc_compare add column if not exists my_pack int;

create or replace function public.pc_compare_build(p_area uuid)
 returns void language plpgsql security definer set search_path to '' set statement_timeout to '300s'
as $function$
declare v_mine uuid;
begin
  perform public.pc_items_build(p_area);
  select id into v_mine from public.pc_stores where area_id = p_area and is_mine limit 1;
  delete from public.pc_compare where area_id = p_area;
  if v_mine is null then return; end if;
  insert into public.pc_compare (area_id, my_key, owner, barcode, name, size, image_url, url, my_price, low_price, low_store, n_stores, diff, verdict, stores, my_pack)
  with packs as (select pp.owner, ltrim(pp.barcode, '0') b, max(pp.my_pack) n from public.pc_products pp where pp.my_pack is not null group by 1, 2)
  select p_area, m.key, m.owner, m.barcode, m.name, m.size, m.image_url, m.url, m.price,
    a.low, (a.stores->0->>'s')::uuid, coalesce(a.n, 0), m.price - a.low,
    case when exists (select 1 from public.pc_deleted d where d.area_id = p_area and d.my_key = m.key) then 'deleted'
         when exists (select 1 from public.pc_ignore g where g.area_id = p_area and g.my_key = m.key) then 'ignored'
         when a.low is null then 'alone' when m.price > a.low then 'higher' when m.price < a.low then 'cheaper' else 'same' end,
    coalesce(a.stores, '[]'), pk.n
  from public.pc_catalog m
  left join packs on packs.owner = m.owner and packs.b = ltrim(m.barcode, '0')
  cross join lateral (select coalesce(packs.n, nullif(m.cnt, 1)) n) pk
  left join lateral (
    select min(q.e) low, count(*)::int n,
      jsonb_agg(jsonb_build_object('s', q.store_id, 'p', q.price, 'r', q.reg_price, 'c', q.cnt, 'e', q.e, 'n', q.name, 'k', q.kind, 'u', q.url) order by q.e) stores
    from (select x.store_id, x.kind, c.price, c.reg_price, nullif(c.cnt, 1) cnt, c.name, c.url, public.pc_equiv(m.price, pk.n, c.price, c.cnt) e
      from public.pc_match x
      join public.pc_stores s on s.id = x.store_id and s.area_id = p_area and s.enabled
      join public.pc_catalog c on c.store_id = x.store_id and c.key = x.key
      where x.my_key = m.key) q
  ) a on true
  where m.store_id = v_mine;
end $function$;

-- Set how many units your price is for, and re-run the comparison for that item right away (every location).
create or replace function public.pc_set_pack(p_product uuid, p_pack int)
 returns void language plpgsql security definer set search_path to ''
as $function$
declare v_org uuid := (select public.pc_org()); v_bc text; v_n int := p_pack;
begin
  if v_org is null then raise exception 'No access.'; end if;
  if p_pack is not null and (p_pack < 1 or p_pack > 1000) then raise exception 'Enter a pack size from 1 to 1000.'; end if;
  update public.pc_products set my_pack = p_pack where id = p_product and owner = v_org returning ltrim(barcode, '0') into v_bc;
  if not found then raise exception 'Item not found.'; end if;
  if coalesce(v_bc, '') = '' then return; end if;
  update public.pc_compare c set stores = z.stores, low_price = z.low, low_store = (z.stores->0->>'s')::uuid, diff = c.my_price - z.low, my_pack = z.pn,
    verdict = case when c.verdict in ('deleted', 'ignored') then c.verdict when z.low is null then 'alone' when c.my_price > z.low then 'higher' when c.my_price < z.low then 'cheaper' else 'same' end
  from (
    select c2.area_id, c2.my_key, pk.n pn, min(q.e) low,
      coalesce(jsonb_agg(q.el || jsonb_build_object('c', q.cnt, 'e', q.e) order by q.e) filter (where q.el is not null), '[]'::jsonb) stores
    from public.pc_compare c2
    join public.pc_stores ms on ms.area_id = c2.area_id and ms.is_mine
    left join public.pc_catalog mc on mc.store_id = ms.id and mc.key = c2.my_key
    cross join lateral (select coalesce(v_n, nullif(mc.cnt, 1)) n) pk
    left join lateral (
      select e el, nullif(cat.cnt, 1) cnt, public.pc_equiv(c2.my_price, pk.n, (e->>'p')::numeric, cat.cnt) e
      from jsonb_array_elements(c2.stores) e
      left join public.pc_match m on m.store_id = (e->>'s')::uuid and m.my_key = c2.my_key
      left join public.pc_catalog cat on cat.store_id = m.store_id and cat.key = m.key
    ) q on true
    where c2.owner = v_org and ltrim(c2.barcode, '0') = v_bc and jsonb_typeof(c2.stores) = 'array'
    group by c2.area_id, c2.my_key, pk.n
  ) z
  where c.area_id = z.area_id and c.my_key = z.my_key;
end $function$;
revoke all on function public.pc_set_pack(uuid, int) from public, anon;
grant execute on function public.pc_set_pack(uuid, int) to authenticated;
