-- GestMarmo · Perfil GERENTE
-- Rode uma vez no SQL Editor do Supabase. Pode rodar de novo sem problema.
-- O gerente tem o mesmo acesso do dono em tudo (pedidos, financeiro, configurações, RH, ponto, equipe).
-- A única diferença: o gerente não consegue mudar, desativar ou remover quem é dono, nem dar o perfil de dono a alguém.

-- 1. Aceitar o perfil "gerente" nos usuários e nos convites
alter table public.usuarios drop constraint if exists usuarios_perfil_check;
alter table public.usuarios add constraint usuarios_perfil_check
  check (perfil in ('dono','gerente','comercial','financeiro','medidor','producao','serrador','acabador'));
alter table public.convites drop constraint if exists convites_perfil_check;
alter table public.convites add constraint convites_perfil_check
  check (perfil in ('dono','gerente','comercial','financeiro','medidor','producao','serrador','acabador'));

-- 2. O perfil de verdade de quem está logado (dono, gerente, comercial...)
create or replace function public.meu_perfil_real() returns text
language sql stable security definer set search_path = public as $$
  select u.perfil from public.usuarios u
  join public.empresas e on e.id = u.empresa_id
  where u.id = auth.uid() and u.ativo and e.ativa
$$;

-- 3. Para as permissões do banco, o gerente conta como dono.
--    Assim todas as regras que hoje dizem "só o dono" (RH, ponto, equipe, empresa, lixeira...) valem também para ele.
create or replace function public.meu_perfil() returns text
language sql stable security definer set search_path = public as $$
  select case when u.perfil = 'gerente' then 'dono' else u.perfil end
  from public.usuarios u
  join public.empresas e on e.id = u.empresa_id
  where u.id = auth.uid() and u.ativo and e.ativa
$$;
grant execute on function public.meu_perfil_real(), public.meu_perfil() to authenticated;

-- 4. Proteção do dono: só um dono mexe em outro dono
drop policy if exists usuarios_protege_dono_alterar on public.usuarios;
create policy usuarios_protege_dono_alterar on public.usuarios as restrictive for update to authenticated
  using (public.meu_perfil_real() = 'dono' or perfil <> 'dono')
  with check (public.meu_perfil_real() = 'dono' or perfil <> 'dono');
drop policy if exists usuarios_protege_dono_remover on public.usuarios;
create policy usuarios_protege_dono_remover on public.usuarios as restrictive for delete to authenticated
  using (public.meu_perfil_real() = 'dono' or perfil <> 'dono');
drop policy if exists convites_protege_dono on public.convites;
create policy convites_protege_dono on public.convites as restrictive for all to authenticated
  using (public.meu_perfil_real() = 'dono' or perfil <> 'dono')
  with check (public.meu_perfil_real() = 'dono' or perfil <> 'dono');
