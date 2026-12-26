-- Support administrator-wide, custom-role, and per-account permission overrides.
create or replace function private.current_user_has_permission(p_key text)
returns boolean language sql stable security definer set search_path = '' as $$
  select coalesce((
    select case
      when private.is_school_admin() then true
      when coalesce(s.payload->'settings'->'userPermOverrides'->u.id::text,'{}'::jsonb) ? p_key
        then coalesce((s.payload->'settings'->'userPermOverrides'->u.id::text->>p_key)::boolean,false)
      when (s.payload->'settings'->'customRoleAccounts'->>u.id::text) is not null then (
        select coalesce((r.value->'permissions'->>p_key)::boolean,false)
        from jsonb_array_elements(coalesce(s.payload->'settings'->'customRoles','[]'::jsonb)) as r(value)
        where r.value->>'id'=s.payload->'settings'->'customRoleAccounts'->>u.id::text limit 1
      )
      else coalesce((s.payload->'perms'->u.role->>p_key)::boolean,false)
    end
    from public.user_profiles u
    join public.school_data s on s.id='settings:main' and s.record_type='settings'
    where u.id=(select auth.uid()) limit 1
  ),false)
$$;
revoke all on function private.current_user_has_permission(text) from public, anon;
grant execute on function private.current_user_has_permission(text) to authenticated;

-- Allow authenticated clients to read only a dedicated, non-sensitive role-permissions row.
-- Admin-only write access remains enforced by the existing admins-manage-school-data policy.
create or replace function private.can_access_school_data(p_type text, p_parent uuid, p_class text, p_record_id text)
returns boolean language sql stable security definer set search_path = '' as $$
 select case
  when (select auth.uid()) is null then false
  when private.is_school_admin() then true
  when p_type = 'settings' and p_record_id = 'settings:permissions' then true
  when p_type = 'duty_schedule' then private.current_user_has_permission('dutyView')
  when private.current_school_role() = 'parent' then p_parent = (select auth.uid()) or p_type = 'class'
  when private.current_school_role() in ('teacher','screen','counselor','deputy') then
    p_type in ('student','student_photo','request','pending','message','delay_notice','class') and exists (
      select 1 from public.user_profiles u where u.id = (select auth.uid())
      and (u.class_name = p_class or p_class = any(u.class_names))
    )
  when private.current_school_role() = 'supervisor' then
    p_type in ('request','message','delay_notice') or (p_type = 'student' and exists (
      select 1 from public.school_data r where r.record_type = 'request'
      and r.payload->>'sid' = substring(p_record_id from 9)
      and r.payload->>'status' in ('sent','onway')
    ))
  else false end
$$;

-- A parent may create a leave request only when the administrator grants the role permission.
drop policy if exists "parents insert own operations" on public.school_data;
create policy "parents insert own operations" on public.school_data for insert to authenticated
with check (
  private.current_school_role() = 'parent'
  and record_type in ('request','pending','message','delay_notice')
  and parent_id = (select auth.uid())
  and (record_type <> 'message' or coalesce(payload->>'kind','') <> 'leaveRequest' or private.current_user_has_permission('leaveCreate'))
);
