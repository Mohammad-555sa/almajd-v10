-- Leave portal permission and validation migration for almajd-v9.
-- This migration file is packaged for review; it is NOT applied to the live database.

alter table public.school_data drop constraint if exists school_data_record_type_check;
alter table public.school_data add constraint school_data_record_type_check check (record_type in ('student','student_photo','request','pending','history','message','delay_notice','class','settings','duty_schedule'));

create or replace function private.validate_parent_school_data_insert()
returns trigger language plpgsql security definer set search_path = ''
as $$
declare student_class text;
begin
  if coalesce(current_setting('request.jwt.claim.role', true), '') = 'service_role' then return new; end if;
  if (select auth.uid()) is null then raise exception 'Authentication required'; end if;

  if private.current_school_role() = 'parent' and new.record_type in ('request','delay_notice') then
    select class_name into student_class from public.school_data
    where id = 'student:' || (new.payload->>'sid') and record_type='student'
      and parent_id = (select auth.uid());
    if student_class is null then raise exception 'The student is not linked to this parent'; end if;
    new.parent_id := (select auth.uid());
    new.class_name := student_class;
  elsif new.record_type = 'message' and new.payload->>'kind' = 'leaveRequest' then
    if not private.is_school_admin() and not private.current_user_has_permission('leaveCreate') then raise exception 'Leave request permission required'; end if;
    select class_name into student_class from public.school_data
    where id = 'student:' || (new.payload->>'sid') and record_type='student';
    if student_class is null then raise exception 'Student not found'; end if;
    if private.current_school_role() = 'parent' then
      if not exists(select 1 from public.school_data where id='student:'||(new.payload->>'sid') and parent_id=(select auth.uid())) then
        raise exception 'The student is not linked to this parent';
      end if;
      new.parent_id := (select auth.uid());
    end if;
    new.class_name := student_class;
  end if;
  return new;
end
$$;

create or replace function private.validate_leave_request_update()
returns trigger language plpgsql security definer set search_path = ''
as $$
begin
  if private.is_school_admin() then return new; end if;
  if old.record_type <> 'message' or coalesce(old.payload->>'kind','') <> 'leaveRequest' then return new; end if;
  if new.id <> old.id or new.parent_id is distinct from old.parent_id or new.class_name is distinct from old.class_name
    or new.payload->>'sid' is distinct from old.payload->>'sid' then
    raise exception 'Leave request identity cannot be changed';
  end if;
  if new.payload->>'status' is distinct from old.payload->>'status' then
    if private.current_school_role()='parent' and old.payload->>'status'='pending' and new.payload->>'status'='cancelled' then
      if not private.current_user_has_permission('leaveCancel') or new.payload->>'cancelledBy' is distinct from (select auth.uid())::text then raise exception 'Parent leave cancellation permission required'; end if;
    elsif old.payload->>'status'='pending' and new.payload->>'status' in ('approved','rejected') then
      if not private.current_user_has_permission('leaveReview') then raise exception 'Leave review permission required'; end if;
    elsif old.payload->>'status'='approved' and new.payload->>'status'='exited' then
      if not private.current_user_has_permission('leaveExit') then raise exception 'Leave exit permission required'; end if;
    else
      raise exception 'Invalid leave request status transition';
    end if;
  end if;
  return new;
end
$$;
drop trigger if exists validate_leave_request_update on public.school_data;
create trigger validate_leave_request_update before update on public.school_data
for each row execute function private.validate_leave_request_update();

-- Enable the parent cancellation permission for existing school settings, if present.
update public.school_data
set payload = jsonb_set(coalesce(payload,'{}'::jsonb), '{perms,parent,leaveCancel}', 'true'::jsonb, true)
where id='settings:main' and record_type='settings';

-- Limit visibility of leave-request records to the assigned leave permissions,
-- while preserving the existing parent, class, and supervisor scopes.
create or replace function private.can_access_school_data(p_type text, p_parent uuid, p_class text, p_record_id text)
returns boolean language sql stable security definer set search_path = '' as $$
  select case
    when (select auth.uid()) is null then false
    when private.is_school_admin() then true
    when p_type = 'settings' and p_record_id = 'settings:permissions' then true
    when p_type = 'duty_schedule' then private.current_user_has_permission('dutyView')
    when private.current_school_role() = 'parent' then p_parent = (select auth.uid()) or p_type = 'class'
    when private.current_school_role() in ('teacher','screen','counselor','deputy') then
      p_type in ('student','student_photo','request','pending','message','delay_notice','class')
      and exists(select 1 from public.user_profiles u where u.id=(select auth.uid()) and (u.class_name=p_class or p_class=any(u.class_names)))
      and (p_type <> 'message' or not exists(select 1 from public.school_data d where d.id=p_record_id and d.payload->>'kind'='leaveRequest')
        or private.current_user_has_permission('leaveView') or private.current_user_has_permission('leaveCreate') or private.current_user_has_permission('leaveReview') or private.current_user_has_permission('leaveExit'))
    when private.current_school_role() = 'supervisor' then
      (p_type in ('request','message','delay_notice') and (p_type <> 'message' or not exists(select 1 from public.school_data d where d.id=p_record_id and d.payload->>'kind'='leaveRequest')
        or private.current_user_has_permission('leaveView') or private.current_user_has_permission('leaveCreate') or private.current_user_has_permission('leaveReview') or private.current_user_has_permission('leaveExit')))
      or (p_type='student' and exists(select 1 from public.school_data r where r.record_type='request' and r.payload->>'sid'=substring(p_record_id from 9) and r.payload->>'status' in ('sent','onway')))
    else false
  end
$$;

-- Permit teachers with dutyView to append exactly one end-of-dismissal notice,
-- without granting them permission to alter the duty roster itself.
create or replace function private.validate_duty_schedule_update()
returns trigger language plpgsql security definer set search_path = '' as $$
declare old_msgs jsonb; new_msgs jsonb; allclear_msg jsonb; thanks_msg jsonb;
begin
  if private.is_school_admin() then return new; end if;
  old_msgs := coalesce(old.payload->'messages','[]'::jsonb);
  new_msgs := coalesce(new.payload->'messages','[]'::jsonb);
  allclear_msg := new_msgs -> (jsonb_array_length(new_msgs)-2);
  thanks_msg := new_msgs -> (jsonb_array_length(new_msgs)-1);
  if private.current_school_role() <> 'teacher'
    or not private.current_user_has_permission('dutyView')
    or (old.payload - 'messages') is distinct from (new.payload - 'messages')
    or jsonb_array_length(new_msgs) <> jsonb_array_length(old_msgs)+2
    or coalesce(allclear_msg->>'kind','') <> 'allClear'
    or allclear_msg->>'from' is distinct from (select auth.uid())::text
    or coalesce(thanks_msg->>'kind','') <> 'dutyNotice'
    or thanks_msg->>'from' is distinct from (select auth.uid())::text then
    raise exception 'Only a teacher with dutyView may append the all-clear and thanks messages';
  end if;
  return new;
end
$$;
drop trigger if exists validate_duty_schedule_update on public.school_data;
create trigger validate_duty_schedule_update before update on public.school_data
for each row when (old.record_type='duty_schedule' and old.id='main')
execute function private.validate_duty_schedule_update();

drop policy if exists "duty staff append all-clear notice" on public.school_data;
create policy "duty staff append all-clear notice" on public.school_data for update to authenticated
using (record_type='duty_schedule' and id='main' and private.current_user_has_permission('dutyView'))
with check (record_type='duty_schedule' and id='main' and private.current_user_has_permission('dutyView'));

-- Keep the existing scoped operations policies, adding the role permissions for leave records.
drop policy if exists "staff insert scoped operations" on public.school_data;
create policy "staff insert scoped operations" on public.school_data for insert to authenticated
with check (
  private.current_school_role() in ('teacher','screen','supervisor','counselor','deputy')
  and record_type in ('request','pending','message','delay_notice')
  and private.can_access_school_data(record_type,parent_id,class_name,id)
  and (record_type <> 'message' or coalesce(payload->>'kind','') <> 'leaveRequest' or private.current_user_has_permission('leaveCreate'))
);

drop policy if exists "staff update scoped operations" on public.school_data;
create policy "staff update scoped operations" on public.school_data for update to authenticated
using (
  private.current_school_role() in ('teacher','screen','supervisor','counselor','deputy')
  and record_type in ('request','pending','message','delay_notice')
  and private.can_access_school_data(record_type,parent_id,class_name,id)
  and (record_type <> 'message' or coalesce(payload->>'kind','') <> 'leaveRequest' or private.current_user_has_permission('leaveReview') or private.current_user_has_permission('leaveExit'))
)
with check (
  private.current_school_role() in ('teacher','screen','supervisor','counselor','deputy')
  and record_type in ('request','pending','message','delay_notice')
  and private.can_access_school_data(record_type,parent_id,class_name,id)
  and (record_type <> 'message' or coalesce(payload->>'kind','') <> 'leaveRequest' or private.current_user_has_permission('leaveReview') or private.current_user_has_permission('leaveExit'))
);

drop policy if exists "parents insert own operations" on public.school_data;
create policy "parents insert own operations" on public.school_data for insert to authenticated
with check (
  private.current_school_role() = 'parent'
  and record_type in ('request','pending','message','delay_notice')
  and parent_id = (select auth.uid())
  and (record_type <> 'message' or coalesce(payload->>'kind','') <> 'leaveRequest' or private.current_user_has_permission('leaveCreate'))
);

drop policy if exists "parents cancel own pending leave request" on public.school_data;
create policy "parents cancel own pending leave request" on public.school_data for update to authenticated
using (
  private.current_school_role()='parent' and record_type='message' and payload->>'kind'='leaveRequest'
  and payload->>'status'='pending' and parent_id=(select auth.uid())
  and private.current_user_has_permission('leaveCancel')
)
with check (
  private.current_school_role()='parent' and record_type='message' and payload->>'kind'='leaveRequest'
  and payload->>'status'='cancelled' and parent_id=(select auth.uid())
  and private.current_user_has_permission('leaveCancel')
);
