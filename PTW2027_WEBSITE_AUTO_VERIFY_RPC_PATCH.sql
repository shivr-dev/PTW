-- PTW 2027 Website Auto Verification RPC Patch
-- Purpose: allow QR links like /ptw2027-score.html?verify=score&report=PTW-SR-2027-XXXXXXXXXXXX
-- This does not expose raw submissions. It reads only the official score_reports registry.

create or replace function public.verify_score_report_by_report(
  p_report_id text
)
returns table (
  valid boolean,
  reason text,
  report_id text,
  candidate_number text,
  candidate_name_masked text,
  exam_title text,
  test_date date,
  submitted_at timestamptz,
  issued_at timestamptz,
  expires_at timestamptz,
  overall_score numeric,
  score_max numeric,
  performance_band text,
  band_label text,
  percentile_label text,
  question_type_summary jsonb,
  task_group_summary jsonb,
  cheating_status text,
  integrity_summary jsonb,
  report_status text,
  public_hash text
)
language plpgsql
security definer
set search_path = public
as $$
declare
  r public.score_reports%rowtype;
begin
  select * into r
  from public.score_reports sr
  where upper(sr.report_id) = upper(trim(p_report_id))
  limit 1;

  if not found then
    return query select false, 'Report not found.'::text, null::text, null::text, null::text, null::text, null::date, null::timestamptz, null::timestamptz, null::timestamptz, null::numeric, null::numeric, null::text, null::text, null::text, '[]'::jsonb, '{}'::jsonb, null::text, '{}'::jsonb, null::text, null::text;
    return;
  end if;

  if r.report_status not in ('valid','under_review') then
    return query select false, ('Report status: ' || r.report_status)::text, r.report_id, r.candidate_number, r.candidate_name_masked, r.exam_title, r.test_date, r.submitted_at, r.issued_at, r.expires_at, null::numeric, r.score_max, null::text, null::text, null::text, '[]'::jsonb, '{}'::jsonb, r.cheating_status, r.integrity_summary, r.report_status, r.public_hash;
    return;
  end if;

  return query select true, null::text, r.report_id, r.candidate_number, r.candidate_name_masked, r.exam_title, r.test_date, r.submitted_at, r.issued_at, r.expires_at, r.overall_score, r.score_max, r.performance_band, r.band_label, r.percentile_label, r.question_type_summary, r.task_group_summary, r.cheating_status, r.integrity_summary, r.report_status, r.public_hash;
end;
$$;

grant execute on function public.verify_score_report_by_report(text) to anon, authenticated;

-- Certificate QR can use the existing function:
-- select * from public.verify_certificate('PTW-CERT-2027-XXXXXXXXXX', null);
-- Website query examples:
--   /ptw2027-score.html?verify=score&report=PTW-SR-2027-XXXXXXXXXXXX
--   /ptw2027-score.html?verify=certificate&cert=PTW-CERT-2027-XXXXXXXXXX
