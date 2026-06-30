-- PTW 2027 Score Inquiry & Certificate Verification schema
-- Run this in Supabase SQL editor. Review column names if your existing submissions/candidates tables differ.

create extension if not exists pgcrypto;

create table if not exists public.score_reports (
  id uuid primary key default gen_random_uuid(),
  report_id text unique not null,
  submission_id uuid,
  exam_id uuid,
  exam_title text,
  candidate_id text,
  candidate_number text not null,
  candidate_name text,
  candidate_name_masked text,
  candidate_email text,
  identity_last4_hash text,
  test_date date,
  submitted_at timestamptz,
  issued_at timestamptz default now(),
  expires_at timestamptz,
  overall_score numeric,
  score_max numeric default 100,
  performance_band text,
  band_label text,
  percentile_label text,
  question_type_summary jsonb default '[]'::jsonb,
  task_group_summary jsonb default '{}'::jsonb,
  cheating_status text default 'No confirmed irregularity',
  integrity_summary jsonb default '{}'::jsonb,
  report_status text default 'valid' check (report_status in ('draft','valid','under_review','withheld','revoked','expired','confirmed_violation')),
  verification_token_hash text,
  public_hash text,
  revoked_at timestamptz,
  revocation_reason text,
  created_at timestamptz default now(),
  updated_at timestamptz default now()
);

create index if not exists score_reports_candidate_number_idx on public.score_reports (upper(candidate_number));
create index if not exists score_reports_report_status_idx on public.score_reports (report_status);

create table if not exists public.certificates (
  id uuid primary key default gen_random_uuid(),
  certificate_serial text unique not null,
  report_id text references public.score_reports(report_id) on delete set null,
  holder_name text,
  holder_name_masked text,
  candidate_number text,
  credential_title text default 'PTW 2027 Certificate',
  performance_band text,
  issued_at timestamptz default now(),
  expires_at timestamptz,
  registrar text default 'PTW Official Registry',
  status text default 'valid' check (status in ('valid','under_review','revoked','expired','withheld')),
  public_hash text,
  verification_token_hash text,
  revoked_at timestamptz,
  revocation_reason text,
  created_at timestamptz default now(),
  updated_at timestamptz default now()
);

create index if not exists certificates_serial_idx on public.certificates (upper(certificate_serial));
create index if not exists certificates_status_idx on public.certificates (status);

create table if not exists public.verification_logs (
  id uuid primary key default gen_random_uuid(),
  verification_type text not null check (verification_type in ('score','certificate')),
  lookup_key text,
  result_status text,
  report_id text,
  certificate_serial text,
  user_agent text,
  created_at timestamptz default now()
);

alter table public.score_reports enable row level security;
alter table public.certificates enable row level security;
alter table public.verification_logs enable row level security;

-- No direct public SELECT policies are created. Public website uses SECURITY DEFINER RPC only.
-- Allow anonymous insert to verification_logs only if you want client-side logging.
drop policy if exists "anon can insert verification logs" on public.verification_logs;
create policy "anon can insert verification logs"
  on public.verification_logs for insert to anon
  with check (true);

-- Helper: compare last4 against crypt hash. If identity_last4_hash is null, only token/report lookup should be allowed.
create or replace function public.verify_score_report(
  p_candidate_number text,
  p_identity_last4 text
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
  where upper(sr.candidate_number) = upper(trim(p_candidate_number))
  order by sr.issued_at desc nulls last
  limit 1;

  if not found then
    return query select false, 'No matching official score report.'::text, null::text, null::text, null::text, null::text, null::date, null::timestamptz, null::timestamptz, null::timestamptz, null::numeric, null::numeric, null::text, null::text, null::text, null::jsonb, null::jsonb, null::text, null::jsonb, null::text, null::text;
    return;
  end if;

  if r.report_status not in ('valid','under_review') then
    return query select false, ('Report status: ' || r.report_status)::text, r.report_id, r.candidate_number, r.candidate_name_masked, r.exam_title, r.test_date, r.submitted_at, r.issued_at, r.expires_at, null::numeric, r.score_max, null::text, null::text, null::text, '[]'::jsonb, '{}'::jsonb, r.cheating_status, r.integrity_summary, r.report_status, r.public_hash;
    return;
  end if;

  if r.identity_last4_hash is not null and crypt(upper(trim(p_identity_last4)), r.identity_last4_hash) <> r.identity_last4_hash then
    return query select false, 'Candidate ID and document information do not match.'::text, null::text, null::text, null::text, null::text, null::date, null::timestamptz, null::timestamptz, null::timestamptz, null::numeric, null::numeric, null::text, null::text, null::text, null::jsonb, null::jsonb, null::text, null::jsonb, null::text, null::text;
    return;
  end if;

  return query select true, null::text, r.report_id, r.candidate_number, r.candidate_name_masked, r.exam_title, r.test_date, r.submitted_at, r.issued_at, r.expires_at, r.overall_score, r.score_max, r.performance_band, r.band_label, r.percentile_label, r.question_type_summary, r.task_group_summary, r.cheating_status, r.integrity_summary, r.report_status, r.public_hash;
end;
$$;

create or replace function public.verify_certificate(
  p_serial text,
  p_holder_name text default null
)
returns table (
  valid boolean,
  reason text,
  certificate_serial text,
  report_id text,
  holder_name_masked text,
  credential_title text,
  performance_band text,
  issued_at timestamptz,
  expires_at timestamptz,
  registrar text,
  status text,
  public_hash text
)
language plpgsql
security definer
set search_path = public
as $$
declare
  c public.certificates%rowtype;
begin
  select * into c
  from public.certificates cert
  where upper(cert.certificate_serial) = upper(trim(p_serial))
  limit 1;

  if not found then
    return query select false, 'Certificate serial not found.'::text, null::text, null::text, null::text, null::text, null::text, null::timestamptz, null::timestamptz, null::text, null::text, null::text;
    return;
  end if;

  if c.status <> 'valid' then
    return query select false, ('Certificate status: ' || c.status)::text, c.certificate_serial, c.report_id, c.holder_name_masked, c.credential_title, c.performance_band, c.issued_at, c.expires_at, c.registrar, c.status, c.public_hash;
    return;
  end if;

  -- Optional name hint: do not fail hard unless you want strict matching.
  return query select true, null::text, c.certificate_serial, c.report_id, c.holder_name_masked, c.credential_title, c.performance_band, c.issued_at, c.expires_at, c.registrar, c.status, c.public_hash;
end;
$$;

grant execute on function public.verify_score_report(text,text) to anon, authenticated;
grant execute on function public.verify_certificate(text,text) to anon, authenticated;

-- To create an identity_last4_hash when issuing a report:
-- update public.score_reports set identity_last4_hash = crypt(upper('1234'), gen_salt('bf')) where report_id = 'PTW-SR-2027-000001';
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
