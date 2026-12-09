-- Gate collector accounts before allowing identity and vehicle KYC submission.
-- Existing submitted/reviewed KYC remains accepted at the first gate; unfinished
-- legacy collector signups enter the first Admin queue.
ALTER TABLE public.users
  ADD COLUMN IF NOT EXISTS collector_registration_status text NOT NULL DEFAULT 'APPROVED',
  ADD COLUMN IF NOT EXISTS collector_registration_reason text,
  ADD COLUMN IF NOT EXISTS collector_registration_reviewed_at timestamptz,
  ADD COLUMN IF NOT EXISTS collector_registration_reviewed_by uuid REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE public.collector_profiles
  ADD COLUMN IF NOT EXISTS kyc_review_status text NOT NULL DEFAULT 'NOT_SUBMITTED',
  ADD COLUMN IF NOT EXISTS kyc_review_reason text;

-- KYC submissions accept normalized 11-digit NINs and long guarantor relationship labels.
-- Widen older varchar columns so valid details do not fail with SQLSTATE 22001.
ALTER TABLE public.collector_profiles
  ALTER COLUMN nin_number TYPE text USING nin_number::text,
  ALTER COLUMN vehicle_plate_number TYPE text USING vehicle_plate_number::text,
  ALTER COLUMN guarantor_name TYPE text USING guarantor_name::text,
  ALTER COLUMN guarantor_phone TYPE text USING guarantor_phone::text,
  ALTER COLUMN guarantor_relationship TYPE text USING guarantor_relationship::text;

UPDATE public.collector_profiles
   SET kyc_review_status = CASE kyc_status
     WHEN 'PENDING' THEN 'PENDING'
     WHEN 'APPROVED' THEN 'APPROVED'
     WHEN 'REJECTED' THEN 'REJECTED'
     ELSE 'NOT_SUBMITTED'
   END
 WHERE kyc_review_status = 'NOT_SUBMITTED';

UPDATE public.users u
   SET collector_registration_status='PENDING'
 WHERE u.role='COLLECTOR'
   AND u.collector_registration_status='APPROVED'
   AND u.collector_registration_reviewed_at IS NULL
   AND NOT EXISTS (
     SELECT 1 FROM public.collector_profiles c
      WHERE c.user_id=u.id AND c.kyc_status IN ('PENDING','APPROVED','REJECTED')
   );

CREATE TABLE IF NOT EXISTS public.collector_registration_history (
  id bigserial PRIMARY KEY,
  collector_user_id uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  admin_user_id uuid REFERENCES public.users(id) ON DELETE SET NULL,
  action text NOT NULL CHECK (action IN ('APPROVED', 'REJECTED')),
  reason text,
  reviewed_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS collector_registration_history_reviewed_at_idx
  ON public.collector_registration_history (reviewed_at DESC);

ALTER TABLE public.collector_verification_history
  ADD COLUMN IF NOT EXISTS reason text;
ALTER TABLE public.collector_verification_history
  DROP CONSTRAINT IF EXISTS collector_verification_history_action_check;
ALTER TABLE public.collector_verification_history
  ADD CONSTRAINT collector_verification_history_action_check
  CHECK (action IN ('APPROVED', 'REJECTED', 'CHANGES_REQUESTED'));
