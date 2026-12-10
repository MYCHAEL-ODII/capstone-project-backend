-- Collector profile detail, audited KYC revisions, and verified email changes.
ALTER TABLE public.collector_profiles
  ADD COLUMN IF NOT EXISTS vehicle_make_model text,
  ADD COLUMN IF NOT EXISTS kyc_revision integer NOT NULL DEFAULT 1;

ALTER TABLE public.collector_verification_history
  ADD COLUMN IF NOT EXISTS kyc_revision integer;

CREATE TABLE IF NOT EXISTS public.email_change_requests (
  id bigserial PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  new_email text NOT NULL,
  token_hash text NOT NULL UNIQUE,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  confirmed_at timestamptz
);

CREATE INDEX IF NOT EXISTS email_change_requests_user_created_idx
  ON public.email_change_requests (user_id, created_at DESC);
