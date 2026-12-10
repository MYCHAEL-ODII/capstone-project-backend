-- Household/Estate manual identity verification and private one-off pickup photos.
-- Apply once in Supabase SQL Editor before deploying the backend integration patch.

ALTER TABLE public.pickups
  ADD COLUMN IF NOT EXISTS pickup_address text,
  ADD COLUMN IF NOT EXISTS pickup_instructions text,
  ADD COLUMN IF NOT EXISTS pickup_lat double precision,
  ADD COLUMN IF NOT EXISTS pickup_lng double precision;

CREATE TABLE IF NOT EXISTS public.user_kyc_verifications (
  user_id uuid PRIMARY KEY REFERENCES public.users(id) ON DELETE CASCADE,
  legal_name text NOT NULL,
  date_of_birth date NOT NULL,
  nin_number text NOT NULL,
  id_doc_type text NOT NULL CHECK (id_doc_type IN ('NIN', 'VOTER_CARD', 'DRIVERS_LICENSE', 'INTERNATIONAL_PASSPORT')),
  id_doc_path text NOT NULL,
  live_selfie_path text NOT NULL,
  status text NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'CHANGES_REQUESTED')),
  review_reason text,
  submitted_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  reviewed_at timestamptz,
  reviewed_by uuid REFERENCES public.users(id) ON DELETE SET NULL,
  revision integer NOT NULL DEFAULT 1 CHECK (revision > 0)
);

CREATE INDEX IF NOT EXISTS user_kyc_verifications_status_submitted_idx
  ON public.user_kyc_verifications (status, submitted_at ASC);

CREATE TABLE IF NOT EXISTS public.user_kyc_verification_history (
  id bigserial PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  admin_user_id uuid REFERENCES public.users(id) ON DELETE SET NULL,
  action text NOT NULL CHECK (action IN ('APPROVED', 'REJECTED', 'CHANGES_REQUESTED')),
  reason text,
  revision integer NOT NULL,
  reviewed_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS user_kyc_verification_history_user_reviewed_idx
  ON public.user_kyc_verification_history (user_id, reviewed_at DESC);

-- Identity numbers and evidence references must never be exposed through the
-- public Supabase Data API. The backend accesses these tables server-side.
ALTER TABLE public.user_kyc_verifications ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.user_kyc_verification_history ENABLE ROW LEVEL SECURITY;

INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
VALUES (
  'user-kyc', 'user-kyc', false, 5242880,
  ARRAY['image/jpeg', 'image/png', 'image/webp', 'application/pdf']::text[]
)
ON CONFLICT (id) DO UPDATE SET
  public = false,
  file_size_limit = EXCLUDED.file_size_limit,
  allowed_mime_types = EXCLUDED.allowed_mime_types;

INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
VALUES (
  'pickup-loads', 'pickup-loads', false, 5242880,
  ARRAY['image/jpeg', 'image/png', 'image/webp']::text[]
)
ON CONFLICT (id) DO UPDATE SET
  public = false,
  file_size_limit = EXCLUDED.file_size_limit,
  allowed_mime_types = EXCLUDED.allowed_mime_types;
