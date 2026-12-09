-- Keep an audit trail of every Admin approval or decline decision.
CREATE TABLE IF NOT EXISTS public.collector_verification_history (
  id bigserial PRIMARY KEY,
  collector_user_id uuid NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  admin_user_id uuid REFERENCES public.users(id) ON DELETE SET NULL,
  action text NOT NULL CHECK (action IN ('APPROVED', 'REJECTED')),
  badge_id text,
  reviewed_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS collector_verification_history_reviewed_at_idx
  ON public.collector_verification_history (reviewed_at DESC);

-- Preserve the approval records already represented by collector_profiles.
INSERT INTO public.collector_verification_history
  (collector_user_id, admin_user_id, action, badge_id, reviewed_at)
SELECT cp.user_id, NULL, 'APPROVED', cp.badge_id, cp.verified_at
  FROM public.collector_profiles cp
 WHERE cp.kyc_status = 'APPROVED'
   AND cp.verified_at IS NOT NULL
   AND NOT EXISTS (
     SELECT 1
       FROM public.collector_verification_history h
      WHERE h.collector_user_id = cp.user_id
        AND h.action = 'APPROVED'
        AND h.reviewed_at = cp.verified_at
   );
