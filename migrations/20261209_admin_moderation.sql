-- Reversible account suspension and soft removal of scheduled pickups.
-- Existing users, pickups, and financial history are retained.
ALTER TABLE public.users
  ADD COLUMN IF NOT EXISTS is_suspended boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS suspended_at timestamptz,
  ADD COLUMN IF NOT EXISTS suspended_by uuid REFERENCES public.users(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS suspension_reason text;

ALTER TABLE public.pickups
  ADD COLUMN IF NOT EXISTS admin_removed_at timestamptz,
  ADD COLUMN IF NOT EXISTS admin_removed_by uuid REFERENCES public.users(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS admin_removal_reason text;

CREATE TABLE IF NOT EXISTS public.admin_action_history (
  id bigserial PRIMARY KEY,
  admin_user_id uuid NOT NULL REFERENCES public.users(id) ON DELETE RESTRICT,
  entity_type text NOT NULL CHECK (entity_type IN ('USER', 'PICKUP')),
  target_id uuid NOT NULL,
  action text NOT NULL CHECK (action IN ('SUSPEND', 'RESTORE', 'REMOVE_PICKUP')),
  reason text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS admin_action_history_created_at_idx
  ON public.admin_action_history (created_at DESC);
CREATE INDEX IF NOT EXISTS pickups_active_schedule_idx
  ON public.pickups (scheduled_date)
  WHERE admin_removed_at IS NULL;
