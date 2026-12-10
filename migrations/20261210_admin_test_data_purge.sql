-- Explicit Admin-only cleanup of selected test pickups and disposable accounts.
-- Existing Admin accounts and material rates are not removed by these routes.
ALTER TABLE public.admin_action_history
  DROP CONSTRAINT IF EXISTS admin_action_history_action_check;

ALTER TABLE public.admin_action_history
  ADD CONSTRAINT admin_action_history_action_check
  CHECK (action IN ('SUSPEND', 'RESTORE', 'REMOVE_PICKUP', 'PURGE_PICKUP', 'PURGE_DISPUTE', 'DELETE_USER'));

ALTER TABLE public.admin_action_history
  DROP CONSTRAINT IF EXISTS admin_action_history_entity_type_check;

ALTER TABLE public.admin_action_history
  ADD CONSTRAINT admin_action_history_entity_type_check
  CHECK (entity_type IN ('USER', 'PICKUP', 'DISPUTE'));
