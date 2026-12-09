-- The Admin approval route uses this sequence to assign collector badge IDs.
-- Apply after collector_profiles exists so existing RC-### badges are preserved.
CREATE SEQUENCE IF NOT EXISTS public.badge_seq;

SELECT setval(
  'public.badge_seq',
  GREATEST(
    COALESCE(MAX(substring(badge_id FROM '^RC-([0-9]+)$')::bigint), 0) + 1,
    1
  ),
  false
)
FROM collector_profiles;
