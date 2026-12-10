-- Optional visual vehicle identifiers shown to the collector and Admin reviewers.
ALTER TABLE public.collector_profiles
  ADD COLUMN IF NOT EXISTS vehicle_color text,
  ADD COLUMN IF NOT EXISTS plate_color text;
