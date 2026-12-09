-- Collector identity and vehicle evidence stays private in Supabase Storage.
-- Apply after collector_profiles and Supabase Storage are available.
ALTER TABLE collector_profiles
  ADD COLUMN IF NOT EXISTS vehicle_plate_number text,
  ADD COLUMN IF NOT EXISTS vehicle_photo_path text;

INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
VALUES (
  'collector-kyc',
  'collector-kyc',
  false,
  5242880,
  ARRAY['image/jpeg', 'image/png', 'image/webp', 'application/pdf']::text[]
)
ON CONFLICT (id) DO UPDATE SET
  public = false,
  file_size_limit = EXCLUDED.file_size_limit,
  allowed_mime_types = EXCLUDED.allowed_mime_types;
