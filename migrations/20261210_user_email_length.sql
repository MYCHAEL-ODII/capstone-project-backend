-- Keep the users.email column aligned with the 254-character limit used by
-- password signup, Google sign-in, and collector email-change requests.
ALTER TABLE public.users
  ALTER COLUMN email TYPE character varying(254);
