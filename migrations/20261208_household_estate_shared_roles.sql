-- Allow one authenticated account to use both Household and Estate Manager roles.
ALTER TABLE public.users
  ADD COLUMN IF NOT EXISTS account_roles text[];

UPDATE public.users
   SET account_roles = ARRAY[role]::text[]
 WHERE account_roles IS NULL OR cardinality(account_roles) = 0;

DO $$
BEGIN
  ALTER TABLE public.users
    ADD CONSTRAINT users_account_roles_check
    CHECK (
      account_roles IS NULL
      OR (
        cardinality(account_roles) > 0
        AND account_roles <@ ARRAY['HOUSEHOLD', 'ESTATE', 'COLLECTOR', 'ADMIN']::text[]
      )
    );
EXCEPTION WHEN duplicate_object THEN
  NULL;
END $$;
