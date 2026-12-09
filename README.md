# RecycleConnect Backend

Express API backend for RecycleConnect. The service uses PostgreSQL through `pg`, JWT bearer tokens, and Google ID-token verification. Supabase hosts PostgreSQL through the `DATABASE_URL` connection string; the backend does not use Supabase Auth.

## AI assistance disclosure

The email/password signup and login additions in `src/routes/auth.js`, the profile update route in `src/routes/users.js`, and `migrations/20261125_password_auth.sql` were prepared with AI assistance. Google sign-in remains available. Review the changes against the project requirements before deployment.

## Run locally

1. Install dependencies with `npm install`.
2. Create or update a local `.env` with `PORT`, `JWT_SECRET`, `DATABASE_URL`, `DB_SSL`, and `GOOGLE_CLIENT_ID`. Set `DATABASE_URL` to the Session pooler URI from the Supabase Connect panel and `DB_SSL=true`. Keep `.env` out of Git. `ALLOW_DEV_LOGIN=true` enables the `dev:` Google token shortcut only outside production; it is rejected whenever `NODE_ENV=production`.
3. Ensure the database schema and required tables exist. This repository archive does not include the base database schema/setup script.
4. Apply the migrations needed by this checkout after the base `users`, `collector_profiles`, and `pickups` tables have been created. Apply collector setup in order: `20261208_collector_kyc_uploads.sql`, `20261208_collector_badge_sequence.sql`, `20261208_collector_verification_history.sql`, then `20261209_collector_two_stage_review.sql`. Also apply the account-moderation migration `20261209_admin_moderation.sql` if it has not already been applied, plus the other feature migrations listed in `migrations/`.
5. Start with `npm start`.

The local Session pooler connection was verified with a read-only query. Supabase Storage is used for private profile avatars, collector KYC evidence, and pickup scale photos; this does not enable Supabase Auth. Set `SUPABASE_URL` and the Supabase Secret key (`SUPABASE_SECRET_KEY`, beginning `sb_secret_`) in the backend environment (Render and local `.env`). The older `SUPABASE_SERVICE_ROLE_KEY` JWT remains supported for compatibility. Never add either key to frontend config or Git. `SUPABASE_PROFILE_BUCKET` is optional and defaults to `profile-avatars`. The profile-avatar migration creates its private bucket (JPEG, PNG, and WebP up to 2 MB); the collector KYC migration creates a private bucket for ID documents, selfies, and vehicle photos up to 5 MB; the live-activity migration creates a private bucket for scale photos up to 5 MB. KYC evidence is for manual admin review only: the service is not connected to NIMC and does not automatically verify an NIN.

## Authentication routes

- `POST /v1/auth/google` keeps Google sign-in.
- `POST /v1/auth/signup` creates a household, estate, or collector account with email and password.
- `POST /v1/auth/login` signs in with email or phone and password.
- `POST /v1/auth/password/reset-request` emails a single-use reset link for eligible non-admin accounts.
- `POST /v1/auth/password/reset` replaces the password using that link's one-time token.

Protected routes use `Authorization: Bearer <JWT>`. Passwords are stored as scrypt hashes. API responses omit the password hash and Google ID.

Authenticated accounts can read their own profile with `GET /v1/users/profile` and upload a private avatar with `PUT /v1/users/profile/avatar`. Avatar URLs are signed and expire after one hour. The upload accepts raw JPEG, PNG, or WebP bytes up to 2 MB; only the owning user can change their image.

Collector onboarding has two Admin gates. New collectors submit signup details and a contact number; Admin first accepts or declines that registration. Acceptance unlocks the KYC form. The collector then uploads private ID, selfie, and vehicle evidence and submits NIN and guarantor details. Admin can approve KYC, decline it with a reason, or request corrections; pickup actions stay locked until both gates pass. The collector can update a missing contact number in Profile. There is no SMS ownership check or NIMC lookup: phone and NIN review is manual, so do not describe those fields as automatically verified.

Household and Estate Manager roles can share one account. Apply `migrations/20261208_household_estate_shared_roles.sql` before deploying the matching auth routes; the selected role is stored in the session token while both roles use the same account profile and pickup data.

New collector accounts appear in the Admin verification list as `NOT_SUBMITTED`; Admin decisions are recorded in `collector_verification_history`. Apply `migrations/20261208_collector_verification_history.sql` in Supabase before using the Admin review history or making approval/decline decisions. The migration backfills existing approvals that have a `verified_at` value.

The separate `RecycleConnect-API-Contract` repository documents the endpoint agreement. Contract files are intentionally not stored in this backend repository.

## Password reset email

The password-reset request and confirmation routes support Household, Estate Manager, and Collector accounts. They use a random single-use token stored only as a SHA-256 hash, expiring after 30 minutes. Admin accounts are excluded. Apply `20261208_password_reset_tokens.sql`, then configure `RESEND_API_KEY`, `PASSWORD_RESET_FROM` (a sender verified by Resend), and `PASSWORD_RESET_URL` (for example, `https://recycleconnect-five.vercel.app/pages/reset-password.html`) in the backend environment. Keep these values server-side; do not add them to frontend config or Git. The reset screen returns a generic message to avoid revealing whether an email exists. Requests return `503` until the email settings are configured.
