const router = require('express').Router();
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const { promisify } = require('util');
const { OAuth2Client } = require('google-auth-library');
const db = require('../db');
const { HttpError, ah } = require('../utils');
const { authenticate, requireRole } = require('../middleware/auth');
const passwordResetEmail = require('../services/password-reset-email');

const googleClient = new OAuth2Client(process.env.GOOGLE_CLIENT_ID);
const scrypt = promisify(crypto.scrypt);

const SELF_SERVICE_ROLES = ['HOUSEHOLD', 'ESTATE', 'COLLECTOR'];
const SHARED_HOME_ROLES = new Set(['HOUSEHOLD', 'ESTATE']);

function collectorReviewSchemaError(error) {
  if (error?.code === '42703') return new HttpError(503, 'Collector review database setup is incomplete. Apply the two-stage collector review SQL migration, then retry.');
  return error;
}

function publicUser(user, activeRole = user.role) {
  const {
    password_hash, google_id, avatar_path, is_suspended, suspended_at, suspended_by, suspension_reason,
    collector_registration_status, collector_registration_reason, collector_registration_reviewed_at,
    collector_registration_reviewed_by, ...safeUser
  } = user;
  return {
    ...safeUser,
    role: activeRole,
    account_roles: Array.isArray(user.account_roles) && user.account_roles.length
      ? user.account_roles
      : [user.role]
  };
}

function issueToken(user, activeRole = user.role) {
  if (!process.env.JWT_SECRET) throw new HttpError(503, 'Sign-in is not configured on the backend.');
  return jwt.sign({ id: user.id, role: activeRole }, process.env.JWT_SECRET, { expiresIn: '7d' });
}

function assertJwtConfigured() {
  if (!process.env.JWT_SECRET) throw new HttpError(503, 'Sign-in is not configured on the backend.');
}

function googleDatabaseError(error, operation) {
  console.error('[auth/google] Account database operation failed', {
    operation,
    code: error?.code || 'unknown',
    constraint: error?.constraint || undefined
  });
  if (error?.code === '23505') return new HttpError(409, 'This Google account or email is already linked to another account. Sign in with the linked account or contact support.');
  if (error?.code === '22001') return new HttpError(400, 'The Google account returned a name or email that is too long for this account.');
  if (['42703', '42P01'].includes(error?.code)) return new HttpError(503, 'Google sign-in database setup is incomplete. Apply the latest backend migrations, then retry.');
  if (error?.code === '23502') return new HttpError(503, 'Google sign-in database defaults are incomplete. Apply the latest backend migrations, then retry.');
  return error;
}

async function findGoogleAccount(googleAccount) {
  const { rows } = await db.query(
    `SELECT * FROM users
      WHERE google_id=$1 OR lower(email)=lower($2)
      ORDER BY (google_id=$1) DESC
      LIMIT 2`, [googleAccount.sub, googleAccount.email]
  );
  const googleMatch = rows.find((row) => row.google_id === googleAccount.sub);
  const emailMatches = rows.filter((row) => row.email?.toLowerCase() === googleAccount.email.toLowerCase());
  if (emailMatches.length > 1 || (googleMatch && emailMatches.some((row) => row.id !== googleMatch.id))) {
    throw new HttpError(409, 'This Google email is linked to conflicting accounts. Contact support to resolve the account before signing in.');
  }
  const emailMatch = emailMatches[0];
  if (emailMatch?.google_id && emailMatch.google_id !== googleAccount.sub) {
    throw new HttpError(409, 'This email is already linked to a different Google account. Sign in with that Google account.');
  }
  return googleMatch || emailMatch || null;
}

async function addSharedHomeRole(user, requestedRole) {
  const currentRoles = Array.isArray(user.account_roles) && user.account_roles.length
    ? user.account_roles
    : [user.role];
  if (currentRoles.includes(requestedRole)) return { user, isNewRole: false };
  if (!SHARED_HOME_ROLES.has(user.role) || !SHARED_HOME_ROLES.has(requestedRole)) {
    throw new HttpError(403, 'This email is already registered under another role—please use a different email.');
  }
  const { rows } = await db.query(
    `UPDATE users
        SET account_roles = CASE
          WHEN $2 = ANY(COALESCE(account_roles, ARRAY[role]::text[])) THEN COALESCE(account_roles, ARRAY[role]::text[])
          ELSE array_append(COALESCE(account_roles, ARRAY[role]::text[]), $2)
        END
      WHERE id=$1
      RETURNING *`,
    [user.id, requestedRole]
  );
  return { user: rows[0], isNewRole: true };
}

async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const derived = await scrypt(password, salt, 64);
  return 'scrypt$' + salt.toString('base64url') + '$' + derived.toString('base64url');
}

async function verifyPassword(password, storedHash) {
  const parts = String(storedHash || '').split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  try {
    const salt = Buffer.from(parts[1], 'base64url');
    const expected = Buffer.from(parts[2], 'base64url');
    if (salt.length !== 16 || expected.length !== 64) return false;
    const actual = await scrypt(password, salt, expected.length);
    return crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

function hashOneTimeToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

const validEmail = (email) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
const normalizePhone = (value) => String(value || '').trim().replace(/[\s().-]/g, '') || null;

async function verifyGoogle(idToken) {
  if (!process.env.GOOGLE_CLIENT_ID) throw new HttpError(503, 'Google sign-in is not configured on the backend.');
  // Local Postman shortcut; never allow it to impersonate an account in production.
  if (idToken.startsWith('dev:')) {
    if (process.env.NODE_ENV === 'production' || process.env.ALLOW_DEV_LOGIN !== 'true') {
      throw new HttpError(401, 'Development sign-in is disabled');
    }
    const email = idToken.slice(4).toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new HttpError(401, 'Invalid development sign-in email');
    return { sub: 'dev-' + email, email, name: email.split('@')[0] };
  }
  try {
    const ticket = await googleClient.verifyIdToken({ idToken, audience: process.env.GOOGLE_CLIENT_ID });
    const p = ticket.getPayload();
    if (!p?.sub || !p.email || !p.email_verified) throw new HttpError(401, 'Google did not provide a verified email for this account');
    return { sub: p.sub, email: p.email.toLowerCase(), name: p.name };
  } catch (error) {
    if (error instanceof HttpError) throw error;
    const reason = String(error?.message || 'Google token verification failed')
      .replace(/\beyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g, '[redacted token]')
      .slice(0, 240);
    console.warn('[auth/google] ID token verification failed', {
      name: error?.name || 'Error',
      code: error?.code || undefined,
      reason
    });
    throw new HttpError(401, 'Invalid Google token');
  }
}

// POST /auth/google  (Public)
router.post('/google', ah(async (req, res) => {
  const { id_token, role } = req.body || {};
  if (typeof id_token !== 'string' || !id_token.trim()) throw new HttpError(400, 'A valid Google id_token is required');
  assertJwtConfigured();
  const g = await verifyGoogle(id_token);
  if (g.email.length > 254 || g.sub.length > 120 || String(g.name || '').length > 120) {
    throw new HttpError(400, 'The Google account name or email is longer than this account can store.');
  }
  const fullName = String(g.name || g.email.split('@')[0]).trim();

  const requestedRole = String(role || '').trim().toUpperCase();
  if (requestedRole && !SELF_SERVICE_ROLES.includes(requestedRole)) {
    throw new HttpError(400, 'role must be HOUSEHOLD, ESTATE or COLLECTOR');
  }

  let user;
  try { user = await findGoogleAccount(g); }
  catch (error) {
    if (error instanceof HttpError) throw error;
    throw googleDatabaseError(error, 'find account');
  }

  let isNew = false;
  let isNewRole = false;
  if (!user) {
    if (!requestedRole)
      throw new HttpError(400, 'role must be HOUSEHOLD, ESTATE or COLLECTOR');
    try {
      const { rows } = await db.query(
        `INSERT INTO users (role, account_roles, full_name, email, google_id, collector_registration_status)
         VALUES ($1::varchar(20), ARRAY[$1::text]::text[], $2,$3,$4,
                 CASE WHEN $1::text='COLLECTOR' THEN 'PENDING' ELSE 'APPROVED' END) RETURNING *`,
        [requestedRole, fullName, g.email, g.sub]
      );
      user = rows[0];
      isNew = true;
    } catch (error) {
      if (error.code !== '23505') throw googleDatabaseError(error, 'create account');
      // A concurrent first sign-in may have created the same Google account.
      try { user = await findGoogleAccount(g); }
      catch (lookupError) {
        if (lookupError instanceof HttpError) throw lookupError;
        throw googleDatabaseError(lookupError, 'recover account creation');
      }
      if (!user) throw googleDatabaseError(error, 'create account');
    }
  }

  if (user.role === 'ADMIN') throw new HttpError(403, 'Admin accounts must sign in through the admin portal');
  if (user.is_suspended) throw new HttpError(403, 'Account suspended. Contact support.');

  if (!isNew) {
    if (requestedRole) {
      try {
        const result = await addSharedHomeRole(user, requestedRole);
        user = result.user;
        isNewRole = result.isNewRole;
      } catch (error) {
        if (error instanceof HttpError) throw error;
        throw googleDatabaseError(error, 'select account role');
      }
    }
    if (!user.google_id) {
      try {
        const linked = await db.query('UPDATE users SET google_id=$1 WHERE id=$2 AND google_id IS NULL RETURNING *', [g.sub, user.id]);
        if (linked.rows[0]) user = linked.rows[0];
        else user = await findGoogleAccount(g);
        if (!user) throw new HttpError(409, 'This account changed while Google sign-in was in progress. Try again.');
      } catch (error) {
        if (error instanceof HttpError) throw error;
        throw googleDatabaseError(error, 'link Google account');
      }
    }
  }

  const activeRole = requestedRole || user.role;
  res.json({
    token: issueToken(user, activeRole),
    user: publicUser(user, activeRole),
    is_new_user: isNew,
    is_new_role: isNewRole
  });
}));

// POST /auth/signup (Public) - email/password registration
router.post('/signup', ah(async (req, res) => {
  assertJwtConfigured();
  const fullName = String(req.body.full_name || '').trim();
  const email = String(req.body.email || '').trim().toLowerCase();
  const phone = normalizePhone(req.body.phone);
  const password = String(req.body.password || '');
  const role = String(req.body.role || '').trim().toUpperCase();
  if (fullName.length < 2 || fullName.length > 120) throw new HttpError(400, 'full_name must be between 2 and 120 characters');
  if (email.length > 254 || !validEmail(email)) throw new HttpError(400, 'Enter a valid email address');
  if (phone && !/^\+?\d{7,15}$/.test(phone)) throw new HttpError(400, 'Enter a phone number with 7 to 15 digits, optionally starting with +');
  if (password.length < 8 || password.length > 128) throw new HttpError(400, 'password must be between 8 and 128 characters');
  if (!['HOUSEHOLD', 'ESTATE', 'COLLECTOR'].includes(role))
    throw new HttpError(400, 'role must be HOUSEHOLD, ESTATE or COLLECTOR');
  if (role === 'COLLECTOR' && !phone) throw new HttpError(400, 'A contact phone number is required for collector registration');

  const { rows: existingRows } = await db.query('SELECT * FROM users WHERE lower(email)=$1 LIMIT 1', [email]);
  if (existingRows[0]) {
    const existing = existingRows[0];
    if (!SHARED_HOME_ROLES.has(existing.role) || !SHARED_HOME_ROLES.has(role) || existing.role === role) {
      throw new HttpError(409, 'An account with this email already exists. Sign in or use Google.');
    }
    if (!existing.password_hash) {
      throw new HttpError(409, 'This email already uses Google sign-in. Choose the requested role and continue with Google.');
    }
    if (!(await verifyPassword(password, existing.password_hash))) {
      throw new HttpError(401, 'The password does not match the existing account.');
    }
    const { user, isNewRole } = await addSharedHomeRole(existing, role);
    return res.status(200).json({
      token: issueToken(user, role),
      user: publicUser(user, role),
      is_new_user: false,
      is_new_role: isNewRole
    });
  }

  const passwordHash = await hashPassword(password);
  let rows;
  try {
    ({ rows } = await db.query(
      `INSERT INTO users (role, account_roles, full_name, email, phone, password_hash, collector_registration_status)
       VALUES ($1::varchar(20), ARRAY[$1::text]::text[],$2,$3,$4,$5,
               CASE WHEN $1::text='COLLECTOR' THEN 'PENDING' ELSE 'APPROVED' END) RETURNING *`,
      [role, fullName, email, phone, passwordHash]
    ));
  } catch (error) {
    if (error.code === '23505') throw new HttpError(409, 'An account with this email already exists. Sign in or use Google.');
    throw collectorReviewSchemaError(error);
  }

  const user = rows[0];
  res.status(201).json({ token: issueToken(user, role), user: publicUser(user, role), is_new_user: true, is_new_role: true });
}));

// POST /auth/login (Public) - email or phone plus password
router.post('/login', ah(async (req, res) => {
  assertJwtConfigured();
  const identifier = String(req.body.email || req.body.identity || '').trim();
  const password = String(req.body.password || '');
  const expectedRole = String(req.body.expected_role || '').trim().toUpperCase();
  if (!identifier || !password) throw new HttpError(400, 'email and password are required');

  const email = identifier.toLowerCase();
  const phoneIdentifier = identifier.includes('@') ? identifier : normalizePhone(identifier);
  const { rows } = await db.query(
    'SELECT * FROM users WHERE lower(email)=$1 OR phone=$2 LIMIT 1',
    [email, phoneIdentifier]
  );
  const user = rows[0];
  if (!user?.password_hash || !(await verifyPassword(password, user.password_hash)))
    throw new HttpError(401, 'Email/phone or password is incorrect');

  if (user.is_suspended) throw new HttpError(403, 'Account suspended. Contact support.');
  if (user.role === 'ADMIN') throw new HttpError(403, 'Admin accounts must sign in through the admin portal');
  if (expectedRole && !SELF_SERVICE_ROLES.includes(expectedRole)) throw new HttpError(400, 'Unsupported sign-in role');
  const activeRole = expectedRole || user.role;
  const { user: activeUser, isNewRole } = expectedRole
    ? await addSharedHomeRole(user, expectedRole)
    : { user, isNewRole: false };

  res.json({
    token: issueToken(activeUser, activeRole),
    user: publicUser(activeUser, activeRole),
    is_new_user: false,
    is_new_role: isNewRole
  });
}));

// POST /auth/password/reset-request (Public) - sends a short-lived link for non-admin accounts.
router.post('/email/change-request', authenticate, requireRole(...SELF_SERVICE_ROLES), ah(async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  if (email.length > 254 || !validEmail(email)) throw new HttpError(400, 'Enter a valid email address');
  const { rows: currentRows } = await db.query('SELECT email, role, account_roles FROM users WHERE id=$1', [req.user.id]);
  const current = currentRows[0];
  const allowedRoles = Array.isArray(current?.account_roles) && current.account_roles.length
    ? current.account_roles
    : [current?.role];
  if (!current || !allowedRoles.includes(req.user.role)) throw new HttpError(404, 'Account not found');
  if (current.email?.toLowerCase() === email) throw new HttpError(400, 'This is already your account email');
  const { rows: conflict } = await db.query('SELECT 1 FROM users WHERE lower(email)=$1 LIMIT 1', [email]);
  if (conflict[0]) throw new HttpError(409, 'That email address is already in use');
  passwordResetEmail.assertConfigured();

  const { rows: recent } = await db.query(
    `SELECT 1 FROM email_change_requests WHERE user_id=$1 AND created_at > now() - interval '60 seconds' LIMIT 1`, [req.user.id]
  );
  if (recent[0]) throw new HttpError(429, 'Wait one minute before requesting another email confirmation');
  const token = crypto.randomBytes(32).toString('base64url');
  const tokenHash = hashOneTimeToken(token);
  await db.query('DELETE FROM email_change_requests WHERE user_id=$1', [req.user.id]);
  await db.query(
    `INSERT INTO email_change_requests (user_id, new_email, token_hash, expires_at)
     VALUES ($1,$2,$3,now() + interval '30 minutes')`, [req.user.id, email, tokenHash]
  );
  try { await passwordResetEmail.sendEmailChange(email, token); }
  catch (error) {
    await db.query('DELETE FROM email_change_requests WHERE user_id=$1 AND token_hash=$2', [req.user.id, tokenHash]);
    throw error;
  }
  res.status(202).json({ message: 'Check the new email address for a confirmation link. Your account email changes only after confirmation.' });
}));

// POST /auth/email/change-confirm (Public) - consume one-time ownership confirmation.
router.post('/email/change-confirm', ah(async (req, res) => {
  const token = String(req.body.token || '');
  if (!/^[A-Za-z0-9_-]{40,60}$/.test(token)) throw new HttpError(400, 'This email confirmation link is invalid or expired. Request a new one.');
  const client = await db.pool.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query(
      `SELECT r.id, r.user_id, r.new_email, u.role
         FROM email_change_requests r JOIN users u ON u.id=r.user_id
        WHERE r.token_hash=$1 AND r.confirmed_at IS NULL AND r.expires_at>now()
          AND u.role IN ('HOUSEHOLD','ESTATE','COLLECTOR')
        FOR UPDATE OF r,u`, [hashOneTimeToken(token)]
    );
    const request = rows[0];
    if (!request) throw new HttpError(400, 'This email confirmation link is invalid or expired. Request a new one.');
    const { rows: conflicts } = await client.query('SELECT 1 FROM users WHERE lower(email)=lower($1) AND id<>$2 LIMIT 1', [request.new_email, request.user_id]);
    if (conflicts[0]) throw new HttpError(409, 'That email address is already in use');
    if (request.role === 'COLLECTOR') {
      await client.query(
        `UPDATE users SET email=$1, collector_registration_status='PENDING',
                collector_registration_reason='Email changed; review the updated collector contact details.',
                collector_registration_reviewed_at=NULL, collector_registration_reviewed_by=NULL
          WHERE id=$2`, [request.new_email, request.user_id]
      );
    } else {
      await client.query('UPDATE users SET email=$1 WHERE id=$2', [request.new_email, request.user_id]);
    }
    await client.query('UPDATE email_change_requests SET confirmed_at=now() WHERE id=$1', [request.id]);
    await client.query('DELETE FROM email_change_requests WHERE user_id=$1 AND id<>$2', [request.user_id, request.id]);
    await client.query('COMMIT');
    res.json({
      email_changed: true,
      email: request.new_email,
      role: request.role,
      contact_review_required: request.role === 'COLLECTOR',
      ...(request.role === 'COLLECTOR' ? { registration_status: 'PENDING' } : {})
    });
  } catch (error) {
    await client.query('ROLLBACK');
    if (error.code === '23505') throw new HttpError(409, 'That email address is already in use');
    throw error;
  } finally { client.release(); }
}));

// POST /auth/password/reset-request (Public) - sends a short-lived link for non-admin accounts.
router.post('/password/reset-request', ah(async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  if (email.length > 254 || !validEmail(email)) throw new HttpError(400, 'Enter a valid email address');
  passwordResetEmail.assertConfigured();

  const { rows } = await db.query(
    `SELECT id, role FROM users WHERE lower(email)=$1 AND role IN ('HOUSEHOLD','ESTATE','COLLECTOR') LIMIT 1`,
    [email]
  );
  const user = rows[0];
  if (user) {
    const recent = await db.query(
      `SELECT 1 FROM password_reset_tokens WHERE user_id=$1 AND created_at > now() - interval '60 seconds' LIMIT 1`,
      [user.id]
    );
    if (!recent.rowCount) {
      const token = crypto.randomBytes(32).toString('base64url');
      const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
      await db.query('DELETE FROM password_reset_tokens WHERE user_id=$1', [user.id]);
      await db.query(
        `INSERT INTO password_reset_tokens (user_id, token_hash, expires_at)
         VALUES ($1,$2,now() + interval '30 minutes')`, [user.id, tokenHash]
      );
      try {
        await passwordResetEmail.send(email, token);
      } catch (error) {
        await db.query('DELETE FROM password_reset_tokens WHERE user_id=$1 AND token_hash=$2', [user.id, tokenHash]);
        throw error;
      }
    }
  }
  res.status(202).json({ message: 'If an eligible account exists, a password reset link will be sent to its email address.' });
}));

// POST /auth/password/reset (Public) - consume a one-time link for non-admin accounts.
router.post('/password/reset', ah(async (req, res) => {
  const token = String(req.body.token || '');
  const newPassword = String(req.body.new_password || '');
  if (!/^[A-Za-z0-9_-]{40,60}$/.test(token)) throw new HttpError(400, 'This reset link is invalid or expired. Request a new one.');
  if (newPassword.length < 8 || newPassword.length > 128)
    throw new HttpError(400, 'New password must be between 8 and 128 characters');

  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  const passwordHash = await hashPassword(newPassword);
  const client = await db.pool.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query(
      `SELECT t.user_id, u.role FROM password_reset_tokens t
       JOIN users u ON u.id=t.user_id
       WHERE t.token_hash=$1 AND t.consumed_at IS NULL AND t.expires_at > now()
         AND u.role IN ('HOUSEHOLD','ESTATE','COLLECTOR')
       FOR UPDATE OF t, u`, [tokenHash]
    );
    if (!rows[0]) throw new HttpError(400, 'This reset link is invalid or expired. Request a new one.');
    await client.query('UPDATE users SET password_hash=$1 WHERE id=$2', [passwordHash, rows[0].user_id]);
    await client.query('DELETE FROM password_reset_tokens WHERE user_id=$1', [rows[0].user_id]);
    await client.query('COMMIT');
    res.json({ password_reset: true });
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}));

// POST /auth/admin/login (Public) - dedicated administrator sign-in
router.post('/admin/login', ah(async (req, res) => {
  assertJwtConfigured();
  const identifier = String(req.body.email || req.body.identity || '').trim();
  const password = String(req.body.password || '');
  if (!identifier || !password) throw new HttpError(400, 'Email/phone and password are required');

  const email = identifier.toLowerCase();
  const phoneIdentifier = identifier.includes('@') ? identifier : normalizePhone(identifier);
  const { rows } = await db.query(
    'SELECT * FROM users WHERE lower(email)=$1 OR phone=$2 LIMIT 1',
    [email, phoneIdentifier]
  );
  const user = rows[0];
  if (user?.role !== 'ADMIN' || !user.password_hash || !(await verifyPassword(password, user.password_hash))) {
    throw new HttpError(401, 'Admin email/phone or password is incorrect');
  }

  res.json({ token: issueToken(user), user: publicUser(user), is_new_user: false });
}));

// PATCH /auth/password (Authenticated) - change the current account password
router.patch('/password', authenticate, ah(async (req, res) => {
  const currentPassword = String(req.body.current_password || '');
  const newPassword = String(req.body.new_password || '');
  if (newPassword.length < 8 || newPassword.length > 128)
    throw new HttpError(400, 'New password must be between 8 and 128 characters');
  if (currentPassword === newPassword)
    throw new HttpError(400, 'Choose a new password that is different from your current password');

  const { rows } = await db.query('SELECT password_hash FROM users WHERE id=$1', [req.user.id]);
  if (!rows[0]?.password_hash || !(await verifyPassword(currentPassword, rows[0].password_hash)))
    throw new HttpError(401, 'Current password is incorrect');

  const passwordHash = await hashPassword(newPassword);
  await db.query('UPDATE users SET password_hash=$1 WHERE id=$2', [passwordHash, req.user.id]);
  res.json({ password_changed: true });
}));

module.exports = router;

