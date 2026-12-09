const router = require('express').Router();
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const { promisify } = require('util');
const { OAuth2Client } = require('google-auth-library');
const db = require('../db');
const { HttpError, ah } = require('../utils');
const { authenticate, requireRole } = require('../middleware/auth');

const googleClient = new OAuth2Client(process.env.GOOGLE_CLIENT_ID);
const scrypt = promisify(crypto.scrypt);

function publicUser(user) {
  const { password_hash, google_id, avatar_path, ...safeUser } = user;
  return safeUser;
}

function issueToken(user) {
  return jwt.sign({ id: user.id, role: user.role }, process.env.JWT_SECRET, { expiresIn: '7d' });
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

const validEmail = (email) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
const normalizePhone = (value) => String(value || '').trim().replace(/[\s().-]/g, '') || null;

async function verifyGoogle(idToken) {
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
    return { sub: p.sub, email: p.email.toLowerCase(), name: p.name };
  } catch (error) {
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
  const { id_token, role } = req.body;
  if (!id_token) throw new HttpError(400, 'id_token is required');
  const g = await verifyGoogle(id_token);

  let { rows } = await db.query('SELECT * FROM users WHERE google_id=$1 OR email=$2', [g.sub, g.email]);
  let user = rows[0];
  let isNew = false;
  const requestedRole = String(role || '').trim().toUpperCase();

  if (user?.role === 'ADMIN') throw new HttpError(403, 'Admin accounts must sign in through the admin portal');

  if (user && ['HOUSEHOLD', 'ESTATE', 'COLLECTOR'].includes(requestedRole) && user.role !== requestedRole)
    throw new HttpError(403, 'This email is already registered under another role—please use a different email.');

  if (!user) {
    if (!['HOUSEHOLD', 'ESTATE', 'COLLECTOR'].includes(role))
      throw new HttpError(400, 'role must be HOUSEHOLD, ESTATE or COLLECTOR');
    ({ rows } = await db.query(
      'INSERT INTO users (role, full_name, email, google_id) VALUES ($1,$2,$3,$4) RETURNING *',
      [role, g.name, g.email, g.sub]
    ));
    user = rows[0];
    isNew = true;
  } else if (!user.google_id) {
    await db.query('UPDATE users SET google_id=$1 WHERE id=$2', [g.sub, user.id]);
  }

  res.json({ token: issueToken(user), user: publicUser(user), is_new_user: isNew });
}));

// POST /auth/signup (Public) - email/password registration
router.post('/signup', ah(async (req, res) => {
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

  const { rows: existing } = await db.query('SELECT id FROM users WHERE lower(email)=$1 LIMIT 1', [email]);
  if (existing.length) throw new HttpError(409, 'An account with this email already exists. Sign in or use Google.');

  const passwordHash = await hashPassword(password);
  let rows;
  try {
    ({ rows } = await db.query(
      'INSERT INTO users (role, full_name, email, phone, password_hash) VALUES ($1,$2,$3,$4,$5) RETURNING *',
      [role, fullName, email, phone, passwordHash]
    ));
  } catch (error) {
    if (error.code === '23505') throw new HttpError(409, 'An account with this email already exists. Sign in or use Google.');
    throw error;
  }

  const user = rows[0];
  res.status(201).json({ token: issueToken(user), user: publicUser(user), is_new_user: true });
}));

// POST /auth/login (Public) - email or phone plus password
router.post('/login', ah(async (req, res) => {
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

  if (user.role === 'ADMIN') throw new HttpError(403, 'Admin accounts must sign in through the admin portal');

  if (expectedRole && user.role !== expectedRole)
    throw new HttpError(403, 'This email is already registered under another role—please use a different email.');

  res.json({ token: issueToken(user), user: publicUser(user), is_new_user: false });
}));

// POST /auth/admin/login (Public) - dedicated administrator sign-in
router.post('/admin/login', ah(async (req, res) => {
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

// POST /auth/otp/verify (Collector) - remains unavailable until an SMS provider is configured
router.post('/otp/verify', authenticate, requireRole('COLLECTOR'), ah(async (req, res) => {
  throw new HttpError(503, 'Phone verification is unavailable until an SMS provider is configured');
}));

module.exports = router;

