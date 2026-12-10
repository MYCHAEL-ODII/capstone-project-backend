const express = require('express');
const router = express.Router();
const db = require('../db');
const { MATERIALS, HttpError, ah } = require('../utils');
const { authenticate, requireRole } = require('../middleware/auth');
const { createFirstRecurring, scheduleNext } = require('../services/scheduling');
const profileStorage = require('../services/profile-storage');

const PROFILE_IMAGE_TYPES = new Set(['image/jpeg', 'image/png', 'image/webp']);
const profileImageBody = express.raw({
  type: (req) => PROFILE_IMAGE_TYPES.has(String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase()),
  limit: '2mb'
});
const safeUser = (user, activeRole = user.role) => {
  const {
    avatar_path, password_hash, google_id, is_suspended, suspended_at, suspended_by, suspension_reason,
    collector_registration_status, collector_registration_reason, collector_registration_reviewed_at,
    collector_registration_reviewed_by, ...publicFields
  } = user;
  return { ...publicFields, role: activeRole };
};

// Read the signed image URL for the currently authenticated account.
router.get('/profile', authenticate, ah(async (req, res) => {
  const { rows } = await db.query(
    'SELECT id, role, account_roles, full_name, email, phone, address, is_paused, password_hash IS NOT NULL AS has_password, avatar_path FROM users WHERE id=$1',
    [req.user.id]
  );
  const user = rows[0];
  if (!user) throw new HttpError(404, 'User not found');
  const profileImageUrl = user.avatar_path ? await profileStorage.createSignedUrl(user.avatar_path) : null;
  res.json({ user: safeUser(user, req.user.role), profile_image_url: profileImageUrl });
}));

// Collector profile settings need a supported way to add or correct the signup phone.
router.patch('/profile', authenticate, requireRole('HOUSEHOLD', 'ESTATE', 'COLLECTOR'), ah(async (req, res) => {
  const body = req.body || {};
  const fields = [];
  const values = [];
  const addField = (column, value) => {
    values.push(value);
    fields.push(`${column}=$${values.length}`);
  };

  if (Object.prototype.hasOwnProperty.call(body, 'full_name')) {
    const name = String(body.full_name || '').trim();
    if (name.length < 2 || name.length > 120) throw new HttpError(400, 'Full name must be between 2 and 120 characters');
    addField('full_name', name);
  }
  if (Object.prototype.hasOwnProperty.call(body, 'address')) {
    const address = String(body.address || '').trim();
    if (address.length > 1000) throw new HttpError(400, 'Address must be 1000 characters or fewer');
    addField('address', address);
  }

  let normalizedPhone;
  const hasPhone = Object.prototype.hasOwnProperty.call(body, 'phone');
  if (hasPhone) {
    normalizedPhone = String(body.phone || '').trim().replace(/[\s().-]/g, '');
    if (req.user.role === 'COLLECTOR' && !normalizedPhone) {
      throw new HttpError(400, 'Collectors must keep a contact number on their account');
    }
    if (normalizedPhone && !/^\+?\d{7,15}$/.test(normalizedPhone)) {
      throw new HttpError(400, 'Enter a contact number with 7 to 15 digits, optionally starting with +');
    }
    addField('phone', normalizedPhone || null);
    const phoneParam = values.length;
    // This parameter is reused by several assignments below. Explicitly type it
    // so PostgreSQL does not infer incompatible types for the same placeholder.
    fields[fields.length - 1] = `phone=$${phoneParam}::varchar(20)`;
    fields.push(`phone_verified=CASE WHEN phone IS DISTINCT FROM $${phoneParam}::varchar(20) THEN false ELSE phone_verified END`);
    if (req.user.role === 'COLLECTOR') {
      fields.push(`collector_registration_status=CASE WHEN phone IS DISTINCT FROM $${phoneParam}::varchar(20) THEN 'PENDING' ELSE collector_registration_status END`);
      fields.push(`collector_registration_reason=CASE WHEN phone IS DISTINCT FROM $${phoneParam}::varchar(20) THEN 'Contact number changed; Admin must review the updated contact details.' ELSE collector_registration_reason END`);
      fields.push(`collector_registration_reviewed_at=CASE WHEN phone IS DISTINCT FROM $${phoneParam}::varchar(20) THEN NULL ELSE collector_registration_reviewed_at END`);
      fields.push(`collector_registration_reviewed_by=CASE WHEN phone IS DISTINCT FROM $${phoneParam}::varchar(20) THEN NULL ELSE collector_registration_reviewed_by END`);
    }
  }

  if (!fields.length) throw new HttpError(400, 'Enter at least one profile detail to update');
  values.push(req.user.id);
  let rows;
  try {
    ({ rows } = await db.query(
      `UPDATE users SET ${fields.join(', ')} WHERE id=$${values.length} RETURNING *`, values
    ));
  } catch (error) {
    if (error.code === '22001') throw new HttpError(400, 'One of the profile details is too long. Shorten it and try again.');
    if (error.code === '23505') throw new HttpError(409, 'These account details are already in use.');
    throw error;
  }
  if (!rows[0]) throw new HttpError(404, 'User not found');
  res.json({ user: safeUser(rows[0], req.user.role) });
}));

// Store profile images privately in Supabase Storage; never accept a client-supplied object path.
router.put('/profile/avatar', authenticate, (req, res, next) => {
  const contentType = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
  if (!PROFILE_IMAGE_TYPES.has(contentType)) return next(new HttpError(415, 'Upload a JPEG, PNG, or WebP image'));
  next();
}, profileImageBody, ah(async (req, res) => {
  const contentType = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
  const image = req.body;
  if (!Buffer.isBuffer(image) || image.length === 0) throw new HttpError(400, 'An image file is required');
  if (!profileStorage.matchesImageType(image, contentType)) throw new HttpError(415, 'The image contents do not match the file type');

  const { rows: currentRows } = await db.query('SELECT avatar_path FROM users WHERE id=$1', [req.user.id]);
  if (!currentRows[0]) throw new HttpError(404, 'User not found');
  const previousPath = currentRows[0].avatar_path;
  const objectPath = await profileStorage.upload(req.user.id, contentType, image);
  let profileImageUrl;
  try {
    profileImageUrl = await profileStorage.createSignedUrl(objectPath);
    await db.query('UPDATE users SET avatar_path=$1 WHERE id=$2', [objectPath, req.user.id]);
  } catch (error) {
    await profileStorage.remove(objectPath).catch(() => {});
    throw error;
  }
  if (previousPath && previousPath.startsWith(`${req.user.id}/`) && previousPath !== objectPath) {
    await profileStorage.remove(previousPath).catch((error) => {
      console.warn('[profile/avatar] Could not remove previous image', { status: error.status || 'unknown' });
    });
  }
  res.json({ profile_image_url: profileImageUrl });
}));

router.use(authenticate, requireRole('HOUSEHOLD', 'ESTATE'));

// PATCH /users/profile - update account details without resetting recurring pickups
// PATCH /users/onboarding  (FR-01)
router.patch('/onboarding', ah(async (req, res) => {
  const { full_name, address, phone, pickup_interval, usual_materials, lat, lng } = req.body;
  if (!full_name || !address) throw new HttpError(400, 'full_name and address are required');
  const interval = pickup_interval || 'WEEKLY';
  if (!['WEEKLY', 'BIWEEKLY'].includes(interval)) throw new HttpError(400, 'pickup_interval must be WEEKLY or BIWEEKLY');
  const mats = usual_materials || [];
  if (!Array.isArray(mats) || mats.some((m) => !MATERIALS.includes(m)))
    throw new HttpError(400, `usual_materials must be a list from: ${MATERIALS.join(', ')}`);

  // Estates are always weekly (Saturday 9am)
  const finalInterval = req.user.role === 'ESTATE' ? 'WEEKLY' : interval;

  const { rows } = await db.query(
    `UPDATE users SET full_name=$1, address=$2, phone=$3, pickup_interval=$4, usual_materials=$5, lat=$6, lng=$7
     WHERE id=$8 RETURNING *`,
    [full_name, address, phone || null, finalInterval, mats, lat ?? null, lng ?? null, req.user.id]
  );
  const user = { ...rows[0], role: req.user.role };

  // Replace any old scheduled recurring pickup with a fresh one
  await db.query(`DELETE FROM pickups WHERE user_id=$1 AND pickup_type='RECURRING' AND status='SCHEDULED'`, [user.id]);
  const next = await createFirstRecurring(db, user);
  res.json({ user: safeUser(user, req.user.role), next_pickup: next.toISOString() });
}));

// PATCH /users/pause-toggle  (FR-03)
router.patch('/pause-toggle', ah(async (req, res) => {
  const { is_paused } = req.body;
  if (typeof is_paused !== 'boolean') throw new HttpError(400, 'is_paused must be true or false');
  const { rows } = await db.query('UPDATE users SET is_paused=$1 WHERE id=$2 RETURNING *', [is_paused, req.user.id]);
  const user = rows[0];

  if (is_paused) {
    await db.query(`UPDATE pickups SET status='SKIPPED' WHERE user_id=$1 AND pickup_type='RECURRING' AND status='SCHEDULED'`, [user.id]);
  } else if (user.pickup_interval !== 'NONE') {
    const { rows: open } = await db.query(`SELECT 1 FROM pickups WHERE user_id=$1 AND pickup_type='RECURRING' AND status='SCHEDULED'`, [user.id]);
    if (!open.length) await createFirstRecurring(db, user);
  }
  res.json({ is_paused });
}));

module.exports = router;

