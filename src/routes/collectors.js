const express = require('express');
const router = express.Router();
const db = require('../db');
const { MATERIALS, CURRENCY, formatNaira, HttpError, ah } = require('../utils');
const { authenticate, requireRole, requireApprovedCollector } = require('../middleware/auth');
const { scheduleNext } = require('../services/scheduling');
const collectorKycStorage = require('../services/collector-kyc-storage');
const pickupEvidenceStorage = require('../services/pickup-evidence-storage');
const pickupLoadStorage = require('../services/pickup-load-storage');

router.use(authenticate, requireRole('COLLECTOR'));

function normalizeContactNumber(value, label) {
  const normalized = String(value || '').trim().replace(/[\s().-]/g, '');
  if (!/^\+?\d{7,15}$/.test(normalized)) {
    throw new HttpError(400, `${label} must contain 7 to 15 digits, optionally starting with +`);
  }
  return normalized;
}

function collectorReviewSchemaError(error) {
  if (['42703', '42P01'].includes(error?.code)) {
    return new HttpError(503, 'Collector review setup is incomplete. Apply 20261208_collector_kyc_uploads.sql, 20261208_collector_verification_history.sql, 20261208_collector_badge_sequence.sql, 20261209_collector_two_stage_review.sql, 20261210_collector_profile_security.sql, and 20261210_collector_vehicle_colors.sql, then retry.');
  }
  return error;
}

// GET /collectors/profile - current collector verification state
router.get('/collectors/profile', ah(async (req, res) => {
  let rows;
  try {
    ({ rows } = await db.query(
    `SELECT u.phone, u.phone_verified, u.email, u.full_name, u.address,
            u.collector_registration_status,
            u.collector_registration_reason, c.kyc_status, c.kyc_review_status,
            c.kyc_review_reason, c.badge_id, c.kyc_revision, c.nin_number,
            c.id_doc_type, c.vehicle_make_model, c.vehicle_color, c.plate_color, c.vehicle_plate_number,
            c.vehicle_photo_path, c.guarantor_name, c.guarantor_phone,
            c.guarantor_relationship
       FROM users u LEFT JOIN collector_profiles c ON c.user_id=u.id
      WHERE u.id=$1`,
    [req.user.id]
    ));
  } catch (error) { throw collectorReviewSchemaError(error); }
  if (!rows[0]) throw new HttpError(404, 'Collector account not found');
  const collector = rows[0];
  let vehicle_photo_url = null;
  if (collector.vehicle_photo_path && collectorKycStorage.ownedPath(req.user.id, 'vehicle', collector.vehicle_photo_path)) {
    try { vehicle_photo_url = await collectorKycStorage.createSignedUrl(collector.vehicle_photo_path); }
    catch (error) { console.warn('[collectors/profile] Could not sign vehicle photo', { status: error.status || 503 }); }
  }
  res.json({
    full_name: collector.full_name,
    email: collector.email,
    address: collector.address,
    phone: collector.phone,
    has_phone: Boolean(collector.phone),
    phone_verified: Boolean(collector.phone_verified),
    registration_status: collector.collector_registration_status || 'APPROVED',
    registration_reason: collector.collector_registration_reason || null,
    kyc_status: collector.kyc_status || 'NOT_SUBMITTED',
    kyc_review_status: collector.kyc_review_status || collector.kyc_status || 'NOT_SUBMITTED',
    kyc_review_reason: collector.kyc_review_reason || null,
    kyc_revision: collector.kyc_revision || 0,
    nin_last_four: collector.nin_number ? String(collector.nin_number).slice(-4) : null,
    id_doc_type: collector.id_doc_type || null,
    vehicle_make_model: collector.vehicle_make_model || null,
    vehicle_color: collector.vehicle_color || null,
    plate_color: collector.plate_color || null,
    vehicle_plate_number: collector.vehicle_plate_number || null,
    vehicle_photo_url,
    guarantor_name: collector.guarantor_name || null,
    guarantor_phone: collector.guarantor_phone || null,
    guarantor_relationship: collector.guarantor_relationship || null,
    badge_id: collector.badge_id || null
  });
}));

// GET /collector/summary - live collector activity from completed database records
router.get('/collector/summary', requireApprovedCollector, ah(async (req, res) => {
  const [totals, recent] = await Promise.all([
    db.query(
      `SELECT COUNT(*) FILTER (WHERE status IN ('COMPLETED','DISPUTED'))::int AS completed_pickups,
              COALESCE(SUM(total_kg) FILTER (WHERE status IN ('COMPLETED','DISPUTED')),0)::float AS collected_kg,
              COUNT(*) FILTER (WHERE status IN ('SCHEDULED','EN_ROUTE','ARRIVED'))::int AS open_pickups
       FROM pickups WHERE collector_id=$1 AND admin_removed_at IS NULL`, [req.user.id]),
    db.query(
      `SELECT id AS pickup_id, scheduled_date, status, total_kg
       FROM pickups WHERE collector_id=$1 AND admin_removed_at IS NULL AND status IN ('COMPLETED','DISPUTED')
       ORDER BY scheduled_date DESC LIMIT 5`, [req.user.id])
  ]);
  res.json({ ...totals.rows[0], recent: recent.rows });
}));

// GET /collector/history - full pickup activity for the signed-in collector
router.get('/collector/history', ah(async (req, res) => {
  const page = Math.max(1, Math.min(10000, Number.parseInt(req.query.page, 10) || 1));
  const limit = 50;
  const { rows } = await db.query(
    `SELECT id AS pickup_id, scheduled_date, status, materials, total_kg, total_payout,
            confirmation_status, householder_present
       FROM pickups
      WHERE collector_id=$1 AND admin_removed_at IS NULL
      ORDER BY scheduled_date DESC
      LIMIT $2 OFFSET $3`,
    [req.user.id, limit, (page - 1) * limit]
  );
  const { rows: countRows } = await db.query(
    'SELECT COUNT(*)::int AS total FROM pickups WHERE collector_id=$1 AND admin_removed_at IS NULL', [req.user.id]
  );
  res.json({ history: rows, page, page_size: limit, total: countRows[0].total });
}));

// POST /collectors/kyc  (FR-01)
router.post('/collectors/kyc/files/:kind', express.raw({
  type: ['image/jpeg', 'image/png', 'image/webp', 'application/pdf'],
  limit: collectorKycStorage.MAX_FILE_BYTES
}), ah(async (req, res) => {
  const kind = req.params.kind;
  if (!['id-document', 'selfie', 'vehicle'].includes(kind)) throw new HttpError(400, 'kind must be id-document, selfie or vehicle');
  let rows;
  try { ({ rows } = await db.query('SELECT phone, collector_registration_status FROM users WHERE id=$1', [req.user.id])); }
  catch (error) { throw collectorReviewSchemaError(error); }
  if (rows[0]?.collector_registration_status !== 'APPROVED') throw new HttpError(403, 'Complete the initial Admin account review before uploading KYC files');
  if (!rows[0]?.phone) throw new HttpError(400, 'Add a contact number to your account before uploading collector KYC files');
  const contentType = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
  const objectPath = await collectorKycStorage.upload(req.user.id, kind, contentType, req.body);
  res.status(201).json({ path: objectPath });
}));

router.post('/collectors/kyc', ah(async (req, res) => {
  const b = req.body;
  let accounts;
  try {
    ({ rows: accounts } = await db.query(
      `SELECT u.phone, u.collector_registration_status, c.kyc_review_status
         FROM users u LEFT JOIN collector_profiles c ON c.user_id=u.id WHERE u.id=$1`, [req.user.id]
    ));
  } catch (error) { throw collectorReviewSchemaError(error); }
  const account = accounts[0];
  if (!account) throw new HttpError(404, 'Collector account not found');
  if (account.collector_registration_status !== 'APPROVED') throw new HttpError(403, 'Your account must pass the initial Admin review before KYC submission');
  if (!account.phone) throw new HttpError(400, 'Add a contact number to your account before submitting collector KYC');
  if (account.kyc_review_status === 'PENDING') {
    throw new HttpError(409, 'Your KYC is already waiting for Admin review');
  }
  const required = ['nin_number', 'id_doc_type', 'id_doc_path', 'live_selfie_path', 'vehicle_plate_number', 'vehicle_photo_path', 'guarantor_name', 'guarantor_phone', 'guarantor_relationship'];
  required.push('vehicle_make_model');
  const missing = required.filter((k) => !b[k]);
  if (missing.length) throw new HttpError(400, `Missing fields: ${missing.join(', ')}`);
  if (!collectorKycStorage.ownedPath(req.user.id, 'id-document', b.id_doc_path)
    || !collectorKycStorage.ownedPath(req.user.id, 'selfie', b.live_selfie_path)
    || !collectorKycStorage.ownedPath(req.user.id, 'vehicle', b.vehicle_photo_path)) {
    throw new HttpError(400, 'KYC files must be uploaded to your account before submission');
  }
  const plate = String(b.vehicle_plate_number).trim().toUpperCase();
  if (plate.length < 2 || plate.length > 20) throw new HttpError(400, 'vehicle_plate_number must be between 2 and 20 characters');
  const vehicleMakeModel = String(b.vehicle_make_model).trim();
  if (vehicleMakeModel.length < 2 || vehicleMakeModel.length > 120) throw new HttpError(400, 'Vehicle make and model must be between 2 and 120 characters');
  const vehicleColor = String(b.vehicle_color || '').trim();
  const plateColor = String(b.plate_color || '').trim();
  if (vehicleColor.length > 60 || plateColor.length > 60) throw new HttpError(400, 'Vehicle and plate colors must be 60 characters or fewer');
  const ninNumber = String(b.nin_number).trim();
  if (!/^\d{11}$/.test(ninNumber)) throw new HttpError(400, 'Enter the NIN as exactly 11 digits, without spaces or symbols');
  if (!['NIN', 'VOTER_CARD', 'DRIVERS_LICENSE', 'INTERNATIONAL_PASSPORT'].includes(b.id_doc_type)) {
    throw new HttpError(400, 'Choose a supported identity document type');
  }

  const guarantorPhone = normalizeContactNumber(b.guarantor_phone, 'Guarantor phone number');
  const guarantorName = String(b.guarantor_name).trim();
  const guarantorRelationship = String(b.guarantor_relationship).trim();
  if (guarantorName.length < 2 || guarantorName.length > 120) throw new HttpError(400, 'Guarantor name must be between 2 and 120 characters');
  if (guarantorRelationship.length < 2 || guarantorRelationship.length > 80) throw new HttpError(400, 'Relationship must be between 2 and 80 characters');

  try { await db.query(
    `INSERT INTO collector_profiles (user_id, kyc_status, kyc_review_status, kyc_review_reason, kyc_revision,
        nin_number, id_doc_type, id_doc_url, live_selfie_url, vehicle_make_model,
        vehicle_plate_number, vehicle_photo_path, guarantor_name, guarantor_phone, guarantor_relationship,
        vehicle_color, plate_color)
     VALUES ($1,'PENDING','PENDING',NULL,1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
     ON CONFLICT (user_id) DO UPDATE SET kyc_status='PENDING', kyc_review_status='PENDING', kyc_review_reason=NULL,
        kyc_revision=collector_profiles.kyc_revision+1, nin_number=$2, id_doc_type=$3, id_doc_url=$4,
        live_selfie_url=$5, vehicle_make_model=$6, vehicle_plate_number=$7, vehicle_photo_path=$8,
        guarantor_name=$9, guarantor_phone=$10, guarantor_relationship=$11, vehicle_color=$12, plate_color=$13`,
    [req.user.id, ninNumber, b.id_doc_type, b.id_doc_path, b.live_selfie_path, vehicleMakeModel, plate, b.vehicle_photo_path, guarantorName, guarantorPhone, guarantorRelationship, vehicleColor || null, plateColor || null]
  ); } catch (error) { throw collectorReviewSchemaError(error); }
  res.status(201).json({ kyc_status: 'PENDING' });
}));

// GET /collector/map-pins?date=YYYY-MM-DD  (FR-04)
router.get('/collector/map-pins', requireApprovedCollector, ah(async (req, res) => {
  const date = req.query.date || null;
  if (date && !/^\d{4}-\d{2}-\d{2}$/.test(date)) throw new HttpError(400, 'date must look like 2026-11-28');
  const { rows } = await db.query(
    `SELECT p.id AS pickup_id, p.user_id, COALESCE(p.pickup_lat,u.lat) AS lat,
            COALESCE(p.pickup_lng,u.lng) AS lng, COALESCE(p.pickup_address,u.address) AS address,
            p.pickup_instructions, p.scheduled_date, p.status, p.materials, p.load_photo_url
     FROM pickups p JOIN users u ON u.id = p.user_id
     WHERE p.admin_removed_at IS NULL AND p.status IN ('SCHEDULED','EN_ROUTE','ARRIVED')
       AND (p.collector_id IS NULL OR p.collector_id=$1)
       AND ($2::date IS NULL OR (p.scheduled_date AT TIME ZONE 'UTC')::date = $2::date)
     ORDER BY p.scheduled_date`,
    [req.user.id, date]
  );
  const pins = await Promise.all(rows.map(async (pin) => {
    let load_photo_url = pin.load_photo_url;
    if (pickupLoadStorage.ownedPath(pin.user_id, load_photo_url)) {
      try { load_photo_url = await pickupLoadStorage.createSignedUrl(load_photo_url); }
      catch (error) { console.warn('[collector/map-pins] Could not sign one-off pickup photo', { status: error.status || 503 }); load_photo_url = null; }
    }
    const { user_id, ...safePin } = pin;
    return { ...safePin, load_photo_url };
  }));
  res.json({ pins });
}));

// PATCH /collector/pickups/:id/status  (FR-04) EN_ROUTE then ARRIVED
router.patch('/collector/pickups/:id/status', requireApprovedCollector, ah(async (req, res) => {
  const { status } = req.body;
  if (!['EN_ROUTE', 'ARRIVED'].includes(status)) throw new HttpError(400, 'status must be EN_ROUTE or ARRIVED');

  const { rows } = await db.query('SELECT * FROM pickups WHERE id=$1', [req.params.id]);
  const pickup = rows[0];
  if (!pickup) throw new HttpError(404, 'Pickup not found');

  if (status === 'EN_ROUTE') {
    if (pickup.status !== 'SCHEDULED') throw new HttpError(409, 'Only SCHEDULED pickups can start a route');
    const { rows: started } = await db.query(
      `UPDATE pickups SET status='EN_ROUTE', collector_id=$1
        WHERE id=$2 AND status='SCHEDULED' AND admin_removed_at IS NULL RETURNING id`,
      [req.user.id, pickup.id]
    );
    if (!started[0]) throw new HttpError(409, 'This pickup is no longer available');
    const { rows: c } = await db.query('SELECT full_name FROM users WHERE id=$1', [req.user.id]);
    await db.query('INSERT INTO notifications (user_id, message) VALUES ($1,$2)',
      [pickup.user_id, `Your collector today is ${c[0].full_name || 'a collector'} - ${req.collector.badge_id} - Verified`]);
  } else {
    if (pickup.status !== 'EN_ROUTE' || pickup.collector_id !== req.user.id)
      throw new HttpError(409, 'Pickup must be EN_ROUTE and assigned to you');
    await db.query(`UPDATE pickups SET status='ARRIVED' WHERE id=$1`, [pickup.id]);
    await db.query('INSERT INTO notifications (user_id, message) VALUES ($1,$2)',
      [pickup.user_id, 'Your collector has arrived.']);
  }
  res.json({ status, notification_sent: true });
}));

// POST /collector/pickups/:id/scale-photo - private photo upload for a live arrived job
router.post('/collector/pickups/:id/scale-photo', requireApprovedCollector, express.raw({
  type: ['image/jpeg', 'image/png', 'image/webp'],
  limit: pickupEvidenceStorage.MAX_FILE_BYTES
}), ah(async (req, res) => {
  const { rows } = await db.query('SELECT status, collector_id FROM pickups WHERE id=$1', [req.params.id]);
  const pickup = rows[0];
  if (!pickup) throw new HttpError(404, 'Pickup not found');
  if (pickup.status !== 'ARRIVED' || pickup.collector_id !== req.user.id) {
    throw new HttpError(409, 'Scale photos can only be uploaded for your arrived pickup');
  }
  const contentType = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
  const path = await pickupEvidenceStorage.upload(req.user.id, req.params.id, contentType, req.body);
  res.status(201).json({ path });
}));

// POST /collector/pickups/:id/weigh  (FR-05 + FR-06) - weigh and instantly credit wallet
router.post('/collector/pickups/:id/weigh', requireApprovedCollector, ah(async (req, res) => {
  const { householder_present, scale_photo_path, weights } = req.body;
  if (typeof householder_present !== 'boolean') throw new HttpError(400, 'householder_present must be true or false');
  if (!householder_present && !scale_photo_path)
    throw new HttpError(400, 'Upload a scale photo when the householder is absent');
  if (!weights || typeof weights !== 'object' || !Object.keys(weights).length)
    throw new HttpError(400, 'weights is required, e.g. {"PET":5.2,"CANS":1.5}');
  for (const [m, kg] of Object.entries(weights)) {
    if (!MATERIALS.includes(m)) throw new HttpError(400, `Unknown material: ${m}`);
    if (typeof kg !== 'number' || !(kg > 0)) throw new HttpError(400, `Weight for ${m} must be a number greater than 0`);
  }

  const client = await db.pool.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query('SELECT * FROM pickups WHERE id=$1 FOR UPDATE', [req.params.id]);
    const pickup = rows[0];
    if (!pickup) throw new HttpError(404, 'Pickup not found');
    if (pickup.status !== 'ARRIVED' || pickup.collector_id !== req.user.id)
      throw new HttpError(409, 'Pickup must be ARRIVED and assigned to you before weighing');
    if (scale_photo_path && !pickupEvidenceStorage.ownedPath(req.user.id, pickup.id, scale_photo_path)) {
      throw new HttpError(400, 'Scale photo must be uploaded for this pickup');
    }

    const { rows: rateRows } = await client.query('SELECT material, rate_per_kg FROM material_rates');
    const rateOf = Object.fromEntries(rateRows.map((r) => [r.material, r.rate_per_kg]));

    let totalKg = 0, totalPayout = 0;
    for (const [m, kg] of Object.entries(weights)) {
      totalKg += kg;
      totalPayout += Math.round(kg * rateOf[m]); // whole Naira only
    }
    totalKg = Math.round(totalKg * 100) / 100;

    await client.query(
      `UPDATE pickups SET status='COMPLETED', householder_present=$1, scale_photo_path=$2, weights_json=$3,
         total_kg=$4, total_payout=$5 WHERE id=$6`,
      [householder_present, scale_photo_path || null, JSON.stringify(weights), totalKg, totalPayout, pickup.id]
    );
    await client.query('UPDATE users SET wallet_balance = wallet_balance + $1 WHERE id=$2', [totalPayout, pickup.user_id]);
    await client.query(`INSERT INTO wallet_transactions (user_id, pickup_id, amount, type) VALUES ($1,$2,$3,'PICKUP_CREDIT')`,
      [pickup.user_id, pickup.id, totalPayout]);
    await client.query('INSERT INTO notifications (user_id, message) VALUES ($1,$2)',
      [pickup.user_id, `${totalKg}kg collected. ₦${totalPayout} credited to your wallet. Please confirm.`]);

    if (pickup.pickup_type === 'RECURRING') await scheduleNext(client, pickup.user_id, pickup.scheduled_date);
    await client.query('COMMIT');
    res.json({ total_kg: totalKg, total_payout: totalPayout, currency: CURRENCY, total_payout_formatted: formatNaira(totalPayout), wallet_credited: true });
  } catch (e) {
    await client.query('ROLLBACK');
    throw e;
  } finally {
    client.release();
  }
}));

module.exports = router;
