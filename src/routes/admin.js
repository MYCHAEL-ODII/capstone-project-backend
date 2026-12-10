const router = require('express').Router();
const db = require('../db');
const { MATERIALS, CURRENCY, formatNaira, HttpError, ah } = require('../utils');
const { authenticate, requireRole } = require('../middleware/auth');
const collectorKycStorage = require('../services/collector-kyc-storage');
const pickupEvidenceStorage = require('../services/pickup-evidence-storage');

router.use(authenticate, requireRole('ADMIN'));

// GET /admin/users - list customer and collector accounts for Admin review.
router.get('/users', ah(async (req, res) => {
  const limit = Math.max(1, Math.min(100, Number.parseInt(req.query.limit, 10) || 100));
  const { rows } = await db.query(
    `SELECT id, role, account_roles, full_name, email, phone, is_suspended,
            suspended_at, suspension_reason, created_at
       FROM users WHERE role <> 'ADMIN'
      ORDER BY created_at DESC LIMIT $1`, [limit]
  );
  res.json({ users: rows });
}));

// GET /admin/moderation/history - recent account and pickup actions.
router.get('/moderation/history', ah(async (req, res) => {
  const limit = Math.max(1, Math.min(100, Number.parseInt(req.query.limit, 10) || 50));
  const { rows } = await db.query(
    `SELECT h.id, h.entity_type, h.target_id, h.action, h.reason, h.created_at,
            a.full_name AS admin_name,
            COALESCE(u.full_name, u.email, p.id::text) AS target_label
       FROM admin_action_history h
       JOIN users a ON a.id=h.admin_user_id
       LEFT JOIN users u ON h.entity_type='USER' AND u.id=h.target_id
       LEFT JOIN pickups p ON h.entity_type='PICKUP' AND p.id=h.target_id
      ORDER BY h.created_at DESC LIMIT $1`, [limit]
  );
  res.json({ history: rows });
}));

// PATCH /admin/users/:id/suspension - reversible suspension; Admin accounts are protected.
router.patch('/users/:id/suspension', ah(async (req, res) => {
  const suspended = req.body.is_suspended;
  const reason = String(req.body.reason || '').trim();
  if (typeof suspended !== 'boolean') throw new HttpError(400, 'is_suspended must be true or false');
  if (suspended && (reason.length < 5 || reason.length > 500))
    throw new HttpError(400, 'Provide a suspension reason between 5 and 500 characters');
  if (req.params.id === req.user.id) throw new HttpError(400, 'You cannot suspend your own admin account');

  const client = await db.pool.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query('SELECT id, role, is_suspended FROM users WHERE id=$1 FOR UPDATE', [req.params.id]);
    const target = rows[0];
    if (!target) throw new HttpError(404, 'Account not found');
    if (target.role === 'ADMIN') throw new HttpError(403, 'Admin accounts cannot be suspended here');
    if (target.is_suspended === suspended) throw new HttpError(409, suspended ? 'Account is already suspended' : 'Account is not suspended');
    await client.query(
      `UPDATE users SET is_suspended=$1, suspended_at=CASE WHEN $1 THEN now() ELSE NULL END,
              suspended_by=CASE WHEN $1 THEN $2 ELSE NULL END,
              suspension_reason=CASE WHEN $1 THEN $3 ELSE NULL END WHERE id=$4`,
      [suspended, req.user.id, suspended ? reason : null, target.id]
    );
    await client.query(
      `INSERT INTO admin_action_history (admin_user_id, entity_type, target_id, action, reason)
       VALUES ($1,'USER',$2,$3,$4)`,
      [req.user.id, target.id, suspended ? 'SUSPEND' : 'RESTORE', suspended ? reason : 'Account restored']
    );
    await client.query('COMMIT');
    res.json({ user_id: target.id, is_suspended: suspended });
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally { client.release(); }
}));

// DELETE /admin/pickups/:id - soft-remove only a scheduled pickup that has not started.
router.delete('/pickups/:id', ah(async (req, res) => {
  const reason = String(req.body.reason || '').trim();
  if (reason.length < 5 || reason.length > 500)
    throw new HttpError(400, 'Provide a removal reason between 5 and 500 characters');
  const client = await db.pool.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query(
      'SELECT id, status, admin_removed_at FROM pickups WHERE id=$1 FOR UPDATE', [req.params.id]
    );
    const pickup = rows[0];
    if (!pickup) throw new HttpError(404, 'Pickup not found');
    if (pickup.admin_removed_at) throw new HttpError(409, 'Pickup has already been removed');
    if (pickup.status !== 'SCHEDULED') throw new HttpError(409, 'Only scheduled pickups that have not started can be removed');
    await client.query(
      'UPDATE pickups SET admin_removed_at=now(), admin_removed_by=$1, admin_removal_reason=$2 WHERE id=$3',
      [req.user.id, reason, pickup.id]
    );
    await client.query(
      `INSERT INTO admin_action_history (admin_user_id, entity_type, target_id, action, reason)
       VALUES ($1,'PICKUP',$2,'REMOVE_PICKUP',$3)`, [req.user.id, pickup.id, reason]
    );
    await client.query('COMMIT');
    res.json({ pickup_id: pickup.id, removed: true });
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally { client.release(); }
}));

function verificationSchemaError(error, action) {
  if (['42703', '42P01'].includes(error?.code)) {
    return new HttpError(503, `Collector ${action} is unavailable because its database setup is incomplete. Apply the collector KYC, badge-sequence, verification-history, and two-stage-review migrations, then retry.`);
  }
  return error;
}

// PATCH /admin/rates  (FR-07b)
router.patch('/rates', ah(async (req, res) => {
  const { rates } = req.body;
  if (!Array.isArray(rates) || !rates.length) throw new HttpError(400, 'rates must be a non-empty list');
  for (const r of rates) {
    if (!MATERIALS.includes(r.material)) throw new HttpError(400, `Unknown material: ${r.material}`);
    if (!Number.isInteger(r.rate_per_kg) || r.rate_per_kg < 0) throw new HttpError(400, 'rate_per_kg must be a whole number >= 0');
  }
  for (const r of rates) {
    await db.query(
      `INSERT INTO material_rates (material, rate_per_kg, updated_by) VALUES ($1,$2,$3)
       ON CONFLICT (material) DO UPDATE SET rate_per_kg=$2, updated_by=$3, updated_at=now()`,
      [r.material, r.rate_per_kg, req.user.id]
    );
  }
  const { rows } = await db.query('SELECT material, rate_per_kg FROM material_rates ORDER BY material');
  res.json({ updated: true, rates: rows });
}));

// GET /admin/collectors/pending  (FR-07a)
router.get('/collectors/pending', ah(async (req, res) => {
  let rows;
  try {
    ({ rows } = await db.query(
      `SELECT u.id, u.full_name, u.email, u.phone, u.phone_verified, u.address,
              COALESCE(u.collector_registration_status, 'APPROVED') AS registration_status,
              u.collector_registration_reason AS registration_reason,
              COALESCE(c.kyc_review_status, c.kyc_status, 'NOT_SUBMITTED') AS kyc_status,
              COALESCE(c.kyc_review_status, c.kyc_status, 'NOT_SUBMITTED') AS kyc_review_status,
              c.kyc_review_reason,
              c.kyc_revision, c.nin_number, c.id_doc_type, c.id_doc_url,
              c.live_selfie_url, c.vehicle_plate_number, c.vehicle_photo_path,
              c.vehicle_make_model,
              c.guarantor_name, c.guarantor_phone, c.guarantor_relationship
       FROM users u LEFT JOIN collector_profiles c ON c.user_id = u.id
       WHERE u.role='COLLECTOR' AND (
         COALESCE(u.collector_registration_status, 'APPROVED')='PENDING'
         OR (COALESCE(u.collector_registration_status, 'APPROVED')='APPROVED'
             AND COALESCE(c.kyc_review_status, c.kyc_status, 'NOT_SUBMITTED') IN ('PENDING','CHANGES_REQUESTED'))
       )
       ORDER BY u.created_at`
    ));
  } catch (error) { throw verificationSchemaError(error, 'review'); }
  const signEvidence = async (collector, kind, path) => {
    if (!collectorKycStorage.ownedPath(collector.id, kind, path)) return null;
    try { return await collectorKycStorage.createSignedUrl(path); }
    catch (error) {
      // Keep the queue available when private storage needs configuration.
      console.error('[admin/collectors/pending] Could not sign collector evidence', { kind, status: error.status || 503 });
      return null;
    }
  };
  const pending_collectors = await Promise.all(rows.map(async (collector) => {
    if (collector.registration_status !== 'APPROVED' || collector.kyc_review_status !== 'PENDING') {
      return {
        ...collector, nin_number: null, id_doc_url: null, live_selfie_url: null,
        vehicle_photo_url: null, evidence_available: false
      };
    }
    const [id_doc_url, live_selfie_url, vehicle_photo_url] = await Promise.all([
      signEvidence(collector, 'id-document', collector.id_doc_url),
      signEvidence(collector, 'selfie', collector.live_selfie_url),
      signEvidence(collector, 'vehicle', collector.vehicle_photo_path)
    ]);
    return {
      ...collector,
      id_doc_url,
      live_selfie_url,
      vehicle_photo_url,
      evidence_available: Boolean(id_doc_url && live_selfie_url && vehicle_photo_url)
    };
  }));
  res.json({ pending_collectors });
}));

// PATCH /admin/collectors/:id/registration - review contact/account details before KYC.
router.patch('/collectors/:id/registration', ah(async (req, res) => {
  const { action } = req.body;
  const reason = String(req.body.reason || '').trim();
  if (!['APPROVE', 'REJECT'].includes(action)) throw new HttpError(400, 'action must be APPROVE or REJECT');
  if (action === 'REJECT' && (reason.length < 5 || reason.length > 500))
    throw new HttpError(400, 'Provide a rejection reason between 5 and 500 characters');
  const client = await db.pool.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query(
      `SELECT id, phone, collector_registration_status FROM users
        WHERE id=$1 AND role='COLLECTOR' FOR UPDATE`, [req.params.id]
    );
    const collector = rows[0];
    if (!collector) throw new HttpError(404, 'Collector account not found');
    if (collector.collector_registration_status !== 'PENDING') throw new HttpError(409, 'This account is no longer waiting for registration review');
    if (action === 'APPROVE' && !collector.phone) throw new HttpError(409, 'Add a contact phone number before approving this collector');
    const status = action === 'APPROVE' ? 'APPROVED' : 'REJECTED';
    const finalReason = action === 'REJECT' ? reason : null;
    await client.query(
      `UPDATE users SET collector_registration_status=$1, collector_registration_reason=$2,
              collector_registration_reviewed_at=now(), collector_registration_reviewed_by=$3 WHERE id=$4`,
      [status, finalReason, req.user.id, collector.id]
    );
    await client.query(
      `INSERT INTO collector_registration_history (collector_user_id, admin_user_id, action, reason)
       VALUES ($1,$2,$3,$4)`, [collector.id, req.user.id, status, finalReason]
    );
    await client.query('INSERT INTO notifications (user_id, message) VALUES ($1,$2)', [
      collector.id,
      action === 'APPROVE'
        ? 'Your collector account passed the initial review. Complete your identity and vehicle KYC to continue.'
        : `Your collector registration was declined. ${finalReason}`
    ]);
    await client.query('COMMIT');
    res.json({ registration_status: status, reason: finalReason });
  } catch (error) {
    await client.query('ROLLBACK');
    throw verificationSchemaError(error, 'registration review');
  } finally { client.release(); }
}));

// GET /admin/collectors/history - recent Admin decisions
router.get('/collectors/history', ah(async (req, res) => {
  const limit = Math.max(1, Math.min(100, Number.parseInt(req.query.limit, 10) || 50));
  try {
    const { rows } = await db.query(
      `SELECT * FROM (
         SELECT h.id::text AS id, h.collector_user_id AS collector_id, u.full_name, u.email,
                h.action, h.badge_id, h.reviewed_at, a.full_name AS reviewed_by,
                h.reason, h.kyc_revision, 'KYC'::text AS stage
           FROM public.collector_verification_history h
           JOIN users u ON u.id=h.collector_user_id
           LEFT JOIN users a ON a.id=h.admin_user_id
         UNION ALL
         SELECT h.id::text AS id, h.collector_user_id AS collector_id, u.full_name, u.email,
                h.action, NULL::text AS badge_id, h.reviewed_at, a.full_name AS reviewed_by,
                h.reason, NULL::integer AS kyc_revision, 'REGISTRATION'::text AS stage
           FROM public.collector_registration_history h
           JOIN users u ON u.id=h.collector_user_id
           LEFT JOIN users a ON a.id=h.admin_user_id
       ) decisions ORDER BY reviewed_at DESC LIMIT $1`,
      [limit]
    );
    res.json({ history: rows });
  } catch (error) { throw verificationSchemaError(error, 'history'); }
}));

// PATCH /admin/collectors/:id/verify  (FR-07a) - :id is the collector's user id
router.patch('/collectors/:id/verify', ah(async (req, res) => {
  const { action } = req.body;
  const reason = String(req.body.reason || '').trim();
  if (!['APPROVE', 'REJECT', 'REQUEST_CHANGES'].includes(action)) throw new HttpError(400, 'action must be APPROVE, REJECT or REQUEST_CHANGES');
  if (['REJECT', 'REQUEST_CHANGES'].includes(action) && (reason.length < 5 || reason.length > 500))
    throw new HttpError(400, 'Provide a reason between 5 and 500 characters');

  const { rows: registered } = await db.query(
    `SELECT collector_registration_status FROM users WHERE id=$1 AND role='COLLECTOR'`, [req.params.id]
  );
  if (!registered[0]) throw new HttpError(404, 'Collector account not found');
  if (registered[0].collector_registration_status !== 'APPROVED') throw new HttpError(409, 'The initial collector account review must be approved first');

  let application;
  if (action === 'APPROVE') {
    const { rows } = await db.query(
        `SELECT id_doc_url, live_selfie_url, vehicle_photo_path, kyc_revision FROM collector_profiles
        WHERE user_id=$1 AND kyc_review_status='PENDING'`, [req.params.id]
    );
    application = rows[0];
    if (!application) throw new HttpError(409, 'This KYC application is no longer awaiting review. Refresh the queue.');
    const evidence = [['id-document', application.id_doc_url], ['selfie', application.live_selfie_url], ['vehicle', application.vehicle_photo_path]];
    if (evidence.some(([kind, path]) => !collectorKycStorage.ownedPath(req.params.id, kind, path)))
      throw new HttpError(409, 'This application is missing private verification files and cannot be approved.');
    try { await Promise.all(evidence.map(([, path]) => collectorKycStorage.createSignedUrl(path))); }
    catch (error) { throw verificationSchemaError(error, 'approval'); }
  }

  const client = await db.pool.connect();
  try {
    await client.query('BEGIN');
    const reviewStatus = action === 'APPROVE' ? 'APPROVED' : action === 'REJECT' ? 'REJECTED' : 'CHANGES_REQUESTED';
    const legacyStatus = action === 'APPROVE' ? 'APPROVED' : 'REJECTED';
    let rows;
    if (action === 'APPROVE') {
      ({ rows } = await client.query(
        `UPDATE collector_profiles
            SET kyc_status='APPROVED', kyc_review_status='APPROVED', kyc_review_reason=NULL,
                verified_at=now(), badge_id=COALESCE(badge_id,'RC-'||lpad(nextval('public.badge_seq')::text,3,'0'))
          WHERE user_id=$1 AND kyc_review_status='PENDING'
            AND id_doc_url=$2 AND live_selfie_url=$3 AND vehicle_photo_path=$4
          RETURNING kyc_status, kyc_review_status, kyc_revision, badge_id`,
        [req.params.id, application.id_doc_url, application.live_selfie_url, application.vehicle_photo_path]
      ));
    } else {
      ({ rows } = await client.query(
        `UPDATE collector_profiles SET kyc_status=$1, kyc_review_status=$2, kyc_review_reason=$3
          WHERE user_id=$4 AND kyc_review_status='PENDING' RETURNING kyc_status, kyc_review_status, kyc_revision, badge_id`,
        [legacyStatus, reviewStatus, reason, req.params.id]
      ));
    }
    if (!rows[0]) throw new HttpError(409, 'This KYC application is no longer awaiting review. Refresh the queue.');
    await client.query(
      `INSERT INTO public.collector_verification_history
         (collector_user_id, admin_user_id, action, badge_id, reason, kyc_revision)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [req.params.id, req.user.id, reviewStatus, rows[0].badge_id, reason || null, rows[0].kyc_revision]
    );
    const message = action === 'APPROVE'
      ? `Your collector KYC was approved${rows[0].badge_id ? ` · badge ${rows[0].badge_id}` : ''}.`
      : action === 'REQUEST_CHANGES' ? `Please update your collector KYC and resubmit. Admin note: ${reason}`
        : `Your collector KYC was declined. Admin note: ${reason}`;
    await client.query('INSERT INTO notifications (user_id, message) VALUES ($1,$2)', [req.params.id, message]);
    await client.query('COMMIT');
    res.json({ ...rows[0], reason: reason || null });
  } catch (error) {
    await client.query('ROLLBACK');
    throw verificationSchemaError(error, 'approval');
  } finally { client.release(); }
}));

// GET /admin/overview  (FR-07c) daily totals + disputes
router.get('/overview', ah(async (req, res) => {
  const { rows } = await db.query(
    `SELECT COUNT(*)::int AS today_pickups, COALESCE(SUM(total_kg),0)::float AS today_kg,
            COALESCE(SUM(total_payout),0)::int AS today_payouts
     FROM pickups
     WHERE status IN ('COMPLETED','DISPUTED') AND (scheduled_date AT TIME ZONE 'UTC')::date = (now() AT TIME ZONE 'UTC')::date`);
  const totals = rows[0];
  res.json({ ...totals, currency: CURRENCY, today_payouts_formatted: formatNaira(totals.today_payouts) });
}));

// GET /admin/pickups/history - platform pickup history for administration
router.get('/pickups/history', ah(async (req, res) => {
  const page = Math.max(1, Math.min(10000, Number.parseInt(req.query.page, 10) || 1));
  const limit = 50;
  const [history, count] = await Promise.all([
    db.query(
      `SELECT p.id AS pickup_id, p.scheduled_date, p.status, p.materials,
              p.total_kg, p.total_payout, p.confirmation_status,
              p.admin_removed_at, p.admin_removal_reason,
              h.full_name AS household_name, h.email AS household_email,
              c.full_name AS collector_name
         FROM pickups p
         JOIN users h ON h.id=p.user_id
         LEFT JOIN users c ON c.id=p.collector_id
        ORDER BY p.scheduled_date DESC
        LIMIT $1 OFFSET $2`,
      [limit, (page - 1) * limit]
    ),
    db.query('SELECT COUNT(*)::int AS total FROM pickups')
  ]);
  res.json({ history: history.rows, page, page_size: limit, total: count.rows[0].total });
}));

function listDisputes() {
  return db.query(
    `SELECT d.id, d.pickup_id, d.reason, d.admin_resolution, d.adjusted_payout, d.created_at,
            p.weights_json, p.total_kg, p.total_payout, p.scale_photo_url, p.scale_photo_path,
            p.householder_present, p.collector_id
     FROM disputes d JOIN pickups p ON p.id = d.pickup_id
     ORDER BY (d.admin_resolution='PENDING') DESC, d.created_at DESC`
  ).then(({ rows }) => Promise.all(rows.map(async (dispute) => ({
    ...dispute,
    scale_photo_url: pickupEvidenceStorage.ownedPath(dispute.collector_id, dispute.pickup_id, dispute.scale_photo_path)
      ? await pickupEvidenceStorage.createSignedUrl(dispute.scale_photo_path)
      : (/^https:\/\//i.test(dispute.scale_photo_url || '') ? dispute.scale_photo_url : null)
  }))));
}

// GET /admin/disputes
router.get('/disputes', ah(async (req, res) => {
  res.json({ disputes: await listDisputes() });
}));

// PATCH /admin/disputes/:id/resolve  (FR-07c)
// body: {"action":"APPROVE"|"ADJUST"|"SUSPEND", "adjusted_payout": 900 (only for ADJUST)}
router.patch('/disputes/:id/resolve', ah(async (req, res) => {
  const { action, adjusted_payout } = req.body;
  if (!['APPROVE', 'ADJUST', 'SUSPEND'].includes(action)) throw new HttpError(400, 'action must be APPROVE, ADJUST or SUSPEND');
  if (action === 'ADJUST' && !(Number.isInteger(adjusted_payout) && adjusted_payout >= 0))
    throw new HttpError(400, 'adjusted_payout must be a whole number >= 0');

  const client = await db.pool.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query(
      `SELECT d.*, p.user_id AS owner_id, p.total_payout, p.collector_id
       FROM disputes d JOIN pickups p ON p.id = d.pickup_id WHERE d.id=$1 FOR UPDATE OF d`, [req.params.id]);
    const d = rows[0];
    if (!d) throw new HttpError(404, 'Dispute not found');
    if (d.admin_resolution !== 'PENDING') throw new HttpError(409, 'Dispute already resolved');

    let resolution = 'APPROVED';
    if (action === 'ADJUST') {
      resolution = 'ADJUSTED';
      const diff = adjusted_payout - d.total_payout; // money to add (or remove) from the user's wallet
      await client.query('UPDATE users SET wallet_balance = wallet_balance + $1 WHERE id=$2', [diff, d.owner_id]);
      await client.query(`UPDATE pickups SET total_payout=$1 WHERE id=$2`, [adjusted_payout, d.pickup_id]);
      await client.query(`INSERT INTO wallet_transactions (user_id, pickup_id, amount, type) VALUES ($1,$2,$3,'DISPUTE_ADJUSTMENT')`,
        [d.owner_id, d.pickup_id, diff]);
    }
    if (action === 'SUSPEND') {
      resolution = 'COLLECTOR_SUSPENDED';
      if (d.collector_id) await client.query(`UPDATE collector_profiles SET kyc_status='REJECTED' WHERE user_id=$1`, [d.collector_id]);
    }
    await client.query(`UPDATE disputes SET admin_resolution=$1, adjusted_payout=$2, resolved_at=now() WHERE id=$3`,
      [resolution, action === 'ADJUST' ? adjusted_payout : null, d.id]);
    await client.query('COMMIT');
    res.json({ dispute_id: d.id, admin_resolution: resolution });
  } catch (e) {
    await client.query('ROLLBACK');
    throw e;
  } finally {
    client.release();
  }
}));

module.exports = router;
