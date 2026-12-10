const express = require('express');
const router = express.Router();
const db = require('../db');
const { HttpError, ah } = require('../utils');
const { authenticate, requireRole } = require('../middleware/auth');
const userKycStorage = require('../services/user-kyc-storage');

const rawUpload = express.raw({
  type: ['image/jpeg', 'image/png', 'image/webp', 'application/pdf'],
  limit: userKycStorage.MAX_FILE_BYTES,
});
const DOCUMENT_TYPES = new Set(['NIN', 'VOTER_CARD', 'DRIVERS_LICENSE', 'INTERNATIONAL_PASSPORT']);

router.use(authenticate, requireRole('HOUSEHOLD', 'ESTATE'));

function validIsoDate(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const date = new Date(`${value}T00:00:00.000Z`);
  return !Number.isNaN(date.getTime()) && date.toISOString().slice(0, 10) === value && date < new Date();
}

// GET /users/kyc - return the signed-in Household/Estate user's KYC status only.
router.get('/', ah(async (req, res) => {
  const { rows } = await db.query(
    `SELECT legal_name, date_of_birth, nin_number, id_doc_type, status, review_reason, submitted_at
       FROM user_kyc_verifications WHERE user_id=$1`, [req.user.id]
  );
  const kyc = rows[0];
  if (!kyc) return res.json({ status: 'NOT_SUBMITTED' });
  res.json({
    status: kyc.status,
    legal_name: kyc.legal_name,
    date_of_birth: kyc.date_of_birth,
    nin_last_four: kyc.nin_number ? String(kyc.nin_number).slice(-4) : null,
    id_doc_type: kyc.id_doc_type,
    review_reason: kyc.review_reason || null,
    submitted_at: kyc.submitted_at,
  });
}));

// POST /users/kyc/files/:kind - upload private evidence before submitting the form.
router.post('/files/:kind', rawUpload, ah(async (req, res) => {
  const kind = req.params.kind;
  if (!['id-document', 'selfie'].includes(kind)) throw new HttpError(400, 'kind must be id-document or selfie');
  const contentType = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
  const path = await userKycStorage.upload(req.user.id, kind, contentType, req.body);
  res.status(201).json({ path });
}));

// POST /users/kyc - submit Household/Estate identity details for manual Admin review.
router.post('/', ah(async (req, res) => {
  const body = req.body || {};
  const legalName = String(body.legal_name || '').trim();
  const dateOfBirth = String(body.date_of_birth || '').trim();
  const nin = String(body.nin_number || '').trim();
  const idDocType = String(body.id_doc_type || '').trim().toUpperCase();
  const idDocPath = body.id_doc_path;
  const selfiePath = body.live_selfie_path;

  if (legalName.length < 2 || legalName.length > 120) throw new HttpError(400, 'legal_name must be between 2 and 120 characters');
  if (!validIsoDate(dateOfBirth)) throw new HttpError(400, 'date_of_birth must be a valid past date in YYYY-MM-DD format');
  if (!/^\d{11}$/.test(nin)) throw new HttpError(400, 'Enter the NIN as exactly 11 digits, without spaces or symbols');
  if (!DOCUMENT_TYPES.has(idDocType)) throw new HttpError(400, 'Choose a supported identity document type');
  if (!userKycStorage.ownedPath(req.user.id, 'id-document', idDocPath)
      || !userKycStorage.ownedPath(req.user.id, 'selfie', selfiePath)) {
    throw new HttpError(400, 'Upload your identity document and live selfie before submitting KYC');
  }

  const { rows: currentRows } = await db.query('SELECT status FROM user_kyc_verifications WHERE user_id=$1', [req.user.id]);
  const currentStatus = currentRows[0]?.status;
  if (currentStatus === 'PENDING') throw new HttpError(409, 'Your KYC submission is already waiting for Admin review');
  if (currentStatus === 'APPROVED') throw new HttpError(409, 'Your identity verification has already been approved');

  const { rows } = await db.query(
    `INSERT INTO user_kyc_verifications
       (user_id, legal_name, date_of_birth, nin_number, id_doc_type, id_doc_path, live_selfie_path,
        status, review_reason, submitted_at, updated_at, reviewed_at, reviewed_by, revision)
     VALUES ($1,$2,$3::date,$4,$5,$6,$7,'PENDING',NULL,now(),now(),NULL,NULL,1)
     ON CONFLICT (user_id) DO UPDATE SET
       legal_name=EXCLUDED.legal_name, date_of_birth=EXCLUDED.date_of_birth,
       nin_number=EXCLUDED.nin_number, id_doc_type=EXCLUDED.id_doc_type,
       id_doc_path=EXCLUDED.id_doc_path, live_selfie_path=EXCLUDED.live_selfie_path,
       status='PENDING', review_reason=NULL, submitted_at=now(), updated_at=now(),
       reviewed_at=NULL, reviewed_by=NULL, revision=user_kyc_verifications.revision+1
     WHERE user_kyc_verifications.status IN ('REJECTED','CHANGES_REQUESTED')
     RETURNING status, submitted_at`,
    [req.user.id, legalName, dateOfBirth, nin, idDocType, idDocPath, selfiePath]
  );

  if (!rows[0]) throw new HttpError(409, 'Your KYC submission could not be updated. Refresh the status and try again.');
  res.status(201).json({ status: rows[0].status, submitted_at: rows[0].submitted_at });
}));

module.exports = router;
