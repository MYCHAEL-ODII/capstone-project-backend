const express = require('express');
const router = express.Router();
const { HttpError, ah } = require('../utils');
const { authenticate, requireRole } = require('../middleware/auth');
const pickupLoadStorage = require('../services/pickup-load-storage');

router.use(authenticate, requireRole('HOUSEHOLD', 'ESTATE'));

router.post('/', express.raw({
  type: ['image/jpeg', 'image/png', 'image/webp'],
  limit: pickupLoadStorage.MAX_FILE_BYTES,
}), ah(async (req, res) => {
  const contentType = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
  const path = await pickupLoadStorage.upload(req.user.id, contentType, req.body);
  res.status(201).json({ path });
}));

module.exports = router;
