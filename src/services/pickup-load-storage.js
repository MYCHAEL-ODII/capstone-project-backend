const crypto = require('crypto');
const { HttpError } = require('../utils');

const MAX_FILE_BYTES = 5 * 1024 * 1024;
const BUCKET = 'pickup-loads';
const EXTENSIONS = { 'image/jpeg': 'jpg', 'image/png': 'png', 'image/webp': 'webp' };

function settings() {
  const baseUrl = String(process.env.SUPABASE_URL || '').replace(/\/$/, '');
  const apiKey = process.env.SUPABASE_SECRET_KEY || process.env.SUPABASE_SERVICE_ROLE_KEY || process.env.SUPABASE_SERVICE_KEY;
  if (!baseUrl || !apiKey) throw new HttpError(503, 'Pickup load photo storage is not configured.');
  try { const parsed = new URL(baseUrl); if (!['https:', 'http:'].includes(parsed.protocol)) throw new Error('invalid scheme'); }
  catch { throw new HttpError(503, 'Pickup load photo storage is not configured'); }
  return { baseUrl, apiKey };
}

function authHeaders(apiKey) {
  return apiKey.startsWith('sb_secret_') ? { apikey: apiKey } : { apikey: apiKey, Authorization: `Bearer ${apiKey}` };
}

function objectUrl(baseUrl, objectPath) {
  return `${baseUrl}/storage/v1/object/${BUCKET}/${objectPath.split('/').map(encodeURIComponent).join('/')}`;
}

async function storageRequest(url, options) {
  const { apiKey } = settings();
  let response;
  try { response = await fetch(url, { ...options, headers: { ...authHeaders(apiKey), ...(options.headers || {}) } }); }
  catch { throw new HttpError(503, 'Pickup photo storage is unavailable.'); }
  if (!response.ok) {
    console.error('[pickup-load-storage] Supabase Storage request failed', { status: response.status });
    if (response.status === 404) throw new HttpError(503, 'The private pickup-loads bucket was not found. Apply the pickup photo migration.');
    if (response.status === 413) throw new HttpError(413, 'Pickup photos must be 5 MB or smaller.');
    throw new HttpError(503, `Supabase Storage rejected the pickup photo (HTTP ${response.status}).`);
  }
  const body = await response.text();
  if (!body) return {};
  try { return JSON.parse(body); } catch { throw new HttpError(503, 'Pickup photo storage returned an invalid response'); }
}

function isValidImage(buffer, contentType) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 12 || buffer.length > MAX_FILE_BYTES) return false;
  if (contentType === 'image/jpeg') return buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff;
  if (contentType === 'image/png') return buffer.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]));
  if (contentType === 'image/webp') return buffer.toString('ascii', 0, 4) === 'RIFF' && buffer.toString('ascii', 8, 12) === 'WEBP';
  return false;
}

function ownedPath(userId, objectPath) {
  if (typeof objectPath !== 'string' || objectPath.length > 220) return false;
  const prefix = `${userId}/`;
  const filename = objectPath.startsWith(prefix) ? objectPath.slice(prefix.length) : '';
  return Boolean(filename && /^[0-9a-f-]{36}\.(jpg|png|webp)$/i.test(filename));
}

async function upload(userId, contentType, image) {
  if (!EXTENSIONS[contentType] || !isValidImage(image, contentType)) throw new HttpError(415, 'Upload a valid JPEG, PNG or WebP image.');
  const accountId = String(userId);
  if (!/^[0-9a-f-]{36}$/i.test(accountId)) throw new HttpError(400, 'Invalid account ID');
  const objectPath = `${accountId}/${crypto.randomUUID()}.${EXTENSIONS[contentType]}`;
  const { baseUrl } = settings();
  await storageRequest(objectUrl(baseUrl, objectPath), {
    method: 'POST', headers: { 'Content-Type': contentType, 'x-upsert': 'false' }, body: image,
  });
  return objectPath;
}

async function createSignedUrl(objectPath) {
  const { baseUrl } = settings();
  const encoded = objectPath.split('/').map(encodeURIComponent).join('/');
  const result = await storageRequest(`${baseUrl}/storage/v1/object/sign/${BUCKET}/${encoded}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ expiresIn: 600 }),
  });
  const signed = result.signedURL || result.signedUrl;
  if (typeof signed !== 'string' || !signed) throw new HttpError(503, 'Could not create a temporary pickup photo link');
  if (/^https?:\/\//i.test(signed)) return signed;
  if (signed.startsWith('/storage/v1/')) return baseUrl + signed;
  return `${baseUrl}/storage/v1/${signed.replace(/^\/+/, '')}`;
}

module.exports = { MAX_FILE_BYTES, upload, ownedPath, createSignedUrl };
