const crypto = require('crypto');
const { HttpError } = require('../utils');

const MAX_FILE_BYTES = 5 * 1024 * 1024;
const EXTENSIONS = {
  'image/jpeg': 'jpg',
  'image/png': 'png',
  'image/webp': 'webp',
  'application/pdf': 'pdf'
};
const IMAGE_TYPES = new Set(['image/jpeg', 'image/png', 'image/webp']);
const BUCKET = 'collector-kyc';

function settings() {
  const baseUrl = String(process.env.SUPABASE_URL || '').replace(/\/$/, '');
  const apiKey = process.env.SUPABASE_SECRET_KEY || process.env.SUPABASE_SERVICE_ROLE_KEY || process.env.SUPABASE_SERVICE_KEY;
  if (!baseUrl || !apiKey) throw new HttpError(503, 'Collector document storage is not configured. Set SUPABASE_URL and a Supabase service key in the backend environment.');
  try {
    const parsed = new URL(baseUrl);
    if (!['https:', 'http:'].includes(parsed.protocol)) throw new Error('invalid scheme');
  } catch {
    throw new HttpError(503, 'Collector document storage is not configured');
  }
  return { baseUrl, apiKey };
}

function objectUrl(baseUrl, objectPath) {
  const encoded = objectPath.split('/').map(encodeURIComponent).join('/');
  return `${baseUrl}/storage/v1/object/${BUCKET}/${encoded}`;
}

async function storageRequest(url, options) {
  const { apiKey } = settings();
  const headers = apiKey.startsWith('sb_secret_')
    ? { apikey: apiKey }
    : { apikey: apiKey, Authorization: `Bearer ${apiKey}` };
  let response;
  try {
    response = await fetch(url, { ...options, headers: { ...headers, ...(options.headers || {}) } });
  } catch (error) {
    const code = error?.cause?.code;
    console.error('[collector-kyc-storage] Could not reach Supabase Storage', code ? { code } : {});
    throw new HttpError(503, 'Cannot reach Supabase Storage. Check the backend SUPABASE_URL and Render network connection.');
  }
  if (!response.ok) {
    console.error('[collector-kyc-storage] Supabase Storage request failed', { status: response.status });
    if (response.status === 401 || response.status === 403) {
      throw new HttpError(503, 'Supabase Storage rejected the backend service key. Check Render SUPABASE_URL and the server-only Supabase secret/service-role key.');
    }
    if (response.status === 404) {
      throw new HttpError(503, 'The private collector-kyc bucket was not found. Apply 20261208_collector_kyc_uploads.sql in Supabase.');
    }
    if (response.status === 413) {
      throw new HttpError(413, 'This file is too large for private KYC storage. The limit is 5 MB per file.');
    }
    throw new HttpError(503, `Supabase Storage rejected the KYC upload (HTTP ${response.status}). Check the backend service key and private bucket settings.`);
  }
  const text = await response.text();
  if (!text) return {};
  try { return JSON.parse(text); } catch { throw new HttpError(503, 'Collector document storage returned an invalid response'); }
}

function validFile(buffer, contentType, kind) {
  if (!Buffer.isBuffer(buffer) || buffer.length === 0 || buffer.length > MAX_FILE_BYTES) return false;
  if (kind !== 'id-document' && !IMAGE_TYPES.has(contentType)) return false;
  if (contentType === 'image/jpeg') return buffer.length >= 3 && buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff;
  if (contentType === 'image/png') return buffer.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]));
  if (contentType === 'image/webp') return buffer.length >= 12 && buffer.toString('ascii', 0, 4) === 'RIFF' && buffer.toString('ascii', 8, 12) === 'WEBP';
  if (contentType === 'application/pdf' && kind === 'id-document') return buffer.subarray(0, 5).toString('ascii') === '%PDF-';
  return false;
}

function ownedPath(userId, kind, objectPath) {
  if (typeof objectPath !== 'string' || objectPath.length > 200) return false;
  const prefix = `${userId}/${kind}/`;
  const filename = objectPath.startsWith(prefix) ? objectPath.slice(prefix.length) : '';
  return Boolean(filename && /^[0-9a-f-]{36}\.(jpg|png|webp|pdf)$/i.test(filename));
}

async function upload(userId, kind, contentType, buffer) {
  if (!['id-document', 'selfie', 'vehicle'].includes(kind)) throw new HttpError(400, 'Invalid upload category');
  if (!EXTENSIONS[contentType] || !validFile(buffer, contentType, kind)) {
    throw new HttpError(415, kind === 'id-document'
      ? 'Upload a valid JPEG, PNG, WebP, or PDF identity document; photos must be JPEG, PNG, or WebP'
      : 'Upload a valid JPEG, PNG, or WebP image');
  }
  const accountId = String(userId);
  if (!/^[0-9a-f-]{36}$/i.test(accountId)) throw new HttpError(400, 'Invalid account ID');
  const objectPath = `${accountId}/${kind}/${crypto.randomUUID()}.${EXTENSIONS[contentType]}`;
  const { baseUrl } = settings();
  await storageRequest(objectUrl(baseUrl, objectPath), {
    method: 'POST',
    headers: { 'Content-Type': contentType, 'x-upsert': 'false' },
    body: buffer
  });
  return objectPath;
}

async function createSignedUrl(objectPath) {
  const { baseUrl } = settings();
  const encoded = objectPath.split('/').map(encodeURIComponent).join('/');
  const result = await storageRequest(`${baseUrl}/storage/v1/object/sign/${BUCKET}/${encoded}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ expiresIn: 600 })
  });
  const signedPath = result.signedURL || result.signedUrl;
  if (typeof signedPath !== 'string' || !signedPath) throw new HttpError(503, 'Could not create a temporary review link');
  if (/^https?:\/\//i.test(signedPath)) return signedPath;
  if (signedPath.startsWith('/storage/v1/')) return baseUrl + signedPath;
  return `${baseUrl}/storage/v1/${signedPath.replace(/^\/+/, '')}`;
}

async function remove(objectPaths) {
  const paths = [...new Set((objectPaths || []).filter((path) => typeof path === 'string' && path.length <= 200))];
  if (!paths.length) return;
  const { baseUrl } = settings();
  for (let offset = 0; offset < paths.length; offset += 1000) {
    await storageRequest(`${baseUrl}/storage/v1/object/${BUCKET}`, {
      method: 'DELETE',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ prefixes: paths.slice(offset, offset + 1000) })
    });
  }
}

module.exports = { MAX_FILE_BYTES, upload, ownedPath, createSignedUrl, remove };
