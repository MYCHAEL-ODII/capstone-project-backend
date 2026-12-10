const { HttpError } = require('../utils');

function settings() {
  const apiKey = String(process.env.RESEND_API_KEY || '').trim();
  const from = String(process.env.PASSWORD_RESET_FROM || '').trim();
  const resetPage = String(process.env.PASSWORD_RESET_URL || '').trim();
  if (!apiKey || !from || !resetPage) {
    throw new HttpError(503, 'Account email delivery is not configured yet. Please contact support.');
  }

  let url;
  try {
    url = new URL(resetPage);
    if (url.protocol !== 'https:' && !(url.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(url.hostname))) throw new Error('Invalid URL protocol');
  } catch {
    throw new HttpError(503, 'Account email delivery is not configured yet. Please contact support.');
  }
  return { apiKey, from, url };
}

async function send(email, token) {
  const { apiKey, from, url } = settings();
  url.searchParams.set('token', token);

  let response;
  try {
    response = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { Authorization: `Bearer ${apiKey}`, 'Content-Type': 'application/json' },
      signal: AbortSignal.timeout(10000),
      body: JSON.stringify({
        from,
        to: [email],
        subject: 'Reset your RecycleConnect password',
        html: `<p>We received a request to reset your RecycleConnect password.</p><p><a href="${url.toString()}">Choose a new password</a></p><p>This link expires in 30 minutes and can be used once. If you did not request this, you can ignore this email.</p>`
      })
    });
  } catch {
    throw new HttpError(503, 'Could not send the password reset email. Please try again later.');
  }
  if (!response.ok) {
    console.error('[password-reset-email] Email provider request failed', { status: response.status });
    throw new HttpError(503, 'Could not send the password reset email. Please try again later.');
  }
}

async function sendEmailChange(email, token) {
  const { apiKey, from, url } = settings();
  const page = new URL(url.toString());
  page.pathname = '/pages/confirm-email-change.html';
  page.search = '';
  page.searchParams.set('token', token);
  let response;
  try {
    response = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { Authorization: `Bearer ${apiKey}`, 'Content-Type': 'application/json' },
      signal: AbortSignal.timeout(10000),
      body: JSON.stringify({
        from,
        to: [email],
        subject: 'Confirm your RecycleConnect email address',
        html: `<p>A request was made to change the email address on a RecycleConnect account.</p><p><a href="${page.toString()}">Confirm this email address</a></p><p>This link expires in 30 minutes and can be used once. If you did not request this change, ignore this message.</p>`
      })
    });
  } catch {
    throw new HttpError(503, 'Could not send the email confirmation. Please try again later.');
  }
  if (!response.ok) {
    console.error('[email-change] Email provider request failed', { status: response.status });
    throw new HttpError(503, 'Could not send the email confirmation. Please try again later.');
  }
}

module.exports = { send, sendEmailChange, assertConfigured: settings };
