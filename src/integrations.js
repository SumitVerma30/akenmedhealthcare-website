import { readFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { settingGet } from './db.js';

const settingOrEnv = (key, envName) => settingGet(key) || process.env[envName] || '';

export async function sendEmail({ to, subject, text, html }) {
  const apiKey = settingOrEnv('resend_api_key', 'RESEND_API_KEY');
  const from = settingOrEnv('email_from', 'EMAIL_FROM');
  if (!apiKey || !from) throw new Error('Email delivery is not configured.');
  const response = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { Authorization: `Bearer ${apiKey}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ from, to: [to], subject, text, ...(html ? { html } : {}) }),
    signal: AbortSignal.timeout(9000),
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(`Email provider returned ${response.status}: ${payload.message || 'delivery failed'}`);
  return payload;
}

export async function sendSmsOtp({ mobile }) {
  const authKey = settingOrEnv('msg91_authkey', 'MSG91_AUTH_KEY');
  const templateId = settingOrEnv('msg91_template_id', 'MSG91_TEMPLATE_ID');
  if (!authKey || !templateId) throw new Error('SMS OTP is not configured.');
  const url = new URL('https://control.msg91.com/api/v5/otp');
  url.searchParams.set('template_id', templateId);
  url.searchParams.set('mobile', String(mobile).replace(/\D/g, ''));
  url.searchParams.set('otp_length', '6');
  url.searchParams.set('otp_expiry', '5');
  const response = await fetch(url, {
    method: 'POST',
    headers: { authkey: authKey, 'content-type': 'application/json' },
    body: JSON.stringify({ Param1: 'Akenmed account security' }),
    signal: AbortSignal.timeout(9000),
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok || payload.type !== 'success') throw new Error(`SMS provider returned ${response.status}: ${payload.message || 'OTP delivery failed'}`);
  return payload.request_id || payload.message || randomBytes(6).toString('hex');
}

export async function verifySmsOtp({ mobile, code }) {
  const authKey = settingOrEnv('msg91_authkey', 'MSG91_AUTH_KEY');
  if (!authKey) throw new Error('SMS OTP is not configured.');
  const url = new URL('https://control.msg91.com/api/v5/otp/verify');
  url.searchParams.set('mobile', String(mobile).replace(/\D/g, ''));
  url.searchParams.set('otp', code);
  const response = await fetch(url, { headers: { authkey: authKey }, signal: AbortSignal.timeout(9000) });
  const payload = await response.json().catch(() => ({}));
  return response.ok && payload.type === 'success';
}

export function integrationStatus() {
  return {
    email: Boolean(settingOrEnv('resend_api_key', 'RESEND_API_KEY') && settingOrEnv('email_from', 'EMAIL_FROM')),
    sms: Boolean(settingOrEnv('msg91_authkey', 'MSG91_AUTH_KEY') && settingOrEnv('msg91_template_id', 'MSG91_TEMPLATE_ID')),
  };
}
