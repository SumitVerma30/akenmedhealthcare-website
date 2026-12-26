import {
  createCipheriv, createDecipheriv, createHmac, randomBytes, scryptSync,
  timingSafeEqual, createHash, hkdfSync,
} from 'node:crypto';

const keyHex = process.env.DATA_ENCRYPTION_KEY || '';
if (process.env.NODE_ENV === 'production' && !/^[0-9a-f]{64}$/i.test(keyHex)) {
  throw new Error('DATA_ENCRYPTION_KEY must be a 64-character hex-encoded 32-byte key in production.');
}
const masterKey = /^[0-9a-f]{64}$/i.test(keyHex) ? Buffer.from(keyHex, 'hex') : randomBytes(32);
const derive = (label) => Buffer.from(hkdfSync('sha256', masterKey, Buffer.alloc(0), Buffer.from(`akenmed:${label}:v1`), 32));
const encryptionKey = derive('field-encryption');
const indexKey = derive('blind-index');
const sessionKey = derive('session');
const otpKey = derive('otp');

export function encrypt(value) {
  if (value === null || value === undefined || value === '') return null;
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', encryptionKey, iv);
  const ciphertext = Buffer.concat([cipher.update(String(value), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `v1:${iv.toString('hex')}:${tag.toString('hex')}:${ciphertext.toString('hex')}`;
}

export function decrypt(value) {
  if (value === null || value === undefined || value === '') return '';
  const [version, ivHex, tagHex, ciphertextHex] = String(value).split(':');
  if (version !== 'v1' || !/^[0-9a-f]{24}$/i.test(ivHex || '') || !/^[0-9a-f]{32}$/i.test(tagHex || '') || !/^(?:[0-9a-f]{2})*$/i.test(ciphertextHex || '')) {
    throw new Error('Encrypted field has an invalid format.');
  }
  const decipher = createDecipheriv('aes-256-gcm', encryptionKey, Buffer.from(ivHex, 'hex'));
  decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
  return Buffer.concat([decipher.update(Buffer.from(ciphertextHex, 'hex')), decipher.final()]).toString('utf8');
}

export function encryptJson(value) { return encrypt(JSON.stringify(value)); }
export function decryptJson(value, fallback = null) {
  if (!value) return fallback;
  try { return JSON.parse(decrypt(value)); } catch { return fallback; }
}
export function blindIndex(value) {
  return createHmac('sha256', indexKey).update(String(value || '').trim().toLowerCase()).digest('hex');
}
export function hashIp(value) {
  return createHmac('sha256', indexKey).update(`ip:${String(value || 'unknown')}`).digest('hex');
}
export function hashSession(token) {
  return createHmac('sha256', sessionKey).update(token).digest('hex');
}
export function hashOtp(challengeId, code) {
  return createHmac('sha256', otpKey).update(`${challengeId}:${code}`).digest('hex');
}
export function verifyOtpHash(challengeId, code, stored) {
  const actual = Buffer.from(hashOtp(challengeId, code), 'hex');
  const expected = Buffer.from(String(stored || ''), 'hex');
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

export function hashPassword(password) {
  if (typeof password !== 'string' || password.length < 12 || password.length > 256) {
    throw new Error('Password must be between 12 and 256 characters.');
  }
  const salt = randomBytes(16);
  const N = 32_768;
  const key = scryptSync(password, salt, 64, { N, r: 8, p: 1, maxmem: 128 * 1024 * 1024 });
  return `scrypt$${N}$8$1$${salt.toString('hex')}$${key.toString('hex')}`;
}

export function verifyPassword(password, encoded) {
  if (typeof password !== 'string' || password.length > 256 || typeof encoded !== 'string') return false;
  const parts = encoded.split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt' || parts[1] !== '32768' || parts[2] !== '8' || parts[3] !== '1' || !/^[0-9a-f]{32}$/i.test(parts[4]) || !/^[0-9a-f]{128}$/i.test(parts[5])) return false;
  const expected = Buffer.from(parts[5], 'hex');
  const actual = scryptSync(password, Buffer.from(parts[4], 'hex'), expected.length, { N: 32_768, r: 8, p: 1, maxmem: 128 * 1024 * 1024 });
  return timingSafeEqual(actual, expected);
}

export function newSessionToken() { return randomBytes(32).toString('base64url'); }
export function encryptionKeyConfigured() { return /^[0-9a-f]{64}$/i.test(keyHex); }
export function newOtp() { return String(randomBytes(4).readUInt32BE(0) % 1_000_000).padStart(6, '0'); }
export function sha256(value) { return createHash('sha256').update(value).digest('hex'); }
export function randomToken(bytes = 24) { return randomBytes(bytes).toString('base64url'); }
export function safeEqualText(a, b) {
  const left = Buffer.from(String(a || ''));
  const right = Buffer.from(String(b || ''));
  return left.length === right.length && timingSafeEqual(left, right);
}
