import { createHmac, randomBytes, scrypt as scryptCb, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import { getStore } from '@netlify/blobs';

const scrypt = promisify(scryptCb);
const USERS_KEY = 'users';

export function json(statusCode, body, extraHeaders = {}) {
  return {
    statusCode,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...extraHeaders,
    },
    body: JSON.stringify(body),
  };
}

export function readBody(event) {
  try { return JSON.parse(event.body || '{}'); } catch { return {}; }
}

export function cookieValue(event, name) {
  const raw = event.headers?.cookie || event.headers?.Cookie || '';
  const part = raw.split(';').map(x => x.trim()).find(x => x.startsWith(`${name}=`));
  if (!part) return '';
  try { return decodeURIComponent(part.slice(name.length + 1)); } catch { return ''; }
}

export function sessionCookie(token, maxAge = 60 * 60 * 24 * 7) {
  return `scb_session=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
}

export function clearSessionCookie() {
  return 'scb_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0';
}

function config() {
  const { SESSION_SECRET } = process.env;
  if (!SESSION_SECRET || Buffer.byteLength(SESSION_SECRET) < 32) {
    throw new Error('Не задан SESSION_SECRET (нужно не менее 32 байт).');
  }
  return { secret: SESSION_SECRET };
}

// Site-wide store in Frankfurt. Netlify supplies its own access credentials in Functions.
function usersStore() {
  return getStore({ name: 'studychembio-auth', region: 'eu-central-1' });
}

export async function readUsers() {
  const entry = await usersStore().getWithMetadata(USERS_KEY, {
    type: 'json',
    consistency: 'strong',
  });
  if (!entry) return { users: [], etag: null };
  if (!Array.isArray(entry.data)) throw new Error('Хранилище пользователей имеет неверный формат.');
  return { users: entry.data, etag: entry.etag };
}

export async function writeUsers(users, etag) {
  if (!Array.isArray(users)) throw new Error('Некорректный список пользователей.');
  const options = etag ? { onlyIfMatch: etag } : { onlyIfNew: true };
  const result = await usersStore().setJSON(USERS_KEY, users, options);
  if (!result.modified) {
    throw new Error('Данные одновременно изменились. Обнови страницу и повтори действие.');
  }
  return true;
}

export async function hashPassword(password) {
  const salt = randomBytes(16).toString('hex');
  const derived = await scrypt(password, salt, 64);
  return `scrypt$${salt}$${Buffer.from(derived).toString('hex')}`;
}

export async function verifyPassword(password, encoded) {
  const [kind, salt, hex] = String(encoded || '').split('$');
  if (kind !== 'scrypt' || !salt || !hex) return false;
  const actual = Buffer.from(await scrypt(password, salt, 64));
  const expected = Buffer.from(hex, 'hex');
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

export function makeSession(user) {
  const { secret } = config();
  const payload = Buffer.from(JSON.stringify({
    sub: user.id,
    role: user.role,
    exp: Date.now() + 7 * 86400000,
  })).toString('base64url');
  const sig = createHmac('sha256', secret).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

export function verifySession(token) {
  try {
    const { secret } = config();
    const [payload, sig] = String(token).split('.');
    if (!payload || !sig) return null;
    const expected = createHmac('sha256', secret).update(payload).digest();
    const actual = Buffer.from(sig, 'base64url');
    if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) return null;
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    return data.exp > Date.now() ? data : null;
  } catch { return null; }
}

export function publicUser(user) {
  return {
    id: user.id,
    email: user.email,
    name: user.name,
    role: user.role,
    disabled: !!user.disabled,
  };
}
