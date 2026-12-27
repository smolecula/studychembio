import { createHmac, randomBytes, scrypt as scryptCallback, timingSafeEqual, randomUUID } from 'node:crypto';
import { promisify } from 'node:util';
import { getStore } from '@netlify/blobs';

const scrypt = promisify(scryptCallback);
const STORE_NAME = 'studychembio-auth';
const USERS_KEY = 'users';

function getUsersStore() {
  // Site-wide store: data survives new deploys. Keep this exact region on every call.
  return getStore({ name: STORE_NAME, region: 'eu-central-1', consistency: 'strong' });
}

export function json(statusCode, body, extraHeaders = {}) {
  return {
    statusCode,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      ...extraHeaders,
    },
    body: JSON.stringify(body),
  };
}

export function readBody(event) {
  try {
    const parsed = JSON.parse(event.body || '{}');
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

export function cookieValue(event, name) {
  const raw = event.headers?.cookie || event.headers?.Cookie || '';
  const part = raw.split(';').map((item) => item.trim()).find((item) => item.startsWith(`${name}=`));
  if (!part) return '';
  try { return decodeURIComponent(part.slice(name.length + 1)); } catch { return ''; }
}

export function sessionCookie(token, maxAge = 60 * 60 * 24 * 7) {
  return `scb_session=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
}

export function clearSessionCookie() {
  return 'scb_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0';
}

export async function readUsers() {
  const store = getUsersStore();
  let result = await store.getWithMetadata(USERS_KEY, { consistency: 'strong', type: 'json' });

  // Initialize the store exactly once. If two first requests race, only one creates it.
  if (!result) {
    try {
      await store.setJSON(USERS_KEY, [], { onlyIfNew: true });
    } catch (error) {
      // A concurrent first request may have initialized the key already.
      if (!String(error?.message || '').toLowerCase().includes('precondition')) throw error;
    }
    result = await store.getWithMetadata(USERS_KEY, { consistency: 'strong', type: 'json' });
  }

  if (!result || !Array.isArray(result.data) || !result.etag) {
    throw new Error('Хранилище пользователей недоступно или имеет неверный формат.');
  }
  return { users: result.data, etag: result.etag };
}

export async function writeUsers(users, etag) {
  if (!Array.isArray(users)) throw new Error('Некорректный формат списка пользователей.');
  const store = getUsersStore();
  const options = etag ? { onlyIfMatch: etag } : { onlyIfNew: true };
  const result = await store.setJSON(USERS_KEY, users, options);
  if (!result.modified) throw new Error('Хранилище изменилось одновременно. Повторите операцию.');
  return result.etag;
}

export async function hashPassword(password) {
  const salt = randomBytes(16).toString('hex');
  const derived = await scrypt(password, salt, 64);
  return `scrypt$${salt}$${Buffer.from(derived).toString('hex')}`;
}

export async function verifyPassword(password, encoded) {
  const [kind, salt, hex] = String(encoded || '').split('$');
  if (kind !== 'scrypt' || !salt || !/^[a-f0-9]{128}$/i.test(hex || '')) return false;
  const actual = Buffer.from(await scrypt(password, salt, 64));
  const expected = Buffer.from(hex, 'hex');
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

function sessionSecret() {
  const value = process.env.SESSION_SECRET;
  if (!value || value.length < 32) throw new Error('Не задан SESSION_SECRET длиной не менее 32 символов.');
  return value;
}

export function makeSession(user) {
  const payload = Buffer.from(JSON.stringify({
    sub: user.id,
    role: user.role,
    exp: Date.now() + 7 * 86400000,
    jti: randomUUID(),
  })).toString('base64url');
  const signature = createHmac('sha256', sessionSecret()).update(payload).digest('base64url');
  return `${payload}.${signature}`;
}

export function verifySession(token) {
  try {
    const [payload, signature, extra] = String(token || '').split('.');
    if (!payload || !signature || extra) return null;
    const expected = createHmac('sha256', sessionSecret()).update(payload).digest();
    const actual = Buffer.from(signature, 'base64url');
    if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) return null;
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!data.sub || !data.role || !Number.isFinite(data.exp) || data.exp <= Date.now()) return null;
    return data;
  } catch {
    return null;
  }
}

export function publicUser(user) {
  return {
    id: user.id,
    email: user.email,
    name: user.name,
    role: user.role,
    disabled: Boolean(user.disabled),
  };
}

export function secretMatches(provided, expected) {
  if (typeof provided !== 'string' || typeof expected !== 'string' || !provided || !expected) return false;
  const a = Buffer.from(provided);
  const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}
