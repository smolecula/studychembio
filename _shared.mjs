import { createHmac, randomBytes, scrypt as scryptCb, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
const scrypt = promisify(scryptCb);

export function json(statusCode, body, extraHeaders = {}) {
  return { statusCode, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...extraHeaders }, body: JSON.stringify(body) };
}
export function readBody(event) {
  try { return JSON.parse(event.body || '{}'); } catch { return {}; }
}
export function cookieValue(event, name) {
  const raw = event.headers?.cookie || event.headers?.Cookie || '';
  const part = raw.split(';').map(x => x.trim()).find(x => x.startsWith(name + '='));
  return part ? decodeURIComponent(part.slice(name.length + 1)) : '';
}
export function sessionCookie(token, maxAge = 60 * 60 * 24 * 7) {
  return `scb_session=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
}
export function clearSessionCookie() {
  return 'scb_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0';
}
function config() {
  const { GITHUB_TOKEN, GITHUB_OWNER, GITHUB_REPO, SESSION_SECRET } = process.env;
  if (!GITHUB_TOKEN || !GITHUB_OWNER || !GITHUB_REPO || !SESSION_SECRET) throw new Error('Не заданы серверные переменные окружения.');
  return { token: GITHUB_TOKEN, owner: GITHUB_OWNER, repo: GITHUB_REPO, secret: SESSION_SECRET };
}
export async function readUsers() {
  const c = config();
  const url = `https://api.github.com/repos/${c.owner}/${c.repo}/contents/data/users.json`;
  const r = await fetch(url, { headers: { Authorization: `Bearer ${c.token}`, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' } });
  if (!r.ok) throw new Error(`Не удалось прочитать хранилище пользователей (GitHub ${r.status}).`);
  const file = await r.json();
  const content = Buffer.from(file.content.replace(/\n/g, ''), 'base64').toString('utf8');
  return { users: JSON.parse(content), sha: file.sha };
}
export async function writeUsers(users, sha) {
  const c = config();
  const url = `https://api.github.com/repos/${c.owner}/${c.repo}/contents/data/users.json`;
  const content = Buffer.from(JSON.stringify(users, null, 2) + '\n').toString('base64');
  const r = await fetch(url, {
    method: 'PUT',
    headers: { Authorization: `Bearer ${c.token}`, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28', 'Content-Type': 'application/json' },
    body: JSON.stringify({ message: 'Update platform users', content, sha })
  });
  if (r.status === 409 || r.status === 422) throw new Error('Хранилище изменилось одновременно. Повторите операцию.');
  if (!r.ok) throw new Error(`Не удалось сохранить пользователей (GitHub ${r.status}).`);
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
  const c = config();
  const payload = Buffer.from(JSON.stringify({ sub: user.id, role: user.role, exp: Date.now() + 7 * 86400000 })).toString('base64url');
  const sig = createHmac('sha256', c.secret).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}
export function verifySession(token) {
  try {
    const c = config();
    const [payload, sig] = String(token).split('.');
    if (!payload || !sig) return null;
    const expected = createHmac('sha256', c.secret).update(payload).digest();
    const actual = Buffer.from(sig, 'base64url');
    if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) return null;
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    return data.exp > Date.now() ? data : null;
  } catch { return null; }
}
export function publicUser(user) {
  return { id: user.id, email: user.email, name: user.name, role: user.role, disabled: !!user.disabled };
}
