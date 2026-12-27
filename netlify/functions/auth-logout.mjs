import { json, clearSessionCookie } from './_shared.mjs';
export default async (event) => event.httpMethod === 'POST'
  ? json(200, { ok: true }, { 'Set-Cookie': clearSessionCookie() })
  : json(405, { error: 'Метод не поддерживается.' });
