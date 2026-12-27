import { json, clearSessionCookie } from './_shared.mjs';

export default async (event) => {
  if (event.httpMethod !== 'POST') return json(405, { error: 'Метод не поддерживается.' });
  return json(200, { ok: true }, { 'Set-Cookie': clearSessionCookie() });
};
