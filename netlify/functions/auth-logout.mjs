import { json, clearSessionCookie } from './_shared.mjs';

export default async (request) => {
  if (request.method !== 'POST') return json(405, { error: 'Метод не поддерживается.' }, { Allow: 'POST' });
  return json(200, { ok: true }, { 'Set-Cookie': clearSessionCookie() });
};
