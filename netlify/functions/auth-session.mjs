import { json, cookieValue, verifySession, readUsers, publicUser } from './_shared.mjs';

export default async (request) => {
  if (request.method !== 'GET') return json(405, { error: 'Метод не поддерживается.' }, { Allow: 'GET' });
  try {
    const session = verifySession(cookieValue(request, 'scb_session'));
    if (!session) return json(200, { authenticated: false });
    const { users } = await readUsers();
    const user = users.find((item) => item.id === session.sub && !item.disabled);
    if (!user || user.role !== session.role) return json(200, { authenticated: false });
    return json(200, { authenticated: true, user: publicUser(user) });
  } catch (error) {
    console.error('auth-session failed:', error);
    return json(500, { error: 'Не удалось проверить сессию.' });
  }
};
