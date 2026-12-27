import { json, readBody, readUsers, verifyPassword, makeSession, sessionCookie, publicUser } from './_shared.mjs';
export default async (event) => {
  if (event.httpMethod !== 'POST') return json(405, { error: 'Метод не поддерживается.' });
  try {
    const { email, password } = readBody(event);
    if (typeof email !== 'string' || typeof password !== 'string' || !email.trim() || !password) return json(400, { error: 'Введите email и пароль.' });
    const { users } = await readUsers();
    const user = users.find(u => u.email.toLowerCase() === email.trim().toLowerCase());
    if (!user || user.disabled || !(await verifyPassword(password, user.passwordHash))) return json(401, { error: 'Неверный email или пароль.' });
    return json(200, { user: publicUser(user) }, { 'Set-Cookie': sessionCookie(makeSession(user)) });
  } catch (e) { return json(500, { error: e.message || 'Ошибка авторизации.' }); }
};
