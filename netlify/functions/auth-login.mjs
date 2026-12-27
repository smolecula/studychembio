import { json, readBody, readUsers, verifyPassword, makeSession, sessionCookie, publicUser } from './_shared.mjs';

export default async (request) => {
  if (request.method !== 'POST') return json(405, { error: 'Метод не поддерживается.' }, { Allow: 'POST' });
  try {
    const { email, password } = await readBody(request);
    if (typeof email !== 'string' || typeof password !== 'string' || !email.trim() || !password || password.length > 200) {
      return json(400, { error: 'Введите email и пароль.' });
    }
    const { users } = await readUsers();
    const user = users.find((item) => item.email.toLowerCase() === email.trim().toLowerCase());
    if (!user || user.disabled || !(await verifyPassword(password, user.passwordHash))) {
      return json(401, { error: 'Неверный email или пароль.' });
    }
    return json(200, { user: publicUser(user) }, { 'Set-Cookie': sessionCookie(makeSession(user)) });
  } catch (error) {
    console.error('auth-login failed:', error);
    return json(500, { error: 'Ошибка авторизации. Проверьте настройки сервера.' });
  }
};
