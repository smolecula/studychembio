import { randomUUID, timingSafeEqual } from 'node:crypto';
import { json, readBody, readUsers, writeUsers, hashPassword } from './_shared.mjs';
function secretMatches(a, b) {
  if (!a || !b) return false;
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}
export default async (event) => {
  if (event.httpMethod !== 'POST') return json(405, { error: 'Метод не поддерживается.' });
  try {
    const { setupSecret, email, password, name } = readBody(event);
    if (!secretMatches(setupSecret, process.env.BOOTSTRAP_SECRET)) return json(403, { error: 'Неверный ключ первоначальной настройки.' });
    if (typeof email !== 'string' || !email.includes('@') || typeof password !== 'string' || password.length < 12 || typeof name !== 'string' || !name.trim()) return json(400, { error: 'Укажите имя, корректный email и пароль длиной не менее 12 символов.' });
    const { users, etag } = await readUsers();
    if (users.length) return json(409, { error: 'Первоначальная настройка уже выполнена. Функция закрыта.' });
    users.push({ id: randomUUID(), email: email.trim().toLowerCase(), name: name.trim(), role: 'tutor', disabled: false, passwordHash: await hashPassword(password), createdAt: new Date().toISOString() });
    await writeUsers(users, etag);
    return json(201, { ok: true, message: 'Учётная запись преподавателя создана. Удалите BOOTSTRAP_SECRET из переменных Netlify.' });
  } catch (e) { return json(500, { error: e.message || 'Не удалось создать администратора.' }); }
};
