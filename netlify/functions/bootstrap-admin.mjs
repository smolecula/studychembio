import { randomUUID } from 'node:crypto';
import { json, readBody, readUsers, writeUsers, hashPassword, secretMatches } from './_shared.mjs';

export default async (event) => {
  if (event.httpMethod !== 'POST') return json(405, { error: 'Метод не поддерживается.' });
  try {
    const { setupSecret, email, password, name } = readBody(event);
    if (!secretMatches(setupSecret, process.env.BOOTSTRAP_SECRET)) {
      return json(403, { error: 'Неверный ключ первоначальной настройки.' });
    }
    if (typeof email !== 'string' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim()) ||
        typeof password !== 'string' || password.length < 12 || password.length > 200 ||
        typeof name !== 'string' || !name.trim() || name.trim().length > 100) {
      return json(400, { error: 'Укажите имя, корректный email и пароль длиной от 12 до 200 символов.' });
    }

    const { users, etag } = await readUsers();
    if (users.length) return json(409, { error: 'Первоначальная настройка уже выполнена. Функция закрыта.' });

    const newUsers = [{
      id: randomUUID(),
      email: email.trim().toLowerCase(),
      name: name.trim(),
      role: 'tutor',
      disabled: false,
      passwordHash: await hashPassword(password),
      createdAt: new Date().toISOString(),
    }];

    try {
      await writeUsers(newUsers, etag);
    } catch {
      return json(409, { error: 'Первоначальная настройка уже выполняется или хранилище изменилось. Обновите страницу и проверьте состояние.' });
    }

    return json(201, { ok: true, message: 'Учётная запись преподавателя создана. Удалите BOOTSTRAP_SECRET из переменных Netlify.' });
  } catch (error) {
    console.error('bootstrap-admin failed:', error);
    return json(500, { error: 'Не удалось создать учётную запись. Проверьте настройки Netlify и журналы функции.' });
  }
};
