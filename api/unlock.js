import { json, hashCode, readState, makeToken } from './_lib.js';

const tries = new Map();

export async function POST(request) {
  const ip = request.headers.get('x-forwarded-for') || 'x';
  const now = Date.now();
  const t = (tries.get(ip) || []).filter((x) => now - x < 60000);
  if (t.length >= 10) return json({ error: 'too_many' }, 429);
  t.push(now); tries.set(ip, t);

  let body = {};
  try { body = await request.json(); } catch {}
  const code = String(body.code || '').trim();
  if (!code) return json({ error: 'empty' }, 400);

  const state = await readState();
  const c = state.codes[hashCode(code)];
  if (!c) return json({ error: 'wrong' }, 404);
  if (c.exp && now > c.exp) return json({ error: 'expired' }, 410);
  return json({ token: makeToken(c.items, c.exp || 0), items: c.items, exp: c.exp || 0 });
}
