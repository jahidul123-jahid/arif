import { get, put } from '@vercel/blob';
import crypto from 'node:crypto';

const FILE = 'state.json';
const SECRET = () => process.env.TOKEN_SECRET || 'dev-secret';

export const json = (data, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'private, no-store' } });

export const hashCode = (code) => crypto.createHash('sha256').update('arif|' + String(code).trim()).digest('hex').slice(0, 40);

export async function readState() {
  try {
    const r = await get(FILE, { access: 'private' });
    if (!r || r.statusCode !== 200) return { codes: {}, titles: {}, who: {} };
    const s = await new Response(r.stream).json();
    return { codes: s.codes || {}, titles: s.titles || {}, who: s.who || {} };
  } catch {
    return { codes: {}, titles: {}, who: {} };
  }
}

export async function writeState(state) {
  await put(FILE, JSON.stringify(state), {
    access: 'private', allowOverwrite: true, addRandomSuffix: false, contentType: 'application/json', cacheControlMaxAge: 60,
  });
}

const b64u = (b) => Buffer.from(b).toString('base64url');
const sign = (p) => crypto.createHmac('sha256', SECRET()).update(p).digest('base64url');

export function makeToken(items, exp) {
  const p = b64u(JSON.stringify({ i: items, e: exp }));
  return p + '.' + sign(p);
}

export function readToken(t) {
  if (!t || !t.includes('.')) return null;
  const [p, s] = t.split('.');
  const good = sign(p);
  if (s.length !== good.length || !crypto.timingSafeEqual(Buffer.from(s), Buffer.from(good))) return null;
  try {
    const d = JSON.parse(Buffer.from(p, 'base64url').toString());
    if (d.e && Date.now() > d.e) return null;
    return d;
  } catch { return null; }
}

export function isAdmin(pw) {
  const real = process.env.ADMIN_PASSWORD || '';
  if (!real || !pw) return false;
  const a = Buffer.from(String(pw)), b = Buffer.from(real);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
