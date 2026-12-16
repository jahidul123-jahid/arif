import { get, put } from '@vercel/blob';
import crypto from 'node:crypto';

const FILE = 'state.json';
const SECRET = () => process.env.TOKEN_SECRET || 'dev-secret';

export const json = (data, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'private, no-store' } });

export const hashCode = (code) => crypto.createHash('sha256').update('arif|' + String(code).trim()).digest('hex').slice(0, 40);

const empty = () => ({ codes: {}, titles: {}, who: {}, keys: [], enroll: null });

export async function readState() {
  if (process.env.LOCAL_STATE) { // local testing only, never set on Vercel
    const fs = await import('node:fs/promises');
    try { const s = JSON.parse(await fs.readFile(process.env.LOCAL_STATE, 'utf8')); return { ...empty(), ...s }; } catch { return empty(); }
  }
  try {
    const r = await get(FILE, { access: 'private' });
    if (!r || r.statusCode !== 200) return empty();
    const s = await new Response(r.stream).json();
    return { codes: s.codes || {}, titles: s.titles || {}, who: s.who || {}, keys: s.keys || [], enroll: s.enroll || null };
  } catch {
    return empty();
  }
}

export async function writeState(state) {
  if (process.env.LOCAL_STATE) { const fs = await import('node:fs/promises'); await fs.writeFile(process.env.LOCAL_STATE, JSON.stringify(state)); return; }
  await put(FILE, JSON.stringify(state), {
    access: 'private', allowOverwrite: true, addRandomSuffix: false, contentType: 'application/json', cacheControlMaxAge: 60,
  });
}

const b64u = (b) => Buffer.from(b).toString('base64url');
const sign = (p, dom = '') => crypto.createHmac('sha256', SECRET()).update(dom + p).digest('base64url');

export function makeToken(items, exp) {
  const p = b64u(JSON.stringify({ i: items, e: exp }));
  return p + '.' + sign(p);
}

export function readToken(t, dom = '') {
  if (!t || typeof t !== 'string' || !t.includes('.')) return null;
  const [p, s] = t.split('.');
  const good = sign(p, dom);
  if (s.length !== good.length || !crypto.timingSafeEqual(Buffer.from(s), Buffer.from(good))) return null;
  try {
    const d = JSON.parse(Buffer.from(p, 'base64url').toString());
    if (d.e && Date.now() > d.e) return null;
    return d;
  } catch { return null; }
}

// Signed tokens for other purposes use their own domain, so a press-pass token can never pass as an admin token.
export const makeSigned = (data, dom) => { const p = b64u(JSON.stringify(data)); return p + '.' + sign(p, dom); };

const ADMIN_TTL = 12 * 3600 * 1000;
export const makeAdminToken = (keyId) => makeSigned({ adm: 1, k: keyId, e: Date.now() + ADMIN_TTL }, 'adm.');

// Admin = a valid admin token whose passkey is still registered.
export function isAdminTok(tok, state) {
  const d = readToken(tok, 'adm.');
  if (!d || d.adm !== 1 || !d.e) return false;
  return state.keys.some((k) => k.id === d.k);
}

// The password only works while no device is registered yet (first-time setup).
export function isAdmin(pw) {
  const real = process.env.ADMIN_PASSWORD || '';
  if (!real || !pw) return false;
  const a = Buffer.from(String(pw)), b = Buffer.from(real);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
