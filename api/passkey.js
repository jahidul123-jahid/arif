import crypto from 'node:crypto';
import {
  generateRegistrationOptions, verifyRegistrationResponse,
  generateAuthenticationOptions, verifyAuthenticationResponse,
} from '@simplewebauthn/server';
import { json, readState, writeState, isAdmin, isAdminTok, makeAdminToken, makeSigned, readToken } from './_lib.js';

// Admin login with passkeys: Face ID on iPhone, Windows Hello / fingerprint / PIN on a computer.
// Only devices whose passkey is registered here can open the admin panel.
// First device: registered with ADMIN_PASSWORD (works only while no device exists).
// More devices: a logged-in device makes a one-time code that is valid for 10 minutes.

const CHAL_TTL = 5 * 60 * 1000;
const ENROLL_TTL = 10 * 60 * 1000;
const MAX_KEYS = 5;
const tries = new Map();

function site(request) {
  const u = new URL(request.url);
  const host = request.headers.get('x-forwarded-host') || u.host;
  const rpID = process.env.RP_ID || host.split(':')[0];
  const local = rpID === 'localhost' || rpID === '127.0.0.1';
  return { rpID, origin: (local ? 'http://' : 'https://') + host };
}

const hashEnroll = (c) => crypto.createHash('sha256').update('enroll|' + String(c).trim().toUpperCase()).digest('hex');
const randCode = () => {
  const a = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
  return [...crypto.randomBytes(8)].map((x) => a[x % a.length]).join('');
};
const pub = (k) => ({ id: k.id, name: k.name, created: k.created, used: k.used || 0 });

function limited(request) {
  const ip = request.headers.get('x-forwarded-for') || 'x';
  const now = Date.now();
  const t = (tries.get(ip) || []).filter((x) => now - x < 60000);
  if (t.length >= 20) return true;
  t.push(now); tries.set(ip, t);
  return false;
}

// Who may register a new device: password (setup only), a valid one-time code, or an admin already logged in.
function canRegister(b, s) {
  if (isAdminTok(b.tok, s)) return 'admin';
  if (!s.keys.length && isAdmin(b.pw)) return 'setup';
  if (b.enroll && s.enroll && s.enroll.exp > Date.now() && s.enroll.hash === hashEnroll(b.enroll)) return 'enroll';
  return '';
}

export async function POST(request) {
  if (limited(request)) return json({ error: 'too_many' }, 429);
  let b = {};
  try { b = await request.json(); } catch {}
  const s = await readState();
  const { rpID, origin } = site(request);

  if (b.action === 'status') return json({ setup: s.keys.length === 0 });

  if (b.action === 'reg-options') {
    if (!canRegister(b, s)) return json({ error: 'auth' }, 401);
    if (s.keys.length >= MAX_KEYS) return json({ error: 'full' }, 409);
    const opts = await generateRegistrationOptions({
      rpName: 'রাতজাগা টিভি অ্যাডমিন', rpID,
      userName: 'admin', userDisplayName: 'অ্যাডমিন',
      userID: new TextEncoder().encode('admin'),
      attestationType: 'none',
      excludeCredentials: s.keys.map((k) => ({ id: k.id, transports: k.transports })),
      authenticatorSelection: { authenticatorAttachment: 'platform', residentKey: 'preferred', userVerification: 'required' },
    });
    return json({ options: opts, chal: makeSigned({ c: opts.challenge, t: 'reg', e: Date.now() + CHAL_TTL }, 'chal.') });
  }

  if (b.action === 'reg-verify') {
    const how = canRegister(b, s);
    if (!how) return json({ error: 'auth' }, 401);
    const ch = readToken(b.chal, 'chal.');
    if (!ch || ch.t !== 'reg') return json({ error: 'expired' }, 400);
    let v;
    try {
      v = await verifyRegistrationResponse({ response: b.response, expectedChallenge: ch.c, expectedOrigin: origin, expectedRPID: rpID, requireUserVerification: true });
    } catch { return json({ error: 'verify' }, 400); }
    if (!v.verified) return json({ error: 'verify' }, 400);
    const c = v.registrationInfo.credential;
    if (s.keys.some((k) => k.id === c.id)) return json({ error: 'exists' }, 409);
    s.keys.push({
      id: c.id, pk: Buffer.from(c.publicKey).toString('base64url'), counter: c.counter || 0,
      transports: c.transports || b.response?.response?.transports || [],
      name: String(b.name || 'ডিভাইস').slice(0, 40), created: Date.now(),
    });
    if (how === 'enroll') s.enroll = null; // one-time code is used up
    await writeState(s);
    return json({ ok: true, tok: makeAdminToken(c.id) });
  }

  if (b.action === 'auth-options') {
    if (!s.keys.length) return json({ error: 'nokeys' }, 404);
    const opts = await generateAuthenticationOptions({
      rpID, userVerification: 'required',
      allowCredentials: s.keys.map((k) => ({ id: k.id, transports: k.transports })),
    });
    return json({ options: opts, chal: makeSigned({ c: opts.challenge, t: 'auth', e: Date.now() + CHAL_TTL }, 'chal.') });
  }

  if (b.action === 'auth-verify') {
    const ch = readToken(b.chal, 'chal.');
    if (!ch || ch.t !== 'auth') return json({ error: 'expired' }, 400);
    const k = s.keys.find((x) => x.id === b.response?.id);
    if (!k) return json({ error: 'unknown_device' }, 403);
    let v;
    try {
      v = await verifyAuthenticationResponse({
        response: b.response, expectedChallenge: ch.c, expectedOrigin: origin, expectedRPID: rpID, requireUserVerification: true,
        credential: { id: k.id, publicKey: Buffer.from(k.pk, 'base64url'), counter: k.counter || 0, transports: k.transports },
      });
    } catch { return json({ error: 'verify' }, 403); }
    if (!v.verified) return json({ error: 'verify' }, 403);
    k.counter = v.authenticationInfo.newCounter;
    k.used = Date.now();
    await writeState(s);
    return json({ ok: true, tok: makeAdminToken(k.id) });
  }

  // Everything below needs a logged-in admin.
  if (!isAdminTok(b.tok, s)) return json({ error: 'auth' }, 401);
  const me = readToken(b.tok, 'adm.').k;

  if (b.action === 'list') return json({ keys: s.keys.map(pub), me, enrollExp: s.enroll && s.enroll.exp > Date.now() ? s.enroll.exp : 0 });

  if (b.action === 'enroll') {
    const code = randCode();
    s.enroll = { hash: hashEnroll(code), exp: Date.now() + ENROLL_TTL };
    await writeState(s);
    return json({ code, exp: s.enroll.exp });
  }

  if (b.action === 'enroll-cancel') {
    s.enroll = null;
    await writeState(s);
    return json({ ok: true });
  }

  if (b.action === 'rename') {
    const k = s.keys.find((x) => x.id === b.id);
    if (!k) return json({ error: 'missing' }, 404);
    k.name = String(b.name || '').trim().slice(0, 40) || k.name;
    await writeState(s);
    return json({ keys: s.keys.map(pub), me });
  }

  if (b.action === 'remove') {
    if (b.id === me && s.keys.length > 1) return json({ error: 'self' }, 400);
    s.keys = s.keys.filter((x) => x.id !== b.id);
    await writeState(s);
    return json({ keys: s.keys.map(pub), me });
  }

  return json({ error: 'unknown' }, 400);
}
