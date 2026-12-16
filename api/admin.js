import { json, hashCode, readState, writeState, isAdminTok } from './_lib.js';

export async function POST(request) {
  let b = {};
  try { b = await request.json(); } catch {}
  const s = await readState();
  if (!isAdminTok(b.tok, s)) return json({ error: 'auth' }, 401);
  const list = () => Object.entries(s.codes).map(([id, c]) => ({ id, ...c })).sort((a, b) => (b.created || 0) - (a.created || 0));

  if (b.action === 'list') return json({ codes: list(), titles: s.titles });

  if (b.action === 'save') {
    const code = String(b.code || '').trim();
    if (code.length < 3) return json({ error: 'short' }, 400);
    const items = Array.isArray(b.items) ? b.items.map(String) : [];
    if (!items.length) return json({ error: 'noitems' }, 400);
    const id = hashCode(code);
    if (s.codes[id] && b.oldId !== id) return json({ error: 'exists' }, 409);
    const old = b.oldId && s.codes[b.oldId];
    if (b.oldId && b.oldId !== id) delete s.codes[b.oldId];
    s.codes[id] = {
      code, label: String(b.label || '').slice(0, 80), exp: Number(b.exp) || 0, items,
      created: (old && old.created) || Date.now(),
    };
    await writeState(s);
    return json({ ok: true, codes: list() });
  }

  if (b.action === 'delete') {
    delete s.codes[String(b.id)];
    await writeState(s);
    return json({ ok: true, codes: list() });
  }

  if (b.action === 'title') {
    const id = String(b.id || ''), t = String(b.title || '').trim().slice(0, 120);
    if (t) s.titles[id] = t; else delete s.titles[id];
    await writeState(s);
    return json({ ok: true, titles: s.titles });
  }

  if (b.action === 'who') {
    const id = String(b.id || ''), w = b.who === 'a' || b.who === 'o' ? b.who : '';
    if (w) s.who[id] = w; else delete s.who[id];
    await writeState(s);
    return json({ ok: true, who: s.who });
  }

  return json({ error: 'unknown' }, 400);
}
