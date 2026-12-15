import { readFile } from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import { readToken } from './_lib.js';

const ID = /^(\d{4}_\d{6}|meow[1-3]|ss[0-2]|p[1-3]-00[0-2])$/;

export async function GET(request) {
  const url = new URL(request.url);
  const id = url.searchParams.get('id') || '';
  const tok = readToken(url.searchParams.get('t'));
  if (!ID.test(id) || !tok || !tok.i.includes(id)) return new Response('Locked', { status: 403 });

  const isImg = /^(ss|p)/.test(id);
  const file = path.join(process.cwd(), 'media', id + '.bin');
  let buf;
  try {
    const raw = await readFile(file);
    const d = crypto.createDecipheriv('aes-256-gcm', Buffer.from(process.env.MEDIA_KEY || '', 'hex'), raw.subarray(0, 12));
    d.setAuthTag(raw.subarray(raw.length - 16));
    buf = Buffer.concat([d.update(raw.subarray(12, raw.length - 16)), d.final()]);
  } catch { return new Response('Not found', { status: 404 }); }

  const type = isImg ? 'image/jpeg' : 'audio/mpeg';
  const base = { 'Content-Type': type, 'Cache-Control': 'private, no-store', 'Accept-Ranges': 'bytes', 'X-Content-Type-Options': 'nosniff' };
  const range = request.headers.get('range');
  const m = range && /bytes=(\d*)-(\d*)/.exec(range);
  if (m) {
    const start = m[1] ? +m[1] : 0;
    const end = m[2] ? Math.min(+m[2], buf.length - 1) : buf.length - 1;
    return new Response(buf.subarray(start, end + 1), {
      status: 206, headers: { ...base, 'Content-Range': `bytes ${start}-${end}/${buf.length}`, 'Content-Length': String(end - start + 1) },
    });
  }
  return new Response(buf, { headers: { ...base, 'Content-Length': String(buf.length) } });
}
