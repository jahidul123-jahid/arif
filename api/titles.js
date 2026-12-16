import { json, readState } from './_lib.js';

export async function GET() {
  const s = await readState();
  return json({ titles: s.titles, who: s.who });
}
