// What a player sends with 反馈 in the program goes on from here to where it is kept. Nothing is kept or written down here.
// INBOX (where it goes) and INBOX_KEY (what it is let in with) are secrets of the Pages project.
const MOST = 32 * 1024 * 1024;
const answer = (status, body = {}) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });
const hex = b => [...new Uint8Array(b)].map(n => n.toString(16).padStart(2, '0')).join('');

export async function onRequestPost({ request, env }) {
  if (!env.INBOX || !env.INBOX_KEY) return answer(503);
  const size = Number(request.headers.get('content-length')), ticket = request.headers.get('x-ticket') || '';
  if (!/^[0-9a-f]{32}$/.test(ticket) || request.headers.get('content-type') !== 'application/zip' || !request.body) return answer(400);
  if (!(size > 0)) return answer(411);
  if (size > MOST) return answer(413);
  // Only a hash goes on, so that one sender can be counted without anybody knowing who it is.
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(env.INBOX_KEY), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  // Of an IPv6 address the half that its owner cannot change at will.
  const from = request.headers.get('cf-connecting-ip') || '', net = from.includes(':') ? from.split(':').slice(0, 4).join(':') : from;
  const who = hex(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(`${new Date().toISOString().slice(0, 10)} ${net}`))).slice(0, 32);
  try {
    // With its length, and nothing of it is held here.
    const { readable, writable } = new FixedLengthStream(size);
    const sent = request.body.pipeTo(writable);
    sent.catch(() => {});
    const r = await fetch(env.INBOX, { method: 'POST', body: readable, redirect: 'manual', headers: { 'content-type': 'application/zip', 'x-key': env.INBOX_KEY, 'x-who': who, 'x-ticket': ticket } });
    if (r.status !== 200) return answer([400, 413, 429, 507].includes(r.status) ? r.status : 502);
    const { code } = await r.json();
    return /^[0-9A-Z]{4}$/.test(code) ? answer(200, { code }) : answer(502);
  } catch { return answer(502); }
}
export const onRequest = () => answer(405);
