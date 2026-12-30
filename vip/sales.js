// sales.cukey.workers.dev. /whop: Whop reports a payment, and it's saved in the D1 database "sales". /queue: the phone alert job
// (SplashMikey pm/both_alerts.py) picks up what's waiting, sends it through ntfy, then clears it with /done. ntfy turns away Cloudflare's shared
// addresses, so nothing is sent from here. Secrets, set in Cloudflare: WHOP_SECRET (the webhook's ws_ secret), NTFY_TOPIC (proves it's our job asking).
// The buyer's email is left out on purpose.
const enc = new TextEncoder();
const hmac = (secret, use) => crypto.subtle.importKey('raw', enc.encode(secret), {name: 'HMAC', hash: 'SHA-256'}, false, [use]);
const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
async function check(secret, sig, text) { try { return await crypto.subtle.verify('HMAC', await hmac(secret, 'verify'), b64(sig), enc.encode(text)); } catch (e) { return false; } }
async function signed(req, body, secret) {
  const id = req.headers.get('webhook-id'), ts = req.headers.get('webhook-timestamp');
  if (!id || !ts || !(Math.abs(Date.now() / 1000 - ts) < 300)) return false;
  for (const s of (req.headers.get('webhook-signature') || '').split(' ')) if (s.startsWith('v1,') && await check(secret, s.slice(3), id + '.' + ts + '.' + body)) return true;
  return false;
}
export default {
  async fetch(req, env) {
    const path = new URL(req.url).pathname, secret = (env.WHOP_SECRET || '').trim(), topic = (env.NTFY_TOPIC || '').trim();
    if (!['/whop', '/queue', '/done'].includes(path)) return new Response('Not found', {status: 404});
    if (!secret || !topic) return new Response('Missing: ' + [!secret && 'WHOP_SECRET', !topic && 'NTFY_TOPIC'].filter(Boolean).join(', '), {status: 503});
    if (path === '/whop' && req.method !== 'POST') return new Response('Ready');
    if (req.method !== 'POST') return new Response('Not found', {status: 404});
    const body = await req.text();
    if (path !== '/whop') {  // our alert job: signs "path.timestamp.body" with the topic
      const ts = req.headers.get('x-time') || '';
      if (!(Math.abs(Date.now() / 1000 - ts) < 300) || !await check(topic, req.headers.get('x-sign') || '', path + '.' + ts + '.' + body)) return new Response('No', {status: 403});
      if (path === '/queue') return Response.json((await env.DB.prepare('SELECT id, title, message FROM queue ORDER BY at LIMIT 20').all()).results);
      await env.DB.prepare('DELETE FROM queue WHERE id = ?').bind(JSON.parse(body).id).run();
      return new Response('Done');
    }
    if (!await signed(req, body, secret)) return new Response('Bad signature', {status: 401});
    const e = JSON.parse(body), d = e.data || {};
    if (e.type !== 'payment.succeeded') return new Response('Ignored');
    const amt = [d.usd_total, d.total, d.final_amount, d.subtotal].map(x => x && typeof x === 'object' ? x.amount : x).find(x => x != null && x !== '' && !isNaN(x));
    const what = (d.product || d.access_pass || {}).title || 'CukeyVIP', renew = /cycle|renew/.test(d.billing_reason || '');
    await env.DB.prepare('INSERT OR IGNORE INTO queue (id, title, message, at) VALUES (?, ?, ?, ?)').bind(req.headers.get('webhook-id'),
      renew ? 'VIP Renewal 💰' : 'New VIP Purchase 💰',
      what + (amt == null ? '' : ' | $' + Number(amt).toLocaleString('en-US', {minimumFractionDigits: 2, maximumFractionDigits: 2})) + (renew ? '' : '\nGet their email in Whop and add it to the VIP list'), Date.now()).run();
    return new Response('Saved, alert on its way');
  }
};
