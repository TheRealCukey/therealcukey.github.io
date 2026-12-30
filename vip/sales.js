// sales.cukey.workers.dev/whop: phone alert (ntfy) when Whop reports a payment. Cloudflare Worker "sales".
// Secrets, set in Cloudflare: WHOP_SECRET (the webhook's ws_ secret), NTFY_TOPIC. The buyer's email is left out of the alert on purpose.
const enc = new TextEncoder();
async function signed(req, body, secret) {
  const id = req.headers.get('webhook-id'), ts = req.headers.get('webhook-timestamp'), sig = req.headers.get('webhook-signature') || '';
  if (!id || !ts || !(Math.abs(Date.now() / 1000 - ts) < 300)) return false;
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), {name: 'HMAC', hash: 'SHA-256'}, false, ['verify']);
  for (const s of sig.split(' ')) {
    if (!s.startsWith('v1,')) continue;
    try { if (await crypto.subtle.verify('HMAC', key, Uint8Array.from(atob(s.slice(3)), c => c.charCodeAt(0)), enc.encode(id + '.' + ts + '.' + body))) return true; } catch (e) {}
  }
  return false;
}
export default {
  async fetch(req, env) {
    if (new URL(req.url).pathname !== '/whop') return new Response('Not found', {status: 404});
    const secret = (env.WHOP_SECRET || '').trim(), topic = (env.NTFY_TOPIC || '').trim();
    if (req.method !== 'POST') return new Response(secret && topic ? 'Ready' : 'Missing: ' + [!secret && 'WHOP_SECRET', !topic && 'NTFY_TOPIC'].filter(Boolean).join(', '));
    if (!secret || !topic) return new Response('Not set up yet', {status: 503});
    const body = await req.text();
    if (!await signed(req, body, secret)) return new Response('Bad signature', {status: 401});
    const e = JSON.parse(body), d = e.data || {};
    if (e.type !== 'payment.succeeded') return new Response('Ignored');
    const amt = [d.usd_total, d.total, d.final_amount, d.subtotal].map(x => x && typeof x === 'object' ? x.amount : x).find(x => x != null && x !== '' && !isNaN(x));
    const what = (d.product || d.access_pass || {}).title || 'CukeyVIP', renew = /cycle|renew/.test(d.billing_reason || '');
    const r = await fetch('https://ntfy.sh/', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({topic,
      title: renew ? 'VIP Renewal 💰' : 'New VIP Purchase 💰',
      message: what + (amt == null ? '' : ' | $' + Number(amt).toLocaleString('en-US', {minimumFractionDigits: 2, maximumFractionDigits: 2})) + (renew ? '' : '\nGet their email in Whop and add it to the VIP list'),
      click: 'https://whop.com/dashboard', priority: 5})});
    return r.ok ? new Response('Sent') : new Response('Alert failed', {status: 502});  // Whop retries
  }
};
