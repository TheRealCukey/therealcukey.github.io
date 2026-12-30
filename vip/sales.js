// sales.cukey.workers.dev. /whop: Whop reports a payment, and it's saved in the D1 database "sales". /queue: the phone alert job
// (SplashMikey pm/both_alerts.py) picks up what's waiting, sends it through ntfy, then clears it with /done. ntfy turns away Cloudflare's shared
// addresses, so nothing is sent from here. Secrets, set in Cloudflare: WHOP_SECRET (the webhook's ws_ secret), NTFY_TOPIC (proves it's our job asking).
// The buyer's email is left out on purpose.
// VIP access: every membership and payment also lands in "members" (email, status). allowed() = the "manual" table (people Mike adds himself) + members whose
// membership is good, and sync() makes that the Access policy "VIP list", which decides who gets a sign-in code. The VIP page (worker.js) checks the same
// two tables on every load, so a lapsed member is out at once. CF_TOKEN (secret) may only edit that policy. A 15-minute cron repeats sync() in case one failed.
const POLICY = 'https://api.cloudflare.com/client/v4/accounts/871e8d8d93c85b9bd5e923bd975968a6/access/policies/19854e7b-4fb5-4d15-a3a3-d7db48da8ae1';
const GOOD = ['active', 'trialing', 'completed', 'canceling'];  // completed = a one-time purchase (season pass) that's paid: it keeps access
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
const clean = x => typeof x === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(x.trim()) ? x.trim().toLowerCase() : null;
const allowed = async env => [...new Set((await env.DB.prepare("SELECT email FROM manual UNION SELECT email FROM members WHERE ok = 1 AND email IS NOT NULL").all()).results.map(r => r.email))].sort();
async function sync(env) {  // true once the Access policy matches the tables; the last outcome is kept in "log"
  let why = 'error';
  try { why = await update(env); } catch (e) { why = 'error ' + e.message; }
  await env.DB.prepare("INSERT OR REPLACE INTO log (k, v, at) VALUES ('sync', ?, ?)").bind(why, Date.now()).run();
  return why === 'ok';
}
async function update(env) {
  const token = (env.CF_TOKEN || '').trim();
  if (!token) return 'no CF_TOKEN';
  const head = {Authorization: 'Bearer ' + token, 'Content-Type': 'application/json'};
  for (let i = 0; i < 3; i++) {
    const want = await allowed(env);
    if (!want.length) return 'empty list';
    const r = await fetch(POLICY, {headers: head});
    if (!r.ok) return 'read ' + r.status;
    const p = (await r.json()).result, has = (p.include || []).map(x => x.email && x.email.email).filter(Boolean).sort();
    if (has.length === (p.include || []).length && has.join() === want.join()) return 'ok';
    const u = await fetch(POLICY, {method: 'PUT', headers: head, body: JSON.stringify({name: p.name, decision: p.decision, exclude: p.exclude || [], require: p.require || [],
      session_duration: p.session_duration, include: want.map(email => ({email: {email}}))})});
    if (!u.ok) return 'write ' + u.status;  // else go round again: someone else may have joined or left meanwhile
  }
  return 'kept changing';
}
async function member(env, e, sent) {  // record one Whop event; returns the buyer's email if we have it
  const d = e.data || {}, pay = e.type.startsWith('payment.'), m = pay ? (d.membership || {}) : d, u = d.user || {}, mb = d.member || {};
  const id = String((typeof m === 'string' ? m : m.id) || d.membership_id || ''), user = String(u.id || d.user_id || mb.id || '');
  if (/x{6}/.test(id + user + d.id)) return null;  // Whop's test events use mem_xxxxxxxx: never let those in
  let email = clean(d.customer_email) || clean(u.email) || clean(mb.email) || clean(d.email) || clean(d.user_email);
  const at = Date.parse(d.updated_at || e.timestamp || '') || sent, old = await env.DB.prepare('SELECT * FROM members WHERE id = ?').bind(id).first();
  // Whop puts the email only on payments, and a one-time purchase (season pass) may come with no membership id: tie them together by user
  if (email && user) await env.DB.prepare('UPDATE members SET email = ? WHERE user = ? AND email IS NULL').bind(email, user).run();
  if (!id) {
    if (!pay || !email) return email;
    const has = user && await env.DB.prepare("SELECT 1 y FROM members WHERE user = ? AND ok = 1 AND id NOT LIKE 'paid:%' AND ABS(at - ?) < 36e5").bind(user, at).first();
    if (!has) await env.DB.prepare("INSERT OR IGNORE INTO members (id, user, email, status, ok, at) VALUES (?, ?, ?, 'completed', 1, ?)").bind('paid:' + d.id, user, email, at).run();
    return email;
  }
  if (!email && old) email = old.email;
  if (!email && user) email = ((await env.DB.prepare('SELECT email FROM members WHERE user = ? AND email IS NOT NULL ORDER BY at DESC LIMIT 1').bind(user).first()) || {}).email || null;
  let status = pay ? (GOOD.includes(m.status) ? m.status : old ? old.status : 'active') : (m.status || (e.type === 'membership.deactivated' ? 'expired' : e.type === 'membership.activated' ? 'active' : old ? old.status : ''));
  if (!pay && e.type === 'membership.deactivated' && status !== 'completed' && GOOD.includes(status)) status = 'expired';
  if (old && at < old.at) status = old.status;  // events can arrive out of order: an older one only fills in the email
  await env.DB.prepare('INSERT INTO members (id, user, email, status, ok, at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET user = excluded.user, email = excluded.email, status = excluded.status, ok = excluded.ok, at = excluded.at')
    .bind(id, user || (old ? old.user : ''), email, status, GOOD.includes(status) ? 1 : 0, Math.max(at, old ? old.at : 0)).run();
  // the membership has shown up: from here on it decides, not the payment's stand-in row
  if (!pay && user && email) await env.DB.prepare("DELETE FROM members WHERE user = ? AND id LIKE 'paid:%' AND ABS(at - ?) < 36e5").bind(user, at).run();
  return email;
}
const shape = (x, k = '') => x && typeof x === 'object' && !Array.isArray(x) ? Object.keys(x).flatMap(n => shape(x[n], k ? k + '.' + n : n)) : [k + ':' + (x === null ? 'null' : Array.isArray(x) ? 'list' : typeof x)];
export default {
  async scheduled(ev, env, ctx) { ctx.waitUntil(sync(env)); },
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
    if (!/^(payment\.succeeded|membership\..+)$/.test(e.type || '')) return new Response('Ignored');
    await env.DB.prepare('INSERT OR REPLACE INTO shapes (type, fields, status, at) VALUES (?, ?, ?, ?)').bind(e.type, shape(e).join('\n'), String(d.status || ''), Date.now()).run();  // field names only, no values
    const email = await member(env, e, 1000 * req.headers.get('webhook-timestamp')), live = await sync(env);
    if (e.type !== 'payment.succeeded') return live || !env.CF_TOKEN ? new Response('Saved') : new Response('VIP list not updated yet', {status: 502});  // Whop retries, and so does the cron
    const amt = [d.usd_total, d.total, d.final_amount, d.subtotal].map(x => x && typeof x === 'object' ? x.amount : x).find(x => x != null && x !== '' && !isNaN(x));
    const what = (d.product || d.access_pass || {}).title || 'CukeyVIP', renew = /cycle|renew/.test(d.billing_reason || '');
    await env.DB.prepare('INSERT OR IGNORE INTO queue (id, title, message, at) VALUES (?, ?, ?, ?)').bind(req.headers.get('webhook-id'),
      renew ? 'VIP Renewal 💰' : 'New VIP Purchase 💰',
      what + (amt == null ? '' : ' | $' + Number(amt).toLocaleString('en-US', {minimumFractionDigits: 2, maximumFractionDigits: 2})) + (renew ? '' : !email ? '\nNo email came through: add them to VIP by hand' : live ? '\nThey now have VIP access' : '\nVIP access still updating'), Date.now()).run();
    return new Response('Saved, alert on its way');
  }
};
