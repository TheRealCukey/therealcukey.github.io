// sales.cukey.workers.dev. /whop: Whop reports a payment, and it's saved in the D1 database "sales". /queue: the phone alert job
// (SplashMikey pm/both_alerts.py) picks up what's waiting, sends it through ntfy, then clears it with /done. ntfy turns away Cloudflare's shared
// addresses, so nothing is sent from here. Secrets, set in Cloudflare: WHOP_SECRET (the webhook's ws_ secret), NTFY_TOPIC (proves it's our job asking).
// The buyer's email is left out of the alerts on purpose.
// VIP access: every payment lands in "sales", every membership in "members". people() turns them into who has what, from when to when:
//   Monthly = in at once, then 30 full days from the day after the purchase, to 11:59 PM ET on the last one. Paying again while it runs adds 30 more.
//   Season Pass = to the night of the national championship (SEASONS). Whop ending a membership early (refund, removal) ends access right then.
// sync() writes that to "access" (email, until), adds the "manual" table (people Mike lets in himself, no end), and makes that the Access policy "VIP list",
// which decides who gets a sign-in code. The VIP page (worker.js) checks both tables on every load, so a lapsed member is out at once. CF_TOKEN (secret) may
// only edit that policy. A 15-minute cron repeats sync(), which is also what takes people off the list when their time is up.
// /hit: Cukey_ counts its visitors: one row per browser per ET day, a random id and what it tapped (1 = VIP Access, 2 = the Monthly button, 4 = the Season Pass button, added up; - = Mike's own browser, which erases it). No IP address, name or email is
// kept, only scrambled codes of the connection (net) and the connection + browser (dev), and rows go after 90 days. dev: apps like X forget the id between visits, so a
// new id from a known dev is the same person. net: whatever connection opens VIP Sales with Mike's pass is "mine", and its visits that day or a day either side don't count.
// /sales: the buyers, income and visitor counts for Bet Slip's VIP Sales tab. Only with a pass that worker.js gives to a signed-in admin.
const SEASONS = ['2027-04-05', '2028-04-03'];  // the men's national championship games: add the next one each summer
const DAYS = 30, SITE = 'https://michaelmoshier1-rgb.github.io';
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
const day = ms => new Date(ms).toLocaleDateString('en-CA', {timeZone: 'America/New_York'});           // the ET date, as 2027-01-31
const plus = (d, n) => new Date(Date.parse(d + 'T12:00:00Z') + n * 864e5).toISOString().slice(0, 10);
const night = d => { for (const z of ['-04:00', '-05:00']) { const t = Date.parse(d + 'T23:59:59' + z); if (new Date(t).toLocaleTimeString('en-GB', {timeZone: 'America/New_York'}) === '23:59:59') return t; } };  // 11:59:59 PM ET
const cents = x => { const v = x && typeof x === 'object' ? x.amount : x; return v == null || v === '' || isNaN(v) ? null : Math.round(100 * v); };
const seasonOf = d => SEASONS.find(e => d <= e) || plus(d, 365);
async function people(env) {  // [{name, email, plan, start, end, until, paid, net, n, state}], one row per unbroken stretch of a plan, newest first
  const all = async q => (await env.DB.prepare(q).all()).results;
  const M = await all('SELECT * FROM members'), R = await all('SELECT pay, SUM(cents) c FROM refunds GROUP BY pay'), back = Object.fromEntries(R.map(x => [x.pay, x.c]));
  const S = (await all('SELECT * FROM sales')).map(s => ({...s, back: Math.min(s.paid, back[s.id] || 0)}));
  for (const s of S) {  // its membership (a one-time purchase can come without the id: then the same buyer's from the same hour)
    s.m = M.find(m => m.id === s.mem) || (!s.mem && M.find(m => m.user && m.user === s.user && m.made && Math.abs(m.made - s.at) < 36e5)) || null;
    s.email = s.email || (s.m && s.m.email);
  }
  for (const m of M) if (m.ok && m.made && !S.some(s => s.m === m || (s.user && s.user === m.user))) S.push({id: m.id, at: m.made, user: m.user, name: null, email: m.email, plan: m.plan || 'Monthly', paid: 0, net: 0, back: 0, m});  // let in by Whop with nothing paid
  const out = [];
  for (const s of S.sort((a, b) => a.at - b.at)) {
    const d = day(s.at), who = x => (s.user && x.user === s.user) || (s.email && x.email === s.email);
    const gone = s.paid > 0 && s.back >= s.paid, cut = s.m && !s.m.ok && s.m.at >= s.at ? s.m.at : null;
    const run = s.plan === 'Monthly' && !gone && out.filter(x => x.plan === 'Monthly' && who(x) && x.end >= d && x.until > s.at).pop();
    const start = s.plan === 'Season Pass' ? d : run ? run.start : plus(d, 1);
    const end = s.plan === 'Season Pass' ? seasonOf(d) : plus(run ? run.end : d, DAYS);
    let until = night(end);
    if (gone) until = Math.min(until, s.m && !s.m.ok ? s.m.at : s.at);
    else if (cut && cut < until - 2 * 864e5) until = cut;      // ended early; Whop closing it around the last day anyway changes nothing
    const paid = s.paid - s.back, net = s.net == null ? null : Math.max(0, s.net - s.back);
    if (run) Object.assign(run, {end, until, n: run.n + 1, paid: run.paid + paid, net: run.net == null || net == null ? null : run.net + net});
    else out.push({user: s.user, name: s.name, email: s.email, plan: s.plan, bought: s.at, start, end: until < night(end) ? day(until) : end, until, paid, net, n: 1, early: until < night(end), refunded: s.back > 0});
  }
  return {rows: out.sort((a, b) => b.bought - a.bought), sales: S.filter(s => s.paid > 0)};
}
async function allowed(env) {  // refreshes "access", then everyone who may sign in right now
  const now = Date.now(), best = {};
  for (const p of (await people(env)).rows) if (p.email && p.until > now) best[p.email] = Math.max(best[p.email] || 0, p.until);
  const q = Object.entries(best).map(([e, u]) => env.DB.prepare('INSERT INTO access (email, until) VALUES (?, ?)').bind(e, u));
  await env.DB.batch([env.DB.prepare('DELETE FROM access'), ...q]);
  return [...new Set([...Object.keys(best), ...(await env.DB.prepare('SELECT email FROM manual').all()).results.map(r => r.email)])].sort();
}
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
  const at = Date.parse(d.updated_at || e.timestamp || '') || sent, old = id && await env.DB.prepare('SELECT * FROM members WHERE id = ?').bind(id).first();
  const title = String((d.product || d.access_pass || {}).title || ''), price = pay ? cents(d.subtotal) ?? cents(d.total) ?? cents(d.usd_total) ?? 0 : cents(d.initial_price) ?? 0;
  const plan = price >= 50000 || /season/i.test(title) ? 'Season Pass' : 'Monthly';  // $699 against $299
  // Whop puts the email only on payments: tie the two together by user
  if (email && user) for (const t of ['members', 'sales']) await env.DB.prepare(`UPDATE ${t} SET email = ? WHERE user = ? AND email IS NULL`).bind(email, user).run();
  if (!email && old) email = old.email;
  if (!email && user) email = ((await env.DB.prepare('SELECT email FROM sales WHERE user = ? AND email IS NOT NULL ORDER BY at DESC LIMIT 1').bind(user).first()) || {}).email || null;
  if (pay) {
    const paid = cents(d.usd_total) ?? cents(d.total) ?? price;
    await env.DB.prepare('INSERT OR IGNORE INTO sales (id, at, user, name, email, mem, plan, paid, net) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
      .bind(String(d.id), Date.parse(d.paid_at || d.created_at || '') || at, user || null, u.name || u.username || null, email, id || null, plan, paid, cents(d.amount_after_fees)).run();
    return email;
  }
  if (!id) return email;
  let status = m.status || (e.type === 'membership.deactivated' ? 'expired' : e.type === 'membership.activated' ? 'active' : old ? old.status : '');
  if (e.type === 'membership.deactivated' && status !== 'completed' && GOOD.includes(status)) status = 'expired';
  if (old && at < old.at) status = old.status;  // events can arrive out of order: an older one only fills in the email
  await env.DB.prepare('INSERT INTO members (id, user, email, status, ok, at, plan, made) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET user = excluded.user, email = excluded.email, status = excluded.status, ok = excluded.ok, at = excluded.at')
    .bind(id, user || (old ? old.user : ''), email, status, GOOD.includes(status) ? 1 : 0, Math.max(at, old ? old.at : 0), plan, Date.parse(d.created_at || '') || at).run();
  return email;
}
async function refund(env, d) {  // refund.created / refund.updated
  const pay = String((d.payment || {}).id || d.payment_id || ''), c = cents(d.usd_amount) ?? cents(d.amount) ?? cents(d.total);
  if (pay && d.id && c != null && !/x{6}/.test(pay + d.id) && !/fail|cancel/.test(d.status || '')) await env.DB.prepare('INSERT OR REPLACE INTO refunds (id, pay, cents) VALUES (?, ?, ?)').bind(String(d.id), pay, c).run();
  else if (/fail|cancel/.test(d.status || '')) await env.DB.prepare('DELETE FROM refunds WHERE id = ?').bind(String(d.id)).run();
}
async function report(env) {  // what the VIP Sales tab shows
  const {rows, sales} = await people(env), now = Date.now(), mon = {};
  for (const s of sales) { const k = day(s.at).slice(0, 7), m = mon[k] = mon[k] || {month: k, paid: 0, net: 0, n: 0}; m.paid += s.paid - s.back; m.net += s.net == null ? s.paid - s.back : Math.max(0, s.net - s.back); m.n++; }
  return {updated: now, visits: await visits(env).catch(() => null), months: Object.values(mon).sort((a, b) => b.month.localeCompare(a.month)),
    people: rows.map(({name, email, plan, bought, start, end, until, paid, n, early, refunded}) => ({name, email, plan, bought, start, end, paid, n, early, refunded, active: until > now}))};
}
const HOME = 'https://therealcukey.github.io', seen = new Map();  // seen: /hit calls per address this minute, in memory only
const wide = ip => { if (!ip.includes(':')) return ip; const [a, b] = ip.split('::'), x = a ? a.split(':') : []; if (b != null) while (x.length + (b ? b.split(':').length : 0) < 8) x.push('0'); return [...x, ...(b ? b.split(':') : [])].slice(0, 4).map(g => parseInt(g, 16)).join(':'); };  // IPv6: a phone's last half keeps changing
async function codes(req, env) {
  const k = await env.DB.prepare("SELECT v FROM keys WHERE k = 'sales'").first(), ip = req.headers.get('cf-connecting-ip');
  if (!k || !ip) return [null, null];
  const key = await hmac(k.v, 'sign'), code = async t => [...new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(t)))].slice(0, 12).map(x => x.toString(16).padStart(2, '0')).join('');
  return [await code('net|' + wide(ip)), await code('dev|' + wide(ip) + '|' + (req.headers.get('user-agent') || ''))];
}
let own = '';
async function mine(net, env) {  // this connection is Mike's today
  const t = day(Date.now());
  if (!net || own === net + t) return;
  await env.DB.prepare('INSERT OR IGNORE INTO mine (net, day) VALUES (?, ?)').bind(net, t).run();
  own = net + t; vis = null;
}
async function hit(req, env) {
  const ok = new Response(null, {status: 204, headers: {'Access-Control-Allow-Origin': HOME}}), ip = req.headers.get('cf-connecting-ip') || '', min = Math.floor(Date.now() / 6e4);
  if (req.method !== 'POST' || req.headers.get('origin') !== HOME || /bot|crawl|spider|preview|headless|lighthouse/i.test(req.headers.get('user-agent') || 'bot')) return ok;
  if (seen.get('min') !== min) { seen.clear(); seen.set('min', min); }
  seen.set(ip, (seen.get(ip) || 0) + 1);
  const m = seen.get(ip) > 30 ? null : (await req.text()).match(/^([0-9a-f]{32})\|([0-7]|-)$/);
  if (!m) return ok;
  const [net, dev] = await codes(req, env), q = (s, ...a) => env.DB.prepare(s).bind(...a);
  if (m[2] === '-') { await q('DELETE FROM visits WHERE vid = ?', m[1]).run(); await mine(net, env); return ok; }
  const t = day(Date.now()), old = dev && !await q('SELECT 1 x FROM visits WHERE vid = ? LIMIT 1', m[1]).first() && await q('SELECT vid FROM visits WHERE dev = ? AND day >= ? ORDER BY day DESC LIMIT 1', dev, plus(t, -29)).first();
  await q('INSERT INTO visits (day, vid, acts, net, dev) VALUES (?, ?, ?, ?, ?) ON CONFLICT (day, vid) DO UPDATE SET acts = acts | excluded.acts, net = excluded.net, dev = excluded.dev', t, old ? old.vid : m[1], +m[2], net, dev).run();
  return ok;
}
const NOT_MINE = " AND NOT EXISTS (SELECT 1 FROM mine WHERE mine.net = visits.net AND mine.day BETWEEN date(visits.day, '-1 day') AND date(visits.day, '+1 day'))";
let vis = null;
async function visits(env) {  // different browsers today, over the last 7 days and the last 30 (today included); counted at most once a minute
  const t = day(Date.now());
  if (vis && vis.t === t && Date.now() - vis.at < 6e4) return vis.v;
  const one = d => env.DB.prepare('SELECT COUNT(DISTINCT vid) site, COUNT(DISTINCT CASE WHEN acts & 1 THEN vid END) vip, COUNT(DISTINCT CASE WHEN acts & 2 THEN vid END) monthly, COUNT(DISTINCT CASE WHEN acts & 4 THEN vid END) season FROM visits WHERE day >= ?' + NOT_MINE).bind(d).first();
  const [d1, d7, d30, f] = await Promise.all([one(t), one(plus(t, -6)), one(plus(t, -29)), env.DB.prepare('SELECT MIN(day) d FROM visits WHERE 1' + NOT_MINE).first()]);
  vis = {t, at: Date.now(), v: {...Object.fromEntries(['site', 'vip', 'monthly', 'season'].map(k => [k, [d1[k], d7[k], d30[k]]])), since: f && f.d}};
  return vis.v;
}
const shape = (x, k = '') => x && typeof x === 'object' && !Array.isArray(x) ? Object.keys(x).flatMap(n => shape(x[n], k ? k + '.' + n : n)) : [k + ':' + (x === null ? 'null' : Array.isArray(x) ? 'list' : typeof x)];
export default {
  async scheduled(ev, env, ctx) { ctx.waitUntil(env.DB.prepare('DELETE FROM visits WHERE day < ?').bind(plus(day(Date.now()), -90)).run()); ctx.waitUntil(env.DB.prepare('DELETE FROM mine WHERE day < ?').bind(plus(day(Date.now()), -91)).run()); ctx.waitUntil(sync(env)); },
  async fetch(req, env) {
    if (new URL(req.url).pathname === '/hit') return hit(req, env);
    if (new URL(req.url).pathname === '/sales') {
      const head = {'Access-Control-Allow-Origin': SITE, 'Access-Control-Allow-Headers': 'authorization', 'Cache-Control': 'no-store', Vary: 'Origin'};
      if (req.method === 'OPTIONS') return new Response(null, {headers: head});
      const [exp, sig] = (req.headers.get('authorization') || '').replace(/^Bearer /, '').split('.'), k = await env.DB.prepare("SELECT v FROM keys WHERE k = 'sales'").first();
      if (!k || !(+exp > Date.now()) || !sig || !await check(k.v, sig, 'sales.' + exp)) return new Response('Sign in', {status: 401, headers: head});
      await codes(req, env).then(([net]) => mine(net, env)).catch(() => {});
      return Response.json(await report(env), {headers: head});
    }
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
    if (!/^(payment\.succeeded|membership\..+|refund\..+)$/.test(e.type || '')) return new Response('Ignored');
    await env.DB.prepare('INSERT OR REPLACE INTO shapes (type, fields, status, at) VALUES (?, ?, ?, ?)').bind(e.type, shape(e).join('\n'), String(d.status || ''), Date.now()).run();  // field names only, no values
    if (e.type.startsWith('refund.')) { await refund(env, d); await sync(env); return new Response('Saved'); }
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
