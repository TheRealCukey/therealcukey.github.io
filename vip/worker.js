// vip.cukey.workers.dev: Cukey_'s VIP page (Cloudflare Worker "vip").
// Cloudflare Access sits in front: only emails on the VIP list get in, with a one-time code. This checks the sign-in again and fails closed.
const TEAM = 'https://cukey.cloudflareaccess.com';
const PAGE = 'https://raw.githubusercontent.com/TheRealCukey/therealcukey.github.io/main/docs/index.html';
const FEED = 'https://raw.githubusercontent.com/michaelmoshier1-rgb/bet-slip/main/docs/early.json';
const KEEP = ['key', 'sport', 'mkt', 'start', 'side', 'line', 'price', 'units', 'result', 'profit', 'clv', 'live_clv', 'prev_clv', 'close', 'close_final', 'our_line', 'post',
  'away', 'home', 'away_name', 'home_name', 'away_logo', 'home_logo', 'replay'];
const b64 = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));

async function signedIn(req, env) {  // the signed-in email, or false
  if (!env.AUD) return false;
  try {
    const [h, p, s] = (req.headers.get('Cf-Access-Jwt-Assertion') || '').split('.');
    if (!s) return false;
    const head = JSON.parse(new TextDecoder().decode(b64(h))), body = JSON.parse(new TextDecoder().decode(b64(p)));
    if (head.alg !== 'RS256' || body.iss !== TEAM || ![].concat(body.aud).includes(env.AUD) || !(body.exp > Date.now() / 1000)) return false;
    const jwk = (await (await fetch(TEAM + '/cdn-cgi/access/certs')).json()).keys.find(k => k.kid === head.kid);
    if (!jwk) return false;
    const key = await crypto.subtle.importKey('jwk', jwk, {name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256'}, false, ['verify']);
    return await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64(s), new TextEncoder().encode(h + '.' + p)) && String(body.email || '').trim().toLowerCase();
  } catch (e) { return false; }
}

export default {
  async fetch(req, env) {
    const none = {'Cache-Control': 'private, no-store', 'X-Robots-Tag': 'noindex'};
    const email = await signedIn(req, env);
    if (!email) return new Response('Not signed in', {status: 403, headers: none});
    // still a member? (sales.js keeps these tables: "manual" = people Mike added, "access" = Whop buyers and when their time is up)
    const ok = await env.DB.prepare('SELECT 1 ok FROM manual WHERE email = ?1 UNION SELECT 1 FROM access WHERE email = ?1 AND until > ?2 LIMIT 1').bind(email, Date.now()).first();
    if (!ok) return new Response('Your VIP membership has ended. Renew it from the Purchase VIP box on therealcukey.github.io.', {status: 403, headers: none});
    const path = new URL(req.url).pathname;
    if (path === '/admin') {  // Mike signs in to Bet Slip's VIP Sales tab: a 30-day pass to sales.js's /sales, handed over after the # so no server sees it
      const k = await env.DB.prepare("SELECT v FROM keys WHERE k = 'sales' AND EXISTS (SELECT 1 FROM admins WHERE email = ?)").bind(email).first();
      if (!k) return new Response('Not found', {status: 404, headers: none});
      const exp = Date.now() + 30 * 864e5, e = new TextEncoder(), key = await crypto.subtle.importKey('raw', e.encode(k.v), {name: 'HMAC', hash: 'SHA-256'}, false, ['sign']);
      const sig = btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.sign('HMAC', key, e.encode('sales.' + exp)))));
      return new Response(null, {status: 302, headers: {...none, 'Referrer-Policy': 'no-referrer', Location: 'https://michaelmoshier1-rgb.github.io/bet-slip/#sales=' + encodeURIComponent(exp + '.' + sig)}});
    }
    if (path === '/data.json') {
      const r = await fetch(FEED + '?t=' + Math.floor(Date.now() / 30000));
      if (!r.ok) return new Response('Feed unavailable', {status: 502, headers: none});
      const X = await r.json(), from = new Date(Date.now() - 2 * 864e5).toISOString().slice(0, 10);
      const bets = ((X.both || {}).bets || []).filter(b => b.start.slice(0, 10) >= from).map(b => Object.fromEntries(KEEP.filter(k => k in b).map(k => [k, b[k]])));
      return Response.json({updated: X.updated, bets}, {headers: none});
    }
    if (path !== '/') return new Response('Not found', {status: 404, headers: none});
    const r = await fetch(PAGE + '?t=' + Math.floor(Date.now() / 60000));
    if (!r.ok) return new Response('Page unavailable, try again in a minute', {status: 502, headers: none});
    const html = (await r.text()).replace('<head>', '<head>\n<script>window.VIP = true</script>')
      .replace(/(src="|href="|url\()(?=[\w-]+\.(?:png|svg|jpg))/g, '$1https://therealcukey.github.io/');
    return new Response(html, {headers: {...none, 'Content-Type': 'text/html; charset=utf-8', 'X-Frame-Options': 'DENY'}});
  }
};
