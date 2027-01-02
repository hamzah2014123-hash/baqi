'use strict';
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto'), { promisify } = require('util');
const scrypt = promisify(crypto.scrypt);
const PORT = process.env.PORT || 3000;
const DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const FILE = path.join(DIR, 'codes.json');
const R_URL = (process.env.UPSTASH_REDIS_REST_URL || '').trim().replace(/^["']|["']$/g, ''), R_TOKEN = (process.env.UPSTASH_REDIS_REST_TOKEN || '').trim().replace(/^["']|["']$/g, '');
const REMOTE = !!(R_URL && R_TOKEN), KEY = 'baqi:db';
const FREE_DYNAMIC = 2, MAX_CODES = 30, SESSION_MS = 30 * 864e5;
const PAGE = fs.readFileSync(path.join(__dirname, 'index.html'));
const FONTS = Object.fromEntries(['cairo-arabic', 'cairo-latin'].map(n => ['/fonts/' + n + '.woff2', fs.readFileSync(path.join(__dirname, 'fonts', n + '.woff2'))]));

const env = n => (process.env[n] || '').trim().replace(/^["']|["']$/g, '');
const GOOGLE = env('GOOGLE_CLIENT_ID'), MAIL_KEY = env('BREVO_API_KEY'), MAIL_FROM = env('MAIL_FROM'), MAIL = !!(MAIL_KEY && MAIL_FROM);

/* ---------- storage: Upstash when its two settings exist, otherwise a local file ---------- */
let db = { codes: {}, users: {}, sessions: {}, otps: {} }, dirty = false, timer = null, writing = Promise.resolve();
async function redis(cmd) {
  const r = await fetch(R_URL, { method: 'POST', headers: { Authorization: 'Bearer ' + R_TOKEN, 'Content-Type': 'application/json' }, body: JSON.stringify(cmd), signal: AbortSignal.timeout(10000) });
  const j = await r.json(); if (!r.ok || j.error) throw new Error('Storage: ' + (j.error || r.status)); return j.result;
}
async function load() {
  let raw = null;
  if (REMOTE) raw = await redis(['GET', KEY]);
  else { fs.mkdirSync(DIR, { recursive: true }); try { raw = fs.readFileSync(FILE, 'utf8'); } catch (e) { if (e.code !== 'ENOENT') throw e; } }
  if (!raw) return;
  const d = JSON.parse(raw);
  if (d.codes) db = { codes: d.codes, users: d.users || {}, sessions: d.sessions || {}, otps: d.otps || {} };
  else { for (const k of Object.values(d)) k.owner = 'a:' + k.owner; db.codes = d; }
}
function flush() {
  dirty = true; clearTimeout(timer); timer = null;
  return writing = writing.catch(() => {}).then(async () => {
    if (!dirty) return; dirty = false; const s = JSON.stringify(db);
    try { if (REMOTE) await redis(['SET', KEY, s]); else { fs.writeFileSync(FILE + '.tmp', s); fs.renameSync(FILE + '.tmp', FILE); } }
    catch (e) { dirty = true; later(); throw e; }
  });
}
function later() { dirty = true; if (!timer) timer = setTimeout(() => { timer = null; flush().catch(e => console.error(e.message)); }, REMOTE ? 15000 : 1500); }
for (const s of ['SIGTERM', 'SIGINT']) process.on(s, async () => { try { if (dirty) await flush(); else await writing; } catch (e) { console.error(e.message); } process.exit(0); });

/* ---------- destinations: built here, so a code can only lead to a normal web address ---------- */
function target(type, raw, host) {
  const v = String(raw || '').trim();
  if (!v || v.length > 500) return null;
  if (type === 'wa') { const d = v.replace(/[٠-٩]/g, c => '٠١٢٣٤٥٦٧٨٩'.indexOf(c)).replace(/\D/g, '').replace(/^00/, ''); return d.length >= 10 && d.length <= 15 && d[0] !== '0' ? 'https://wa.me/' + d : null; }
  if (type === 'ig') { const h = v.replace(/^@/, '').replace(/^.*instagram\.com\//i, '').replace(/[/?].*$/, ''); return /^[A-Za-z0-9._]{1,30}$/.test(h) ? 'https://instagram.com/' + h : null; }
  if (type === 'map') return 'https://www.google.com/maps/search/?api=1&query=' + encodeURIComponent(v);
  if (type === 'web') {
    try {
      const u = new URL(/^https?:\/\//i.test(v) ? v : 'https://' + v);
      if (!/^https?:$/.test(u.protocol) || !u.hostname.includes('.') || u.username || u.password || /\s/.test(v)) return null;
      return u.host === host ? null : u.href;
    } catch { return null; }
  }
  return null;
}

/* ---------- accounts ---------- */
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const mail = e => { const v = String(e || '').trim().toLowerCase(); return v.length <= 120 && /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(v) ? v : null; };
const goodPass = p => typeof p === 'string' && p.length >= 8 && p.length <= 200;
const hash = async (p, salt) => (await scrypt(p, salt, 32)).toString('hex');
async function setPass(u, p) { u.salt = crypto.randomBytes(16).toString('hex'); u.hash = await hash(p, u.salt); }
async function checkPass(u, p) { const has = !!(u && u.hash), h = await hash(String(p || '').slice(0, 200), has ? u.salt : 'no-user'); return has && crypto.timingSafeEqual(Buffer.from(h), Buffer.from(u.hash)); }
const AB = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
const pick = (n, a) => Array.from({ length: n }, () => a[crypto.randomInt(a.length)]).join('');
const newRecovery = u => { const c = pick(12, AB); u.rec = sha(c); return c.match(/.{4}/g).join('-'); };
function startSession(uid) {
  const now = Date.now(); for (const [k, s] of Object.entries(db.sessions)) if (s.exp < now) delete db.sessions[k];
  const mine = Object.entries(db.sessions).filter(([, s]) => s.u === uid).sort((a, b) => a[1].exp - b[1].exp); while (mine.length >= 10) delete db.sessions[mine.shift()[0]];
  const t = crypto.randomBytes(32).toString('hex'); db.sessions[sha(t)] = { u: uid, exp: now + SESSION_MS }; return t;
}
const endSessions = uid => { for (const [k, s] of Object.entries(db.sessions)) if (s.u === uid) delete db.sessions[k]; };
const findUser = email => Object.keys(db.users).find(i => db.users[i].email === email);
const addUser = u => { const id = crypto.randomBytes(8).toString('hex'); db.users[id] = { at: Date.now(), ...u }; return id; };

/* ---------- email codes: 6 digits, 10 minutes, one use, 5 tries. Only a keyed hash is stored, and the code leaves the server by email only ---------- */
const OTP_MS = 6e5, OTP_TRIES = 5;
const codeHash = (ticket, code) => crypto.createHmac('sha256', MAIL_KEY).update(ticket + ':' + code).digest('hex');
// Each request gets its own ticket, so nobody else's request can change what this code confirms.
function newOtp(kind, email, data) {
  const now = Date.now(); for (const [k, o] of Object.entries(db.otps)) if (o.exp < now) delete db.otps[k];
  const ticket = crypto.randomBytes(16).toString('hex'), code = pick(6, '0123456789');
  db.otps[ticket] = { kind, email, ...data, h: codeHash(ticket, code), exp: now + OTP_MS, tries: 0 }; return { ticket, code };
}
function useOtp(kind, ticket, code) {
  const t = String(ticket || ''), o = Object.hasOwn(db.otps, t) ? db.otps[t] : null; if (!o || o.kind !== kind) return null;
  if (o.exp < Date.now()) { delete db.otps[t]; return null; }
  const c = String(code || '').replace(/[٠-٩]/g, d => '٠١٢٣٤٥٦٧٨٩'.indexOf(d)).replace(/\D/g, '');
  const good = crypto.timingSafeEqual(Buffer.from(codeHash(t, c)), Buffer.from(o.h));
  if (good || ++o.tries >= OTP_TRIES) delete db.otps[t]; later(); return good ? o : null;
}
async function sendCode(email, code, why) {
  const html = `<!doctype html><html lang="ar" dir="rtl"><body style="margin:0;background:#f6f6f6;padding:24px 12px;font-family:Tahoma,Arial,sans-serif;color:#3a3a3a"><div style="max-width:420px;margin:0 auto;background:#fff;border-radius:14px;overflow:hidden"><div style="background:#4d4d4d;color:#8dc53c;font-size:24px;font-weight:bold;padding:16px 24px">باقي</div><div style="padding:22px 24px;font-size:16px;line-height:1.8"><p style="margin:0">${why}</p><p dir="ltr" style="text-align:center;font-size:34px;font-weight:bold;letter-spacing:8px;margin:18px 0;color:#222">${code}</p><p style="margin:0">الرمز بيشتغل 10 دقايق ومرة وحدة. لا تعطيه لحدا.</p><p style="margin:12px 0 0;color:#666;font-size:14px">إذا مش إنت اللي طلبته، تجاهل هالرسالة.</p></div></div></body></html>`;
  const r = await fetch('https://api.brevo.com/v3/smtp/email', { method: 'POST', headers: { 'api-key': MAIL_KEY, 'Content-Type': 'application/json' }, signal: AbortSignal.timeout(15000),
    body: JSON.stringify({ sender: { name: 'باقي', email: MAIL_FROM }, to: [{ email }], subject: 'رمز التأكيد من باقي', htmlContent: html, textContent: `${why}\n${code}\nالرمز بيشتغل 10 دقايق ومرة وحدة. لا تعطيه لحدا.` }) });
  if (!r.ok) throw new Error('Mail: ' + r.status + ' ' + (await r.text()).slice(0, 300));
}

/* ---------- Google: the signed token is checked here against Google's public keys ---------- */
let gKeys = {}, gAt = 0;
async function googleUser(token, nonce) {
  const parts = String(token || '').split('.'); if (parts.length !== 3) return null;
  const read = x => JSON.parse(Buffer.from(x, 'base64url').toString('utf8')); let head, c;
  try { head = read(parts[0]); c = read(parts[1]); } catch { return null; }
  if (!head || !c || head.alg !== 'RS256' || typeof head.kid !== 'string') return null;
  const age = Date.now() - gAt;
  if (age > 36e5 || (!Object.hasOwn(gKeys, head.kid) && age > 6e4)) {
    const r = await fetch('https://www.googleapis.com/oauth2/v3/certs', { signal: AbortSignal.timeout(10000) }); if (!r.ok) throw new Error('Google keys: ' + r.status);
    gKeys = Object.fromEntries((await r.json()).keys.map(k => [k.kid, crypto.createPublicKey({ key: k, format: 'jwk' })])); gAt = Date.now();
  }
  if (!Object.hasOwn(gKeys, head.kid) || !crypto.verify('RSA-SHA256', Buffer.from(parts[0] + '.' + parts[1]), gKeys[head.kid], Buffer.from(parts[2], 'base64url'))) return null;
  const now = Date.now() / 1000, email = mail(c.email);
  if (!['https://accounts.google.com', 'accounts.google.com'].includes(c.iss) || c.aud !== GOOGLE || !(c.exp > now - 30) || !(c.iat < now + 300) || !c.sub || !email || c.email_verified !== true || c.nonce !== nonce) return null;
  return { sub: String(c.sub), email, owns: email.endsWith('@gmail.com') || !!c.hd };
}

// Codes made before signing in move into the account; the untouched sample code does not.
function adopt(anon, uid) { if (anon) for (const [id, k] of Object.entries(db.codes)) if (k.owner === 'a:' + anon) { if (!k.edits && !k.scans && k.val === 'www.example.com') delete db.codes[id]; else k.owner = 'u:' + uid; } }

const hits = new Map();
setInterval(() => { const n = Date.now(); for (const [k, h] of hits) if (h.end < n) hits.delete(k); }, 60e3).unref();
function over(key, max, ms) { const n = Date.now(); let h = hits.get(key); if (!h || h.end < n) hits.set(key, h = { n: 0, end: n + ms }); return ++h.n > max; }

function newId() { for (;;) { const s = pick(5, 'abcdefghjkmnpqrstuvwxyz23456789'); if (!db.codes[s]) return s; } }
const pub = (id, k) => ({ id, name: k.name, dyn: k.dyn, type: k.type, val: k.val, edits: k.edits, scans: k.scans });
const HEAD = { 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY' };
const missing = `<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>الكود غير موجود</title><style>:root{color-scheme:light dark}body{font:18px/1.8 "Noto Sans Arabic",Tahoma,sans-serif;display:grid;place-content:center;min-height:90vh;padding:24px;text-align:center}</style><h1>هالكود مش موجود</h1><p>ممكن صاحبه حذفه. اسأل المحل عن الرابط الجديد.</p></html>`;
function body(req) { return new Promise((ok, no) => { let s = ''; req.on('data', c => { s += c; if (s.length > 4000) { no(new Error('big')); req.destroy(); } }); req.on('end', () => { try { const j = JSON.parse(s || '{}'); ok(j && typeof j === 'object' ? j : {}); } catch (e) { no(e); } }); req.on('error', no); }); }

const server = http.createServer(async (req, res) => {
  const cookies = [], secure = req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '';
  const setCookie = (n, v, age) => cookies.push(`${n}=${v}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${age}${secure}`);
  const send = (code, b) => { res.writeHead(code, { ...HEAD, 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...(cookies.length ? { 'Set-Cookie': cookies } : {}) }); res.end(JSON.stringify(b)); };
  const save = async () => { try { await flush(); return true; } catch (e) { console.error(e.message); send(503, { error: 'save' }); return false; } };
  try {
    const p = new URL(req.url, 'http://x').pathname, host = req.headers.host;
    if (p === '/health') return send(200, { ok: true, permanent: REMOTE });
    if ((p === '/' || p === '/google') && req.method === 'GET') { res.writeHead(200, { ...HEAD, 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' }); return res.end(PAGE); }
    if (Object.hasOwn(FONTS, p) && req.method === 'GET') { res.writeHead(200, { ...HEAD, 'Content-Type': 'font/woff2', 'Cache-Control': 'public, max-age=2592000' }); return res.end(FONTS[p]); }

    if (p.startsWith('/api/')) {
      const ck = n => (new RegExp('(?:^|;\\s*)' + n + '=([a-f0-9]+)(?:;|$)').exec(req.headers.cookie || '') || [])[1];
      const ip = req.headers['cf-connecting-ip'] || String(req.headers['x-forwarded-for'] || req.socket.remoteAddress).split(',').pop().trim();
      const sid = ck('sid'), ses = sid && db.sessions[sha(sid)], uid = ses && ses.exp > Date.now() && db.users[ses.u] ? ses.u : null, anon = ck('owner');
      if (req.method !== 'GET' && !/^application\/json/.test(req.headers['content-type'] || '')) return send(415, { error: 'type' });

      if (p === '/api/me' && req.method === 'GET') return send(200, { email: uid ? db.users[uid].email : null, permanent: REMOTE, google: !!GOOGLE, mail: MAIL });
      if (p === '/api/logout' && req.method === 'POST') { if (sid) delete db.sessions[sha(sid)]; setCookie('sid', '0', 0); return await save() && send(200, { ok: true }); }
      const enter = async (id, extra) => { adopt(anon, id); const t = startSession(id); if (!await save()) return; setCookie('sid', t, SESSION_MS / 1000); return send(200, { email: db.users[id].email, ...extra }); };

      // A full-page trip to Google and back to /google. The cookie ties the answer to the browser that asked.
      if (GOOGLE && p === '/api/google/start' && req.method === 'GET') {
        const n = crypto.randomBytes(24).toString('hex'); setCookie('gn', n, 900);
        const q = new URLSearchParams({ client_id: GOOGLE, redirect_uri: (secure ? 'https://' : 'http://') + host + '/google', response_type: 'id_token', scope: 'openid email', nonce: sha(n), prompt: 'select_account', hl: 'ar' });
        res.writeHead(302, { ...HEAD, Location: 'https://accounts.google.com/o/oauth2/v2/auth?' + q, 'Cache-Control': 'no-store', 'Set-Cookie': cookies }); return res.end();
      }
      if (p === '/api/google' && req.method === 'POST') {
        if (!GOOGLE) return send(404, { error: 'method' });
        if (over('auth:' + ip, 30, 9e5)) return send(429, { error: 'slow' });
        const b = await body(req), gn = ck('gn'); let g; setCookie('gn', '0', 0); try { g = gn && await googleUser(b.credential, sha(gn)); } catch (e) { console.error(e.message); }
        if (!g) return send(401, { error: 'google' });
        let id = Object.keys(db.users).find(i => db.users[i].g === g.sub), dropped = false;
        if (!id) {
          id = findUser(g.email); const u = db.users[id];
          if (!u) id = addUser({ email: g.email, g: g.sub, ver: true });
          else {
            if (u.g || !g.owns) return send(409, { error: 'glink' });
            // Nobody proved they own this email before, so whoever set the old password is shut out.
            if (!u.ver) { dropped = !!u.hash; delete u.salt; delete u.hash; delete u.rec; endSessions(id); }
            u.g = g.sub; u.ver = true;
          }
        }
        return await enter(id, { dropped });
      }

      if (MAIL && ['/api/signup', '/api/forgot'].includes(p) && req.method === 'POST') {
        const b = await body(req), email = mail(b.email), signup = p === '/api/signup'; if (!email) return send(400, { error: 'email' });
        if (signup && !goodPass(b.password)) return send(400, { error: 'pass' });
        if (over('auth:' + ip, 30, 9e5)) return send(429, { error: 'slow' });
        if (signup && findUser(email)) return send(409, { error: 'taken' });
        if (over('send:' + ip, 20, 36e5) || over('send:' + email, 5, 36e5)) return send(429, { error: 'sends' });
        if (signup) {
          const k = {}; await setPass(k, b.password); const o = newOtp('signup', email, k); if (!await save()) return;
          try { await sendCode(email, o.code, 'هاد رمز تأكيد إيميلك لتكمّل حسابك بموقع باقي:'); } catch (e) { console.error(e.message); delete db.otps[o.ticket]; later(); return send(502, { error: 'mail' }); }
          return send(200, { ticket: o.ticket });
        }
        // Same answer and same work whether or not the account exists.
        const id = findUser(email) || null, o = newOtp('reset', email, { uid: id }); if (!await save()) return;
        if (id) sendCode(email, o.code, 'هاد رمز تغيير كلمة السر لحسابك بموقع باقي:').catch(e => console.error(e.message));
        return send(200, { ticket: o.ticket });
      }
      if (MAIL && p === '/api/verify' && req.method === 'POST') {
        const b = await body(req); if (over('auth:' + ip, 30, 9e5)) return send(429, { error: 'slow' });
        const o = useOtp('signup', b.ticket, b.code); if (!o) return send(401, { error: 'code' });
        if (findUser(o.email)) return send(409, { error: 'taken' });
        return await enter(addUser({ email: o.email, salt: o.salt, hash: o.hash, ver: true }));
      }
      if (MAIL && p === '/api/reset' && req.method === 'POST') {
        const b = await body(req); if (!goodPass(b.password)) return send(400, { error: 'pass' });
        if (over('auth:' + ip, 30, 9e5)) return send(429, { error: 'slow' });
        const o = useOtp('reset', b.ticket, b.code), u = o && o.uid && db.users[o.uid]; if (!u) return send(401, { error: 'code' });
        await setPass(u, b.password); u.ver = true; delete u.rec; endSessions(o.uid);
        return await enter(o.uid);
      }

      // Recovery codes stay only while email is not set up.
      if (['/api/signup', '/api/login', '/api/reset'].includes(p) && req.method === 'POST') {
        const b = await body(req), email = mail(b.email); if (!email) return send(400, { error: 'email' });
        if (over('auth:' + ip, 30, 9e5) || over('mail:' + email + ip, 8, 9e5) || over('mail:' + email, 40, 9e5)) return send(429, { error: 'slow' });
        let id = Object.keys(db.users).find(i => db.users[i].email === email), recovery;
        if (p === '/api/signup') {
          if (!goodPass(b.password)) return send(400, { error: 'pass' });
          if (id) return send(409, { error: 'taken' });
          const u = { email, at: Date.now() }; await setPass(u, b.password);
          if (Object.values(db.users).some(x => x.email === email)) return send(409, { error: 'taken' });
          recovery = newRecovery(u); id = crypto.randomBytes(8).toString('hex'); db.users[id] = u;
        } else if (p === '/api/login') {
          if (!await checkPass(db.users[id], b.password)) return send(401, { error: 'login' });
        } else {
          if (!goodPass(b.password)) return send(400, { error: 'pass' });
          const u = db.users[id], c = sha(String(b.recovery || '').toUpperCase().replace(/[^A-Z0-9]/g, ''));
          if (!u || !crypto.timingSafeEqual(Buffer.from(c), Buffer.from(u.rec || ''.padEnd(64, '0')))) return send(401, { error: 'recovery' });
          u.rec = ''.padEnd(64, '0'); await setPass(u, b.password); recovery = newRecovery(u);
          for (const [k, s] of Object.entries(db.sessions)) if (s.u === id) delete db.sessions[k];
        }
        adopt(anon, id); const t = startSession(id);
        if (!await save()) return; setCookie('sid', t, SESSION_MS / 1000); return send(200, { email, recovery });
      }

      if (p === '/api/codes' || p.startsWith('/api/codes/')) {
        let me = uid ? 'u:' + uid : anon && anon.length === 48 ? 'a:' + anon : null;
        if (!me) { const n = crypto.randomBytes(24).toString('hex'); setCookie('owner', n, 31536000); me = 'a:' + n; }
        const mine = () => Object.entries(db.codes).filter(([, k]) => k.owner === me), id = p.slice(11);
        if (req.method === 'GET' && !id) return send(200, mine().map(([i, k]) => pub(i, k)));
        const own = id && Object.hasOwn(db.codes, id) && db.codes[id].owner === me ? db.codes[id] : null;
        if (id && !own) return send(404, { error: 'missing' });
        if (req.method === 'DELETE' && own) { delete db.codes[id]; return await save() && send(200, { ok: true }); }
        const b = await body(req), dyn = b.dyn !== false, name = String(b.name || '').trim().slice(0, 28) || 'كود بدون اسم';
        if (!target(b.type, b.val, host)) return send(400, { error: 'dest' });
        if (dyn && mine().filter(([i, k]) => i !== id && k.dyn).length >= FREE_DYNAMIC && !(own && own.dyn)) return send(402, { error: 'limit' });
        const val = String(b.val).trim();
        if (req.method === 'POST' && !id) {
          if (over('new:' + ip, 40, 36e5) || mine().length >= MAX_CODES) return send(429, { error: 'many' });
          const n = newId(); db.codes[n] = { owner: me, name, dyn, type: b.type, val, edits: 0, scans: 0, at: Date.now() }; return await save() && send(201, pub(n, db.codes[n]));
        }
        if (req.method === 'PUT' && own) { if (own.dyn && dyn && (own.type !== b.type || own.val !== val)) own.edits++; Object.assign(own, { name, dyn, type: b.type, val }); return await save() && send(200, pub(id, own)); }
      }
      return send(404, { error: 'method' });
    }

    const id = p.slice(1), k = /^[a-z0-9]{5}$/.test(id) && Object.hasOwn(db.codes, id) ? db.codes[id] : null, to = k && target(k.type, k.val, host);
    if (to) { if (req.method === 'GET') { k.scans++; later(); } res.writeHead(302, { ...HEAD, Location: to, 'Cache-Control': 'no-store' }); return res.end(); }
    res.writeHead(404, { ...HEAD, 'Content-Type': 'text/html; charset=utf-8' }); res.end(missing);
  } catch (e) { if (!res.headersSent) send(400, { error: 'bad' }); else res.end(); }
});
// Starting with empty data after a failed read would overwrite the real data, so stop instead.
load().then(() => server.listen(PORT, () => console.log('Baqi is running on port ' + PORT + (REMOTE ? ', permanent storage is on' : ', temporary storage')))).catch(e => { console.error('Could not read saved data.', e.message); process.exit(1); });
