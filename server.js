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

/* ---------- storage: Upstash when its two settings exist, otherwise a local file ---------- */
let db = { codes: {}, users: {}, sessions: {} }, dirty = false, timer = null, writing = Promise.resolve();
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
  if (d.codes) db = { codes: d.codes, users: d.users || {}, sessions: d.sessions || {} };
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
async function checkPass(u, p) { const h = await hash(String(p || '').slice(0, 200), u ? u.salt : 'no-user'); return !!u && crypto.timingSafeEqual(Buffer.from(h), Buffer.from(u.hash)); }
const AB = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
const pick = (n, a) => Array.from({ length: n }, () => a[crypto.randomInt(a.length)]).join('');
const newRecovery = u => { const c = pick(12, AB); u.rec = sha(c); return c.match(/.{4}/g).join('-'); };
function startSession(uid) {
  const now = Date.now(); for (const [k, s] of Object.entries(db.sessions)) if (s.exp < now) delete db.sessions[k];
  const mine = Object.entries(db.sessions).filter(([, s]) => s.u === uid).sort((a, b) => a[1].exp - b[1].exp); while (mine.length >= 10) delete db.sessions[mine.shift()[0]];
  const t = crypto.randomBytes(32).toString('hex'); db.sessions[sha(t)] = { u: uid, exp: now + SESSION_MS }; return t;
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
    if (p === '/' && req.method === 'GET') { res.writeHead(200, { ...HEAD, 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' }); return res.end(PAGE); }
    if (Object.hasOwn(FONTS, p) && req.method === 'GET') { res.writeHead(200, { ...HEAD, 'Content-Type': 'font/woff2', 'Cache-Control': 'public, max-age=2592000' }); return res.end(FONTS[p]); }

    if (p.startsWith('/api/')) {
      const ck = n => (new RegExp('(?:^|;\\s*)' + n + '=([a-f0-9]+)(?:;|$)').exec(req.headers.cookie || '') || [])[1];
      const ip = req.headers['cf-connecting-ip'] || String(req.headers['x-forwarded-for'] || req.socket.remoteAddress).split(',').pop().trim();
      const sid = ck('sid'), ses = sid && db.sessions[sha(sid)], uid = ses && ses.exp > Date.now() && db.users[ses.u] ? ses.u : null, anon = ck('owner');
      if (req.method !== 'GET' && !/^application\/json/.test(req.headers['content-type'] || '')) return send(415, { error: 'type' });

      if (p === '/api/me' && req.method === 'GET') return send(200, { email: uid ? db.users[uid].email : null, permanent: REMOTE });
      if (p === '/api/logout' && req.method === 'POST') { if (sid) delete db.sessions[sha(sid)]; setCookie('sid', '0', 0); return await save() && send(200, { ok: true }); }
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
          if (!u || !crypto.timingSafeEqual(Buffer.from(c), Buffer.from(u.rec))) return send(401, { error: 'recovery' });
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
