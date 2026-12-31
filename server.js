'use strict';
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const PORT = process.env.PORT || 3000;
const DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const FILE = path.join(DIR, 'codes.json');
const FREE_DYNAMIC = 2, MAX_CODES = 30;
const PAGE = fs.readFileSync(path.join(__dirname, 'index.html'));

fs.mkdirSync(DIR, { recursive: true });
let db = {};
try { db = JSON.parse(fs.readFileSync(FILE, 'utf8')); } catch (e) { if (e.code !== 'ENOENT') { console.error('Cannot read data file', e); process.exit(1); } }
let timer = null;
function flush() { clearTimeout(timer); timer = null; const t = FILE + '.tmp'; fs.writeFileSync(t, JSON.stringify(db)); fs.renameSync(t, FILE); }
function later() { if (!timer) timer = setTimeout(() => { try { flush(); } catch (e) { console.error(e); } }, 1500); }
for (const s of ['SIGTERM', 'SIGINT']) process.on(s, () => { try { flush(); } finally { process.exit(0); } });

// The server builds every destination itself, so a code can only lead to a normal web address.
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
const hits = new Map();
setInterval(() => hits.clear(), 3600e3).unref();
const tooMany = ip => { const n = (hits.get(ip) || 0) + 1; hits.set(ip, n); return n > 40; };
function newId() { const a = 'abcdefghjkmnpqrstuvwxyz23456789'; for (;;) { let s = ''; for (const b of crypto.randomBytes(5)) s += a[b % a.length]; if (!db[s]) return s; } }
const pub = (id, k) => ({ id, name: k.name, dyn: k.dyn, type: k.type, val: k.val, edits: k.edits, scans: k.scans });
const HEAD = { 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY' };
const json = (res, code, body, extra) => { res.writeHead(code, { ...HEAD, 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...extra }); res.end(JSON.stringify(body)); };
const missing = `<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>الكود غير موجود</title><style>:root{color-scheme:light dark}body{font:18px/1.8 "Noto Sans Arabic",Tahoma,sans-serif;display:grid;place-content:center;min-height:90vh;padding:24px;text-align:center}</style><h1>هالكود مش موجود</h1><p>ممكن صاحبه حذفه. اسأل المحل عن الرابط الجديد.</p></html>`;
function body(req) { return new Promise((ok, no) => { let s = ''; req.on('data', c => { s += c; if (s.length > 4000) { no(new Error('big')); req.destroy(); } }); req.on('end', () => { try { ok(JSON.parse(s || '{}')); } catch (e) { no(e); } }); req.on('error', no); }); }

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x'), p = url.pathname, host = req.headers.host;
    if (p === '/health') return json(res, 200, { ok: true });
    if (p === '/' && req.method === 'GET') { res.writeHead(200, { ...HEAD, 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' }); return res.end(PAGE); }

    if (p.startsWith('/api/codes')) {
      let me = (/(?:^|;\s*)owner=([a-f0-9]{48})(?:;|$)/.exec(req.headers.cookie || '') || [])[1], extra = {};
      if (!me) { me = crypto.randomBytes(24).toString('hex'); extra['Set-Cookie'] = `owner=${me}; Path=/; HttpOnly; SameSite=Lax; Max-Age=31536000${req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : ''}`; }
      const mine = () => Object.entries(db).filter(([, k]) => k.owner === me);
      const send = (c, b) => json(res, c, b, extra), id = p.slice(11);
      if (req.method === 'GET' && !id) return send(200, mine().map(([i, k]) => pub(i, k)));
      if (!/^application\/json/.test(req.headers['content-type'] || '')) return send(415, { error: 'type' });
      const own = id && db[id] && db[id].owner === me ? db[id] : null;
      if (id && !own) return send(404, { error: 'missing' });
      if (req.method === 'DELETE') { delete db[id]; flush(); return send(200, { ok: true }); }
      const b = await body(req), dyn = b.dyn !== false, name = String(b.name || '').trim().slice(0, 28) || 'كود بدون اسم';
      if (!target(b.type, b.val, host)) return send(400, { error: 'dest' });
      const others = mine().filter(([i, k]) => i !== id && k.dyn).length;
      if (dyn && others >= FREE_DYNAMIC && !(own && own.dyn)) return send(402, { error: 'limit' });
      const val = String(b.val).trim();
      if (req.method === 'POST' && !id) {
        const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress).split(',')[0];
        if (tooMany(ip) || mine().length >= MAX_CODES) return send(429, { error: 'many' });
        const n = newId(); db[n] = { owner: me, name, dyn, type: b.type, val, edits: 0, scans: 0, at: Date.now() }; flush(); return send(201, pub(n, db[n]));
      }
      if (req.method === 'PUT' && own) { if (own.dyn && dyn && (own.type !== b.type || own.val !== val)) own.edits++; Object.assign(own, { name, dyn, type: b.type, val }); flush(); return send(200, pub(id, own)); }
      return send(405, { error: 'method' });
    }

    const id = p.slice(1), k = /^[a-z0-9]{5}$/.test(id) && Object.hasOwn(db, id) ? db[id] : null;
    const to = k && target(k.type, k.val, host);
    if (to) { if (req.method === 'GET') { k.scans++; later(); } res.writeHead(302, { ...HEAD, Location: to, 'Cache-Control': 'no-store' }); return res.end(); }
    res.writeHead(404, { ...HEAD, 'Content-Type': 'text/html; charset=utf-8' }); res.end(missing);
  } catch (e) { if (!res.headersSent) json(res, 400, { error: 'bad' }); else res.end(); }
});
server.listen(PORT, () => console.log('Baqi is running on port ' + PORT));
