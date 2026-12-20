'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const MAX_USERS = parseInt(process.env.MAX_USERS || '10', 10);
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'data.json');

/* ---------- password hashing (scrypt, built-in) ---------- */
function hashPassword(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(pw, salt, 64).toString('hex');
  return salt + ':' + hash;
}
function verifyPassword(pw, stored) {
  const [salt, hash] = String(stored || '').split(':');
  if (!salt || !hash) return false;
  const calc = crypto.scryptSync(pw, salt, 64);
  const orig = Buffer.from(hash, 'hex');
  return calc.length === orig.length && crypto.timingSafeEqual(calc, orig);
}
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const normPhone = s => String(s || '').replace(/[^\d+]/g, '').replace(/^00/, '+');
const norm = s => String(s || '').trim().toLowerCase();

/* ---------- storage: Postgres if DATABASE_URL, else JSON file ---------- */
let db;
async function initDb() {
  if (process.env.DATABASE_URL) {
    const { Pool } = require('pg');
    const pool = new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: /render\.com|sslmode=require/.test(process.env.DATABASE_URL)
        ? { rejectUnauthorized: false } : undefined
    });
    await pool.query(`
      CREATE TABLE IF NOT EXISTS users(
        id SERIAL PRIMARY KEY, name TEXT NOT NULL,
        phone TEXT UNIQUE, email TEXT UNIQUE, username TEXT UNIQUE,
        pass_hash TEXT NOT NULL, last_seen BIGINT DEFAULT 0, created BIGINT);
      CREATE TABLE IF NOT EXISTS sessions(
        token_hash TEXT PRIMARY KEY, user_id INT NOT NULL, created BIGINT);
      CREATE TABLE IF NOT EXISTS messages(
        id SERIAL PRIMARY KEY, from_id INT NOT NULL, to_id INT NOT NULL,
        body TEXT NOT NULL, created BIGINT, read_at BIGINT);
      CREATE TABLE IF NOT EXISTS typing(
        user_id INT NOT NULL, to_id INT NOT NULL, until_ms BIGINT,
        PRIMARY KEY(user_id,to_id));`);
    const q = async (sql, p) => (await pool.query(sql, p)).rows;
    db = {
      kind: 'postgres',
      countUsers: async () => +(await q('SELECT count(*) c FROM users'))[0].c,
      findByIdentifier: async id => (await q(
        'SELECT * FROM users WHERE phone=$1 OR email=$2 OR username=$2 LIMIT 1',
        [normPhone(id), norm(id)]))[0] || null,
      findById: async id => (await q('SELECT * FROM users WHERE id=$1', [id]))[0] || null,
      createUser: async u => (await q(
        `INSERT INTO users(name,phone,email,username,pass_hash,last_seen,created)
         VALUES($1,$2,$3,$4,$5,$6,$6) RETURNING *`,
        [u.name, u.phone, u.email, u.username, u.pass_hash, Date.now()]))[0],
      listUsers: async me => q(
        'SELECT id,name,username,last_seen FROM users WHERE id<>$1 ORDER BY name', [me]),
      touch: async id => pool.query('UPDATE users SET last_seen=$1 WHERE id=$2', [Date.now(), id]),
      createSession: async (t, uid) => pool.query(
        'INSERT INTO sessions VALUES($1,$2,$3)', [sha(t), uid, Date.now()]),
      userByToken: async t => (await q(
        `SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=$1`,
        [sha(t)]))[0] || null,
      addMessage: async (f, t, body) => (await q(
        'INSERT INTO messages(from_id,to_id,body,created) VALUES($1,$2,$3,$4) RETURNING *',
        [f, t, body, Date.now()]))[0],
      messages: async (a, b) => {
        await pool.query(
          'UPDATE messages SET read_at=$1 WHERE from_id=$2 AND to_id=$3 AND read_at IS NULL',
          [Date.now(), b, a]);
        return q(`SELECT * FROM messages WHERE (from_id=$1 AND to_id=$2)
                  OR (from_id=$2 AND to_id=$1) ORDER BY id`, [a, b]);
      },
      setTyping: async (f, t) => pool.query(
        `INSERT INTO typing VALUES($1,$2,$3)
         ON CONFLICT(user_id,to_id) DO UPDATE SET until_ms=$3`,
        [f, t, Date.now() + 4000]),
      isTyping: async (f, t) => {
        const r = await q('SELECT until_ms FROM typing WHERE user_id=$1 AND to_id=$2', [f, t]);
        return !!(r[0] && +r[0].until_ms > Date.now());
      },
      unread: async me => q(
        `SELECT from_id, count(*) c FROM messages WHERE to_id=$1 AND read_at IS NULL
         GROUP BY from_id`, [me])
    };
  } else {
    let data = { users: [], sessions: [], messages: [], typing: [], seq: 1 };
    try { data = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')); } catch (_) {}
    const save = () => fs.writeFileSync(DATA_FILE, JSON.stringify(data));
    db = {
      kind: 'file',
      countUsers: async () => data.users.length,
      findByIdentifier: async id => data.users.find(u =>
        (u.phone && u.phone === normPhone(id)) ||
        (u.email && u.email === norm(id)) ||
        (u.username && u.username === norm(id))) || null,
      findById: async id => data.users.find(u => u.id === +id) || null,
      createUser: async u => {
        const user = { id: data.seq++, last_seen: Date.now(), created: Date.now(), ...u };
        data.users.push(user); save(); return user;
      },
      listUsers: async me => data.users.filter(u => u.id !== me)
        .map(({ id, name, username, last_seen }) => ({ id, name, username, last_seen })),
      touch: async id => { const u = await db.findById(id); if (u) { u.last_seen = Date.now(); save(); } },
      createSession: async (t, uid) => { data.sessions.push({ token_hash: sha(t), user_id: uid }); save(); },
      userByToken: async t => {
        const s = data.sessions.find(x => x.token_hash === sha(t));
        return s ? db.findById(s.user_id) : null;
      },
      addMessage: async (f, t, body) => {
        const m = { id: data.seq++, from_id: f, to_id: t, body, created: Date.now(), read_at: null };
        data.messages.push(m); save(); return m;
      },
      messages: async (a, b) => {
        data.messages.forEach(m => {
          if (m.from_id === b && m.to_id === a && !m.read_at) m.read_at = Date.now();
        });
        save();
        return data.messages.filter(m =>
          (m.from_id === a && m.to_id === b) || (m.from_id === b && m.to_id === a));
      },
      setTyping: async (f, t) => {
        data.typing = data.typing.filter(x => !(x.user_id === f && x.to_id === t));
        data.typing.push({ user_id: f, to_id: t, until_ms: Date.now() + 4000 }); save();
      },
      isTyping: async (f, t) => data.typing.some(x =>
        x.user_id === f && x.to_id === t && x.until_ms > Date.now()),
      unread: async me => {
        const map = {};
        data.messages.forEach(m => {
          if (m.to_id === me && !m.read_at) map[m.from_id] = (map[m.from_id] || 0) + 1;
        });
        return Object.entries(map).map(([from_id, c]) => ({ from_id: +from_id, c }));
      }
    };
  }
  console.log('storage:', db.kind);
}

/* ---------- http helpers ---------- */
function send(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let s = '';
    req.on('data', c => { s += c; if (s.length > 100000) req.destroy(); });
    req.on('end', () => { try { resolve(s ? JSON.parse(s) : {}); } catch (e) { reject(e); } });
    req.on('error', reject);
  });
}
const publicUser = u => ({ id: u.id, name: u.name, username: u.username || null,
  online: Date.now() - (+u.last_seen || 0) < 20000, last_seen: +u.last_seen || 0 });

async function auth(req) {
  const t = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  if (!t) return null;
  const u = await db.userByToken(t);
  if (u) await db.touch(u.id);
  return u;
}
async function newSession(res, user) {
  const token = crypto.randomBytes(32).toString('hex');
  await db.createSession(token, user.id);
  send(res, 200, { token, user: publicUser(user) });
}

const calls = new Map();   // callId -> call (WebRTC signaling only)
const signals = [];        // queued offer/answer/ice signals
let signalSeq = 0;

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  try {
    if (url.pathname === '/api/health') return send(res, 200, { ok: true, storage: db.kind });

    if (req.method === 'POST' && url.pathname === '/api/register') {
      const b = await readBody(req);
      const name = String(b.name || '').trim();
      const phone = normPhone(b.phone) || null;
      const email = norm(b.email) || null;
      const username = norm(b.username).replace(/^@/, '') || null;
      const password = String(b.password || '');
      if (!name) return send(res, 400, { error: 'اكتب اسمك' });
      if (!phone && !email && !username)
        return send(res, 400, { error: 'اكتب رقم جوال أو بريد أو اسم مستخدم' });
      if (password.length < 8)
        return send(res, 400, { error: 'كلمة المرور 8 حروف أو أرقام على الأقل' });
      if (await db.countUsers() >= MAX_USERS)
        return send(res, 403, { error: 'اكتمل عدد مستخدمي التجربة (' + MAX_USERS + ')' });
      for (const id of [phone, email, username].filter(Boolean)) {
        if (await db.findByIdentifier(id))
          return send(res, 409, { error: 'هذا الرقم أو البريد أو اسم المستخدم مسجل من قبل، سجّل دخول' });
      }
      const user = await db.createUser(
        { name, phone, email, username, pass_hash: hashPassword(password) });
      return newSession(res, user);
    }

    if (req.method === 'POST' && url.pathname === '/api/login') {
      const b = await readBody(req);
      const user = await db.findByIdentifier(String(b.identifier || ''));
      if (!user || !verifyPassword(String(b.password || ''), user.pass_hash))
        return send(res, 401, { error: 'البيانات غلط، تأكد وحاول مرة ثانية' });
      return newSession(res, user);
    }

    const me = await auth(req);
    if (url.pathname.startsWith('/api/') && !me)
      return send(res, 401, { error: 'سجّل دخول أولاً' });

    if (url.pathname === '/api/me') return send(res, 200, { user: publicUser(me) });

    if (url.pathname === '/api/users') {
      const [users, unread] = await Promise.all([db.listUsers(me.id), db.unread(me.id)]);
      const un = {}; unread.forEach(r => un[r.from_id] = +r.c);
      return send(res, 200, { users: users.map(u => ({ ...publicUser(u), unread: un[u.id] || 0 })) });
    }

    if (url.pathname === '/api/messages' && req.method === 'GET') {
      const other = await db.findById(+url.searchParams.get('with'));
      if (!other) return send(res, 404, { error: 'المستخدم غير موجود' });
      const [msgs, typing] = await Promise.all([
        db.messages(me.id, other.id), db.isTyping(other.id, me.id)]);
      return send(res, 200, {
        with: publicUser(other), typing,
        messages: msgs.map(m => ({ id: m.id, from: m.from_id, body: m.body,
          created: +m.created, read: !!m.read_at }))
      });
    }

    if (url.pathname === '/api/messages' && req.method === 'POST') {
      const b = await readBody(req);
      const other = await db.findById(+b.to);
      const body = String(b.body || '').trim().slice(0, 4000);
      if (!other || !body) return send(res, 400, { error: 'اكتب رسالة واختر شخصاً' });
      const m = await db.addMessage(me.id, other.id, body);
      return send(res, 200, { message: { id: m.id, from: m.from_id, body: m.body,
        created: +m.created, read: false } });
    }

    if (url.pathname === '/api/typing' && req.method === 'POST') {
      const b = await readBody(req);
      await db.setTyping(me.id, +b.to);
      return send(res, 200, { ok: true });
    }

    /* ---------- WebRTC call signaling (in-memory, ephemeral) ---------- */
    // Calls/signals live only in server memory: they are short-lived and
    // must not survive a restart. Media itself flows phone-to-phone (WebRTC).
    if (url.pathname.startsWith('/api/call/')) {
      const now = Date.now();
      for (const [id, c] of calls) {
        if ((c.status === 'ringing' && now - c.created > 60000) ||
            now - c.created > 3600000) calls.delete(id);
      }
      while (signals.length && now - signals[0].created > 3600000) signals.shift();

      if (url.pathname === '/api/call/start' && req.method === 'POST') {
        const b = await readBody(req);
        const other = await db.findById(+b.to);
        const kind = b.kind === 'video' ? 'video' : 'audio';
        if (!other || other.id === me.id)
          return send(res, 400, { error: 'اختر شخصاً للاتصال به' });
        const busy = [...calls.values()].some(c =>
          (c.status === 'ringing' || c.status === 'accepted') &&
          (c.from === other.id || c.to === other.id));
        if (busy) return send(res, 409, { error: 'الطرف الثاني مشغول بمكالمة ثانية' });
        const call = { id: crypto.randomBytes(8).toString('hex'), from: me.id,
          fromName: me.name, to: other.id, kind, status: 'ringing', created: now };
        calls.set(call.id, call);
        return send(res, 200, { call });
      }

      if (url.pathname === '/api/call/respond' && req.method === 'POST') {
        const b = await readBody(req);
        const c = calls.get(String(b.callId || ''));
        if (!c || c.to !== me.id || c.status !== 'ringing')
          return send(res, 404, { error: 'المكالمة غير موجودة أو انتهت' });
        c.status = b.accept ? 'accepted' : 'rejected';
        return send(res, 200, { call: c });
      }

      if (url.pathname === '/api/call/end' && req.method === 'POST') {
        const b = await readBody(req);
        const c = calls.get(String(b.callId || ''));
        if (!c || (c.from !== me.id && c.to !== me.id))
          return send(res, 404, { error: 'المكالمة غير موجودة' });
        if (c.status === 'ringing' || c.status === 'accepted') c.status = 'ended';
        return send(res, 200, { call: c });
      }

      if (url.pathname === '/api/call/signal' && req.method === 'POST') {
        const b = await readBody(req);
        const c = calls.get(String(b.callId || ''));
        if (!c || (c.from !== me.id && c.to !== me.id))
          return send(res, 404, { error: 'المكالمة غير موجودة' });
        if (!['offer', 'answer', 'ice'].includes(b.type) || b.data == null)
          return send(res, 400, { error: 'إشارة غير صحيحة' });
        const sig = { seq: ++signalSeq, callId: c.id, from: me.id,
          to: c.from === me.id ? c.to : c.from, type: b.type, data: b.data,
          created: now };
        signals.push(sig);
        return send(res, 200, { ok: true, seq: sig.seq });
      }

      if (url.pathname === '/api/call/poll' && req.method === 'GET') {
        const since = +url.searchParams.get('since') || 0;
        const myCalls = [...calls.values()]
          .filter(c => c.from === me.id || c.to === me.id);
        const mySignals = signals.filter(s => s.to === me.id && s.seq > since);
        return send(res, 200, { calls: myCalls, signals: mySignals, seq: signalSeq });
      }
      return send(res, 404, { error: 'غير موجود' });
    }

    // static UI
    const file = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
    let full = path.join(__dirname, 'public', path.basename(file));
    if (!fs.existsSync(full)) full = path.join(__dirname, path.basename(file)); // flat upload from phone
    if (fs.existsSync(full)) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(fs.readFileSync(full));
    }
    send(res, 404, { error: 'غير موجود' });
  } catch (e) {
    console.error(e);
    send(res, 500, { error: 'حدث خطأ، حاول مرة ثانية بعد قليل' });
  }
});

initDb().then(() => server.listen(PORT, () =>
  console.log('دردشة الحطامي تعمل على المنفذ', PORT)));
