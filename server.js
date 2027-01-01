'use strict';
/* دردشة الحطامي — نسخة Render: كل مميزات نسخة واتساب قدر الإمكان في التجربة المجانية.
   التخزين: حالة JSON واحدة في Postgres (جدول state) أو ملف data.json محلياً،
   بنفس المنطق. عند أول تشغيل على قاعدة النسخة القديمة تُرحَّل حساباتها ورسائلها. */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const MAX_USERS = parseInt(process.env.MAX_USERS || '10', 10);
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'data.json');
const MAX_BODY = 17500000; // ~17.5MB: يكفي فيديو حالة 90 ثانية بعد الضغط (حدّه 12MB)
const STATUS_VIDEO_MAX_SECONDS = 90; // دقيقة ونصف
const STATUS_VIDEO_MAX_DATA = 16000000; // data URL لفيديو ~12MB كحد أقصى
const ONLINE_MS = 12000; // v19: «متصل الآن» فقط إذا نبض جواله خلال 12 ثانية

function hashPassword(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  return salt + ':' + crypto.scryptSync(pw, salt, 64).toString('hex');
}
function verifyPassword(pw, stored) {
  const [salt, hash] = String(stored || '').split(':');
  if (!salt || !hash) return false;
  const calc = crypto.scryptSync(pw, salt, 64);
  const orig = Buffer.from(hash, 'hex');
  return calc.length === orig.length && crypto.timingSafeEqual(calc, orig);
}
const sha = s => crypto.createHash('sha256').update(String(s)).digest('hex');
const norm = s => String(s || '').trim().toLowerCase();
/* v29 مطابقة دخول متسامحة مع صيغة الرقم: كان الرقم الدولي بلا «+»
   (9665...) يُضاعف مفتاحه في الواجهة، و«+» في آخر الرقم (اتجاه RTL)
   أو الأرقام العربية (٠٥...) أو صفر بعد مفتاح الدولة (+96605...)
   أو رقم محلي محفوظ من الإعدادات (05...) كلها تكسر المطابقة رغم
   صحة كلمة المرور. التطبيع الآن في الخادم نفسه، فلا يعتمد على الواجهة. */
const latinDigits = s => String(s || '')
  .replace(/[\u0660-\u0669]/g, d => d.charCodeAt(0) - 0x660)
  .replace(/[\u06F0-\u06F9]/g, d => d.charCodeAt(0) - 0x6F0);
const normUsername = s => norm(latinDigits(s)).replace(/^@+/, '').replace(/\s+/g, '');
const normEmail = s => norm(latinDigits(s)).replace(/\s+/g, '');
function isPhoneLike(raw) {
  const v = latinDigits(raw).trim();
  return /^[+()\-.\s\d]+$/.test(v) && v.replace(/\D/g, '').length >= 7;
}
function normPhone(raw, ccHint) {
  if (!isPhoneLike(raw)) return '';
  const v = latinDigits(raw).trim();
  let d = v.replace(/\D/g, '');
  const cc = COUNTRY_CODES.includes(String(ccHint || '')) ? String(ccHint) : '966';
  if (d.startsWith('00')) d = d.slice(2);            // 00966... دولي
  else if (v.includes('+')) { /* + في أي مكان (أوله أو آخره RTL): دولي كما هو */ }
  else if (d.startsWith('0')) d = cc + d.replace(/^0+/, ''); // محلي 05...
  else if (d.length >= 11 && COUNTRY_CODES.some(c =>
      d.startsWith(c) && d.length - c.length >= 7 && d.length - c.length <= 10))
    { /* دولي بلا + مثل 9665...: لا يُضاعف مفتاحه */ }
  else if (d.length <= 10) d = cc + d;               // محلي بلا صفر 5...
  // إصلاح مفتاح مضاعف محفوظ من قبل (+9669665...) وصفر زائد بعده (+96605...)
  for (let i = 0; i < 3; i++) {
    const c = COUNTRY_CODES.filter(x => x !== '1')
      .sort((a, b) => b.length - a.length).find(x => d.startsWith(x));
    if (!c) break;
    if (d.startsWith(c + c)) { d = d.slice(c.length); continue; }
    if (d.startsWith(c + '0')) { d = c + d.slice(c.length + 1); continue; }
    break;
  }
  return d.length >= 7 && d.length <= 15 ? '+' + d : '';
}
/* صيغ الرقم المكافئة: المحلي يُكمل بمفتاح الدولة المختار وبـ966/967
   (أكثر دولتين عندنا) حتى يطابق المحفوظ دولياً أو محلياً. */
function phoneVariants(raw, ccHint) {
  const out = new Set();
  const main = normPhone(raw, ccHint);
  if (main) out.add(main);
  const v = latinDigits(raw).trim();
  if (!v.includes('+') && !v.replace(/\D/g, '').startsWith('00'))
    for (const c of ['966', '967']) {
      const x = normPhone(raw, c); if (x) out.add(x);
    }
  return out;
}
function phoneMatches(stored, input, ccHint, allowSuffix) {
  if (!stored || !isPhoneLike(input)) return false;
  const a = phoneVariants(stored, ccHint), b = phoneVariants(input, ccHint);
  for (const x of b) if (a.has(x)) return true;
  // آخر 9 أرقام: يغطي حساباً سُجّل بمفتاح دولة غلط (966 بدل 967 أو العكس).
  // الرقم ليس سراً وكلمة المرور هي الحماية، والدخول يجرّب كل المرشحين.
  if (!allowSuffix) return false;
  const da = latinDigits(stored).replace(/\D/g, '').replace(/^0+/, '');
  const db = latinDigits(input).replace(/\D/g, '').replace(/^0+/, '');
  return da.length >= 9 && db.length >= 9 && da.slice(-9) === db.slice(-9);
}
/* كلمة المرور كما هي أولاً، ثم بلا مسافات طرفية (لصق/اقتراح لوحة مفاتيح) */
function verifyPasswordLoose(pw, stored) {
  const v = String(pw || '');
  if (verifyPassword(v, stored)) return true;
  const t = v.trim();
  return t !== v && verifyPassword(t, stored);
}
const now = () => Date.now();

/* ---------------- state ---------------- */
function emptyState() {
  return { seq: 1, users: [], sessions: [], messages: [], groups: [],
    statuses: [], shorts: [], blocks: [], follows: [], saved: [],
    chatState: {}, typing: [], pwCodes: {}, emailPwCodes: {}, trustedDevices: [], events: [], pushSubs: [], fcmTokens: [], vapid: null,
    contacts: [], admin_id: 0, reports: [],
    work: { tailors: [], pieces: [], sessions: [] } };
}
let S = emptyState();
let pool = null, storageKind = 'file', saveTimer = null, saving = Promise.resolve();

async function persist() {
  if (pool) {
    const json = JSON.stringify(S);
    saving = saving.then(() => pool.query(
      `INSERT INTO state(id,data) VALUES(1,$1)
       ON CONFLICT(id) DO UPDATE SET data=$1`, [json]));
    await saving;
  } else {
    fs.writeFileSync(DATA_FILE, JSON.stringify(S));
  }
}
/* v19 توصيل فوري: كل تغيير يوقظ المنتظرين في /api/wait فوراً بدل انتظار
   دورة الفحص (4-5 ثوانٍ)، فتصل الرسالة/المكالمة/القراءة لحظتها والتطبيق مفتوح. */
let stateVersion = 1; const waiters = new Set();
function bump() { stateVersion++;
  for (const w of [...waiters]) { waiters.delete(w); clearTimeout(w.t);
    try { w.done(); } catch (_) {} } }
function save() { // debounced; mutations are small in a 10-user trial
  bump();
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => persist().catch(e => console.error('save', e)), 150);
}
const nextId = () => S.seq++;

async function initDb() {
  if (process.env.DATABASE_URL) {
    const { Pool } = require('pg');
    pool = new Pool({ connectionString: process.env.DATABASE_URL,
      ssl: /render\.com|sslmode=require/.test(process.env.DATABASE_URL)
        ? { rejectUnauthorized: false } : undefined });
    storageKind = 'postgres';
    await pool.query('CREATE TABLE IF NOT EXISTS state(id INT PRIMARY KEY, data JSONB)');
    const r = await pool.query('SELECT data FROM state WHERE id=1');
    if (r.rows[0]) { S = Object.assign(emptyState(), r.rows[0].data); }
    else {
      // migrate legacy tables (users/sessions/messages) from the basic version
      try {
        const users = (await pool.query('SELECT * FROM users ORDER BY id')).rows;
        const sessions = (await pool.query('SELECT * FROM sessions')).rows;
        const messages = (await pool.query('SELECT * FROM messages ORDER BY id')).rows;
        S.users = users.map(u => ({ id: u.id, name: u.name, phone: u.phone,
          email: u.email, username: u.username, pass_hash: u.pass_hash,
          last_seen: +u.last_seen || 0, created: +u.created || now() }));
        S.sessions = sessions.map(s => ({ token_hash: s.token_hash, user_id: s.user_id }));
        S.messages = messages.map(m => ({ id: m.id, from: m.from_id, to: m.to_id,
          group_id: 0, channel: 0, kind: 'text', body: m.body, data: {},
          created: +m.created || now(), read_by: m.read_at ? [m.to_id] : [],
          reply_to: 0, edited: 0, deleted: 0, burn: 0, burn_seen_by: [],
          scheduled_at: 0, reactions: {}, starred: [], disappear_at: 0 }));
        S.seq = Math.max(0, ...S.users.map(u => u.id), ...S.messages.map(m => m.id)) + 1;
        console.log('migrated legacy:', S.users.length, 'users,', S.messages.length, 'messages');
      } catch (e) { console.log('no legacy tables to migrate'); }
      await persist();
    }
  } else {
    try { S = Object.assign(emptyState(), JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'))); }
    catch (_) { S = emptyState(); }
    // migrate old file shape (messages with from_id/to_id)
    S.messages = (S.messages || []).map(m => m.from !== undefined ? m : {
      id: m.id, from: m.from_id, to: m.to_id, group_id: 0, channel: 0, kind: 'text',
      body: m.body, data: {}, created: m.created, read_by: m.read_at ? [m.to_id] : [],
      reply_to: 0, edited: 0, deleted: 0, burn: 0, burn_seen_by: [],
      scheduled_at: 0, reactions: {}, starred: [], disappear_at: 0 });
  }
  claimOfficialAdmin();
  console.log('storage:', storageKind, '| users:', S.users.length, '| admin:', adminId());
}

/* ---------------- helpers ---------------- */
const userById = id => S.users.find(u => u.id === +id) || null;
/* المدير/صاحب القناة (v15):
   1) الأقوى: متغير البيئة ADMIN_IDENTIFIER في Render (اسم مستخدم/رقم كامل/بريد
      حساب ياسر الرسمي) — إن طابق حساباً فهو المدير دائماً.
   2) بدونه: أقدم حساب مسجل باسم «ياسر الحطامي» بالضبط يُثبَّت مرة واحدة في
      S.admin_id ويُحفظ، فلا ينتقل المدير لمن يسمي نفسه بهذا الاسم لاحقاً ولا
      يضيع إذا غيّر المدير اسمه. التثبيت يحدث عند إقلاع الخادم أو تسجيل الحساب
      الرسمي فقط، لا عند تعديل الاسم من الإعدادات (منعاً للانتحال بالتسمية).
   3) إن لم يوجد الحساب الرسمي بعد: أول مسجل مؤقتاً، دون تثبيت، حتى يسجل
      «ياسر الحطامي» فيصبح المدير وصاحب القناة. */
const OFFICIAL_ADMIN_NAME = 'ياسر الحطامي';
const normName = s => String(s || '').replace(/[\u064B-\u0652\u0640]/g, '')
  .trim().replace(/\s+/g, ' ');
function envAdmin() {
  const id = String(process.env.ADMIN_IDENTIFIER || '').trim();
  return id ? findByIdentifier(id) : null;
}
function adminId() {
  const env = envAdmin();
  if (env) return env.id;
  if (S.admin_id && userById(S.admin_id)) return +S.admin_id;
  return (S.users[0] || {}).id || 0;
}
function claimOfficialAdmin() {
  if (envAdmin()) return;
  if (S.admin_id && userById(S.admin_id)) return;
  const official = S.users
    .filter(u => normName(u.name) === OFFICIAL_ADMIN_NAME)
    .sort((x, y) => (+x.created || 0) - (+y.created || 0) || x.id - y.id)[0];
  if (official) { S.admin_id = official.id; save(); }
}
function findAllByIdentifier(id, ccHint, allowSuffix) {
  const email = normEmail(id), un = normUsername(id);
  return S.users.filter(u =>
    phoneMatches(u.phone, id, ccHint, allowSuffix) ||
    (email && u.email && normEmail(u.email) === email) ||
    (un && u.username && normUsername(u.username) === un));
}
function findByIdentifier(id, ccHint) {
  return findAllByIdentifier(id, ccHint, false)[0] || null;
}
const isBlocked = (a, b) => S.blocks.some(x => x.blocker === a && x.blocked === b);
/* خصوصية: لا قائمة بكل المسجلين. يظهر فقط من أضفته برقمه/اسم مستخدمه
   بالضبط، أو من بينك وبينه محادثة بدأت فعلاً. */
const hasConversation = (a, b) => S.messages.some(m => !m.group_id && !m.channel &&
  ((m.from === a && m.to === b) || (m.from === b && m.to === a)));
const isContact = (a, b) => (S.contacts || []).some(c =>
  c.owner === a && c.contact === b);
const isKnown = (a, b) => a === b || isContact(a, b) || hasConversation(a, b);
function exactLookup(q) {
  const un = normUsername(q);
  return S.users.find(u =>
    phoneMatches(u.phone, q, null, false) ||
    (un && u.username && normUsername(u.username) === un)) || null;
}
/* مزامنة جهات اتصال الجوال: الرقم المحفوظ عندك فقط يطابق مسجلاً فيطلع عندك.
   الرقم المحلي (05.../07...) يُكمل بمفتاح دولة صاحب الحساب، والكامل بـ+ أو 00 كما هو. */
const COUNTRY_CODES = ['966','967','971','965','974','973','968','20','962','963',
  '964','961','970','218','216','213','212','249','90','44','33','49','1'];
function myCountryCode(me) {
  const d = String((me && me.phone) || '').replace(/\D/g, '');
  return COUNTRY_CODES.find(c => d.startsWith(c)) || '';
}
function phoneCandidates(raw, me) {
  const s = String(raw || '').trim();
  const out = new Set();
  const add = v => { if (v && /^\+\d{7,15}$/.test(v)) out.add(v); };
  add(normPhone(s));
  const digits = s.replace(/\D/g, '');
  if (digits.startsWith('00')) add('+' + digits.slice(2));
  else if (!s.startsWith('+')) {
    const cc = myCountryCode(me);
    if (digits.startsWith('0') && cc) add('+' + cc + digits.slice(1));
    else if (digits.length >= 9) {
      add('+' + digits); // مفتاح دولة مكتوب بدون +
      if (cc && digits.length <= 10) add('+' + cc + digits); // رقم محلي بلا صفر
    }
  }
  return [...out];
}
function publicUser(u, meId) {
  const hide = u.hide_last_seen && u.id !== meId;
  const self = u.id === meId;
  return { id: u.id, name: u.name, username: u.username || null,
    // خصوصية: رقم الهاتف والبريد لا يظهران لأي أحد غير صاحب الحساب
    phone: self ? (u.phone || null) : null,
    email: self ? (u.email || null) : null,
    // خصوصية الصورة: صاحبها يشوفها دائماً، والباقون فقط إذا ما أطفأ «إظهار صورتي للآخرين»
    avatar: (self || !u.hide_avatar) ? (u.avatar || '') : '',
    // v26: حركة الصورة الشخصية (CSS) تطلع مع الصورة عند الكل، وتختفي معها إن أطفأ إظهارها
    avatar_fx: (self || !u.hide_avatar) ? (u.avatar_fx || '') : '',
    show_avatar: !u.hide_avatar,
    online: !hide && now() - (+u.last_seen || 0) < ONLINE_MS && !u.airplane,
    last_seen: hide ? 0 : (+u.last_seen || 0), is_admin: u.id === adminId(),
    // v43: «حول» يطلع للكل، وإخفاء الرقم وخصوصية الحالة لصاحب الحساب
    about: u.about || '', hide_phone: self ? !!u.hide_phone : undefined,
    status_privacy: self ? (u.status_privacy || 'contacts') : undefined };
}
function chatKeyOf(m, meId) {
  if (m.channel) return 'channel';
  if (m.group_id) return 'g' + m.group_id;
  if (m.from === meId && m.to === meId) return 'self';
  return 'u' + (m.from === meId ? m.to : m.from);
}
function msgVisible(m, meId) {
  const t = now();
  if (m.disappear_at && m.disappear_at < t) return false;
  if (m.scheduled_at && m.scheduled_at > t && m.from !== meId) return false;
  if (m.burn && m.from !== meId && (m.burn_seen_by || []).includes(meId)) return false;
  const me = userById(meId);
  if (me && me.airplane && me.airplane_since && m.from !== meId &&
      m.created > me.airplane_since) return false;
  return true;
}
function inChat(m, meId, key) {
  if (key === 'channel') return !!m.channel;
  if (key === 'self') return m.from === meId && m.to === meId && !m.group_id && !m.channel;
  if (key.startsWith('g')) return m.group_id === +key.slice(1);
  if (key.startsWith('u')) {
    const o = +key.slice(1);
    return !m.group_id && !m.channel &&
      ((m.from === meId && m.to === o) || (m.from === o && m.to === meId));
  }
  return false;
}
function canAccessChat(meId, key) {
  if (key === 'channel' || key === 'self') return true;
  if (key.startsWith('g')) {
    const g = S.groups.find(x => x.id === +key.slice(1));
    return !!g && g.members.includes(meId);
  }
  if (key.startsWith('u')) return !!userById(+key.slice(1));
  return false;
}
function pubMsg(m, meId) {
  const from = userById(m.from);
  // v43 عرض مرة واحدة: رابط الصورة/الفيديو لا يطلع في القائمة لأحد
  // (لا المرسل ولا المستقبل)؛ المستقبل يفتحه مرة واحدة من مسار خاص
  // يمسح الرابط من السيرفر فوراً، فلا إعادة فتح ولا تحويل ولا حفظ.
  const vo = !!(m.data && m.data.view_once);
  const data = m.deleted ? {} : { ...(m.data || {}) };
  if (vo) delete data.url;
  // v48: الصورة/الفيديو/الصوت/الملف لا تروح داخل قائمة الرسائل كرابط
  // بيانات ضخم يعلّق التنزيل على النت الضعيف؛ تروح كرابط وسائط خفيف
  // ينزّله الجوال وحده ويخزّنه، وزر التنزيل يحفظه في المعرض.
  else if (['image','video','voice','file'].includes(m.kind) &&
      typeof data.url === 'string' && data.url.startsWith('data:'))
    data.url = '/api/message/media?id=' + m.id;
  return { id: m.id, from: m.from, from_name: from ? from.name : '',
    kind: m.deleted ? 'deleted' : m.kind,
    body: m.deleted ? '🚫 حُذفت هذه الرسالة' : m.body,
    data, created: m.created, view_once: vo,
    view_opened: vo && (m.viewed_by || []).length > 0,
    pinned: !!m.pinned,
    read: (m.read_by || []).length > 0, read_by: m.read_by || [],
    delivered: (m.delivered_by || []).length > 0 || (m.read_by || []).length > 0,
    reply_to: m.reply_to || 0, edited: !!m.edited, burn: !!m.burn,
    scheduled_at: m.scheduled_at || 0, reactions: m.reactions || {},
    starred: (m.starred || []).includes(meId) };
}
function send(res, code, obj) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(obj));
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = []; let size = 0;
    req.on('data', c => { size += c.length;
      if (size > MAX_BODY) { req.destroy(); return; } chunks.push(c); });
    req.on('end', () => { const s = Buffer.concat(chunks).toString('utf8');
      try { resolve(s ? JSON.parse(s) : {}); } catch (e) { reject(e); } });
    req.on('error', reject);
  });
}
function cookieValue(req, name) {
  const m = String(req.headers.cookie || '').match(
    new RegExp('(?:^|;\\s*)' + name + '=([^;]+)'));
  return m ? decodeURIComponent(m[1]) : '';
}
const cookieToken = req => cookieValue(req, 'hatami_session');
/* v28: جهاز موثوق = جوال/متصفح سبق تسجيل دخول هذا الحساب منه.
   كوكي عشوائي طويل العمر يُحفظ تجزئته فقط؛ به وحده (أو بجلسة قائمة)
   يظهر رمز الاستعادة المؤقت من شاشة الدخول، فلا يقدر غريب يعرف رقمك
   أو اسم مستخدمك أن يطلب رمزاً لحسابك من جهازه. */
function trustedDeviceUser(req) {
  const t = cookieValue(req, 'hatami_device');
  if (!t) return null;
  const d = (S.trustedDevices || []).find(x => x.token_hash === sha(t));
  if (!d || d.expires < now()) return null;
  return userById(d.user_id);
}
/* v30: استعادة كلمة المرور بالبريد عبر Brevo (Transactional API).
   الضبط من متغيرات بيئة Render فقط: BREVO_API_KEY وBREVO_SENDER_EMAIL
   (وBREVO_SENDER_NAME اختياري). المفتاح لا يوجد في الكود ولا GitHub ولا
   الواجهة، ولا يُرسل إلا في ترويسة api-key لطلب Brevo نفسه. بدون ضبطهما
   لا يُرسل أي بريد ويبقى مسار الجهاز الموثوق/الرمز الدائم كما هو. */
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
function brevoConfig() {
  const key = String(process.env.BREVO_API_KEY || '').trim();
  const senderEmail = normEmail(process.env.BREVO_SENDER_EMAIL || '');
  const senderName = String(process.env.BREVO_SENDER_NAME || '').trim()
    .slice(0, 80) || 'دردشة الحطامي';
  return key && EMAIL_RE.test(senderEmail)
    ? { key, senderEmail, senderName } : null;
}
async function sendBrevoResetCode(toEmail, code) {
  const cfg = brevoConfig();
  if (!cfg) return false;
  const text = 'رمز استعادة كلمة المرور في دردشة الحطامي: ' + code +
    '\nالرمز صالح 10 دقائق ويُستخدم مرة واحدة.\n' +
    'إذا ما طلبت الاستعادة، تجاهل هذه الرسالة. لا ترسل الرمز لأحد.';
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 10000);
  try {
    const r = await fetch('https://api.brevo.com/v3/smtp/email', {
      method: 'POST', signal: ctrl.signal,
      headers: { 'api-key': cfg.key, 'Content-Type': 'application/json',
        Accept: 'application/json' },
      body: JSON.stringify({
        sender: { name: cfg.senderName, email: cfg.senderEmail },
        to: [{ email: toEmail }],
        subject: 'رمز استعادة كلمة المرور — دردشة الحطامي',
        textContent: text,
        htmlContent: '<div dir="rtl" style="font-family:sans-serif">' +
          '<p>رمز استعادة كلمة المرور في دردشة الحطامي:</p>' +
          '<p style="font-size:32px;font-weight:bold;letter-spacing:4px">' +
          code + '</p><p>الرمز صالح 10 دقائق ويُستخدم مرة واحدة. ' +
          'إذا ما طلبت الاستعادة، تجاهل هذه الرسالة. لا ترسل الرمز لأحد.</p></div>' }) });
    if (!r.ok) console.error('brevo send failed, status', r.status);
    return !!r.ok;
  } catch (e) {
    console.error('brevo send failed:', e && e.name || 'error');
    return false;
  } finally { clearTimeout(timer); }
}
/* حد طلبات نسيت كلمة المرور من نفس العنوان (في الذاكرة): 10 في الساعة،
   والرد العام واحد سواء تجاوز الحد أم لا فلا يُكشف شيء. */
const forgotHits = new Map();
function forgotRateOk(req) {
  const ip = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() ||
    (req.socket && req.socket.remoteAddress) || 'unknown';
  const t = now(), hits = (forgotHits.get(ip) || []).filter(x => t - x < 3600000);
  if (hits.length >= 10) { forgotHits.set(ip, hits); return false; }
  hits.push(t); forgotHits.set(ip, hits);
  if (forgotHits.size > 1000)
    for (const [k, v] of forgotHits)
      if (!v.some(x => t - x < 3600000)) forgotHits.delete(k);
  return true;
}
async function auth(req, touch = true) {
  const t = (req.headers.authorization || '').replace(/^Bearer\s+/i, '') || cookieToken(req);
  if (!t) return null;
  const s = S.sessions.find(x => x.token_hash === sha(t));
  if (!s) return null;
  const u = userById(s.user_id);
  // فحص إشعارات التطبيق المثبت لا يجعل المستخدم "متصلاً" وهو مسكّر التطبيق
  if (u && touch) { u.last_seen = now(); }
  return u;
}
function newSession(res, user, extra) {
  const token = crypto.randomBytes(32).toString('hex');
  S.sessions.push({ token_hash: sha(token), user_id: user.id, created: now() });
  // v28: كل دخول ناجح يوثّق هذا الجهاز لاستعادة مؤقتة لاحقاً من شاشة الدخول
  const device = crypto.randomBytes(32).toString('hex');
  S.trustedDevices = (S.trustedDevices || [])
    .filter(d => d.expires > now());
  S.trustedDevices.push({ token_hash: sha(device), user_id: user.id,
    created: now(), expires: now() + 180 * 86400000 });
  const mine = S.trustedDevices.filter(d => d.user_id === user.id);
  if (mine.length > 5) { // آخر 5 أجهزة فقط لكل حساب
    const drop = new Set(mine.slice(0, mine.length - 5).map(d => d.token_hash));
    S.trustedDevices = S.trustedDevices.filter(d => !drop.has(d.token_hash));
  }
  save();
  // كوكي جلسة تقرأه خدمة الإشعارات في التطبيق المثبت (CookieManager)
  res.setHeader('Set-Cookie', [
    'hatami_session=' + token + '; Path=/; Max-Age=31536000; Secure; SameSite=Lax',
    'hatami_device=' + device + '; Path=/; Max-Age=15552000; Secure; SameSite=Lax']);
  send(res, 200, { token, user: publicUser(user, user.id), ...(extra || {}) });
}


/* ---------------- Web Push (VAPID, بلا مكتبات إضافية) ----------------
   إشعار حقيقي والتطبيق مسكر في متصفح يدعم Push (كروم أندرويد/تطبيق مثبّت PWA).
   داخل WebView الـAPK غالباً لا يوجد PushManager، فيبقى إشعار التطبيق المفتوح. */
const b64u = buf => Buffer.from(buf).toString('base64url');
const b64uDec = str => Buffer.from(String(str || ''), 'base64url');
function ensureVapid() {
  if (process.env.VAPID_PUBLIC_KEY && process.env.VAPID_PRIVATE_JWK) {
    return { publicKey: process.env.VAPID_PUBLIC_KEY,
      privateJwk: JSON.parse(process.env.VAPID_PRIVATE_JWK) };
  }
  if (S.vapid && S.vapid.publicKey && S.vapid.privateJwk) return S.vapid;
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec',
    { namedCurve: 'prime256v1' });
  const pubJwk = publicKey.export({ format: 'jwk' });
  const raw = Buffer.concat([Buffer.from([4]),
    b64uDec(pubJwk.x), b64uDec(pubJwk.y)]);
  S.vapid = { publicKey: b64u(raw),
    privateJwk: privateKey.export({ format: 'jwk' }) };
  save();
  return S.vapid;
}
function vapidAuth(endpoint) {
  const v = ensureVapid();
  const aud = new URL(endpoint).origin;
  const head = b64u(JSON.stringify({ typ: 'JWT', alg: 'ES256' }));
  const body = b64u(JSON.stringify({ aud,
    exp: Math.floor(now() / 1000) + 12 * 3600,
    sub: process.env.VAPID_SUBJECT || 'mailto:alhatami@example.com' }));
  const key = crypto.createPrivateKey({ key: v.privateJwk, format: 'jwk' });
  const sig = crypto.sign('sha256', Buffer.from(head + '.' + body),
    { key, dsaEncoding: 'ieee-p1363' });
  return 'vapid t=' + head + '.' + body + '.' + b64u(sig) + ', k=' + v.publicKey;
}
function encryptPush(sub, payload) {
  // RFC 8291 aes128gcm
  const uaPublic = b64uDec(sub.keys.p256dh);
  const authSecret = b64uDec(sub.keys.auth);
  const ecdh = crypto.createECDH('prime256v1');
  const asPublic = ecdh.generateKeys();
  const shared = ecdh.computeSecret(uaPublic);
  const hmac = (key, data) => crypto.createHmac('sha256', key).update(data).digest();
  const prkKey = hmac(authSecret, shared);
  const keyInfo = Buffer.concat([Buffer.from('WebPush: info\0'), uaPublic, asPublic]);
  const ikm = hmac(prkKey, Buffer.concat([keyInfo, Buffer.from([1])]));
  const salt = crypto.randomBytes(16);
  const prk = hmac(salt, ikm);
  const cek = hmac(prk, Buffer.from('Content-Encoding: aes128gcm\0\x01')).subarray(0, 16);
  const nonce = hmac(prk, Buffer.from('Content-Encoding: nonce\0\x01')).subarray(0, 12);
  const plain = Buffer.concat([Buffer.from(payload), Buffer.from([2])]);
  const cipher = crypto.createCipheriv('aes-128-gcm', cek, nonce);
  const ct = Buffer.concat([cipher.update(plain), cipher.final(),
    cipher.getAuthTag()]);
  const rs = Buffer.alloc(4); rs.writeUInt32BE(4096);
  return Buffer.concat([salt, rs, Buffer.from([asPublic.length]), asPublic, ct]);
}
async function sendPushToUser(userId, title, body, tag, urgent) {
  const subs = (S.pushSubs || []).filter(x => x.user_id === userId);
  for (const rec of subs) {
    try {
      const payload = JSON.stringify({ title, body, tag: tag || 'alhatami',
        url: '/' });
      const r = await fetch(rec.sub.endpoint, { method: 'POST',
        headers: { Authorization: vapidAuth(rec.sub.endpoint),
          'Content-Encoding': 'aes128gcm',
          'Content-Type': 'application/octet-stream',
          TTL: urgent ? '60' : '86400', Urgency: urgent ? 'high' : 'normal' },
        body: encryptPush(rec.sub, payload),
        signal: AbortSignal.timeout(8000) });
      if (r.status === 404 || r.status === 410) {
        S.pushSubs = S.pushSubs.filter(x => x !== rec); save();
      }
    } catch (e) { /* إشعار فاشل لا يوقف الرسالة */ }
  }
}

/* ---------------- Firebase Cloud Messaging (APK 1.6 / v17) ----------------
   إشعار مثل واتساب: يصل والتطبيق مسكّر وقابل للسحب، بلا خدمة أمامية
   وإشعار ثابت. المفتاح الخاص لحساب خدمة Firebase لا يوضع في الكود ولا
   GitHub أبداً؛ يُقرأ فقط من متغير بيئة Render:
   FIREBASE_SERVICE_ACCOUNT_JSON = محتوى ملف حساب الخدمة JSON كاملاً.
   بدونه يبقى التطبيق على خدمة الفحص الاحتياطية بإشعارها الثابت الصامت. */
let fcmSaCache; // undefined=لم يُقرأ، null=غير مضبوط/غير صالح
function firebaseServiceAccount() {
  if (fcmSaCache !== undefined) return fcmSaCache;
  const raw = String(process.env.FIREBASE_SERVICE_ACCOUNT_JSON || '').trim();
  if (!raw) return (fcmSaCache = null);
  try {
    let parsed;
    try { parsed = JSON.parse(raw); }
    catch (_) { parsed = JSON.parse(Buffer.from(raw, 'base64').toString('utf8')); }
    if (!parsed.client_email || !parsed.private_key ||
        !(parsed.project_id || process.env.FIREBASE_PROJECT_ID))
      return (fcmSaCache = null);
    parsed.private_key = String(parsed.private_key).replace(/\\n/g, '\n');
    parsed.project_id = parsed.project_id || process.env.FIREBASE_PROJECT_ID;
    return (fcmSaCache = parsed);
  } catch (_) { return (fcmSaCache = null); }
}
const fcmConfigured = () => !!firebaseServiceAccount();
let fcmAccess = { token: '', exp: 0 };
async function fcmAccessToken() {
  if (fcmAccess.token && fcmAccess.exp > now() + 60000) return fcmAccess.token;
  const sa = firebaseServiceAccount();
  if (!sa) return '';
  const tokenUri = sa.token_uri || 'https://oauth2.googleapis.com/token';
  const iat = Math.floor(now() / 1000);
  const head = b64u(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const body = b64u(JSON.stringify({ iss: sa.client_email,
    scope: 'https://www.googleapis.com/auth/firebase.messaging',
    aud: tokenUri, iat, exp: iat + 3600 }));
  const sig = crypto.sign('sha256', Buffer.from(head + '.' + body),
    sa.private_key);
  const jwt = head + '.' + body + '.' + b64u(sig);
  const r = await fetch(tokenUri, { method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
      assertion: jwt }),
    signal: AbortSignal.timeout(10000) });
  if (!r.ok) throw new Error('FCM OAuth ' + r.status);
  const d = await r.json();
  fcmAccess = { token: d.access_token || '',
    exp: now() + Math.max(60, (+d.expires_in || 3600) - 120) * 1000 };
  return fcmAccess.token;
}
async function sendFcmToUser(userId, title, body, tag, urgent, data) {
  const sa = firebaseServiceAccount();
  if (!sa) return 0;
  const recs = (S.fcmTokens || []).filter(x => x.user_id === userId);
  if (!recs.length) return 0;
  let access = '';
  try { access = await fcmAccessToken(); } catch (_) { return 0; }
  if (!access) return 0;
  let sent = 0;
  const payloadData = { title: String(title || 'دردشة الحطامي').slice(0, 120),
    body: String(body || '').slice(0, 240), tag: String(tag || 'alhatami'),
    type: String((data && data.type) || 'message'),
    key: String((data && data.key) || ''),
    call_id: String((data && data.call_id) || ''),
    kind: String((data && data.kind) || '') };
  for (const rec of recs) {
    try {
      const r = await fetch('https://fcm.googleapis.com/v1/projects/' +
        encodeURIComponent(sa.project_id) + '/messages:send', {
        method: 'POST',
        headers: { Authorization: 'Bearer ' + access,
          'Content-Type': 'application/json' },
        body: JSON.stringify({ message: { token: rec.token,
          data: payloadData,
          android: { priority: 'HIGH',
            ttl: urgent ? '60s' : '86400s',
            collapse_key: String(tag || 'alhatami').replace(/[^\w.-]/g, '_').slice(0, 64) } } }),
        signal: AbortSignal.timeout(10000) });
      if (r.ok) { sent++; rec.last_used = now(); }
      else {
        const txt = await r.text().catch(() => '');
        if (r.status === 404 || /UNREGISTERED|registration-token-not-registered/i.test(txt)) {
          S.fcmTokens = S.fcmTokens.filter(x => x !== rec); save();
        }
      }
    } catch (_) { /* إشعار FCM فاشل لا يوقف الرسالة */ }
  }
  return sent;
}

function pushNotify(userIds, title, body, tag, urgent, data) {
  for (const id of [...new Set(userIds)]) {
    const u = userById(id);
    if (!u || u.airplane) continue;
    sendPushToUser(id, title, body, tag, urgent).catch(() => {});
    sendFcmToUser(id, title, body, tag, urgent, data).catch(() => {});
  }
}
function kindLabel(m) {
  return { image: '🖼️ صورة', video: '🎥 فيديو', voice: '🎤 رسالة صوتية',
    file: '📎 ملف', location: '📍 موقع', contact: '👤 جهة اتصال',
    sticker: m.body, poll: '📊 ' + m.body }[m.kind] || m.body;
}
function messageRecipients(meId, key) {
  if (key.startsWith('u')) return [+key.slice(1)];
  if (key.startsWith('g')) {
    const g = S.groups.find(x => x.id === +key.slice(1));
    return g ? g.members.filter(id => id !== meId) : [];
  }
  if (key === 'channel') return S.follows.filter(id => id !== meId);
  return [];
}
function pushForMessage(me, key, m) {
  if (m.scheduled_at && m.scheduled_at > now()) return;
  const title = key === 'channel' ? '📢 قناة الحطامي'
    : key.startsWith('g')
      ? ((S.groups.find(x => x.id === +key.slice(1)) || {}).name || 'مجموعة') +
        ' — ' + me.name
      : me.name;
  const ids = messageRecipients(me.id, key).filter(id =>
    !(S.chatState[id + ':' + (key.startsWith('u') ? 'u' + me.id : key)] || {}).muted);
  pushNotify(ids, title, kindLabel(m).slice(0, 120), 'msg-' + key, false,
    { type: 'message', key });
}

/* ---------------- v37 شغل الخياطة (مشغل الحطامي) ----------------
   المحل = مدير الدردشة (adminId) أو صاحب المحل المثبّت (v35): حساب
   ياسر الذي دخل به المشغل لم يكن هو حساب المدير المثبّت في الدردشة
   فكان يخرج برسالة «لصاحب المحل فقط». أول دخول ناجح والمحل فارغ
   (لا خياطين ولا قطع ولا صاحب مثبّت) يثبّت الداخل صاحباً للمحل
   في W.owner_id، وبعده غيره مرفوض، والمدير الرسمي يبقى مقبولاً
   دائماً للاسترجاع. يضيف خياطاً باسمه فقط (بلا رقم جوال، v34) ويعمل له بنفسه
   كلمة مرور حروف وأرقام تظهر للمدير وحده في خانة الخياطين مع الاسم،
   ويسلّم قطعة برقم واسم لخياط. الخياط يدخل باسمه وكلمة مروره
   فيشوف قطعه وحده (لا عمل المحل ولا الدخل ولا قطع غيره)
   ويضغط «جاهز» فيظهر عند المحل تنبيه وإشعار. تطبيق المشغل من أصل
   آخر (appassets) فيحتاج CORS لمسارات الشغل والدخول فقط. */
function workState() {
  if (!S.work || typeof S.work !== 'object')
    S.work = { tailors: [], pieces: [], sessions: [], owner_id: 0 };
  S.work.tailors = S.work.tailors || [];
  S.work.pieces = S.work.pieces || [];
  S.work.sessions = S.work.sessions || [];
  return S.work;
}
const workTailorById = id => workState().tailors.find(t => t.id === +id) || null;
function canShop(mgr, W) {
  if (!mgr) return false;
  if (mgr.id === adminId() || (W.owner_id && mgr.id === +W.owner_id)) {
    if (!W.owner_id) { W.owner_id = mgr.id; save(); }
    return true;
  }
  // v35: تثبيت صاحب المحل أول دخول وهو فارغ، ثم يقفل على غيره
  if (!W.owner_id && !W.tailors.length && !W.pieces.length) {
    W.owner_id = mgr.id; save(); return true;
  }
  return false;
}
// v34: الخياط باسمه فقط بلا رقم جوال، وكلمة مروره من ياسر (حروف وأرقام)
const tailorNameKey = name => String(name || '').trim().replace(/\s+/g, ' ').toLowerCase();
const tailorPasswordOf = t => t.password || t.code || '';
function chosenTailorPassword(raw) {
  const password = latinDigits(raw).trim();
  if (!password) return { error: 'اعمل للخياط كلمة مرور للدخول' };
  if (!/^[\p{L}\p{N}._-]{4,64}$/u.test(password))
    return { error: 'كلمة مرور الخياط حروف وأرقام، من 4 إلى 64، بلا مسافات' };
  return { password };
}
function tailorFromToken(req) {
  const t = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  if (!t) return null;
  const sess = workState().sessions.find(x => x.token_hash === sha(t));
  if (!sess) return null;
  const tailor = workTailorById(sess.tailor_id);
  return tailor && !tailor.disabled ? tailor : null;
}
// v36: ملف المقاسات برقم الفاتورة يروح للخياط مع القطعة.
// قائمة بيضاء صارمة: مقاسات وتفاصيل قطعة فقط — لا سعر ولا مدفوع
// ولا باقي ولا اسم زبونة ولا جوالها ولا ملاحظات، حتى لو أُرسلت.
const MEAS_KEYS = ['length','width','sleeve','neck','hip','chest','waist','shoulder'];
function cleanPieceFile(wb) {
  const meas = {};
  const raw = wb && typeof wb.measurements === 'object' && wb.measurements ? wb.measurements : {};
  for (const k of MEAS_KEYS) {
    const v = String(raw[k] == null ? '' : raw[k]).trim().slice(0, 20);
    if (v) meas[k] = v;
  }
  const invoice = String((wb && wb.invoice_no) || '').trim().slice(0, 20);
  // سعر شغل الخياط نفسه (أجرته على القطعة) — غير سعر الزبونة تماماً
  const tp = wb ? Number(String(wb.tailor_price == null ? '' : wb.tailor_price)
    .replace(/[٠-٩]/g, d => '٠١٢٣٤٥٦٧٨٩'.indexOf(d))) : NaN;
  return {
    ...(Number.isFinite(tp) && tp >= 0 && tp <= 1000000
      ? { tailor_price: Math.round(tp * 100) / 100 } : {}),
    ...(invoice ? { invoice_no: invoice } : {}),
    ...(Object.keys(meas).length ? { measurements: meas } : {}),
    ...(wb && wb.garment ? { garment: String(wb.garment).trim().slice(0, 60) } : {}),
    ...(wb && wb.fabric ? { fabric: String(wb.fabric).trim().slice(0, 80) } : {}),
    ...(wb && wb.design ? { design: String(wb.design).trim().slice(0, 300) } : {}),
    ...(wb && wb.delivery ? { delivery: String(wb.delivery).trim().slice(0, 30) } : {}),
  };
}
function pubPiece(p, withTailor) {
  const t = workTailorById(p.tailor_id);
  return { id: p.id, num: p.num, name: p.name, status: p.status,
    created: p.created, ready_at: p.ready_at || 0,
    received_at: p.received_at || 0,
    worked_by: t ? t.name : '',
    ...cleanPieceFile(p),
    ...(withTailor ? { tailor_id: p.tailor_id,
      tailor_name: t ? t.name : '' } : {}) };
}
// v37: ملف حساب لكل خياط استلم عملاً — سجل قطعه كلها (حتى بعد
// ما يستلمها المحل) بأرقام فواتيرها ومن اشتغلها وحالتها وتواريخها.
// بلا سعر الزبونة ولا اسمها ولا جوالها (pubPiece منقّاة أصلاً).
function tailorAccount(t) {
  const entries = workState().pieces
    .filter(p => p.tailor_id === t.id)
    .sort((x, y) => y.created - x.created)
    .map(p => pubPiece(p, true));
  const count = st => entries.filter(e => e.status === st).length;
  return { tailor_id: t.id, tailor_name: t.name, disabled: !!t.disabled,
    totals: { total: entries.length, working: count('working'),
      ready: count('ready'), received: count('received'),
      price_total: Math.round(entries.reduce((a, e) => a + (+e.tailor_price || 0), 0) * 100) / 100,
      price_received: Math.round(entries.filter(e => e.status === 'received')
        .reduce((a, e) => a + (+e.tailor_price || 0), 0) * 100) / 100,
      price_pending: Math.round(entries.filter(e => e.status !== 'received')
        .reduce((a, e) => a + (+e.tailor_price || 0), 0) * 100) / 100 },
    entries };
}
const workLoginHits = new Map();
function workLoginRateOk(req) {
  const ip = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() ||
    (req.socket && req.socket.remoteAddress) || 'unknown';
  const t = now(), hits = (workLoginHits.get(ip) || []).filter(x => t - x < 3600000);
  if (hits.length >= 20) { workLoginHits.set(ip, hits); return false; }
  hits.push(t); workLoginHits.set(ip, hits);
  if (workLoginHits.size > 1000)
    for (const [k, v] of workLoginHits)
      if (!v.some(x => t - x < 3600000)) workLoginHits.delete(k);
  return true;
}

const SW_JS = `
self.addEventListener('push', e => {
  let d = { title: 'دردشة الحطامي', body: 'عندك جديد', tag: 'alhatami', url: '/' };
  try { d = { ...d, ...e.data.json() }; } catch (_) {}
  e.waitUntil(self.registration.showNotification(d.title, {
    body: d.body, tag: d.tag, renotify: true,
    vibrate: [300, 120, 300, 120, 500],
    icon: '/icon.svg', badge: '/icon.svg',
    data: { url: d.url || '/' } }));
});
self.addEventListener('notificationclick', e => {
  e.notification.close();
  e.waitUntil(clients.matchAll({ type: 'window', includeUncontrolled: true })
    .then(list => {
      for (const c of list) if ('focus' in c) return c.focus();
      return clients.openWindow(e.notification.data.url || '/');
    }));
});
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(clients.claim()));
`;
const ICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 192 192">` +
  `<rect width="192" height="192" rx="40" fill="#075e54"/>` +
  `<text x="96" y="118" font-size="72" text-anchor="middle" fill="#ffffff">✦</text>` +
  `<text x="96" y="162" font-size="30" text-anchor="middle" fill="#ffffff">الحطامي</text></svg>`;

/* ---------------- calls signaling (in-memory, incl. group mesh) ---------------- */
const calls = new Map(), signals = [];
let signalSeq = Date.now() * 1000; // v39: لا يرجع للخلف بعد إعادة تشغيل السيرفر


const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  const P = url.pathname;
  try {

    /* v31: تطبيق المشغل (أصل appassets) ينادي الدخول ومسارات الشغل */
    if (P === '/api/login' || P.startsWith('/api/work/')) {
      res.setHeader('Access-Control-Allow-Origin', '*');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type');
      if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }
    }
    if (P === '/api/health')
      return send(res, 200, { ok: true, storage: storageKind, users: S.users.length,
        fcm_configured: fcmConfigured() });

    /* ---------- auth ---------- */
    if (req.method === 'POST' && P === '/api/register') {
      const b = await readBody(req);
      const name = String(b.name || '').trim();
      const phone = normPhone(b.phone, b.country) || null;
      const email = normEmail(b.email) || null;
      const username = normUsername(b.username) || null;
      const password = String(b.password || '');
      if (!name) return send(res, 400, { error: 'اكتب اسمك' });
      if (!phone && !email && !username)
        return send(res, 400, { error: 'اكتب رقم جوال أو بريد أو اسم مستخدم' });
      if (password.length < 8)
        return send(res, 400, { error: 'كلمة المرور 8 حروف أو أرقام على الأقل' });
      if (S.users.length >= MAX_USERS)
        return send(res, 403, { error: 'اكتمل عدد مستخدمي التجربة (' + MAX_USERS + ')' });
      for (const id of [phone, email, username].filter(Boolean))
        if (findByIdentifier(id, b.country))
          return send(res, 409, { error: 'هذا الرقم أو البريد أو اسم المستخدم مسجل من قبل، سجّل دخول' });
      const recovery = String(crypto.randomInt(1000000000, 9999999999));
      const user = { id: nextId(), name, phone, email, username,
        pass_hash: hashPassword(password), last_seen: now(), created: now(),
        pin_hash: '', airplane: 0, airplane_since: 0, hide_last_seen: 0, hide_avatar: 0,
        avatar: '', avatar_fx: '', recovery_hash: sha(recovery), theme: 'dark',
        about: '', hide_phone: 0, status_privacy: 'contacts', catalog: [] };
      S.users.push(user); claimOfficialAdmin(); save();
      return newSession(res, user, { recovery_code: recovery });
    }
    if (req.method === 'POST' && P === '/api/login') {
      const b = await readBody(req);
      // v29: جرّب كل حساب يطابق الرقم/المستخدم/البريد بأي صيغة،
      // وكلمة المرور تحسم أيهم صاحب الحساب. الخطأ واحد دائماً فلا
      // يُكشف هل الحساب موجود أصلاً.
      const user = findAllByIdentifier(String(b.identifier || ''), b.country, true)
        .find(u => verifyPasswordLoose(b.password, u.pass_hash));
      if (!user)
        return send(res, 401, { error: 'البيانات غلط: تأكد من الرقم (05... أو +9665...) ' +
          'أو اسم المستخدم أو البريد، ومن كلمة المرور، وحاول مرة ثانية' });
      if (user.pin_hash) {
        if (!b.pin) return send(res, 200, { need_pin: true });
        if (!verifyPasswordLoose(b.pin, user.pin_hash))
          return send(res, 401, { error: 'الرقم السري (التحقق بخطوتين) غلط' });
      }
      return newSession(res, user);
    }
    /* v28: رمز استعادة مؤقت من شاشة الدخول (6 أرقام، 10 دقائق، مرة واحدة).
       يظهر داخل التطبيق فقط على جهاز سبق دخول هذا الحساب منه (جهاز موثوق
       أو جلسة قائمة في الكوكي) — من جهاز غريب لا يظهر أبداً، والرد واحد
       سواء وُجد الحساب أم لا حتى لا يُكشف وجوده. بلا SMS/بريد حقيقي لا
       توجد طريقة آمنة لإظهاره لجهاز لم يدخل الحساب من قبل؛ عندها يبقى
       رمز الاستعادة الدائم (10 أرقام) الذي ظهر عند إنشاء الحساب. */
    if (req.method === 'POST' && P === '/api/recovery-code') {
      const b = await readBody(req);
      const proof = (await auth(req, false)) || trustedDeviceUser(req);
      const user = proof && findAllByIdentifier(
        String(b.identifier || ''), b.country, true).find(u => u.id === proof.id);
      if (!user)
        return send(res, 403, { error: 'الرمز المؤقت يظهر بس على جوال سبق دخول حسابك منه. ' +
          'جرّب من جوالك اللي كنت تدخل منه، أو اكتب رمز الاستعادة (10 أرقام).' });
      const prev = S.pwCodes[user.id];
      if (prev && prev.issued && now() - prev.issued < 60000)
        return send(res, 429, { error: 'انتظر دقيقة ثم اطلب رمزاً جديداً' });
      const code = String(crypto.randomInt(100000, 999999));
      S.pwCodes[user.id] = { code: sha(code), expires: now() + 10 * 60000,
        issued: now(), attempts: 0, via: 'recovery' };
      save();
      return send(res, 200, { code, expires_minutes: 10,
        note: 'رمز مؤقت يظهر على جهازك الموثوق بس، صالح 10 دقائق ومرة واحدة. لا ترسله لأحد.' });
    }
    /* v30: طلب رمز الاستعادة بالبريد. الرد العام واحد دائماً (200) سواء
       وُجد الحساب أم لا، وفيه بريد محفوظ أم لا، وBrevo مضبوط أم لا،
       فلا يُكشف وجود حساب ولا بريده ولا الرمز. الرمز (6 أرقام، 10 دقائق،
       مرة واحدة، 5 محاولات) يروح لبريد الحساب المحفوظ فقط، ويُحفظ
       تجزئته فقط في emailPwCodes. إعادة الإرسال بعد دقيقة، وبحد
       5 رسائل للحساب في الساعة. */
    if (req.method === 'POST' && P === '/api/forgot-password') {
      const b = await readBody(req);
      const generic = { ok: true, message: 'إذا كان الحساب موجوداً وفيه ' +
        'بريد محفوظ، بيوصلك رمز من 6 أرقام على بريدك المحفوظ خلال دقائق. ' +
        'شيّك البريد والرسائل غير المرغوبة؛ الرمز صالح 10 دقائق.' };
      try {
        const user = forgotRateOk(req) && brevoConfig() &&
          findAllByIdentifier(String(b.identifier || ''), b.country, true)
            .find(u => u.email && EMAIL_RE.test(normEmail(u.email)));
        if (user) {
          S.emailPwCodes = S.emailPwCodes || {};
          const prev = S.emailPwCodes[user.id];
          const inWindow = prev && prev.send_window &&
            now() - prev.send_window < 3600000;
          const cooled = !prev || !prev.issued || now() - prev.issued >= 60000;
          const underCap = !inWindow || (prev.send_count || 0) < 5;
          if (cooled && underCap) {
            const code = String(crypto.randomInt(100000, 1000000));
            S.emailPwCodes[user.id] = { code: sha(code),
              expires: now() + 10 * 60000, issued: now(), attempts: 0,
              via: 'email', send_window: inWindow ? prev.send_window : now(),
              send_count: (inWindow ? (prev.send_count || 0) : 0) + 1 };
            save();
            const sent = await sendBrevoResetCode(normEmail(user.email), code);
            if (!sent) { // ما وصل بريد: أبطل الرمز حتى لا يُخمَّن
              delete S.emailPwCodes[user.id]; save();
            }
          }
        }
      } catch (e) { console.error('forgot-password', e && e.name || 'error'); }
      return send(res, 200, generic);
    }
    if (req.method === 'POST' && P === '/api/reset-password') {
      const b = await readBody(req);
      const given = latinDigits(b.recovery).trim();
      let user = null, ok = false;
      for (const cand of findAllByIdentifier(
          String(b.identifier || ''), b.country, true)) {
        if (cand.recovery_hash && sha(given) === cand.recovery_hash) {
          user = cand; ok = true; break;
        }
        // v28 رمز الجهاز الموثوق، وv30 رمز البريد: كل واحد 6 أرقام
        // و10 دقائق ومرة واحدة و5 محاولات، ويُحفظ تجزئته فقط.
        const recs = [[S.pwCodes, S.pwCodes[cand.id]],
          [S.emailPwCodes || {}, (S.emailPwCodes || {})[cand.id]]]
          .filter(([, rec]) => rec);
        if (recs.some(([, rec]) =>
            rec.expires >= now() && sha(given) === rec.code)) {
          user = cand; ok = true; break;
        }
        for (const [map, rec] of recs) { // محاولات محدودة حتى لا يُخمَّن
          rec.attempts = (rec.attempts || 0) + 1;
          if (rec.attempts >= 5 || rec.expires < now()) delete map[cand.id];
          save();
        }
      }
      if (!ok) return send(res, 401, { error: 'الرمز غلط أو انتهى، اطلب رمزاً مؤقتاً جديداً أو اكتب رمز الاستعادة (10 أرقام)' });
      if (String(b.password || '').length < 8)
        return send(res, 400, { error: 'كلمة المرور 8 على الأقل' });
      user.pass_hash = hashPassword(String(b.password));
      user.pin_hash = ''; // الاستعادة تطفئ التحقق بخطوتين
      delete S.pwCodes[user.id]; // الرمز المؤقت مرة واحدة بس
      if (S.emailPwCodes) delete S.emailPwCodes[user.id]; // ورمز البريد كذلك
      S.sessions = S.sessions.filter(s => s.user_id !== user.id);
      // رمز استعادة دائم جديد يظهر مرة واحدة، والقديم يبطل
      const recovery = String(crypto.randomInt(1000000000, 9999999999));
      user.recovery_hash = sha(recovery);
      save();
      return newSession(res, user, { recovery_code: recovery });
    }


    /* ---------- فحص إشعارات التطبيق المثبت (APK) ----------
       خدمة أندرويد الأمامية تفحص كل ثوانٍ بكوكي الجلسة، فتصل الرسالة
       والمكالمة بإشعار نظام ورنة والتطبيق مسكّر، دون كروم ودون Push. */
    if (P === '/api/notify-check' && req.method === 'GET') {
      const meN = await auth(req, false);
      if (!meN) return send(res, 401, { error: 'سجّل دخول أولاً' });
      if (meN.airplane) return send(res, 200,
        { unread: 0, latest: null, incoming_call: null, airplane: true });
      const t = now();
      const unreadMsgs = S.messages.filter(m => m.from !== meN.id && !m.deleted &&
        !(m.read_by || []).includes(meN.id) && msgVisible(m, meN.id) &&
        // تخصّني: فردية لي، أو مجموعة أنا فيها، أو قناة أتابعها
        ((m.to === meN.id && !m.group_id && !m.channel) ||
         (m.group_id && (S.groups.find(g => g.id === m.group_id) || { members: [] })
           .members.includes(meN.id)) ||
         (m.channel && S.follows.includes(meN.id))) &&
        !(S.chatState[meN.id + ':' + chatKeyOf(m, meN.id)] || {}).muted &&
        !isBlocked(meN.id, m.from));
      // v19: فحص جوال المستلم = الرسالة وصلت جهازه (✓✓ رمادية قبل القراءة)
      let dChanged = false;
      for (const m of unreadMsgs)
        if (!(m.delivered_by || []).includes(meN.id)) {
          (m.delivered_by = m.delivered_by || []).push(meN.id); dChanged = true; }
      if (dChanged) save();
      const last = unreadMsgs[unreadMsgs.length - 1];
      const key = last ? chatKeyOf(last, meN.id) : '';
      const title = !last ? '' : last.channel ? '📢 قناة الحطامي'
        : last.group_id
          ? ((S.groups.find(g => g.id === last.group_id) || {}).name || 'مجموعة') +
            ' — ' + ((userById(last.from) || {}).name || '')
          : ((userById(last.from) || {}).name || 'دردشة الحطامي');
      let incoming = null;
      for (const c of calls.values()) {
        if (c.status === 'ringing' && c.from !== meN.id &&
            c.participants.includes(meN.id) &&
            !c.accepted.includes(meN.id) && !c.rejected.includes(meN.id) &&
            t - c.created < 120000) {
          incoming = { id: c.id, from_name: c.fromName, kind: c.kind,
            group_id: c.group_id || 0, created: c.created };
          break;
        }
      }
      return send(res, 200, { unread: unreadMsgs.length,
        latest: last ? { id: last.id, title,
          body: kindLabel(last).slice(0, 120), created: last.created, key } : null,
        incoming_call: incoming, server_time: t });
    }


    /* ---------- v34 شغل الخياطة: المحل والخياط ---------- */
    if (P.startsWith('/api/work/')) {
      const W = workState();
      const wb = req.method === 'POST' ? await readBody(req) : {};
      // دخول الخياط باسمه وكلمة مروره (بلا رقم جوال)
      if (req.method === 'POST' && P === '/api/work/tailor-login') {
        if (!workLoginRateOk(req))
          return send(res, 429, { error: 'محاولات كثيرة، انتظر شوي وحاول مرة ثانية' });
        const nameKey = tailorNameKey(wb.name);
        const password = latinDigits(wb.password).trim();
        const tailor = nameKey && password
          ? W.tailors.find(t => !t.disabled && tailorNameKey(t.name) === nameKey &&
              tailorPasswordOf(t) === password) : null;
        if (!tailor)
          return send(res, 401, { error: 'الاسم أو كلمة المرور غلط، تأكد وحاول مرة ثانية' });
        const token = crypto.randomBytes(32).toString('hex');
        W.sessions.push({ token_hash: sha(token), tailor_id: tailor.id, created: now() });
        const mine = W.sessions.filter(x => x.tailor_id === tailor.id);
        if (mine.length > 5) {
          const drop = new Set(mine.slice(0, mine.length - 5).map(x => x.token_hash));
          W.sessions = W.sessions.filter(x => !drop.has(x.token_hash));
        }
        save();
        return send(res, 200, { token, tailor: { id: tailor.id, name: tailor.name } });
      }
      // مسارات الخياط: قطعه وحده
      if (P === '/api/work/my-pieces' || P === '/api/work/my-account' ||
          P === '/api/work/pieces/ready' || P === '/api/work/tailor-logout') {
        const tailor = tailorFromToken(req);
        if (!tailor) return send(res, 401, { error: 'ادخل باسمك وكلمة مرورك أولاً' });
        if (P === '/api/work/my-pieces' && req.method === 'GET') {
          const pieces = W.pieces
            .filter(p => p.tailor_id === tailor.id && p.status !== 'received')
            .sort((x, y) => x.created - y.created)
            .map(p => pubPiece(p, false));
          return send(res, 200, { tailor: { id: tailor.id, name: tailor.name }, pieces });
        }
        if (P === '/api/work/my-account' && req.method === 'GET') {
          // ملف حساب الخياط وحده: قطعه كلها حتى المستلمة، بلا سعر/زبونة
          return send(res, 200, { tailor: { id: tailor.id, name: tailor.name },
            account: tailorAccount(tailor) });
        }
        if (P === '/api/work/pieces/ready' && req.method === 'POST') {
          const piece = W.pieces.find(p => p.id === +wb.id);
          if (!piece || piece.tailor_id !== tailor.id)
            return send(res, 404, { error: 'القطعة غير موجودة عندك' });
          if (piece.status === 'working') {
            piece.status = 'ready'; piece.ready_at = now(); save();
            pushNotify([...new Set([adminId(), +W.owner_id].filter(Boolean))],
              'مشغل الحطامي ✂️',
              'القطعة رقم ' + piece.num + ' اسمها ' + piece.name + ' جاهزة' +
              (piece.invoice_no ? ' — فاتورة رقم ' + piece.invoice_no : ''),
              'work-ready-' + piece.id, false, { type: 'work' });
          }
          return send(res, 200, { ok: true, piece: pubPiece(piece, false) });
        }
        if (P === '/api/work/tailor-logout' && req.method === 'POST') {
          const t = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
          W.sessions = W.sessions.filter(x => x.token_hash !== sha(t));
          save();
          return send(res, 200, { ok: true });
        }
        return send(res, 404, { error: 'غير موجود' });
      }
      // مسارات المحل: صاحب المحل المثبّت أو مدير الدردشة (v35)
      const mgr = await auth(req);
      if (!mgr) return send(res, 401, { error: 'سجّل دخول بحساب الدردشة أولاً' });
      if (!canShop(mgr, W))
        return send(res, 403, { error: 'شغل الخياطة لصاحب المحل فقط، ادخل بحسابك اللي ثبّتّ به المحل أول مرة' });
      if (P === '/api/work/tailors' && req.method === 'GET') {
        const tailors = W.tailors.map(t => ({ id: t.id, name: t.name,
          password: tailorPasswordOf(t), created: t.created, disabled: !!t.disabled,
          total: W.pieces.filter(p => p.tailor_id === t.id).length,
          working: W.pieces.filter(p => p.tailor_id === t.id && p.status === 'working').length,
          ready: W.pieces.filter(p => p.tailor_id === t.id && p.status === 'ready').length,
          received: W.pieces.filter(p => p.tailor_id === t.id && p.status === 'received').length }));
        return send(res, 200, { tailors });
      }
      // v37: ملفات حساب الخياطين كلها للمدير وحده
      if (P === '/api/work/accounts' && req.method === 'GET') {
        return send(res, 200, { accounts: W.tailors.map(t => tailorAccount(t)) });
      }
      if (P === '/api/work/tailors' && req.method === 'POST') {
        const name = String(wb.name || '').trim().replace(/\s+/g, ' ').slice(0, 60);
        if (!name) return send(res, 400, { error: 'اكتب اسم الخياط' });
        if (W.tailors.some(t => tailorNameKey(t.name) === tailorNameKey(name)))
          return send(res, 400, { error: 'في خياط بنفس الاسم، اكتب اسمه كاملاً ليمتاز' });
        const chosen = chosenTailorPassword(wb.password);
        if (chosen.error) return send(res, 400, { error: chosen.error });
        const tailor = { id: nextId(), name, password: chosen.password,
          created: now(), disabled: 0 };
        W.tailors.push(tailor); save();
        return send(res, 200, { tailor: { id: tailor.id, name },
          password: chosen.password });
      }
      if (P === '/api/work/tailors/reset-code' && req.method === 'POST') {
        const tailor = workTailorById(wb.id);
        if (!tailor) return send(res, 404, { error: 'الخياط غير موجود' });
        const chosen = chosenTailorPassword(wb.password);
        if (chosen.error) return send(res, 400, { error: chosen.error });
        tailor.password = chosen.password; delete tailor.code;
        delete tailor.code_hash; tailor.disabled = 0;
        W.sessions = W.sessions.filter(x => x.tailor_id !== tailor.id);
        save();
        return send(res, 200, { tailor: { id: tailor.id, name: tailor.name },
          password: chosen.password });
      }
      if (P === '/api/work/tailors/disable' && req.method === 'POST') {
        const tailor = workTailorById(wb.id);
        if (!tailor) return send(res, 404, { error: 'الخياط غير موجود' });
        tailor.disabled = wb.disabled ? 1 : 0;
        if (tailor.disabled)
          W.sessions = W.sessions.filter(x => x.tailor_id !== tailor.id);
        save();
        return send(res, 200, { ok: true, disabled: !!tailor.disabled });
      }
      if (P === '/api/work/pieces' && req.method === 'GET') {
        const pieces = [...W.pieces]
          .sort((x, y) => y.created - x.created)
          .map(p => pubPiece(p, true));
        return send(res, 200, { pieces });
      }
      if (P === '/api/work/pieces' && req.method === 'POST') {
        const num = String(wb.num || wb.invoice_no || '').trim().slice(0, 20);
        const name = String(wb.name || '').trim().slice(0, 80);
        const tailor = workTailorById(wb.tailor_id);
        if (!num) return send(res, 400, { error: 'اكتب رقم القطعة' });
        if (!name) return send(res, 400, { error: 'اكتب اسم القطعة' });
        if (!tailor || tailor.disabled)
          return send(res, 400, { error: 'اختر خياطاً شغالاً' });
        if (wb.tailor_price != null && wb.tailor_price !== '' &&
            !('tailor_price' in cleanPieceFile(wb)))
          return send(res, 400, { error: 'سعر شغل الخياط رقم صحيح بالريال' });
        const piece = { id: nextId(), num, name, tailor_id: tailor.id,
          ...cleanPieceFile(wb),
          status: 'working', created: now(), ready_at: 0, received_at: 0 };
        W.pieces.push(piece); save();
        return send(res, 200, { piece: pubPiece(piece, true) });
      }
      // تحديد/تغيير سعر شغل الخياط على قطعة موجودة (المدير وحده)
      if (P === '/api/work/pieces/price' && req.method === 'POST') {
        const piece = W.pieces.find(p => p.id === +wb.id);
        if (!piece) return send(res, 404, { error: 'القطعة غير موجودة' });
        const clean = cleanPieceFile(wb);
        if (!('tailor_price' in clean))
          return send(res, 400, { error: 'اكتب سعر شغل الخياط رقماً بالريال' });
        piece.tailor_price = clean.tailor_price; save();
        return send(res, 200, { ok: true, piece: pubPiece(piece, true) });
      }
      if (P === '/api/work/pieces/received' && req.method === 'POST') {
        const piece = W.pieces.find(p => p.id === +wb.id);
        if (!piece) return send(res, 404, { error: 'القطعة غير موجودة' });
        piece.status = 'received'; piece.received_at = now(); save();
        return send(res, 200, { ok: true, piece: pubPiece(piece, true) });
      }
      if (P === '/api/work/pieces/delete' && req.method === 'POST') {
        const before = W.pieces.length;
        W.pieces = W.pieces.filter(p => p.id !== +wb.id);
        if (W.pieces.length === before)
          return send(res, 404, { error: 'القطعة غير موجودة' });
        save();
        return send(res, 200, { ok: true });
      }
      return send(res, 404, { error: 'غير موجود' });
    }

    const me = await auth(req);
    if (P.startsWith('/api/') && !me) return send(res, 401, { error: 'سجّل دخول أولاً' });
    const b = req.method === 'POST' ? await readBody(req) : {};

    if (P === '/api/me') return send(res, 200, { user: { ...publicUser(me, me.id),
      airplane: !!me.airplane, hide_last_seen: !!me.hide_last_seen,
      show_avatar: !me.hide_avatar, hide_avatar: !!me.hide_avatar,
      has_pin: !!me.pin_hash, theme: me.theme || 'dark' } });

    /* v48: تنزيل وسائط رسالة (صورة/فيديو/صوت/ملف) كملف حقيقي:
       للمشاركين في المحادثة فقط، لا عرض مرة واحدة، مع Range حتى
       يشتغل الفيديو ويتقدّم، وdl=1 للتنزيل والحفظ في المعرض. */
    if (P === '/api/message/media' && req.method === 'GET') {
      const m = S.messages.find(x => x.id === +url.searchParams.get('id'));
      const member = m && (m.from === me.id || m.to === me.id || m.channel ||
        (m.group_id && (S.groups.find(g => g.id === m.group_id) ||
          { members: [] }).members.includes(me.id)));
      if (!m || m.deleted || !member || !msgVisible(m, me.id) ||
          (m.data && m.data.view_once) ||
          !['image','video','voice','file'].includes(m.kind))
        return send(res, 404, { error: 'الوسائط غير موجودة' });
      const mm = String((m.data || {}).url || '')
        .match(/^data:([^;,]+)?(;base64)?,([\s\S]*)$/);
      if (!mm) return send(res, 404, { error: 'الوسائط غير موجودة' });
      const mime = mm[1] || 'application/octet-stream';
      const buf = mm[2] ? Buffer.from(mm[3], 'base64')
        : Buffer.from(decodeURIComponent(mm[3]), 'utf8');
      const ext = ({ 'image/jpeg':'.jpg','image/png':'.png','image/gif':'.gif',
        'image/webp':'.webp','video/mp4':'.mp4','video/webm':'.webm',
        'video/quicktime':'.mov','audio/webm':'.webm','audio/ogg':'.ogg',
        'audio/mpeg':'.mp3','audio/mp4':'.m4a' })[mime] || '';
      let name = String((m.data || {}).name || '').replace(/[\\/:*?"<>|]/g, '_');
      if (!name) name = 'yaman-you-' + m.id + ext;
      else if (ext && !name.toLowerCase().endsWith(ext) &&
          m.kind !== 'file') name += ext;
      const dl = url.searchParams.get('dl') === '1';
      const headers = { 'Content-Type': mime,
        'Accept-Ranges': 'bytes',
        'Cache-Control': 'private, max-age=86400',
        'Content-Disposition': (dl ? 'attachment' : 'inline') +
          '; filename*=UTF-8\'\'' + encodeURIComponent(name) };
      const range = String(req.headers.range || '')
        .match(/^bytes=(\d*)-(\d*)$/);
      if (range && (range[1] || range[2])) {
        let start = range[1] ? +range[1] : 0;
        let end = range[2] ? +range[2] : buf.length - 1;
        if (!range[1]) { start = Math.max(0, buf.length - (+range[2] || 0));
          end = buf.length - 1; }
        if (start > end || start >= buf.length) {
          res.writeHead(416, { 'Content-Range': 'bytes */' + buf.length });
          return res.end(); }
        end = Math.min(end, buf.length - 1);
        res.writeHead(206, { ...headers,
          'Content-Range': 'bytes ' + start + '-' + end + '/' + buf.length,
          'Content-Length': end - start + 1 });
        return res.end(buf.subarray(start, end + 1));
      }
      res.writeHead(200, { ...headers, 'Content-Length': buf.length });
      return res.end(buf);
    }

    /* v19 حضور صادق: نبضة كل 5 ثوانٍ والتطبيق ظاهر، و«غير متصل» فوراً
       عند إخفائه/إغلاقه، فلا يبقى «متصل الآن» وهو مسكّر. */
    if (P === '/api/presence' && req.method === 'POST') {
      if (b.online === false) { me.last_seen = now() - ONLINE_MS - 1000; bump(); }
      else me.last_seen = now();
      return send(res, 200, { ok: true, online: b.online !== false });
    }
    /* v19 انتظار طويل: يبقى الطلب مفتوحاً حتى يحدث تغيير (رسالة/مكالمة/
       قراءة/كتابة/حضور) أو 20 ثانية، فيحدّث الجوال فوراً. */
    if (P === '/api/wait' && req.method === 'POST') {
      const since = +b.since || 0;
      if (since && since < stateVersion)
        return send(res, 200, { version: stateVersion, changed: true });
      return await new Promise(resolve => {
        const w = { t: null, done: () => { cleanup();
          send(res, 200, { version: stateVersion, changed: true }); resolve(); } };
        const cleanup = () => { waiters.delete(w); clearTimeout(w.t); };
        w.t = setTimeout(() => { cleanup();
          send(res, 200, { version: stateVersion, changed: false }); resolve(); }, 20000);
        waiters.add(w);
        req.on('close', () => { cleanup(); resolve(); });
      });
    }

    if (P === '/api/profile' && req.method === 'POST') {
      if (b.name) me.name = String(b.name).trim().slice(0, 60);
      if (b.username !== undefined) {
        const un = normUsername(b.username) || null;
        if (un && S.users.some(u => u.id !== me.id &&
            normUsername(u.username) === un))
          return send(res, 409, { error: 'اسم المستخدم مستخدم من قبل' });
        me.username = un;
      }
      if (b.phone !== undefined) {
        // v29: يُحفظ الرقم دولياً موحداً، ولا يأخذ رقم حساب ثانٍ
        const ph = normPhone(b.phone, b.country) || null;
        if (ph && S.users.some(u => u.id !== me.id &&
            phoneMatches(u.phone, ph, b.country, false)))
          return send(res, 409, { error: 'هذا الرقم مسجل لحساب ثانٍ' });
        me.phone = ph;
      }
      if (b.email !== undefined) {
        const em = normEmail(b.email) || null;
        if (em && S.users.some(u => u.id !== me.id && normEmail(u.email) === em))
          return send(res, 409, { error: 'هذا البريد مسجل لحساب ثانٍ' });
        me.email = em;
      }
      if (b.avatar !== undefined) me.avatar = String(b.avatar).slice(0, 300000);
      if (b.avatar_fx !== undefined) // v26: حركة الصورة من قائمة ثابتة بس
        me.avatar_fx = ['shine','pulse','ring','wave'].includes(b.avatar_fx) ? b.avatar_fx : '';
      if (b.hide_last_seen !== undefined) me.hide_last_seen = b.hide_last_seen ? 1 : 0;
      if (b.show_avatar !== undefined) me.hide_avatar = b.show_avatar ? 0 : 1;
      if (b.hide_avatar !== undefined) me.hide_avatar = b.hide_avatar ? 1 : 0;
      if (b.theme) me.theme = b.theme === 'light' ? 'light' : 'dark';
      // v43: حول / إخفاء الرقم / خصوصية الحالة
      if (b.about !== undefined) me.about = String(b.about || '').slice(0, 140);
      if (b.hide_phone !== undefined) me.hide_phone = b.hide_phone ? 1 : 0;
      if (b.status_privacy !== undefined)
        me.status_privacy = ['all', 'contacts', 'none'].includes(b.status_privacy)
          ? b.status_privacy : 'contacts';
      save();
      return send(res, 200, { user: publicUser(me, me.id) });
    }
    if (P === '/api/airplane' && req.method === 'POST') {
      me.airplane = b.on ? 1 : 0;
      me.airplane_since = b.on ? now() : 0;
      save();
      return send(res, 200, { airplane: !!me.airplane });
    }
    if (P === '/api/pin' && req.method === 'POST') {
      if (!verifyPassword(String(b.password || ''), me.pass_hash))
        return send(res, 401, { error: 'كلمة المرور غلط' });
      if (b.pin) {
        if (!/^\d{6}$/.test(String(b.pin)))
          return send(res, 400, { error: 'الرقم السري 6 أرقام' });
        me.pin_hash = hashPassword(String(b.pin));
      } else me.pin_hash = '';
      save();
      return send(res, 200, { has_pin: !!me.pin_hash });
    }
    if (P === '/api/password-code' && req.method === 'POST') {
      const code = String(crypto.randomInt(100000, 999999));
      S.pwCodes[me.id] = { code: sha(code), expires: now() + 10 * 60000 };
      save();
      // تجربة: لا SMS/واتساب حقيقي، الكود يظهر داخل التطبيق
      return send(res, 200, { code, note: 'كود تجريبي يظهر داخل التطبيق، صالح 10 دقائق' });
    }
    if (P === '/api/change-password' && req.method === 'POST') {
      const rec = S.pwCodes[me.id];
      if (!rec || rec.expires < now() || sha(String(b.code || '')) !== rec.code)
        return send(res, 401, { error: 'الكود غلط أو انتهى، اطلب كوداً جديداً' });
      if (String(b.password || '').length < 8)
        return send(res, 400, { error: 'كلمة المرور 8 على الأقل' });
      me.pass_hash = hashPassword(String(b.password));
      delete S.pwCodes[me.id];
      const cur = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
      S.sessions = S.sessions.filter(s => s.user_id !== me.id || s.token_hash === sha(cur));
      save();
      return send(res, 200, { ok: true });
    }
    if (P === '/api/sessions') {
      const mine = S.sessions.filter(s => s.user_id === me.id);
      return send(res, 200, { count: mine.length });
    }
    if (P === '/api/logout-others' && req.method === 'POST') {
      const cur = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
      S.sessions = S.sessions.filter(s => s.user_id !== me.id || s.token_hash === sha(cur));
      save();
      return send(res, 200, { ok: true });
    }

    /* ---------- صفحة المدير: صاحب التطبيق فقط (انظر adminId) ----------
       عدد المسجلين وأسماؤهم واسم المستخدم وتاريخ التسجيل وآخر ظهور،
       بلا أرقام هواتف أو بريد أو كلمات مرور أو رموز. */
    if (P === '/api/admin/users' && req.method === 'GET') {
      if (me.id !== adminId())
        return send(res, 403, { error: 'صفحة المدير لصاحب التطبيق فقط' });
      const users = [...S.users]
        .sort((x, y) => (+x.created || 0) - (+y.created || 0) || x.id - y.id)
        .map(u => ({ id: u.id, name: u.name, username: u.username || null,
          created: +u.created || 0, last_seen: +u.last_seen || 0,
          online: now() - (+u.last_seen || 0) < ONLINE_MS && !u.airplane,
          is_admin: u.id === adminId() }));
      return send(res, 200, { count: users.length, users,
        reports: (S.reports || []).slice(-50).reverse().map(r => ({
          from_name: (userById(r.from) || {}).name || '',
          about_name: (userById(r.about) || {}).name || '',
          reason: r.reason, created: r.created })) });
    }

    /* ---------- فريق الدعم: مدخله في الإعدادات فقط (v16) ----------
       اسم المدير يظهر للناس كما هو بلا لاحقة «(فريق الدعم)» في قائمة
       المحادثات أو أي مكان؛ من يحتاج مساعدة يفتح الإعدادات ويضغط
       «فريق الدعم» فيُفتح له كلامه مع صاحب التطبيق. لا رقم ولا بريد. */
    if (P === '/api/support/open' && req.method === 'POST') {
      const admin = userById(adminId());
      if (!admin) return send(res, 404, { error: 'فريق الدعم غير متاح بعد' });
      if (me.id === admin.id)
        return send(res, 200, { ok: true, is_admin: true,
          user: publicUser(admin, me.id) });
      S.contacts = S.contacts || [];
      if (!isContact(me.id, admin.id))
        S.contacts.push({ owner: me.id, contact: admin.id,
          source: 'support', created: now() });
      save();
      return send(res, 200, { ok: true, is_admin: false,
        key: 'u' + admin.id, user: publicUser(admin, me.id) });
    }

    /* v20: تفاصيل تسجيل الطرف الثاني (الرقم واسم المستخدم) عند الضغط
       على اسمه داخل المحادثة — لصاحب المحادثة فقط: لازم يعرفه (أضافه
       أو بينهما محادثة)، ولا تطلع لباقي المسجلين ولا في أي قائمة */
    if (P === '/api/peer-info') {
      const key = String(url.searchParams.get('key') || '');
      const other = key.startsWith('u') ? userById(+key.slice(1)) : null;
      if (!other || other.id === me.id || !isKnown(me.id, other.id))
        return send(res, 404, { error: 'تفاصيل هذا المستخدم غير متاحة' });
      return send(res, 200, { user: { ...publicUser(other, me.id),
        // v43: من أطفأ إظهار رقمه لا يطلع رقمه حتى لصاحب المحادثة
        phone: other.hide_phone ? null : (other.phone || null),
        username: other.username || null,
        catalog_count: (other.catalog || []).length,
        created: +other.created || 0 } });
    }

    /* ---------- users / chats list ---------- */
    if (P === '/api/users') {
      const q = String(url.searchParams.get('q') || '').trim();
      let list;
      if (q) { // بحث دقيق برقم الهاتف أو اسم المستخدم كاملاً فقط
        const found = exactLookup(q);
        list = found && found.id !== me.id ? [found] : [];
      } else {
        list = S.users.filter(u => u.id !== me.id && isKnown(me.id, u.id));
      }
      return send(res, 200, { users: list.map(u => ({ ...publicUser(u, me.id),
        blocked: isBlocked(me.id, u.id), known: isKnown(me.id, u.id) })) });
    }
    if (P === '/api/contacts/add' && req.method === 'POST') {
      const q = String(b.query || '').trim();
      if (!q) return send(res, 400, { error: 'اكتب رقم الهاتف كاملاً مع مفتاح الدولة أو اسم المستخدم' });
      const found = exactLookup(q);
      if (!found) return send(res, 404,
        { error: 'ما وجدت حساباً بهذا الرقم أو اسم المستخدم. تأكد أنه كامل ومسجل في التطبيق' });
      if (found.id === me.id) return send(res, 400, { error: 'هذا حسابك أنت' });
      S.contacts = S.contacts || [];
      if (!isContact(me.id, found.id))
        S.contacts.push({ owner: me.id, contact: found.id, created: now() });
      save();
      return send(res, 200, { user: publicUser(found, me.id), key: 'u' + found.id });
    }
    if (P === '/api/contacts/sync' && req.method === 'POST') {
      /* خصوصية المزامنة: الأرقام المرسلة تُطابق في الذاكرة فقط.
         لا تُحفظ جهات غير المسجلين أبداً، ولا يُضاف الاتجاه العكسي:
         من رقمه عندك يطلع عندك، وأنت ما تطلع عنده إلا إذا رقمك محفوظ عنده
         وزامَن هو، أو بدأتما محادثة. من حُذف رقمه من جوالك يختفي من معارف
         المزامنة (الإضافة اليدوية والمحادثات تبقى). */
      const phones = Array.isArray(b.phones) ? b.phones.slice(0, 2000) : null;
      if (!phones) return send(res, 400, { error: 'أرسل أرقام جهات الاتصال للمزامنة' });
      const wanted = new Set();
      for (const raw of phones)
        for (const cand of phoneCandidates(raw, me)) wanted.add(cand);
      const matched = S.users.filter(u => u.id !== me.id && u.phone &&
        wanted.has(u.phone) && !isBlocked(me.id, u.id));
      const matchedIds = new Set(matched.map(u => u.id));
      S.contacts = (S.contacts || []).filter(c =>
        !(c.owner === me.id && c.source === 'phonebook' && !matchedIds.has(c.contact)));
      let added = 0;
      for (const u of matched) {
        if (!isContact(me.id, u.id)) {
          S.contacts.push({ owner: me.id, contact: u.id, source: 'phonebook', created: now() });
          added++;
        }
      }
      save();
      return send(res, 200, { ok: true, matched: matched.length, added,
        users: matched.map(u => publicUser(u, me.id)) });
    }
    if (P === '/api/chats') {
      // v19: جلب قائمة المحادثات = الرسائل وصلت هذا الجهاز
      let dChanged = false;
      for (const m of S.messages)
        if (m.from !== me.id && msgVisible(m, me.id) &&
            !(m.delivered_by || []).includes(me.id) &&
            ((m.to === me.id && !m.group_id && !m.channel) ||
             (m.group_id && (S.groups.find(g => g.id === m.group_id) || { members: [] })
               .members.includes(me.id)) ||
             (m.channel && S.follows.includes(me.id)))) {
          (m.delivered_by = m.delivered_by || []).push(me.id); dChanged = true; }
      if (dChanged) save();
      const state = k => S.chatState[me.id + ':' + k] || {};
      const unreadFor = key => S.messages.filter(m => inChat(m, me.id, key) &&
        m.from !== me.id && !(m.read_by || []).includes(me.id) &&
        msgVisible(m, me.id)).length;
      const lastFor = key => {
        const ms = S.messages.filter(m => inChat(m, me.id, key) && msgVisible(m, me.id));
        const m = ms[ms.length - 1];
        return m ? { body: m.deleted ? '🚫 حُذفت رسالة' : kindLabel(m),
          created: m.created, from_me: m.from === me.id,
          read: (m.read_by || []).length > 0,
          delivered: (m.delivered_by || []).length > 0 || (m.read_by || []).length > 0,
          from_name: (userById(m.from) || {}).name || '' } : null;
      };
      const chats = [];
      chats.push({ key: 'self', type: 'self', avatar: '💾', name: 'مراسلة نفسي (المحفوظة)',
        unread: 0, last: lastFor('self'), ...state('self') });
      chats.push({ key: 'channel', type: 'channel', avatar: '📢', name: 'قناة الحطامي',
        unread: unreadFor('channel'), last: lastFor('channel'),
        following: S.follows.includes(me.id), ...state('channel') });
      for (const u of S.users.filter(u => u.id !== me.id && isKnown(me.id, u.id))) {
        const key = 'u' + u.id;
        chats.push({ key, type: 'user', user: publicUser(u, me.id),
          name: u.name,
          unread: unreadFor(key), last: lastFor(key),
          blocked: isBlocked(me.id, u.id), ...state(key) });
      }
      for (const g of S.groups.filter(g => g.members.includes(me.id))) {
        const key = 'g' + g.id;
        chats.push({ key, type: 'group', group: { id: g.id, name: g.name,
          members: g.members, owner: g.owner, community: !!g.community,
          desc: g.desc || '', avatar: g.avatar || '',
          admins: g.admins || [g.owner], invite_code: g.invite_code || '' },
          avatar: g.avatar || (g.community ? '🌐' : '👥'), name: g.name,
          unread: unreadFor(key), last: lastFor(key), ...state(key) });
      }
      chats.sort((x, y) => (y.pinned ? 1 : 0) - (x.pinned ? 1 : 0) ||
        ((y.last || {}).created || 0) - ((x.last || {}).created || 0));
      return send(res, 200, { chats, me: publicUser(me, me.id),
        airplane: !!me.airplane });
    }
    if (P === '/api/chat-state' && req.method === 'POST') {
      const key = String(b.key || '');
      if (!canAccessChat(me.id, key)) return send(res, 404, { error: 'محادثة غير موجودة' });
      const k = me.id + ':' + key;
      S.chatState[k] = { ...(S.chatState[k] || {}) };
      for (const f of ['pinned', 'archived', 'muted', 'background', 'disappearing_h'])
        if (b[f] !== undefined) S.chatState[k][f] = b[f];
      save();
      return send(res, 200, { state: S.chatState[k] });
    }
    if (P === '/api/block' && req.method === 'POST') {
      const other = userById(b.user_id);
      if (!other) return send(res, 404, { error: 'المستخدم غير موجود' });
      if (b.block) { if (!isBlocked(me.id, other.id))
        S.blocks.push({ blocker: me.id, blocked: other.id }); }
      else S.blocks = S.blocks.filter(x => !(x.blocker === me.id && x.blocked === other.id));
      save();
      return send(res, 200, { blocked: isBlocked(me.id, other.id) });
    }
    if (P === '/api/mark-all-read' && req.method === 'POST') {
      S.messages.forEach(m => { if (m.from !== me.id &&
        !(m.read_by || []).includes(me.id)) (m.read_by = m.read_by || []).push(me.id); });
      save();
      return send(res, 200, { ok: true });
    }

    /* ---------- messages ---------- */
    if (P === '/api/messages' && req.method === 'GET') {
      const key = String(url.searchParams.get('key') ||
        (url.searchParams.get('with') ? 'u' + url.searchParams.get('with') : ''));
      if (!canAccessChat(me.id, key)) return send(res, 404, { error: 'محادثة غير موجودة' });
      const q = norm(url.searchParams.get('q') || '');
      let ms = S.messages.filter(m => inChat(m, me.id, key) && msgVisible(m, me.id));
      if (q) ms = ms.filter(m => norm(m.body).includes(q));
      // mark read + burn seen (client keeps a local copy until it leaves)
      let changed = false;
      for (const m of ms) {
        if (m.from !== me.id && !(m.delivered_by || []).includes(me.id)) {
          (m.delivered_by = m.delivered_by || []).push(me.id); changed = true;
        }
        if (m.from !== me.id && !(m.read_by || []).includes(me.id)) {
          (m.read_by = m.read_by || []).push(me.id); changed = true;
        }
        if (m.burn && m.from !== me.id && !(m.burn_seen_by || []).includes(me.id)) {
          (m.burn_seen_by = m.burn_seen_by || []).push(me.id); changed = true;
        }
      }
      if (changed) save();
      let typing = false, peer = null;
      if (key.startsWith('u')) {
        const o = userById(+key.slice(1));
        peer = o ? publicUser(o, me.id) : null;
        typing = S.typing.some(t => t.from === o.id && t.key === 'u' + me.id && t.until > now());
      }
      const group = key.startsWith('g')
        ? S.groups.find(g => g.id === +key.slice(1)) : null;
      return send(res, 200, { key, with: peer, typing,
        group: group ? { id: group.id, name: group.name, members: group.members,
          owner: group.owner, community: !!group.community,
          member_names: group.members.map(id => (userById(id) || {}).name || '') } : null,
        state: S.chatState[me.id + ':' + key] || {},
        messages: ms.map(m => pubMsg(m, me.id)) });
    }
    function makeMessage(fromId, key, b) {
      const kind = ['text','image','file','voice','video','location','contact',
        'sticker','poll'].includes(b.kind) ? b.kind : 'text';
      const m = { id: nextId(), from: fromId, to: 0, group_id: 0, channel: 0,
        kind, body: String(b.body || '').slice(0, 4000), data: b.data || {},
        created: now(), read_by: [], delivered_by: [], reply_to: +b.reply_to || 0, edited: 0,
        deleted: 0, burn: b.burn ? 1 : 0, burn_seen_by: [],
        scheduled_at: +b.scheduled_at || 0, reactions: {}, starred: [],
        disappear_at: 0, client_id: String(b.client_msg_id || '').slice(0, 64) };
      if (key === 'channel') m.channel = 1;
      else if (key === 'self') m.to = fromId;
      else if (key.startsWith('g')) m.group_id = +key.slice(1);
      else if (key.startsWith('u')) m.to = +key.slice(1);
      const st = S.chatState[fromId + ':' + key] || {};
      if (st.disappearing_h) m.disappear_at = now() + st.disappearing_h * 3600000;
      // v43: عرض مرة واحدة للصورة/الفيديو فقط، ويُحفظ علمه وحده في data
      if (m.data && m.data.view_once && (kind === 'image' || kind === 'video'))
        m.data = { url: String(m.data.url || ''), name: String(m.data.name || ''),
          view_once: 1 };
      else if (m.data) delete m.data.view_once;
      m.viewed_by = []; m.pinned = 0;
      if (kind === 'poll') {
        m.data = { question: String((b.data || {}).question || m.body).slice(0, 300),
          options: ((b.data || {}).options || []).slice(0, 6).map(String), votes: {} };
        m.body = m.data.question;
      }
      // cap stored media (trial DB): data URL length limits per kind
      const dlen = JSON.stringify(m.data).length;
      const cap = kind === 'video' ? 6000000 : kind === 'file' ? 3000000 : 2000000;
      if (dlen > cap) throw new Error('الملف كبير على التجربة المجانية، جرّب ملفاً أصغر');
      S.messages.push(m);
      return m;
    }
    if (P === '/api/messages' && req.method === 'POST') {
      const key = String(b.key || (b.to ? 'u' + b.to : ''));
      if (!canAccessChat(me.id, key)) return send(res, 404, { error: 'محادثة غير موجودة' });
      if (me.airplane) return send(res, 403, { error: 'وضع الطيران شغال ✈️ أطفئه عشان ترسل' });
      if (key === 'channel' && me.id !== adminId())
        return send(res, 403, { error: 'النشر في قناة الحطامي لصاحب القناة فقط' });
      if (key.startsWith('u')) {
        const o = userById(+key.slice(1));
        if (o && isBlocked(o.id, me.id))
          return send(res, 403, { error: 'ما تقدر ترسل لهذا المستخدم' });
        if (o && isBlocked(me.id, o.id))
          return send(res, 403, { error: 'أنت حاظر هذا المستخدم، فك الحظر أولاً' });
      }
      if (!String(b.body || '').trim() && !b.data)
        return send(res, 400, { error: 'اكتب رسالة' });
      // v41: إعادة الإرسال بعد صحوة السيرفر بنفس رقم العميل لا تكرر الرسالة
      const cid = String(b.client_msg_id || '').slice(0, 64);
      if (cid) {
        const dup = S.messages.find(x => x.from === me.id && x.client_id === cid);
        if (dup) return send(res, 200, { message: pubMsg(dup, me.id), duplicate: true });
      }
      let m;
      try { m = makeMessage(me.id, key, b); }
      catch (e) { return send(res, 413, { error: e.message }); }
      save();
      pushForMessage(me, key, m);
      return send(res, 200, { message: pubMsg(m, me.id) });
    }
    if (P === '/api/broadcast' && req.method === 'POST') {
      if (me.airplane) return send(res, 403, { error: 'وضع الطيران شغال ✈️' });
      const ids = (b.user_ids || []).map(Number).filter(id => userById(id) && id !== me.id);
      if (!ids.length || !String(b.body || '').trim())
        return send(res, 400, { error: 'اختر أشخاصاً واكتب الرسالة' });
      ids.forEach(id => pushForMessage(me, 'u' + id, makeMessage(me.id, 'u' + id, { body: b.body })));
      save();
      return send(res, 200, { sent: ids.length });
    }

    const findMsg = id => S.messages.find(m => m.id === +id);
    if (P === '/api/message/edit' && req.method === 'POST') {
      const m = findMsg(b.id);
      if (!m || m.from !== me.id || m.kind !== 'text')
        return send(res, 403, { error: 'ما تقدر تعدّل هذه الرسالة' });
      m.body = String(b.body || '').slice(0, 4000); m.edited = now(); save();
      return send(res, 200, { message: pubMsg(m, me.id) });
    }
    if (P === '/api/message/delete' && req.method === 'POST') {
      const m = findMsg(b.id);
      if (!m || m.from !== me.id) return send(res, 403, { error: 'ما تقدر تحذف رسالة غيرك' });
      m.deleted = 1; m.data = {}; save();
      return send(res, 200, { ok: true });
    }
    if (P === '/api/message/react' && req.method === 'POST') {
      const m = findMsg(b.id);
      if (!m) return send(res, 404, { error: 'الرسالة غير موجودة' });
      m.reactions = m.reactions || {};
      if (m.reactions[me.id] === b.emoji) delete m.reactions[me.id];
      else m.reactions[me.id] = String(b.emoji || '❤️').slice(0, 4);
      save();
      return send(res, 200, { reactions: m.reactions });
    }
    if (P === '/api/message/star' && req.method === 'POST') {
      const m = findMsg(b.id);
      if (!m) return send(res, 404, { error: 'الرسالة غير موجودة' });
      m.starred = m.starred || [];
      m.starred = m.starred.includes(me.id)
        ? m.starred.filter(x => x !== me.id) : [...m.starred, me.id];
      save();
      return send(res, 200, { starred: m.starred.includes(me.id) });
    }
    if (P === '/api/starred')
      return send(res, 200, { messages: S.messages
        .filter(m => (m.starred || []).includes(me.id) && msgVisible(m, me.id))
        .map(m => pubMsg(m, me.id)) });
    if (P === '/api/message/save' && req.method === 'POST') {
      const m = findMsg(b.id);
      if (!m) return send(res, 404, { error: 'الرسالة غير موجودة' });
      const src = (userById(m.from) || {}).name || '';
      if (m.data && m.data.view_once)
        return send(res, 403, { error: 'رسالة عرض مرة واحدة ما تنحفظ' });
      const copy = makeMessage(me.id, 'self',
        { kind: m.kind === 'poll' ? 'text' : m.kind,
          body: (m.body || '') + '\n— محفوظة من: ' + src, data: m.data });
      save();
      return send(res, 200, { message: pubMsg(copy, me.id) });
    }
    if (P === '/api/message/forward' && req.method === 'POST') {
      const m = findMsg(b.id), key = String(b.key || '');
      if (!m || !canAccessChat(me.id, key))
        return send(res, 404, { error: 'الرسالة أو المحادثة غير موجودة' });
      if (me.airplane) return send(res, 403, { error: 'وضع الطيران شغال ✈️' });
      if (m.data && m.data.view_once)
        return send(res, 403, { error: 'رسالة عرض مرة واحدة ما تتحوّل' });
      const copy = makeMessage(me.id, key,
        { kind: m.kind === 'poll' ? 'text' : m.kind, body: m.body, data: m.data });
      save();
      pushForMessage(me, key, copy);
      return send(res, 200, { message: pubMsg(copy, me.id) });
    }
    // v43: فتح عرض مرة واحدة — المستقبل وحده، مرة واحدة، والرابط
    // يُمسح من السيرفر قبل الرد فلا يبقى نسخة قابلة لإعادة الفتح
    if (P === '/api/message/view-once' && req.method === 'POST') {
      const m = findMsg(b.id);
      if (!m || !(m.data && m.data.view_once) || m.from === me.id ||
          (m.to !== me.id && !(m.group_id &&
            (S.groups.find(g => g.id === m.group_id) || { members: [] })
              .members.includes(me.id))))
        return send(res, 404, { error: 'هذه ليست رسالة عرض مرة واحدة لك' });
      if ((m.viewed_by || []).includes(me.id) || !m.data.url)
        return send(res, 410, { error: 'انفتحت مرة واحدة وخلاص، ما تنفتح ثانية' });
      const url = m.data.url;
      m.viewed_by = [...(m.viewed_by || []), me.id];
      m.data = { view_once: 1 }; save();
      return send(res, 200, { url, kind: m.kind });
    }
    // v43: تثبيت رسالة داخل المحادثة (تطلع للطرفين/الأعضاء)
    if (P === '/api/message/pin' && req.method === 'POST') {
      const m = findMsg(b.id);
      const key = m ? chatKeyOf(m, me.id) : '';
      if (!m || m.deleted || !canAccessChat(me.id, key) ||
          (m.data && m.data.view_once))
        return send(res, 404, { error: 'ما تقدر تثبّت هذه الرسالة' });
      m.pinned = m.pinned ? 0 : 1; save();
      return send(res, 200, { pinned: !!m.pinned });
    }
    // v43: إبلاغ عن مستخدم (يصل صاحب التطبيق في صفحة المدير، بلا رقم)
    if (P === '/api/report' && req.method === 'POST') {
      const other = userById(b.user_id);
      if (!other || other.id === me.id)
        return send(res, 404, { error: 'المستخدم غير موجود' });
      S.reports = S.reports || [];
      S.reports.push({ id: nextId(), from: me.id, about: other.id,
        reason: String(b.reason || '').slice(0, 300), created: now() });
      if (b.block && !isBlocked(me.id, other.id))
        S.blocks.push({ blocker: me.id, blocked: other.id });
      save();
      return send(res, 200, { ok: true, blocked: isBlocked(me.id, other.id) });
    }
    // v43: كتالوج أعمال — صاحبه يحرّره، ومن يعرفه يشوفه ويطلب منه
    if (P === '/api/catalog' && req.method === 'GET') {
      const owner = userById(url.searchParams.get('user_id')) || me;
      if (owner.id !== me.id && !isKnown(me.id, owner.id))
        return send(res, 404, { error: 'الكتالوج غير متاح' });
      return send(res, 200, { owner: { id: owner.id, name: owner.name },
        items: owner.catalog || [] });
    }
    if (P === '/api/catalog' && req.method === 'POST') {
      const items = (Array.isArray(b.items) ? b.items : []).slice(0, 20)
        .map(x => ({ name: String((x || {}).name || '').slice(0, 80),
          price: String((x || {}).price || '').slice(0, 30),
          desc: String((x || {}).desc || '').slice(0, 200) }))
        .filter(x => x.name);
      me.catalog = items; save();
      return send(res, 200, { items });
    }
    // v43: نسخة احتياطية — تصدير محادثاتي (نصاً، والوسائط بوصفها)
    if (P === '/api/backup' && req.method === 'GET') {
      const mine = S.messages.filter(m => msgVisible(m, me.id) &&
        (m.from === me.id || m.to === me.id ||
         (m.group_id && (S.groups.find(g => g.id === m.group_id) ||
           { members: [] }).members.includes(me.id))));
      return send(res, 200, { app: 'yaman-you', version: 43,
        exported_at: now(), me: { name: me.name, username: me.username },
        messages: mine.map(m => ({ chat: chatKeyOf(m, me.id),
          from_name: (userById(m.from) || {}).name || '', kind: m.kind,
          body: m.deleted ? '' : m.body, created: m.created })) });
    }
    if (P === '/api/poll/vote' && req.method === 'POST') {
      const m = findMsg(b.id);
      if (!m || m.kind !== 'poll') return send(res, 404, { error: 'الاستطلاع غير موجود' });
      m.data.votes = m.data.votes || {};
      m.data.votes[me.id] = +b.choice; save();
      return send(res, 200, { message: pubMsg(m, me.id) });
    }
    if (P === '/api/scheduled')
      return send(res, 200, { messages: S.messages
        .filter(m => m.from === me.id && m.scheduled_at > now())
        .map(m => pubMsg(m, me.id)) });
    if (P === '/api/typing' && req.method === 'POST') {
      const key = String(b.key || (b.to ? 'u' + b.to : ''));
      S.typing = S.typing.filter(t => !(t.from === me.id && t.key === key));
      S.typing.push({ from: me.id, key, until: now() + 7000 });
      bump();
      return send(res, 200, { ok: true });
    }

    /* ---------- groups / community / channel ---------- */
    if (P === '/api/groups' && req.method === 'POST') {
      const name = String(b.name || '').trim();
      const members = [...new Set([me.id, ...(b.members || []).map(Number)])]
        .filter(id => userById(id));
      if (!name) return send(res, 400, { error: 'اكتب اسم المجموعة' });
      const g = { id: nextId(), name: name.slice(0, 60), owner: me.id,
        members, community: b.community ? 1 : 0, created: now(),
        // v43: وصف وصورة ومشرفون ورابط دعوة مثل واتساب
        desc: String(b.desc || '').slice(0, 300),
        avatar: String(b.avatar || '').slice(0, 8), admins: [me.id],
        invite_code: crypto.randomBytes(6).toString('hex') };
      S.groups.push(g);
      makeMessage(me.id, 'g' + g.id, { body: '👥 أنشأ ' + me.name + ' المجموعة' });
      save();
      return send(res, 200, { group: g });
    }
    if (P === '/api/groups/members' && req.method === 'POST') {
      const g = S.groups.find(x => x.id === +b.group_id);
      if (!g || !g.members.includes(me.id))
        return send(res, 404, { error: 'المجموعة غير موجودة' });
      g.admins = g.admins && g.admins.length ? g.admins : [g.owner];
      const isAdmin = g.owner === me.id || g.admins.includes(me.id);
      if (b.add && userById(b.add) && !g.members.includes(+b.add)) g.members.push(+b.add);
      // v43: إخراج عضو للمشرف/المالك فقط (كان أي عضو يقدر يخرج أي أحد)
      if (b.remove && +b.remove !== me.id && !isAdmin)
        return send(res, 403, { error: 'إخراج الأعضاء للمشرف فقط' });
      if (b.remove) { g.members = g.members.filter(id => id !== +b.remove);
        g.admins = g.admins.filter(id => id !== +b.remove); }
      if (b.leave) { g.members = g.members.filter(id => id !== me.id);
        g.admins = g.admins.filter(id => id !== me.id); }
      if (b.name && isAdmin) g.name = String(b.name).slice(0, 60);
      if (b.desc !== undefined && isAdmin) g.desc = String(b.desc).slice(0, 300);
      if (b.avatar !== undefined && isAdmin) g.avatar = String(b.avatar).slice(0, 8);
      if (b.promote && g.owner === me.id && g.members.includes(+b.promote) &&
          !g.admins.includes(+b.promote)) g.admins.push(+b.promote);
      if (b.demote && g.owner === me.id && +b.demote !== g.owner)
        g.admins = g.admins.filter(id => id !== +b.demote);
      if (b.reset_invite && isAdmin)
        g.invite_code = crypto.randomBytes(6).toString('hex');
      if (!g.invite_code) g.invite_code = crypto.randomBytes(6).toString('hex');
      save();
      return send(res, 200, { group: g });
    }
    if (P === '/api/channel/follow' && req.method === 'POST') {
      S.follows = b.follow
        ? [...new Set([...S.follows, me.id])]
        : S.follows.filter(id => id !== me.id);
      save();
      return send(res, 200, { following: S.follows.includes(me.id),
        followers: S.follows.length });
    }

    // v43: دخول مجموعة برابط/رمز دعوة
    if (P === '/api/groups/join' && req.method === 'POST') {
      const code = String(b.code || '').trim().split('/').pop().split('join=').pop();
      const g = S.groups.find(x => x.invite_code && x.invite_code === code);
      if (!g) return send(res, 404, { error: 'رابط الدعوة غلط أو تغيّر' });
      if (!g.members.includes(me.id)) g.members.push(me.id);
      save();
      return send(res, 200, { group: { id: g.id, name: g.name },
        key: 'g' + g.id });
    }

    /* ---------- status (حالة) ---------- */
    if (P === '/api/status' && req.method === 'GET') {
      // v43: خصوصية الحالة — الكل / معارفي فقط / لا أحد، والمحظور لا يشوف
      const list = S.statuses.filter(s => s.expires > now() &&
          (s.from === me.id || (!isBlocked(s.from, me.id) &&
            ((s.privacy || 'contacts') === 'all' ||
             ((s.privacy || 'contacts') === 'contacts' &&
              isKnown(me.id, s.from))))))
        .sort((a, b2) => b2.created - a.created)
        .map(s => ({ ...s, from_name: (userById(s.from) || {}).name || '',
          mine: s.from === me.id,
          views_count: (s.views || []).length,
          reactions: s.reactions || {} }));
      return send(res, 200, { statuses: list });
    }
    // v43: تفاعل مع الحالة + تسجيل المشاهدة لصاحبها
    if (P === '/api/status/react' && req.method === 'POST') {
      const s = S.statuses.find(x => x.id === +b.id && x.expires > now());
      if (!s) return send(res, 404, { error: 'الحالة غير موجودة' });
      s.reactions = s.reactions || {};
      if (s.reactions[me.id] === b.emoji) delete s.reactions[me.id];
      else s.reactions[me.id] = String(b.emoji || '❤️').slice(0, 4);
      s.views = [...new Set([...(s.views || []), me.id])];
      save();
      return send(res, 200, { reactions: s.reactions });
    }
    if (P === '/api/status/view' && req.method === 'POST') {
      const s = S.statuses.find(x => x.id === +b.id && x.expires > now());
      if (!s) return send(res, 404, { error: 'الحالة غير موجودة' });
      if (s.from !== me.id)
        s.views = [...new Set([...(s.views || []), me.id])];
      save();
      return send(res, 200, { views_count: (s.views || []).length });
    }
    if (P === '/api/status' && req.method === 'POST') {
      const days = [1, 2, 7].includes(+b.days) ? +b.days : 1;
      const kind = ['text','image','video','poll'].includes(b.kind) ? b.kind : 'text';
      const dataLen = JSON.stringify(b.data || {}).length;
      if (kind === 'video') {
        const dur = +(b.data || {}).duration || 0;
        if (dur > STATUS_VIDEO_MAX_SECONDS + 0.5)
          return send(res, 413, { error: 'فيديو الحالة حتى دقيقة ونصف (90 ثانية) فقط' });
        if (dataLen > STATUS_VIDEO_MAX_DATA)
          return send(res, 413, { error: 'فيديو الحالة كبير: الحد 12MB بعد الضغط، جرّب فيديو أقصر أو أخف' });
      } else if (dataLen > 6000000)
        return send(res, 413, { error: 'الملف كبير على التجربة المجانية' });
      const s = { id: nextId(), from: me.id, kind,
        body: String(b.body || '').slice(0, 500),
        data: kind === 'video'
          ? { url: String((b.data || {}).url || ''),
              duration: Math.min(STATUS_VIDEO_MAX_SECONDS, +(b.data || {}).duration || 0) }
          : (b.data || {}),
        created: now(), expires: now() + days * 86400000, votes: {},
        privacy: ['all', 'contacts', 'none'].includes(b.privacy)
          ? b.privacy : (me.status_privacy || 'contacts'),
        reactions: {}, views: [] };
      if (kind === 'poll') s.data = { question: s.body,
        options: ((b.data || {}).options || []).slice(0, 4).map(String) };
      S.statuses.push(s); save();
      return send(res, 200, { status: s });
    }
    if (P === '/api/status/vote' && req.method === 'POST') {
      const s = S.statuses.find(x => x.id === +b.id);
      if (!s) return send(res, 404, { error: 'الحالة غير موجودة' });
      s.votes = s.votes || {}; s.votes[me.id] = +b.choice; save();
      return send(res, 200, { votes: s.votes });
    }
    if (P === '/api/status/delete' && req.method === 'POST') {
      S.statuses = S.statuses.filter(s => !(s.id === +b.id && s.from === me.id));
      save();
      return send(res, 200, { ok: true });
    }

    /* ---------- shorts (فيديوهات قصيرة) ---------- */
    if (P === '/api/shorts' && req.method === 'GET') {
      return send(res, 200, { shorts: S.shorts.slice().reverse().map(s => ({
        ...s, from_name: (userById(s.from) || {}).name || '',
        liked: (s.likes || []).includes(me.id), likes_count: (s.likes || []).length })) });
    }
    if (P === '/api/shorts' && req.method === 'POST') {
      if (!b.data || !b.data.url) return send(res, 400, { error: 'اختر فيديو' });
      if (String(b.data.url).length > 6000000)
        return send(res, 413, { error: 'الفيديو كبير، جرّب فيديو أقصر (ثوانٍ قليلة)' });
      const s = { id: nextId(), from: me.id,
        body: String(b.body || '').slice(0, 200), data: { url: b.data.url },
        created: now(), likes: [], comments: [] };
      S.shorts.push(s); save();
      return send(res, 200, { short: s });
    }
    if (P === '/api/shorts/like' && req.method === 'POST') {
      const s = S.shorts.find(x => x.id === +b.id);
      if (!s) return send(res, 404, { error: 'الفيديو غير موجود' });
      s.likes = s.likes || [];
      s.likes = s.likes.includes(me.id) ? s.likes.filter(x => x !== me.id) : [...s.likes, me.id];
      save();
      return send(res, 200, { liked: s.likes.includes(me.id), likes_count: s.likes.length });
    }
    if (P === '/api/shorts/comment' && req.method === 'POST') {
      const s = S.shorts.find(x => x.id === +b.id);
      if (!s || !String(b.body || '').trim())
        return send(res, 400, { error: 'اكتب تعليقاً' });
      s.comments = s.comments || [];
      s.comments.push({ from: me.id, from_name: me.name,
        body: String(b.body).slice(0, 300), created: now() });
      save();
      return send(res, 200, { comments: s.comments });
    }

    /* ---------- events / translate ---------- */
    if (P === '/api/events' && req.method === 'GET')
      return send(res, 200, { events: S.events.slice().reverse() });
    if (P === '/api/events' && req.method === 'POST') {
      if (!String(b.title || '').trim()) return send(res, 400, { error: 'اكتب عنوان المناسبة' });
      const e = { id: nextId(), from: me.id, from_name: me.name,
        title: String(b.title).slice(0, 120), when: String(b.when || '').slice(0, 60),
        created: now() };
      S.events.push(e); save();
      return send(res, 200, { event: e });
    }
    if (P === '/api/translate' && req.method === 'POST') {
      const text = String(b.text || '').slice(0, 500);
      const pair = b.to === 'en' ? 'ar|en' : 'en|ar';
      try {
        const r = await fetch('https://api.mymemory.translated.net/get?q=' +
          encodeURIComponent(text) + '&langpair=' + pair,
          { signal: AbortSignal.timeout(8000) });
        const d = await r.json();
        const out = d && d.responseData && d.responseData.translatedText;
        if (!out) throw new Error('no result');
        return send(res, 200, { translated: out });
      } catch (e) {
        return send(res, 502, { error: 'الترجمة ما اشتغلت الآن، جرّب بعد قليل' });
      }
    }

    /* ---------- Web Push اشتراك الإشعارات ---------- */
    if (P === '/api/push/key')
      return send(res, 200, { publicKey: ensureVapid().publicKey });
    if (P === '/api/push/subscribe' && req.method === 'POST') {
      const sub = b.subscription;
      if (!sub || !sub.endpoint || !sub.keys || !sub.keys.p256dh || !sub.keys.auth)
        return send(res, 400, { error: 'اشتراك إشعارات غير صحيح' });
      S.pushSubs = (S.pushSubs || []).filter(x =>
        !(x.user_id === me.id && x.sub.endpoint === sub.endpoint));
      S.pushSubs.push({ user_id: me.id, sub, created: now() });
      save();
      return send(res, 200, { ok: true, count: S.pushSubs.filter(x => x.user_id === me.id).length });
    }
    if (P === '/api/push/unsubscribe' && req.method === 'POST') {
      S.pushSubs = (S.pushSubs || []).filter(x =>
        !(x.user_id === me.id && x.sub.endpoint === b.endpoint));
      save();
      return send(res, 200, { ok: true });
    }
    if (P === '/api/fcm/register' && req.method === 'POST') {
      const fcmToken = String(b.token || '').trim();
      if (fcmToken.length < 20 || fcmToken.length > 4096 || /\s/.test(fcmToken))
        return send(res, 400, { error: 'توكن إشعارات غير صحيح' });
      S.fcmTokens = (S.fcmTokens || []).filter(x => x.token !== fcmToken);
      S.fcmTokens.push({ user_id: me.id, token: fcmToken,
        platform: String(b.platform || 'android').slice(0, 30),
        created: now(), last_used: now() });
      // حد أجهزة لكل حساب حتى لا تتكدس التوكنات القديمة
      const mine = S.fcmTokens.filter(x => x.user_id === me.id);
      if (mine.length > 5) {
        const drop = new Set(mine.slice(0, mine.length - 5));
        S.fcmTokens = S.fcmTokens.filter(x => !drop.has(x));
      }
      save();
      return send(res, 200, { ok: true, fcm_configured: fcmConfigured(),
        fallback: !fcmConfigured(),
        count: S.fcmTokens.filter(x => x.user_id === me.id).length });
    }
    if (P === '/api/fcm/unregister' && req.method === 'POST') {
      const fcmToken = String(b.token || '').trim();
      S.fcmTokens = (S.fcmTokens || []).filter(x =>
        !(x.user_id === me.id && (!fcmToken || x.token === fcmToken)));
      save();
      return send(res, 200, { ok: true });
    }
    if (P === '/api/push/test' && req.method === 'POST') {
      await sendPushToUser(me.id, '🔔 دردشة الحطامي',
        'إشعار تجريبي: إذا وصلك والتطبيق مسكر، الإشعارات شغالة ✅', 'test', true);
      const fcmSent = await sendFcmToUser(me.id, '🔔 دردشة الحطامي',
        'إشعار تجريبي: إذا وصلك والتطبيق مسكر وتقدر تسحبه، إشعارات FCM شغالة ✅',
        'test', true, { type: 'message', key: '' });
      return send(res, 200, { ok: true, fcm_configured: fcmConfigured(),
        fcm_sent: fcmSent,
        fcm_count: (S.fcmTokens || []).filter(x => x.user_id === me.id).length,
        count: (S.pushSubs || []).filter(x => x.user_id === me.id).length });
    }

    /* ---------- WebRTC calls: 1-1 and group mesh signaling ---------- */
    if (P === '/api/turn-config' && req.method === 'GET') {
      // v46: TURN خاص اختياري من متغيرات Render، للمسجلين فقط
      const urls = String(process.env.TURN_URLS || '').split(',')
        .map(x => x.trim()).filter(Boolean);
      const username = String(process.env.TURN_USERNAME || '').trim();
      const credential = String(process.env.TURN_CREDENTIAL || '').trim();
      return send(res, 200, { iceServers: urls.length && username
        ? [{ urls, username, credential }] : [] });
    }
    if (P.startsWith('/api/call/')) {
      const t = now();
      for (const [id, c] of calls) {
        if ((c.status === 'ringing' && t - c.created > 120000) || t - c.created > 3600000)
          calls.delete(id);
      }
      while (signals.length && t - signals[0].created > 3600000) signals.shift();

      if (P === '/api/call/start' && req.method === 'POST') {
        if (me.airplane) return send(res, 403, { error: 'وضع الطيران شغال ✈️ أطفئه عشان تتصل' });
        const kind = b.kind === 'video' ? 'video' : 'audio';
        let participants = [];
        if (b.group_id) {
          const g = S.groups.find(x => x.id === +b.group_id);
          if (!g || !g.members.includes(me.id))
            return send(res, 404, { error: 'المجموعة غير موجودة' });
          participants = g.members.slice();
        } else {
          const other = userById(b.to);
          if (!other || other.id === me.id)
            return send(res, 400, { error: 'اختر شخصاً للاتصال به' });
          if (other.airplane)
            return send(res, 403, { error: 'الطرف الثاني في وضع الطيران ✈️' });
          participants = [me.id, other.id];
        }
        // v41: إعادة طلب البدء بعد صحوة السيرفر بنفس رقم العميل ترجع
        // نفس المكالمة، فلا رنين مكرر عند الطرف الثاني
        const ccid = String(b.client_call_id || '').slice(0, 64);
        if (ccid) {
          const dup = [...calls.values()].find(c => c.from === me.id &&
            c.client_call_id === ccid && c.status !== 'ended' &&
            c.status !== 'rejected');
          if (dup) return send(res, 200, { call: dup, duplicate: true });
        }
        const call = { id: crypto.randomBytes(8).toString('hex'), from: me.id,
          fromName: me.name, participants, kind, status: 'ringing',
          group_id: +b.group_id || 0, created: t, accepted: [me.id], rejected: [],
          client_call_id: ccid };
        calls.set(call.id, call); bump();
        pushNotify(participants.filter(id => id !== me.id),
          '📞 مكالمة واردة من ' + me.name,
          kind === 'video' ? 'مكالمة فيديو — افتح التطبيق ورد' : 'مكالمة صوتية — افتح التطبيق ورد',
          'call-' + call.id, true,
          { type: 'call', call_id: call.id, kind });
        return send(res, 200, { call });
      }
      // v43: رابط مكالمة — تنشئه وتبقى منتظراً، ومن معه الرمز ينضم
      if (P === '/api/call/link' && req.method === 'POST') {
        if (me.airplane) return send(res, 403, { error: 'وضع الطيران شغال ✈️' });
        const kind = b.kind === 'video' ? 'video' : 'audio';
        const code = crypto.randomBytes(5).toString('hex');
        const call = { id: crypto.randomBytes(8).toString('hex'), from: me.id,
          fromName: me.name, participants: [me.id], kind, status: 'waiting',
          group_id: 0, created: t, accepted: [me.id], rejected: [],
          client_call_id: '', link_code: code };
        calls.set(call.id, call); bump();
        return send(res, 200, { call, code });
      }
      if (P === '/api/call/join' && req.method === 'POST') {
        if (me.airplane) return send(res, 403, { error: 'وضع الطيران شغال ✈️' });
        const code = String(b.code || '').trim().split('/').pop()
          .split('call=').pop();
        const c = [...calls.values()].find(x => x.link_code === code &&
          x.status !== 'ended' && x.status !== 'rejected');
        if (!c) return send(res, 404, { error: 'رابط المكالمة غلط أو انتهت' });
        if (!c.participants.includes(me.id)) c.participants.push(me.id);
        if (!c.accepted.includes(me.id)) c.accepted.push(me.id);
        if (c.accepted.length > 1) c.status = 'accepted';
        bump();
        return send(res, 200, { call: c });
      }
      if (P === '/api/call/respond' && req.method === 'POST') {
        const c = calls.get(String(b.callId || ''));
        if (!c || !c.participants.includes(me.id) || c.from === me.id)
          return send(res, 404, { error: 'المكالمة غير موجودة أو انتهت' });
        if (b.accept) { if (!c.accepted.includes(me.id)) c.accepted.push(me.id); }
        else if (!c.rejected.includes(me.id)) c.rejected.push(me.id);
        if (c.accepted.length > 1) c.status = 'accepted';
        if (!c.group_id && !b.accept) c.status = 'rejected';
        bump();
        return send(res, 200, { call: c });
      }
      if (P === '/api/call/end' && req.method === 'POST') {
        const c = calls.get(String(b.callId || ''));
        if (!c || !c.participants.includes(me.id))
          return send(res, 404, { error: 'المكالمة غير موجودة' });
        c.accepted = c.accepted.filter(id => id !== me.id);
        if (c.from === me.id || c.accepted.length === 0) c.status = 'ended';
        bump();
        return send(res, 200, { call: c });
      }
      if (P === '/api/call/signal' && req.method === 'POST') {
        const c = calls.get(String(b.callId || ''));
        if (!c || !c.participants.includes(me.id))
          return send(res, 404, { error: 'المكالمة غير موجودة' });
        const to = +b.to || c.participants.find(id => id !== me.id);
        if (!c.participants.includes(to))
          return send(res, 400, { error: 'المستقبل غير موجود في المكالمة' });
        if (!['offer', 'answer', 'ice', 'video-retry', 'ice-restart-req', 'audio-retry'].includes(b.type) || b.data == null)
          return send(res, 400, { error: 'إشارة غير صحيحة' });
        const sig = { seq: ++signalSeq, callId: c.id, from: me.id, to,
          type: b.type, data: b.data, created: t };
        signals.push(sig); bump();
        return send(res, 200, { ok: true, seq: sig.seq });
      }
      if (P === '/api/call/poll' && req.method === 'GET') {
        const since = +url.searchParams.get('since') || 0;
        const myCalls = [...calls.values()].filter(c =>
          c.participants.includes(me.id) && !me.airplane);
        const mySignals = signals.filter(s => s.to === me.id && s.seq > since);
        return send(res, 200, { calls: myCalls, signals: mySignals, seq: signalSeq });
      }
      return send(res, 404, { error: 'غير موجود' });
    }

    if (P === '/sw.js') {
      res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8',
        'Service-Worker-Allowed': '/', 'Cache-Control': 'no-cache, no-store, must-revalidate' });
      return res.end(SW_JS);
    }
    if (P === '/icon.svg') {
      res.writeHead(200, { 'Content-Type': 'image/svg+xml; charset=utf-8' });
      return res.end(ICON_SVG);
    }
    if (P === '/manifest.webmanifest') {
      res.writeHead(200, { 'Content-Type': 'application/manifest+json; charset=utf-8',
        'Cache-Control': 'no-cache, no-store, must-revalidate' });
      return res.end(JSON.stringify({ name: 'دردشة الحطامي', short_name: 'الحطامي',
        start_url: '/?v=48', display: 'standalone', dir: 'rtl', lang: 'ar',
        background_color: '#0b141a', theme_color: '#075e54',
        icons: [{ src: '/icon.svg', sizes: 'any', type: 'image/svg+xml',
          purpose: 'any' }] }));
    }
    if (P === '/' || P === '/index.html') {
      const candidates = [path.join(__dirname, 'index.html'),
        path.join(__dirname, 'public', 'index.html')];
      const full = candidates.find(p => fs.existsSync(p));
      if (full) {
        // كسر كاش الواجهة (v15): لا تُحفظ الصفحة في كاش الجوال/الوسيط،
        // فيصل كل تحديث عند فتح التطبيق دون مسح يدوي.
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-cache, no-store, must-revalidate',
          Pragma: 'no-cache', Expires: '0' });
        return res.end(fs.readFileSync(full));
      }
    }
    send(res, 404, { error: 'غير موجود' });
  } catch (e) {
    console.error(e);
    send(res, 500, { error: 'حدث خطأ، حاول مرة ثانية بعد قليل' });
  }
});

initDb().then(() => server.listen(PORT, () =>
  console.log('دردشة الحطامي تعمل على المنفذ', PORT)));
