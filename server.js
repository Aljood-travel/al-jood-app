const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'data.json');
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
// Hash the admin password at startup; never store or compare it in plain text.
const adminSalt = crypto.randomBytes(16);
const adminHash = ADMIN_PASSWORD ? crypto.scryptSync(ADMIN_PASSWORD, adminSalt, 64) : null;

const seed = {
  offers: [
    { id: 'sharm', title: 'شرم الشيخ', category: 'رحلات', price: '800,000 دينار', details: 'بغداد – شرم الشيخ ذهاب وعودة + الموافقة الأمنية على الخطوط الجوية العراقية. التواريخ حسب التوفر.', emoji: '🏖️' },
    { id: 'beirut', title: 'بيروت', category: 'رحلات', price: '255 دولار', details: '6 أيام و5 ليالٍ مع جولتين مجانًا. السعر لا يشمل الطيران.', emoji: '🌆' },
    { id: 'istanbul', title: 'إسطنبول', category: 'طيران', price: '240,000 دينار', details: 'بغداد إلى إسطنبول ذهاب فقط على فلاي بغداد. المواعيد: 3 و5 و6 و7 كانون الثاني 2027.', emoji: '🕌' },
    { id: 'umrah', title: 'فيزا العمرة', category: 'فيزا', price: '250,000 دينار', details: 'نسخة جواز وصورة شخصية، معالجة حوالي 3 أيام عمل، متعددة الدخول وإقامة حتى 10 أيام.', emoji: '🕋' },
    { id: 'egypt', title: 'قريبًا إلى مصر', category: 'رحلات', price: 'قريبًا', details: 'وجهة جديدة على فلاي بغداد، والتفاصيل والمواعيد قريبًا.', emoji: '🇪🇬' }
  ],
  bookings: []
};

function load() {
  try { return JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')); }
  catch { save(seed); return JSON.parse(JSON.stringify(seed)); }
}
function save(data) {
  fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
  const tmp = DATA_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2));
  fs.renameSync(tmp, DATA_FILE);
}
let db = load();
if (!Array.isArray(db.offers)) db.offers = seed.offers;
if (!Array.isArray(db.bookings)) db.bookings = [];

const sessions = new Map(); // tokenHash -> expiry
function hashToken(t) { return crypto.createHash('sha256').update(t).digest('hex'); }
function isAdmin(req) {
  const m = /(?:^|;\s*)session=([a-f0-9]+)/.exec(req.headers.cookie || '');
  if (!m) return false;
  const exp = sessions.get(hashToken(m[1]));
  return !!exp && exp > Date.now();
}
function send(res, code, body, type = 'application/json; charset=utf-8') {
  res.writeHead(code, { 'Content-Type': type, 'X-Content-Type-Options': 'nosniff' });
  res.end(typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body));
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => { size += c.length; if (size > 1e6) { reject(new Error('too large')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}); } catch { reject(new Error('bad json')); } });
    req.on('error', reject);
  });
}
const clean = (v, n = 300) => String(v ?? '').trim().slice(0, n);

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const p = url.pathname;
  try {
    if (p === '/' || p === '/index.html') {
      return send(res, 200, fs.readFileSync(path.join(__dirname, 'public', 'index.html')), 'text/html; charset=utf-8');
    }
    if (p === '/api/offers' && req.method === 'GET') return send(res, 200, { offers: db.offers });

    if (p === '/api/bookings' && req.method === 'POST') {
      const b = await readBody(req);
      const booking = {
        id: crypto.randomUUID(),
        name: clean(b.name, 100), phone: clean(b.phone, 40),
        offer: clean(b.offer, 150), date: clean(b.date, 30),
        people: Math.max(1, Math.min(100, parseInt(b.people) || 1)),
        notes: clean(b.notes, 500), status: 'جديد', createdAt: new Date().toISOString()
      };
      if (!booking.name || !booking.phone || !booking.offer) return send(res, 400, { error: 'الاسم والهاتف والعرض مطلوبة' });
      db.bookings.unshift(booking); save(db);
      return send(res, 201, { ok: true, id: booking.id });
    }

    if (p === '/api/admin/login' && req.method === 'POST') {
      if (!adminHash) return send(res, 503, { error: 'كلمة سر الإدارة غير مضبوطة في الاستضافة' });
      const b = await readBody(req);
      const attempt = crypto.scryptSync(String(b.password || ''), adminSalt, 64);
      if (!crypto.timingSafeEqual(attempt, adminHash)) return send(res, 401, { error: 'كلمة السر غير صحيحة' });
      const token = crypto.randomBytes(32).toString('hex');
      sessions.set(hashToken(token), Date.now() + 1000 * 60 * 60 * 12);
      res.setHeader('Set-Cookie', `session=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=43200${process.env.NODE_ENV === 'production' ? '; Secure' : ''}`);
      return send(res, 200, { ok: true });
    }
    if (p === '/api/admin/logout' && req.method === 'POST') {
      const m = /(?:^|;\s*)session=([a-f0-9]+)/.exec(req.headers.cookie || '');
      if (m) sessions.delete(hashToken(m[1]));
      res.setHeader('Set-Cookie', 'session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0');
      return send(res, 200, { ok: true });
    }

    if (p.startsWith('/api/admin/')) {
      if (!isAdmin(req)) return send(res, 401, { error: 'سجّل دخول الإدارة أولًا' });
      if (p === '/api/admin/bookings' && req.method === 'GET') return send(res, 200, { bookings: db.bookings });
      const bm = /^\/api\/admin\/bookings\/([\w-]+)$/.exec(p);
      if (bm && req.method === 'PATCH') {
        const b = await readBody(req);
        const booking = db.bookings.find(x => x.id === bm[1]);
        if (!booking) return send(res, 404, { error: 'الطلب غير موجود' });
        const allowed = ['جديد', 'تم التواصل', 'مؤكد', 'ملغي'];
        if (!allowed.includes(b.status)) return send(res, 400, { error: 'حالة غير صالحة' });
        booking.status = b.status; save(db);
        return send(res, 200, { ok: true, booking });
      }
      if (p === '/api/admin/offers' && req.method === 'POST') {
        const b = await readBody(req);
        const offer = { id: crypto.randomUUID().slice(0, 8), title: clean(b.title, 100), category: clean(b.category, 40) || 'رحلات', price: clean(b.price, 60), details: clean(b.details, 600), emoji: clean(b.emoji, 8) || '✈️' };
        if (!offer.title) return send(res, 400, { error: 'عنوان العرض مطلوب' });
        db.offers.push(offer); save(db);
        return send(res, 201, { ok: true, offer });
      }
      const om = /^\/api\/admin\/offers\/([\w-]+)$/.exec(p);
      if (om && req.method === 'PUT') {
        const b = await readBody(req);
        const offer = db.offers.find(x => x.id === om[1]);
        if (!offer) return send(res, 404, { error: 'العرض غير موجود' });
        for (const k of ['title', 'category', 'price', 'details', 'emoji']) if (b[k] !== undefined) offer[k] = clean(b[k], k === 'details' ? 600 : 100);
        save(db);
        return send(res, 200, { ok: true, offer });
      }
      if (om && req.method === 'DELETE') {
        db.offers = db.offers.filter(x => x.id !== om[1]); save(db);
        return send(res, 200, { ok: true });
      }
    }
    return send(res, 404, { error: 'غير موجود' });
  } catch (e) {
    return send(res, 400, { error: 'طلب غير صالح' });
  }
});

server.listen(PORT, () => console.log(`Al Jood app listening on ${PORT}`));
