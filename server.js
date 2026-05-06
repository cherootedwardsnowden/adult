'use strict';

require('dotenv').config();

const express = require('express');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const helmet = require('helmet');
const compression = require('compression');
const cookieParser = require('cookie-parser');
const rateLimit = require('express-rate-limit');
const { DatabaseSync } = require('node:sqlite');
const multer = require('multer');
const axios = require('axios');
const validator = require('validator');

/* ──────────────────────────────────────────────────────────────────────────
 *  CONFIG
 * ────────────────────────────────────────────────────────────────────────── */
const PORT = parseInt(process.env.PORT, 10) || 3000;
const NODE_ENV = process.env.NODE_ENV || 'production';
const IS_PROD = NODE_ENV === 'production';

const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(64).toString('hex');
const ENCRYPTION_KEY_HEX = (process.env.ENCRYPTION_KEY || crypto.randomBytes(32).toString('hex')).slice(0, 64);
const ENCRYPTION_KEY = Buffer.from(ENCRYPTION_KEY_HEX, 'hex');

const NOWPAYMENTS_API_KEY = process.env.NOWPAYMENTS_API_KEY || '1VF6RX1-XS248XF-QE1R1SM-2PW5VE6';
const NOWPAYMENTS_BASE = 'https://api.nowpayments.io/v1';

const ADMIN_USERNAME = (process.env.ADMIN_USERNAME || 'lisa').toLowerCase();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'Axzz4444';

const PRICE_USD = parseFloat(process.env.MEMBERSHIP_PRICE_USD || '5');
const DURATION_DAYS = parseInt(process.env.MEMBERSHIP_DURATION_DAYS || '30', 10);

const PUBLIC_ORIGIN = process.env.PUBLIC_ORIGIN || '';

/* ──────────────────────────────────────────────────────────────────────────
 *  DATABASE
 * ────────────────────────────────────────────────────────────────────────── */
const db = new DatabaseSync(path.join(__dirname, 'database.db'));
db.exec('PRAGMA journal_mode = WAL');
db.exec('PRAGMA foreign_keys = ON');
db.exec('PRAGMA synchronous = NORMAL');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    email TEXT,
    display_name TEXT,
    bio TEXT,
    profile_photo TEXT,
    membership_expires INTEGER NOT NULL DEFAULT 0,
    is_admin INTEGER NOT NULL DEFAULT 0,
    is_banned INTEGER NOT NULL DEFAULT 0,
    token_version INTEGER NOT NULL DEFAULT 0,
    last_login INTEGER,
    created_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS payments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    payment_id TEXT UNIQUE NOT NULL,
    pay_address TEXT NOT NULL,
    pay_currency TEXT NOT NULL,
    pay_amount REAL NOT NULL,
    price_amount REAL NOT NULL,
    price_currency TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'waiting',
    user_id INTEGER,
    register_token TEXT UNIQUE,
    register_token_used INTEGER NOT NULL DEFAULT 0,
    register_token_expires INTEGER,
    raw_response TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    action TEXT NOT NULL,
    detail TEXT,
    ip TEXT,
    created_at INTEGER NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_payments_status ON payments(status);
  CREATE INDEX IF NOT EXISTS idx_payments_token ON payments(register_token);
  CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
`);

// Seed admin (idempotent)
(function seedAdmin() {
  const existing = db.prepare('SELECT id FROM users WHERE username = ?').get(ADMIN_USERNAME);
  if (!existing) {
    const hash = bcrypt.hashSync(ADMIN_PASSWORD, 12);
    const farFuture = Date.now() + 1000 * 60 * 60 * 24 * 365 * 50;
    db.prepare(`
      INSERT INTO users (username, password_hash, display_name, membership_expires, is_admin, created_at)
      VALUES (?, ?, ?, ?, 1, ?)
    `).run(ADMIN_USERNAME, hash, 'Lisa (Admin)', farFuture, Date.now());
    console.log(`[seed] Admin user "${ADMIN_USERNAME}" created.`);
  } else {
    console.log(`[seed] Admin user "${ADMIN_USERNAME}" already exists.`);
  }
})();

const stmts = {
  insertUser: db.prepare(`
    INSERT INTO users (username, password_hash, membership_expires, created_at)
    VALUES (?, ?, ?, ?)
  `),
  getUserByUsername: db.prepare('SELECT * FROM users WHERE username = ?'),
  getUserById: db.prepare('SELECT * FROM users WHERE id = ?'),
  updateLastLogin: db.prepare('UPDATE users SET last_login = ? WHERE id = ?'),
  bumpTokenVersion: db.prepare('UPDATE users SET token_version = token_version + 1 WHERE id = ?'),
  updateProfile: db.prepare(`
    UPDATE users SET display_name = ?, email = ?, bio = ? WHERE id = ?
  `),
  updateProfilePhoto: db.prepare('UPDATE users SET profile_photo = ? WHERE id = ?'),
  updatePassword: db.prepare('UPDATE users SET password_hash = ?, token_version = token_version + 1 WHERE id = ?'),
  insertPayment: db.prepare(`
    INSERT INTO payments
      (payment_id, pay_address, pay_currency, pay_amount, price_amount, price_currency,
       status, register_token, register_token_expires, raw_response, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `),
  getPaymentByToken: db.prepare('SELECT * FROM payments WHERE register_token = ?'),
  getPaymentById: db.prepare('SELECT * FROM payments WHERE payment_id = ?'),
  updatePaymentStatus: db.prepare('UPDATE payments SET status = ?, raw_response = ?, updated_at = ? WHERE payment_id = ?'),
  attachPaymentUser: db.prepare('UPDATE payments SET user_id = ?, register_token_used = 1 WHERE payment_id = ?'),
  listUsers: db.prepare('SELECT id, username, email, display_name, membership_expires, is_admin, is_banned, last_login, created_at FROM users ORDER BY id DESC'),
  banUser: db.prepare('UPDATE users SET is_banned = ?, token_version = token_version + 1 WHERE id = ?'),
  extendMembership: db.prepare('UPDATE users SET membership_expires = ? WHERE id = ?'),
  deleteUser: db.prepare('DELETE FROM users WHERE id = ? AND is_admin = 0'),
  audit: db.prepare('INSERT INTO audit_log (user_id, action, detail, ip, created_at) VALUES (?, ?, ?, ?, ?)'),
};

function logAudit(userId, action, detail, ip) {
  try {
    stmts.audit.run(userId || null, action, detail || null, ip || null, Date.now());
  } catch (_) { /* swallow */ }
}

/* ──────────────────────────────────────────────────────────────────────────
 *  ENCRYPTION HELPERS (AES-256-GCM) — used for sensitive optional fields
 * ────────────────────────────────────────────────────────────────────────── */
function encrypt(plaintext) {
  if (plaintext == null) return null;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', ENCRYPTION_KEY, iv);
  const ct = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, ct]).toString('base64');
}
function decrypt(b64) {
  if (!b64) return null;
  try {
    const buf = Buffer.from(b64, 'base64');
    const iv = buf.subarray(0, 12);
    const tag = buf.subarray(12, 28);
    const ct = buf.subarray(28);
    const decipher = crypto.createDecipheriv('aes-256-gcm', ENCRYPTION_KEY, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
  } catch (_) { return null; }
}

/* ──────────────────────────────────────────────────────────────────────────
 *  EXPRESS APP
 * ────────────────────────────────────────────────────────────────────────── */
const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.disable('etag');

app.use(helmet({
  crossOriginEmbedderPolicy: false,
  contentSecurityPolicy: {
    useDefaults: true,
    directives: {
      'default-src': ["'self'"],
      'script-src': ["'self'", 'https://cdn.jsdelivr.net', 'https://cdnjs.cloudflare.com', "'unsafe-inline'"],
      'style-src': ["'self'", 'https://cdn.jsdelivr.net', 'https://cdnjs.cloudflare.com', 'https://fonts.googleapis.com', "'unsafe-inline'"],
      'font-src': ["'self'", 'https://cdn.jsdelivr.net', 'https://cdnjs.cloudflare.com', 'https://fonts.gstatic.com', 'data:'],
      'img-src': ["'self'", 'data:', 'blob:', 'https://bashify.io', 'https://*.bashify.io', 'https://cdn.jsdelivr.net', 'https://chart.googleapis.com', 'https://api.qrserver.com'],
      'connect-src': ["'self'"],
      'frame-ancestors': ["'none'"],
      'object-src': ["'none'"],
      'base-uri': ["'self'"],
    },
  },
  referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
  hsts: IS_PROD ? { maxAge: 60 * 60 * 24 * 365, includeSubDomains: true, preload: true } : false,
}));

app.use(compression());
app.use(express.json({ limit: '2mb' }));
app.use(express.urlencoded({ extended: false, limit: '2mb' }));
app.use(cookieParser());

// Force HTTPS on Railway
app.use((req, res, next) => {
  if (IS_PROD && req.headers['x-forwarded-proto'] && req.headers['x-forwarded-proto'] !== 'https') {
    return res.redirect(308, `https://${req.headers.host}${req.originalUrl}`);
  }
  next();
});

/* ──────────────────────────────────────────────────────────────────────────
 *  RATE LIMITERS
 * ────────────────────────────────────────────────────────────────────────── */
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 12,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Çok fazla deneme. Lütfen sonra tekrar deneyin.' },
});
const registerLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Çok fazla kayıt isteği.' },
});
const apiLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 120,
  standardHeaders: true,
  legacyHeaders: false,
});
app.use('/api/', apiLimiter);

/* ──────────────────────────────────────────────────────────────────────────
 *  AUTH
 * ────────────────────────────────────────────────────────────────────────── */
function signToken(user) {
  return jwt.sign(
    { sub: user.id, u: user.username, a: !!user.is_admin, v: user.token_version || 0 },
    JWT_SECRET,
    { expiresIn: '7d', issuer: 'ios-membership' }
  );
}

function setAuthCookie(res, token) {
  res.cookie('auth', token, {
    httpOnly: true,
    secure: IS_PROD,
    sameSite: 'lax',
    path: '/',
    maxAge: 7 * 24 * 60 * 60 * 1000,
  });
}
function clearAuthCookie(res) {
  res.clearCookie('auth', { path: '/' });
}

function authMiddleware(req, res, next) {
  const token = req.cookies?.auth;
  if (!token) return res.status(401).json({ error: 'Oturum yok.' });
  try {
    const payload = jwt.verify(token, JWT_SECRET, { issuer: 'ios-membership' });
    const user = stmts.getUserById.get(payload.sub);
    if (!user || user.is_banned) {
      clearAuthCookie(res);
      return res.status(401).json({ error: 'Hesap geçersiz.' });
    }
    if ((user.token_version || 0) !== (payload.v || 0)) {
      clearAuthCookie(res);
      return res.status(401).json({ error: 'Oturum süresi doldu.' });
    }
    req.user = user;
    next();
  } catch (e) {
    clearAuthCookie(res);
    return res.status(401).json({ error: 'Geçersiz token.' });
  }
}

function adminOnly(req, res, next) {
  if (!req.user || !req.user.is_admin) return res.status(403).json({ error: 'Yetkisiz.' });
  next();
}

function membershipActive(user) {
  return user && (user.is_admin || (user.membership_expires || 0) > Date.now());
}

/* ──────────────────────────────────────────────────────────────────────────
 *  STATIC PAGES — explicit routing so server.js / .env never get served.
 * ────────────────────────────────────────────────────────────────────────── */
function sendPage(res, file) {
  res.sendFile(path.join(__dirname, file));
}

app.get('/', (req, res) => sendPage(res, 'index.html'));
app.get('/register', (req, res) => sendPage(res, 'index.html'));
app.get('/login', (req, res) => sendPage(res, 'login.html'));
app.get('/dashboard', (req, res) => sendPage(res, 'dashboard.html'));
app.get('/profile', (req, res) => sendPage(res, 'profile.html'));
app.get('/admin', (req, res) => sendPage(res, 'admin.html'));

const PUBLIC_FILES = new Set(['style.css', 'app.js', 'favicon.ico']);
app.get('/:file', (req, res, next) => {
  const f = req.params.file;
  if (!PUBLIC_FILES.has(f)) return next();
  return res.sendFile(path.join(__dirname, f));
});

/* ──────────────────────────────────────────────────────────────────────────
 *  UPLOADS (profile photos)
 * ────────────────────────────────────────────────────────────────────────── */
const UPLOAD_DIR = path.join(__dirname, 'uploads');
if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR, { recursive: true });

const ALLOWED_MIME = new Set(['image/jpeg', 'image/png', 'image/webp', 'image/gif']);
const MAGIC = [
  { ext: '.jpg',  mime: 'image/jpeg', test: b => b[0] === 0xFF && b[1] === 0xD8 && b[2] === 0xFF },
  { ext: '.png',  mime: 'image/png',  test: b => b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4E && b[3] === 0x47 },
  { ext: '.webp', mime: 'image/webp', test: b => b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46 && b[8] === 0x57 && b[9] === 0x45 && b[10] === 0x42 && b[11] === 0x50 },
  { ext: '.gif',  mime: 'image/gif',  test: b => b[0] === 0x47 && b[1] === 0x49 && b[2] === 0x46 },
];

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 3 * 1024 * 1024, files: 1 },
  fileFilter(_, file, cb) {
    if (!ALLOWED_MIME.has(file.mimetype)) return cb(new Error('Geçersiz dosya tipi.'));
    cb(null, true);
  },
});

function detectImage(buf) {
  for (const m of MAGIC) if (m.test(buf)) return m;
  return null;
}

// Serve user-uploaded photos with strict path containment
app.get('/u/:name', (req, res) => {
  const safe = path.basename(req.params.name);
  if (!/^[a-f0-9]{24,64}\.(jpg|png|webp|gif)$/i.test(safe)) return res.status(400).end();
  const full = path.join(UPLOAD_DIR, safe);
  if (!full.startsWith(UPLOAD_DIR)) return res.status(400).end();
  if (!fs.existsSync(full)) return res.status(404).end();
  res.set('Cache-Control', 'private, max-age=3600');
  res.sendFile(full);
});

/* ──────────────────────────────────────────────────────────────────────────
 *  NOWPAYMENTS API CLIENT
 * ────────────────────────────────────────────────────────────────────────── */
const np = axios.create({
  baseURL: NOWPAYMENTS_BASE,
  timeout: 15000,
  headers: { 'x-api-key': NOWPAYMENTS_API_KEY, 'Content-Type': 'application/json' },
});

async function npStatus() {
  const { data } = await np.get('/status');
  return data;
}
async function npCurrencies() {
  const { data } = await np.get('/merchant/coins');
  return data;
}
async function npMinAmount(currency_from, currency_to = 'usd') {
  const { data } = await np.get('/min-amount', { params: { currency_from, currency_to, fiat_equivalent: 'usd' } });
  return data;
}
async function npEstimate(amount, from_currency, to_currency) {
  const { data } = await np.get('/estimate', { params: { amount, currency_from: from_currency, currency_to: to_currency } });
  return data;
}
async function npCreatePayment(payload) {
  const { data } = await np.post('/payment', payload);
  return data;
}
async function npGetPayment(id) {
  const { data } = await np.get(`/payment/${encodeURIComponent(id)}`);
  return data;
}

/* ──────────────────────────────────────────────────────────────────────────
 *  VALIDATION
 * ────────────────────────────────────────────────────────────────────────── */
const USERNAME_RE = /^[a-zA-Z0-9_]{3,24}$/;
const PASSWORD_MIN = 8;

function isStrongPassword(p) {
  return typeof p === 'string'
    && p.length >= PASSWORD_MIN
    && p.length <= 128
    && /[A-Za-z]/.test(p)
    && /[0-9]/.test(p);
}

/* ──────────────────────────────────────────────────────────────────────────
 *  PUBLIC API
 * ────────────────────────────────────────────────────────────────────────── */
app.get('/api/health', (req, res) => res.json({ ok: true, ts: Date.now() }));

app.get('/api/config', (req, res) => {
  res.json({
    price: PRICE_USD,
    duration_days: DURATION_DAYS,
    currency: 'USD',
  });
});

// Available crypto currencies for the dropdown
app.get('/api/currencies', async (req, res) => {
  const fallback = ['btc', 'eth', 'usdttrc20', 'usdterc20', 'usdtbsc', 'ltc', 'doge', 'sol', 'trx', 'bnbbsc', 'matic', 'xrp'];
  try {
    const data = await npCurrencies();
    const list = Array.isArray(data?.selectedCurrencies) ? data.selectedCurrencies
                : Array.isArray(data?.currencies) ? data.currencies
                : null;
    if (list && list.length) return res.json({ currencies: list.map(c => String(c).toLowerCase()) });
    return res.json({ currencies: fallback });
  } catch (_) {
    return res.json({ currencies: fallback });
  }
});

/* Register: step 1 — initiate a payment */
app.post('/api/register/init', registerLimiter, async (req, res) => {
  try {
    const pay_currency = String(req.body?.currency || 'usdttrc20').toLowerCase().trim();
    if (!/^[a-z0-9]{2,16}$/.test(pay_currency)) return res.status(400).json({ error: 'Geçersiz para birimi.' });

    const order_id = 'reg_' + crypto.randomBytes(8).toString('hex');
    const register_token = crypto.randomBytes(24).toString('hex');

    const payload = {
      price_amount: PRICE_USD,
      price_currency: 'usd',
      pay_currency,
      order_id,
      order_description: 'Site Membership (1 month)',
      is_fixed_rate: false,
      is_fee_paid_by_user: true,
    };

    const np_resp = await npCreatePayment(payload);
    if (!np_resp || !np_resp.payment_id || !np_resp.pay_address) {
      return res.status(502).json({ error: 'Ödeme oluşturulamadı.' });
    }

    const now = Date.now();
    stmts.insertPayment.run(
      String(np_resp.payment_id),
      String(np_resp.pay_address),
      String(np_resp.pay_currency || pay_currency),
      Number(np_resp.pay_amount || 0),
      PRICE_USD,
      'usd',
      String(np_resp.payment_status || 'waiting'),
      register_token,
      now + 1000 * 60 * 60 * 24, // 24h to complete
      JSON.stringify(np_resp),
      now,
      now
    );

    logAudit(null, 'register_init', `pid=${np_resp.payment_id} cur=${pay_currency}`, req.ip);

    return res.json({
      register_token,
      payment_id: String(np_resp.payment_id),
      pay_address: String(np_resp.pay_address),
      pay_amount: Number(np_resp.pay_amount || 0),
      pay_currency: String(np_resp.pay_currency || pay_currency),
      price_amount: PRICE_USD,
      price_currency: 'USD',
      status: String(np_resp.payment_status || 'waiting'),
      expires_at: now + 1000 * 60 * 60 * 24,
    });
  } catch (e) {
    const apiMsg = e?.response?.data?.message || e?.response?.data?.errorMessage;
    console.error('[register/init] error:', apiMsg || e.message);
    return res.status(502).json({ error: 'Ödeme servisi şu an cevap vermiyor. Lütfen tekrar deneyin.', detail: apiMsg || null });
  }
});

/* Register: step 2 — poll status (called every ~5s by the client) */
app.get('/api/register/check/:token', async (req, res) => {
  const token = String(req.params.token || '');
  if (!/^[a-f0-9]{24,64}$/.test(token)) return res.status(400).json({ error: 'Geçersiz token.' });
  const row = stmts.getPaymentByToken.get(token);
  if (!row) return res.status(404).json({ error: 'Ödeme bulunamadı.' });

  if (row.register_token_used) return res.json({ status: 'used' });
  if (row.register_token_expires && row.register_token_expires < Date.now()) {
    return res.json({ status: 'expired' });
  }

  try {
    const live = await npGetPayment(row.payment_id);
    const status = String(live?.payment_status || row.status || 'waiting').toLowerCase();
    stmts.updatePaymentStatus.run(status, JSON.stringify(live || {}), Date.now(), row.payment_id);

    const ok = ['finished', 'confirmed', 'sending', 'partially_paid'].includes(status);
    return res.json({
      status,
      ok,
      pay_address: row.pay_address,
      pay_amount: row.pay_amount,
      pay_currency: row.pay_currency,
      received: live?.actually_paid ?? null,
    });
  } catch (e) {
    return res.json({ status: row.status, ok: false, pay_address: row.pay_address, pay_amount: row.pay_amount, pay_currency: row.pay_currency });
  }
});

/* Register: step 3 — finalize: create the user account */
app.post('/api/register/complete', registerLimiter, async (req, res) => {
  const { token, username, password } = req.body || {};
  if (!token || !username || !password) return res.status(400).json({ error: 'Eksik alan.' });
  if (!USERNAME_RE.test(username)) return res.status(400).json({ error: 'Kullanıcı adı 3-24 karakter, sadece harf/rakam/_' });
  if (!isStrongPassword(password)) return res.status(400).json({ error: 'Şifre en az 8 karakter ve rakam+harf içermeli.' });

  const row = stmts.getPaymentByToken.get(String(token));
  if (!row) return res.status(404).json({ error: 'Ödeme bulunamadı.' });
  if (row.register_token_used) return res.status(409).json({ error: 'Bu token zaten kullanılmış.' });
  if (row.register_token_expires && row.register_token_expires < Date.now()) {
    return res.status(410).json({ error: 'Token süresi dolmuş.' });
  }

  // Re-verify on the fly
  let status = row.status;
  try {
    const live = await npGetPayment(row.payment_id);
    status = String(live?.payment_status || status).toLowerCase();
    stmts.updatePaymentStatus.run(status, JSON.stringify(live || {}), Date.now(), row.payment_id);
  } catch (_) { /* fall through with stored */ }

  if (!['finished', 'confirmed', 'sending', 'partially_paid'].includes(status)) {
    return res.status(402).json({ error: 'Ödeme henüz onaylanmadı.', status });
  }

  if (stmts.getUserByUsername.get(username)) {
    return res.status(409).json({ error: 'Bu kullanıcı adı alınmış.' });
  }

  const hash = bcrypt.hashSync(password, 12);
  const expires = Date.now() + DURATION_DAYS * 24 * 60 * 60 * 1000;
  const info = stmts.insertUser.run(username, hash, expires, Date.now());
  const newId = Number(info.lastInsertRowid);
  stmts.attachPaymentUser.run(newId, row.payment_id);

  const user = stmts.getUserById.get(newId);
  const tok = signToken(user);
  setAuthCookie(res, tok);
  logAudit(user.id, 'register_complete', `pid=${row.payment_id}`, req.ip);

  return res.json({
    ok: true,
    user: publicUser(user),
  });
});

/* Login */
app.post('/api/login', loginLimiter, (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) return res.status(400).json({ error: 'Kullanıcı adı ve şifre gerekli.' });
  const u = stmts.getUserByUsername.get(String(username).toLowerCase().trim());
  if (!u) return res.status(401).json({ error: 'Hatalı kullanıcı adı veya şifre.' });
  if (u.is_banned) return res.status(403).json({ error: 'Hesabınız askıya alınmış.' });
  if (!bcrypt.compareSync(password, u.password_hash)) {
    logAudit(u.id, 'login_fail', null, req.ip);
    return res.status(401).json({ error: 'Hatalı kullanıcı adı veya şifre.' });
  }
  if (!membershipActive(u)) return res.status(402).json({ error: 'Üyeliğiniz sona ermiş.', expired: true });

  stmts.updateLastLogin.run(Date.now(), u.id);
  const tok = signToken(u);
  setAuthCookie(res, tok);
  logAudit(u.id, 'login_ok', null, req.ip);
  return res.json({ ok: true, user: publicUser(u) });
});

app.post('/api/logout', authMiddleware, (req, res) => {
  clearAuthCookie(res);
  logAudit(req.user.id, 'logout', null, req.ip);
  res.json({ ok: true });
});

app.get('/api/me', authMiddleware, (req, res) => {
  res.json({ user: publicUser(req.user) });
});

/* Profile */
app.post('/api/profile/update', authMiddleware, (req, res) => {
  const { display_name, email, bio } = req.body || {};
  if (display_name && (typeof display_name !== 'string' || display_name.length > 64)) return res.status(400).json({ error: 'Geçersiz isim.' });
  if (email && (typeof email !== 'string' || !validator.isEmail(email) || email.length > 128)) return res.status(400).json({ error: 'Geçersiz e-posta.' });
  if (bio && (typeof bio !== 'string' || bio.length > 280)) return res.status(400).json({ error: 'Bio çok uzun (max 280).' });

  stmts.updateProfile.run(
    display_name ? String(display_name).trim() : req.user.display_name,
    email ? String(email).trim().toLowerCase() : req.user.email,
    bio ? String(bio).trim() : req.user.bio,
    req.user.id
  );
  const u = stmts.getUserById.get(req.user.id);
  logAudit(u.id, 'profile_update', null, req.ip);
  res.json({ ok: true, user: publicUser(u) });
});

app.post('/api/profile/password', authMiddleware, (req, res) => {
  const { current, next: nextPw } = req.body || {};
  if (!current || !nextPw) return res.status(400).json({ error: 'Eksik alan.' });
  if (!bcrypt.compareSync(current, req.user.password_hash)) return res.status(401).json({ error: 'Mevcut şifre hatalı.' });
  if (!isStrongPassword(nextPw)) return res.status(400).json({ error: 'Yeni şifre en az 8 karakter ve rakam+harf içermeli.' });
  const hash = bcrypt.hashSync(nextPw, 12);
  stmts.updatePassword.run(hash, req.user.id);
  clearAuthCookie(res);
  logAudit(req.user.id, 'password_change', null, req.ip);
  res.json({ ok: true });
});

app.post('/api/profile/photo', authMiddleware, (req, res, next) => {
  upload.single('photo')(req, res, (err) => {
    if (err) return res.status(400).json({ error: err.message || 'Yükleme hatası.' });
    if (!req.file) return res.status(400).json({ error: 'Dosya yok.' });
    const m = detectImage(req.file.buffer);
    if (!m) return res.status(400).json({ error: 'Geçersiz dosya içeriği.' });
    if (m.mime !== req.file.mimetype) return res.status(400).json({ error: 'Dosya türü uyuşmuyor.' });

    const name = crypto.randomBytes(20).toString('hex') + m.ext;
    const full = path.join(UPLOAD_DIR, name);
    fs.writeFileSync(full, req.file.buffer, { mode: 0o600 });

    // Best-effort: remove previous photo
    if (req.user.profile_photo) {
      const old = path.basename(req.user.profile_photo);
      const oldFull = path.join(UPLOAD_DIR, old);
      if (oldFull.startsWith(UPLOAD_DIR) && fs.existsSync(oldFull)) {
        try { fs.unlinkSync(oldFull); } catch (_) {}
      }
    }

    stmts.updateProfilePhoto.run(name, req.user.id);
    logAudit(req.user.id, 'photo_update', name, req.ip);
    res.json({ ok: true, photo: `/u/${name}` });
  });
});

/* Admin */
app.get('/api/admin/users', authMiddleware, adminOnly, (req, res) => {
  const rows = stmts.listUsers.all();
  res.json({ users: rows.map(r => ({
    ...r,
    profile_photo: undefined,
    password_hash: undefined,
    membership_active: r.is_admin || (r.membership_expires || 0) > Date.now(),
  })) });
});

app.post('/api/admin/users/:id/ban', authMiddleware, adminOnly, (req, res) => {
  const id = parseInt(req.params.id, 10);
  if (!id || id === req.user.id) return res.status(400).json({ error: 'Geçersiz hedef.' });
  const target = stmts.getUserById.get(id);
  if (!target) return res.status(404).json({ error: 'Kullanıcı yok.' });
  if (target.is_admin) return res.status(403).json({ error: 'Admin banlanamaz.' });
  const banned = !!req.body?.banned;
  stmts.banUser.run(banned ? 1 : 0, id);
  logAudit(req.user.id, banned ? 'admin_ban' : 'admin_unban', `target=${id}`, req.ip);
  res.json({ ok: true });
});

app.post('/api/admin/users/:id/extend', authMiddleware, adminOnly, (req, res) => {
  const id = parseInt(req.params.id, 10);
  const days = Math.max(1, Math.min(3650, parseInt(req.body?.days, 10) || 30));
  const target = stmts.getUserById.get(id);
  if (!target) return res.status(404).json({ error: 'Kullanıcı yok.' });
  const base = Math.max(target.membership_expires || 0, Date.now());
  const next = base + days * 24 * 60 * 60 * 1000;
  stmts.extendMembership.run(next, id);
  logAudit(req.user.id, 'admin_extend', `target=${id} days=${days}`, req.ip);
  res.json({ ok: true, membership_expires: next });
});

app.delete('/api/admin/users/:id', authMiddleware, adminOnly, (req, res) => {
  const id = parseInt(req.params.id, 10);
  if (!id || id === req.user.id) return res.status(400).json({ error: 'Geçersiz hedef.' });
  const target = stmts.getUserById.get(id);
  if (!target) return res.status(404).json({ error: 'Kullanıcı yok.' });
  if (target.is_admin) return res.status(403).json({ error: 'Admin silinemez.' });
  stmts.deleteUser.run(id);
  logAudit(req.user.id, 'admin_delete', `target=${id}`, req.ip);
  res.json({ ok: true });
});

/* ──────────────────────────────────────────────────────────────────────────
 *  HELPERS
 * ────────────────────────────────────────────────────────────────────────── */
function publicUser(u) {
  if (!u) return null;
  return {
    id: u.id,
    username: u.username,
    display_name: u.display_name || u.username,
    email: u.email || '',
    bio: u.bio || '',
    profile_photo: u.profile_photo ? `/u/${u.profile_photo}` : null,
    is_admin: !!u.is_admin,
    membership_expires: u.membership_expires || 0,
    membership_active: u.is_admin || (u.membership_expires || 0) > Date.now(),
    created_at: u.created_at,
    last_login: u.last_login,
  };
}

/* ──────────────────────────────────────────────────────────────────────────
 *  ERROR HANDLER + 404
 * ────────────────────────────────────────────────────────────────────────── */
app.use((req, res) => res.status(404).json({ error: 'Bulunamadı.' }));

app.use((err, req, res, _next) => {
  console.error('[unhandled]', err);
  if (res.headersSent) return;
  res.status(500).json({ error: 'Sunucu hatası.' });
});

/* ──────────────────────────────────────────────────────────────────────────
 *  START
 * ────────────────────────────────────────────────────────────────────────── */
app.listen(PORT, () => {
  console.log(`✔ ios-membership server listening on :${PORT} (${NODE_ENV})`);
  if (PUBLIC_ORIGIN) console.log(`  public origin: ${PUBLIC_ORIGIN}`);
});

/* Graceful shutdown */
['SIGINT', 'SIGTERM'].forEach(sig => process.on(sig, () => {
  console.log(`\n${sig} received — closing.`);
  try { db.close(); } catch (_) {}
  process.exit(0);
}));
