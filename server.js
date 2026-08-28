const express = require('express');
const path = require('path');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const { Pool } = require('pg');

const app = express();
const PORT = process.env.PORT || 8080;

const connectionString = process.env.DATABASE_URL || process.env.DATABASE_PUBLIC_URL;
if (!connectionString) {
  console.error('DATABASE_URL topilmadi. Railway loyihasida Postgres ulanganini va DATABASE_URL o\'zgaruvchisi berilganini tekshiring.');
}
const pool = new Pool({
  connectionString,
  ssl: connectionString && /sslmode=require/.test(connectionString) ? { rejectUnauthorized: false } : false,
});

// ---- Demo standart foydalanuvchilar (faqat bazada hech kim bo'lmasa, birinchi ishga tushishda yaratiladi) ----
const DEFAULT_USERS = [
  { username: 'ijro', password: 'Ijro@2026', role: 'evaluator', name: 'Ijro intizom baholovchisi', g: 'ijro' },
  { username: 'moliya', password: 'Moliya@2026', role: 'evaluator', name: 'Moliya xo\'jalik va infratuzilma baholovchisi', g: 'moliya' },
  { username: 'sifat', password: 'Sifat@2026', role: 'evaluator', name: 'Statsionar baholovchisi', g: 'sifat' },
  { username: 'profil', password: 'Profil@2026', role: 'evaluator', name: 'Birlamchi baholovchisi', g: 'profil' },
  { username: 'infra', password: 'Infra@2026', role: 'evaluator', name: 'Raqamlashtirish baholovchisi', g: 'infra' },
  { username: 'boshliq', password: 'Boshliq@2026', role: 'leader', name: 'Boshliq paneli', g: null },
  { username: 'superadmin', password: 'Admin@2026', role: 'super_admin', name: 'Super Admin', g: null },
];

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS kv_store (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS app_users (
      username TEXT PRIMARY KEY,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL,
      name TEXT NOT NULL,
      g TEXT,
      inst TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
  `);
  await pool.query(`ALTER TABLE app_users ADD COLUMN IF NOT EXISTS inst TEXT;`);
  const r = await pool.query('SELECT COUNT(*)::int AS c FROM app_users');
  if (r.rows[0].c === 0) {
    for (const u of DEFAULT_USERS) {
      const hash = await bcrypt.hash(u.password, 10);
      await pool.query(
        'INSERT INTO app_users (username, password_hash, role, name, g) VALUES ($1,$2,$3,$4,$5)',
        [u.username, hash, u.role, u.name, u.g]
      );
    }
    console.log('Standart demo foydalanuvchilar yaratildi.');
  }
  console.log('DB tayyor: kv_store va app_users jadvallari mavjud.');
}

// ---- Sessiyalar (xotirada, server qayta ishga tushganda tozalanadi) ----
const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 soat
const sessions = new Map();
function createSession(user) {
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(token, {
    username: user.username,
    role: user.role,
    name: user.name,
    g: user.g,
    inst: user.inst,
    expiresAt: Date.now() + SESSION_TTL_MS,
  });
  return token;
}
function getSession(token) {
  if (!token) return null;
  const s = sessions.get(token);
  if (!s) return null;
  if (s.expiresAt < Date.now()) {
    sessions.delete(token);
    return null;
  }
  return s;
}
function requireAuth(roles) {
  return (req, res, next) => {
    const header = req.headers.authorization || '';
    const token = header.startsWith('Bearer ') ? header.slice(7) : null;
    const s = getSession(token);
    if (!s) return res.status(401).json({ error: 'Tizimga kirish talab qilinadi' });
    if (roles && roles.length && !roles.includes(s.role)) {
      return res.status(403).json({ error: 'Bu amal uchun ruxsat yo\'q' });
    }
    req.user = s;
    next();
  };
}

// ---- Login urinishlarini cheklash (oddiy, xotirada) ----
const loginAttempts = new Map(); // ip -> {count, windowStart}
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_ATTEMPTS = 15;
function loginRateLimit(req, res, next) {
  const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress || 'unknown';
  const now = Date.now();
  const rec = loginAttempts.get(ip);
  if (!rec || now - rec.windowStart > LOGIN_WINDOW_MS) {
    loginAttempts.set(ip, { count: 1, windowStart: now });
    return next();
  }
  rec.count += 1;
  if (rec.count > LOGIN_MAX_ATTEMPTS) {
    return res.status(429).json({ error: 'Juda ko\'p urinish. Birozdan so\'ng qayta urinib ko\'ring.' });
  }
  next();
}

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  next();
});
app.use(express.json({ limit: '8mb' }));

const KEY_RE = /^[a-zA-Z0-9_:-]{1,200}$/;
const USERNAME_RE = /^[a-zA-Z0-9_.-]{2,40}$/;
const ADMIN_ONLY_KEYS = new Set(['admin_config']);

app.get('/api/health', async (req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({ ok: true, db: true });
  } catch (e) {
    res.status(500).json({ ok: false, db: false, error: e.message });
  }
});

// ---- Autentifikatsiya ----
app.post('/api/login', loginRateLimit, async (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) return res.status(400).json({ error: 'Login va parolni kiriting' });
  try {
    const r = await pool.query('SELECT * FROM app_users WHERE username = $1', [String(username).trim()]);
    if (r.rows.length === 0) return res.status(401).json({ error: 'Login yoki parol noto\'g\'ri' });
    const u = r.rows[0];
    const ok = await bcrypt.compare(password, u.password_hash);
    if (!ok) return res.status(401).json({ error: 'Login yoki parol noto\'g\'ri' });
    const token = createSession(u);
    res.json({ token, username: u.username, role: u.role, name: u.name, g: u.g, inst: u.inst });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'server xatosi' });
  }
});

app.post('/api/logout', (req, res) => {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (token) sessions.delete(token);
  res.json({ ok: true });
});

app.get('/api/me', requireAuth(), (req, res) => {
  res.json({ username: req.user.username, role: req.user.role, name: req.user.name, g: req.user.g, inst: req.user.inst });
});

// ---- Admin: foydalanuvchilarni boshqarish (faqat super_admin) ----
app.get('/api/admin/users', requireAuth(['super_admin']), async (req, res) => {
  try {
    const r = await pool.query('SELECT username, role, name, g, inst FROM app_users ORDER BY username');
    res.json({ users: r.rows });
  } catch (e) {
    res.status(500).json({ error: 'server xatosi' });
  }
});

app.post('/api/admin/users', requireAuth(['super_admin']), async (req, res) => {
  const { username, password, role, name, g, inst } = req.body || {};
  if (!username || !USERNAME_RE.test(username)) return res.status(400).json({ error: 'Login noto\'g\'ri (2-40 belgi, harf/raqam/._-)' });
  if (!role || !['evaluator', 'leader', 'super_admin', 'institution'].includes(role)) return res.status(400).json({ error: 'Rol noto\'g\'ri' });
  if (!name) return res.status(400).json({ error: 'Nomi kiritilishi shart' });
  if (role === 'institution' && !inst) return res.status(400).json({ error: 'Muassasa tanlanishi shart' });
  try {
    const existing = await pool.query('SELECT username FROM app_users WHERE username = $1', [username]);
    const gVal = role === 'evaluator' ? (g || null) : null;
    const instVal = role === 'institution' ? (inst || null) : null;
    if (existing.rows.length > 0) {
      if (password) {
        const hash = await bcrypt.hash(password, 10);
        await pool.query('UPDATE app_users SET password_hash=$1, role=$2, name=$3, g=$4, inst=$5 WHERE username=$6', [hash, role, name, gVal, instVal, username]);
      } else {
        await pool.query('UPDATE app_users SET role=$1, name=$2, g=$3, inst=$4 WHERE username=$5', [role, name, gVal, instVal, username]);
      }
    } else {
      if (!password) return res.status(400).json({ error: 'Yangi foydalanuvchi uchun parol kerak' });
      const hash = await bcrypt.hash(password, 10);
      await pool.query('INSERT INTO app_users (username, password_hash, role, name, g, inst) VALUES ($1,$2,$3,$4,$5,$6)', [username, hash, role, name, gVal, instVal]);
    }
    res.json({ ok: true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'server xatosi' });
  }
});

app.post('/api/admin/users/rename', requireAuth(['super_admin']), async (req, res) => {
  const { oldUsername, newUsername } = req.body || {};
  if (!newUsername || !USERNAME_RE.test(newUsername)) return res.status(400).json({ error: 'Yangi login noto\'g\'ri' });
  try {
    const dup = await pool.query('SELECT username FROM app_users WHERE username = $1', [newUsername]);
    if (dup.rows.length > 0) return res.status(409).json({ error: 'Bu login band' });
    const r = await pool.query('UPDATE app_users SET username=$1 WHERE username=$2', [newUsername, oldUsername]);
    if (r.rowCount === 0) return res.status(404).json({ error: 'topilmadi' });
    res.json({ ok: true });
  } catch (e) {
    res.status(500).json({ error: 'server xatosi' });
  }
});

app.delete('/api/admin/users/:username', requireAuth(['super_admin']), async (req, res) => {
  try {
    await pool.query('DELETE FROM app_users WHERE username=$1', [req.params.username]);
    res.json({ ok: true });
  } catch (e) {
    res.status(500).json({ error: 'server xatosi' });
  }
});

app.get('/api/kv/:key', async (req, res) => {
  const { key } = req.params;
  if (!KEY_RE.test(key)) return res.status(400).json({ error: 'Noto\'g\'ri kalit' });
  try {
    const r = await pool.query('SELECT value FROM kv_store WHERE key = $1', [key]);
    if (r.rows.length === 0) return res.status(404).json({ error: 'topilmadi' });
    res.json({ key, value: r.rows[0].value });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'server xatosi' });
  }
});

function canWriteKey(key, role) {
  if (ADMIN_ONLY_KEYS.has(key)) return role === 'super_admin';
  if (key === 'scores' || key.startsWith('files_')) return role === 'evaluator' || role === 'super_admin';
  return true;
}
function canDeleteKey(key, role) {
  if (ADMIN_ONLY_KEYS.has(key)) return role === 'super_admin';
  if (key === 'scores' || key.startsWith('files_')) return role === 'super_admin';
  return true;
}

app.put('/api/kv/:key', requireAuth(), async (req, res) => {
  const { key } = req.params;
  const { value } = req.body || {};
  if (!KEY_RE.test(key)) return res.status(400).json({ error: 'Noto\'g\'ri kalit' });
  if (typeof value !== 'string') return res.status(400).json({ error: 'value satr (string) bo\'lishi kerak' });
  if (Buffer.byteLength(value, 'utf8') > 6 * 1024 * 1024) return res.status(413).json({ error: 'qiymat juda katta' });
  if (!canWriteKey(key, req.user.role)) {
    return res.status(403).json({ error: 'Bu amal uchun ruxsat yo\'q' });
  }
  try {
    await pool.query(
      `INSERT INTO kv_store (key, value, updated_at) VALUES ($1, $2, now())
       ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`,
      [key, value]
    );
    res.json({ key, ok: true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'server xatosi' });
  }
});

app.delete('/api/kv/:key', requireAuth(), async (req, res) => {
  const { key } = req.params;
  if (!KEY_RE.test(key)) return res.status(400).json({ error: 'Noto\'g\'ri kalit' });
  if (!canDeleteKey(key, req.user.role)) {
    return res.status(403).json({ error: 'Bu amal uchun ruxsat yo\'q' });
  }
  try {
    await pool.query('DELETE FROM kv_store WHERE key = $1', [key]);
    res.json({ key, ok: true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'server xatosi' });
  }
});

app.post('/api/notify-score', requireAuth(['evaluator', 'super_admin']), async (req, res) => {
  const token = process.env.TELEGRAM_BOT_TOKEN;
  const chatIds = (process.env.TELEGRAM_CHAT_ID || '').split(',').map((s) => s.trim()).filter(Boolean);
  if (!token || chatIds.length === 0) return res.json({ ok: false, skipped: true });
  const { institution, sectionNo, sectionTitle, evaluator, score, maxScore, action, date } = req.body || {};
  if (!institution || !sectionNo) return res.status(400).json({ error: 'ma\'lumot yetarli emas' });
  const actionLabel = action === 'edit' ? '✏️ Tahrirlandi' : '🆕 Yangi baholash';
  const when = new Date().toLocaleString('uz-UZ', { timeZone: 'Asia/Tashkent' });
  const text = `📊 *${actionLabel}*\n\n🏥 Muassasa: *${institution}*\n📋 Bo'lim: ${sectionNo}. ${sectionTitle || ''}\n👤 Baholovchi: ${evaluator || 'noma\'lum'}\n📅 Kun: *${date || '—'}*\n⭐ Kunlik ball: *${score}/${maxScore}*\n🕒 ${when}`;
  try {
    await Promise.all(
      chatIds.map((cid) =>
        fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ chat_id: cid, text, parse_mode: 'Markdown' }),
        })
      )
    );
    res.json({ ok: true });
  } catch (e) {
    console.error('Telegram xabar yuborishda xato', e);
    res.json({ ok: false, error: e.message });
  }
});

// Vaqtinchalik yordamchi: bot tokenini sozlagandan so'ng chat_id'ni topish uchun (faqat super_admin).
app.get('/api/telegram-chatid-helper', requireAuth(['super_admin']), async (req, res) => {
  const token = process.env.TELEGRAM_BOT_TOKEN;
  if (!token) return res.status(400).json({ error: 'TELEGRAM_BOT_TOKEN sozlanmagan' });
  try {
    const r = await fetch(`https://api.telegram.org/bot${token}/getUpdates`);
    const j = await r.json();
    res.json(j);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

// ==== Kunlik eslatma, oylik hisobot, zaxira nusxa va xatolik monitoringi ====
// Bularning barchasi ALOHIDA Railway xizmati talab qilmaydi — shu serverning o'zi ichida ishlaydi.
const DEFAULT_INSTITUTIONS = [
  'Buxoro shahar tug‘ruq kompleksi','Respublika shoshilinch tibbiy yordam ilmiy markazi Buxoro filiali','Respublika ixtisoslashtirilgan onkologiya va radiologiya ilmiy-amaliy markazi Buxoro viloyat filiali','Buxoro viloyat ko‘p tarmoqli tibbiyot markazi','Buxoro viloyat bolalar ko‘p tarmoqli tibbiyot markazi','“Buxoro viloyat tibbiy diagnostika” markazi','Buxoro viloyat OITSga qarshi kurash markazi','Buxoro viloyat qon quyish stansiyasi','Respublika ixtisoslashtirilgan ona va bola salomatligi ilmiy-amaliy tibbiyot markazi Buxoro viloyat filiali','Respublika ixtisoslashtirilgan ruhiy salomatlik ilmiy-amaliy tibbiyot markazining psixiatriya xizmati bo‘yicha Buxoro viloyati','Buxoro viloyat ftiziatriya va pulmonologiya markazi','Respublika ixtisoslashtirilgan dermatovenerologiya va kosmetologiya ilmiy-amaliy tibbiyot markazining Buxoro viloyat filiali','Buxoro viloyat endokrinologiya dispanseri','Respublika ixtisoslashtirilgan kardiologiya ilmiy-amaliy tibbiyot markazining Buxoro viloyat mintaqaviy filiali','Respublika ixtisoslashtirilgan ruhiy salomatlik ilmiy-amaliy tibbiyot markazining narkologiya xizmati bo‘yicha Buxoro viloyati','Buxoro viloyat yuqumli kasalliklar shifoxonasi','Respublika ixtisoslashtirilgan ko‘z mikroxirurgiyasi ilmiy-amaliy tibbiyot markazining Buxoro viloyat filiali','Buxoro viloyat stomatologiya poliklinikasi','Buxoro viloyat ixtisoslashtirilgan bolalar stomatologiya markazi','Buxoro viloyat bolalar ftiziatriya sihatgohi','Buxoro viloyat ftiziatriya sihatgohi','Respublika tez tibbiy yordam markazi Buxoro viloyati filiali','Respublika sud tibbiy ekspertiza ilmiy-amaliy markazi Buxoro filiali','Buxoro viloyat patanatomiya byurosi','Buxoro shahar tibbiyot birlashmasi','Kogon shahar tibbiyot birlashmasi','Olot tuman tibbiyot birlashmasi','Qorako‘l tuman tibbiyot birlashmasi','Peshku tuman tibbiyot birlashmasi','Romitan tuman tibbiyot birlashmasi','Kogon tuman tibbiyot birlashmasi','Qorovulbozor tuman tibbiyot birlashmasi','Buxoro tuman tibbiyot birlashmasi','Vobkent tuman tibbiyot birlashmasi','G‘ijduvon tuman tibbiyot birlashmasi','Shofirkon tuman tibbiyot birlashmasi','Jondor tuman tibbiyot birlashmasi'
];
const SECTION_META = [
  {no:1,max:5,c:5},{no:2,max:5,c:4},{no:3,max:5,c:4},{no:4,max:5,c:5},{no:5,max:5,c:3},
  {no:6,max:5,c:3},{no:7,max:5,c:3},{no:8,max:5,c:4},{no:9,max:5,c:5},{no:10,max:5,c:4},
  {no:11,max:5,c:4},{no:12,max:5,c:3},{no:13,max:5,c:5},{no:14,max:5,c:7},{no:15,max:5,c:3},
  {no:16,max:5,c:2},{no:17,max:5,c:3},{no:18,max:5,c:4},{no:19,max:5,c:3},{no:20,max:5,c:3},
];
const TOTAL_SECTIONS = SECTION_META.length;

async function sendTelegramText(text) {
  const token = process.env.TELEGRAM_BOT_TOKEN;
  const chatIds = (process.env.TELEGRAM_CHAT_ID || '').split(',').map((s) => s.trim()).filter(Boolean);
  if (!token || chatIds.length === 0) return;
  await Promise.all(
    chatIds.map((cid) =>
      fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ chat_id: cid, text, parse_mode: 'Markdown' }),
      }).catch((e) => console.error('Telegram xabar yuborishda xato:', e.message))
    )
  );
}

async function sendTelegramDocument(filename, content, caption) {
  const token = process.env.TELEGRAM_BOT_TOKEN;
  const chatIds = (process.env.TELEGRAM_CHAT_ID || '').split(',').map((s) => s.trim()).filter(Boolean);
  if (!token || chatIds.length === 0) return;
  for (const cid of chatIds) {
    try {
      const form = new FormData();
      form.append('chat_id', cid);
      if (caption) form.append('caption', caption);
      form.append('document', new Blob([content], { type: 'application/json' }), filename);
      await fetch(`https://api.telegram.org/bot${token}/sendDocument`, { method: 'POST', body: form });
    } catch (e) {
      console.error('Telegram fayl yuborishda xato:', e.message);
    }
  }
}

async function getInstitutionsList() {
  try {
    const r = await pool.query("SELECT value FROM kv_store WHERE key = 'admin_config'");
    if (r.rows.length) {
      const cfg = JSON.parse(r.rows[0].value);
      if (Array.isArray(cfg.institutions) && cfg.institutions.length) return cfg.institutions;
    }
  } catch (e) {}
  return DEFAULT_INSTITUTIONS;
}

async function getScoresObj() {
  try {
    const r = await pool.query("SELECT value FROM kv_store WHERE key = 'scores'");
    return r.rows.length ? JSON.parse(r.rows[0].value) : {};
  } catch (e) {
    return {};
  }
}

function dailyScoreFromEntry(entry, meta) {
  if (!entry || !entry.submitted) return 0;
  const vals = entry.levels || Array(meta.c).fill(0);
  return Math.round(meta.max * (vals.reduce((a, b) => a + b, 0) / (2 * meta.c)));
}

function tashkentParts(date) {
  const fmt = new Intl.DateTimeFormat('en-CA', {
    timeZone: 'Asia/Tashkent',
    hour12: false,
    year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit',
  });
  const parts = Object.fromEntries(fmt.formatToParts(date).map((p) => [p.type, p.value]));
  return parts;
}

async function runDailyReminder() {
  const institutions = await getInstitutionsList();
  const scores = await getScoresObj();
  const p = tashkentParts(new Date());
  const today = `${p.year}-${p.month}-${p.day}`;
  const missing = [];
  institutions.forEach((name, idx) => {
    let done = 0;
    for (const m of SECTION_META) {
      const entry = scores[`d:${idx}:${m.no}:${today}`];
      if (entry && entry.submitted) done++;
    }
    if (done < TOTAL_SECTIONS) missing.push({ name, done });
  });
  if (missing.length === 0) {
    await sendTelegramText(`✅ *${today}* — barcha muassasalar uchun barcha 20 bo'lim to'liq baholandi.`);
    return;
  }
  const lines = missing.slice(0, 30).map((m) => `• ${m.name} (${m.done}/${TOTAL_SECTIONS})`).join('\n');
  const more = missing.length > 30 ? `\n… va yana ${missing.length - 30} ta muassasa` : '';
  await sendTelegramText(`⏰ *Kunlik eslatma — ${today}*\n\nHali to'liq baholanmagan muassasalar (${missing.length} ta):\n${lines}${more}`);
}

async function runMonthlyReport() {
  const institutions = await getInstitutionsList();
  const scores = await getScoresObj();
  const now = new Date();
  const prev = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - 1, 1));
  const monthStr = `${prev.getUTCFullYear()}-${String(prev.getUTCMonth() + 1).padStart(2, '0')}`;
  const rows = institutions.map((name, idx) => {
    let total = 0;
    for (const m of SECTION_META) {
      const prefix = `d:${idx}:${m.no}:${monthStr}-`;
      Object.keys(scores).forEach((k) => {
        if (k.startsWith(prefix)) total += dailyScoreFromEntry(scores[k], m);
      });
    }
    return { name, total };
  }).sort((a, b) => b.total - a.total);
  const lines = rows.slice(0, 40).map((r, i) => `${i + 1}. ${r.name} — *${r.total}* ball`).join('\n');
  const more = rows.length > 40 ? `\n… va yana ${rows.length - 40} ta muassasa` : '';
  await sendTelegramText(`🗓️ *Oylik hisobot — ${monthStr}*\n\nMuassasalar reytingi (kunlik ballar yig'indisi):\n${lines}${more}`);
}

async function runDailyBackup() {
  try {
    const scores = await pool.query("SELECT value FROM kv_store WHERE key = 'scores'");
    const adminCfg = await pool.query("SELECT value FROM kv_store WHERE key = 'admin_config'");
    const users = await pool.query('SELECT username, role, name, g, inst FROM app_users ORDER BY username');
    const backup = {
      exported_at: new Date().toISOString(),
      scores: scores.rows.length ? JSON.parse(scores.rows[0].value) : {},
      admin_config: adminCfg.rows.length ? JSON.parse(adminCfg.rows[0].value) : null,
      users: users.rows,
    };
    const p = tashkentParts(new Date());
    const filename = `kpi-backup-${p.year}-${p.month}-${p.day}.json`;
    await sendTelegramDocument(filename, JSON.stringify(backup, null, 2), `📦 Kunlik zaxira nusxa — ${p.year}-${p.month}-${p.day}`);
  } catch (e) {
    console.error('Zaxira nusxa yaratishda xato:', e.message);
    await sendTelegramText(`⚠️ Kunlik zaxira nusxa yaratishda xatolik yuz berdi: ${e.message}`);
  }
}

let lastCrashAlertAt = 0;
function alertOnCrash(kind, err) {
  const now = Date.now();
  if (now - lastCrashAlertAt < 60000) return;
  lastCrashAlertAt = now;
  sendTelegramText(`🚨 *Server xatosi* (${kind})\n\n\`${String(err && err.stack ? err.stack : err).slice(0, 500)}\``).catch(() => {});
}
process.on('uncaughtException', (err) => { console.error('uncaughtException:', err); alertOnCrash('uncaughtException', err); });
process.on('unhandledRejection', (err) => { console.error('unhandledRejection:', err); alertOnCrash('unhandledRejection', err); });

let lastReminderDate = null;
let lastBackupDate = null;
let lastMonthlyReportDate = null;
setInterval(() => {
  const p = tashkentParts(new Date());
  const dateStr = `${p.year}-${p.month}-${p.day}`;
  if (p.hour === '09' && p.minute < '05' && lastReminderDate !== dateStr) {
    lastReminderDate = dateStr;
    runDailyReminder().catch((e) => console.error('runDailyReminder xato:', e.message));
  }
  if (p.hour === '02' && p.minute < '05' && lastBackupDate !== dateStr) {
    lastBackupDate = dateStr;
    runDailyBackup().catch((e) => console.error('runDailyBackup xato:', e.message));
  }
  if (p.day === '01' && p.hour === '09' && p.minute >= '05' && p.minute < '10' && lastMonthlyReportDate !== dateStr) {
    lastMonthlyReportDate = dateStr;
    runMonthlyReport().catch((e) => console.error('runMonthlyReport xato:', e.message));
  }
}, 2 * 60 * 1000);

app.post('/api/admin/run-daily-reminder', requireAuth(['super_admin']), async (req, res) => {
  try { await runDailyReminder(); res.json({ ok: true }); } catch (e) { res.status(500).json({ error: e.message }); }
});
app.post('/api/admin/run-monthly-report', requireAuth(['super_admin']), async (req, res) => {
  try { await runMonthlyReport(); res.json({ ok: true }); } catch (e) { res.status(500).json({ error: e.message }); }
});
app.post('/api/admin/run-backup', requireAuth(['super_admin']), async (req, res) => {
  try { await runDailyBackup(); res.json({ ok: true }); } catch (e) { res.status(500).json({ error: e.message }); }
});

initDb()
  .then(() => {
    app.listen(PORT, () => console.log(`Buxoro KPI server ${PORT}-portda ishga tushdi`));
  })
  .catch((e) => {
    console.error('DB init xatosi:', e);
    app.listen(PORT, () => console.log(`Server ${PORT}-portda ishga tushdi (DB xatosi bilan)`));
  });
