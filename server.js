const express = require('express');
const path = require('path');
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

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS kv_store (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
  `);
  console.log('DB tayyor: kv_store jadvali mavjud.');
}

app.use(express.json({ limit: '8mb' }));

const KEY_RE = /^[a-zA-Z0-9_:-]{1,200}$/;

app.get('/api/health', async (req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({ ok: true, db: true });
  } catch (e) {
    res.status(500).json({ ok: false, db: false, error: e.message });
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

app.put('/api/kv/:key', async (req, res) => {
  const { key } = req.params;
  const { value } = req.body || {};
  if (!KEY_RE.test(key)) return res.status(400).json({ error: 'Noto\'g\'ri kalit' });
  if (typeof value !== 'string') return res.status(400).json({ error: 'value satr (string) bo\'lishi kerak' });
  if (Buffer.byteLength(value, 'utf8') > 6 * 1024 * 1024) return res.status(413).json({ error: 'qiymat juda katta' });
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

app.delete('/api/kv/:key', async (req, res) => {
  const { key } = req.params;
  if (!KEY_RE.test(key)) return res.status(400).json({ error: 'Noto\'g\'ri kalit' });
  try {
    await pool.query('DELETE FROM kv_store WHERE key = $1', [key]);
    res.json({ key, ok: true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'server xatosi' });
  }
});

app.post('/api/notify-score', async (req, res) => {
  const token = process.env.TELEGRAM_BOT_TOKEN;
  const chatIds = (process.env.TELEGRAM_CHAT_ID || '').split(',').map((s) => s.trim()).filter(Boolean);
  if (!token || chatIds.length === 0) return res.json({ ok: false, skipped: true });
  const { institution, sectionNo, sectionTitle, evaluator, score, maxScore, action } = req.body || {};
  if (!institution || !sectionNo) return res.status(400).json({ error: 'ma\'lumot yetarli emas' });
  const actionLabel = action === 'edit' ? '✏️ Tahrirlandi' : '🆕 Yangi baholash';
  const when = new Date().toLocaleString('uz-UZ', { timeZone: 'Asia/Tashkent' });
  const text = `📊 *${actionLabel}*\n\n🏥 Muassasa: *${institution}*\n📋 Bo'lim: ${sectionNo}. ${sectionTitle || ''}\n👤 Baholovchi: ${evaluator || 'noma\'lum'}\n⭐ Ball: *${score}/${maxScore}*\n🕒 ${when}`;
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

// Vaqtinchalik yordamchi: bot tokenini sozlagandan so'ng chat_id'ni topish uchun.
// Foydalanish: botga xabar yuboring (yoki guruhga qo'shing va yozing), keyin ushbu manzilni oching:
// https://<domen>/api/telegram-chatid-helper?key=<TELEGRAM_BOT_TOKEN ning birinchi 12 belgisi>
app.get('/api/telegram-chatid-helper', async (req, res) => {
  const token = process.env.TELEGRAM_BOT_TOKEN;
  if (!token) return res.status(400).json({ error: 'TELEGRAM_BOT_TOKEN sozlanmagan' });
  if (req.query.key !== token.slice(0, 12)) return res.status(403).json({ error: 'ruxsat yo\'q' });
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

initDb()
  .then(() => {
    app.listen(PORT, () => console.log(`Buxoro KPI server ${PORT}-portda ishga tushdi`));
  })
  .catch((e) => {
    console.error('DB init xatosi:', e);
    app.listen(PORT, () => console.log(`Server ${PORT}-portda ishga tushdi (DB xatosi bilan)`));
  });
