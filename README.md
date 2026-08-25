# Buxoro KPI — onlayn versiya

Node.js/Express backend + Postgres bazasi bilan ishlaydigan to'liq versiya.
Barcha fayllar bitta papkada: `server.js` (backend), `index.html` (frontend, backend orqali serverdan uzatiladi).

## Railway'da joylashtirish (tayyor loyihaga ulash uchun)

1. Ushbu kodni GitHub repo'ga yuklang (push qiling).
2. Railway loyihasida (`hisobot-bot`) yangi xizmat GitHub repo orqali yaratiladi.
3. `buxoro-kpi-db` (Postgres) xizmatidagi `DATABASE_URL`ni ilova xizmatiga ulash uchun quyidagi
   muhit o'zgaruvchisi qo'yiladi:
   `DATABASE_URL=${{buxoro-kpi-db.DATABASE_URL}}`
4. Domen yaratiladi (`generate-domain`).

## Muhim: Postgres uchun doimiy hajm (volume)

Hozircha `buxoro-kpi-db` xizmatida **doimiy volume ulanmagan** — bu MCP orqali
avtomatik qilib bo'lmaydigan yagona qadam. Agar volume bo'lmasa, xizmat qayta
ishga tushganda (redeploy/restart) barcha ma'lumotlar (baholar, fayllar) YO'QOLADI.

Buni tuzatish uchun (30 soniya, faqat bir marta):
Railway dashboard → **buxoro-kpi-db** xizmati → **Settings** → **Volumes** →
**"+ New Volume"** → Mount path: `/var/lib/postgresql/data/pgdata`

## Lokal ishga tushirish

```bash
npm install
DATABASE_URL=postgres://user:pass@localhost:5432/dbname npm start
```
