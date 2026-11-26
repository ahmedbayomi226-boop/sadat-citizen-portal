import { createApp } from './app';
import { makePool, migrate } from './db';
(async () => {
  const e = process.env; const url = e.DATABASE_URL || (e.PGHOST && e.PGUSER && e.PGPASSWORD ? `postgresql://${encodeURIComponent(e.PGUSER)}:${encodeURIComponent(e.PGPASSWORD)}@${e.PGHOST}/${e.PGDATABASE ?? 'neondb'}?sslmode=require` : undefined), secret = process.env.JWT_SECRET;
  if (!url || !secret || secret.length < 32) throw new Error('DATABASE_URL and JWT_SECRET (32+ chars) are required');
  const pg = makePool(url); await migrate(pg);
  if (process.env.DEMO_SEED === '1' && process.env.ADMIN_PASSWORD && !(await pg.query('SELECT 1 FROM users LIMIT 1')).rowCount) {
    const { seed } = require('./seed'); await seed(pg, process.env.ADMIN_PASSWORD); console.log('demo data seeded');
  }
  const push = process.env.VAPID_PUBLIC && process.env.VAPID_PRIVATE ? { publicKey: process.env.VAPID_PUBLIC, privateKey: process.env.VAPID_PRIVATE, subject: process.env.VAPID_SUBJECT ?? 'mailto:admin@example.test' } : undefined;
  const app = await createApp(pg, { jwtSecret: secret, storageDir: process.env.STORAGE_DIR || undefined, push });
  const { join } = require('path'); const exp = app.getHttpAdapter().getInstance();
  const dash = join(__dirname, '..', '..', 'dashboard', 'dist');
  if (require('fs').existsSync(dash)) { exp.use('/admin', require('express').static(dash)); }
  const cap = join(__dirname, '..', '..', 'citizen-app');
  if (require('fs').existsSync(cap)) { exp.use('/app', require('express').static(cap)); }
  await app.listen(+(process.env.PORT ?? 3000));
})();
