import { Pool } from 'pg';
import { readFileSync, readdirSync } from 'fs';
import { join } from 'path';
export function makePool(url: string) { return new Pool({ connectionString: url }); }
export async function migrate(pool: Pool) {
  await pool.query('CREATE TABLE IF NOT EXISTS schema_migrations(name text PRIMARY KEY)');
  const dir = join(__dirname, '..', '..', 'db');
  for (const f of readdirSync(dir).filter(f => f.endsWith('.sql')).sort()) {
    const done = await pool.query('SELECT 1 FROM schema_migrations WHERE name=$1', [f]);
    if (done.rowCount) continue;
    await pool.query(readFileSync(join(dir, f), 'utf8'));
    await pool.query('INSERT INTO schema_migrations VALUES($1)', [f]);
  }
}
