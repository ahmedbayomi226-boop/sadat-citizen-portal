import { Pool } from 'pg';
import * as argon2 from 'argon2';
// FAKE DATA ONLY. Areas and people below are placeholders, not real.
export async function seed(pg: Pool, adminPassword: string) {
  const d = await pg.query(`INSERT INTO areas(name_ar,kind) VALUES('الحي الأول (تجريبي)','district'),('الحي الثاني (تجريبي)','district') RETURNING id`);
  await pg.query(`INSERT INTO areas(name_ar,kind,parent_id) VALUES('منطقة تجريبية أ','neighborhood',$1),('قرية تجريبية ب','village',$2)`, [d.rows[0].id, d.rows[1].id]);
  await pg.query(`INSERT INTO categories(name_ar,sla_hours) VALUES('شكوى عامة',72),('مياه',48),('صرف صحي',48),('كهرباء',48),('طرق',96),('إنارة',72),('نظافة',48),('مساعدات اجتماعية',120),('تعليم وصحة',96),('طلب مقابلة',168),('مقترح',240),('أخرى',96)`);
  await pg.query(`INSERT INTO settings VALUES('upload',$1),('overdue_default_hours',$2)`, [{ max_files: 5, max_mb: 5, types: ['image/jpeg', 'image/png', 'application/pdf'] }, 72]);
  const u = await pg.query(`INSERT INTO users(type,full_name) VALUES('staff','مدير النظام (تجريبي)') RETURNING id`);
  await pg.query(`INSERT INTO staff_profiles(user_id,role,email,password_hash) VALUES($1,'sysadmin','admin@example.test',$2)`, [u.rows[0].id, await argon2.hash(adminPassword)]);
}
