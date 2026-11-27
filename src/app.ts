import 'reflect-metadata';
import { Module, Controller, Get, Post, Patch, Body, Param, Query, Req, Inject, Injectable, CanActivate, ExecutionContext, SetMetadata, UseGuards,
  UnauthorizedException, ForbiddenException, BadRequestException, NotFoundException, HttpCode, Global, HttpException, Res } from '@nestjs/common';
import { NestFactory, Reflector } from '@nestjs/core';
import { Pool } from 'pg';
import * as argon2 from 'argon2';
import * as jwt from 'jsonwebtoken';
import { can, Role } from './rbac';
import { randomUUID, createHash, randomInt } from 'crypto';
import { mkdir, writeFile, readFile } from 'fs/promises';
import { join } from 'path';

export const PG = 'PG'; export const CFG = 'CFG';
export interface Cfg { jwtSecret: string; storageDir?: string; push?: { publicKey: string; privateKey: string; subject: string; send?: (sub: any, payload: string) => Promise<any> }; signupLimitPerHour?: number; dailyRequestLimit?: number }
const Perm = (p: string) => SetMetadata('perm', p);

async function audit(pg: Pool, actor: string | null, action: string, entity?: string, id?: string, meta: any = {}, ip?: string) {
  await pg.query('INSERT INTO audit_log(actor_id,action,entity,entity_id,meta,ip) VALUES($1,$2,$3,$4,$5,$6)', [actor, action, entity ?? null, id ?? null, meta, ip ?? null]);
}

async function savePush(pg: Pool, userId: string, b: any) {
  const e = String(b?.endpoint ?? ''), k = b?.keys ?? {};
  if (!/^https:\/\//.test(e) || e.length > 2000 || !k.p256dh || !k.auth) throw new BadRequestException('invalid subscription');
  await pg.query(`INSERT INTO push_subscriptions(user_id,endpoint,p256dh,auth) VALUES($1,$2,$3,$4) ON CONFLICT(endpoint) DO UPDATE SET user_id=$1,p256dh=$3,auth=$4`, [userId, e, String(k.p256dh), String(k.auth)]);
  return { ok: true };
}
export function installPush(cfg: Cfg, pg: Pool) {
  if (!cfg.push) { pushHook = null; return; }
  const wp = require('web-push'); wp.setVapidDetails(cfg.push.subject, cfg.push.publicKey, cfg.push.privateKey);
  const send = cfg.push.send ?? ((sub: any, payload: string) => wp.sendNotification(sub, payload, { TTL: 3600 }));
  pushHook = (userId, payload) => {
    pg.query('SELECT endpoint,p256dh,auth FROM push_subscriptions WHERE user_id=$1', [userId]).then(r => Promise.all(r.rows.map(async (x: any) => {
      try { await send({ endpoint: x.endpoint, keys: { p256dh: x.p256dh, auth: x.auth } }, JSON.stringify(payload)); }
      catch (e: any) { if (e?.statusCode === 404 || e?.statusCode === 410) await pg.query('DELETE FROM push_subscriptions WHERE endpoint=$1', [x.endpoint]); }
    }))).catch(() => {});
  };
}

@Injectable()
class AuthGuard implements CanActivate {
  constructor(@Inject(PG) private pg: Pool, @Inject(CFG) private cfg: Cfg, @Inject(Reflector) private rf: Reflector) {}
  async canActivate(ctx: ExecutionContext) {
    const req = ctx.switchToHttp().getRequest();
    const h: string = req.headers.authorization ?? '';
    if (!h.startsWith('Bearer ')) throw new UnauthorizedException('login required');
    let p: any;
    try { p = jwt.verify(h.slice(7), this.cfg.jwtSecret, { algorithms: ['HS256'], audience: 'staff' }); } catch { throw new UnauthorizedException('bad token'); }
    const r = await this.pg.query(`SELECT u.id,u.is_active,s.role,s.token_version FROM users u JOIN staff_profiles s ON s.user_id=u.id WHERE u.id=$1`, [p.sub]);
    const u = r.rows[0];
    if (!u || !u.is_active || u.token_version !== p.tv) throw new UnauthorizedException('session revoked');
    req.user = { id: u.id, role: u.role as Role };
    const need = this.rf.get<string>('perm', ctx.getHandler());
    if (need && !can(u.role, need)) {
      await audit(this.pg, u.id, 'permission_denied', 'route', ctx.getHandler().name, { need }, req.ip);
      throw new ForbiddenException('not allowed');
    }
    return true;
  }
}

@Controller()
class AuthController {
  constructor(@Inject(PG) private pg: Pool, @Inject(CFG) private cfg: Cfg) {}
  @Post('auth/staff/login') @HttpCode(200)
  async login(@Body() b: { email?: string; password?: string }, @Req() req: any) {
    const email = String(b?.email ?? '').toLowerCase().trim(); const pw = String(b?.password ?? '');
    const r = await this.pg.query(`SELECT u.id,u.is_active,s.* FROM staff_profiles s JOIN users u ON u.id=s.user_id WHERE s.email=$1`, [email]);
    const s = r.rows[0];
    const fail = async (why: string) => { await audit(this.pg, s?.id ?? null, 'login_failed', 'staff', email, { why }, req.ip); throw new UnauthorizedException('invalid credentials'); };
    if (!s || !s.is_active) { await argon2.hash(pw); return fail('unknown'); }
    if (s.locked_until && new Date(s.locked_until) > new Date()) return fail('locked');
    if (!(await argon2.verify(s.password_hash, pw))) {
      const n = s.failed_attempts + 1;
      await this.pg.query('UPDATE staff_profiles SET failed_attempts=$2, locked_until=CASE WHEN $2>=5 THEN now()+interval \'15 minutes\' ELSE NULL END WHERE user_id=$1', [s.id, n]);
      return fail('bad_password');
    }
    await this.pg.query('UPDATE staff_profiles SET failed_attempts=0, locked_until=NULL WHERE user_id=$1', [s.id]);
    await audit(this.pg, s.id, 'login_ok', 'staff', s.id, {}, req.ip);
    const token = jwt.sign({ sub: s.id, tv: s.token_version, aud: 'staff' }, this.cfg.jwtSecret, { algorithm: 'HS256', expiresIn: '8h' });
    return { token, role: s.role };
  }
}

@Controller()
@UseGuards(AuthGuard)
class StaffController {
  constructor(@Inject(PG) private pg: Pool) {}
  @Get('me') async me(@Req() req: any) {
    const r = await this.pg.query(`SELECT u.id,u.full_name,s.email,s.role FROM users u JOIN staff_profiles s ON s.user_id=u.id WHERE u.id=$1`, [req.user.id]);
    return r.rows[0];
  }
  @Get('staff') @Perm('staff:manage') async list() {
    return (await this.pg.query(`SELECT u.id,u.full_name,u.is_active,s.email,s.role,coalesce((SELECT array_agg(area_id) FROM staff_area_scope WHERE staff_id=u.id),'{}') AS area_ids FROM users u JOIN staff_profiles s ON s.user_id=u.id ORDER BY u.created_at`)).rows;
  }
  @Post('staff') @Perm('staff:manage') async create(@Body() b: any, @Req() req: any) {
    const roles = ['sysadmin', 'manager', 'area_supervisor', 'agent', 'report_reader'];
    if (!b?.full_name || !/^\S+@\S+\.\S+$/.test(b?.email ?? '') || !roles.includes(b?.role) || String(b?.password ?? '').length < 10) throw new BadRequestException('invalid staff data (password min 10 chars)');
    const areaIds: number[] = Array.isArray(b.area_ids) ? b.area_ids.map(Number) : [];
    if (b.role === 'area_supervisor' && !areaIds.length) throw new BadRequestException('area supervisor needs areas');
    const hash = await argon2.hash(b.password);
    const c = await this.pg.connect();
    try {
      await c.query('BEGIN');
      const u = await c.query(`INSERT INTO users(type,full_name) VALUES('staff',$1) RETURNING id`, [b.full_name]);
      await c.query('INSERT INTO staff_profiles(user_id,role,email,password_hash) VALUES($1,$2,$3,$4)', [u.rows[0].id, b.role, b.email.toLowerCase(), hash]);
      for (const a of areaIds) await c.query('INSERT INTO staff_area_scope VALUES($1,$2)', [u.rows[0].id, a]);
      await c.query('COMMIT');
      await audit(this.pg, req.user.id, 'staff_created', 'staff', u.rows[0].id, { role: b.role, areaIds }, req.ip);
      return { id: u.rows[0].id };
    } catch (e: any) { await c.query('ROLLBACK'); if (e.code === '23505') throw new BadRequestException('email exists'); throw e; } finally { c.release(); }
  }
  @Patch('staff/:id') @Perm('staff:manage') async update(@Param('id') id: string, @Body() b: any, @Req() req: any) {
    if (id === req.user.id && (b.is_active === false || (b.role && b.role !== 'sysadmin'))) throw new BadRequestException('cannot demote or disable yourself');
    const cur = await this.pg.query('SELECT 1 FROM staff_profiles WHERE user_id=$1', [id]);
    if (!cur.rowCount) throw new NotFoundException();
    if (b.role) await this.pg.query('UPDATE staff_profiles SET role=$2, token_version=token_version+1 WHERE user_id=$1', [id, b.role]);
    if (typeof b.is_active === 'boolean') {
      await this.pg.query('UPDATE users SET is_active=$2 WHERE id=$1', [id, b.is_active]);
      if (!b.is_active) await this.pg.query('UPDATE staff_profiles SET token_version=token_version+1 WHERE user_id=$1', [id]);
    }
    await audit(this.pg, req.user.id, 'staff_updated', 'staff', id, { role: b.role, is_active: b.is_active }, req.ip);
    return { ok: true };
  }
  // Password reset is done by staff after confirming the citizen by phone call (no SMS). The temporary password is returned once to the staff member.
  @Post('citizens/:id/reset-password') @Perm('citizens:reset') async resetPw(@Param('id') id: string, @Req() req: any) {
    if (!/^[0-9a-f-]{36}$/.test(id)) throw new NotFoundException();
    const u = (await this.pg.query(`SELECT id,phone_verified FROM users WHERE id=$1 AND type='citizen'`, [id])).rows[0];
    if (!u) throw new NotFoundException();
    if (!u.phone_verified) throw new BadRequestException('confirm the citizen phone by call first');
    const alphabet = 'abcdefghjkmnpqrstuvwxyz23456789'; let temp = ''; for (let i = 0; i < 10; i++) temp += alphabet[randomInt(alphabet.length)];
    await this.pg.query('UPDATE users SET password_hash=$2, token_version=token_version+1, failed_attempts=0, locked_until=NULL WHERE id=$1', [id, await argon2.hash(temp)]);
    await audit(this.pg, req.user.id, 'citizen_password_reset_by_staff', 'citizen', id, {}, req.ip);
    return { temp_password: temp };
  }
  @Post('citizens/:id/phone-verified') @Perm('calls:write') async verifyPhone(@Param('id') id: string, @Req() req: any) {
    const r = await this.pg.query(`UPDATE users SET phone_verified=true WHERE id=$1 AND type='citizen'`, [id]);
    if (!r.rowCount) throw new NotFoundException();
    await audit(this.pg, req.user.id, 'citizen_phone_verified_by_call', 'citizen', id, {}, req.ip); return { ok: true };
  }
  @Get('areas') async areas() { return (await this.pg.query('SELECT * FROM areas WHERE is_active ORDER BY id')).rows; }
  @Post('areas') @Perm('areas:manage') async addArea(@Body() b: any, @Req() req: any) {
    if (!b?.name_ar || !['district', 'neighborhood', 'village'].includes(b?.kind)) throw new BadRequestException('invalid area');
    const r = await this.pg.query('INSERT INTO areas(name_ar,kind,parent_id) VALUES($1,$2,$3) RETURNING id', [b.name_ar, b.kind, b.parent_id ?? null]);
    await audit(this.pg, req.user.id, 'area_created', 'area', String(r.rows[0].id), b, req.ip); return r.rows[0];
  }
  @Patch('areas/:id') @Perm('areas:manage') async editArea(@Param('id') id: string, @Body() b: any, @Req() req: any) {
    await this.pg.query('UPDATE areas SET name_ar=coalesce($2,name_ar), is_active=coalesce($3,is_active) WHERE id=$1', [id, b.name_ar ?? null, b.is_active ?? null]);
    await audit(this.pg, req.user.id, 'area_updated', 'area', id, b, req.ip); return { ok: true };
  }
  @Get('categories') async cats() { return (await this.pg.query('SELECT * FROM categories WHERE is_active ORDER BY id')).rows; }
  @Post('categories') @Perm('categories:manage') async addCat(@Body() b: any, @Req() req: any) {
    if (!b?.name_ar) throw new BadRequestException('invalid category');
    const r = await this.pg.query('INSERT INTO categories(name_ar,sla_hours) VALUES($1,$2) RETURNING id', [b.name_ar, b.sla_hours ?? 72]);
    await audit(this.pg, req.user.id, 'category_created', 'category', String(r.rows[0].id), b, req.ip); return r.rows[0];
  }
  @Get('audit') @Perm('audit:read') async auditList(@Query('limit') limit = '100') {
    return (await this.pg.query('SELECT id,actor_id,action,entity,entity_id,at FROM audit_log ORDER BY id DESC LIMIT $1', [Math.min(+limit || 100, 500)])).rows;
  }
}


export function normPhone(raw: string): string | null {
  const d = String(raw ?? '').replace(/[\s\-()]/g, '').replace(/[٠-٩]/g, c => String('٠١٢٣٤٥٦٧٨٩'.indexOf(c)));
  const m = d.match(/^(?:\+?20|0)?(1[0125]\d{8})$/);
  return m ? '+20' + m[1] : null;
}

@Injectable()
class CitizenGuard implements CanActivate {
  constructor(@Inject(PG) private pg: Pool, @Inject(CFG) private cfg: Cfg) {}
  async canActivate(ctx: ExecutionContext) {
    const req = ctx.switchToHttp().getRequest();
    const h: string = req.headers.authorization ?? '';
    if (!h.startsWith('Bearer ')) throw new UnauthorizedException('login required');
    let p: any;
    try { p = jwt.verify(h.slice(7), this.cfg.jwtSecret, { algorithms: ['HS256'], audience: 'citizen' }); } catch { throw new UnauthorizedException('bad token'); }
    const r = await this.pg.query(`SELECT id,is_active,token_version FROM users WHERE id=$1 AND type='citizen'`, [p.sub]);
    const u = r.rows[0];
    if (!u || !u.is_active || u.token_version !== p.tv) throw new UnauthorizedException('session revoked');
    req.citizen = { id: u.id };
    return true;
  }
}

@Controller()
class CitizenAuthController {
  private hits = new Map<string, number[]>();
  constructor(@Inject(PG) private pg: Pool, @Inject(CFG) private cfg: Cfg) {}
  private limited(ip: string) {
    const now = Date.now(), max = this.cfg.signupLimitPerHour ?? 10;
    const arr = (this.hits.get(ip) ?? []).filter(t => now - t < 3600_000);
    arr.push(now); this.hits.set(ip, arr); return arr.length > max;
  }
  private token(id: string, tv: number) { return jwt.sign({ sub: id, tv, aud: 'citizen' }, this.cfg.jwtSecret, { algorithm: 'HS256', expiresIn: '30d' }); }
  @Get('areas/public') async areas() { return (await this.pg.query('SELECT id,name_ar FROM areas WHERE is_active ORDER BY id')).rows; }
  @Post('auth/citizen/signup')
  async signup(@Body() b: any, @Req() req: any) {
    if (this.limited(req.ip)) throw new HttpException('too many signups, try later', 429);
    const phone = normPhone(b?.phone); const name = String(b?.full_name ?? '').trim(); const pw = String(b?.password ?? '');
    if (!phone) throw new BadRequestException('invalid Egyptian mobile number');
    if (name.length < 3 || name.length > 100) throw new BadRequestException('full name required');
    if (pw.length < 8) throw new BadRequestException('password min 8 chars');
    if (!Number.isInteger(b?.area_id)) throw new BadRequestException('area required');
    const a = await this.pg.query('SELECT 1 FROM areas WHERE id=$1 AND is_active', [b.area_id]);
    if (!a.rowCount) throw new BadRequestException('unknown area');
    try {
      const r = await this.pg.query(`INSERT INTO users(type,phone,full_name,area_id,password_hash) VALUES('citizen',$1,$2,$3,$4) RETURNING id,token_version`, [phone, name, b.area_id, await argon2.hash(pw)]);
      await audit(this.pg, r.rows[0].id, 'citizen_signup', 'citizen', r.rows[0].id, { phone_verified: false }, req.ip);
      return { token: this.token(r.rows[0].id, r.rows[0].token_version), phone_verified: false };
    } catch (e: any) { if (e.code === '23505') throw new HttpException('phone already registered', 409); throw e; }
  }
  @Post('auth/citizen/login') @HttpCode(200)
  async login(@Body() b: any, @Req() req: any) {
    const phone = normPhone(b?.phone); const pw = String(b?.password ?? '');
    const r = phone ? await this.pg.query(`SELECT id,is_active,password_hash,failed_attempts,locked_until,token_version,phone_verified FROM users WHERE phone=$1 AND type='citizen'`, [phone]) : { rows: [] as any[] };
    const u = r.rows[0];
    const fail = async (why: string) => { await audit(this.pg, u?.id ?? null, 'citizen_login_failed', 'citizen', u?.id ?? null as any, { why }, req.ip); throw new UnauthorizedException('invalid credentials'); };
    if (!u || !u.is_active) { await argon2.hash(pw); return fail('unknown'); }
    if (u.locked_until && new Date(u.locked_until) > new Date()) return fail('locked');
    if (!(await argon2.verify(u.password_hash, pw))) {
      const n = u.failed_attempts + 1;
      await this.pg.query(`UPDATE users SET failed_attempts=$2, locked_until=CASE WHEN $2>=5 THEN now()+interval '15 minutes' ELSE NULL END WHERE id=$1`, [u.id, n]);
      return fail('bad_password');
    }
    await this.pg.query('UPDATE users SET failed_attempts=0, locked_until=NULL WHERE id=$1', [u.id]);
    return { token: this.token(u.id, u.token_version), phone_verified: u.phone_verified };
  }
}

@Controller('citizen')
@UseGuards(CitizenGuard)
class CitizenController {
  constructor(@Inject(PG) private pg: Pool) {}
  @Get('me') async me(@Req() req: any) {
    return (await this.pg.query('SELECT id,full_name,phone,area_id,phone_verified FROM users WHERE id=$1', [req.citizen.id])).rows[0];
  }
  @Patch('me') async upd(@Body() b: any, @Req() req: any) {
    if (b?.area_id !== undefined && !(await this.pg.query('SELECT 1 FROM areas WHERE id=$1 AND is_active', [b.area_id])).rowCount) throw new BadRequestException('unknown area');
    if (b?.full_name !== undefined && String(b.full_name).trim().length < 3) throw new BadRequestException('full name required');
    await this.pg.query('UPDATE users SET full_name=coalesce($2,full_name), area_id=coalesce($3,area_id) WHERE id=$1', [req.citizen.id, b?.full_name?.trim() ?? null, b?.area_id ?? null]);
    return { ok: true };
  }
}

// ================= Phase 3: requests =================
const TRANSITIONS: Record<string, string[]> = {
  new: ['in_review', 'rejected'],
  in_review: ['assigned', 'rejected'],
  assigned: ['in_review', 'contacting', 'in_progress', 'waiting_info', 'rejected'],
  contacting: ['in_progress', 'waiting_info', 'answered', 'rejected'],
  in_progress: ['contacting', 'waiting_info', 'answered', 'rejected'],
  waiting_info: ['in_progress'],
  answered: ['in_progress', 'closed'],
  closed: ['in_progress'],
  rejected: ['in_review'],
};
const CLOSE_OUTCOMES = ['resolved', 'not_resolved', 'referred', 'citizen_withdrawn'];
const REOPEN_FROM = ['closed', 'rejected'];
const PRIORITIES = ['low', 'normal', 'high', 'urgent'];
const STATUS_AR: Record<string, string> = { new: 'جديد', in_review: 'قيد المراجعة', assigned: 'تم الإسناد', contacting: 'جارٍ التواصل', in_progress: 'قيد الإجراء', waiting_info: 'بانتظار معلومات منك', answered: 'تم الرد', closed: 'مغلق', rejected: 'مرفوض أو خارج الاختصاص' };
const MAGIC: Record<string, (b: Buffer) => boolean> = {
  'image/jpeg': b => b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff,
  'image/png': b => b.subarray(0, 4).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47])),
  'application/pdf': b => b.subarray(0, 4).toString() === '%PDF',
};
const OVERDUE_SQL = `(r.status NOT IN ('closed','rejected','answered') AND r.created_at + (c.sla_hours||' hours')::interval < now())`;

// which requests may this staff user see
function scopeSql(u: { id: string; role: Role }, startIdx: number): { sql: string; params: any[] } {
  if (u.role === 'sysadmin' || u.role === 'manager') return { sql: 'true', params: [] };
  if (u.role === 'area_supervisor') return { sql: `(r.area_id IN (SELECT area_id FROM staff_area_scope WHERE staff_id=$${startIdx}) OR r.area_id IN (SELECT id FROM areas WHERE parent_id IN (SELECT area_id FROM staff_area_scope WHERE staff_id=$${startIdx})))`, params: [u.id] };
  if (u.role === 'agent') return { sql: `r.assigned_to=$${startIdx}`, params: [u.id] };
  return { sql: 'false', params: [] };
}
let pushHook: ((userId: string, payload: any) => void) | null = null;
async function notify(pg: Pool | any, userId: string | null, requestId: string, type: string, body: string) {
  if (!userId) return;
  await pg.query('INSERT INTO notifications(user_id,request_id,type,body) VALUES($1,$2,$3,$4)', [userId, requestId, type, body]);
  // push is best effort and sent after the DB write; text only, no personal details beyond the notification text
  if (pushHook) pushHook(userId, { body, request_id: requestId, type });
}
async function changeStatus(pg: Pool, reqId: string, to: string, by: string, note?: string, extra?: { reason?: string; outcome?: string }) {
  const c = await pg.connect();
  try {
    await c.query('BEGIN');
    const cur = (await c.query('SELECT status,citizen_id,ref_no,assigned_to FROM requests WHERE id=$1 FOR UPDATE', [reqId])).rows[0];
    if (!cur) throw new NotFoundException();
    if (!(TRANSITIONS[cur.status] ?? []).includes(to)) throw new BadRequestException(`transition ${cur.status} -> ${to} not allowed`);
    await c.query(`UPDATE requests SET status=$2, updated_at=now(), closed_at=CASE WHEN $2='closed' THEN now() ELSE NULL END,
      close_reason=CASE WHEN $2='closed' THEN $3 ELSE NULL END, close_outcome=CASE WHEN $2='closed' THEN $4 ELSE NULL END,
      rating=CASE WHEN $2='closed' THEN rating END, rating_comment=CASE WHEN $2='closed' THEN rating_comment END, rated_at=CASE WHEN $2='closed' THEN rated_at END WHERE id=$1`, [reqId, to, extra?.reason ?? null, extra?.outcome ?? null]);
    await c.query('INSERT INTO request_status_history(request_id,from_status,to_status,changed_by,note) VALUES($1,$2,$3,$4,$5)', [reqId, cur.status, to, by, note ?? null]);
    await notify(c, cur.citizen_id, reqId, 'status', `طلبك ${cur.ref_no}: ${STATUS_AR[to]}`);
    await c.query('COMMIT');
    return cur;
  } catch (e) { await c.query('ROLLBACK'); throw e; } finally { c.release(); }
}

@Controller('citizen')
@UseGuards(CitizenGuard)
class CitizenRequestsController {
  constructor(@Inject(PG) private pg: Pool, @Inject(CFG) private cfg: Cfg) {}
  @Post('requests')
  async create(@Body() b: any, @Req() req: any) {
    const title = String(b?.title ?? '').trim(), desc = String(b?.description ?? '').trim();
    if (title.length < 3 || title.length > 120) throw new BadRequestException('title 3-120 chars');
    if (desc.length < 10 || desc.length > 5000) throw new BadRequestException('description 10-5000 chars');
    const cat = (await this.pg.query('SELECT id,default_priority FROM categories WHERE id=$1 AND is_active', [b?.category_id])).rows[0];
    if (!cat) throw new BadRequestException('unknown category');
    if (!(await this.pg.query('SELECT 1 FROM areas WHERE id=$1 AND is_active', [b?.area_id])).rowCount) throw new BadRequestException('unknown area');
    const n = (await this.pg.query(`SELECT count(*)::int c FROM requests WHERE citizen_id=$1 AND created_at > now()-interval '1 day'`, [req.citizen.id])).rows[0].c;
    if (n >= (this.cfg.dailyRequestLimit ?? 10)) throw new HttpException('daily request limit reached', 429);
    const c = await this.pg.connect();
    try {
      await c.query('BEGIN');
      // priority is never taken from the citizen
      const r = (await c.query(`INSERT INTO requests(citizen_id,category_id,area_id,title,description,priority) VALUES($1,$2,$3,$4,$5,$6) RETURNING id,ref_no`, [req.citizen.id, cat.id, b.area_id, title, desc, cat.default_priority])).rows[0];
      await c.query(`INSERT INTO request_status_history(request_id,to_status,changed_by) VALUES($1,'new',$2)`, [r.id, req.citizen.id]);
      await notify(c, req.citizen.id, r.id, 'created', `تم استلام طلبك برقم ${r.ref_no}`);
      await c.query('COMMIT'); return r;
    } catch (e) { await c.query('ROLLBACK'); throw e; } finally { c.release(); }
  }
  @Get('catalog') async catalog() {
    return { categories: (await this.pg.query('SELECT id,name_ar FROM categories WHERE is_active ORDER BY id')).rows, areas: (await this.pg.query('SELECT id,name_ar FROM areas WHERE is_active ORDER BY id')).rows };
  }
  @Get('requests') async mine(@Req() req: any) {
    return (await this.pg.query(`SELECT r.id,r.ref_no,r.title,r.status,r.category_id,r.created_at,r.updated_at FROM requests r WHERE r.citizen_id=$1 ORDER BY r.created_at DESC LIMIT 200`, [req.citizen.id])).rows;
  }
  private async own(id: string, citizen: string) {
    if (!/^[0-9a-f-]{36}$/.test(id)) throw new NotFoundException();
    const r = (await this.pg.query('SELECT * FROM requests WHERE id=$1 AND citizen_id=$2', [id, citizen])).rows[0];
    if (!r) throw new NotFoundException(); // same answer whether it exists for someone else or not
    return r;
  }
  @Get('requests/:id') async detail(@Param('id') id: string, @Req() req: any) {
    const r = await this.own(id, req.citizen.id);
    const hist = (await this.pg.query('SELECT from_status,to_status,at FROM request_status_history WHERE request_id=$1 ORDER BY id', [id])).rows;
    const replies = (await this.pg.query(`SELECT a.full_name AS author_name, (rp.author_id=$2) AS mine, rp.body, rp.at FROM request_replies rp JOIN users a ON a.id=rp.author_id WHERE rp.request_id=$1 AND rp.visible_to_citizen ORDER BY rp.id`, [id, req.citizen.id])).rows
      .map((x: any) => ({ from: x.mine ? 'me' : 'staff', body: x.body, at: x.at }));
    const atts = (await this.pg.query('SELECT id,mime,size FROM attachments WHERE request_id=$1', [id])).rows;
    return { id: r.id, ref_no: r.ref_no, title: r.title, description: r.description, status: r.status, status_ar: STATUS_AR[r.status], category_id: r.category_id, area_id: r.area_id, created_at: r.created_at, close_outcome: r.close_outcome, rating: r.rating, rating_comment: r.rating_comment, history: hist, replies, attachments: atts };
  }
  @Post('requests/:id/rating')
  async rate(@Param('id') id: string, @Body() b: any, @Req() req: any) {
    const r = await this.own(id, req.citizen.id);
    const n = Number(b?.rating); const comment = String(b?.comment ?? '').trim().slice(0, 500);
    if (!Number.isInteger(n) || n < 1 || n > 5) throw new BadRequestException('rating 1-5');
    if (r.status !== 'closed') throw new BadRequestException('rating allowed only after the request is closed');
    if (r.rating) throw new BadRequestException('already rated');
    await this.pg.query('UPDATE requests SET rating=$2, rating_comment=$3, rated_at=now() WHERE id=$1', [id, n, comment || null]);
    return { ok: true };
  }
  @Post('requests/:id/replies')
  async reply(@Param('id') id: string, @Body() b: any, @Req() req: any) {
    const r = await this.own(id, req.citizen.id);
    const body = String(b?.body ?? '').trim();
    if (body.length < 2 || body.length > 3000) throw new BadRequestException('reply 2-3000 chars');
    if (r.status !== 'waiting_info') throw new BadRequestException('reply allowed only when information was requested');
    await this.pg.query('INSERT INTO request_replies(request_id,author_id,visible_to_citizen,body) VALUES($1,$2,true,$3)', [id, req.citizen.id, body]);
    await changeStatus(this.pg, id, 'in_progress', req.citizen.id, 'رد المواطن');
    await notify(this.pg, r.assigned_to, id, 'citizen_reply', `رد المواطن على الطلب ${r.ref_no}`);
    return { ok: true };
  }
  @Post('requests/:id/attachments')
  async upload(@Param('id') id: string, @Req() req: any) {
    const r = await this.own(id, req.citizen.id);
    if (!['new', 'waiting_info', 'in_review'].includes(r.status)) throw new BadRequestException('cannot add files now');
    const lim = (await this.pg.query(`SELECT value FROM settings WHERE key='upload'`)).rows[0].value;
    const mime = String(req.headers['content-type'] ?? '').split(';')[0].trim();
    if (!lim.types.includes(mime)) throw new BadRequestException('file type not allowed');
    if ((await this.pg.query('SELECT count(*)::int c FROM attachments WHERE request_id=$1', [id])).rows[0].c >= lim.max_files) throw new BadRequestException('too many files');
    const max = lim.max_mb * 1024 * 1024;
    const chunks: Buffer[] = []; let size = 0;
    await new Promise<void>((ok, bad) => {
      req.on('data', (d: Buffer) => { size += d.length; if (size > 50 * 1024 * 1024) req.destroy(); else if (size <= max) chunks.push(d); });
      req.on('end', () => ok()); req.on('error', bad);
    });
    if (size > max) throw new HttpException('file too large', 413);
    const buf = Buffer.concat(chunks);
    if (!buf.length || !MAGIC[mime](buf)) throw new BadRequestException('file content does not match its type');
    let key: string | null = null;
    if (this.cfg.storageDir) { key = randomUUID(); await mkdir(this.cfg.storageDir, { recursive: true }); await writeFile(join(this.cfg.storageDir, key), buf, { mode: 0o600 }); }
    const a = (await this.pg.query(`INSERT INTO attachments(request_id,storage_key,data,mime,size,checksum,uploaded_by,scanned) VALUES($1,$2,$3,$4,$5,$6,$7,false) RETURNING id`, [id, key, key ? null : buf, mime, buf.length, createHash('sha256').update(buf).digest('hex'), req.citizen.id])).rows[0];
    return { id: a.id };
  }
  @Get('attachments/:id')
  async file(@Param('id') id: string, @Req() req: any, @Res() res: any) {
    if (!/^[0-9a-f-]{36}$/.test(id)) throw new NotFoundException();
    const a = (await this.pg.query(`SELECT a.* FROM attachments a JOIN requests r ON r.id=a.request_id WHERE a.id=$1 AND r.citizen_id=$2`, [id, req.citizen.id])).rows[0];
    if (!a) throw new NotFoundException();
    res.set({ 'content-type': a.mime, 'content-disposition': 'attachment', 'x-content-type-options': 'nosniff' }).send(a.storage_key ? await readFile(join(this.cfg.storageDir!, a.storage_key)) : a.data);
  }
  @Get('push/key') pushKey() { return { publicKey: this.cfg.push?.publicKey ?? null }; }
  @Post('push/subscribe') async sub(@Body() b: any, @Req() req: any) { return savePush(this.pg, req.citizen.id, b); }
  @Post('push/unsubscribe') async unsub(@Body() b: any, @Req() req: any) { await this.pg.query('DELETE FROM push_subscriptions WHERE endpoint=$1 AND user_id=$2', [String(b?.endpoint ?? ''), req.citizen.id]); return { ok: true }; }
  @Get('notifications') async notes(@Req() req: any) {
    return (await this.pg.query('SELECT id,request_id,type,body,read_at,at FROM notifications WHERE user_id=$1 ORDER BY id DESC LIMIT 100', [req.citizen.id])).rows;
  }
  @Post('notifications/:id/read') async read(@Param('id') id: string, @Req() req: any) {
    await this.pg.query('UPDATE notifications SET read_at=now() WHERE id=$1 AND user_id=$2 AND read_at IS NULL', [+id || 0, req.citizen.id]); return { ok: true };
  }
}

@Controller()
@UseGuards(AuthGuard)
class StaffRequestsController {
  constructor(@Inject(PG) private pg: Pool, @Inject(CFG) private cfg: Cfg) {}
  private async visible(id: string, u: any) {
    if (!/^[0-9a-f-]{36}$/.test(id)) throw new NotFoundException();
    const sc = scopeSql(u, 2);
    const r = (await this.pg.query(`SELECT r.*, c.sla_hours, ${OVERDUE_SQL} AS overdue FROM requests r JOIN categories c ON c.id=r.category_id WHERE r.id=$1 AND ${sc.sql}`, [id, ...sc.params])).rows[0];
    if (!r) throw new NotFoundException();
    return r;
  }
  @Get('requests') @Perm('requests:list')
  async list(@Query() q: any, @Req() req: any) {
    const sc = scopeSql(req.user, 1); const params: any[] = [...sc.params]; const w = [sc.sql];
    const add = (sql: string, v: any) => { params.push(v); w.push(sql.replace('?', '$' + params.length)); };
    if (q.status) add('r.status=?', q.status);
    if (q.category_id) add('r.category_id=?', +q.category_id);
    if (q.area_id) add('r.area_id=?', +q.area_id);
    if (q.assigned_to) add('r.assigned_to=?', q.assigned_to);
    if (q.from) add('r.created_at>=?', q.from);
    if (q.to) add('r.created_at<=?', q.to);
    if (q.overdue === 'true') w.push(OVERDUE_SQL);
    if (q.q) {
      const t = String(q.q).trim();
      // phone search only for roles allowed to see phones
      const phoneOk = can(req.user.role, 'phone:view');
      params.push('%' + t.replace(/[%_]/g, '') + '%'); const i = params.length;
      w.push(`(r.ref_no ILIKE $${i} OR r.title ILIKE $${i} OR cu.full_name ILIKE $${i}${phoneOk ? ` OR cu.phone ILIKE $${i}` : ''})`);
    }
    const lim = Math.min(+q.limit || 50, 200), off = Math.max(+q.offset || 0, 0);
    params.push(lim, off);
    const rows = (await this.pg.query(`SELECT r.id,r.ref_no,r.title,r.status,r.priority,r.category_id,r.area_id,r.assigned_to,r.duplicate_of,r.created_at,${OVERDUE_SQL} AS overdue,cu.full_name AS citizen_name,
      count(*) OVER () AS total FROM requests r JOIN categories c ON c.id=r.category_id JOIN users cu ON cu.id=r.citizen_id WHERE ${w.join(' AND ')} ORDER BY r.created_at DESC LIMIT $${params.length - 1} OFFSET $${params.length}`, params)).rows;
    return { total: rows[0] ? +rows[0].total : 0, rows: rows.map(({ total, ...x }: any) => x) };
  }
  @Get('requests/:id') @Perm('requests:list')
  async detail(@Param('id') id: string, @Req() req: any) {
    const r = await this.visible(id, req.user);
    const cu = (await this.pg.query('SELECT full_name,phone,phone_verified FROM users WHERE id=$1', [r.citizen_id])).rows[0];
    const showPhone = can(req.user.role, 'phone:view') || (can(req.user.role, 'phone:view_assigned') && r.assigned_to === req.user.id);
    if (showPhone) await audit(this.pg, req.user.id, 'phone_viewed', 'request', r.id, {}, req.ip);
    const q = async (sql: string) => (await this.pg.query(sql, [id])).rows;
    return {
      ...r, duplicate_ref: r.duplicate_of ? (await this.pg.query('SELECT ref_no FROM requests WHERE id=$1', [r.duplicate_of])).rows[0]?.ref_no ?? null : null, citizen: { name: cu.full_name, phone: showPhone ? cu.phone : null, phone_verified: cu.phone_verified },
      history: await q('SELECT from_status,to_status,changed_by,note,at FROM request_status_history WHERE request_id=$1 ORDER BY id'),
      replies: await q('SELECT author_id,visible_to_citizen,body,at FROM request_replies WHERE request_id=$1 ORDER BY id'),
      assignments: await q('SELECT from_user,to_user,reason,by,at FROM assignments WHERE request_id=$1 ORDER BY id'),
      calls: await q('SELECT staff_id,called_at,result,note,next_followup_at FROM call_logs WHERE request_id=$1 ORDER BY id'),
      attachments: await q('SELECT id,mime,size,scanned FROM attachments WHERE request_id=$1'),
    };
  }
  @Post('requests/:id/assign') @Perm('requests:assign')
  async assign(@Param('id') id: string, @Body() b: any, @Req() req: any) {
    const r = await this.visible(id, req.user);
    const t = (await this.pg.query(`SELECT u.id,s.role FROM users u JOIN staff_profiles s ON s.user_id=u.id WHERE u.id=$1 AND u.is_active`, [b?.to_user])).rows[0];
    if (!t || !['agent', 'area_supervisor', 'manager'].includes(t.role)) throw new BadRequestException('invalid assignee');
    if (r.assigned_to && String(b?.reason ?? '').trim().length < 3) throw new BadRequestException('reason required for reassignment');
    await this.pg.query('INSERT INTO assignments(request_id,from_user,to_user,reason,by) VALUES($1,$2,$3,$4,$5)', [id, r.assigned_to, t.id, b?.reason ?? null, req.user.id]);
    await this.pg.query('UPDATE requests SET assigned_to=$2, updated_at=now() WHERE id=$1', [id, t.id]);
    if (['new', 'in_review'].includes(r.status)) {
      if (r.status === 'new') await changeStatus(this.pg, id, 'in_review', req.user.id, 'auto');
      await changeStatus(this.pg, id, 'assigned', req.user.id, b?.reason);
    }
    await notify(this.pg, t.id, id, 'assigned', `أُسند إليك الطلب ${r.ref_no}`);
    await audit(this.pg, req.user.id, 'request_assigned', 'request', id, { to: t.id, from: r.assigned_to }, req.ip);
    return { ok: true };
  }
  @Post('requests/:id/status') @Perm('requests:update')
  async status(@Param('id') id: string, @Body() b: any, @Req() req: any) {
    const r = await this.visible(id, req.user);
    const to = String(b?.status ?? ''); const note = String(b?.note ?? '').trim();
    if (!STATUS_AR[to]) throw new BadRequestException('unknown status');
    if (REOPEN_FROM.includes(r.status) && !can(req.user.role, 'requests:reopen')) throw new ForbiddenException('only managers reopen');
    let extra: any;
    if (to === 'closed') {
      if (!CLOSE_OUTCOMES.includes(b?.outcome)) throw new BadRequestException('close outcome required');
      if (String(b?.reason ?? '').trim().length < 3) throw new BadRequestException('close reason required');
      if (b.outcome === 'resolved' && note.length < 5) throw new BadRequestException('document the resolution before marking resolved');
      extra = { reason: String(b.reason).trim(), outcome: b.outcome };
    }
    if ((to === 'rejected' || to === 'waiting_info') && note.length < 3) throw new BadRequestException('note required (reason or question for citizen)');
    await changeStatus(this.pg, id, to, req.user.id, note || undefined, extra);
    if (to === 'waiting_info' || to === 'rejected') await this.pg.query('INSERT INTO request_replies(request_id,author_id,visible_to_citizen,body) VALUES($1,$2,true,$3)', [id, req.user.id, note]);
    await audit(this.pg, req.user.id, 'request_status', 'request', id, { to }, req.ip);
    return { ok: true };
  }
  @Post('requests/:id/duplicate') @Perm('requests:update')
  async duplicate(@Param('id') id: string, @Body() b: any, @Req() req: any) {
    const r = await this.visible(id, req.user);
    if (b?.of === null || b?.of === '') {
      await this.pg.query('UPDATE requests SET duplicate_of=NULL, updated_at=now() WHERE id=$1', [id]);
      await audit(this.pg, req.user.id, 'request_duplicate_cleared', 'request', id, {}, req.ip); return { ok: true };
    }
    const ref = String(b?.of ?? '').trim().toUpperCase();
    if (!/^SD-\d{4}-\d{6}$/.test(ref)) throw new BadRequestException('reference like SD-2026-000001 required');
    const t = (await this.pg.query('SELECT id,ref_no,duplicate_of FROM requests WHERE ref_no=$1', [ref])).rows[0];
    if (!t || t.id === r.id) throw new BadRequestException('target request not found or same request');
    if (t.duplicate_of) throw new BadRequestException('target is itself a duplicate; use the original');
    await this.visible(t.id, req.user); // staff must be allowed to see the target
    await this.pg.query('UPDATE requests SET duplicate_of=$2, updated_at=now() WHERE id=$1', [id, t.id]);
    await this.pg.query('INSERT INTO request_replies(request_id,author_id,visible_to_citizen,body) VALUES($1,$2,false,$3)', [id, req.user.id, 'تم تعليم الطلب كمكرر للطلب ' + t.ref_no]);
    await audit(this.pg, req.user.id, 'request_marked_duplicate', 'request', id, { of: t.ref_no }, req.ip);
    return { ok: true, of: t.ref_no };
  }
  @Post('requests/:id/priority') @Perm('requests:assign')
  async priority(@Param('id') id: string, @Body() b: any, @Req() req: any) {
    await this.visible(id, req.user);
    if (!PRIORITIES.includes(b?.priority)) throw new BadRequestException('invalid priority');
    await this.pg.query('UPDATE requests SET priority=$2, updated_at=now() WHERE id=$1', [id, b.priority]);
    await audit(this.pg, req.user.id, 'request_priority', 'request', id, { priority: b.priority }, req.ip); return { ok: true };
  }
  @Post('requests/:id/replies') @Perm('requests:update')
  async reply(@Param('id') id: string, @Body() b: any, @Req() req: any) {
    const r = await this.visible(id, req.user);
    const body = String(b?.body ?? '').trim();
    if (body.length < 2 || body.length > 3000) throw new BadRequestException('reply 2-3000 chars');
    const vis = b?.visible_to_citizen !== false;
    await this.pg.query('INSERT INTO request_replies(request_id,author_id,visible_to_citizen,body) VALUES($1,$2,$3,$4)', [id, req.user.id, vis, body]);
    if (vis) await notify(this.pg, r.citizen_id, id, 'reply', `رد جديد على طلبك ${r.ref_no}`);
    return { ok: true };
  }
  @Post('requests/:id/calls') @Perm('calls:write')
  async call(@Param('id') id: string, @Body() b: any, @Req() req: any) {
    await this.visible(id, req.user);
    if (!['answered', 'no_answer', 'unavailable', 'callback', 'info_received', 'other'].includes(b?.result)) throw new BadRequestException('invalid call result');
    if (b.next_followup_at && isNaN(Date.parse(b.next_followup_at))) throw new BadRequestException('invalid follow-up date');
    await this.pg.query('INSERT INTO call_logs(request_id,staff_id,result,note,next_followup_at) VALUES($1,$2,$3,$4,$5)', [id, req.user.id, b.result, b.note ?? null, b.next_followup_at ?? null]);
    await audit(this.pg, req.user.id, 'call_logged', 'request', id, { result: b.result }, req.ip); return { ok: true };
  }
  @Get('followups') @Perm('requests:list')
  async followups(@Req() req: any) {
    const sc = scopeSql(req.user, 1);
    return (await this.pg.query(`SELECT DISTINCT ON (r.id) r.id,r.ref_no,cl.next_followup_at FROM call_logs cl JOIN requests r ON r.id=cl.request_id WHERE cl.next_followup_at IS NOT NULL AND cl.next_followup_at<=now()+interval '1 day' AND r.status NOT IN ('closed','rejected') AND ${sc.sql} ORDER BY r.id, cl.id DESC`, sc.params)).rows;
  }
  @Get('attachments/:id') @Perm('requests:list')
  async file(@Param('id') id: string, @Req() req: any, @Res() res: any) {
    if (!/^[0-9a-f-]{36}$/.test(id)) throw new NotFoundException();
    const a = (await this.pg.query('SELECT * FROM attachments WHERE id=$1', [id])).rows[0];
    if (!a) throw new NotFoundException();
    await this.visible(a.request_id, req.user);
    await audit(this.pg, req.user.id, 'attachment_viewed', 'attachment', id, {}, req.ip);
    res.set({ 'content-type': a.mime, 'content-disposition': 'attachment', 'x-content-type-options': 'nosniff' }).send(a.storage_key ? await readFile(join(this.cfg.storageDir!, a.storage_key)) : a.data);
  }
  @Get('workload') @Perm('requests:assign')
  async workload(@Req() req: any) {
    const sc = scopeSql(req.user, 1);
    return (await this.pg.query(`SELECT u.id, u.full_name, sp.role,
      count(r.id) FILTER (WHERE r.status NOT IN ('closed','rejected'))::int AS open,
      count(r.id) FILTER (WHERE ${OVERDUE_SQL})::int AS overdue
      FROM users u JOIN staff_profiles sp ON sp.user_id=u.id AND sp.role IN ('agent','area_supervisor','manager')
      LEFT JOIN (SELECT r.* FROM requests r WHERE ${sc.sql}) r ON r.assigned_to=u.id
      LEFT JOIN categories c ON c.id=r.category_id
      WHERE u.is_active GROUP BY u.id,u.full_name,sp.role ORDER BY open DESC, u.full_name`, sc.params)).rows;
  }
  @Get('assignees') @Perm('requests:assign')
  async assignees() {
    return (await this.pg.query(`SELECT u.id,u.full_name,s.role FROM users u JOIN staff_profiles s ON s.user_id=u.id WHERE u.is_active AND s.role IN ('agent','area_supervisor','manager') ORDER BY u.full_name`)).rows;
  }
  @Get('stats') @Perm('reports:read')
  async stats(@Req() req: any) {
    const sc = scopeSql(req.user.role === 'report_reader' ? { id: req.user.id, role: 'manager' } : req.user, 1);
    const r = (await this.pg.query(`SELECT count(*)::int total,
      count(*) FILTER (WHERE r.status='new')::int new,
      count(*) FILTER (WHERE r.status IN ('in_review','assigned','contacting','in_progress','waiting_info','answered'))::int open,
      count(*) FILTER (WHERE ${OVERDUE_SQL})::int overdue,
      count(*) FILTER (WHERE r.status='closed')::int closed
      FROM requests r JOIN categories c ON c.id=r.category_id WHERE ${sc.sql}`, sc.params)).rows[0];
    return r;
  }
  @Get('notifications') @Perm('requests:list')
  async notes(@Req() req: any) { return (await this.pg.query('SELECT id,request_id,type,body,read_at,at FROM notifications WHERE user_id=$1 ORDER BY id DESC LIMIT 100', [req.user.id])).rows; }
}

// ================= Phase 7: reports =================
const csvCell = (v: any) => { let t = v === null || v === undefined ? '' : v instanceof Date ? v.toISOString() : String(v); if (/^[=+\-@\t\r]/.test(t)) t = "'" + t; return '"' + t.replace(/"/g, '""') + '"'; };
@Controller('reports')
@UseGuards(AuthGuard)
class ReportsController {
  constructor(@Inject(PG) private pg: Pool) {}
  private scope(req: any, start: number) { return scopeSql(req.user.role === 'report_reader' ? { id: req.user.id, role: 'manager' } : req.user, start); }
  private period(q: any, params: any[]) {
    const w: string[] = [];
    if (q.from) { params.push(q.from); w.push(`r.created_at>=$${params.length}`); }
    if (q.to) { params.push(q.to); w.push(`r.created_at<$${params.length}`); }
    return w;
  }
  @Get('summary') @Perm('reports:read')
  async summary(@Query() q: any, @Req() req: any) {
    const sc = this.scope(req, 1); const params = [...sc.params]; const w = [sc.sql, ...this.period(q, params)];
    const base = `FROM requests r JOIN categories c ON c.id=r.category_id WHERE ${w.join(' AND ')}`;
    const g = async (col: string, join = '') => (await this.pg.query(`SELECT ${col} AS key,count(*)::int n FROM requests r JOIN categories c ON c.id=r.category_id ${join} WHERE ${w.join(' AND ')} GROUP BY 1 ORDER BY 2 DESC`, params)).rows;
    const times = (await this.pg.query(`SELECT count(*)::int total,
      avg(extract(epoch FROM (fr.at - r.created_at))/3600)::numeric(10,1) AS avg_first_response_hours,
      count(fr.at)::int AS with_response,
      avg(extract(epoch FROM (r.closed_at - r.created_at))/3600) FILTER (WHERE r.closed_at IS NOT NULL)::numeric(10,1) AS avg_close_hours,
      count(*) FILTER (WHERE r.status='closed')::int closed,
      count(*) FILTER (WHERE r.status='closed' AND r.close_outcome<>'resolved')::int closed_not_resolved,
      count(*) FILTER (WHERE ${OVERDUE_SQL})::int overdue,
      count(*) FILTER (WHERE EXISTS (SELECT 1 FROM request_status_history h WHERE h.request_id=r.id AND h.from_status IN ('closed','rejected')))::int reopened
      FROM requests r JOIN categories c ON c.id=r.category_id
      LEFT JOIN LATERAL (SELECT min(h.at) AS at FROM request_status_history h WHERE h.request_id=r.id AND h.changed_by IN (SELECT user_id FROM staff_profiles)) fr ON true
      WHERE ${w.join(' AND ')}`, params)).rows[0];
    const calls = (await this.pg.query(`SELECT cl.result AS key,count(*)::int n FROM call_logs cl JOIN requests r ON r.id=cl.request_id JOIN categories c ON c.id=r.category_id WHERE ${w.join(' AND ')} GROUP BY 1`, params)).rows;
    const attempts = (await this.pg.query(`SELECT count(*)::int calls, count(DISTINCT cl.request_id)::int requests FROM call_logs cl JOIN requests r ON r.id=cl.request_id JOIN categories c ON c.id=r.category_id WHERE ${w.join(' AND ')}`, params)).rows[0];
    const delayed = (await this.pg.query(`SELECT r.ref_no,r.title,r.status,r.created_at,(r.created_at + (c.sla_hours||' hours')::interval) AS due_at ${base} AND ${OVERDUE_SQL} ORDER BY r.created_at LIMIT 100`, params)).rows;
    const rt = (await this.pg.query(`SELECT count(r.rating)::int n, avg(r.rating)::numeric(10,2) AS avg FROM requests r JOIN categories c ON c.id=r.category_id WHERE ${w.join(' AND ')}`, params)).rows[0];
    const rdist = (await this.pg.query(`SELECT r.rating AS key,count(*)::int n FROM requests r JOIN categories c ON c.id=r.category_id WHERE ${w.join(' AND ')} AND r.rating IS NOT NULL GROUP BY 1 ORDER BY 1`, params)).rows;
    const sla = (await this.pg.query(`SELECT count(*) FILTER (WHERE r.closed_at IS NOT NULL)::int closed,
      count(*) FILTER (WHERE r.closed_at IS NOT NULL AND r.closed_at <= r.created_at + (c.sla_hours||' hours')::interval)::int on_time
      FROM requests r JOIN categories c ON c.id=r.category_id WHERE ${w.join(' AND ')}`, params)).rows[0];
    const slaCat = (await this.pg.query(`SELECT c.name_ar AS key, count(*)::int n, count(*) FILTER (WHERE r.closed_at <= r.created_at + (c.sla_hours||' hours')::interval)::int on_time FROM requests r JOIN categories c ON c.id=r.category_id WHERE ${w.join(' AND ')} AND r.closed_at IS NOT NULL GROUP BY 1 ORDER BY 2 DESC`, params)).rows;
    const byDay = (await this.pg.query(`SELECT to_char(r.created_at,'MM-DD') AS key,count(*)::int n FROM requests r JOIN categories c ON c.id=r.category_id WHERE ${w.join(' AND ')} AND r.created_at > now()-interval '14 days' GROUP BY 1 ORDER BY 1`, params)).rows;
    return { period: { from: q.from ?? null, to: q.to ?? null }, totals: times, rating: { n: rt.n, avg: rt.avg, dist: rdist }, sla: { ...sla, by_category: slaCat }, by_day: byDay, by_status: await g('r.status'), by_category: await g('c.name_ar'), by_area: await g('a.name_ar', 'JOIN areas a ON a.id=r.area_id'),
      by_month: await g(`to_char(r.created_at,'YYYY-MM')`), calls: { by_result: calls, ...attempts }, overdue_requests: delayed,
      notes: { first_response: 'أول إجراء من موظف بعد الإنشاء', overdue: 'حسب مهلة كل تصنيف، المغلق لا يُحسب متأخرًا' } };
  }
  @Get('staff-activity') @Perm('reports:pii')
  async staffActivity(@Query() q: any) {
    const params: any[] = []; const w = ['true', ...this.period(q, params)];
    // objective counts only; ordered by name so the table is not read as a ranking
    return (await this.pg.query(`SELECT u.full_name AS name, s.role,
      (SELECT count(*)::int FROM assignments a JOIN requests r ON r.id=a.request_id WHERE a.to_user=u.id AND ${w.join(' AND ')}) AS assigned,
      (SELECT count(*)::int FROM call_logs cl JOIN requests r ON r.id=cl.request_id WHERE cl.staff_id=u.id AND ${w.join(' AND ')}) AS calls_logged,
      (SELECT count(*)::int FROM request_status_history h JOIN requests r ON r.id=h.request_id WHERE h.changed_by=u.id AND ${w.join(' AND ')}) AS status_changes,
      (SELECT avg(extract(epoch FROM (fr.at - r.created_at))/3600)::numeric(10,1) FROM requests r JOIN LATERAL (SELECT min(h.at) AS at FROM request_status_history h WHERE h.request_id=r.id AND h.changed_by=u.id) fr ON fr.at IS NOT NULL WHERE r.assigned_to=u.id AND ${w.join(' AND ')}) AS avg_first_action_hours
      FROM users u JOIN staff_profiles s ON s.user_id=u.id WHERE u.is_active AND s.role IN ('agent','area_supervisor','manager') ORDER BY u.full_name`, params)).rows;
  }
  @Get('export.csv') @Perm('requests:list')
  async export(@Query() q: any, @Req() req: any, @Res() res: any) {
    const role: Role = req.user.role;
    if (!['sysadmin', 'manager', 'area_supervisor'].includes(role)) throw new ForbiddenException('not allowed');
    const sc = scopeSql(req.user, 1); const params = [...sc.params]; const w = [sc.sql, ...this.period(q, params)];
    const pii = can(role, 'reports:pii');
    const rows = (await this.pg.query(`SELECT r.ref_no,r.title,c.name_ar AS category,a.name_ar AS area,r.status,r.priority,r.created_at,r.closed_at,r.close_outcome,${OVERDUE_SQL} AS overdue,
      cu.full_name AS citizen_name,cu.phone,(SELECT count(*)::int FROM call_logs cl WHERE cl.request_id=r.id) AS call_attempts
      FROM requests r JOIN categories c ON c.id=r.category_id JOIN areas a ON a.id=r.area_id JOIN users cu ON cu.id=r.citizen_id WHERE ${w.join(' AND ')} ORDER BY r.created_at DESC LIMIT 20000`, params)).rows;
    const cols = ['ref_no', 'title', 'category', 'area', 'status', 'priority', 'created_at', 'closed_at', 'close_outcome', 'overdue', 'call_attempts', ...(pii ? ['citizen_name', 'phone'] : [])];
    await audit(this.pg, req.user.id, 'report_exported', 'requests', null as any, { rows: rows.length, pii, from: q.from, to: q.to }, req.ip);
    res.set({ 'content-type': 'text/csv; charset=utf-8', 'content-disposition': 'attachment; filename="requests.csv"', 'x-content-type-options': 'nosniff' })
      .send('\ufeff' + [cols.join(','), ...rows.map((r: any) => cols.map(c => csvCell(r[c])).join(','))].join('\r\n'));
  }
}

@Global()
@Module({ controllers: [ReportsController, AuthController, StaffController, CitizenAuthController, CitizenController, CitizenRequestsController, StaffRequestsController], providers: [AuthGuard, CitizenGuard] })
class AppModule {}
export function moduleWith(pg: Pool, cfg: Cfg) {
  @Global() @Module({ providers: [{ provide: PG, useValue: pg }, { provide: CFG, useValue: cfg }], exports: [PG, CFG] }) class Core {}
  @Module({ imports: [Core, AppModule] }) class Root {}
  return Root;
}
export async function createApp(pg: Pool, cfg: Cfg) {
  installPush(cfg, pg);
  const app = await NestFactory.create(moduleWith(pg, cfg), { logger: false });
  const exp = app.getHttpAdapter().getInstance();
  exp.disable('x-powered-by');
  exp.use((_q: any, r: any, n: any) => { r.set({ 'x-content-type-options': 'nosniff', 'x-frame-options': 'DENY', 'referrer-policy': 'no-referrer', 'cache-control': 'no-store', 'strict-transport-security': 'max-age=31536000' }); n(); });
  return app;
}
