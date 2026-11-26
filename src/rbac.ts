export type Role = 'sysadmin' | 'manager' | 'area_supervisor' | 'agent' | 'report_reader';
export const PERMS: Record<Role, string[]> = {
  sysadmin: ['citizens:reset','staff:manage','areas:manage','categories:manage','settings:manage','requests:list','requests:reopen','requests:read_all','requests:assign','requests:update','calls:write','phone:view','reports:read','reports:pii','audit:read'],
  manager: ['citizens:reset','areas:manage','categories:manage','requests:list','requests:reopen','requests:read_all','requests:assign','requests:update','calls:write','phone:view','reports:read','reports:pii','audit:read'],
  area_supervisor: ['requests:list','requests:read_scope','requests:assign','requests:update','calls:write','phone:view','reports:read'],
  agent: ['requests:list','requests:read_assigned','requests:update','calls:write','phone:view_assigned'],
  report_reader: ['reports:read'],
};
export const can = (role: Role, perm: string) => (PERMS[role] ?? []).includes(perm);
