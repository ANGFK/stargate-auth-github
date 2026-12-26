'use strict';

/**
 * 星鉴网关管理后台 API（/api/admin/*）
 *  - 公开：meta / bootstrap / login
 *  - 登录后：概览、验证账号、网关接入方、审计日志、设置
 */

const crypto = require('crypto');
const store = require('./store');
const C = require('./crypto');
const verify = require('./verify');

const SESSION_TTL = 8 * 60 * 60 * 1000;
const sessions = new Map(); // token -> { adminId, expires }

setInterval(() => {
  const now = Date.now();
  for (const [t, s] of sessions) if (s.expires < now) sessions.delete(t);
}, 10 * 60 * 1000).unref();

function tokenFrom(req) {
  const h = req.headers['authorization'] || '';
  if (/^bearer\s+/i.test(h)) return h.replace(/^bearer\s+/i, '').trim();
  return '';
}

function publicAdmin(a) {
  return { id: a.id, username: a.username, name: a.name, createdAt: a.createdAt };
}

function otpauthOf(a) {
  const site = store.getDb().settings.siteName || '星鉴网关';
  return C.otpauthUri({ issuer: site, account: a.username, secret: a.totp.secret });
}

function publicAccount(a) {
  const platform = a.scope === 'platform' ? (store.getDb().clients || []).find((c) => c.id === a.platformId) : null;
  return {
    id: a.id,
    username: a.username,
    name: a.name || a.username,
    scope: a.scope === 'platform' ? 'platform' : 'star',
    platformId: a.platformId || '',
    platformName: platform ? platform.name || platform.id : '',
    scopeLabel: a.scope === 'platform' ? `只为本平台创建${platform ? ' · ' + (platform.name || platform.id) : ''}` : '星耀账号 · 多平台通用',
    createdVia: a.createdVia === 'self' ? 'self' : 'admin',
    gwRole: a.gwRole || 'owner',
    emoji: a.emoji || '🛡️',
    enabled: a.enabled !== false,
    devices: (a.devices || []).map((d) => ({ id: d.id, label: d.label, createdAt: d.createdAt, lastUsedAt: d.lastUsedAt || 0 })),
    hasDevice: (a.devices || []).length > 0,
    totpSecret: a.totp.secret,
    otpauth: otpauthOf(a),
    createdAt: a.createdAt,
    lastVerifiedAt: a.lastVerifiedAt || 0,
    locked: !!(a.lockedUntil && a.lockedUntil > Date.now()),
    totpLocked: !!(a.totpLockedUntil && a.totpLockedUntil > Date.now()),
  };
}

function publicClient(c) {
  return {
    id: c.id,
    name: c.name,
    enabled: c.enabled !== false,
    secret: c.secret,
    createdAt: c.createdAt,
    lastSeenAt: c.lastSeenAt || 0,
  };
}

function audit(action, data = {}) {
  store.pushLog({ type: 'admin', action, ...data });
}

function createAccount({ username, password, name, gwRole, emoji, scope, platformId }) {
  const db = store.getDb();
  const u = String(username || '').trim();
  const pwd = String(password ?? '');
  if (!/^[a-zA-Z0-9_.-]{2,24}$/.test(u)) return { error: '账号要 2–24 位，只能用字母、数字、下划线、点或短横线' };
  if (pwd.length < 6) return { error: '密码至少 6 位哦～' };
  if (verify.findAccount(u)) return { error: '这个账号已经存在了' };
  const role = store.GW_ROLES.includes(gwRole) ? gwRole : 'owner';
  // 账号归属：默认星耀账号（多平台通用）；后台也可直接建「只为本平台创建」的账号
  let sc = scope === 'platform' ? 'platform' : 'star';
  let pid = '';
  if (sc === 'platform') {
    const cli = (db.clients || []).find((c) => c.id === String(platformId || '').trim());
    if (!cli) return { error: '「只为本平台创建」需要选择一个已登记的网关接入方' };
    pid = cli.id;
  }
  const acc = {
    id: store.uid('acc'),
    username: u,
    name: String(name || u).trim().slice(0, 32) || u,
    scope: sc,
    platformId: pid,
    createdVia: 'admin',
    gwRole: role,
    emoji: String(emoji || '').trim().slice(0, 8) || '🛡️',
    enabled: true,
    password: C.hashPassword(pwd),
    totp: { secret: C.generateTotpSecret(), digits: 6, period: 30, lastStep: 0 },
    devices: [],
    pwdFailCount: 0,
    lockedUntil: 0,
    totpFailCount: 0,
    totpLockedUntil: 0,
    createdAt: Date.now(),
    lastVerifiedAt: 0,
  };
  db.accounts.push(acc);
  store.save();
  return { account: acc };
}

/**
 * @param {object} ctx { req, res, pathName, method, query, readJson, json, ip }
 * @returns {Promise<boolean>} 是否已处理
 */
async function handleAdmin(ctx) {
  const { req, res, pathName, method, query, readJson, json, ip } = ctx;
  const db = store.getDb();

  /* ---------- 公开 ---------- */
  if (pathName === '/api/admin/meta' && method === 'GET') {
    json(res, 200, {
      siteName: db.settings.siteName || '星鉴网关',
      needsSetup: (db.admins || []).length === 0,
      version: db.version,
      sgap: '1',
    });
    return true;
  }

  if (pathName === '/api/admin/bootstrap' && method === 'POST') {
    if ((db.admins || []).length) return json(res, 400, { error: '已经初始化过了，直接登录吧' }), true;
    const body = await readJson(req);
    const username = String(body.username || '').trim();
    const password = String(body.password ?? '');
    if (!/^[a-zA-Z0-9_.-]{2,24}$/.test(username)) return json(res, 400, { error: '账号要 2–24 位，只能用字母、数字、下划线、点或短横线' }), true;
    if (password.length < 8) return json(res, 400, { error: '管理密码至少 8 位' }), true;
    const admin = { id: store.uid('adm'), username, name: String(body.name || '星鉴管理员').trim().slice(0, 24), password: C.hashPassword(password), createdAt: Date.now() };
    db.admins.push(admin);
    store.save();
    audit('admin.bootstrap', { username, ip, ok: true, detail: '创建首位星鉴管理员' });
    const token = C.token(32);
    sessions.set(token, { adminId: admin.id, expires: Date.now() + SESSION_TTL });
    return json(res, 200, { token, admin: publicAdmin(admin) }), true;
  }

  if (pathName === '/api/admin/login' && method === 'POST') {
    const body = await readJson(req);
    const username = String(body.username || '').trim().toLowerCase();
    const password = String(body.password ?? '');
    const admin = (db.admins || []).find((a) => String(a.username).toLowerCase() === username);
    if (!admin || !C.verifyPassword(password, admin.password)) {
      audit('admin.login', { username, ip, ok: false, detail: '账号或密码不正确' });
      return json(res, 401, { error: '账号或密码不对哦～' }), true;
    }
    audit('admin.login', { username: admin.username, ip, ok: true, detail: '登录管理后台' });
    const token = C.token(32);
    sessions.set(token, { adminId: admin.id, expires: Date.now() + SESSION_TTL });
    return json(res, 200, { token, admin: publicAdmin(admin) }), true;
  }

  if (pathName === '/api/admin/logout' && method === 'POST') {
    sessions.delete(tokenFrom(req));
    return json(res, 200, { ok: true }), true;
  }

  /* ---------- 以下需要登录 ---------- */
  if (!pathName.startsWith('/api/admin/')) return false;
  const sess = sessions.get(tokenFrom(req));
  let me = null;
  if (sess && sess.expires > Date.now()) {
    me = (db.admins || []).find((a) => a.id === sess.adminId) || null;
    if (me) sess.expires = Date.now() + SESSION_TTL;
  }
  if (!me) {
    json(res, 401, { error: '管理会话已过期，请重新登录' });
    return true;
  }

  /* ---------- 概览 ---------- */
  if (pathName === '/api/admin/overview' && method === 'GET') {
    const logs = db.logs || [];
    const dayStart = new Date();
    dayStart.setHours(0, 0, 0, 0);
    const today = logs.filter((l) => l.t >= dayStart.getTime());
    const okToday = today.filter((l) => l.type === 'verify' && l.action === 'verify.approved' && l.ok).length;
    const failToday = today.filter(
      (l) => l.type === 'verify' && l.ok === false && ['auth.begin', 'verify.totp', 'verify.device'].includes(l.action)
    ).length;
    const st = verify.stats();
    json(res, 200, {
      accounts: { total: db.accounts.length, enabled: db.accounts.filter((a) => a.enabled !== false).length },
      devices: db.accounts.reduce((s, a) => s + (a.devices || []).length, 0),
      clients: { total: db.clients.length, enabled: db.clients.filter((c) => c.enabled !== false).length },
      today: { approved: okToday, failed: failToday },
      pending: st.waiting,
      recent: logs.slice(0, 12),
      recentApproved: logs.filter((l) => l.action === 'verify.approved' && l.ok).slice(0, 6),
      server: { node: process.version, uptime: Math.floor(process.uptime()), time: Date.now() },
    });
    return true;
  }

  if (pathName === '/api/admin/pending' && method === 'GET') {
    json(res, 200, { data: verify.pendingList() });
    return true;
  }

  /* ---------- 验证账号 ---------- */
  if (pathName === '/api/admin/accounts' && method === 'GET') {
    json(res, 200, { data: db.accounts.map(publicAccount) });
    return true;
  }

  if (pathName === '/api/admin/accounts' && method === 'POST') {
    const body = await readJson(req);
    const r = createAccount(body);
    if (r.error) return json(res, 400, { error: r.error }), true;
    audit('account.create', { username: r.account.username, by: me.username, ip, ok: true, detail: '新建验证账号（同步生成动态口令密钥）' });
    json(res, 200, { account: publicAccount(r.account) });
    return true;
  }

  const accMatch = pathName.match(/^\/api\/admin\/accounts\/([A-Za-z0-9_]+)(?:\/(reset-totp|reset-password|unbind-devices))?$/);
  if (accMatch) {
    const acc = db.accounts.find((a) => a.id === accMatch[1]);
    if (!acc) return json(res, 404, { error: '账号不存在' }), true;
    const action = accMatch[2];

    if (!action && method === 'PATCH') {
      const body = await readJson(req);
      if (typeof body.name === 'string' && body.name.trim()) acc.name = body.name.trim().slice(0, 32);
      if (typeof body.gwRole === 'string') {
        if (!store.GW_ROLES.includes(body.gwRole)) return json(res, 400, { error: '网关角色只能是 owner / admin / viewer / user / guest' }), true;
        acc.gwRole = body.gwRole;
      }
      if (typeof body.emoji === 'string' && body.emoji.trim()) acc.emoji = body.emoji.trim().slice(0, 8);
      if (typeof body.enabled === 'boolean') {
        acc.enabled = body.enabled;
        if (!body.enabled) {
          // 停用后终止该账号所有待验证请求
          for (const r of verify.pending.values()) if (r.accountId === acc.id && r.status === 'pending') r.status = 'denied';
        }
      }
      store.save();
      audit('account.update', {
        username: acc.username,
        by: me.username,
        ip,
        ok: true,
        detail: `enabled=${acc.enabled} · 网关角色=${acc.gwRole}`,
      });
      json(res, 200, { account: publicAccount(acc) });
      return true;
    }

    if (!action && method === 'DELETE') {
      db.accounts = db.accounts.filter((a) => a.id !== acc.id);
      for (const r of verify.pending.values()) if (r.accountId === acc.id && r.status === 'pending') r.status = 'denied';
      store.save();
      audit('account.delete', { username: acc.username, by: me.username, ip, ok: true, detail: '删除验证账号' });
      json(res, 200, { ok: true });
      return true;
    }

    if (action === 'reset-totp' && method === 'POST') {
      acc.totp = { secret: C.generateTotpSecret(), digits: 6, period: 30, lastStep: 0 };
      acc.totpFailCount = 0;
      acc.totpLockedUntil = 0;
      store.save();
      audit('account.reset-totp', { username: acc.username, by: me.username, ip, ok: true, detail: '重置动态口令密钥（旧密钥立即失效）' });
      json(res, 200, { account: publicAccount(acc) });
      return true;
    }

    if (action === 'reset-password' && method === 'POST') {
      const body = await readJson(req);
      const pwd = String(body.password ?? '');
      if (pwd.length < 6) return json(res, 400, { error: '密码至少 6 位' }), true;
      acc.password = C.hashPassword(pwd);
      acc.pwdFailCount = 0;
      acc.lockedUntil = 0;
      store.save();
      audit('account.reset-password', { username: acc.username, by: me.username, ip, ok: true, detail: '重置验证密码' });
      json(res, 200, { ok: true });
      return true;
    }

    if (action === 'unbind-devices' && method === 'POST') {
      const n = (acc.devices || []).length;
      acc.devices = [];
      store.save();
      audit('account.unbind-devices', { username: acc.username, by: me.username, ip, ok: true, detail: `解绑 ${n} 台本机通行证` });
      json(res, 200, { ok: true, account: publicAccount(acc) });
      return true;
    }
  }

  /* ---------- 网关接入方 ---------- */
  if (pathName === '/api/admin/clients' && method === 'GET') {
    json(res, 200, { data: db.clients.map(publicClient) });
    return true;
  }

  if (pathName === '/api/admin/clients' && method === 'POST') {
    const body = await readJson(req);
    const name = String(body.name || '').trim().slice(0, 32) || '未命名网关';
    const client = {
      id: 'gw_' + crypto.randomBytes(6).toString('hex'),
      name,
      secret: 'gws_' + C.token(24),
      enabled: true,
      createdAt: Date.now(),
      lastSeenAt: 0,
    };
    db.clients.push(client);
    store.save();
    audit('client.create', { clientId: client.id, by: me.username, ip, ok: true, detail: `新建网关接入「${name}」` });
    json(res, 200, { client: publicClient(client) });
    return true;
  }

  const cliMatch = pathName.match(/^\/api\/admin\/clients\/([A-Za-z0-9_]+)(?:\/(rotate))?$/);
  if (cliMatch) {
    const client = db.clients.find((c) => c.id === cliMatch[1]);
    if (!client) return json(res, 404, { error: '接入方不存在' }), true;
    if (!cliMatch[2] && method === 'PATCH') {
      const body = await readJson(req);
      if (typeof body.name === 'string' && body.name.trim()) client.name = body.name.trim().slice(0, 32);
      if (typeof body.enabled === 'boolean') client.enabled = body.enabled;
      store.save();
      audit('client.update', { clientId: client.id, by: me.username, ip, ok: true, detail: `enabled=${client.enabled}` });
      json(res, 200, { client: publicClient(client) });
      return true;
    }
    if (!cliMatch[2] && method === 'DELETE') {
      db.clients = db.clients.filter((c) => c.id !== client.id);
      for (const r of verify.pending.values()) if (r.clientId === client.id && r.status === 'pending') r.status = 'denied';
      store.save();
      audit('client.delete', { clientId: client.id, by: me.username, ip, ok: true, detail: '删除网关接入' });
      json(res, 200, { ok: true });
      return true;
    }
    if (cliMatch[2] === 'rotate' && method === 'POST') {
      client.secret = 'gws_' + C.token(24);
      store.save();
      audit('client.rotate', { clientId: client.id, by: me.username, ip, ok: true, detail: '轮换网关共享密钥（旧密钥立即失效）' });
      json(res, 200, { client: publicClient(client) });
      return true;
    }
  }

  /* ---------- 审计日志 ---------- */
  if (pathName === '/api/admin/logs' && method === 'GET') {
    const limit = Math.min(500, Math.max(10, Number(query.get('limit')) || 100));
    const type = query.get('type') || '';
    const list = (db.logs || []).filter((l) => !type || l.type === type).slice(0, limit);
    json(res, 200, { data: list, total: (db.logs || []).length });
    return true;
  }

  /* ---------- 设置 ---------- */
  if (pathName === '/api/admin/settings' && method === 'GET') {
    json(res, 200, { ...db.settings, canEdit: true });
    return true;
  }

  if (pathName === '/api/admin/settings' && method === 'PATCH') {
    const body = await readJson(req);
    if (typeof body.siteName === 'string' && body.siteName.trim()) db.settings.siteName = body.siteName.trim().slice(0, 32);
    if (body.verifyTtlSec != null) {
      const n = Number(body.verifyTtlSec);
      if (!Number.isFinite(n) || n < 60 || n > 600) return json(res, 400, { error: '验证请求有效期要在 60–600 秒之间' }), true;
      db.settings.verifyTtlSec = Math.floor(n);
    }
    if (typeof body.registerEnabled === 'boolean') {
      db.settings.registerEnabled = body.registerEnabled;
    }
    store.save();
    audit('settings.update', { by: me.username, ip, ok: true, detail: '更新星鉴设置' });
    json(res, 200, { ok: true });
    return true;
  }

  json(res, 404, { error: '这个管理接口不存在' });
  return true;
}

module.exports = { handleAdmin, createAccount, publicAccount, sessions };
