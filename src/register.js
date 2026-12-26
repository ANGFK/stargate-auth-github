'use strict';

/**
 * 登录页自助注册（星鉴网关侧）
 *
 * 两种账号归属：
 *   - star     星耀账号：多平台账号通用，可登录所有接入星鉴网关的平台（网关接入方）
 *   - platform 只为本平台创建：绑定到 platformId 对应的网关接入方，其它平台不能登录
 *
 * 注册入口由星糖网关登录页提供（经 /ext-auth/register 同源反代）；星鉴默认只监听 127.0.0.1，
 * 网关代理由服务端覆盖 platformId，浏览器无法伪造归属平台。
 * 自助注册的账号固定为最低档位 gwRole = 'guest'，由星鉴管理员在后台按需升级。
 */

const store = require('./store');
const C = require('./crypto');

const SCOPES = ['star', 'platform'];
const SELF_REGISTER_ROLE = 'guest';
const RULES = {
  username: /^[a-zA-Z0-9_.-]{2,24}$/,
  passwordMin: 6,
  passwordMax: 128,
  nameMax: 32,
};

/* 简单的内存限流：同一 IP 10 分钟内最多注册 5 个账号 */
const RL = { windowMs: 10 * 60 * 1000, max: 5, hits: new Map() };

function rateCheck(ip) {
  const key = String(ip || 'unknown');
  const now = Date.now();
  const list = (RL.hits.get(key) || []).filter((t) => now - t < RL.windowMs);
  if (list.length >= RL.max) {
    const retryAfterSec = Math.max(1, Math.ceil((RL.windowMs - (now - list[0])) / 1000));
    RL.hits.set(key, list);
    return { ok: false, retryAfterSec };
  }
  list.push(now);
  RL.hits.set(key, list);
  if (RL.hits.size > 5000) {
    for (const [k, v] of RL.hits) {
      if (!v.length || now - v[v.length - 1] > RL.windowMs) RL.hits.delete(k);
    }
  }
  return { ok: true };
}

function normUsername(u) {
  return String(u || '').trim().toLowerCase();
}

function findAccount(username) {
  const key = normUsername(username);
  if (!key) return null;
  return store.getDb().accounts.find((a) => normUsername(a.username) === key) || null;
}

function clientOf(id) {
  const key = String(id || '').trim();
  if (!key) return null;
  return store.getDb().clients.find((c) => c.id === key) || null;
}

function scopeLabel(scope, platformName) {
  if (scope === 'platform') return platformName ? `只为本平台创建 · ${platformName}` : '只为本平台创建';
  return '星耀账号 · 多平台账号通用';
}

function otpauthOf(account) {
  const site = store.getDb().settings.siteName || '星鉴网关';
  return C.otpauthUri({ issuer: site, account: account.username, secret: account.totp.secret });
}

/** 注册页需要的上下文（不泄露敏感信息） */
function meta({ platformId } = {}) {
  const db = store.getDb();
  const cli = clientOf(platformId);
  const platform = cli && cli.enabled !== false ? { id: cli.id, name: cli.name || cli.id } : null;
  return {
    ok: true,
    siteName: db.settings.siteName || '星鉴网关',
    registerEnabled: db.settings.registerEnabled !== false,
    star: {
      value: 'star',
      name: '星耀账号',
      desc: '多平台账号通用：一个账号可登录所有接入星鉴网关的平台',
    },
    platform: {
      value: 'platform',
      name: '只为本平台创建',
      desc: '仅可登录当前平台，不与其他平台通用',
      available: !!platform,
      info: platform,
    },
    defaultRole: SELF_REGISTER_ROLE,
    rules: {
      usernamePattern: '2–24 位字母 / 数字 / 下划线 / 点 / 短横线',
      passwordMin: RULES.passwordMin,
    },
  };
}

/**
 * 自助注册账号
 * @param {object} payload { scope, username, password, name, platformId }
 * @param {{ ip?: string }} ctx
 * @returns {{ status: number, body: object }}
 */
function register(payload, ctx = {}) {
  const db = store.getDb();
  const ip = ctx.ip || '';
  const body = payload && typeof payload === 'object' ? payload : {};

  if (db.settings.registerEnabled === false) {
    return { status: 403, body: { ok: false, code: 'E_REGISTER_CLOSED', message: '注册通道暂时关闭，请联系星鉴管理员开放' } };
  }

  const scope = String(body.scope || 'star').trim().toLowerCase();
  if (!SCOPES.includes(scope)) {
    return { status: 400, body: { ok: false, code: 'E_BAD_SCOPE', message: '账号归属只能选择「星耀账号」或「只为本平台创建」' } };
  }

  const username = String(body.username || '').trim();
  const password = String(body.password ?? '');
  const name = String(body.name || '').trim().slice(0, RULES.nameMax);

  if (!RULES.username.test(username)) {
    return { status: 400, body: { ok: false, code: 'E_BAD_USERNAME', message: '账号要 2–24 位，只能用字母、数字、下划线、点或短横线' } };
  }
  if (password.length < RULES.passwordMin) {
    return { status: 400, body: { ok: false, code: 'E_BAD_PASSWORD', message: `密码至少 ${RULES.passwordMin} 位哦～` } };
  }
  if (password.length > RULES.passwordMax) {
    return { status: 400, body: { ok: false, code: 'E_BAD_PASSWORD', message: '密码太长啦' } };
  }

  let platformId = '';
  let platformName = '';
  if (scope === 'platform') {
    const cli = clientOf(body.platformId);
    if (!cli || cli.enabled === false) {
      return {
        status: 400,
        body: { ok: false, code: 'E_PLATFORM_REQUIRED', message: '「只为本平台创建」需要从平台登录页进入注册；当前平台信息无效' },
      };
    }
    platformId = cli.id;
    platformName = cli.name || cli.id;
  }

  if (findAccount(username)) {
    return { status: 400, body: { ok: false, code: 'E_USERNAME_TAKEN', message: '这个账号已经存在了，换一个或直接登录' } };
  }

  const rl = rateCheck(ip);
  if (!rl.ok) {
    return {
      status: 429,
      body: { ok: false, code: 'E_RATE_LIMITED', message: `注册太频繁啦，${rl.retryAfterSec} 秒后再试`, retryAfterSec: rl.retryAfterSec },
    };
  }

  const now = Date.now();
  const acc = {
    id: store.uid('acc'),
    username,
    name: name || username,
    scope,
    platformId,
    createdVia: 'self',
    gwRole: SELF_REGISTER_ROLE,
    emoji: scope === 'star' ? '🌟' : '🏠',
    enabled: true,
    password: C.hashPassword(password),
    totp: { secret: C.generateTotpSecret(), digits: 6, period: 30, lastStep: 0 },
    devices: [],
    pwdFailCount: 0,
    lockedUntil: 0,
    totpFailCount: 0,
    totpLockedUntil: 0,
    createdAt: now,
    lastVerifiedAt: 0,
  };
  db.accounts.push(acc);
  store.save();
  store.pushLog({
    type: 'admin',
    action: 'account.register',
    username,
    by: 'self',
    ip,
    ok: true,
    detail: `登录页自助注册（${scopeLabel(scope, platformName)}${platformName ? ` · ${platformName}` : ''}）`,
  });

  return {
    status: 200,
    body: {
      ok: true,
      account: {
        id: acc.id,
        username: acc.username,
        name: acc.name,
        scope: acc.scope,
        scopeLabel: scopeLabel(acc.scope, platformName),
        platformId: acc.platformId,
        platformName,
        gwRole: acc.gwRole,
        emoji: acc.emoji,
        totpSecret: acc.totp.secret,
        otpauth: otpauthOf(acc),
        createdAt: acc.createdAt,
      },
    },
  };
}

module.exports = { SCOPES, SELF_REGISTER_ROLE, RULES, meta, register, scopeLabel, findAccount };
