'use strict';

/**
 * 三因子验证的核心状态机：
 *   ① pwd    密码（GW 在 auth.begin 中封装送达，这里用 scrypt 哈希比对）
 *   ② totp   动态口令（RFC 6238，6 位 / 30 秒 / ±1 步，同一时间步只能用一次）
 *   ③ device 本机通行证（ECDSA P-256，私钥只存在用户电脑浏览器里，这里只存公钥并验签）
 *
 * 另外负责 SGAP-1 的 auth.begin / auth.poll / auth.cancel 业务处理。
 */

const crypto = require('crypto');
const store = require('./store');
const C = require('./crypto');
const sgap = require('./sgap');

const pending = new Map(); // rid -> request

const LIMITS = {
  pwdMaxFails: 5, // 密码连续失败 → 锁定
  pwdLockMs: 5 * 60 * 1000,
  totpMaxAttempts: 5, // 单个请求内动态口令最多尝试次数
  totpMaxFails: 8, // 账号连续动态口令失败 → 锁定
  totpLockMs: 5 * 60 * 1000,
  deviceMaxAttempts: 3, // 单个请求内设备签名最多尝试次数
  deviceTicketMs: 120 * 1000,
  assertionTtlSec: 120,
  totpTtlMs: 30 * 1000,
};

/* ================= 账号 ================= */

function normUsername(u) {
  return String(u || '').trim().toLowerCase();
}

function findAccount(username) {
  const key = normUsername(username);
  if (!key) return null;
  return store.getDb().accounts.find((a) => normUsername(a.username) === key) || null;
}

function maskUser(name) {
  const s = String(name || '');
  if (s.length <= 2) return s.slice(0, 1) + '***';
  return s.slice(0, 2) + '***';
}

/* ================= 待验证请求 ================= */

function pruneExpired() {
  const cutoff = Date.now() - 10 * 60 * 1000;
  for (const [rid, req] of pending) {
    if (req.expiresAt < cutoff) pending.delete(rid);
  }
}

setInterval(pruneExpired, 60 * 1000).unref();

function currentStep(req) {
  if (req.steps.totp !== 'ok') return 'totp';
  if (req.steps.device !== 'ok') return 'device';
  return 'done';
}

function touchExpiry(req) {
  if (req.status === 'pending' && req.expiresAt < Date.now()) req.status = 'expired';
}

function clientOf(clientId) {
  return store.getDb().clients.find((c) => c.id === clientId) || null;
}

function audit(action, data = {}) {
  store.pushLog({ type: 'verify', action, ...data });
}

/* ================= SGAP 消息：auth.begin ================= */

async function handleBegin(payload, ctx) {
  const db = store.getDb();
  const now = Date.now();
  const username = normUsername(payload.username);
  const password = String(payload.password ?? '');
  const ip = ctx.ip || '';
  const base = { username, clientId: ctx.client.id, ip };

  if (!username || !password || username.length > 64) {
    return { ok: false, code: 'E_BAD_PAYLOAD', message: '账号或密码为空' };
  }

  const account = findAccount(username);
  if (!account) {
    audit('auth.begin', { ...base, ok: false, detail: '账号不存在' });
    return { ok: false, code: 'E_BAD_PASSWORD', message: '账号或密码不正确' };
  }
  if (account.enabled === false) {
    audit('auth.begin', { ...base, ok: false, detail: '账号已停用' });
    return { ok: false, code: 'E_ACCOUNT_DISABLED', message: '该验证账号已被停用' };
  }
  if (account.lockedUntil && account.lockedUntil > now) {
    return {
      ok: false,
      code: 'E_ACCOUNT_LOCKED',
      message: '密码尝试次数过多，账号已临时锁定',
      retryAfterSec: Math.ceil((account.lockedUntil - now) / 1000),
    };
  }
  if (!C.verifyPassword(password, account.password)) {
    account.pwdFailCount = (Number(account.pwdFailCount) || 0) + 1;
    if (account.pwdFailCount >= LIMITS.pwdMaxFails) {
      account.lockedUntil = now + LIMITS.pwdLockMs;
      account.pwdFailCount = 0;
    }
    store.save();
    audit('auth.begin', { ...base, ok: false, detail: '密码不正确' });
    return { ok: false, code: 'E_BAD_PASSWORD', message: '账号或密码不正确' };
  }

  // 账号归属：只为本平台创建的账号不能在其它平台登录（密码校验通过后再判断，避免探测账号归属）
  if (account.scope === 'platform' && account.platformId !== ctx.client.id) {
    audit('auth.begin', { ...base, ok: false, detail: `平台专属账号不可登录此平台（归属 ${account.platformId || '未知'}）` });
    return {
      ok: false,
      code: 'E_WRONG_PLATFORM',
      message: '这个账号只为本平台创建，不能登录当前平台；请使用星耀账号，或在当前平台登录页重新注册',
    };
  }

  // 通过密码因子：清理过期请求，检查容量
  pruneExpired();
  const maxPending = db.settings.maxPendingPerClient || 200;
  let mine = 0;
  for (const r of pending.values()) if (r.clientId === ctx.client.id && r.status === 'pending') mine++;
  if (mine >= maxPending) {
    return { ok: false, code: 'E_RATE_LIMITED', message: '待验证请求过多，请稍后再试' };
  }

  account.pwdFailCount = 0;
  account.lockedUntil = 0;
  store.save();

  const ttlMs = (Number(db.settings.verifyTtlSec) || 180) * 1000;
  const rid = 'rid_' + C.token(18);
  const expiresAt = now + ttlMs;
  const req = {
    rid,
    clientId: ctx.client.id,
    username: account.username,
    accountId: account.id,
    siteName: String(payload.siteName || '星糖网关').slice(0, 40),
    gwOrigin: safeOrigin(payload.gwOrigin),
    userAgent: String(payload.userAgent || '').slice(0, 200),
    ip,
    createdAt: now,
    expiresAt,
    status: 'pending',
    steps: { pwd: 'ok', totp: 'pending', device: 'pending' },
    beginNonce: ctx.beginNonce || '',
    totpAttempts: 0,
    deviceAttempts: 0,
    deviceTicket: null,
    assertion: null,
    delivered: false,
  };
  pending.set(rid, req);
  audit('auth.begin', { ...base, ok: true, rid, detail: `密码因子通过，等待动态口令${account.devices.length ? '' : '与本机通行证绑定'}` });

  const origin = ctx.origin || 'http://127.0.0.1:4399';
  return {
    ok: true,
    re: 'auth.begin',
    rid,
    verifyUrl: `${origin}/verify?rid=${encodeURIComponent(rid)}`,
    expiresAt,
    factors: ['pwd', 'totp', 'device'],
    steps: { ...req.steps },
    next: 'totp',
    hasDevice: account.devices.length > 0,
  };
}

function safeOrigin(v) {
  const s = String(v || '').trim();
  if (/^https?:\/\/[A-Za-z0-9.\-:[\]]+$/i.test(s)) return s.replace(/\/+$/, '');
  return '';
}

/* ================= SGAP 消息：auth.poll / auth.cancel ================= */

async function handlePoll(payload, ctx) {
  const rid = String(payload.rid || '');
  const req = pending.get(rid);
  if (!req || req.clientId !== ctx.client.id) return { ok: true, re: 'auth.poll', status: 'unknown' };
  touchExpiry(req);
  if (req.status === 'approved') {
    if (req.delivered) return { ok: true, re: 'auth.poll', status: 'consumed' };
    req.delivered = true;
    audit('auth.poll', { username: req.username, clientId: ctx.client.id, ip: ctx.ip, ok: true, rid, detail: '断言已交付网关' });
    return { ok: true, re: 'auth.poll', status: 'approved', assertion: req.assertion };
  }
  if (req.status === 'pending') {
    return {
      ok: true,
      re: 'auth.poll',
      status: 'pending',
      step: currentStep(req),
      steps: { ...req.steps },
      expiresAt: req.expiresAt,
    };
  }
  const status = req.status === 'cancelled' ? 'denied' : req.status;
  return { ok: true, re: 'auth.poll', status };
}

async function handleCancel(payload, ctx) {
  const rid = String(payload.rid || '');
  const req = pending.get(rid);
  if (!req || req.clientId !== ctx.client.id) return { ok: true, re: 'auth.cancel', cancelled: false };
  touchExpiry(req);
  if (req.status === 'pending') {
    req.status = 'cancelled';
    audit('auth.cancel', { username: req.username, clientId: ctx.client.id, ip: ctx.ip, ok: true, rid, detail: '网关取消' });
  }
  return { ok: true, re: 'auth.cancel', cancelled: req.status === 'cancelled' };
}

/* ================= 验证页（浏览器）接口 ================= */

function viewOf(rid) {
  const req = pending.get(rid);
  if (!req) return { ok: false, code: 'E_NOT_FOUND', message: '验证请求不存在，或已经被清理' };
  touchExpiry(req);
  const account = findAccount(req.username);
  if (!account) return { ok: false, code: 'E_NOT_FOUND', message: '验证账号不存在' };
  const hasDevice = account.devices.length > 0;
  return {
    ok: true,
    rid,
    status: req.status,
    siteName: req.siteName,
    username: maskUser(req.username),
    gwOrigin: req.gwOrigin,
    steps: { ...req.steps },
    next: currentStep(req),
    hasDevice,
    deviceLabel: hasDevice ? account.devices[0].label || '已绑定的电脑' : '',
    expiresAt: req.expiresAt,
    remainingTotp: Math.max(0, LIMITS.totpMaxAttempts - req.totpAttempts),
    remainingDevice: Math.max(0, LIMITS.deviceMaxAttempts - req.deviceAttempts),
    totpLocked: !!(account.totpLockedUntil && account.totpLockedUntil > Date.now()),
    assertionExpiresAt: req.assertion ? req.assertion.exp * 1000 : 0,
  };
}

function submitTotp(rid, code, ip) {
  const req = pending.get(rid);
  if (!req) return { ok: false, code: 'E_NOT_FOUND', message: '验证请求不存在' };
  touchExpiry(req);
  if (req.status !== 'pending') return viewFail(req);
  if (req.steps.totp === 'ok') {
    const account = findAccount(req.username);
    return { ok: true, next: 'device', hasDevice: account.devices.length > 0 };
  }
  const account = findAccount(req.username);
  if (!account || account.enabled === false) {
    req.status = 'denied';
    return { ok: false, code: 'E_ACCOUNT_DISABLED', message: '验证账号不可用' };
  }
  const now = Date.now();
  if (account.totpLockedUntil && account.totpLockedUntil > now) {
    return { ok: false, code: 'E_TOTP', message: '动态口令错误次数过多，请稍后再试', locked: true };
  }
  if (req.totpAttempts >= LIMITS.totpMaxAttempts) {
    req.status = 'denied';
    audit('verify.totp', { username: req.username, ip, ok: false, rid, detail: '失败次数超限，请求终止' });
    return { ok: false, code: 'E_TOTP', message: '动态口令失败次数过多，本次验证已终止', remainingAttempts: 0 };
  }

  const codeStr = String(code || '').replace(/\D/g, '');
  const res = C.verifyTotp(account.totp.secret, codeStr, { now, window: 1, period: account.totp.period || 30, digits: account.totp.digits || 6 });
  const lastStep = Number(account.totp.lastStep) || 0;
  if (!res.ok || res.step <= lastStep) {
    req.totpAttempts += 1;
    account.totpFailCount = (Number(account.totpFailCount) || 0) + 1;
    if (account.totpFailCount >= LIMITS.totpMaxFails) {
      account.totpLockedUntil = now + LIMITS.totpLockMs;
      account.totpFailCount = 0;
    }
    store.save();
    const remaining = Math.max(0, LIMITS.totpMaxAttempts - req.totpAttempts);
    if (remaining === 0) req.status = 'denied';
    audit('verify.totp', {
      username: req.username,
      ip,
      ok: false,
      rid,
      detail: res.ok ? '口令已被使用过（时间步复用）' : '动态口令不正确',
    });
    return {
      ok: false,
      code: 'E_TOTP',
      message: res.ok ? '这个口令已经用过了，等下一个 30 秒再试' : '动态口令不正确，检查一下令牌上的 6 位数字',
      remainingAttempts: remaining,
    };
  }

  account.totp.lastStep = res.step;
  account.totpFailCount = 0;
  account.totpLockedUntil = 0;
  req.steps.totp = 'ok';
  store.save();
  audit('verify.totp', { username: req.username, ip, ok: true, rid, detail: '动态口令通过' });
  return { ok: true, next: 'device', hasDevice: account.devices.length > 0 };
}

function deviceChallenge(rid) {
  const req = pending.get(rid);
  if (!req) return { ok: false, code: 'E_NOT_FOUND', message: '验证请求不存在' };
  touchExpiry(req);
  if (req.status !== 'pending') return viewFail(req);
  if (req.steps.totp !== 'ok') return { ok: false, code: 'E_FACTORS_INCOMPLETE', message: '请先完成动态口令' };
  if (req.steps.device === 'ok') return { ok: false, code: 'E_FACTORS_INCOMPLETE', message: '本机通行证已完成' };
  const account = findAccount(req.username);
  if (!account || account.enabled === false) return { ok: false, code: 'E_ACCOUNT_DISABLED', message: '验证账号不可用' };

  const mode = account.devices.length ? 'sign' : 'bind';
  const now = Date.now();
  const nonce = C.token(18);
  const expiresAt = now + LIMITS.deviceTicketMs;
  const prefix = mode === 'bind' ? 'SGAP1-DEVICE-BIND' : 'SGAP1-DEVICE-SIGN';
  const challenge = `${prefix}|${rid}|${nonce}|${expiresAt}`;
  const ticket = C.token(24);
  req.deviceTicket = { ticket, nonce, challenge, expiresAt, mode };
  return {
    ok: true,
    mode,
    challenge,
    ticket,
    expiresAt,
    device: mode === 'sign' ? { label: account.devices[0].label || '已绑定的电脑' } : null,
  };
}

function checkTicket(req, body) {
  const t = req.deviceTicket;
  if (!t) return { ok: false, code: 'E_DEVICE', message: '请先获取本机挑战' };
  if (Date.now() > t.expiresAt) return { ok: false, code: 'E_DEVICE', message: '挑战已过期，请重新发起' };
  if (!C.safeEqual(t.ticket, String(body.ticket || ''))) return { ok: false, code: 'E_DEVICE', message: '挑战票据不匹配' };
  return { ok: true, ticket: t };
}

function spkiToPem(der) {
  const b64str = Buffer.from(der).toString('base64').replace(/.{1,64}/g, '$&\n').trim();
  return `-----BEGIN PUBLIC KEY-----\n${b64str}\n-----END PUBLIC KEY-----\n`;
}

function decodeKeyBytes(str) {
  const norm = String(str || '').replace(/-/g, '+').replace(/_/g, '/').replace(/\s+/g, '');
  if (!norm || !/^[A-Za-z0-9+/]+=*$/.test(norm)) return null;
  return Buffer.from(norm, 'base64');
}

function deviceBind(rid, body, ip) {
  const req = pending.get(rid);
  if (!req) return { ok: false, code: 'E_NOT_FOUND', message: '验证请求不存在' };
  touchExpiry(req);
  if (req.status !== 'pending') return viewFail(req);
  if (req.steps.totp !== 'ok') return { ok: false, code: 'E_FACTORS_INCOMPLETE', message: '请先完成动态口令' };
  const account = findAccount(req.username);
  if (!account || account.enabled === false) return { ok: false, code: 'E_ACCOUNT_DISABLED', message: '验证账号不可用' };
  const tr = checkTicket(req, body);
  if (!tr.ok) return tr;
  if (tr.ticket.mode !== 'bind') return { ok: false, code: 'E_DEVICE', message: '该账号已绑定过本机通行证，请使用签名确认' };
  if (account.devices.length) return { ok: false, code: 'E_DEVICE', message: '该账号已绑定过本机通行证' };

  const der = decodeKeyBytes(body.publicKey);
  if (!der || der.length < 60 || der.length > 300) return { ok: false, code: 'E_DEVICE', message: '公钥格式不正确' };
  let key;
  try {
    key = crypto.createPublicKey({ key: spkiToPem(der), format: 'pem' });
  } catch {
    return { ok: false, code: 'E_DEVICE', message: '公钥无法解析' };
  }
  if (key.asymmetricKeyType !== 'ec' || !key.asymmetricKeyDetails || key.asymmetricKeyDetails.namedCurve !== 'prime256v1') {
    return { ok: false, code: 'E_DEVICE', message: '只接受 ECDSA P-256 公钥' };
  }

  const now = Date.now();
  const device = {
    id: 'dev_' + C.token(9),
    label: String(body.label || '').trim().slice(0, 40) || '这台电脑',
    publicKey: der.toString('base64'),
    createdAt: now,
    lastUsedAt: now,
  };
  account.devices.push(device);
  req.steps.device = 'ok';
  req.deviceAttempts = Math.max(0, req.deviceAttempts);
  completeVerification(req, account, ip, `绑定本机通行证「${device.label}」`);
  return { ok: true, next: 'done', device: { id: device.id, label: device.label } };
}

function deviceSign(rid, body, ip) {
  const req = pending.get(rid);
  if (!req) return { ok: false, code: 'E_NOT_FOUND', message: '验证请求不存在' };
  touchExpiry(req);
  if (req.status !== 'pending') return viewFail(req);
  if (req.steps.totp !== 'ok') return { ok: false, code: 'E_FACTORS_INCOMPLETE', message: '请先完成动态口令' };
  const account = findAccount(req.username);
  if (!account || account.enabled === false) return { ok: false, code: 'E_ACCOUNT_DISABLED', message: '验证账号不可用' };
  const tr = checkTicket(req, body);
  if (!tr.ok) return tr;
  if (tr.ticket.mode !== 'sign') return { ok: false, code: 'E_DEVICE', message: '该账号尚未绑定本机通行证' };

  if (req.deviceAttempts >= LIMITS.deviceMaxAttempts) {
    req.status = 'denied';
    audit('verify.device', { username: req.username, ip, ok: false, rid, detail: '签名失败次数超限，请求终止' });
    return { ok: false, code: 'E_DEVICE', message: '本机通行证校验失败次数过多，本次验证已终止', remainingAttempts: 0 };
  }

  const sig = decodeKeyBytes(body.signature);
  let matched = null;
  if (sig && sig.length === 64) {
    for (const d of account.devices) {
      try {
        const ok = crypto.verify(
          'sha256',
          Buffer.from(tr.ticket.challenge, 'utf8'),
          { key: spkiToPem(Buffer.from(d.publicKey, 'base64')), dsaEncoding: 'ieee-p1363' },
          sig
        );
        if (ok) {
          matched = d;
          break;
        }
      } catch { /* 尝试下一个设备 */ }
    }
  }

  if (!matched) {
    req.deviceAttempts += 1;
    const remaining = Math.max(0, LIMITS.deviceMaxAttempts - req.deviceAttempts);
    if (remaining === 0) req.status = 'denied';
    audit('verify.device', { username: req.username, ip, ok: false, rid, detail: '本机通行证签名校验失败' });
    return {
      ok: false,
      code: 'E_DEVICE',
      message: '本机通行证签名校验失败：这台电脑可能不是已绑定的那一台，或通行证私钥已丢失',
      remainingAttempts: remaining,
    };
  }

  matched.lastUsedAt = Date.now();
  req.steps.device = 'ok';
  completeVerification(req, account, ip, `本机通行证「${matched.label}」签名确认`);
  return { ok: true, next: 'done', device: { id: matched.id, label: matched.label } };
}

function deny(rid, ip) {
  const req = pending.get(rid);
  if (!req) return { ok: false, code: 'E_NOT_FOUND', message: '验证请求不存在' };
  touchExpiry(req);
  if (req.status === 'pending') {
    req.status = 'denied';
    audit('verify.deny', { username: req.username, ip, ok: true, rid, detail: '用户在验证页拒绝' });
  }
  return { ok: true, status: req.status };
}

function viewFail(req) {
  const map = { expired: '验证请求已过期，请回到网关重新登录', denied: '本次验证已被拒绝或终止，请回到网关重新登录', cancelled: '本次验证已取消，请回到网关重新登录' };
  return { ok: false, code: 'E_EXPIRED', message: map[req.status] || '验证请求不可用', status: req.status };
}

/** 三因子齐备 → 生成断言 */
function completeVerification(req, account, ip, detail) {
  const client = clientOf(req.clientId);
  if (!client) {
    req.status = 'denied';
    return;
  }
  const iat = Math.floor(Date.now() / 1000);
  const assertion = {
    v: '1',
    gw: req.clientId,
    sub: account.username,
    name: account.name || account.username,
    // 身份信息由验证网关下发：网关不保存用户，只用断言里的身份（角色 / 昵称 / 头像）
    role: account.gwRole || 'owner',
    emoji: account.emoji || '🛡️',
    amr: ['pwd', 'totp', 'device'],
    aal: 3,
    rid: req.rid,
    begNonce: req.beginNonce,
    iat,
    exp: iat + LIMITS.assertionTtlSec,
    jti: 'ast_' + C.token(12),
  };
  assertion.sig = sgap.signAssertion(assertion, client.secret);
  req.assertion = assertion;
  req.status = 'approved';
  req.approvedAt = Date.now();
  req.deviceTicket = null;
  req.totpAttempts = 0;
  account.lastVerifiedAt = Date.now();
  store.save();
  audit('verify.approved', {
    username: account.username,
    clientId: req.clientId,
    ip,
    ok: true,
    rid: req.rid,
    detail: `三因子通过：${detail}；下发身份 ${account.username}（角色 ${assertion.role}）`,
  });
}

/* ================= 统计 / 管理用 ================= */

function stats() {
  pruneExpired();
  let waiting = 0;
  for (const r of pending.values()) if (r.status === 'pending' && r.expiresAt > Date.now()) waiting++;
  return { pending: pending.size, waiting };
}

function pendingList() {
  pruneExpired();
  const out = [];
  for (const r of pending.values()) {
    touchExpiry(r);
    out.push({
      rid: r.rid,
      username: r.username,
      clientId: r.clientId,
      siteName: r.siteName,
      status: r.status,
      steps: { ...r.steps },
      createdAt: r.createdAt,
      expiresAt: r.expiresAt,
    });
  }
  return out.sort((a, b) => b.createdAt - a.createdAt).slice(0, 50);
}

module.exports = {
  LIMITS,
  pending,
  findAccount,
  normUsername,
  handleBegin,
  handlePoll,
  handleCancel,
  viewOf,
  submitTotp,
  deviceChallenge,
  deviceBind,
  deviceSign,
  deny,
  stats,
  pendingList,
};
