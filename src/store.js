'use strict';

/**
 * 星鉴网关的数据持久化：data/authdb.json（原子写入）
 * 只存验证侧数据：管理员、验证账号（密码哈希 / TOTP 密钥 / 设备公钥）、网关接入方、审计日志。
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const ROOT = path.resolve(__dirname, '..');
const DATA_DIR = process.env.SGA_DATA_DIR ? path.resolve(process.env.SGA_DATA_DIR) : path.join(ROOT, 'data');
const DB_FILE = path.join(DATA_DIR, 'authdb.json');

/** 可下发给星糖网关的网关角色（与网关 auth.ROLES 对应） */
const GW_ROLES = ['owner', 'admin', 'viewer', 'user', 'guest'];

const EMPTY_DB = {
  version: 1,
  settings: {
    siteName: '星鉴网关',
    verifyTtlSec: 180, // 单次验证请求有效期（60–600）
    maxPendingPerClient: 200,
    registerEnabled: true, // 是否允许在登录页自助注册账号
  },
  admins: [], // 星鉴管理后台账号
  accounts: [], // 被验证账号（与网关登录账号同名）
  clients: [], // 接入网关：{ id, name, secret, enabled, createdAt, lastSeenAt }
  logs: [], // 审计日志（最多 500 条）
};

let db = null;
let saveTimer = null;

function uid(prefix) {
  return `${prefix}_${Date.now().toString(36)}${crypto.randomBytes(4).toString('hex')}`;
}

function ensureDir() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
}

function migrate(d) {
  const base = JSON.parse(JSON.stringify(EMPTY_DB));
  d.version = 1;
  d.settings = Object.assign({}, base.settings, d.settings || {});
  d.settings.verifyTtlSec = Math.min(600, Math.max(60, Number(d.settings.verifyTtlSec) || 180));
  d.settings.maxPendingPerClient = Math.min(2000, Math.max(10, Number(d.settings.maxPendingPerClient) || 200));
  if (typeof d.settings.registerEnabled !== 'boolean') d.settings.registerEnabled = true;
  for (const k of ['admins', 'accounts', 'clients', 'logs']) {
    if (!Array.isArray(d[k])) d[k] = [];
  }
  for (const a of d.accounts) {
    if (!Array.isArray(a.devices)) a.devices = [];
    if (!a.totp || typeof a.totp !== 'object') a.totp = { secret: '', digits: 6, period: 30, lastStep: 0 };
    if (typeof a.enabled !== 'boolean') a.enabled = true;
    // 网关角色：随断言下发给星糖网关，决定该身份在网关里的权限（网关自己不存用户）
    if (!GW_ROLES.includes(a.gwRole)) a.gwRole = 'owner';
    if (!a.emoji) a.emoji = '🛡️';
    // 账号归属：star = 星耀账号（多平台通用）；platform = 只为本平台创建（仅 platformId 对应的平台可登录）
    if (a.scope !== 'platform') a.scope = 'star';
    if (typeof a.platformId !== 'string') a.platformId = '';
    if (a.scope === 'platform' && !a.platformId) a.scope = 'star';
    if (a.createdVia !== 'self') a.createdVia = 'admin';
  }
  return d;
}

function flushSync() {
  ensureDir();
  const tmp = `${DB_FILE}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2), 'utf8');
  fs.renameSync(tmp, DB_FILE);
}

function load() {
  ensureDir();
  if (fs.existsSync(DB_FILE)) {
    try {
      db = migrate(JSON.parse(fs.readFileSync(DB_FILE, 'utf8')));
    } catch (err) {
      const backup = `${DB_FILE}.broken-${Date.now()}`;
      try {
        fs.copyFileSync(DB_FILE, backup);
      } catch { /* ignore */ }
      console.error(`[store] authdb.json 解析失败，已备份到 ${backup}，使用空库启动`);
      db = migrate({});
      flushSync();
    }
  } else {
    db = migrate({});
    flushSync();
  }
  return db;
}

function getDb() {
  if (!db) load();
  return db;
}

function save() {
  if (saveTimer) return;
  saveTimer = setTimeout(() => {
    saveTimer = null;
    try {
      flushSync();
    } catch (err) {
      console.error('[store] 保存失败:', err.message);
    }
  }, 150);
}

function flushNow() {
  if (saveTimer) {
    clearTimeout(saveTimer);
    saveTimer = null;
  }
  try {
    if (db) flushSync();
  } catch (err) {
    console.error('[store] 退出保存失败:', err.message);
  }
}

/** 追加一条审计日志 */
function pushLog(entry) {
  const d = getDb();
  d.logs.unshift({
    id: uid('log'),
    t: Date.now(),
    ...entry,
  });
  if (d.logs.length > 500) d.logs.length = 500;
  save();
}

module.exports = { ROOT, DATA_DIR, DB_FILE, GW_ROLES, uid, load, getDb, save, flushNow, pushLog };
