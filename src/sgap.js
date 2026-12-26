'use strict';

/**
 * SGAP-1（StarGate Auth Protocol v1）信封层。
 *
 * 与星糖网关 src/sgap.js 保持完全一致的实现（两侧独立部署，各自一份）。
 * 规范见 docs/SGAP-1.md：
 *   - K_sign = HMAC-SHA256(secret, "SGAP1|sign")
 *   - K_enc  = HMAC-SHA256(secret, "SGAP1|enc")
 *   - 负载用 AES-256-GCM 加密（AAD 绑定信封头），整封用 HMAC-SHA256 签名
 *   - (iss, id) 在有效期内只能出现一次（防重放）
 */

const crypto = require('crypto');

const SGAP_VERSION = '1';
const SERVER_ID = 'stargate-auth';
const DEFAULT_TTL_SEC = 60;
const MAX_TTL_SEC = 300;

function b64u(buf) {
  return Buffer.from(buf).toString('base64url');
}

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest();
}

function hmac(key, data) {
  return crypto.createHmac('sha256', key).update(data).digest();
}

/** 规范化 JSON：对象键按码点升序、无多余空白 */
function canonicalJson(v) {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return '[' + v.map(canonicalJson).join(',') + ']';
  return (
    '{' +
    Object.keys(v)
      .sort()
      .map((k) => JSON.stringify(k) + ':' + canonicalJson(v[k]))
      .join(',') +
    '}'
  );
}

/** 由共享密钥派生签名密钥与加密密钥 */
function deriveKeys(secret) {
  const s = Buffer.from(String(secret || ''), 'utf8');
  return {
    sign: hmac(s, 'SGAP1|sign'),
    enc: hmac(s, 'SGAP1|enc'),
  };
}

function aadOf(hdr) {
  return Buffer.from(
    ['SGAP1', hdr.type, hdr.id, hdr.iss, hdr.aud, hdr.iat, hdr.exp, hdr.nonce].join('|'),
    'utf8'
  );
}

/** 签名输入：9 行，最后一行是 enc 的规范化 JSON 的 SHA-256 */
function signInput(env) {
  return [
    'SGAP1',
    env.type,
    env.id,
    env.iss,
    env.aud,
    env.iat,
    env.exp,
    env.nonce,
    b64u(sha256(Buffer.from(canonicalJson(env.enc), 'utf8'))),
  ].join('\n');
}

function encryptPayload(payload, key, aad) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
  cipher.setAAD(aad);
  const ct = Buffer.concat([cipher.update(Buffer.from(JSON.stringify(payload), 'utf8')), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { alg: 'A256GCM', iv: b64u(iv), tag: b64u(tag), ct: b64u(ct) };
}

function decryptPayload(enc, key, aad) {
  const iv = Buffer.from(String(enc.iv || ''), 'base64url');
  const tag = Buffer.from(String(enc.tag || ''), 'base64url');
  const ct = Buffer.from(String(enc.ct || ''), 'base64url');
  if (iv.length !== 12 || tag.length !== 16) throw new Error('bad iv/tag');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  const pt = Buffer.concat([decipher.update(ct), decipher.final()]);
  return JSON.parse(pt.toString('utf8'));
}

/**
 * 构造一个加密 + 签名的 SGAP-1 信封。
 * @param {string} type    消息类型
 * @param {object} payload 负载（将被加密）
 * @param {{clientId:string, secret:string, aud:string, ttlSec?:number}} opts
 *        clientId 作为 iss；aud 为接收方标识
 */
function sealEnvelope(type, payload, opts) {
  const { clientId, secret } = opts || {};
  if (!clientId || !secret) throw new Error('sealEnvelope: 缺少 clientId / secret');
  const keys = deriveKeys(secret);
  const now = Math.floor(Date.now() / 1000);
  const ttl = Math.min(MAX_TTL_SEC, Math.max(5, Number(opts.ttlSec) || DEFAULT_TTL_SEC));
  const hdr = {
    sgap: SGAP_VERSION,
    type: String(type),
    id: 'env_' + crypto.randomBytes(18).toString('base64url'),
    iss: String(clientId),
    aud: String(opts.aud),
    iat: now,
    exp: now + ttl,
    nonce: crypto.randomBytes(16).toString('base64url'),
  };
  const enc = encryptPayload(payload ?? {}, keys.enc, aadOf(hdr));
  const env = { ...hdr, enc };
  env.sig = b64u(hmac(keys.sign, Buffer.from(signInput(env), 'utf8')));
  return env;
}

const seen = new Map(); // `${iss}|${id}` -> expireAt(ms)

function remember(iss, id, expSec) {
  const now = Date.now();
  if (seen.size > 4000) {
    for (const [k, v] of seen) if (v < now) seen.delete(k);
  }
  seen.set(`${iss}|${id}`, expSec * 1000 + 300 * 1000);
}

function isReplay(iss, id) {
  const key = `${iss}|${id}`;
  const exp = seen.get(key);
  if (exp == null) return false;
  if (exp < Date.now()) {
    seen.delete(key);
    return false;
  }
  return true;
}

/**
 * 校验并打开一个 SGAP-1 信封。
 * @returns {{ok:true, payload:object, env:object}|{ok:false, code:string, message:string}}
 */
function openEnvelope(env, opts) {
  const fail = (code, message) => ({ ok: false, code, message: message || code });
  if (!env || typeof env !== 'object' || Array.isArray(env)) return fail('E_BAD_ENVELOPE', '信封不是对象');
  if (env.sgap !== SGAP_VERSION) return fail('E_BAD_ENVELOPE', '不支持的协议版本');
  if (typeof env.type !== 'string' || typeof env.id !== 'string' || typeof env.iss !== 'string' || typeof env.aud !== 'string') {
    return fail('E_BAD_ENVELOPE', '信封头字段缺失');
  }
  if (!/^env_[A-Za-z0-9_-]{8,64}$/.test(env.id)) return fail('E_BAD_ENVELOPE', '信封 id 不合法');
  if (!Number.isInteger(env.iat) || !Number.isInteger(env.exp)) return fail('E_BAD_ENVELOPE', 'iat/exp 必须是整数秒');
  if (typeof env.nonce !== 'string' || env.nonce.length < 16) return fail('E_BAD_ENVELOPE', 'nonce 不合法');
  if (!env.enc || typeof env.enc !== 'object' || env.enc.alg !== 'A256GCM') return fail('E_BAD_ENVELOPE', 'enc 结构不合法');
  if (typeof env.sig !== 'string' || !env.sig) return fail('E_BAD_ENVELOPE', '缺少签名');
  if (opts.expectType && env.type !== opts.expectType) return fail('E_BAD_TYPE', `消息类型应为 ${opts.expectType}`);
  if (opts.expectIss && env.iss !== opts.expectIss) return fail('E_BAD_AUDIENCE', 'iss 不匹配');
  if (opts.expectAud && env.aud !== opts.expectAud) return fail('E_BAD_AUDIENCE', 'aud 不匹配');

  const now = Math.floor(Date.now() / 1000);
  if (now > env.exp) return fail('E_EXPIRED', '信封已过期');
  if (env.iat > now + 60) return fail('E_BAD_ENVELOPE', 'iat 超前');
  if (env.exp - env.iat > MAX_TTL_SEC) return fail('E_BAD_ENVELOPE', '有效期过长');

  const keys = deriveKeys(opts.secret);
  const expectSig = hmac(keys.sign, Buffer.from(signInput(env), 'utf8'));
  let gotSig;
  try {
    gotSig = Buffer.from(env.sig, 'base64url');
  } catch {
    return fail('E_BAD_SIG', '签名格式错误');
  }
  if (gotSig.length !== expectSig.length || !crypto.timingSafeEqual(gotSig, expectSig)) {
    return fail('E_BAD_SIG', '签名校验失败');
  }

  if (isReplay(env.iss, env.id)) return fail('E_REPLAY', '信封已被使用（重放）');
  remember(env.iss, env.id, env.exp);

  let payload;
  try {
    payload = decryptPayload(env.enc, keys.enc, aadOf(env));
  } catch {
    return fail('E_BAD_CRYPT', '负载解密失败');
  }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return fail('E_BAD_CRYPT', '负载格式错误');
  }
  return { ok: true, payload, env };
}

/* ================= 断言（Assertion）签名 ================= */

function assertionSignInput(a) {
  return ['SGAP1-ASSERT', a.rid, a.sub, (a.amr || []).join(','), a.iat, a.exp, a.jti].join('\n');
}

function signAssertion(assertion, secret) {
  const keys = deriveKeys(secret);
  return b64u(hmac(keys.sign, Buffer.from(assertionSignInput(assertion), 'utf8')));
}

function verifyAssertionSig(assertion, secret) {
  if (!assertion || typeof assertion !== 'object' || typeof assertion.sig !== 'string') return false;
  const keys = deriveKeys(secret);
  const expect = hmac(keys.sign, Buffer.from(assertionSignInput(assertion), 'utf8'));
  let got;
  try {
    got = Buffer.from(assertion.sig, 'base64url');
  } catch {
    return false;
  }
  return got.length === expect.length && crypto.timingSafeEqual(got, expect);
}

module.exports = {
  SGAP_VERSION,
  SERVER_ID,
  DEFAULT_TTL_SEC,
  MAX_TTL_SEC,
  b64u,
  canonicalJson,
  deriveKeys,
  aadOf,
  signInput,
  sealEnvelope,
  openEnvelope,
  signAssertion,
  verifyAssertionSig,
};
