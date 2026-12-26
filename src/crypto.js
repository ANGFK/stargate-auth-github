'use strict';

/**
 * 基础密码学工具：哈希、base32、TOTP（RFC 6238）、随机数。
 */

const crypto = require('crypto');

function b64u(buf) {
  return Buffer.from(buf).toString('base64url');
}

function fromB64u(str) {
  return Buffer.from(String(str || ''), 'base64url');
}

function b64(buf) {
  return Buffer.from(buf).toString('base64');
}

function fromB64(str) {
  return Buffer.from(String(str || ''), 'base64');
}

function rand(n) {
  return crypto.randomBytes(n);
}

/** URL 安全的随机串 */
function token(n = 24) {
  return crypto.randomBytes(n).toString('base64url');
}

/** 常量时间字符串比较 */
function safeEqual(a, b) {
  const x = Buffer.from(String(a ?? ''), 'utf8');
  const y = Buffer.from(String(b ?? ''), 'utf8');
  if (x.length !== y.length) return false;
  return crypto.timingSafeEqual(x, y);
}

/* ================= 密码（scrypt 加盐） ================= */

function hashPassword(password, salt) {
  const s = salt || crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(String(password), s, 64).toString('hex');
  return { salt: s, hash };
}

function verifyPassword(password, record) {
  if (!record || !record.salt || !record.hash) return false;
  const { hash } = hashPassword(password, record.salt);
  const a = Buffer.from(hash, 'hex');
  const b = Buffer.from(record.hash, 'hex');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

/* ================= Base32（RFC 4648，无填充） ================= */

const B32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32Encode(buf) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += B32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32_ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

function base32Decode(str) {
  const clean = String(str || '')
    .toUpperCase()
    .replace(/[\s=-]/g, '');
  if (!clean) return Buffer.alloc(0);
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = B32_ALPHABET.indexOf(ch);
    if (idx < 0) throw new Error('非法的 base32 字符');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/** 生成 20 字节（160-bit）随机 TOTP 密钥，返回 base32 */
function generateTotpSecret() {
  return base32Encode(rand(20));
}

/* ================= TOTP（RFC 6238 / HMAC-SHA1） ================= */

function hotp(secretBuf, counter, digits = 6) {
  const msg = Buffer.alloc(8);
  msg.writeUInt32BE(Math.floor(counter / 0x100000000), 0);
  msg.writeUInt32BE(counter >>> 0, 4);
  const mac = crypto.createHmac('sha1', secretBuf).update(msg).digest();
  const offset = mac[mac.length - 1] & 0x0f;
  const bin =
    ((mac[offset] & 0x7f) << 24) |
    ((mac[offset + 1] & 0xff) << 16) |
    ((mac[offset + 2] & 0xff) << 8) |
    (mac[offset + 3] & 0xff);
  return String(bin % 10 ** digits).padStart(digits, '0');
}

/** 计算某一时间步的动态口令 */
function totpCode(secretB32, { step, now = Date.now(), period = 30, digits = 6 } = {}) {
  const secret = base32Decode(secretB32);
  const st = step != null ? step : Math.floor(now / 1000 / period);
  return hotp(secret, st, digits);
}

/**
 * 校验动态口令，允许前后 window 个时间步（默认 ±1）。
 * 返回 { ok, step, delta } 或 { ok:false }。
 */
function verifyTotp(secretB32, code, { now = Date.now(), period = 30, digits = 6, window = 1 } = {}) {
  const clean = String(code || '').replace(/\D/g, '');
  if (clean.length !== digits) return { ok: false };
  let secret;
  try {
    secret = base32Decode(secretB32);
  } catch {
    return { ok: false };
  }
  if (!secret.length) return { ok: false };
  const cur = Math.floor(now / 1000 / period);
  for (let d = -window; d <= window; d++) {
    const st = cur + d;
    if (st < 0) continue;
    const expect = hotp(secret, st, digits);
    if (safeEqual(expect, clean)) return { ok: true, step: st, delta: d };
  }
  return { ok: false };
}

/** otpauth:// 链接，方便导入真实验证器 App */
function otpauthUri({ issuer, account, secret, digits = 6, period = 30 }) {
  const label = encodeURIComponent(`${issuer}:${account}`);
  const params = new URLSearchParams({
    secret,
    issuer,
    algorithm: 'SHA1',
    digits: String(digits),
    period: String(period),
  });
  return `otpauth://totp/${label}?${params.toString()}`;
}

module.exports = {
  b64u,
  fromB64u,
  b64,
  fromB64,
  rand,
  token,
  safeEqual,
  hashPassword,
  verifyPassword,
  base32Encode,
  base32Decode,
  generateTotpSecret,
  hotp,
  totpCode,
  verifyTotp,
  otpauthUri,
};
