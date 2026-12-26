'use strict';

/**
 * 星鉴网关（StarGate Auth）—— 外置三因子登录验证站
 *
 * 独立于星糖网关运行的网站：
 *   - POST /sgap/v1/:type   SGAP-1 验证协议端点（网关 ↔ 星鉴）
 *   - /verify               三因子验证页（密码已由网关封装转交 → 动态口令 → 本机通行证）
 *   - /token                软件令牌（TOTP 计算器，替代手机验证器）
 *   - /admin                星鉴管理后台（验证账号 / 网关接入 / 审计 / 设置）
 *   - /                     门户首页
 *   - /health               健康检查
 *
 * 零依赖：只用 Node 内置模块。默认监听 127.0.0.1:4399。
 */

const http = require('http');
const fs = require('fs');
const path = require('path');
const os = require('os');

const store = require('./src/store');
const C = require('./src/crypto');
const sgap = require('./src/sgap');
const verify = require('./src/verify');
const register = require('./src/register');
const { handleAdmin } = require('./src/admin');

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => argv[++i];
    if (a === '--port' || a === '-p') out.port = Number(next());
    else if (a.startsWith('--port=')) out.port = Number(a.slice(7));
    else if (a === '--host') out.host = String(next());
    else if (a.startsWith('--host=')) out.host = a.slice(7);
  }
  return out;
}

const ARGS = parseArgs(process.argv.slice(2));
const PORT = Number.isFinite(ARGS.port) && ARGS.port > 0 ? ARGS.port : Number(process.env.SGA_PORT || 0) || 4399;
const HOST = ARGS.host || process.env.SGA_HOST || '127.0.0.1';
const PUBLIC_DIR = path.join(__dirname, 'public');

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8',
};

function clientIp(req) {
  const raw = String((req.socket && req.socket.remoteAddress) || '').replace(/^::ffff:/, '');
  // 经星糖网关同源反代访问时，socket 地址是本机回环；取网关写入的 x-forwarded-for 作为真实访客 IP
  if (raw === '127.0.0.1' || raw === '::1') {
    const fwd = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
    const m = /^[0-9a-fA-F:.]{2,45}$/.exec(fwd);
    if (m) return m[0].replace(/^::ffff:/, '');
  }
  return raw;
}

function readJson(req, limit = 128 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) {
        reject(Object.assign(new Error('请求体过大'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(Object.assign(new Error('JSON 格式错误'), { statusCode: 400 }));
      }
    });
    req.on('error', reject);
  });
}

function json(res, status, data) {
  if (res.writableEnded) return;
  const body = Buffer.from(JSON.stringify(data), 'utf8');
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': body.length,
    'cache-control': 'no-store',
  });
  res.end(body);
}

function rawError(res, status, code, message) {
  return json(res, status, { sgap: '1', error: { code, message: message || code } });
}

function originOf(req) {
  const host = String(req.headers.host || '').trim();
  if (/^[A-Za-z0-9.\-:[\]]+$/.test(host)) return `http://${host}`;
  return `http://127.0.0.1:${PORT}`;
}

function serveStatic(req, res, pathName) {
  let rel = decodeURIComponent(pathName);
  if (rel === '/' || rel === '') rel = '/index.html';
  else if (rel === '/verify') rel = '/verify.html';
  else if (rel === '/register') rel = '/register.html';
  else if (rel === '/token') rel = '/token.html';
  else if (rel === '/admin') rel = '/admin.html';
  const filePath = path.join(PUBLIC_DIR, path.normalize(rel).replace(/^([/\\])+/, ''));
  if (!filePath.startsWith(PUBLIC_DIR)) {
    res.writeHead(403).end('Forbidden');
    return;
  }
  fs.readFile(filePath, (err, data) => {
    if (err) {
      res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
      res.end('404 Not Found');
      return;
    }
    const ext = path.extname(filePath).toLowerCase();
    res.writeHead(200, {
      'content-type': MIME[ext] || 'application/octet-stream',
      'content-length': data.length,
      'cache-control': 'no-store',
      'referrer-policy': 'no-referrer',
      'x-frame-options': 'DENY',
      'x-content-type-options': 'nosniff',
    });
    res.end(data);
  });
}

/* ================= SGAP-1 协议端点 ================= */

async function handleSgap(req, res, type) {
  let env;
  try {
    env = await readJson(req, 128 * 1024);
  } catch (err) {
    return rawError(res, err.statusCode === 413 ? 413 : 400, 'E_BAD_ENVELOPE', err.message);
  }
  const db = store.getDb();
  if (!env || typeof env !== 'object' || env.sgap !== '1') return rawError(res, 400, 'E_BAD_ENVELOPE', '不是 SGAP-1 信封');
  if (typeof env.iss !== 'string' || !env.iss) return rawError(res, 400, 'E_BAD_ENVELOPE', '缺少 iss');

  const client = db.clients.find((c) => c.id === env.iss);
  if (!client) {
    store.pushLog({ type: 'protocol', action: 'sgap.reject', clientId: String(env.iss).slice(0, 40), ip: clientIp(req), ok: false, detail: 'E_UNKNOWN_CLIENT' });
    return rawError(res, 401, 'E_UNKNOWN_CLIENT', '接入方未在星鉴登记');
  }
  if (client.enabled === false) return rawError(res, 403, 'E_CLIENT_DISABLED', '接入方已停用');

  const opened = sgap.openEnvelope(env, {
    secret: client.secret,
    expectType: type,
    expectIss: client.id,
    expectAud: sgap.SERVER_ID,
  });
  if (!opened.ok) {
    store.pushLog({ type: 'protocol', action: 'sgap.reject', clientId: client.id, ip: clientIp(req), ok: false, detail: `${opened.code}: ${opened.message}` });
    const status = ['E_BAD_SIG', 'E_REPLAY', 'E_EXPIRED', 'E_BAD_CRYPT', 'E_BAD_AUDIENCE'].includes(opened.code) ? 401 : 400;
    return rawError(res, status, opened.code, opened.message);
  }

  const ctx = { client, ip: clientIp(req), origin: originOf(req), beginNonce: opened.env.nonce };
  let result;
  try {
    if (type === 'ping') {
      result = {
        re: 'ping',
        ok: true,
        service: db.settings.siteName || '星鉴网关',
        sgap: '1',
        amr: ['pwd', 'totp', 'device'],
        aal: 3,
        time: Math.floor(Date.now() / 1000),
      };
    } else if (type === 'auth.begin') {
      result = await verify.handleBegin(opened.payload, ctx);
    } else if (type === 'auth.poll') {
      result = await verify.handlePoll(opened.payload, ctx);
    } else if (type === 'auth.cancel') {
      result = await verify.handleCancel(opened.payload, ctx);
    } else {
      result = { ok: false, code: 'E_BAD_TYPE', message: `未知消息类型：${type}` };
    }
  } catch (err) {
    console.error('[sgap] 处理异常:', err);
    result = { ok: false, code: 'E_INTERNAL', message: '验证端内部错误' };
  }
  client.lastSeenAt = Date.now();
  store.save();

  let reply;
  try {
    reply = sgap.sealEnvelope('sgap.reply', result, { clientId: sgap.SERVER_ID, secret: client.secret, aud: client.id });
  } catch (err) {
    console.error('[sgap] 封装响应失败:', err);
    return rawError(res, 500, 'E_INTERNAL', '响应封装失败');
  }
  return json(res, 200, reply);
}

/* ================= 请求入口 ================= */

async function requestHandler(req, res) {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  let pathName = url.pathname;
  if (pathName.length > 1 && pathName.endsWith('/')) pathName = pathName.slice(0, -1);
  const method = (req.method || 'GET').toUpperCase();
  const ip = clientIp(req);

  try {
    if (pathName === '/health' && method === 'GET') {
      const db = store.getDb();
      return json(res, 200, {
        status: 'ok',
        service: db.settings.siteName || '星鉴网关',
        role: 'auth-gateway',
        sgap: '1',
        amr: ['pwd', 'totp', 'device'],
        clients: db.clients.length,
        accounts: db.accounts.length,
        uptime: Math.floor(process.uptime()),
        time: new Date().toISOString(),
      });
    }

    // SGAP-1 协议
    const sgapMatch = pathName.match(/^\/sgap\/v1\/([a-z.]+)$/);
    if (sgapMatch && method === 'POST') return await handleSgap(req, res, sgapMatch[1]);

    // 验证页接口（rid 即能力凭证）
    if (pathName === '/api/verify/request' && method === 'GET') {
      return json(res, 200, verify.viewOf(String(url.searchParams.get('rid') || '')));
    }
    if (pathName === '/api/verify/totp' && method === 'POST') {
      const b = await readJson(req);
      return json(res, 200, verify.submitTotp(String(b.rid || ''), b.code, ip));
    }
    if (pathName === '/api/verify/device/challenge' && method === 'POST') {
      const b = await readJson(req);
      return json(res, 200, verify.deviceChallenge(String(b.rid || '')));
    }
    if (pathName === '/api/verify/device/bind' && method === 'POST') {
      const b = await readJson(req);
      return json(res, 200, verify.deviceBind(String(b.rid || ''), b, ip));
    }
    if (pathName === '/api/verify/device/sign' && method === 'POST') {
      const b = await readJson(req);
      return json(res, 200, verify.deviceSign(String(b.rid || ''), b, ip));
    }
    if (pathName === '/api/verify/deny' && method === 'POST') {
      const b = await readJson(req);
      return json(res, 200, verify.deny(String(b.rid || ''), ip));
    }

    // 登录页自助注册（星耀账号 / 只为本平台创建）
    if (pathName === '/api/register/meta' && method === 'GET') {
      return json(res, 200, register.meta({ platformId: String(url.searchParams.get('platform') || '').trim() }));
    }
    if (pathName === '/api/register' && method === 'POST') {
      const b = await readJson(req);
      const r = register.register(b, { ip });
      return json(res, r.status || 200, r.body);
    }

    // 管理后台
    if (pathName.startsWith('/api/admin')) {
      const handled = await handleAdmin({ req, res, pathName, method, query: url.searchParams, readJson, json, ip });
      if (handled) return;
      return json(res, 404, { error: '接口不存在' });
    }

    // 静态页面
    if (method === 'GET' || method === 'HEAD') return serveStatic(req, res, pathName);
    return json(res, 404, { error: 'Not Found' });
  } catch (err) {
    console.error('[server] 请求异常:', err);
    if (!res.writableEnded) {
      json(res, err.statusCode || 500, { error: err.message || '服务端错误' });
    }
  }
}

function localAddresses() {
  const out = [];
  for (const [name, list] of Object.entries(os.networkInterfaces())) {
    for (const info of list || []) {
      if (info.family === 'IPv4' && !info.internal) out.push({ name, address: info.address });
    }
  }
  return out;
}

function start() {
  const db = store.load();
  const server = http.createServer(requestHandler);
  server.headersTimeout = 20000;
  server.requestTimeout = 30000;

  server.listen(PORT, HOST, () => {
    const line = '─'.repeat(58);
    console.log(`\n${line}`);
    console.log(`  ${db.settings.siteName || '星鉴网关'}  已启动（外置三因子登录验证站）`);
    console.log(`${line}`);
    console.log(`  验证门户 : http://${HOST === '0.0.0.0' ? 'localhost' : HOST}:${PORT}/`);
    console.log(`  管理后台 : http://${HOST === '0.0.0.0' ? 'localhost' : HOST}:${PORT}/admin`);
    console.log(`  软件令牌 : http://${HOST === '0.0.0.0' ? 'localhost' : HOST}:${PORT}/token`);
    console.log(`  SGAP-1   : POST http://${HOST === '0.0.0.0' ? 'localhost' : HOST}:${PORT}/sgap/v1/{type}`);
    if (HOST === '0.0.0.0') {
      for (const a of localAddresses()) console.log(`  局域网   : http://${a.address}:${PORT}   (${a.name})`);
    } else {
      console.log(`  监听范围 : ${HOST}（仅本机回环；需要分机部署请用 --host 0.0.0.0）`);
    }
    console.log(`  数据文件 : ${store.DB_FILE}`);
    if (!db.admins.length) console.log('  首次使用：打开管理后台，先创建星鉴管理员账号。');
    if (!db.clients.length) console.log('  下一步  ：在管理后台「网关接入」新建一个接入方，把 ID / 密钥填进星糖网关的登录验证设置。');
    console.log(`${line}\n`);
  });

  const shutdown = (sig) => {
    console.log(`\n[server] 收到 ${sig}，保存数据并退出…`);
    store.flushNow();
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 2000).unref();
  };
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('uncaughtException', (err) => {
    console.error('[server] 未捕获异常:', err);
    store.flushNow();
  });
  process.on('unhandledRejection', (err) => console.error('[server] 未处理的 Promise 拒绝:', err));

  return server;
}

if (require.main === module) start();

module.exports = { start, requestHandler };
