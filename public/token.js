(function () {
  'use strict';
  var STORE_KEY = 'sga_token_secret';
  var B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  var $ = function (id) { return document.getElementById(id); };

  /* ---------- SHA-1 / HMAC-SHA1 / HOTP（纯 JS，避免依赖 WebCrypto） ---------- */
  function sha1Bytes(bytes) {
    var ml = bytes.length * 8;
    var total = Math.ceil((bytes.length + 1 + 8) / 64) * 64;
    var buf = new Uint8Array(total);
    buf.set(bytes);
    buf[bytes.length] = 0x80;
    var dv = new DataView(buf.buffer);
    dv.setUint32(total - 8, Math.floor(ml / 0x100000000));
    dv.setUint32(total - 4, ml >>> 0);
    var h0 = 0x67452301, h1 = 0xEFCDAB89, h2 = 0x98BADCFE, h3 = 0x10325476, h4 = 0xC3D2E1F0;
    var w = new Uint32Array(80);
    for (var i = 0; i < total; i += 64) {
      for (var t = 0; t < 16; t++) w[t] = dv.getUint32(i + t * 4);
      for (var t2 = 16; t2 < 80; t2++) {
        var x = w[t2 - 3] ^ w[t2 - 8] ^ w[t2 - 14] ^ w[t2 - 16];
        w[t2] = (x << 1) | (x >>> 31);
      }
      var a = h0, b = h1, c = h2, d = h3, e = h4;
      for (var j = 0; j < 80; j++) {
        var f, k;
        if (j < 20) { f = (b & c) | (~b & d); k = 0x5A827999; }
        else if (j < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1; }
        else if (j < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
        else { f = b ^ c ^ d; k = 0xCA62C1D6; }
        var tmp = ((((a << 5) | (a >>> 27)) >>> 0) + (f >>> 0) + e + k + w[j]) >>> 0;
        e = d; d = c; c = ((b << 30) | (b >>> 2)) >>> 0; b = a; a = tmp;
      }
      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0; h4 = (h4 + e) >>> 0;
    }
    var out = new Uint8Array(20);
    var odv = new DataView(out.buffer);
    odv.setUint32(0, h0); odv.setUint32(4, h1); odv.setUint32(8, h2); odv.setUint32(12, h3); odv.setUint32(16, h4);
    return out;
  }

  function hmacSha1(keyBytes, msgBytes) {
    var block = 64;
    var k = keyBytes.length > block ? sha1Bytes(keyBytes) : keyBytes;
    var kpad = new Uint8Array(block);
    kpad.set(k);
    var inner = new Uint8Array(block + msgBytes.length);
    for (var i = 0; i < block; i++) inner[i] = kpad[i] ^ 0x36;
    inner.set(msgBytes, block);
    var ih = sha1Bytes(inner);
    var outer = new Uint8Array(block + 20);
    for (var j = 0; j < block; j++) outer[j] = kpad[j] ^ 0x5c;
    outer.set(ih, block);
    return sha1Bytes(outer);
  }

  function base32Decode(str) {
    var clean = String(str || '').toUpperCase().replace(/[\s=-]/g, '');
    if (!clean) return null;
    var bits = 0, value = 0, out = [];
    for (var i = 0; i < clean.length; i++) {
      var idx = B32.indexOf(clean[i]);
      if (idx < 0) return null;
      value = (value << 5) | idx;
      bits += 5;
      if (bits >= 8) {
        out.push((value >>> (bits - 8)) & 0xff);
        bits -= 8;
      }
    }
    return out.length ? new Uint8Array(out) : null;
  }

  function hotp(secretBytes, counter) {
    var msg = new Uint8Array(8);
    var hi = Math.floor(counter / 0x100000000);
    var lo = counter >>> 0;
    msg[0] = (hi >>> 24) & 0xff; msg[1] = (hi >>> 16) & 0xff; msg[2] = (hi >>> 8) & 0xff; msg[3] = hi & 0xff;
    msg[4] = (lo >>> 24) & 0xff; msg[5] = (lo >>> 16) & 0xff; msg[6] = (lo >>> 8) & 0xff; msg[7] = lo & 0xff;
    var mac = hmacSha1(secretBytes, msg);
    var off = mac[19] & 0x0f;
    var bin = ((mac[off] & 0x7f) << 24) | (mac[off + 1] << 16) | (mac[off + 2] << 8) | mac[off + 3];
    var code = String(bin % 1000000);
    while (code.length < 6) code = '0' + code;
    return code;
  }

  /* ---------- 页面逻辑 ---------- */
  var input = $('secretInput');
  var codeEl = $('tokenCode');
  var barEl = $('tokenBar');
  var leftEl = $('tokenLeft');
  var stepEl = $('tokenStep');
  var errEl = $('tokenError');
  var toastEl = $('toast');
  var currentCode = '';
  var toastTimer = null;

  function toast(msg) {
    toastEl.textContent = msg;
    toastEl.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { toastEl.classList.remove('show'); }, 1800);
  }

  function cleanSecret() {
    return input.value.toUpperCase().replace(/[\s=-]/g, '');
  }

  function tick() {
    var secret = base32Decode(cleanSecret());
    if (!secret) {
      currentCode = '';
      codeEl.textContent = '— — —';
      codeEl.classList.add('empty');
      barEl.style.width = '0%';
      leftEl.textContent = cleanSecret() ? '密钥格式不对' : '等待输入密钥';
      stepEl.textContent = '—';
      errEl.textContent = cleanSecret() ? '密钥需要是 base32（字母 A–Z 和数字 2–7）。' : '';
      return;
    }
    errEl.textContent = '';
    var now = Date.now();
    var step = Math.floor(now / 30000);
    var code = hotp(secret, step);
    currentCode = code;
    codeEl.textContent = code.slice(0, 3) + ' ' + code.slice(3);
    codeEl.classList.remove('empty');
    var remainMs = 30000 - (now % 30000);
    barEl.style.width = Math.max(0, Math.min(100, (remainMs / 30000) * 100)) + '%';
    leftEl.textContent = '剩余 ' + Math.ceil(remainMs / 1000) + ' 秒';
    stepEl.textContent = '时间步 #' + step;
  }

  input.addEventListener('input', function () {
    try { localStorage.setItem(STORE_KEY, cleanSecret()); } catch (e) {}
    tick();
  });

  $('copyBtn').addEventListener('click', function () {
    if (!currentCode) return toast('还没有可用口令');
    var done = function () { toast('口令 ' + currentCode + ' 已复制'); };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(currentCode).then(done, function () { toast('复制失败，请手动选择'); });
    } else {
      toast('当前环境不支持自动复制，请手动输入');
    }
  });

  $('clearBtn').addEventListener('click', function () {
    try { localStorage.removeItem(STORE_KEY); } catch (e) {}
    input.value = '';
    tick();
    toast('已清除本机保存的密钥');
  });

  /* 初始化：URL ?secret= 优先，否则读 localStorage */
  var qs = new URLSearchParams(location.search);
  var fromUrl = qs.get('secret');
  var saved = '';
  try { saved = localStorage.getItem(STORE_KEY) || ''; } catch (e) {}
  input.value = (fromUrl || saved || '').toUpperCase().replace(/[\s=-]/g, '');
  if (fromUrl) {
    try { localStorage.setItem(STORE_KEY, input.value); } catch (e) {}
  }
  tick();
  setInterval(tick, 200);
})();
