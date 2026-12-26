'use strict';

/**
 * 星鉴网关 · 三因子验证页
 *  ① 密码因子已在网关封装送达时由星鉴校验
 *  ② 动态口令：POST /api/verify/totp
 *  ③ 本机通行证：WebCrypto ECDSA P-256
 *     - 首次（账号未绑定设备）：浏览器生成密钥对 → 存 IndexedDB → 上传公钥绑定
 *     - 之后：用本机私钥对挑战串签名 → 服务端用已登记公钥验签
 */

(function () {
  const $ = (s) => document.querySelector(s);
  const qs = new URLSearchParams(location.search);
  const rid = qs.get('rid') || '';
  const backParam = qs.get('back') || '';

  const IDB_NAME = 'stargate-passkey';
  const IDB_STORE = 'keys';
  const IDB_KEY = 'passkey';

  let req = null; // GET /api/verify/request 的返回
  let busy = false;
  let timer = null;
  let lastBack = '';

  /**
   * 返回地址：
   *  - 经星糖网关反向代理时，页面地址形如 http://网关/ext-auth/verify?rid=…&back=/
   *    （back 可以是站内相对路径 "/" 或 http(s) 绝对地址），优先用它；
   *  - 直接打开星鉴本页时，退回 req.gwOrigin（发起验证的网关地址）。
   */
  function backUrl() {
    const cand = [backParam, req && req.gwOrigin].filter(Boolean);
    for (const c of cand) {
      const v = String(c).trim();
      if (/^https?:\/\/[^\s]+$/i.test(v)) return v.replace(/\/+$/, '');
      if (/^\/(?!\/)[^\s]*$/.test(v)) return v; // 同源相对路径（例如 "/" 或 "/?x=1"）
    }
    return '';
  }

  function applyBackLinks() {
    const url = backUrl();
    if (url) lastBack = url;
    const a = $('#backBtn');
    if (a) a.href = lastBack || '#';
    const d = $('#deadBack');
    if (d) {
      d.href = lastBack || '/';
      d.textContent = lastBack ? '返回网关' : '回到星鉴首页';
    }
  }

  function showOnly(id) {
    for (const s of ['#stateLoading', '#stateBody', '#stateApproved', '#stateDead']) {
      $(s).classList.toggle('hidden', s !== id);
    }
  }

  function showError(msg) {
    $('#verifyError').textContent = msg || '';
  }

  function fmtRemain(ms) {
    const total = Math.max(0, Math.ceil(ms / 1000));
    const m = String(Math.floor(total / 60)).padStart(2, '0');
    const s = String(total % 60).padStart(2, '0');
    return `剩余 ${m}:${s}`;
  }

  function tick() {
    if (!req || req.status !== 'pending') return;
    const left = req.expiresAt - Date.now();
    $('#reqCountdown').textContent = fmtRemain(left);
    if (left <= 0) {
      clearInterval(timer);
      timer = null;
      reload();
    }
  }

  async function post(path, body) {
    const res = await fetch(path, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body || {}),
    });
    let data = null;
    try {
      data = await res.json();
    } catch {
      data = { ok: false, message: `服务返回异常（HTTP ${res.status}）` };
    }
    return data || { ok: false, message: '服务无响应' };
  }

  async function reload() {
    if (!rid) {
      renderDead('缺少验证请求编号', '这个地址里没有 rid 参数，请回到网关重新发起登录。');
      return;
    }
    let data;
    try {
      const res = await fetch('api/verify/request?rid=' + encodeURIComponent(rid));
      data = await res.json();
    } catch {
      renderDead('连不上星鉴服务', '确认星鉴网关正在运行，然后刷新本页。');
      return;
    }
    req = data;
    if (!data || data.ok === false) {
      renderDead(
        (data && data.code === 'E_NOT_FOUND' ? '验证请求不存在或已失效' : '验证请求不可用'),
        (data && data.message) || '请回到网关重新发起登录。'
      );
      return;
    }
    render();
  }

  function renderDead(title, desc) {
    if (timer) {
      clearInterval(timer);
      timer = null;
    }
    $('#deadTitle').textContent = title;
    $('#deadDesc').textContent = desc;
    applyBackLinks();
    showOnly('#stateDead');
  }

  function setStep(el, state) {
    const node = $(el);
    node.classList.remove('active', 'done', 'locked');
    if (state) node.classList.add(state);
  }

  function render() {
    applyBackLinks();
    const st = req.status;

    if (st === 'approved') {
      if (timer) {
        clearInterval(timer);
        timer = null;
      }
      $('#approvedUser').textContent = req.username || '';
      $('#approvedGw').textContent = req.siteName || '网关';
      const url = backUrl();
      const note = $('#approvedNote');
      if (url) {
        $('#backBtn').classList.remove('hidden');
        $('#backBtn').href = url;
        note.textContent = '返回网关页面后会自动进入控制台；如果星鉴是在新标签页打开的，这个标签页可以直接关闭。';
      } else {
        $('#backBtn').classList.add('hidden');
        note.textContent = '可以直接关闭这个标签页，回到网关页面即可。';
      }
      document.title = '验证通过 · 星鉴网关';
      showOnly('#stateApproved');
      return;
    }
    if (st !== 'pending') {
      const map = {
        expired: ['验证请求已过期', '这次验证超过了有效期（默认 3 分钟）。请回到网关重新发起登录。'],
        denied: ['本次验证已被拒绝', '验证被拒绝或失败次数超限。如果还想登录，请回到网关重新发起。'],
        cancelled: ['本次验证已取消', '请回到网关重新发起登录。'],
      };
      const m = map[st] || ['验证请求不可用', '请回到网关重新发起登录。'];
      renderDead(m[0], m[1]);
      return;
    }

    showOnly('#stateBody');
    $('#gwName').textContent = req.siteName || '网关';
    $('#reqUser').textContent = req.username || '—';
    $('#reqRid').textContent = (rid || '').slice(0, 14) + '…';
    tick();
    if (!timer) timer = setInterval(tick, 500);

    /* ----- ① 密码 ----- */
    setStep('#stepPwd', 'done');
    $('#pwdState').textContent = '✓ 已通过';

    /* ----- ② 动态口令 ----- */
    const totpOk = req.steps.totp === 'ok';
    const totpInput = $('#totpCode');
    const totpBtn = $('#totpBtn');
    if (totpOk) {
      setStep('#stepTotp', 'done');
      $('#totpState').textContent = '✓ 已通过';
      $('#totpForm').classList.add('hidden');
      $('#totpHint').textContent = '动态口令校验通过。';
    } else {
      setStep('#stepTotp', req.totpLocked ? 'locked' : 'active');
      $('#totpForm').classList.remove('hidden');
      const locked = !!req.totpLocked;
      totpInput.disabled = locked || busy;
      totpBtn.disabled = locked || busy;
      $('#totpState').textContent = locked ? '已临时锁定' : `待验证 · 还剩 ${req.remainingTotp} 次`;
      if (locked) showError('动态口令连续输错次数过多，账号已临时锁定 5 分钟。');
    }

    /* ----- ③ 本机通行证 ----- */
    const devOk = req.steps.device === 'ok';
    const devBtn = $('#deviceBtn');
    const devDesc = $('#deviceDesc');
    const devHint = $('#deviceHint');
    const devState = $('#deviceState');
    if (devOk) {
      setStep('#stepDevice', 'done');
      devState.textContent = '✓ 已通过';
      devBtn.disabled = true;
      devBtn.textContent = '本机通行证已确认';
      devDesc.textContent = '本机通行证校验通过，正在生成断言返回网关…';
      devHint.textContent = '';
    } else if (!totpOk) {
      setStep('#stepDevice', 'locked');
      devState.textContent = '等待上一步';
      devBtn.disabled = true;
      devBtn.textContent = '先完成动态口令';
      devDesc.textContent = '完成动态口令后，在这台电脑上用本机通行证签名确认。私钥只留在这台电脑里，不会上传。';
      devHint.textContent = '';
    } else {
      setStep('#stepDevice', 'active');
      devBtn.disabled = busy;
      const subtleOk = !!(window.crypto && window.crypto.subtle);
      if (req.hasDevice) {
        devState.textContent = `待确认 · 还剩 ${req.remainingDevice} 次`;
        devBtn.textContent = busy ? '正在等待本机确认…' : '用本机通行证签名确认';
        devDesc.textContent = `这个账号已经绑定了本机通行证「${req.deviceLabel || '已绑定的电脑'}」。点击按钮，用这台电脑里的私钥对本次挑战签名。`;
        if (!subtleOk) {
          devBtn.disabled = true;
          devHint.textContent = '当前页面不是安全上下文（请用 http://localhost 或 http://127.0.0.1 打开，或改用 HTTPS），浏览器不提供 WebCrypto，无法使用本机通行证。';
        } else if (req.remainingDevice <= 0) {
          devBtn.disabled = true;
        } else {
          devHint.textContent = '如果换了一台电脑，需要让星鉴管理员在管理后台「解绑本机通行证」后，再在这台电脑上重新绑定。';
        }
      } else {
        devState.textContent = '待绑定';
        devBtn.textContent = busy ? '正在生成通行证…' : '在这台电脑上绑定通行证';
        devDesc.textContent = '这个账号还没有绑定本机通行证。点击后会在当前浏览器里生成一把 ECDSA P-256 密钥：私钥留在这台电脑，公钥登记到星鉴。';
        if (!subtleOk) {
          devBtn.disabled = true;
          devHint.textContent = '当前页面不是安全上下文（请用 http://localhost 或 http://127.0.0.1 打开，或改用 HTTPS），浏览器不提供 WebCrypto，无法绑定本机通行证。';
        } else {
          devHint.textContent = '通行证与当前浏览器绑定；清理浏览器数据或换电脑后，需要管理员解绑后重新绑定。';
        }
      }
    }
  }

  /* ================= 动态口令提交 ================= */

  async function onTotpSubmit(e) {
    e.preventDefault();
    if (busy) return;
    const raw = $('#totpCode').value.replace(/\D/g, '');
    if (raw.length !== 6) {
      showError('请输入 6 位数字动态口令。');
      return;
    }
    showError('');
    busy = true;
    $('#totpBtn').disabled = true;
    $('#totpBtn').textContent = '验证中…';
    try {
      const r = await post('api/verify/totp', { rid, code: raw });
      if (!r.ok) {
        showError(r.message || '动态口令校验失败');
        $('#totpCode').value = '';
        $('#totpCode').focus();
        if (r.remainingAttempts != null && req) req.remainingTotp = r.remainingAttempts;
        if (r.remainingAttempts === 0 || r.locked) {
          await reload();
        } else if (req && r.remainingAttempts != null) {
          $('#totpState').textContent = `待验证 · 还剩 ${r.remainingAttempts} 次`;
        }
      } else {
        await reload();
      }
    } catch {
      showError('网络异常，动态口令没有提交成功，请重试。');
    } finally {
      busy = false;
      $('#totpBtn').textContent = '验证口令';
      if (req && req.steps && req.steps.totp === 'ok') {
        render(); // 动态口令通过后重新计算第三因子按钮的可用状态
      } else if (req) {
        $('#totpBtn').disabled = false;
      }
    }
  }

  /* ================= IndexedDB（保存不可导出的私钥对象） ================= */

  function idbOpen() {
    return new Promise((resolve, reject) => {
      let open;
      try {
        open = indexedDB.open(IDB_NAME, 1);
      } catch (err) {
        reject(err);
        return;
      }
      open.onupgradeneeded = () => {
        if (!open.result.objectStoreNames.contains(IDB_STORE)) open.result.createObjectStore(IDB_STORE);
      };
      open.onsuccess = () => resolve(open.result);
      open.onerror = () => reject(open.error || new Error('IndexedDB 打开失败'));
    });
  }

  async function idbGet(key) {
    const db = await idbOpen();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readonly');
      const rq = tx.objectStore(IDB_STORE).get(key);
      rq.onsuccess = () => resolve(rq.result || null);
      rq.onerror = () => reject(rq.error);
    });
  }

  async function idbSet(key, val) {
    const db = await idbOpen();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readwrite');
      tx.objectStore(IDB_STORE).put(val, key);
      tx.oncomplete = () => resolve(true);
      tx.onerror = () => reject(tx.error || new Error('IndexedDB 写入失败'));
    });
  }

  function abToB64(buf) {
    const bytes = new Uint8Array(buf);
    let s = '';
    for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s);
  }

  function deviceLabel() {
    const ua = navigator.userAgent || '';
    let os = '电脑';
    if (/Windows/i.test(ua)) os = 'Windows';
    else if (/Mac OS X|Macintosh/i.test(ua)) os = 'Mac';
    else if (/Android/i.test(ua)) os = 'Android';
    else if (/iPhone|iPad/i.test(ua)) os = 'iOS';
    else if (/Linux/i.test(ua)) os = 'Linux';
    return `本机通行证 · ${os}`;
  }

  /* ================= 本机通行证：绑定 / 签名 ================= */

  async function onDeviceClick() {
    if (busy || !req || req.steps.totp !== 'ok') return;
    showError('');
    const subtle = window.crypto && window.crypto.subtle;
    if (!subtle) {
      showError('当前页面不是安全上下文，无法使用本机通行证。');
      return;
    }
    busy = true;
    if (req) render();
    try {
      const ch = await post('api/verify/device/challenge', { rid });
      if (!ch.ok) throw new Error(ch.message || '获取本机挑战失败');

      if (ch.mode === 'bind') {
        const kp = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
        const spki = await subtle.exportKey('spki', kp.publicKey);
        // 把私钥重新导入为「不可导出」再保存，私钥字节不会离开浏览器
        const jwk = await subtle.exportKey('jwk', kp.privateKey);
        const nonExportable = await subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
        const publicKey = abToB64(spki);
        const label = deviceLabel();
        const res = await post('api/verify/device/bind', { rid, ticket: ch.ticket, publicKey, label });
        if (!res.ok) throw new Error(res.message || '绑定本机通行证失败');
        try {
          await idbSet(IDB_KEY, { privateKey: nonExportable, publicKey, label, createdAt: Date.now() });
        } catch {
          // 存不进 IndexedDB 时仍然让本次绑定生效，但之后的签名确认会提示找不到私钥
        }
        await reload();
      } else {
        let rec = null;
        try {
          rec = await idbGet(IDB_KEY);
        } catch {
          rec = null;
        }
        if (!rec || !rec.privateKey) {
          throw new Error('这台电脑上没有找到通行证私钥（换过电脑或清理过浏览器数据）。请让星鉴管理员先「解绑本机通行证」，再回来重新绑定。');
        }
        const data = new TextEncoder().encode(ch.challenge);
        const sigBuf = await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, rec.privateKey, data);
        const res = await post('api/verify/device/sign', { rid, ticket: ch.ticket, signature: abToB64(sigBuf) });
        if (!res.ok) throw new Error(res.message || '本机通行证签名校验失败');
        await reload();
      }
    } catch (err) {
      showError((err && err.message) || '本机通行证校验失败，请重试');
    } finally {
      busy = false;
      if (req) render();
    }
  }

  /* ================= 拒绝 ================= */

  async function onDeny() {
    if (!rid) return;
    try {
      await post('api/verify/deny', { rid });
    } catch {
      /* 即使网络失败也刷新状态 */
    }
    await reload();
  }

  /* ================= 初始化 ================= */

  function bind() {
    $('#totpForm').addEventListener('submit', onTotpSubmit);
    $('#totpCode').addEventListener('input', (e) => {
      e.target.value = e.target.value.replace(/\D/g, '').slice(0, 6);
      if ($('#verifyError').textContent) showError('');
    });
    $('#deviceBtn').addEventListener('click', onDeviceClick);
    $('#denyBtn').addEventListener('click', onDeny);
  }

  bind();
  reload();
})();
