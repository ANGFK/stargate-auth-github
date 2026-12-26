'use strict';

/**
 * 星鉴网关 · 管理后台前端
 * 标签页：总览 / 验证账号 / 网关接入 / 验证记录 / 设置
 */

(function () {
  const $ = (s) => document.querySelector(s);
  const TOKEN_KEY = 'sga_admin_token';

  const state = {
    token: localStorage.getItem(TOKEN_KEY) || '',
    meta: { siteName: '星鉴网关', needsSetup: false },
    authMode: 'login',
    tab: 'overview',
    accounts: [],
    clients: [],
    logs: [],
    logFilter: '',
    me: null,
  };

  const GW_ROLE_LABELS = { owner: '站长', admin: '管理员', viewer: '围观群众', user: '普通用户', guest: '游客' };
  const GW_ROLE_HINTS = {
    owner: '什么都能做，包括备份、额度、管理',
    admin: '可配置渠道 / 朋友 / 钥匙 / 任务',
    viewer: '只能看数据和试玩',
    user: '可建自己的 API Key、做任务、建团队',
    guest: '只能做任务',
  };
  function roleOptions(selected) {
    return Object.keys(GW_ROLE_LABELS)
      .map((k) => `<option value="${k}" ${k === selected ? 'selected' : ''}>${GW_ROLE_LABELS[k]}（${k}）· ${GW_ROLE_HINTS[k]}</option>`)
      .join('');
  }
  function roleLabel(role) {
    return GW_ROLE_LABELS[role] || role || 'owner';
  }

  /* ================= 小工具 ================= */
  function esc(v) {
    return String(v == null ? '' : v).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }
  const pad = (n) => String(n).padStart(2, '0');
  function fmtTime(ts) {
    if (!ts) return '—';
    const d = new Date(ts);
    return `${d.getMonth() + 1}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }
  function fmtFull(ts) {
    const d = new Date(ts);
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }
  function fromNow(ts) {
    if (!ts) return '—';
    const diff = Date.now() - ts;
    if (diff < 0) return '刚刚';
    if (diff < 60000) return '刚刚';
    if (diff < 3600000) return Math.floor(diff / 60000) + ' 分钟前';
    if (diff < 86400000) return Math.floor(diff / 3600000) + ' 小时前';
    return fmtTime(ts);
  }
  function maskSecret(s) {
    const v = String(s || '');
    if (v.length <= 12) return '••••••••';
    return v.slice(0, 8) + '••••••••••••' + v.slice(-4);
  }
  function shortRid(rid) {
    const v = String(rid || '');
    return v.length > 12 ? v.slice(0, 12) + '…' : v;
  }

  let toastTimer = null;
  function toast(msg, isErr = false) {
    const el = $('#toast');
    el.textContent = msg;
    el.classList.toggle('err', !!isErr);
    el.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove('show'), 2600);
  }

  async function copyText(text, okMsg) {
    try {
      await navigator.clipboard.writeText(text);
      toast(okMsg || '已复制到剪贴板');
    } catch {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand('copy');
        toast(okMsg || '已复制到剪贴板');
      } catch {
        toast('复制失败，请手动选择复制', true);
      }
      ta.remove();
    }
  }

  /* ================= Modal ================= */
  function openModal({ title, body, footer = '', wide = false }) {
    const mask = document.createElement('div');
    mask.className = 'modal-mask';
    mask.innerHTML = `<div class="modal ${wide ? 'wide' : ''}">
      <div class="modal-head"><h3>${esc(title)}</h3><button class="modal-close" type="button">✕</button></div>
      <div class="modal-body">${body}</div>
      ${footer ? `<div class="modal-foot">${footer}</div>` : ''}
    </div>`;
    $('#modalRoot').appendChild(mask);
    const close = () => mask.remove();
    mask.addEventListener('click', (e) => {
      if (e.target === mask) close();
    });
    mask.querySelector('.modal-close').addEventListener('click', close);
    mask.querySelectorAll('[data-close]').forEach((b) => b.addEventListener('click', close));
    document.addEventListener(
      'keydown',
      function onKey(e) {
        if (e.key === 'Escape' && document.body.contains(mask)) {
          close();
          document.removeEventListener('keydown', onKey);
        }
      }
    );
    return { el: mask, close };
  }

  function confirmDialog(desc, title = '确定吗？', okText = '确定') {
    return new Promise((resolve) => {
      const { el, close } = openModal({
        title,
        body: `<div class="modal-note" style="margin:0 0 8px">${desc}</div>`,
        footer: `<button class="btn ghost" data-close type="button">再想想</button><button class="btn danger" id="cfmOk" type="button">${esc(okText)}</button>`,
      });
      let done = false;
      el.querySelector('#cfmOk').addEventListener('click', () => {
        if (done) return;
        done = true;
        close();
        resolve(true);
      });
      el.querySelector('[data-close]').addEventListener('click', () => {
        if (done) return;
        done = true;
        resolve(false);
      });
    });
  }

  /* ================= API ================= */
  async function api(path, { method = 'GET', body } = {}) {
    const headers = {};
    if (body) headers['content-type'] = 'application/json';
    if (state.token) headers.authorization = 'Bearer ' + state.token;
    let res;
    try {
      res = await fetch(path, { method, headers, body: body ? JSON.stringify(body) : undefined });
    } catch {
      throw new Error('连接不上星鉴服务，请确认星鉴网关正在运行');
    }
    let data = {};
    try {
      data = await res.json();
    } catch {
      data = {};
    }
    if (res.status === 401 && state.token) {
      clearSession();
      showAuth(false);
      throw new Error(data.error || '管理会话已过期，请重新登录');
    }
    if (!res.ok || data.error) throw new Error(data.error || `请求失败（${res.status}）`);
    return data;
  }

  function clearSession() {
    state.token = '';
    state.me = null;
    localStorage.removeItem(TOKEN_KEY);
  }

  /* ================= 登录 / 初始化 ================= */
  function showAuth(needsSetup) {
    $('#adminApp').classList.add('hidden');
    $('#adminAuth').classList.remove('hidden');
    $('#adminUser').classList.add('hidden');
    state.authMode = needsSetup ? 'setup' : 'login';
    $('#authHeading').textContent = needsSetup ? '创建星鉴管理员' : '登录管理后台';
    $('#authSub').textContent = needsSetup
      ? '第一次启动星鉴网关，先给自己配一把管理钥匙。'
      : '验证账号、网关接入与审计日志都在这里管理。';
    $('#nameField').classList.toggle('hidden', !needsSetup);
    $('#admConfirmField').classList.toggle('hidden', !needsSetup);
    $('#authSubmit').textContent = needsSetup ? '创建管理员并进入' : '登录';
    $('#authError').textContent = '';
    $('#admPass').value = '';
    $('#admConfirm').value = '';
    $('#admPass').placeholder = needsSetup ? '至少 8 位' : '输入管理密码';
  }

  async function onAuthSubmit(e) {
    e.preventDefault();
    const errBox = $('#authError');
    errBox.textContent = '';
    const username = $('#admUser').value.trim();
    const password = $('#admPass').value;
    try {
      let data;
      if (state.authMode === 'setup') {
        if (!/^[a-zA-Z0-9_.-]{2,24}$/.test(username)) throw new Error('账号要 2–24 位，只能用字母、数字、下划线、点或短横线');
        if (password.length < 8) throw new Error('管理密码至少 8 位');
        if (password !== $('#admConfirm').value) throw new Error('两次输入的密码不一样');
        data = await api('/api/admin/bootstrap', {
          method: 'POST',
          body: { username, password, name: $('#admName').value.trim() || '星鉴管理员' },
        });
      } else {
        data = await api('/api/admin/login', { method: 'POST', body: { username, password } });
      }
      state.token = data.token;
      state.me = data.admin;
      localStorage.setItem(TOKEN_KEY, data.token);
      await enterApp();
      toast(state.authMode === 'setup' ? '星鉴管理员创建好啦，欢迎 ✨' : `欢迎回来，${data.admin.name || data.admin.username}`);
    } catch (err) {
      errBox.textContent = err.message;
    }
  }

  async function enterApp() {
    $('#adminAuth').classList.add('hidden');
    $('#adminApp').classList.remove('hidden');
    $('#adminUser').classList.remove('hidden');
    if (!state.me) {
      const meta = await fetch('/api/admin/meta').then((r) => r.json()).catch(() => ({}));
      if (meta.siteName) state.meta.siteName = meta.siteName;
    }
    const name = (state.me && (state.me.name || state.me.username)) || '管理员';
    $('#adminName').textContent = name;
    $('#adminAvatar').textContent = name.slice(0, 1).toUpperCase();
    state.tab = 'overview';
    await switchTab('overview');
  }

  /* ================= 标签页 ================= */
  async function switchTab(tab) {
    state.tab = tab;
    document.querySelectorAll('.tab-btn').forEach((b) => b.classList.toggle('on', b.dataset.tab === tab));
    $('#tabContent').innerHTML = '<div class="empty">加载中…</div>';
    try {
      await loadTab();
    } catch (err) {
      if (!$('#adminApp').classList.contains('hidden')) {
        $('#tabContent').innerHTML = `<div class="empty">加载失败：${esc(err.message)}</div>`;
      }
    }
  }

  async function loadTab() {
    if (state.tab === 'overview') {
      const o = await api('/api/admin/overview');
      state.overview = o;
      $('#cntAccounts').textContent = o.accounts.total || '';
      $('#cntClients').textContent = o.clients.total || '';
      renderOverview(o);
    } else if (state.tab === 'accounts') {
      const r = await api('/api/admin/accounts');
      state.accounts = r.data || [];
      renderAccounts();
    } else if (state.tab === 'clients') {
      const r = await api('/api/admin/clients');
      state.clients = r.data || [];
      $('#cntClients').textContent = state.clients.length || '';
      renderClients();
    } else if (state.tab === 'logs') {
      const q = state.logFilter ? `&type=${encodeURIComponent(state.logFilter)}` : '';
      const r = await api('/api/admin/logs?limit=200' + q);
      state.logs = r.data || [];
      renderLogs();
    } else if (state.tab === 'settings') {
      const s = await api('/api/admin/settings');
      state.settings = s;
      renderSettings(s);
    }
  }

  /* ================= 总览 ================= */
  function actionTag(l) {
    const map = {
      'auth.begin': ['登录封装', l.ok ? 'cyan' : 'red'],
      'auth.poll': ['取回断言', 'gray'],
      'auth.cancel': ['网关取消', 'gray'],
      'verify.totp': ['动态口令', l.ok ? 'green' : 'red'],
      'verify.device': ['本机通行证', l.ok ? 'green' : 'red'],
      'verify.approved': ['三因子通过', 'green'],
      'verify.deny': ['用户拒绝', 'amber'],
      'sgap.reject': ['信封被拒', 'red'],
      'account.create': ['新建账号', 'cyan'],
      'account.update': ['修改账号', 'gray'],
      'account.delete': ['删除账号', 'red'],
      'account.reset-totp': ['重置口令密钥', 'amber'],
      'account.reset-password': ['重置密码', 'amber'],
      'account.unbind-devices': ['解绑设备', 'amber'],
      'client.create': ['新建接入', 'cyan'],
      'client.update': ['修改接入', 'gray'],
      'client.delete': ['删除接入', 'red'],
      'client.rotate': ['轮换密钥', 'amber'],
      'admin.bootstrap': ['初始化', 'cyan'],
      'admin.login': ['管理登录', l.ok ? 'gray' : 'red'],
      'settings.update': ['更新设置', 'gray'],
    };
    const hit = map[l.action] || [l.action, 'gray'];
    return `<span class="tag ${hit[1]}">${esc(hit[0])}</span>`;
  }

  function logRow(l) {
    return `<div class="list-row">
      <div class="ic" style="color:${l.ok ? 'var(--green)' : 'var(--red)'}">${l.ok ? '✓' : '✕'}</div>
      <div class="main">
        <div class="title">${actionTag(l)} <span class="mono small" style="color:var(--text-2)">${esc(l.username || l.clientId || '—')}</span>${l.rid ? `<span class="muted small mono">${esc(shortRid(l.rid))}</span>` : ''}</div>
        <div class="sub">${esc(l.detail || '')}${l.ip ? ` · IP ${esc(l.ip)}` : ''}</div>
      </div>
      <div class="muted small" title="${esc(fmtFull(l.t))}" style="white-space:nowrap">${esc(fromNow(l.t))}</div>
    </div>`;
  }

  function renderOverview(o) {
    const cards = [
      { k: '验证账号', v: o.accounts.total, s: `${o.accounts.enabled} 个启用`, cls: 'cyan' },
      { k: '已绑定本机通行证', v: o.devices, s: '台设备', cls: 'violet' },
      { k: '今日验证通过', v: o.today.approved, s: `失败 ${o.today.failed} 次`, cls: 'green' },
      { k: '等待中的请求', v: o.pending, s: `${o.clients.enabled} / ${o.clients.total} 个网关接入启用`, cls: 'amber' },
    ];
    const guides = [];
    if (!o.clients.total) {
      guides.push(`<div class="notice amber" style="margin-bottom:12px;display:flex;gap:10px;align-items:center;justify-content:space-between;flex-wrap:wrap">
        <span>还没有网关接入方。星糖网关需要「网关 ID + 网关密钥」才能把登录流量封装过来。</span>
        <button class="btn sm primary" type="button" data-goto="clients">去新建网关接入</button></div>`);
    }
    if (!o.accounts.total) {
      guides.push(`<div class="notice" style="margin-bottom:12px;display:flex;gap:10px;align-items:center;justify-content:space-between;flex-wrap:wrap">
        <span>还没有验证账号。要登录星糖网关的账号都在这里登记并完成三因子绑定；网关只认这里下发的身份与角色。</span>
        <button class="btn sm primary" type="button" data-goto="accounts">去新建验证账号</button></div>`);
    }
    $('#tabContent').innerHTML = `
      <div class="stat-grid">
        ${cards.map((c) => `<div class="stat-card ${c.cls}"><div class="k">${esc(c.k)}</div><div class="v">${esc(c.v)}</div><div class="s">${esc(c.s)}</div></div>`).join('')}
      </div>
      ${guides.join('')}
      <div class="panel">
        <div class="panel-head">
          <div><h2>最近动态</h2><div class="sub">协议信封、验证步骤与管理操作都会记在这里</div></div>
          <button class="btn sm ghost" type="button" data-goto="logs">查看全部记录</button>
        </div>
        ${o.recent && o.recent.length ? o.recent.map(logRow).join('') : '<div class="empty">还没有记录。等星糖网关发起第一次登录验证吧。</div>'}
      </div>
      <div class="panel">
        <div class="panel-head"><div><h2>它怎么和星糖网关配合</h2><div class="sub">SGAP-1 · 三因子断言流程</div></div></div>
        <ol class="steps-guide">
          <li>星糖网关在登录页收到账号密码后，加密并签名为 <b class="mono">auth.begin</b> 信封发到这里，密码因子在这里校验。</li>
          <li>校验通过后生成一次性验证请求，用户在 <b class="mono">/verify?rid=…</b> 完成 ② 动态口令 ③ 本机通行证。</li>
          <li>三因子齐备后，星鉴签发 120 秒有效的断言；网关用 <b class="mono">auth.poll</b> 取回并校验 gw / rid / nonce / amr / aal / jti。</li>
          <li>网关验签通过才建立自己的会话——所以网关本身不需要保存任何验证因子。</li>
        </ol>
      </div>`;
  }

  /* ================= 验证账号 ================= */
  function renderAccounts() {
    const list = state.accounts;
    $('#tabContent').innerHTML = `
      <div class="panel">
        <div class="panel-head">
          <div>
            <h2>验证账号 <span class="tag cyan">${list.length} 个</span></h2>
            <div class="sub">账号名即登录星糖网关的账号；三重因子：密码 + 动态口令 + 本机通行证；网关角色随断言下发（网关自己不存用户）。用户也可在平台登录页自助注册（星耀账号 / 只为本平台创建），自助账号默认游客角色。</div>
          </div>
          <button class="btn primary" type="button" data-act="new-account">＋ 新建验证账号</button>
        </div>
        ${list.length ? list.map(accountCard).join('') : `<div class="empty">还没有验证账号。<br />先点右上角「新建验证账号」，把网关里要登录的账号（比如 admin）登记进来。</div>`}
      </div>`;
  }

  function accountCard(a) {
    const initial = String(a.username || '?').slice(0, 1).toUpperCase();
    const devices = (a.devices || []).length
      ? `<div class="acc-devices">${a.devices
          .map(
            (d) =>
              `<div class="acc-device"><span>💻</span><span>${esc(d.label)}</span><span class="muted">绑定于 ${esc(fmtTime(d.createdAt))}${d.lastUsedAt ? ' · 最近使用 ' + esc(fromNow(d.lastUsedAt)) : ''}</span></div>`
          )
          .join('')}</div>`
      : '';
    return `<div class="acc-card">
      <div class="acc-top">
        <div class="acc-avatar">${esc(initial)}</div>
        <div class="acc-info">
          <div class="acc-name">${esc(a.name || a.username)} <span class="muted small mono">@${esc(a.username)}</span>
            ${a.enabled ? '<span class="tag green">启用</span>' : '<span class="tag gray">停用</span>'}
            <span class="tag violet">网关角色：${esc(roleLabel(a.gwRole))}</span>
            <span class="tag ${a.scope === 'platform' ? 'amber' : 'cyan'}" title="登录页注册时选择或后台指定">${a.scope === 'platform' ? '本平台专属' : '星耀账号'}${a.scope === 'platform' && a.platformName ? ' · ' + esc(a.platformName) : ''}</span>
            ${a.locked ? '<span class="tag red">密码锁定中</span>' : ''}
            ${a.totpLocked ? '<span class="tag amber">口令锁定中</span>' : ''}
            ${a.hasDevice ? '<span class="tag violet">已绑定本机通行证</span>' : '<span class="tag gray">未绑定通行证</span>'}
          </div>
          <div class="acc-meta">创建于 ${esc(fmtFull(a.createdAt))}${a.createdVia === 'self' ? ' · 登录页自助注册' : ''} · 最近验证：${a.lastVerifiedAt ? esc(fromNow(a.lastVerifiedAt)) : '还没有'}</div>
        </div>
      </div>
      ${devices}
      <div class="acc-acts">
        <button class="btn sm" type="button" data-act="acc-secret" data-id="${esc(a.id)}">查看口令密钥</button>
        <button class="btn sm" type="button" data-act="acc-role" data-id="${esc(a.id)}">改网关角色</button>
        <button class="btn sm" type="button" data-act="acc-reset-totp" data-id="${esc(a.id)}">重置动态口令</button>
        <button class="btn sm" type="button" data-act="acc-reset-pass" data-id="${esc(a.id)}">重置密码</button>
        <button class="btn sm" type="button" data-act="acc-unbind" data-id="${esc(a.id)}" ${a.hasDevice ? '' : 'disabled'}>解绑本机通行证</button>
        <button class="btn sm" type="button" data-act="acc-toggle" data-id="${esc(a.id)}">${a.enabled ? '停用' : '启用'}</button>
        <button class="btn sm danger" type="button" data-act="acc-del" data-id="${esc(a.id)}">删除</button>
      </div>
    </div>`;
  }

  function findAccount(id) {
    return state.accounts.find((a) => a.id === id) || null;
  }

  function newAccountModal() {
    const m = openModal({
      title: '新建验证账号',
      body: `
        <div class="notice" style="margin-bottom:14px">这里的账号就是登录星糖网关时用的账号。星糖网关<b>不保存用户</b>，登录后的昵称、角色完全取自此处的断言。创建后会自动生成一串动态口令密钥。</div>
        <label class="field"><span>账号名（对应网关登录账号）</span><input id="naUser" maxlength="24" placeholder="例如 admin" autocomplete="off" /></label>
        <label class="field"><span>显示名</span><input id="naName" maxlength="24" placeholder="不填就用账号名" /></label>
        <label class="field">
          <span>登录星糖网关后的角色（随断言下发给网关，网关自己不存用户）</span>
          <select id="naRole">${roleOptions('owner')}</select>
          <div class="muted small" style="margin-top:5px">角色改动后，该账号下次外置登录起生效；网关不会保存账号与密码。</div>
        </label>
        <label class="field"><span>验证密码（至少 6 位）</span><input id="naPass" type="password" autocomplete="new-password" /></label>
        <div class="form-error" id="naErr"></div>`,
      footer: `<button class="btn ghost" data-close type="button">取消</button><button class="btn primary" id="naOk" type="button">创建并生成口令密钥</button>`,
    });
    m.el.querySelector('#naOk').addEventListener('click', async () => {
      const err = m.el.querySelector('#naErr');
      err.textContent = '';
      try {
        const r = await api('/api/admin/accounts', {
          method: 'POST',
          body: {
            username: m.el.querySelector('#naUser').value.trim(),
            name: m.el.querySelector('#naName').value.trim(),
            gwRole: m.el.querySelector('#naRole').value,
            password: m.el.querySelector('#naPass').value,
          },
        });
        m.close();
        toast('验证账号已创建');
        await loadTab();
        secretModal(r.account, '账号已创建 · 动态口令密钥');
      } catch (e) {
        err.textContent = e.message;
      }
    });
  }

  function secretModal(acc, title) {
    const secret = acc.totpSecret;
    const uri = acc.otpauth;
    openModal({
      title: title || `动态口令密钥 · ${acc.username}`,
      wide: true,
      body: `
        <div class="notice amber" style="margin-bottom:12px">把这串密钥交给账号本人导入手机验证器，或直接在星鉴「软件令牌」里使用。管理员随时可以「重置动态口令」，旧密钥会立即失效。</div>
        <div class="muted small">账号 <b class="mono" style="color:var(--text)">${esc(acc.username)}</b> 的动态口令密钥（TOTP · SHA1 · 6 位 · 30 秒）</div>
        <div class="secret-big">${esc(secret)}</div>
        <div class="codebox"><span class="grow">${esc(uri)}</span></div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:12px">
          <button class="btn sm" type="button" data-copy-text="${esc(secret)}">复制密钥</button>
          <button class="btn sm" type="button" data-copy-text="${esc(uri)}">复制 otpauth 链接</button>
          <a class="btn sm" href="/token?secret=${encodeURIComponent(secret)}" target="_blank" rel="noopener">在软件令牌中打开 ↗</a>
        </div>`,
      footer: `<button class="btn primary" data-close type="button">我记下了</button>`,
    });
  }

  function roleModal(acc) {
    const m = openModal({
      title: `改网关角色 · ${acc.username}`,
      body: `
        <div class="notice" style="margin-bottom:14px">角色会写进三因子断言，星糖网关只认断言里的角色，自己不再保存账号。<b>下次外置登录起生效</b>。</div>
        <label class="field"><span>登录星糖网关后的角色</span><select id="rmRole">${roleOptions(acc.gwRole || 'owner')}</select></label>
        <div class="form-error" id="rmErr"></div>`,
      footer: `<button class="btn ghost" data-close type="button">取消</button><button class="btn primary" id="rmOk" type="button">保存角色</button>`,
    });
    m.el.querySelector('#rmOk').addEventListener('click', async () => {
      const err = m.el.querySelector('#rmErr');
      err.textContent = '';
      try {
        await api(`/api/admin/accounts/${encodeURIComponent(acc.id)}`, { method: 'PATCH', body: { gwRole: m.el.querySelector('#rmRole').value } });
        m.close();
        toast('网关角色已更新，下次登录生效');
        await loadTab();
      } catch (e) {
        err.textContent = e.message;
      }
    });
  }

  function resetPasswordModal(acc) {
    const m = openModal({
      title: `重置验证密码 · ${acc.username}`,
      body: `
        <div class="notice" style="margin-bottom:14px">重置后旧密码立即失效，动态口令与本机通行证不受影响。</div>
        <label class="field"><span>新密码（至少 6 位）</span><input id="rpPass" type="password" autocomplete="new-password" /></label>
        <label class="field"><span>再输一次</span><input id="rpPass2" type="password" autocomplete="new-password" /></label>
        <div class="form-error" id="rpErr"></div>`,
      footer: `<button class="btn ghost" data-close type="button">取消</button><button class="btn primary" id="rpOk" type="button">重置密码</button>`,
    });
    m.el.querySelector('#rpOk').addEventListener('click', async () => {
      const err = m.el.querySelector('#rpErr');
      err.textContent = '';
      const p1 = m.el.querySelector('#rpPass').value;
      const p2 = m.el.querySelector('#rpPass2').value;
      if (p1.length < 6) return (err.textContent = '新密码至少 6 位');
      if (p1 !== p2) return (err.textContent = '两次输入的密码不一样');
      try {
        await api(`/api/admin/accounts/${encodeURIComponent(acc.id)}/reset-password`, { method: 'POST', body: { password: p1 } });
        m.close();
        toast('验证密码已重置');
        await loadTab();
      } catch (e) {
        err.textContent = e.message;
      }
    });
  }

  /* ================= 网关接入 ================= */
  function renderClients() {
    const list = state.clients;
    $('#tabContent').innerHTML = `
      <div class="panel">
        <div class="panel-head">
          <div>
            <h2>网关接入方 <span class="tag cyan">${list.length} 个</span></h2>
            <div class="sub">每个接入方 = 一对「网关 ID / 网关密钥」，用来和星糖网关做 SGAP-1 信封加解密与签名</div>
          </div>
          <button class="btn primary" type="button" data-act="new-client">＋ 新建网关接入</button>
        </div>
        ${list.length ? list.map(clientCard).join('') : `<div class="empty">还没有网关接入。<br />点「新建网关接入」拿到网关 ID 和密钥，再填进星糖网关的设置页。</div>`}
      </div>`;
  }

  function clientCard(c) {
    return `<div class="acc-card">
      <div class="acc-top">
        <div class="acc-avatar" style="color:#c4b5fd;background:rgba(139,92,246,.14);border-color:rgba(139,92,246,.35)">G</div>
        <div class="acc-info">
          <div class="acc-name">${esc(c.name)} ${c.enabled ? '<span class="tag green">启用</span>' : '<span class="tag gray">停用</span>'}</div>
          <div class="acc-meta">创建于 ${esc(fmtFull(c.createdAt))} · 最近访问：${c.lastSeenAt ? esc(fromNow(c.lastSeenAt)) : '从未'}</div>
          <div style="margin-top:10px;display:flex;flex-direction:column;gap:6px">
            <div class="codebox"><span class="muted">网关 ID</span><span class="grow">${esc(c.id)}</span><button class="btn sm ghost" type="button" data-act="cli-copy-id" data-id="${esc(c.id)}">复制</button></div>
            <div class="codebox"><span class="muted">网关密钥</span><span class="grow">${esc(maskSecret(c.secret))}</span><button class="btn sm ghost" type="button" data-act="cli-copy-secret" data-id="${esc(c.id)}">复制</button></div>
          </div>
        </div>
      </div>
      <div class="acc-acts">
        <button class="btn sm" type="button" data-act="cli-guide" data-id="${esc(c.id)}">接入指引</button>
        <button class="btn sm" type="button" data-act="cli-rotate" data-id="${esc(c.id)}">轮换密钥</button>
        <button class="btn sm" type="button" data-act="cli-toggle" data-id="${esc(c.id)}">${c.enabled ? '停用' : '启用'}</button>
        <button class="btn sm danger" type="button" data-act="cli-del" data-id="${esc(c.id)}">删除</button>
      </div>
    </div>`;
  }

  function findClient(id) {
    return state.clients.find((c) => c.id === id) || null;
  }

  function newClientModal() {
    const m = openModal({
      title: '新建网关接入',
      body: `
        <div class="notice" style="margin-bottom:14px">给一个星糖网关实例发一对专属密钥。创建后请把「网关 ID + 网关密钥 + 星鉴地址」填进网关设置页。</div>
        <label class="field"><span>接入名称</span><input id="ncName" maxlength="32" placeholder="例如：星糖网关 · 本机" autocomplete="off" /></label>
        <div class="form-error" id="ncErr"></div>`,
      footer: `<button class="btn ghost" data-close type="button">取消</button><button class="btn primary" id="ncOk" type="button">生成接入密钥</button>`,
    });
    m.el.querySelector('#ncOk').addEventListener('click', async () => {
      const err = m.el.querySelector('#ncErr');
      err.textContent = '';
      try {
        const r = await api('/api/admin/clients', { method: 'POST', body: { name: m.el.querySelector('#ncName').value.trim() } });
        m.close();
        toast('网关接入已创建');
        await loadTab();
        clientGuideModal(r.client, '网关接入已创建');
      } catch (e) {
        err.textContent = e.message;
      }
    });
  }

  function clientGuideModal(c, title) {
    const origin = location.origin;
    openModal({
      title: title || `接入指引 · ${c.name}`,
      wide: true,
      body: `
        <div class="notice green" style="margin-bottom:14px">接入方已就绪。现在打开 <b>星糖网关控制台 → ⚙️ 设置 → 🔐 登录验证</b>，按下面几步填写即可。</div>
        <div style="display:flex;flex-direction:column;gap:6px">
          <div class="codebox"><span class="muted">星鉴网关地址</span><span class="grow">${esc(origin)}</span><button class="btn sm ghost" type="button" data-copy-text="${esc(origin)}">复制</button></div>
          <div class="codebox"><span class="muted">网关 ID</span><span class="grow">${esc(c.id)}</span><button class="btn sm ghost" type="button" data-copy-text="${esc(c.id)}">复制</button></div>
          <div class="codebox"><span class="muted">网关密钥</span><span class="grow">${esc(c.secret)}</span><button class="btn sm ghost" type="button" data-copy-text="${esc(c.secret)}">复制</button></div>
        </div>
        <ol class="steps-guide" style="margin-top:14px">
          <li>验证方式选择「外置星鉴网关（三因子）」；</li>
          <li>把上面的地址、网关 ID、网关密钥粘贴到对应输入框，保存；</li>
          <li>点「测试连接」，显示「SGAP-1 协议连通」即表示密钥与网络都正确；</li>
          <li>在「验证账号」里为每个要登录网关的账号建好同名账号，把动态口令密钥交给本人，首次登录时在验证页绑定本机通行证。</li>
        </ol>`,
      footer: `<button class="btn" type="button" data-copy-text="${esc(c.id)}">复制网关 ID</button><button class="btn" type="button" data-copy-text="${esc(c.secret)}">复制网关密钥</button><button class="btn primary" data-close type="button">完成</button>`,
    });
  }

  /* ================= 验证记录 ================= */
  function renderLogs() {
    const types = [
      ['', '全部'],
      ['verify', '验证'],
      ['protocol', '协议'],
      ['admin', '管理'],
    ];
    const rows = state.logs
      .map(
        (l) => `<tr>
          <td class="time" title="${esc(fmtFull(l.t))}">${esc(fmtTime(l.t))}</td>
          <td>${actionTag(l)}</td>
          <td class="mono small">${esc(l.username || l.clientId || '—')}${l.rid ? `<br /><span class="muted">${esc(shortRid(l.rid))}</span>` : ''}</td>
          <td><span class="mono small">${esc(l.ip || '—')}</span></td>
          <td>${l.ok ? '<span class="tag green">成功</span>' : '<span class="tag red">失败</span>'}</td>
          <td>${esc(l.detail || '')}</td>
        </tr>`
      )
      .join('');
    $('#tabContent').innerHTML = `
      <div class="panel">
        <div class="panel-head">
          <div><h2>验证记录</h2><div class="sub">最近 200 条 · 包含协议信封、三因子步骤与管理操作</div></div>
          <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">
            <div class="filter-row">${types
              .map(([v, t]) => `<button class="filter-btn ${state.logFilter === v ? 'on' : ''}" type="button" data-logtype="${v}">${t}</button>`)
              .join('')}</div>
            <button class="btn sm ghost" type="button" data-act="logs-refresh">刷新</button>
          </div>
        </div>
        ${state.logs.length
          ? `<div class="tbl-wrap"><table class="tbl"><thead><tr><th>时间</th><th>事件</th><th>账号 / 接入方</th><th>IP</th><th>结果</th><th>详情</th></tr></thead><tbody>${rows}</tbody></table></div>`
          : '<div class="empty">这个分类下还没有记录。</div>'}
      </div>`;
  }

  /* ================= 设置 ================= */
  function renderSettings(s) {
    const origin = location.origin;
    $('#tabContent').innerHTML = `
      <div class="panel">
        <div class="panel-head"><div><h2>站点设置</h2><div class="sub">只影响星鉴网关自己的行为</div></div></div>
        <form id="settingsForm">
          <label class="field"><span>站点名称</span><input id="setSiteName" maxlength="32" value="${esc(s.siteName || '')}" /></label>
          <label class="field">
            <span>单次验证请求有效期（秒，60–600）</span>
            <input id="setTtl" type="number" min="60" max="600" value="${esc(s.verifyTtlSec || 180)}" />
            <div class="hint">用户在验证页停留超过这个时间，请求会过期，需要回到网关重新发起登录。</div>
          </label>
          <button class="btn primary" type="submit">保存设置</button>
        </form>
      </div>
      <div class="panel">
        <div class="panel-head"><div><h2>运行信息</h2><div class="sub">SGAP-1 协议端点与页面地址</div></div></div>
        <div class="tbl-wrap">
          <table class="tbl">
            <tbody>
              <tr><td style="width:150px" class="muted">协议端点</td><td class="mono small">POST ${esc(origin)}/sgap/v1/{type}</td></tr>
              <tr><td class="muted">验证页</td><td class="mono small">${esc(origin)}/verify?rid=…</td></tr>
              <tr><td class="muted">软件令牌</td><td class="mono small">${esc(origin)}/token</td></tr>
              <tr><td class="muted">健康检查</td><td class="mono small">${esc(origin)}/health</td></tr>
              <tr><td class="muted">默认监听</td><td>127.0.0.1:4399（仅本机回环；分机部署用 <span class="mono small">--host 0.0.0.0</span> 并置于 HTTPS 之后）</td></tr>
              <tr><td class="muted">数据文件</td><td class="mono small">stargate-auth/data/authdb.json</td></tr>
              <tr><td class="muted">协议版本</td><td>SGAP-1 · 三因子 AMR [pwd, totp, device] · AAL 3</td></tr>
            </tbody>
          </table>
        </div>
      </div>`;
  }

  /* ================= 事件 ================= */
  async function onTabClick(e) {
    const goto = e.target.closest('[data-goto]');
    if (goto) {
      await switchTab(goto.dataset.goto);
      return;
    }
    const filterBtn = e.target.closest('[data-logtype]');
    if (filterBtn) {
      state.logFilter = filterBtn.dataset.logtype;
      await loadTab();
      return;
    }
    const btn = e.target.closest('[data-act]');
    if (!btn) return;
    const act = btn.dataset.act;
    const id = btn.dataset.id || '';

    if (act === 'new-account') return newAccountModal();
    if (act === 'new-client') return newClientModal();
    if (act === 'logs-refresh') return loadTab();

    if (act.startsWith('acc-')) {
      const acc = findAccount(id);
      if (!acc) return;
      if (act === 'acc-secret') return secretModal(acc);
      if (act === 'acc-role') return roleModal(acc);
      if (act === 'acc-reset-pass') return resetPasswordModal(acc);
      if (act === 'acc-reset-totp') {
        const yes = await confirmDialog(
          `重置后 <b>${esc(acc.username)}</b> 的旧动态口令密钥立即失效，本人需要用新密钥重新导入验证器（或软件令牌）。确定重置吗？`,
          '重置动态口令？',
          '重置并生成新密钥'
        );
        if (!yes) return;
        try {
          const r = await api(`/api/admin/accounts/${encodeURIComponent(acc.id)}/reset-totp`, { method: 'POST' });
          toast('动态口令密钥已重置');
          await loadTab();
          secretModal(r.account, '新的动态口令密钥');
        } catch (err) {
          toast(err.message, true);
        }
        return;
      }
      if (act === 'acc-unbind') {
        const yes = await confirmDialog(
          `解绑后 <b>${esc(acc.username)}</b> 在本机上的旧通行证私钥不再被接受，下次登录需要在那台电脑上重新绑定。确定解绑吗？`,
          '解绑本机通行证？',
          '解绑'
        );
        if (!yes) return;
        try {
          await api(`/api/admin/accounts/${encodeURIComponent(acc.id)}/unbind-devices`, { method: 'POST' });
          toast('已解绑本机通行证');
          await loadTab();
        } catch (err) {
          toast(err.message, true);
        }
        return;
      }
      if (act === 'acc-toggle') {
        try {
          await api(`/api/admin/accounts/${encodeURIComponent(acc.id)}`, { method: 'PATCH', body: { enabled: !acc.enabled } });
          toast(acc.enabled ? '账号已停用' : '账号已启用');
          await loadTab();
        } catch (err) {
          toast(err.message, true);
        }
        return;
      }
      if (act === 'acc-del') {
        const yes = await confirmDialog(
          `确定删除验证账号 <b>${esc(acc.username)}</b> 吗？删除后该账号无法再通过星鉴验证，待处理的验证请求会被终止。`,
          '删除验证账号？',
          '删除'
        );
        if (!yes) return;
        try {
          await api(`/api/admin/accounts/${encodeURIComponent(acc.id)}`, { method: 'DELETE' });
          toast('验证账号已删除');
          await loadTab();
        } catch (err) {
          toast(err.message, true);
        }
        return;
      }
    }

    if (act.startsWith('cli-')) {
      const c = findClient(id);
      if (!c) return;
      if (act === 'cli-copy-id') return copyText(c.id, '网关 ID 已复制');
      if (act === 'cli-copy-secret') return copyText(c.secret, '网关密钥已复制');
      if (act === 'cli-guide') return clientGuideModal(c, `接入指引 · ${c.name}`);
      if (act === 'cli-rotate') {
        const yes = await confirmDialog(
          `轮换后 <b>${esc(c.name)}</b> 的旧密钥立即失效，所有用旧密钥封装的请求都会被拒绝。需要马上把新密钥填进星糖网关并保存。确定轮换吗？`,
          '轮换网关密钥？',
          '轮换并查看新密钥'
        );
        if (!yes) return;
        try {
          const r = await api(`/api/admin/clients/${encodeURIComponent(c.id)}/rotate`, { method: 'POST' });
          toast('网关密钥已轮换');
          await loadTab();
          clientGuideModal(r.client, '新的网关密钥');
        } catch (err) {
          toast(err.message, true);
        }
        return;
      }
      if (act === 'cli-toggle') {
        try {
          await api(`/api/admin/clients/${encodeURIComponent(c.id)}`, { method: 'PATCH', body: { enabled: !c.enabled } });
          toast(c.enabled ? '接入已停用' : '接入已启用');
          await loadTab();
        } catch (err) {
          toast(err.message, true);
        }
        return;
      }
      if (act === 'cli-del') {
        const yes = await confirmDialog(`确定删除网关接入 <b>${esc(c.name)}</b>（${esc(c.id)}）吗？使用它的网关将无法再发起验证。`, '删除网关接入？', '删除');
        if (!yes) return;
        try {
          await api(`/api/admin/clients/${encodeURIComponent(c.id)}`, { method: 'DELETE' });
          toast('网关接入已删除');
          await loadTab();
        } catch (err) {
          toast(err.message, true);
        }
        return;
      }
    }
  }

  async function onTabSubmit(e) {
    if (e.target.id !== 'settingsForm') return;
    e.preventDefault();
    try {
      await api('/api/admin/settings', {
        method: 'PATCH',
        body: { siteName: $('#setSiteName').value.trim(), verifyTtlSec: Number($('#setTtl').value) || 180 },
      });
      toast('星鉴设置已保存');
      await loadTab();
    } catch (err) {
      toast(err.message, true);
    }
  }

  function bind() {
    $('#authForm').addEventListener('submit', onAuthSubmit);
    $('#tabContent').addEventListener('click', onTabClick);
    $('#tabContent').addEventListener('submit', onTabSubmit);
    $('#tabs').addEventListener('click', (e) => {
      const b = e.target.closest('.tab-btn');
      if (b) switchTab(b.dataset.tab);
    });
    $('#logoutBtn').addEventListener('click', async () => {
      try {
        await api('/api/admin/logout', { method: 'POST' });
      } catch {
        /* 忽略退出接口失败 */
      }
      clearSession();
      showAuth(false);
    });
    document.addEventListener('click', (e) => {
      const c = e.target.closest('[data-copy-text]');
      if (c) copyText(c.dataset.copyText);
    });
  }

  /* ================= 启动 ================= */
  async function boot() {
    try {
      state.meta = await fetch('/api/admin/meta').then((r) => r.json());
    } catch {
      state.meta = { siteName: '星鉴网关', needsSetup: false };
    }
    document.title = '管理后台 · ' + (state.meta.siteName || '星鉴网关');
    if (state.token) {
      try {
        await enterApp();
        return;
      } catch {
        /* token 失效，走登录 */
      }
    }
    showAuth(!!state.meta.needsSetup);
  }

  bind();
  boot();
})();
