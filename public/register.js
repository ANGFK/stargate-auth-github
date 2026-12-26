'use strict';

/**
 * 星鉴网关 · 登录页自助注册
 *  地址形如 /register?scope=star|platform&back=/
 *  经星糖网关反代时为 /ext-auth/register?...，接口与资源全部用相对路径。
 *
 *  scope=star      星耀账号（多平台账号通用）
 *  scope=platform  只为本平台创建（归属平台由网关代理由服务端注入，页面无法伪造）
 */

(function () {
  const $ = (s) => document.querySelector(s);
  const qs = new URLSearchParams(location.search);
  const scope = (qs.get('scope') || 'star').toLowerCase() === 'platform' ? 'platform' : 'star';
  const backParam = qs.get('back') || '';
  const PREFILL_KEY = 'gw_reg_prefill';

  let meta = null;
  let created = null;

  function backUrl() {
    const v = String(backParam || '').trim();
    if (/^https?:\/\/[^\s]+$/i.test(v)) return v;
    if (/^\/(?!\/)[^\s]*$/.test(v)) return v;
    return '/';
  }

  function showOnly(id) {
    for (const s of ['#stateLoading', '#stateBody', '#stateDone', '#stateDead']) {
      $(s).classList.toggle('hidden', s !== id);
    }
  }

  function showDead(title, desc) {
    $('#deadTitle').textContent = title;
    $('#deadDesc').textContent = desc;
    $('#deadBack').href = backUrl();
    showOnly('#stateDead');
  }

  function setError(msg) {
    $('#regError').textContent = msg || '';
  }

  async function fetchMeta() {
    let data;
    try {
      const res = await fetch('api/register/meta');
      data = await res.json();
    } catch {
      showDead('连不上星鉴服务', '确认星鉴网关正在运行，然后刷新本页。');
      return false;
    }
    if (!data || data.ok !== true) {
      showDead('注册信息不可用', (data && data.message) || '请回到平台登录页重试。');
      return false;
    }
    meta = data;
    return true;
  }

  function renderForm() {
    const isStar = scope === 'star';
    const star = meta.star || {};
    const plat = meta.platform || {};

    $('#regIcon').textContent = isStar ? '🌟' : '🏠';
    $('#scopeKind').textContent = isStar ? '星耀账号' : '只为本平台创建';
    $('#scopeTitle').textContent = isStar ? '星耀账号' : '只为本平台创建';
    $('#scopeDesc').textContent = isStar ? star.desc || '多平台账号通用' : plat.desc || '仅可登录当前平台';

    const note = $('#scopeNote');
    if (isStar) {
      note.innerHTML = '<b>星耀账号</b>：一次注册，可登录所有接入星鉴网关的平台（多平台账号通用）。';
    } else if (plat.info) {
      note.innerHTML = `<b>只为本平台创建</b>：该账号只可登录「<b>${esc(plat.info.name || plat.info.id)}</b>」，不能登录其他平台。`;
    } else {
      showDead('平台信息无效', '「只为本平台创建」需要从平台登录页进入注册，请回到平台登录页重试。');
      return false;
    }

    $('#backLink').href = backUrl();
    showOnly('#stateBody');
    setTimeout(() => $('#regUser').focus(), 60);
    return true;
  }

  function esc(v) {
    return String(v == null ? '' : v).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  function renderDone() {
    const acc = created;
    $('#doneUser').textContent = acc.username;
    $('#doneScope').textContent = acc.scope === 'platform' ? acc.scopeLabel || '只为本平台创建' : '星耀账号 · 多平台通用';
    $('#doneSecret').textContent = acc.totpSecret;
    $('#doneNote').textContent =
      '返回平台登录页后，账号会自动填好；密码由平台封装转交星鉴校验。' +
      (acc.scope === 'platform' ? '该账号只可登录当前平台。' : '该星耀账号可登录所有接入星鉴网关的平台。');
    showOnly('#stateDone');
    return backUrl();
  }

  async function onSubmit(e) {
    e.preventDefault();
    setError('');
    const username = $('#regUser').value.trim();
    const name = $('#regName').value.trim();
    const pass = $('#regPass').value;
    const pass2 = $('#regPass2').value;

    if (!/^[a-zA-Z0-9_.-]{2,24}$/.test(username)) {
      setError('账号要 2–24 位，只能用字母、数字、下划线、点或短横线');
      return;
    }
    if (pass.length < 6) {
      setError('密码至少 6 位哦～');
      return;
    }
    if (pass !== pass2) {
      setError('两次输入的密码不一样');
      return;
    }

    const btn = $('#regSubmit');
    btn.disabled = true;
    btn.textContent = '正在创建账号…';
    try {
      const res = await fetch('api/register', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ scope, username, name, password: pass }),
      });
      let data = null;
      try {
        data = await res.json();
      } catch {
        data = null;
      }
      if (!res.ok || !data || data.ok !== true) {
        setError((data && (data.message || data.error)) || `注册失败（HTTP ${res.status}）`);
        return;
      }
      created = data.account;
      // 同源（经网关反代）时，把账号留给网关登录页预填
      try {
        localStorage.setItem(PREFILL_KEY, JSON.stringify({ username: created.username, at: Date.now(), scope: created.scope }));
      } catch { /* ignore */ }
      const back = renderDone();
      $('#goLoginBtn').onclick = () => {
        location.href = back;
      };
    } catch {
      setError('连不上星鉴服务，请确认星鉴网关正在运行后重试');
    } finally {
      btn.disabled = false;
      btn.textContent = '创建账号';
    }
  }

  async function copySecret() {
    const secret = (created && created.totpSecret) || '';
    if (!secret) return;
    try {
      await navigator.clipboard.writeText(secret);
      $('#copySecretBtn').textContent = '已复制 ✓';
    } catch {
      const range = document.createRange();
      range.selectNodeContents($('#doneSecret'));
      const sel = window.getSelection();
      sel.removeAllRanges();
      sel.addRange(range);
      $('#copySecretBtn').textContent = '请按 Ctrl+C 复制';
    }
    setTimeout(() => {
      const b = $('#copySecretBtn');
      if (b) b.textContent = '复制密钥';
    }, 2200);
  }

  async function init() {
    if (!(await fetchMeta())) return;
    if (meta.registerEnabled === false) {
      showDead('注册通道已关闭', '星鉴管理员暂时关闭了自助注册，请联系平台管理员或星鉴管理员。');
      return;
    }
    if (!renderForm()) return;
    $('#regForm').addEventListener('submit', onSubmit);
    $('#copySecretBtn').addEventListener('click', copySecret);
  }

  init();
})();
