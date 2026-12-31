// SPDX-License-Identifier: GPL-2.0-only
// Shell auth lock-screen, logout confirmation dialog, first-run password/setup/OTA probes & modals.

import { h, clearEl as clear, renderAlert, renderForgeField } from '../lib/ui-kit.js';
import { renderBrandLogoSvg } from '../lib/icons.js';
import {
  OTA_SNOOZE_KEY,
  OTA_IGNORE_KEY,
  OTA_SNOOZE_MS,
  fmtVer,
  extractBoardIdentity,
} from './route-topics.js';

export function createAuthPromptsController({
  rootEl,
  store,
  api,
  onLoginSuccess,
  onLogout,
  getLogoutModalHost,
  isShellMounted,
  isShellDestroyed,
  onBeforeLoginScreen,
  onRenderTopbar,
}) {
  let logoutConfirmOpen = false;
  let logoutBusy = false;
  let passwordStatusProbed = false;
  let passwordPromptShown = false;
  let setupStatusProbed = false;
  let setupProbePending = false;
  let showSetupPill = false;
  let setupAutoNavigated = false;
  let otaInfo = null;
  let otaProbed = false;
  let otaPromptShown = false;
  let otaProbeTimer = null;
  let loginProbeSeq = 0;
  let loginSubEl = null;

  const isPasswordEmpty = () => Boolean(store.getState().auth?.passwordEmpty);
  const setPasswordEmpty = (val) => {
    const next = Boolean(val);
    if (isPasswordEmpty() !== next) {
      store.setState((cur) => ({ auth: { ...cur.auth, passwordEmpty: next } }));
    }
  };

  const isInSetupRoute = () => {
    const r = store.getState().route;
    return r?.domain === 'system' && r?.subRoute === 'setup';
  };

  const otaEligible = (o = otaInfo) => Boolean(
    o && o.update_available && o.latest_version && !o.heyang_read_only_guard
    && o.board_supported !== false && o.compat_matched !== false
    && o.min_version_ok !== false && o.enough_ram !== false
    && !['downloading', 'verifying', 'flashing'].includes(o.phase)
  );

  function otaSuppressed(ver) {
    try {
      if (typeof localStorage === 'undefined') return false;
      if (localStorage.getItem(OTA_IGNORE_KEY) === ver) return true;
      return Number(localStorage.getItem(OTA_SNOOZE_KEY) || 0) > Date.now();
    } catch (_) { return false; }
  }

  function syncLoginBoard(st) {
    const b = extractBoardIdentity(st);
    if (loginSubEl) loginSubEl.textContent = b.model;
  }

  function syncLogoutScrollLock(open) {
    if (typeof document === 'undefined' || !document.documentElement) return;
    const root = document.documentElement;
    if (open) root.setAttribute('data-logout-open', '1');
    else root.removeAttribute('data-logout-open');
    const st = store.getState();
    const isDesk = typeof window !== 'undefined' && typeof window.innerWidth === 'number' && window.innerWidth > 1120;
    const overlayOpen = Boolean(
      open || st.modal?.open || st.drawer?.open || st.cmdkOpen || (st.mobileNavOpen && !isDesk)
    );
    root.classList?.toggle?.('is-overlay-open', overlayOpen);
  }

  function closeLogoutConfirmModal() {
    const logoutModalHost = getLogoutModalHost();
    const wasOpen = logoutConfirmOpen || Boolean(logoutModalHost?.firstChild);
    logoutConfirmOpen = false;
    logoutBusy = false;
    if (logoutModalHost) clear(logoutModalHost);
    if (wasOpen) syncLogoutScrollLock(false);
  }

  function openLogoutConfirmModal() {
    const logoutModalHost = getLogoutModalHost();
    if (isShellDestroyed() || !isShellMounted() || !logoutModalHost) return;
    if (store.getState().mobileNavOpen) store.setMobileNav(false);
    logoutConfirmOpen = true;
    logoutBusy = false;
    syncLogoutScrollLock(true);
    clear(logoutModalHost);

    const cancelBtn = h(
      'button',
      {
        type: 'button',
        class: 'btn btn-glass',
        onClick: () => closeLogoutConfirmModal(),
      },
      '取消'
    );
    const confirmBtn = h(
      'button',
      {
        type: 'button',
        class: 'btn btn-danger-solid',
        onClick: async () => {
          if (logoutBusy) return;
          logoutBusy = true;
          cancelBtn.disabled = true;
          confirmBtn.disabled = true;
          confirmBtn.textContent = '正在退出…';
          try {
            closeLogoutConfirmModal();
            if (typeof onLogout === 'function') await onLogout();
          } catch (_) {
            closeLogoutConfirmModal();
          }
        },
      },
      '退出登录'
    );

    logoutModalHost.appendChild(
      h(
        'div',
        {
          class: 'modal-backdrop is-open logout-confirm-backdrop',
          onClick: (ev) => {
            if (ev.target === ev.currentTarget && !logoutBusy) closeLogoutConfirmModal();
          },
        },
        h(
          'div',
          {
            class: 'liquid-card confirm-dialog',
            role: 'alertdialog',
            'aria-modal': 'true',
            'aria-labelledby': 'ferro-logout-dlg-title',
          },
          h('div', { class: 'confirm-title', id: 'ferro-logout-dlg-title' }, '确定要退出登录吗？'),
          h('div', { class: 'confirm-desc' }, '退出后当前管理窗口将锁定，再次访问需重新输入管理员密码。'),
          h('div', { class: 'confirm-actions' }, cancelBtn, confirmBtn)
        )
      )
    );
  }

  function openSetPasswordModal() {
    passwordPromptShown = true;
    const errBox = h('div', { style: { display: 'none' } });
    const okPw = (v) => v.length >= 4 && v.length <= 128 && !/[\x00\r\n]/.test(v);
    const password = (id, placeholder, isValid, onVal) => renderForgeField({
      id, icon: 'lock', type: 'password', autocomplete: 'new-password', placeholder, isValid, onVal,
    });
    const f1 = password('ferro-setup-new-pass', '请输入新密码（至少 4 位）', okPw, () => f2.sync());
    const f2 = password('ferro-setup-confirm-pass', '请再次输入新密码', (v) => okPw(v) && v === f1.input.value);
    const submitBtn = h('button', { type: 'button', class: 'btn btn-primary' }, '立即设置密码');
    const laterBtn = h('button', { type: 'button', class: 'btn', onClick: () => store.closeModal() }, '稍后设置');
    const showErr = (t, m) => { clear(errBox); errBox.appendChild(renderAlert('danger', t, m)); errBox.style.display = 'block'; };
    const setBusy = (b) => {
      submitBtn.disabled = laterBtn.disabled = b;
      clear(submitBtn);
      if (b) submitBtn.appendChild(h('span', { class: 'forge-spin', 'aria-hidden': 'true' }));
      submitBtn.appendChild(document.createTextNode(b ? '正在保存…' : '立即设置密码'));
    };

    async function doSubmit() {
      if (api?.isReplayMode?.() || store.getState().viewMode === 'replay') return showErr('只读回放模式', '回放模式下禁止修改密码。');
      clear(errBox);
      errBox.style.display = 'none';
      const p1 = f1.input.value;
      const p2 = f2.input.value;
      if (p1.length < 4 || p1.length > 128) return showErr('密码长度无效', '新密码需为 4–128 位字符。');
      if (/[\x00\r\n]/.test(p1)) return showErr('格式不支持', '新密码不能包含换行或空字符。');
      if (p1 !== p2) return showErr('两次输入不一致', '请确认两次输入的新密码完全一致。');
      setBusy(true);
      try {
        await api.setPassword(p1, '');
        f1.input.value = f2.input.value = '';
        passwordStatusProbed = true;
        setPasswordEmpty(false);
        store.closeModal();
        onRenderTopbar();
        store.toast('管理员密码已设置生效', 'ok');
      } catch (err) {
        setBusy(false);
        showErr('设置失败', String(err?.message || err || '请稍后重试'));
      }
    }

    submitBtn.addEventListener('click', doSubmit);
    store.openModal(
      '请设置管理员密码',
      h(
        'form',
        { class: 'stack', onSubmit: (ev) => { ev.preventDefault(); doSubmit(); } },
        renderAlert('info', '保护管理安全', '尚未设置管理员密码，建议立即设置 4 位以上密码。'),
        errBox,
        h('div', { class: 'field' }, h('label', { for: 'ferro-setup-new-pass' }, '新密码'), f1.shell),
        h('div', { class: 'field' }, h('label', { for: 'ferro-setup-confirm-pass' }, '确认新密码'), f2.shell)
      ),
      h('div', { class: 'row' }, laterBtn, submitBtn)
    );
    setTimeout(() => { try { f1.input.focus(); } catch (_) {} }, 30);
  }

  function maybePromptSetPassword() {
    if (!isPasswordEmpty() || passwordPromptShown || !isShellMounted()) return;
    if (setupProbePending || showSetupPill || isInSetupRoute()) return;
    passwordPromptShown = true;
    Promise.resolve().then(() => {
      if (!isPasswordEmpty() || !isShellMounted() || !store.getState().auth.authenticated) return;
      if (showSetupPill || isInSetupRoute()) { passwordPromptShown = false; return; }
      if (store.getState().modal?.open) { passwordPromptShown = false; return; }
      openSetPasswordModal();
    });
  }

  async function probeSetupStatus() {
    if (setupStatusProbed) return;
    setupStatusProbed = true;
    setupProbePending = true;
    if (typeof api?.get !== 'function') {
      setupProbePending = false;
      return;
    }
    try {
      const res = await api.get('/api/system/setup/audit');
      if (!isShellMounted() || !store.getState().auth.authenticated) return;
      if (res && typeof res.setup_completed === 'boolean') {
        if (res.setup_completed === false) {
          try { if (typeof localStorage !== 'undefined') localStorage.removeItem('ferro_setup_done'); } catch (_) {}
          showSetupPill = true;
          onRenderTopbar();
          const st = store.getState();
          if (!setupAutoNavigated && st.viewMode !== 'replay' && !isInSetupRoute()) {
            setupAutoNavigated = true;
            if (st.modal?.open) store.closeModal();
            store.navigate('system/setup');
          }
        } else {
          showSetupPill = false;
          setupAutoNavigated = true;
          onRenderTopbar();
        }
      }
    } catch (_) {
    } finally {
      setupProbePending = false;
      if (isShellMounted() && store.getState().auth.authenticated && isPasswordEmpty()) {
        maybePromptSetPassword();
      }
    }
  }

  async function probePasswordStatus() {
    if (passwordStatusProbed) {
      if (isPasswordEmpty()) { onRenderTopbar(); maybePromptSetPassword(); }
      return;
    }
    passwordStatusProbed = true;
    if (typeof api?.authStatus !== 'function') return;
    try {
      const res = await api.authStatus();
      if (!isShellMounted() || !store.getState().auth.authenticated) return;
      if (res && typeof res.password_empty === 'boolean') {
        setPasswordEmpty(res.password_empty);
        onRenderTopbar();
        if (isPasswordEmpty()) maybePromptSetPassword();
      }
    } catch (_) {}
  }

  function openOtaUpdateModal(o = otaInfo) {
    if (!otaEligible(o)) return;
    const ver = fmtVer(o.latest_version);
    const cur = o.current_version ? `v${fmtVer(o.current_version)}` : '当前';
    const sz = Number(o.download_size) > 0 ? ` · ${(Number(o.download_size) / 1048576).toFixed(1)} MB` : '';
    const set = (k, v) => { try { localStorage.setItem(k, String(v)); } catch (_) {} };
    store.openModal(
      `发现系统新版本 · v${ver}`,
      h('div', { class: 'stack', style: { gap: '12px' } },
        renderAlert('info', `${cur} → v${ver}${sz}`, '已通过签名与兼容校验，支持保留配置在线升级。'),
        h('div', { class: 'ota-notes' }, o.release_notes || '检测到官方签名新版本，建议前往固件升级页面一键更新。')
      ),
      h('div', { class: 'row', style: { gap: '8px' } },
        h('button', { type: 'button', class: 'btn btn-sm', onClick: () => { set(OTA_IGNORE_KEY, ver); store.closeModal(); } }, '忽略此版本'),
        h('button', { type: 'button', class: 'btn btn-sm', onClick: () => { set(OTA_SNOOZE_KEY, Date.now() + OTA_SNOOZE_MS); store.closeModal(); } }, '稍后提醒'),
        h('button', { type: 'button', class: 'btn btn-primary', onClick: () => { store.closeModal(); store.navigate('system/ota'); } }, '立即前往升级')
      )
    );
  }

  function maybePromptOtaUpdate() {
    if (!isShellMounted() || !store.getState().auth.authenticated || otaPromptShown || isPasswordEmpty()) return;
    if (!otaEligible(otaInfo)) return;
    const st = store.getState();
    if (st.modal?.open || (st.route?.domain === 'system' && st.route?.subRoute === 'ota')) return;
    const ver = fmtVer(otaInfo.latest_version);
    if (otaSuppressed(ver)) return;
    otaPromptShown = true;
    Promise.resolve().then(() => {
      if (!isShellMounted() || !store.getState().auth.authenticated || store.getState().modal?.open) { otaPromptShown = false; return; }
      openOtaUpdateModal(otaInfo);
    });
  }

  async function probeOtaStatus() {
    if (otaProbed) return;
    otaProbed = true;
    try {
      let res = await api.get('/api/system/ota');
      if (!isShellMounted() || !store.getState().auth.authenticated) return;
      const nowSec = Math.floor(Date.now() / 1000);
      const stale = !res?.checked_at || (nowSec > 1735689600 && Math.abs(nowSec - Number(res.checked_at)) >= 900);
      if (stale && !['downloading', 'verifying', 'flashing'].includes(res?.phase)) {
        const fresh = await api.get('/api/system/ota?check=1').catch(() => null);
        if (fresh) res = fresh;
      }
      if (!isShellMounted() || !store.getState().auth.authenticated) return;
      otaInfo = res || null;
      onRenderTopbar();
      maybePromptOtaUpdate();
    } catch (_) {}
  }

  function scheduleOtaProbe() {
    if (otaProbed || otaProbeTimer || isShellDestroyed()) return;
    if (typeof window === 'undefined') {
      probeOtaStatus();
      return;
    }
    otaProbeTimer = setTimeout(() => {
      otaProbeTimer = null;
      if (!isShellDestroyed() && isShellMounted() && store.getState().auth.authenticated) {
        probeOtaStatus();
      }
    }, 2500);
  }

  function renderLoginScreen() {
    logoutConfirmOpen = false;
    logoutBusy = false;
    syncLogoutScrollLock(false);
    onBeforeLoginScreen();
    rootEl.className = '';
    clear(rootEl);
    const st = store.getState();
    const board = extractBoardIdentity(st);
    const loginUser = String(st.auth?.username || 'root').trim() || 'root';
    const pwEmpty = isPasswordEmpty();

    const passInput = h('input', {
      id: 'ferro-login-pass',
      type: 'password',
      class: 'login-input',
      autocomplete: 'current-password',
      placeholder: pwEmpty ? '未设置密码，可直接点击登录' : '输入管理员密码',
      'aria-label': '管理员密码',
    });
    passInput.value = '';

    const emptyHintBox = h(
      'div',
      {
        class: 'login-empty-hint',
        style: { display: pwEmpty ? 'block' : 'none' },
      },
      '尚未设置管理员密码，可直接点击登录'
    );

    const errBox = h(
      'div',
      { class: 'login-err-wrap', style: { display: st.auth.error ? 'block' : 'none' } },
      st.auth.error ? renderAlert('danger', '无法登录', st.auth.error) : null
    );

    const submitBtn = h('button', { type: 'submit', class: 'btn btn-primary login-submit' }, '登录');

    function setSubmitting(busy) {
      submitBtn.disabled = busy;
      clear(submitBtn);
      if (busy) {
        submitBtn.appendChild(h('span', { class: 'forge-spin', 'aria-hidden': 'true' }));
        submitBtn.appendChild(document.createTextNode('正在登录…'));
      } else {
        submitBtn.appendChild(document.createTextNode('登录'));
      }
    }

    const platter = h(
      'form',
      {
        class: 'login-card liquid-card login-platter',
        onSubmit: async (ev) => {
          ev.preventDefault();
          setSubmitting(true);
          platter.className = 'login-card liquid-card login-platter';
          clear(errBox);
          errBox.style.display = 'none';
          try {
            const resp = await api.login(loginUser, passInput.value);
            passInput.value = '';
            const hasEmptyFlag = typeof resp?.password_empty === 'boolean';
            const isEmpty = hasEmptyFlag ? resp.password_empty : isPasswordEmpty();
            passwordStatusProbed = hasEmptyFlag;
            passwordPromptShown = false;
            store.setState({
              auth: {
                checked: true,
                authenticated: true,
                username: resp?.username || loginUser,
                csrfToken: resp?.csrf_token || api.getCsrf(),
                passwordEmpty: isEmpty,
                error: '',
              },
            });
            if (typeof onLoginSuccess === 'function') await onLoginSuccess();
          } catch (err) {
            const msg = err?.code === 'UNAUTHORIZED' ? '密码不正确，请重新输入。' : String(err?.message || err);
            errBox.appendChild(renderAlert('danger', '无法登录', msg));
            errBox.style.display = 'block';
            setSubmitting(false);
            platter.className = 'login-card liquid-card login-platter is-shake';
            setTimeout(() => { platter.className = 'login-card liquid-card login-platter'; }, 400);
          }
        },
      },
      h(
        'div',
        { class: 'bench-brand' },
        renderBrandLogoSvg({ size: 62, variant: 'hero' }),
        h(
          'div',
          { class: 'login-brand-head' },
          h('h1', { class: 'login-title' }, 'FerroOS'),
          (loginSubEl = h('p', { class: 'login-sub mono' }, board.model))
        )
      ),
      errBox,
      h(
        'div',
        { class: 'login-form-fields' },
        h('label', { for: 'ferro-login-pass', class: 'bench-login-label' }, '管理员登录'),
        passInput,
        emptyHintBox,
        submitBtn
      )
    );

    rootEl.appendChild(h('div', { class: 'login-page' }, platter));
    const probeId = ++loginProbeSeq;
    if (typeof api?.authStatus === 'function') {
      api.authStatus().then((info) => {
        if (probeId !== loginProbeSeq || isShellMounted()) return;
        if (typeof info?.password_empty !== 'boolean') return;
        setPasswordEmpty(info.password_empty);
        passInput.placeholder = info.password_empty ? '未设置密码，可直接点击登录' : '输入管理员密码';
        emptyHintBox.style.display = info.password_empty ? 'block' : 'none';
      }).catch(() => {});
    }
    setTimeout(() => { try { passInput.focus(); } catch (_) {} }, 20);
  }

  function clearLoginSubRef() {
    loginSubEl = null;
  }

  function resetOnLogout() {
    closeLogoutConfirmModal();
    if (otaProbeTimer) { clearTimeout(otaProbeTimer); otaProbeTimer = null; }
    passwordStatusProbed = false;
    passwordPromptShown = false;
    setupStatusProbed = false;
    setupProbePending = false;
    showSetupPill = false;
    setupAutoNavigated = false;
    otaInfo = null;
    otaProbed = false;
    otaPromptShown = false;
  }

  function destroy() {
    closeLogoutConfirmModal();
    if (otaProbeTimer) { clearTimeout(otaProbeTimer); otaProbeTimer = null; }
  }

  return {
    isLogoutOpen: () => logoutConfirmOpen,
    isLogoutBusy: () => logoutBusy,
    isPasswordEmpty,
    isInSetupRoute,
    isShowSetupPill: () => showSetupPill,
    otaEligible,
    getOtaInfo: () => otaInfo,
    openLogoutConfirmModal,
    closeLogoutConfirmModal,
    openSetPasswordModal,
    openOtaUpdateModal,
    probeSetupStatus,
    probePasswordStatus,
    scheduleOtaProbe,
    renderLoginScreen,
    syncLoginBoard,
    clearLoginSubRef,
    onOtaUpdated: (ev) => {
      if (ev?.detail) { otaInfo = ev.detail; if (isShellMounted()) onRenderTopbar(); }
    },
    onSetupDone: () => {
      showSetupPill = false;
      setupAutoNavigated = true;
      if (isShellMounted()) onRenderTopbar();
    },
    resetOnLogout,
    destroy,
  };
}
