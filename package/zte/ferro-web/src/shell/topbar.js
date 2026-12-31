// SPDX-License-Identifier: GPL-2.0-only
// Topbar status pills, page title, alert/password/onboarding/OTA triggers, and logout button.

import { overviewLink, optical } from '../views/overview/link.js';
import { h, clearEl as clear, ponInfo, fmtBitRate } from '../lib/ui-kit.js';
import { resolveRouteTitle } from '../lib/router.js';
import { renderNavIconSvg, renderBrandLogoSvg, renderUiIconSvg } from '../lib/icons.js';
import { fmtVer } from './route-topics.js';

const isCompactViewport = () => typeof window !== 'undefined' && window.innerWidth <= 820;

export function createTopbarController({
  store,
  getTopbarHost,
  isShellMounted,
  authPrompts,
  getDismissedAlertInfo,
  reopenAlerts,
}) {
  let compactTopbar = isCompactViewport();
  let tbStatusEl = null;
  let tbStatusTextEl = null;
  let tbRttEl = null;
  let tbSepEl = null;
  let tbUptimeEl = null;
  let tbRateSepEl = null;
  let tbRateEl = null;
  let tbRateDnEl = null;
  let tbRateUpEl = null;

  function resetRefs() {
    tbStatusEl = tbStatusTextEl = tbRttEl = tbSepEl = tbUptimeEl = null;
    tbRateSepEl = tbRateEl = tbRateDnEl = tbRateUpEl = null;
  }

  function patchTopbarLive(st) {
    if (!isShellMounted() || !tbStatusEl) return;
    const home = st.overview?.home || null;
    const link = overviewLink(home || {}, st.circuitVerdict);
    const netUp = link.up;
    const pon = home?.pon || {}, pi = ponInfo(pon), reg = optical(pon, pi);
    const ponState = home ? pi.short + ' · ' + reg.title : '';
    const rtt = home?.wan?.rtt_ms;
    const statusText = link.label;
    const nextCls = 'tb-status live-sync-pill' + (link.tone === 'ok' ? '' : link.tone === 'danger' ? ' is-err' : ' is-warn');
    if (tbStatusEl.className !== nextCls) tbStatusEl.className = nextCls;
    if (tbStatusTextEl && tbStatusTextEl.textContent !== statusText) tbStatusTextEl.textContent = statusText;
    if (tbRttEl) {
      if (netUp && rtt != null) {
        const rttTxt = `· ${Number(rtt).toFixed(1)} ms`;
        if (tbRttEl.textContent !== rttTxt) tbRttEl.textContent = rttTxt;
        if (tbRttEl.style.display === 'none') tbRttEl.style.display = '';
      } else if (tbRttEl.style.display !== 'none') {
        tbRttEl.style.display = 'none';
      }
    }
    if (tbSepEl && tbUptimeEl) {
      if (ponState) {
        if (tbUptimeEl.textContent !== ponState) tbUptimeEl.textContent = ponState;
        if (tbSepEl.style.display === 'none') tbSepEl.style.display = '';
        if (tbUptimeEl.style.display === 'none') tbUptimeEl.style.display = '';
      } else {
        if (tbSepEl.style.display !== 'none') tbSepEl.style.display = 'none';
        if (tbUptimeEl.style.display !== 'none') tbUptimeEl.style.display = 'none';
      }
    }
    if (tbRateEl && tbRateSepEl && tbRateDnEl && tbRateUpEl) {
      const wan = home?.wan || null;
      const hasRate = Boolean(wan && (wan.rx_bps != null || wan.tx_bps != null));
      if (hasRate) {
        const dnTxt = '↓ ' + fmtBitRate(wan.rx_bps);
        const upTxt = '↑ ' + fmtBitRate(wan.tx_bps);
        if (tbRateDnEl.textContent !== dnTxt) tbRateDnEl.textContent = dnTxt;
        if (tbRateUpEl.textContent !== upTxt) tbRateUpEl.textContent = upTxt;
        if (tbRateSepEl.style.display === 'none') tbRateSepEl.style.display = '';
        if (tbRateEl.style.display === 'none') tbRateEl.style.display = '';
      } else {
        if (tbRateSepEl.style.display !== 'none') tbRateSepEl.style.display = 'none';
        if (tbRateEl.style.display !== 'none') tbRateEl.style.display = 'none';
      }
    }
  }

  function renderTopbar() {
    const topbarHost = getTopbarHost();
    if (!topbarHost) return;
    clear(topbarHost);
    const st = store.getState();
    const pageTitle = resolveRouteTitle(st.route.domain, st.route.subRoute);

    topbarHost.appendChild(
      h(
        'button',
        {
          type: 'button',
          class: 'wb-menu-btn',
          'aria-label': st.mobileNavOpen ? '收起菜单' : '展开菜单',
          'aria-expanded': st.mobileNavOpen ? 'true' : 'false',
          onClick: () => store.setMobileNav(!st.mobileNavOpen),
        },
        renderNavIconSvg('menu')
      )
    );
    topbarHost.appendChild(h('span', { class: 'mobile-only-logo' }, renderBrandLogoSvg({ size: 28 })));
    topbarHost.appendChild(h('h1', { class: 'tb-title stage-page-title page-title' }, pageTitle));
    tbStatusTextEl = h('span', null, '');
    tbRttEl = h('span', { class: 'mono', style: { display: 'none' } }, '');
    tbStatusEl = h('span', { class: 'tb-status live-sync-pill is-warn' }, h('i', { class: 'tb-dot' }), tbStatusTextEl, tbRttEl);
    tbSepEl = h('span', { class: 'tb-sep', style: { display: 'none' } });
    tbUptimeEl = h('span', { class: 'tb-uptime mono', style: { display: 'none' } }, '');
    tbRateSepEl = h('span', { class: 'tb-sep tb-rate-sep', style: { display: 'none' } });
    tbRateDnEl = h('span', { class: 'tb-rate-dn' }, '↓ 0 bps');
    tbRateUpEl = h('span', { class: 'tb-rate-up' }, '↑ 0 bps');
    tbRateEl = h(
      'button',
      {
        type: 'button',
        class: 'tb-rate latency-capsule mono',
        title: '实时宽带吞吐 · 点击返回运行总览',
        style: { display: 'none' },
        onClick: () => { store.setMobileNav(false); store.navigate('overview'); },
      },
      tbRateDnEl,
      h('span', { class: 'tb-rate-dot' }, '·'),
      tbRateUpEl
    );
    // The overview already shows live path and throughput, so don't repeat them.
    const inOverview = st.route.domain === 'overview' && st.route.subRoute === 'overview';
    if (!inOverview) {
      topbarHost.appendChild(tbStatusEl);
      topbarHost.appendChild(tbSepEl);
      topbarHost.appendChild(tbUptimeEl);
      topbarHost.appendChild(tbRateSepEl);
      topbarHost.appendChild(tbRateEl);
    }
    patchTopbarLive(st);

    const { activeNetAlerts, dismissedCount } = getDismissedAlertInfo(st);
    const otaInfo = authPrompts.getOtaInfo();

    const tools = h(
      'div',
      { class: 'tb-tools utility-cluster' },
      ...(() => {
        const pills = [];
        if (dismissedCount > 0) {
          pills.push(
            h(
              'button',
              {
                type: 'button',
                class: 'btn btn-sm net-alert-reopen-pill',
                title: '查看当前未恢复的隧道或代理异常提醒',
                onClick: () => {
                  reopenAlerts(activeNetAlerts);
                  renderTopbar();
                },
              },
              renderUiIconSvg('warn', 14),
              `异常提醒 (${dismissedCount})`
            )
          );
        }
        if (authPrompts.isPasswordEmpty()) {
          pills.push(
            h(
              'button',
              {
                type: 'button',
                class: 'btn btn-sm pw-empty-pill',
                title: '点击设置管理员密码',
                'aria-label': '设置管理员密码',
                onClick: () => {
                  store.setMobileNav(false);
                  authPrompts.openSetPasswordModal();
                },
              },
              '未设密码'
            )
          );
        }
        if (authPrompts.isShowSetupPill() && !authPrompts.isInSetupRoute()) {
          pills.push(
            h(
              'button',
              {
                type: 'button',
                class: 'btn btn-sm wizard-pill',
                title: '完成新机初始化与上网配置引导',
                onClick: () => {
                  store.setMobileNav(false);
                  store.navigate('system/setup');
                },
              },
              '新手引导'
            )
          );
        }
        if (authPrompts.otaEligible(otaInfo)) {
          pills.push(
            h(
              'button',
              {
                type: 'button',
                class: 'btn btn-sm wizard-pill',
                title: `发现系统新版本 v${fmtVer(otaInfo.latest_version)}，点击前往升级`,
                onClick: () => { store.setMobileNav(false); authPrompts.openOtaUpdateModal(otaInfo); },
              },
              `新版 v${fmtVer(otaInfo.latest_version)}`
            )
          );
        }
        return compactTopbar ? pills.slice(0, 1) : pills;
      })(),
      h(
        'button',
        {
          type: 'button',
          class: 'tb-search cmdk-btn',
          'aria-label': '快捷跳转',
          onClick: () => store.setCmdkOpen(true),
        },
        renderNavIconSvg('search', 'nav-ic'),
        h('span', null, '快捷跳转'),
        h('kbd', { class: 'mono' }, '⌘K')
      ),
      h(
        'button',
        {
          type: 'button',
          class: 'icon-btn tb-mobile-search',
          title: '快捷跳转 (⌘K)',
          'aria-label': '快捷搜索',
          onClick: () => {
            store.setMobileNav(false);
            store.setCmdkOpen(true);
          },
        },
        renderNavIconSvg('search')
      ),
      h(
        'button',
        {
          type: 'button',
          class: 'icon-btn',
          title: st.theme === 'dark' ? '切换浅色外观' : '切换深色外观',
          onClick: () => store.setTheme(st.theme === 'dark' ? 'light' : 'dark'),
        },
        renderNavIconSvg(st.theme === 'dark' ? 'sun' : 'moon')
      ),
      h(
        'button',
        {
          type: 'button',
          class: 'icon-btn tb-logout-btn',
          title: '退出登录',
          onClick: () => authPrompts.openLogoutConfirmModal(),
        },
        renderNavIconSvg('logout')
      )
    );
    topbarHost.appendChild(tools);
  }

  function syncCompactViewport() {
    const nextCompact = isCompactViewport();
    if (nextCompact !== compactTopbar) {
      compactTopbar = nextCompact;
      if (isShellMounted()) renderTopbar();
    }
  }

  return {
    renderTopbar,
    patchTopbarLive,
    syncCompactViewport,
    resetRefs,
  };
}
