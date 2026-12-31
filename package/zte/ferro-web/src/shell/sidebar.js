// SPDX-License-Identifier: GPL-2.0-only
// Desktop sidebar, mobile subnav pills, mobile bottom dock, and mobile more-sheet.

import { h, clearEl as clear, fmtDuration } from '../lib/ui-kit.js';
import {
  defaultRouteForDomain,
  filterDomainsForCaps,
  filterSubmenusForCaps,
  findDomain,
  resolveSidebarDomain,
  resolveSidebarSubItem,
} from '../lib/router.js';
import { renderNavIconSvg, renderBrandLogoSvg } from '../lib/icons.js';
import { extractBoardIdentity, fmtShortUptime, resolveGatewayHost } from './route-topics.js';

function formatBrandSub(board, uptimeSec) {
  const shortUp = fmtShortUptime(uptimeSec);
  return shortUp ? `${board.model} · ${shortUp}` : board.model;
}

export function createSidebarController({ store, getHosts, isShellMounted, openLogoutConfirmModal }) {
  let lastRouteDomain = '';
  let expandedDomains = new Set([resolveSidebarDomain(store.getState().route?.domain, store.getState().route?.subRoute)]);
  let sbClientCountEl = null;
  let sbBrandSubEl = null;
  let sbHostEl = null;
  let dockClientCountEl = null;

  function resetRefs() {
    sbClientCountEl = null;
    sbBrandSubEl = null;
    sbHostEl = null;
    dockClientCountEl = null;
  }

  function patchSidebarLive(st) {
    if (!isShellMounted()) return;
    const board = extractBoardIdentity(st);
    const home = st.overview?.home || null;
    const clientTotal = home?.clients?.total;
    const uptime = home?.device?.uptime_sec;
    if (sbClientCountEl) {
      if (clientTotal != null) {
        const txt = String(clientTotal);
        if (sbClientCountEl.textContent !== txt) sbClientCountEl.textContent = txt;
        if (sbClientCountEl.style.display === 'none') sbClientCountEl.style.display = '';
      } else if (sbClientCountEl.style.display !== 'none') {
        sbClientCountEl.style.display = 'none';
      }
    }
    if (dockClientCountEl) {
      if (clientTotal != null) {
        const txt = String(clientTotal);
        if (dockClientCountEl.textContent !== txt) dockClientCountEl.textContent = txt;
        if (dockClientCountEl.style.display === 'none') dockClientCountEl.style.display = '';
      } else if (dockClientCountEl.style.display !== 'none') {
        dockClientCountEl.style.display = 'none';
      }
    }
    if (sbBrandSubEl) {
      const subTxt = formatBrandSub(board, uptime);
      if (sbBrandSubEl.textContent !== subTxt) sbBrandSubEl.textContent = subTxt;
    }
    if (sbHostEl) {
      const hostTxt = resolveGatewayHost(st);
      if (sbHostEl.textContent !== hostTxt) sbHostEl.textContent = hostTxt;
    }
  }

  function renderMobileSubnav(st = store.getState()) {
    const { subnavHost } = getHosts();
    if (!subnavHost) return;
    clear(subnavHost);
    const activeDomain = resolveSidebarDomain(st.route.domain, st.route.subRoute);
    const caps = st.capabilities || st.overview?.capabilities || null;
    const subItems = filterSubmenusForCaps(activeDomain, caps);
    if (subItems.length <= 1) {
      subnavHost.hidden = true;
      subnavHost.setAttribute('hidden', '');
      return;
    }
    subnavHost.hidden = false;
    subnavHost.removeAttribute('hidden');
    const activeSub = resolveSidebarSubItem(st.route.domain, st.route.subRoute);
    const activeSubRoute = activeSub ? activeSub.route : '';
    let activePillEl = null;
    for (const sub of subItems) {
      const isCur = sub.route === activeSubRoute;
      const pill = h(
        'button',
        {
          type: 'button',
          class: `wb-subnav-pill${isCur ? ' active' : ''}`,
          'aria-current': isCur ? 'page' : null,
          onClick: () => {
            store.setMobileNav(false);
            store.navigate(sub.route);
          },
        },
        sub.title
      );
      if (isCur) activePillEl = pill;
      subnavHost.appendChild(pill);
    }
    if (activePillEl && typeof activePillEl.scrollIntoView === 'function') {
      const reveal = () => {
        try { activePillEl.scrollIntoView({ inline: 'nearest', block: 'nearest' }); } catch (_) {}
      };
      if (typeof requestAnimationFrame === 'function') requestAnimationFrame(reveal);
      else reveal();
    }
  }

  function renderBottomDock(st = store.getState()) {
    const { dockHost } = getHosts();
    if (!dockHost) return;
    clear(dockHost);
    dockClientCountEl = null;
    const activeDomain = resolveSidebarDomain(st.route.domain, st.route.subRoute);
    const caps = st.capabilities || st.overview?.capabilities || null;
    const clientTotal = st.overview?.home?.clients?.total;
    const hasWireless = !(caps?.has_wifi === false && caps?.has_fttr === false);
    const coreTabs = [
      { key: 'overview', route: 'overview', icon: 'grid', label: '总览' },
      { key: 'clients', route: 'clients/list', icon: 'clients', label: '终端' },
      hasWireless
        ? { key: 'wireless', route: 'wireless/radios', icon: 'wifi', label: '无线' }
        : { key: 'wan', route: 'wan/interfaces', icon: 'globe', label: '接口' },
      { key: 'lab', route: 'lab/blackbox', icon: 'blackbox', label: '黑盒子' },
    ];
    const coreKeys = new Set(coreTabs.map((t) => t.key));
    for (const tab of coreTabs) {
      const isAct = !st.mobileNavOpen && activeDomain === tab.key;
      let countBadge = null;
      if (tab.key === 'clients') {
        dockClientCountEl = h('span', {
          class: 'wb-dock-badge mono',
          style: clientTotal == null ? { display: 'none' } : null,
        }, clientTotal != null ? String(clientTotal) : '');
        countBadge = dockClientCountEl;
      }
      dockHost.appendChild(
        h(
          'button',
          {
            type: 'button',
            class: `wb-dock-btn mob-tab${isAct ? ' active is-active' : ''}`,
            'aria-current': isAct ? 'page' : null,
            onClick: () => {
              store.setMobileNav(false);
              store.navigate(tab.route);
            },
          },
          h('span', { class: 'wb-dock-ic' }, renderNavIconSvg(tab.icon, 'nav-ic'), countBadge),
          h('span', { class: 'wb-dock-lbl' }, tab.label)
        )
      );
    }
    const moreActive = Boolean(st.mobileNavOpen || !coreKeys.has(activeDomain));
    dockHost.appendChild(
      h(
        'button',
        {
          type: 'button',
          class: `wb-dock-btn mob-tab${moreActive ? ' active is-active' : ''}`,
          'aria-expanded': st.mobileNavOpen ? 'true' : 'false',
          onClick: () => store.setMobileNav(!st.mobileNavOpen),
        },
        h('span', { class: 'wb-dock-ic' }, renderNavIconSvg('more', 'nav-ic')),
        h('span', { class: 'wb-dock-lbl' }, '更多')
      )
    );
  }

  function renderMoreSheet(st = store.getState()) {
    const { moreSheetHost } = getHosts();
    if (!moreSheetHost) return;
    clear(moreSheetHost);
    if (!st.mobileNavOpen) return;
    if (typeof window !== 'undefined' && typeof window.innerWidth === 'number' && window.innerWidth > 820) return;
    const board = extractBoardIdentity(st);
    const uptime = st.overview?.home?.device?.uptime_sec;
    const activeDomain = resolveSidebarDomain(st.route.domain, st.route.subRoute);
    const activeSub = resolveSidebarSubItem(st.route.domain, st.route.subRoute);
    const activeSubRoute = activeSub ? activeSub.route : '';
    const caps = st.capabilities || st.overview?.capabilities || null;
    const subItems = filterSubmenusForCaps(activeDomain, caps);

    const domainGrid = h(
      'div',
      { class: 'wb-more-grid' },
      ...filterDomainsForCaps(caps).map((dom) =>
        h(
          'button',
          {
            type: 'button',
            class: `wb-more-tile${dom.key === activeDomain ? ' active' : ''}`,
            onClick: () => {
              store.setMobileNav(false);
              store.navigate(defaultRouteForDomain(dom, caps));
            },
          },
          renderNavIconSvg(dom.icon, 'nav-ic'),
          h('span', null, dom.title)
        )
      )
    );

    const subStrip = subItems.length > 1
      ? h(
          'div',
          { class: 'wb-more-subs' },
          h('div', { class: 'wb-more-sec-lbl' }, `${findDomain(activeDomain).title} · 子页面`),
          h(
            'div',
            { class: 'wb-more-sub-list' },
            ...subItems.map((sub) =>
              h(
                'button',
                {
                  type: 'button',
                  class: `wb-subnav-pill${sub.route === activeSubRoute ? ' active' : ''}`,
                  onClick: () => {
                    store.setMobileNav(false);
                    store.navigate(sub.route);
                  },
                },
                sub.title
              )
            )
          )
        )
      : null;

    moreSheetHost.appendChild(
      h(
        'aside',
        { class: 'wb-more-sheet liquid-card', role: 'dialog', 'aria-modal': 'true', 'aria-label': '全部功能导航' },
        h(
          'div',
          { class: 'wb-more-head' },
          h(
            'div',
            { class: 'wb-more-brand' },
            renderBrandLogoSvg({ size: 32 }),
            h(
              'div',
              { style: { minWidth: 0 } },
              h('strong', null, board.model),
              h('small', { class: 'mono' }, uptime != null ? `已运行 ${fmtDuration(uptime)}` : 'FerroOS')
            )
          ),
          h(
            'div',
            { class: 'row' },
            h(
              'button',
              {
                type: 'button',
                class: 'btn btn-sm',
                onClick: () => {
                  store.setMobileNav(false);
                  store.setCmdkOpen(true);
                },
              },
              renderNavIconSvg('search', 'nav-ic'),
              '搜索'
            ),
            h(
              'button',
              {
                type: 'button',
                class: 'btn btn-sm',
                onClick: () => store.setMobileNav(false),
              },
              '关闭'
            )
          )
        ),
        h('div', { class: 'wb-more-sheet-body' }, domainGrid, subStrip),
        h(
          'div',
          { class: 'wb-more-foot' },
          h(
            'button',
            {
              type: 'button',
              class: 'btn btn-sm',
              onClick: () => store.setTheme(st.theme === 'dark' ? 'light' : 'dark'),
            },
            renderNavIconSvg(st.theme === 'dark' ? 'sun' : 'moon', 'nav-ic'),
            st.theme === 'dark' ? '浅色外观' : '深色外观'
          ),
          h(
            'button',
            {
              type: 'button',
              class: 'btn btn-sm btn-danger',
              onClick: () => openLogoutConfirmModal(),
            },
            renderNavIconSvg('logout', 'nav-ic'),
            '退出登录'
          )
        )
      )
    );
  }

  function renderSidebar() {
    const { sidebarHost, veilHost } = getHosts();
    if (!sidebarHost) return;
    clear(sidebarHost);
    sbClientCountEl = sbBrandSubEl = sbHostEl = null;
    const st = store.getState();
    const board = extractBoardIdentity(st);
    const home = st.overview?.home || null;
    const activeDomain = resolveSidebarDomain(st.route.domain, st.route.subRoute);
    if (activeDomain !== lastRouteDomain) {
      lastRouteDomain = activeDomain;
      expandedDomains = new Set([activeDomain]);
    }
    const activeSub = resolveSidebarSubItem(st.route.domain, st.route.subRoute);
    const activeSubRoute = activeSub ? activeSub.route : '';
    const clientTotal = home?.clients?.total;
    const uptime = home?.device?.uptime_sec;
    const username = String(st.auth?.username || 'root').trim() || 'root';
    const avatarInitial = username.slice(0, 1).toUpperCase();

    sidebarHost.className = `wb-sidebar liquid-sidebar${st.mobileNavOpen ? ' mobile-open' : ''}`;

    sbBrandSubEl = h('span', { class: 'sb-brand-sub mono' }, formatBrandSub(board, uptime));
    const brand = h(
      'div',
      {
        class: 'sb-brand',
        onClick: () => {
          store.setMobileNav(false);
          store.navigate('overview');
        },
        style: { cursor: 'pointer' },
      },
      renderBrandLogoSvg({ size: 28 }),
      h(
        'div',
        { class: 'sb-brand-text' },
        h('span', { class: 'sb-brand-title' }, 'FerroOS'),
        sbBrandSubEl
      )
    );

    const groups = [
      { id: 'main', label: '核心状态' },
      { id: 'net', label: '网络与策略' },
      { id: 'sys', label: '系统与诊断' },
    ];

    const caps = st.capabilities || st.overview?.capabilities || null;
    const nav = h('nav', { class: 'sb-nav' });
    const visibleDomains = filterDomainsForCaps(caps);
    for (const grp of groups) {
      if (grp.label) nav.appendChild(h('div', { class: 'sb-group sb-group-label' }, grp.label));
      for (const dom of visibleDomains.filter((d) => d.group === grp.id)) {
        const isActive = dom.key === activeDomain;
        const subItems = filterSubmenusForCaps(dom.key, caps);
        const isOpen = subItems.length > 0 && expandedDomains.has(dom.key);
        let badge = null;
        if (dom.key === 'clients') {
          sbClientCountEl = h('span', {
            class: 'sb-count sb-pill-tag mono',
            style: clientTotal == null ? { display: 'none' } : null,
          }, clientTotal != null ? String(clientTotal) : '');
          badge = sbClientCountEl;
        }

        const primaryBtn = h(
          'button',
          {
            type: 'button',
            class: `sb-link sb-item${isActive ? ' active is-active' : ''}${isOpen ? ' open' : ''}`,
            'aria-expanded': subItems.length ? (isOpen ? 'true' : 'false') : null,
            onClick: () => {
              if (isActive && subItems.length) {
                if (expandedDomains.has(dom.key)) expandedDomains.delete(dom.key);
                else expandedDomains.add(dom.key);
                renderSidebar();
                return;
              }
              expandedDomains = new Set([dom.key]);
              lastRouteDomain = dom.key;
              if (!subItems.length) store.setMobileNav(false);
              store.navigate(defaultRouteForDomain(dom, caps));
            },
          },
          renderNavIconSvg(dom.icon),
          h('span', { class: 'nav-link-title' }, dom.title),
          badge,
          subItems.length ? renderNavIconSvg('chevron', 'sb-chevron') : null
        );

        const subMenuEl = isOpen
          ? h(
              'div',
              { class: 'sb-sub' },
              ...subItems.map((sub) =>
                h(
                  'button',
                  {
                    type: 'button',
                    class: `sb-sub-link${isActive && sub.route === activeSubRoute ? ' active' : ''}`,
                    onClick: () => {
                      store.setMobileNav(false);
                      store.navigate(sub.route);
                    },
                  },
                  sub.title
                )
              )
            )
          : null;

        nav.appendChild(
          h('div', { class: `sb-group-item${isOpen ? ' open' : ''}` }, primaryBtn, subMenuEl)
        );
      }
    }

    sbHostEl = h('span', null, resolveGatewayHost(st));
    const accountFooter = h(
      'div',
      { class: 'sb-footer' },
      h(
        'div',
        { class: 'sb-account-row' },
        h(
          'button',
          {
            type: 'button',
            class: 'sb-user sb-user-btn',
            title: '账号与访问安全',
            onClick: () => {
              store.setMobileNav(false);
              store.navigate('security/access');
            },
          },
          h('div', { class: 'sb-avatar' }, avatarInitial),
          h(
            'div',
            { class: 'sb-user-meta' },
            h('span', { class: 'sb-user-name' }, `管理员 · ${username}`),
            h('span', { class: 'sb-user-status mono' }, h('span', { class: 'micro-led is-emerald', 'aria-hidden': 'true' }), sbHostEl)
          )
        ),
        h(
          'button',
          {
            type: 'button',
            class: 'logout-btn',
            title: '退出管理后台',
            onClick: () => openLogoutConfirmModal(),
          },
          '退出'
        )
      )
    );

    sidebarHost.appendChild(brand);
    sidebarHost.appendChild(nav);
    sidebarHost.appendChild(accountFooter);

    clear(veilHost);
    if (st.mobileNavOpen) {
      veilHost.appendChild(h('div', { class: 'overlay-backdrop', onClick: () => store.setMobileNav(false) }));
    }
    renderMobileSubnav(st);
    renderBottomDock(st);
    renderMoreSheet(st);
  }

  return {
    renderSidebar,
    renderMoreSheet,
    patchSidebarLive,
    resetRefs,
  };
}
