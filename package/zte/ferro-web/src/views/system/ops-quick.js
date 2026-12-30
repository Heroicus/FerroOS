// SPDX-License-Identifier: GPL-2.0-only
// FerroOS OEM Parity Track 5: One-Click Scheduled Reboot & Web Management Port Cards

import {
  h,
  renderAlert,
  renderBadge,
  renderButton,
  renderCard,
  renderField,
  renderSelect,
  renderSwitchRow,
} from '../../lib/ui-kit.js';
import { normalizeTxPayload, isTxPending } from '../../lib/api.js';

export const RESERVED_WEB_PORTS = new Set([22, 53, 67, 68, 123, 139, 445, 500, 514, 1900, 3033, 4500, 5353, 7681, 51820]);

const WEEKDAY_OPTS = [
  ['0', '每周日'],
  ['1', '每周一'],
  ['2', '每周二'],
  ['3', '每周三'],
  ['4', '每周四'],
  ['5', '每周五'],
  ['6', '每周六'],
];

const pad2 = (n) => String(Math.max(0, Number(n || 0))).padStart(2, '0');
const HOUR_OPTS = Array.from({ length: 24 }, (_, i) => [String(i), `${pad2(i)} 时`]);
const MIN_OPTS = Array.from({ length: 60 }, (_, i) => [String(i), `${pad2(i)} 分`]);

export function describeRebootSchedule({ enabled, cycle, weekday, hour, minute }) {
  if (!enabled) return '未启用';
  const hh = pad2(hour);
  const mm = pad2(minute);
  if (cycle === 'weekly') {
    const lbl = WEEKDAY_OPTS.find(([k]) => k === String(weekday))?.[1] || '每周日';
    return `${lbl} ${hh}:${mm}`;
  }
  return `每天 ${hh}:${mm}`;
}

export function validateWebPortPair(rawHttp, rawHttps) {
  const sHttp = String(rawHttp ?? '').trim();
  const sHttps = String(rawHttps ?? '').trim();
  if (!/^\d+$/.test(sHttp)) {
    return { ok: false, error: 'HTTP 端口仅支持 80 或 1024–65535' };
  }
  if (!/^\d+$/.test(sHttps)) {
    return { ok: false, error: 'HTTPS 端口仅支持 443 或 1024–65535' };
  }
  const httpPort = Number(sHttp);
  const httpsPort = Number(sHttps);
  if (!Number.isInteger(httpPort) || (httpPort !== 80 && (httpPort < 1024 || httpPort > 65535))) {
    return { ok: false, error: 'HTTP 端口仅支持 80 或 1024–65535' };
  }
  if (!Number.isInteger(httpsPort) || (httpsPort !== 443 && (httpsPort < 1024 || httpsPort > 65535))) {
    return { ok: false, error: 'HTTPS 端口仅支持 443 或 1024–65535' };
  }
  if (httpPort === httpsPort) {
    return { ok: false, error: `HTTP 端口与 HTTPS 端口不能冲突（同为 ${httpPort}）` };
  }
  if (RESERVED_WEB_PORTS.has(httpPort)) {
    return { ok: false, error: `HTTP 端口 ${httpPort} 为系统保留服务端口，请改用其他端口` };
  }
  if (RESERVED_WEB_PORTS.has(httpsPort)) {
    return { ok: false, error: `HTTPS 端口 ${httpsPort} 为系统保留服务端口，请改用其他端口` };
  }
  return { ok: true, httpPort, httpsPort };
}

function buildScheduledRebootCard(ctx, initData, readOnly, opts = {}) {
  let state = {
    enabled: Boolean(initData?.enabled),
    cycle: initData?.cycle === 'weekly' ? 'weekly' : 'daily',
    weekday: Number.isInteger(Number(initData?.weekday)) ? Math.max(0, Math.min(6, Number(initData.weekday))) : 0,
    hour: Number.isInteger(Number(initData?.hour)) ? Math.max(0, Math.min(23, Number(initData.hour))) : 4,
    minute: Number.isInteger(Number(initData?.minute)) ? Math.max(0, Math.min(59, Number(initData.minute))) : 0,
    other_jobs_count: Math.max(0, Number(initData?.other_jobs_count || 0)),
  };
  let busy = false;
  let dirty = false;

  const badge = renderBadge(state.enabled ? 'info' : 'muted', describeRebootSchedule(state), state.enabled);
  const preview = h('span', { class: 'hint' });
  const errHost = h('div', null);

  const enChk = h('input', {
    type: 'checkbox',
    class: 'apple-switch',
    role: 'switch',
    checked: state.enabled,
    disabled: readOnly,
    'aria-label': '启用定时重启',
  });
  enChk.checked = state.enabled;

  const cycleSel = renderSelect([['daily', '每日定时重启'], ['weekly', '每周定时重启']], state.cycle, {
    disabled: readOnly,
    'aria-label': '重启周期',
  });
  const wdaySel = renderSelect(WEEKDAY_OPTS, String(state.weekday), {
    disabled: readOnly,
    'aria-label': '重启星期',
  });
  const hourSel = renderSelect(HOUR_OPTS, String(state.hour), {
    disabled: readOnly,
    'aria-label': '重启小时',
  });
  const minSel = renderSelect(MIN_OPTS, String(state.minute), {
    disabled: readOnly,
    'aria-label': '重启分钟',
  });
  const wdayField = renderField('执行星期', wdaySel);
  const fieldsGrid = h(
    'div',
    { class: 'grid-3' },
    renderField('执行周期', cycleSel),
    wdayField,
    renderField('小时 (00–23)', hourSel),
    renderField('分钟 (00–59)', minSel)
  );
  const saveBtn = renderButton('保存定时重启', 'btn-sm btn-primary', () => submit(), { disabled: readOnly });

  function syncUi() {
    const cur = {
      enabled: enChk.checked,
      cycle: cycleSel.value === 'weekly' ? 'weekly' : 'daily',
      weekday: Number(wdaySel.value || 0),
      hour: Number(hourSel.value || 0),
      minute: Number(minSel.value || 0),
    };
    const weekly = cur.cycle === 'weekly';
    wdayField.hidden = !weekly;
    wdayField.style.display = weekly ? '' : 'none';
    fieldsGrid.className = weekly ? 'grid-2' : 'grid-3';
    enChk.disabled = readOnly || busy;
    for (const el of [cycleSel, hourSel, minSel]) el.disabled = readOnly || busy || !cur.enabled;
    wdaySel.disabled = readOnly || busy || !cur.enabled || !weekly;
    const desc = describeRebootSchedule(cur);
    badge.className = `badge badge-${cur.enabled ? 'info' : 'muted'}`;
    badge.textContent = cur.enabled ? `已启用 · ${desc}` : '未启用';
    preview.textContent = cur.enabled
      ? `将于 ${desc} 自动重启路由器 · 仅管理定时重启计划，保留其余 ${state.other_jobs_count} 条自定义计划任务`
      : `当前未启用定时重启 · 保留现有 ${state.other_jobs_count} 条自定义计划任务`;
    saveBtn.disabled = readOnly || busy;
  }

  for (const el of [enChk, cycleSel, wdaySel, hourSel, minSel]) {
    el.addEventListener('change', () => {
      dirty = true;
      syncUi();
    });
  }
  syncUi();

  async function submit() {
    if (busy || readOnly) return;
    while (errHost.firstChild) errHost.removeChild(errHost.firstChild);
    if (typeof opts.beforeSave === 'function') {
      const warnMsg = opts.beforeSave();
      if (warnMsg) {
        errHost.appendChild(renderAlert('warn', '自定义任务尚未保存', warnMsg));
        return;
      }
    }
    busy = true;
    syncUi();
    const payload = {
      enabled: enChk.checked,
      cycle: cycleSel.value === 'weekly' ? 'weekly' : 'daily',
      weekday: Number(wdaySel.value || 0),
      hour: Number(hourSel.value || 0),
      minute: Number(minSel.value || 0),
    };
    try {
      const res = await ctx.api.post('/api/system/scheduled-reboot', payload, { timeoutMs: 15000 });
      state = {
        ...payload,
        other_jobs_count: res?.other_jobs_count != null ? Number(res.other_jobs_count) : state.other_jobs_count,
      };
      dirty = false;
      ctx.store?.toast?.(
        payload.enabled ? `定时重启已启用（${describeRebootSchedule(payload)}）` : '定时重启已关闭',
        'ok'
      );
      if (typeof opts.onSaved === 'function') await opts.onSaved(state);
    } catch (err) {
      ctx.store?.toast?.(`保存定时重启失败：${err?.message || err}`, 'danger');
    } finally {
      busy = false;
      syncUi();
    }
  }

  const head = h('div', { class: 'spread', style: { width: '100%' } },
    h('div', { class: 'row', style: { gap: '8px' } }, h('h3', null, '定时重启快捷设置'), badge),
    saveBtn);

  const card = renderCard(
    head,
    h('div', { class: 'stack', style: { gap: '12px' } },
      errHost,
      renderSwitchRow('启用定时重启', '按计划周期自动重启设备释放内存与连接表，不影响其他自定义计划任务', enChk),
      fieldsGrid,
      preview)
  );
  card._busy = () => busy || dirty;
  return card;
}

function buildWebPortCard(ctx, initData, readOnly) {
  let state = {
    http_port: Number(initData?.http_port || 80),
    https_port: Number(initData?.https_port || 443),
    redirect_https: Boolean(initData?.redirect_https || initData?.https_active),
    listener_mode: String(initData?.listener_mode || (initData?.redirect_https ? 'uhttpd_https' : 'ferro_apid_http')),
    rollback_timeout_s: Number(initData?.rollback_timeout_s || 90),
  };
  let busy = false;
  let dirty = false;

  const activeProto = () => (state.redirect_https ? 'HTTPS' : 'HTTP');
  const activePort = () => (state.redirect_https ? state.https_port : state.http_port);
  const modeBadge = renderBadge('info', `${activeProto()} :${activePort()}`);
  const modeHint = h('span', { class: 'hint mono' });

  const httpIn = h('input', {
    class: 'input mono',
    type: 'number',
    min: 80,
    max: 65535,
    step: 1,
    value: String(state.http_port),
    disabled: readOnly,
    'aria-label': 'HTTP 管理端口',
  });
  httpIn.value = String(state.http_port);

  const httpsIn = h('input', {
    class: 'input mono',
    type: 'number',
    min: 443,
    max: 65535,
    step: 1,
    value: String(state.https_port),
    disabled: readOnly,
    'aria-label': 'HTTPS 管理端口',
  });
  httpsIn.value = String(state.https_port);

  const saveBtn = renderButton('应用端口变更', 'btn-sm btn-primary', () => submit(), { disabled: readOnly });

  function syncUi() {
    httpIn.disabled = httpsIn.disabled = readOnly || busy;
    modeBadge.textContent = `${activeProto()} :${activePort()}`;
    modeHint.textContent = state.redirect_https
      ? `当前启用 HTTPS 加密管理 (:${state.https_port}) 与 HTTP 重定向 (:${state.http_port})`
      : `当前使用 HTTP 管理端口 :${state.http_port}（HTTPS 备用端口 :${state.https_port}）`;
    saveBtn.disabled = readOnly || busy;
  }
  for (const el of [httpIn, httpsIn]) {
    el.addEventListener('input', () => { dirty = true; });
    el.addEventListener('change', () => { dirty = true; });
  }
  syncUi();

  async function submit() {
    if (busy || readOnly) return;
    const check = validateWebPortPair(httpIn.value, httpsIn.value);
    if (!check.ok) {
      ctx.store?.toast?.(check.error, 'warn');
      return;
    }
    busy = true;
    syncUi();
    try {
      const res = await ctx.api.post(
        '/api/system/web-port',
        { http_port: check.httpPort, https_port: check.httpsPort },
        { timeoutMs: 20000 }
      );
      state = {
        ...state,
        http_port: Number(res?.http_port ?? check.httpPort),
        https_port: Number(res?.https_port ?? check.httpsPort),
        redirect_https: res?.redirect_https != null ? Boolean(res.redirect_https) : state.redirect_https,
      };
      dirty = false;
      syncUi();

      if (res?.changed === false) {
        ctx.store?.toast?.('Web 管理端口未发生变化', 'info');
        return;
      }

      const tx = normalizeTxPayload(res);
      const pending = isTxPending(tx);
      const rem = pending ? (tx.deadline_remaining_s || state.rollback_timeout_s) : state.rollback_timeout_s;
      const targetUrl = tx?.redirect_url || res?.redirect_url || '';

      try {
        await ctx.store?.refreshTxStatus?.();
      } catch (_) {}

      if (targetUrl && ctx.store?.openModal) {
        ctx.store.toast?.(`Web 管理端口已切换，请在 ${rem} 秒内前往新地址确认保留`, 'warn', 8000);
        ctx.store.openModal(
          'Web 管理端口已切换',
          h('div', { class: 'stack', style: { gap: '10px' } },
            renderAlert(
              'warn',
              `${rem} 秒防失联自动回滚保护已启动`,
              `请点击下方按钮前往新管理地址，并在顶部事务横幅点击「确认保留改动」。若新端口无法访问，请勿断电，系统将在 ${rem} 秒后自动恢复至原端口。`
            ),
            h('div', { class: 'mono t-sub' }, targetUrl)),
          h('div', { class: 'row', style: { gap: '8px' } },
            renderButton('稍后', '', () => ctx.store.closeModal()),
            h('a', { class: 'btn btn-primary', href: targetUrl }, '前往新管理地址 ↗'))
        );
      } else {
        ctx.store?.toast?.(
          `Web 管理端口已更新，请在 ${rem} 秒内确认保留（超时将自动回滚）`,
          'warn',
          8000
        );
      }
    } catch (err) {
      ctx.store?.toast?.(`修改 Web 管理端口失败：${err?.message || err}`, 'danger');
    } finally {
      busy = false;
      syncUi();
    }
  }

  const head = h('div', { class: 'spread' },
    h('div', { class: 'row', style: { gap: '8px' } }, h('h3', null, 'Web 管理端口设置'), modeBadge),
    saveBtn);

  const card = renderCard(
    head,
    h('div', { class: 'stack', style: { gap: '12px' } },
      renderAlert(
        'warn',
        '防失联 90 秒自动回滚保护',
        '修改 Web 管理端口后服务将重启监听并启动 90 秒确认倒计时；若新端口不可达或未确认，系统会自动回滚恢复原端口。'
      ),
      h('div', { class: 'grid-2' },
        renderField('HTTP 管理端口', httpIn, '80 或 1024–65535（禁止 22/53/443/51820 等保留端口）'),
        renderField('HTTPS 管理端口', httpsIn, '443 或 1024–65535（须与 HTTP 端口不同）')),
      modeHint)
  );
  card._busy = () => busy || dirty;
  return card;
}

export async function renderScheduledRebootCard(ctx, { readOnly = false, fallbackData = null, onSaved = null, beforeSave = null } = {}) {
  try {
    const data = await ctx.api.get('/api/system/scheduled-reboot', { timeoutMs: 15000 });
    const valid = typeof data?.enabled === 'boolean' && ['daily', 'weekly'].includes(data.cycle)
      && [[data.weekday, 6], [data.hour, 23], [data.minute, 59]].every(([v, max]) => Number.isInteger(v) && v >= 0 && v <= max);
    if (!valid) throw new Error('定时重启配置数据不完整');
    return buildScheduledRebootCard(ctx, data, readOnly, { onSaved, beforeSave });
  } catch (err) {
    if (fallbackData && typeof fallbackData === 'object') {
      return buildScheduledRebootCard(ctx, fallbackData, readOnly, { onSaved, beforeSave });
    }
    return renderCard(
      '定时重启快捷设置',
      renderAlert('danger', '读取定时重启配置失败', String(err?.message || err))
    );
  }
}

export async function renderSystemOpsQuickRow(ctx, { readOnly = false } = {}) {
  const row = h('div', { class: 'dual-panel-grid grid-2' });
  async function load(path, title, build) {
    try {
      const data = await ctx.api.get('/api/system/' + path, { timeoutMs: 15000 });
      const valid = path === 'scheduled-reboot'
        ? typeof data?.enabled === 'boolean' && ['daily', 'weekly'].includes(data.cycle)
          && [[data.weekday, 6], [data.hour, 23], [data.minute, 59]].every(([v, max]) => Number.isInteger(v) && v >= 0 && v <= max)
        : validateWebPortPair(data?.http_port, data?.https_port).ok;
      if (!valid) throw new Error('配置数据不完整');
      return build(ctx, data, readOnly);
    } catch (err) {
      const retry = renderButton('重试', 'btn-sm', async () => {
        retry.disabled = true;
        const next = await load(path, title, build);
        if (card.parentNode === row) row.replaceChild(next, card);
      });
      const card = renderCard(title, h('div', { class: 'stack' },
        renderAlert('danger', '读取失败', String(err?.message || err)), retry));
      return card;
    }
  }
  const cards = await Promise.all([
    load('scheduled-reboot', '定时重启快捷设置', buildScheduledRebootCard),
    load('web-port', 'Web 管理端口设置', buildWebPortCard),
  ]);
  for (const card of cards) row.appendChild(card);
  row._sseBusy = () => Array.from(row.children).some((card) => card._busy?.());
  return row;
}
