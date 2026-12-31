// SPDX-License-Identifier: GPL-2.0-only
// FerroOS Unified Performance & Power Management
// Single contradiction-free control for CPU frequency/governor, LAN EEE, 2.5G->1G downspeed, and Wi-Fi sleep schedule.

import {
  h,
  clearEl,
  renderAlert,
  renderBadge,
  renderButton,
  renderCard,
  renderDataTable,
  renderField,
  renderSelect,
  renderSwitchRow,
} from '../../lib/ui-kit.js';

const HHMM_RE = /^([01]\d|2[0-3]):([0-5]\d)$/;
const WRITE_TIMEOUT = { timeoutMs: 15000 };
const CPU_MAX = 1200000;
const DEF_F = [500000, 688128, 900000, 1000000, 1100000, 1200000];

const GOV_LABEL = {
  performance: '满速运行',
  schedutil: '自动调频',
  ondemand: '按需调频',
  powersave: '节能模式',
  conservative: '平稳调频',
  userspace: '手动定频',
};

function isReplay(ctx) {
  return Boolean(ctx?.api?.isReplayMode?.() || ctx?.store?.getState?.()?.viewMode === 'replay');
}

function fmtMhz(khz) {
  return Number.isFinite(+khz) && +khz > 0 ? `${Math.round(+khz / 1000)} MHz` : '--';
}

function fmtGovLabel(gov) {
  const k = String(gov || '').trim().toLowerCase();
  return GOV_LABEL[k] || (k || '自动调频');
}

function nearestFreq(arr, target) {
  if (!arr.length || arr.includes(target)) return target;
  return arr.reduce((best, f) => (Math.abs(f - target) < Math.abs(best - target) ? f : best), arr[0]);
}

function buildPortsTable(lanPorts) {
  if (!Array.isArray(lanPorts) || !lanPorts.length) return null;
  return renderDataTable(
    [
      { key: 'port', label: '物理网口', mono: true },
      { key: 'up', label: '链路', render: (r) => renderBadge(r.up ? 'ok' : 'muted', r.up ? `${r.speed_mbps || '--'} Mbps` : '未连接') },
      {
        key: 'eee',
        label: 'EEE 节能',
        render: (r) => renderBadge(
          !r.eee_supported ? 'muted' : r.eee_enabled ? 'ok' : 'info',
          !r.eee_supported ? (r.note || '不支持') : r.eee_enabled == null ? '未核实' : r.eee_enabled ? '已启用' : '未启用'
        ),
      },
      {
        key: 'downspeed',
        label: '速率节能',
        render: (r) => renderBadge(
          r.downspeed_applied ? 'ok' : 'muted',
          r.downspeed_applied ? '已限 1G' : (r.capable_2p5g ? '2.5G 全速' : '1G 端口')
        ),
      },
    ],
    lanPorts,
    '未发现可管理物理网口'
  );
}

/**
 * Synchronous, zero-CLS unified Performance & Power Management panel for `system/ota?tab=power`.
 * Merges CPU frequency/governor controls and power-saving settings into ONE contradiction-free panel.
 */
export function renderUnifiedPowerPanel(ctx, { general = {}, genErr = '', powerData = null, powerErr = '', onReload = null } = {}) {
  const locked = isReplay(ctx);
  let curPower = powerData && typeof powerData === 'object' ? powerData : null;
  let curPowerErr = powerErr;

  const cf = general?.cpufreq && typeof general.cpufreq === 'object' ? general.cpufreq : {};
  const safeMax = Math.min(CPU_MAX, Number(cf.safe_max_khz || (general?.cpu_opp_max_mhz || 1200) * 1000) || CPU_MAX);
  const fSet = new Set();
  for (const f of Array.isArray(cf.available_freqs_khz) ? cf.available_freqs_khz : []) {
    const n = +f;
    if (Number.isFinite(n) && n > 0 && n <= safeMax) fSet.add(Math.round(n));
  }
  if (!fSet.size) {
    for (const f of DEF_F) if (f <= safeMax) fSet.add(f);
  }
  const freqs = [...fSet].sort((a, b) => a - b);
  const lowF = freqs[0] || 500000;
  const ecoF = freqs.includes(688128) ? 688128 : freqs[1] || lowF;
  const hiF = freqs[freqs.length - 1] || safeMax;

  const govs = (Array.isArray(cf.available_governors) ? cf.available_governors : [])
    .map((x) => String(x || '').trim().toLowerCase())
    .filter(Boolean);
  const hasG = (x) => !govs.length || govs.includes(x);
  const hasPs = govs.includes('powersave');
  const autoG = hasG('schedutil') ? 'schedutil' : hasG('ondemand') ? 'ondemand' : govs[0] || 'schedutil';
  const ecoMax = hasPs ? hiF : ecoF;

  const cfg0 = curPower?.config && typeof curPower.config === 'object' ? curPower.config : {};
  const live0 = curPower?.live && typeof curPower.live === 'object' ? curPower.live : {};
  const caps0 = curPower?.capabilities && typeof curPower.capabilities === 'object' ? curPower.capabilities : {};

  const curK0 = Number(cf.cur_freq_khz || 0) || (general?.cpu_cur_mhz != null ? +general.cpu_cur_mhz * 1000 : 0);
  const curG0 = String(cf.governor || cf.saved_governor || live0.cpu_governor || '').trim().toLowerCase();
  const iMin = nearestFreq(freqs, Number(cf.saved_min_khz || cf.min_freq_khz || lowF));
  const iMax = Math.max(iMin, nearestFreq(freqs, Number(cf.saved_max_khz || cf.max_freq_khz || hiF)));

  const modes = [
    { id: 'perf', g: hasG('performance') ? 'performance' : autoG, l: '满速性能', mn: nearestFreq(freqs, 688128), mx: hiF },
    { id: 'auto', g: autoG, l: '智能调频', mn: nearestFreq(freqs, 500000), mx: hiF },
    { id: 'eco', g: hasPs ? 'powersave' : autoG, l: '低功耗节能', mn: lowF, mx: ecoMax },
  ];
  const STD_GOVS = new Set(['performance', 'schedutil', 'ondemand', 'powersave']);
  const detMode = (lowPower, gv, mx) => {
    if (lowPower) return 'eco';
    if (gv === 'performance') return 'perf';
    if (gv === 'powersave') return 'eco';
    if (gv && !STD_GOVS.has(gv)) return 'custom';
    if ((gv === 'schedutil' || gv === 'ondemand') && !hasPs && +mx <= ecoMax) return 'eco';
    return 'auto';
  };

  let actId = detMode(Boolean(cfg0.low_power_mode), curG0, iMax);
  // Preserve non-standard governor (e.g. userspace/conservative) until user explicitly picks a preset
  let selG = actId === 'custom' ? curG0 : (modes.find((m) => m.id === actId)?.g || curG0 || autoG);
  let dirty = false;
  let busy = false;

  const cpuDis = locked || Boolean(genErr);
  const hasPower = Boolean(curPower);
  const eeeSupported = caps0.lan_eee_supported === true;
  const downspeedSupported = caps0.lan_downspeed_supported === true;
  const wifiSupported = caps0.wifi_sleep_supported !== false;
  const cpufreqSupported = caps0.cpufreq_supported !== false;

  const mnS = renderSelect(
    freqs.map((f) => [f, fmtMhz(f)]),
    iMin,
    { class: 'select mono', disabled: cpuDis, 'aria-label': '最低运行频率' }
  );
  const mxS = renderSelect(
    freqs.map((f) => [f, f === hiF ? `${fmtMhz(f)}（安全上限）` : fmtMhz(f)]),
    iMax,
    { class: 'select mono', disabled: cpuDis, 'aria-label': '最高运行频率' }
  );

  const segMap = new Map();
  const modeHint = h('span', { class: 'hint' });
  const syncModeUi = () => {
    for (const [id, b] of segMap) {
      b.setAttribute('aria-pressed', String(actId === id));
      b.className = `subtab${actId === id ? ' active' : ''}`;
      b.disabled = locked || busy || (Boolean(genErr) && !hasPower);
    }
    modeHint.textContent =
      actId === 'perf'
        ? '锁定高性能调频，优先保障多线满速转发、Wi-Fi 7 高吞吐与低抖动响应。'
        : actId === 'eco'
          ? '开启低功耗节能策略，自动降低空闲主频并联动网口节能以降低待机温升。'
          : actId === 'custom'
            ? `当前保留自定义调频策略（${fmtGovLabel(selG)}），点击上方预设可切换性能模式。`
            : '根据实时负载动态升降主频，兼顾日常满速响应与空闲功耗。';
  };

  const modeSeg = h(
    'div',
    { role: 'group', 'aria-label': '性能与能效模式', class: 'subtabs sym-subtabs cpu-presets' },
    ...modes.map((m) => {
      const b = h(
        'button',
        {
          type: 'button',
          onClick: () => {
            if (locked || busy) return;
            actId = m.id;
            selG = m.g;
            mnS.value = String(m.mn);
            mxS.value = String(Math.max(m.mn, m.mx));
            dirty = true;
            syncModeUi();
          },
        },
        m.l
      );
      segMap.set(m.id, b);
      return b;
    })
  );

  mnS.addEventListener('change', () => {
    if (+mnS.value > +mxS.value) mxS.value = mnS.value;
    dirty = true;
  });
  mxS.addEventListener('change', () => {
    if (+mxS.value < +mnS.value) mnS.value = mxS.value;
    dirty = true;
  });

  const eeeSw = h('input', {
    type: 'checkbox',
    class: 'apple-switch',
    role: 'switch',
    checked: Boolean(cfg0.lan_eee_enabled),
    disabled: locked || !hasPower || !eeeSupported,
    'aria-label': '网口绿色以太网 EEE',
  });
  eeeSw.checked = Boolean(cfg0.lan_eee_enabled);

  const downspeedSw = h('input', {
    type: 'checkbox',
    class: 'apple-switch',
    role: 'switch',
    checked: Boolean(cfg0.lan_downspeed_1g) && downspeedSupported,
    disabled: locked || !hasPower || !downspeedSupported,
    'aria-label': '2.5G 网口降速 1G 节能',
  });
  downspeedSw.checked = Boolean(cfg0.lan_downspeed_1g) && downspeedSupported;

  const wifiSleepSw = h('input', {
    type: 'checkbox',
    class: 'apple-switch',
    role: 'switch',
    checked: Boolean(cfg0.wifi_sleep_enabled) && wifiSupported,
    disabled: locked || !hasPower || !wifiSupported,
    'aria-label': 'Wi-Fi 定时休眠开关',
  });
  wifiSleepSw.checked = Boolean(cfg0.wifi_sleep_enabled) && wifiSupported;

  const startIn = h('input', {
    class: 'input mono',
    type: 'time',
    value: cfg0.wifi_sleep_start || '23:00',
    'aria-label': 'Wi-Fi 休眠开始时间',
  });
  startIn.value = cfg0.wifi_sleep_start || '23:00';

  const endIn = h('input', {
    class: 'input mono',
    type: 'time',
    value: cfg0.wifi_sleep_end || '07:00',
    'aria-label': 'Wi-Fi 唤醒结束时间',
  });
  endIn.value = cfg0.wifi_sleep_end || '07:00';

  const syncSleepInputs = () => {
    const off = locked || busy || !hasPower || !wifiSupported || !wifiSleepSw.checked;
    startIn.disabled = off;
    endIn.disabled = off;
  };
  syncSleepInputs();
  syncModeUi();

  for (const el of [eeeSw, downspeedSw, wifiSleepSw]) {
    el.addEventListener('change', () => {
      dirty = true;
      syncSleepInputs();
    });
  }
  for (const el of [startIn, endIn]) {
    el.addEventListener('input', () => { dirty = true; });
    el.addEventListener('change', () => { dirty = true; });
  }

  let lastKhz = curK0;
  let lastGov = curG0;
  let lastTemp = general?.soc_temp_millic;
  let lastLoad = general?.loadavg || '';

  const initTempTxt = lastTemp != null ? `${(+lastTemp / 1000).toFixed(1)} °C` : '--';
  const liveBdg = renderBadge(lastGov === 'performance' ? 'ok' : actId === 'eco' ? 'info' : 'info', `${lastKhz > 0 ? fmtMhz(lastKhz) : '--'} · ${fmtGovLabel(lastGov)}`);
  const freqValEl = h('strong', { class: 'mono t-sub' }, `${lastKhz > 0 ? fmtMhz(lastKhz) : '--'} · ${fmtGovLabel(lastGov)}`);
  const tempValEl = h('strong', { class: 'mono t-sub' }, `${initTempTxt} · ${lastLoad || '--'}`);

  const errHost = h('div', { class: 'stack' });
  const receiptsHost = h('div', { class: 'stack' });
  const capBadgesHost = h('div', { class: 'row', style: { gap: '6px', flexWrap: 'wrap' } });
  const portsHost = h('div', null);

  function renderDynamicBits() {
    const live = curPower?.live && typeof curPower.live === 'object' ? curPower.live : {};
    const caps = curPower?.capabilities && typeof curPower.capabilities === 'object' ? curPower.capabilities : {};
    const warns = Array.isArray(curPower?.warnings) ? curPower.warnings : [];
    const lanPorts = Array.isArray(live.lan_ports) ? live.lan_ports : [];

    clearEl(capBadgesHost);
    capBadgesHost.appendChild(renderBadge(caps.lan_eee_supported ? 'ok' : 'muted', caps.lan_eee_supported ? '网口 EEE 可用' : '网口 EEE 驱动未支持'));
    capBadgesHost.appendChild(renderBadge(caps.lan_downspeed_supported ? 'info' : 'muted', caps.lan_downspeed_supported ? '支持 2.5G 降速 1G' : '无 2.5G 可降速口'));
    capBadgesHost.appendChild(renderBadge(
      caps.wifi_sleep_supported !== false ? (live.wifi_sleep_cron_installed ? 'ok' : 'info') : 'muted',
      caps.wifi_sleep_supported !== false ? (live.wifi_sleep_cron_installed ? 'Wi-Fi 定时休眠已就绪' : 'Wi-Fi 休眠待启用') : '无 Wi-Fi 模块'
    ));

    clearEl(portsHost);
    if (warns.length) {
      for (const w of warns) portsHost.appendChild(renderAlert('warn', '硬件能力提示', w));
    }
    const tbl = buildPortsTable(lanPorts);
    if (tbl) portsHost.appendChild(tbl);
  }
  if (hasPower) renderDynamicBits();

  function patchLive(nextG) {
    if (!nextG || typeof nextG !== 'object') return;
    if ('cpufreq' in nextG || 'cpu_cur_mhz' in nextG) {
      const ncf = nextG.cpufreq && typeof nextG.cpufreq === 'object' ? nextG.cpufreq : {};
      const nk = Number(ncf.cur_freq_khz || 0) || (nextG.cpu_cur_mhz != null ? +nextG.cpu_cur_mhz * 1000 : 0);
      const ng = String(ncf.governor || ncf.saved_governor || '').trim().toLowerCase();
      if (nk > 0 || ncf.cur_freq_khz != null || nextG.cpu_cur_mhz != null) lastKhz = nk;
      if (ng || ncf.governor != null || ncf.saved_governor != null) lastGov = ng;
      const freqTxt = `${lastKhz > 0 ? fmtMhz(lastKhz) : '--'} · ${fmtGovLabel(lastGov)}`;
      liveBdg.className = `badge badge-${lastGov === 'performance' ? 'ok' : 'info'}`;
      liveBdg.textContent = freqTxt;
      freqValEl.textContent = freqTxt;
    }
    if ('soc_temp_millic' in nextG) lastTemp = nextG.soc_temp_millic;
    if ('loadavg' in nextG) lastLoad = nextG.loadavg || '';
    if ('soc_temp_millic' in nextG || 'loadavg' in nextG) {
      const nt = lastTemp != null ? `${(+lastTemp / 1000).toFixed(1)} °C` : '--';
      tempValEl.textContent = `${nt} · ${lastLoad || '--'}`;
    }
  }

  const saveBtn = renderButton(
    '保存性能与能效设置',
    'btn-sm btn-primary',
    async () => {
      if (locked || busy) return;
      clearEl(errHost);
      const mn = +mnS.value;
      const mx = +mxS.value;
      if (!genErr && (!Number.isFinite(mn) || !Number.isFinite(mx) || mn <= 0 || mn > mx || mx > safeMax)) {
        errHost.appendChild(renderAlert('warn', '频率范围无效', `请确保最低频率不超过最高频率（上限 ${fmtMhz(safeMax)}）。`));
        return;
      }
      const startVal = String(startIn.value || '').trim();
      const endVal = String(endIn.value || '').trim();
      if (hasPower) {
        if (!HHMM_RE.test(startVal) || !HHMM_RE.test(endVal)) {
          errHost.appendChild(renderAlert('warn', '时间格式无效', '请使用 24 小时制 HH:MM（例如 23:00 与 07:00）。'));
          return;
        }
        if (wifiSleepSw.checked && startVal === endVal) {
          errHost.appendChild(renderAlert('warn', '休眠时段无效', 'Wi-Fi 休眠开始时间与唤醒时间不能相同。'));
          return;
        }
      }

      busy = true;
      saveBtn.disabled = true;
      saveBtn.textContent = '应用中…';
      syncModeUi();
      syncSleepInputs();
      let powerSaved = false;
      let savedWarnings = [];
      try {
        if (hasPower) {
          const pRes = await ctx.api.post('/api/system/power-save', {
            low_power_mode: actId === 'eco',
            ...(eeeSupported ? { lan_eee_enabled: Boolean(eeeSw.checked) } : {}),
            lan_downspeed_1g: downspeedSupported ? Boolean(downspeedSw.checked) : false,
            wifi_sleep_enabled: Boolean(wifiSleepSw.checked),
            wifi_sleep_start: startVal,
            wifi_sleep_end: endVal,
          }, WRITE_TIMEOUT);
          powerSaved = true;
          if (pRes && typeof pRes === 'object') {
            if (pRes.config || pRes.live) curPower = { ...curPower, ...pRes };
            savedWarnings = Array.isArray(pRes.warnings) ? pRes.warnings : [];
          }
        }
        if (!genErr && cpufreqSupported) {
          const gRes = await ctx.api.post('/api/system/general', {
            action: 'set_cpufreq',
            governor: selG,
            min_freq_khz: mn,
            max_freq_khz: mx,
          }, WRITE_TIMEOUT);
          if (gRes?.cpufreq) patchLive(gRes);
          else patchLive({ cpufreq: { governor: selG, cur_freq_khz: lastKhz } });
        }
        if (hasPower) {
          try {
            const latestP = await ctx.api.get('/api/system/power-save', WRITE_TIMEOUT);
            if (latestP && typeof latestP === 'object') curPower = latestP;
          } catch (_) {}
          renderDynamicBits();
        }
        clearEl(receiptsHost);
        if (savedWarnings.length) {
          for (const w of savedWarnings) receiptsHost.appendChild(renderAlert('warn', '保存时的硬件提示', w));
          receiptsHost.appendChild(renderButton('关闭提示', 'btn-sm', () => clearEl(receiptsHost)));
        }
        dirty = false;
        ctx.store?.toast?.(
          savedWarnings.length ? `性能与能效设置已保存（${savedWarnings.length} 项硬件提示）` : '性能与能效设置已保存',
          savedWarnings.length ? 'warn' : 'ok'
        );
      } catch (e) {
        if (hasPower && powerSaved) {
          try {
            const latestP = await ctx.api.get('/api/system/power-save', WRITE_TIMEOUT);
            if (latestP && typeof latestP === 'object') curPower = latestP;
          } catch (_) {}
          renderDynamicBits();
        }
        errHost.appendChild(renderAlert('danger', '保存性能与能效设置失败', String(e?.message || e)));
        ctx.store?.toast?.(`保存失败：${String(e?.message || e)}`, 'danger');
      } finally {
        busy = false;
        if (saveBtn.isConnected !== false) {
          saveBtn.disabled = locked || (Boolean(genErr) && !hasPower);
          saveBtn.textContent = '保存性能与能效设置';
        }
        syncModeUi();
        syncSleepInputs();
      }
    },
    { disabled: locked || (Boolean(genErr) && !hasPower) }
  );

  const freqDisclosure = h(
    'details',
    { class: 'adv-disclosure' },
    h('summary', null, '处理器频率上下限微调'),
    h(
      'div',
      { class: 'stack', style: { gap: '10px', paddingTop: '10px' } },
      h('div', { class: 'grid-2' }, renderField('最低运行频率', mnS), renderField(`最高运行频率（上限 ${fmtMhz(safeMax)}）`, mxS))
    )
  );

  const card = renderCard(
    h(
      'div',
      { class: 'spread', style: { width: '100%' } },
      h('div', { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } }, h('h3', null, '处理器性能与硬件能效'), liveBdg),
      saveBtn
    ),
    h(
      'div',
      { class: 'stack', style: { gap: '14px' } },
      errHost,
      curPowerErr
        ? renderAlert(
            'warn',
            '部分节能扩展信息未加载',
            h('div', { class: 'stack', style: { gap: '8px' } }, h('span', null, curPowerErr), onReload ? renderButton('重试读取', 'btn-sm', onReload) : null)
          )
        : null,
      receiptsHost,
      h(
        'div',
        { class: 'grid-2' },
        h('div', { class: 'metric-cell' }, h('span', { class: 't-caption t-muted' }, '当前主频与调度策略'), freqValEl, h('span', { class: 'hint' }, `长期稳定安全上限 ${fmtMhz(safeMax)}`)),
        h('div', { class: 'metric-cell' }, h('span', { class: 't-caption t-muted' }, '处理器温度与平均负载'), tempValEl, h('span', { class: 'hint' }, '1 分钟 / 5 分钟 / 15 分钟系统负载'))
      ),
      h('div', { class: 'stack', style: { gap: '8px' } }, modeSeg, modeHint),
      freqDisclosure,
      hasPower ? capBadgesHost : null,
      hasPower
        ? h(
            'div',
            { class: 'grid-2', style: { gap: '10px' } },
            renderSwitchRow(
              '网口绿色以太网 (EEE)',
              eeeSupported ? '空闲时降低物理电口收发功耗（不支持的端口将跳过）' : '当前驱动未报告支持 EEE 的网口，开关已停用',
              eeeSw
            ),
            renderSwitchRow(
              '2.5G 网口降速 1G 节能',
              downspeedSupported ? '将 2.5G 电口协商上限限制为 1000M 以降低高负载温升与功耗' : '当前设备未检出支持降速的 2.5G 物理电口',
              downspeedSw
            )
          )
        : null,
      hasPower
        ? h(
            'div',
            { class: 'soft-panel stack', style: { gap: '10px' } },
            renderSwitchRow(
              'Wi-Fi 定时休眠',
              wifiSupported ? '按设定时段自动关闭与恢复无线射频，不影响其他计划任务' : '当前设备未检出 Wi-Fi 无线模块',
              wifiSleepSw
            ),
            h(
              'div',
              { class: 'grid-2' },
              renderField('Wi-Fi 每日休眠开始 (HH:MM)', startIn, '定时关闭无线射频'),
              renderField('Wi-Fi 每日唤醒恢复 (HH:MM)', endIn, '定时恢复无线射频')
            )
          )
        : null,
      portsHost
    )
  );

  const host = h('div', { class: 'stack', 'data-oem-card': 'power-save' }, card);
  host._patchLive = patchLive;
  host._sseBusy = () => busy || dirty;
  return { el: host, patchLive, isBusy: () => busy || dirty };
}

/**
 * Standalone Power Saving card (`GET/POST /api/system/power-save`) retained for direct callers and unit tests.
 */
export async function renderPowerSaveCard(ctx) {
  const host = h('div', { class: 'stack', 'data-oem-card': 'power-save' });
  const dis = isReplay(ctx);
  const receipts = h('div', { class: 'stack' });

  async function load() {
    let data;
    try {
      data = await ctx.api.get('/api/system/power-save');
    } catch (e) {
      clearEl(host);
      host.appendChild(receipts);
      host.appendChild(renderCard(
        h('div', { class: 'spread', style: { width: '100%' } },
          h('div', { class: 'row', style: { gap: '8px' } }, h('h3', null, '节能配置'), renderBadge('danger', '读取失败')),
          renderButton('重试', 'btn-sm', load)
        ),
        renderAlert('danger', '读取节能配置失败', String(e?.message || e))
      ));
      return;
    }

    const d = data && typeof data === 'object' ? data : {};
    const cfg = d.config && typeof d.config === 'object' ? d.config : {};
    const live = d.live && typeof d.live === 'object' ? d.live : {};
    const caps = d.capabilities && typeof d.capabilities === 'object' ? d.capabilities : {};
    const warnings = Array.isArray(d.warnings) ? d.warnings : [];
    const lanPorts = Array.isArray(live.lan_ports) ? live.lan_ports : [];

    const wifiSupported = caps.wifi_sleep_supported !== false;
    const eeeSupported = caps.lan_eee_supported === true;
    const downspeedSupported = caps.lan_downspeed_supported === true;
    const cpufreqSupported = caps.cpufreq_supported === true;

    const lowPowerSw = h('input', {
      type: 'checkbox',
      class: 'apple-switch',
      role: 'switch',
      checked: Boolean(cfg.low_power_mode),
      disabled: dis,
      'aria-label': '全局低功耗模式',
    });
    lowPowerSw.checked = Boolean(cfg.low_power_mode);

    const eeeSw = h('input', {
      type: 'checkbox',
      class: 'apple-switch',
      role: 'switch',
      checked: Boolean(cfg.lan_eee_enabled),
      disabled: dis || !eeeSupported,
      'aria-label': '网口绿色以太网 EEE',
    });
    eeeSw.checked = Boolean(cfg.lan_eee_enabled);

    const downspeedSw = h('input', {
      type: 'checkbox',
      class: 'apple-switch',
      role: 'switch',
      checked: Boolean(cfg.lan_downspeed_1g) && downspeedSupported,
      disabled: dis || !downspeedSupported,
      'aria-label': '2.5G 网口降速 1G 节能',
    });
    downspeedSw.checked = Boolean(cfg.lan_downspeed_1g) && downspeedSupported;

    const wifiSleepSw = h('input', {
      type: 'checkbox',
      class: 'apple-switch',
      role: 'switch',
      checked: Boolean(cfg.wifi_sleep_enabled) && wifiSupported,
      disabled: dis || !wifiSupported,
      'aria-label': 'Wi-Fi 定时休眠开关',
    });
    wifiSleepSw.checked = Boolean(cfg.wifi_sleep_enabled) && wifiSupported;

    const startIn = h('input', {
      class: 'input mono',
      type: 'time',
      value: cfg.wifi_sleep_start || '23:00',
      disabled: dis || !wifiSupported || !wifiSleepSw.checked,
      'aria-label': 'Wi-Fi 休眠开始时间',
    });
    startIn.value = cfg.wifi_sleep_start || '23:00';

    const endIn = h('input', {
      class: 'input mono',
      type: 'time',
      value: cfg.wifi_sleep_end || '07:00',
      disabled: dis || !wifiSupported || !wifiSleepSw.checked,
      'aria-label': 'Wi-Fi 唤醒结束时间',
    });
    endIn.value = cfg.wifi_sleep_end || '07:00';

    const syncSleepInputs = () => {
      const off = dis || !wifiSupported || !wifiSleepSw.checked;
      startIn.disabled = off;
      endIn.disabled = off;
    };
    wifiSleepSw.addEventListener('change', syncSleepInputs);

    const errHost = h('div', null);
    let busyStandalone = false;
    const saveBtn = renderButton('保存节能配置', 'btn-sm btn-primary', async () => {
      if (dis || busyStandalone) return;
      clearEl(errHost);
      const startVal = String(startIn.value || '').trim();
      const endVal = String(endIn.value || '').trim();
      if (!HHMM_RE.test(startVal) || !HHMM_RE.test(endVal)) {
        errHost.appendChild(renderAlert('warn', '时间格式无效', '请使用 24 小时制 HH:MM（例如 23:00 与 07:00）。'));
        return;
      }
      if (wifiSleepSw.checked && startVal === endVal) {
        errHost.appendChild(renderAlert('warn', '休眠时段无效', 'Wi-Fi 休眠开始时间与唤醒时间不能相同。'));
        return;
      }

      busyStandalone = true;
      saveBtn.disabled = true;
      saveBtn.textContent = '应用中…';
      try {
        const res = await ctx.api.post('/api/system/power-save', {
          low_power_mode: Boolean(lowPowerSw.checked),
          ...(eeeSupported ? { lan_eee_enabled: Boolean(eeeSw.checked) } : {}),
          lan_downspeed_1g: downspeedSupported ? Boolean(downspeedSw.checked) : false,
          wifi_sleep_enabled: Boolean(wifiSleepSw.checked),
          wifi_sleep_start: startVal,
          wifi_sleep_end: endVal,
        }, WRITE_TIMEOUT);
        const savedWarnings = Array.isArray(res?.warnings) ? res.warnings : [];
        const warnCount = savedWarnings.length;
        clearEl(receipts);
        if (warnCount) {
          for (const w of savedWarnings) receipts.appendChild(renderAlert('warn', '保存时的硬件提示', w));
          receipts.appendChild(renderButton('关闭提示', 'btn-sm', () => clearEl(receipts)));
        }
        ctx.store?.toast?.(
          warnCount ? `节能配置已保存（${warnCount} 项硬件能力提示）` : '节能配置已保存',
          warnCount ? 'warn' : 'ok'
        );
        await load();
      } catch (e) {
        clearEl(errHost);
        errHost.appendChild(renderAlert('danger', '保存节能配置失败', String(e?.message || e)));
      } finally {
        busyStandalone = false;
        if (saveBtn.isConnected !== false) {
          saveBtn.disabled = dis;
          saveBtn.textContent = '保存节能配置';
        }
      }
    }, { disabled: dis });

    const capBadges = h('div', { class: 'row', style: { gap: '6px', flexWrap: 'wrap' } },
      renderBadge(cpufreqSupported ? 'ok' : 'muted', cpufreqSupported ? `CPU ${fmtGovLabel(live.cpu_governor)}` : 'CPU 调频不可用'),
      renderBadge(eeeSupported ? 'ok' : 'muted', eeeSupported ? '网口 EEE 可用' : '网口 EEE 驱动未支持'),
      renderBadge(downspeedSupported ? 'info' : 'muted', downspeedSupported ? '支持 2.5G 降速 1G' : '无 2.5G 可降速口'),
      renderBadge(wifiSupported ? (live.wifi_sleep_cron_installed ? 'ok' : 'info') : 'muted',
        wifiSupported ? (live.wifi_sleep_cron_installed ? 'Wi-Fi 休眠定时已安装' : 'Wi-Fi 休眠待启用') : '无 Wi-Fi 模块')
    );

    const portsTable = buildPortsTable(lanPorts);

    clearEl(host);
    host.appendChild(renderCard(
      h('div', { class: 'spread', style: { width: '100%' } },
        h('div', { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } },
          h('h3', null, '节能配置（低功耗 / 网口 EEE / Wi-Fi 定时休眠）'),
          renderBadge(cfg.low_power_mode ? 'ok' : 'muted', cfg.low_power_mode ? '低功耗运行' : '标准性能')
        ),
        saveBtn
      ),
      h('div', { class: 'stack', style: { gap: '12px' } },
        errHost,
        capBadges,
        receipts,
        ...warnings.map((w) => renderAlert('warn', '硬件能力提示', w)),
        h('div', { class: 'grid-2', style: { gap: '10px' } },
          renderSwitchRow(
            '全局低功耗模式',
            eeeSupported ? '联动切换 CPU 动态节能调频与网口 EEE 节能' : '切换 CPU 动态节能调频，网口 EEE 状态不可核验',
            lowPowerSw
          ),
          renderSwitchRow(
            '网口绿色以太网 (EEE)',
            eeeSupported ? '空闲时降低物理电口收发功耗（不支持的端口将跳过）' : '当前驱动未报告支持 EEE 的网口，独立开关已停用',
            eeeSw
          ),
          renderSwitchRow(
            '2.5G 网口降速 1G 节能',
            downspeedSupported ? '将 2.5G 电口协商上限限制为 1000M 以降低高负载温升与功耗' : '当前设备未检出支持降速的 2.5G 物理电口',
            downspeedSw
          ),
          renderSwitchRow(
            'Wi-Fi 定时休眠',
            wifiSupported
              ? '按设定时段自动关闭与恢复无线射频，不影响其他计划任务'
              : '当前设备未检出 Wi-Fi 无线模块',
            wifiSleepSw
          )
        ),
        h('div', { class: 'grid-2' },
          renderField('Wi-Fi 每日休眠开始 (HH:MM)', startIn, '定时关闭无线射频'),
          renderField('Wi-Fi 每日唤醒恢复 (HH:MM)', endIn, '定时恢复无线射频')
        ),
        portsTable
      )
    ));
  }

  await load();
  return host;
}

export function mountPowerSaveCard(ctx) {
  const box = h('div', { class: 'stack', 'data-oem-extras': 'power-save' });
  let disposed = false;
  box._cleanup = () => { disposed = true; };

  renderPowerSaveCard(ctx).then((card) => {
    if (disposed || !card) return;
    clearEl(box);
    box.appendChild(card);
  }).catch(() => {});

  return box;
}
