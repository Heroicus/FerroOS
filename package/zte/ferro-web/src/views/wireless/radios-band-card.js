// SPDX-License-Identifier: GPL-2.0-only
// FerroOS Wi-Fi 7 Radios — Per-Band 2.4G / 5G Config Cards, TX Power & Airtime Spectrum

import {
  h,
  patchChildren,
  renderPasswordToggle,
  renderAlert,
  renderBadge,
  renderCard,
} from '../../lib/ui-kit.js';
import {
  POWER_PRESETS,
  presetForTxpower,
  validateDbmValue,
  formatDbmLabel,
  maxTxpowerDbm,
} from './wifi-smart.js';
import {
  COUNTRY_OPTIONS,
  ENC_OPTIONS,
  ENC_SHORT,
  HTMODE_2G,
  HTMODE_5G,
  buildSel,
  ch2gOpts,
  ch5gOpts,
  checkWirelessSave,
  dot,
  fix2gCh,
  fix5gCh,
  fld,
  fmtLive,
  pwdWrap,
  row,
  secRef,
  setOpts,
  unknownChannel,
  utf8Len,
} from './radios-helpers.js';

export function buildTxPower(raw, dis, { band = '', liveDbm = null, getMaxDbm = null, onChanged = null } = {}) {
  const readCap = () => {
    const c = typeof getMaxDbm === 'function' ? Number(getMaxDbm()) : (band === '2g' ? 26 : 28);
    return Number.isFinite(c) ? Math.max(1, Math.min(28, Math.round(c))) : (band === '2g' ? 26 : 28);
  };
  let curMax = readCap();
  const clean = String(raw ?? 'auto').trim().toLowerCase() || 'auto';
  let curPreset = presetForTxpower(clean);
  let curVal = clean;
  if (curVal !== 'auto' && Number.isFinite(Number(curVal)) && Number(curVal) > curMax) {
    curVal = String(curMax);
    curPreset = presetForTxpower(curVal);
  }
  const initNum = curVal === 'auto' ? curMax : Math.min(curMax, Math.max(1, Math.round(Number(curVal) || curMax)));
  const r = {};

  const badgeEl = h('span', {
    ref: (el) => { r.badge = el; },
    class: 'badge badge-muted mono',
  }, formatDbmLabel(curVal, liveDbm, curMax));

  const customInLbl = h('label', { ref: (el) => { r.customInLbl = el; } }, `精确功率 (1–${curMax} dBm)`);
  const customRngLbl = h('label', { ref: (el) => { r.customRngLbl = el; } }, `滑动微调 (1 ← → ${curMax})`);

  const customIn = h('input', {
    ref: (el) => { r.customIn = el; },
    class: 'input mono',
    type: 'number',
    min: 1,
    max: curMax,
    step: 1,
    disabled: dis,
    placeholder: `1–${curMax} dBm`,
    value: String(initNum),
    'aria-label': `${band ? `${band.toUpperCase()} ` : ''}自定义发射功率 (dBm)`,
    onInput: () => {
      const inp = r.customIn || customIn;
      const rng = r.customRange || customRange;
      curMax = readCap();
      curPreset = 'custom';
      curVal = String(inp.value).trim();
      const n = Number(curVal);
      if (Number.isFinite(n) && n >= 1 && n <= curMax) rng.value = String(Math.round(n));
      sync();
      onChanged?.();
    },
  });
  const customRange = h('input', {
    ref: (el) => { r.customRange = el; },
    type: 'range',
    min: 1,
    max: curMax,
    step: 1,
    disabled: dis,
    value: String(initNum),
    style: { width: '100%', accentColor: 'var(--blue)' },
    onInput: () => {
      const inp = r.customIn || customIn;
      const rng = r.customRange || customRange;
      curMax = readCap();
      curPreset = 'custom';
      curVal = String(rng.value);
      inp.value = curVal;
      sync();
      onChanged?.();
    },
  });

  const customWrap = h('div', {
    ref: (el) => { r.customWrap = el; },
    class: 'grid-2',
    style: { display: curPreset === 'custom' ? 'grid' : 'none', alignItems: 'end', marginTop: '6px' },
  },
  h('div', { class: 'field' }, customInLbl, customIn),
  h('div', { class: 'field' }, customRngLbl, customRange));

  const pillRefs = [];
  const sync = () => {
    curMax = readCap();
    const bEl = r.badge || badgeEl;
    const cw = r.customWrap || customWrap;
    const inp = r.customIn || customIn;
    const rng = r.customRange || customRange;
    const inLbl = r.customInLbl || customInLbl;
    const rngLbl = r.customRngLbl || customRngLbl;
    inp.max = String(curMax);
    inp.placeholder = `1–${curMax} dBm`;
    rng.max = String(curMax);
    inLbl.textContent = `精确功率 (1–${curMax} dBm)`;
    rngLbl.textContent = `滑动微调 (1 ← → ${curMax})`;
    bEl.textContent = formatDbmLabel(curVal, liveDbm, curMax);
    cw.style.display = curPreset === 'custom' ? 'grid' : 'none';
    for (const item of pillRefs) {
      const btn = item.live || item.btn;
      const hit = item.id === curPreset;
      const overCap = item.dbm != null && item.dbm > curMax;
      btn.disabled = dis || overCap;
      btn.title = overCap ? `当前地区与信道上限为 ${curMax} dBm` : item.desc;
      btn.className = `scenario-pill${hit ? ' active' : ''}`;
      btn.setAttribute('aria-pressed', String(hit));
    }
  };

  const pillsBar = h('div', { class: 'scenario-pills', role: 'group', 'aria-label': '发射功率档位' },
    ...POWER_PRESETS.map((p) => {
      const overCap = p.dbm != null && p.dbm > curMax;
      const entry = { id: p.id, dbm: p.dbm, desc: p.desc, btn: null, live: null };
      const btn = h('button', {
        ref: (el) => { entry.live = el; },
        type: 'button',
        class: `scenario-pill${curPreset === p.id ? ' active' : ''}`,
        disabled: dis || overCap,
        'data-band-preset': band ? `${band}:${p.id}` : p.id,
        'aria-pressed': String(curPreset === p.id),
        title: overCap ? `当前地区与信道上限为 ${curMax} dBm` : p.desc,
        onClick: () => {
          curMax = readCap();
          if (dis || (p.dbm != null && p.dbm > curMax)) return;
          curPreset = p.id;
          if (p.id === 'custom') {
            const inp = r.customIn || customIn;
            const n = Math.min(curMax, Math.max(1, Math.round(Number(inp.value) || curMax)));
            inp.value = String(n);
            (r.customRange || customRange).value = String(n);
            curVal = String(n);
          } else {
            curVal = p.txpower;
            if (p.dbm != null) {
              (r.customIn || customIn).value = String(p.dbm);
              (r.customRange || customRange).value = String(p.dbm);
            }
          }
          sync();
          onChanged?.();
        },
      }, p.shortLabel);
      entry.btn = btn;
      pillRefs.push(entry);
      return btn;
    }));

  const el = h('div', { class: 'field' },
    h('div', { class: 'spread' }, h('label', null, '发射功率'), badgeEl),
    pillsBar,
    customWrap);

  return {
    el,
    syncLimit() {
      const nextMax = readCap();
      curMax = nextMax;
      const inp = r.customIn || customIn;
      const rng = r.customRange || customRange;
      if (curVal !== 'auto' && Number.isFinite(Number(curVal)) && Number(curVal) > nextMax) {
        curVal = String(nextMax);
        curPreset = presetForTxpower(curVal);
        inp.value = curVal;
        rng.value = curVal;
      } else if (Number.isFinite(Number(inp.value)) && Number(inp.value) > nextMax) {
        inp.value = String(nextMax);
        rng.value = String(nextMax);
      }
      sync();
    },
    read() {
      const cap = readCap();
      if (curPreset !== 'custom') {
        if (!curVal || curVal === 'auto') return { ok: true, value: 'auto' };
        const n = Number(curVal);
        return { ok: true, value: String(Number.isFinite(n) ? Math.min(cap, Math.max(1, Math.round(n))) : cap) };
      }
      const curIn = r.customIn || customIn;
      return validateDbmValue(curIn.value, cap);
    },
  };
}

export function renderBandCard(ctx, {
  bandKey,
  radio,
  pSsid,
  radio5g,
  radio2g,
  wifi7Supported,
  isReplay,
  ssidFailed,
  dirty,
  bandGrid,
  edits,
  changed,
  channels,
  chHooks,
  getRepaintSpectrum,
  onSubmitStart,
  onSubmitEnd,
  isDisposed,
  isConnected,
  clearTransientErr,
  scheduleSimpleRefresh,
}) {
  const is5g = bandKey === '5g';
  if (dirty.has(bandKey)) return bandGrid.children[is5g ? 0 : 1];
  const ht2Opts = wifi7Supported ? HTMODE_2G : HTMODE_2G.filter(([v]) => !v.startsWith('EHT'));
  const ht5Opts = wifi7Supported ? HTMODE_5G : HTMODE_5G.filter(([v]) => !v.startsWith('EHT'));
  const title = is5g ? '5 GHz 独立无线网络' : '2.4 GHz 独立无线网络';
  const initC = radio?.country || radio5g?.country || radio2g?.country || 'CN';
  const initHt = radio?.htmode || (is5g ? (wifi7Supported ? 'EHT160' : 'HE160') : (wifi7Supported ? 'EHT40' : 'HE40'));
  const san = is5g ? fix5gCh(radio?.channel, initHt, initC) : fix2gCh(radio?.channel, initC);
  const br = {};

  const bandHintFor = (reason, htVal, adjusted = false) => {
    const is40 = !is5g && /40[+-]?$/.test(String(htVal || ''));
    const noscan = is40 ? '2.4G 40 MHz 已开启频宽保持，避免受邻近信号干扰自动降回 20 MHz。' : '';
    const text = [reason, noscan].filter(Boolean).join(' ');
    const color = adjusted || reason ? 'var(--amber)' : is40 ? 'var(--blue)' : 'var(--muted)';
    return { text, color };
  };
  const initHint = bandHintFor(san.reason, initHt, san.adjusted);

  const enSw = h('input', {
    ref: (el) => { br.enSw = el; },
    type: 'checkbox',
    class: 'apple-switch',
    checked: radio ? !radio.disabled : false,
    disabled: isReplay || !radio,
    onChange: () => changed(bandKey),
  });
  const ssidIn = h('input', {
    ref: (el) => { br.ssidIn = el; },
    class: 'input', type: 'text', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false', maxlength: 32, disabled: isReplay || !radio || ssidFailed, placeholder: `${is5g ? '5G' : '2.4G'} 无线名称`, value: pSsid?.ssid || '',
  });
  const pwdIn = h('input', {
    ref: (el) => { br.pwdIn = el; },
    class: 'input mono', type: 'password', autocomplete: 'new-password', maxlength: 63, disabled: isReplay || !radio || ssidFailed, style: { flex: '1 1 0', minWidth: 0 }, placeholder: pSsid?.has_key ? '留空不改密码' : '8–63 字节无线密码',
  });
  const pwdF = h('div', { ref: (el) => { br.pwdF = el; }, class: 'field' }, h('label', null, pSsid?.has_key ? '无线密码（留空不改）' : '无线密码'), pwdWrap(pwdIn, renderPasswordToggle(pwdIn)));
  const syncP = () => {
    const sel = br.encSel || encSel;
    const pf = br.pwdF || pwdF;
    pf.style.display = sel.value === 'none' || sel.value === 'owe' ? 'none' : 'flex';
  };
  const encSel = buildSel(ENC_OPTIONS, pSsid ? String(pSsid.encryption || 'none') : 'sae-mixed', isReplay || !radio || ssidFailed, (v) => ENC_SHORT[v] || v, {
    ref: (el) => { br.encSel = el; },
    onChange: syncP,
  });
  syncP();

  const syncCh = () => {
    const cSel = br.chSel || chSel;
    const hSel = br.htSel || htSel;
    const ctSel = br.ctrySel || ctrySel;
    const hintEl = br.hEl || hEl;
    const r = is5g ? fix5gCh(cSel.value, hSel.value, ctSel.value) : fix2gCh(cSel.value, ctSel.value);
    setOpts(cSel, is5g ? ch5gOpts(hSel.value, ctSel.value) : ch2gOpts(ctSel.value), r.value);
    pwr?.syncLimit?.();
    getRepaintSpectrum?.()?.();
    const hm = bandHintFor(r.reason, hSel.value, r.adjusted);
    hintEl.textContent = hm.text;
    hintEl.style.color = hm.color;
  };

  const ctrySel = buildSel(COUNTRY_OPTIONS, initC, isReplay || !radio, (v) => `${v} · 自定义地区`, {
    ref: (el) => { br.ctrySel = el; },
    onChange: syncCh,
  });
  const chSel = buildSel(is5g ? ch5gOpts(initHt, initC) : ch2gOpts(initC), san.value, isReplay || !radio, unknownChannel, {
    ref: (el) => { br.chSel = el; },
    onChange: syncCh,
  });
  const htSel = buildSel(is5g ? ht5Opts : ht2Opts, initHt, isReplay || !radio, (v) => v, {
    ref: (el) => { br.htSel = el; },
    onChange: syncCh,
  });
  const pwr = buildTxPower(radio?.txpower ?? 'auto', isReplay || !radio, {
    band: bandKey,
    liveDbm: radio?.live_txpower_dbm ?? radio?.txpower_dbm ?? null,
    getMaxDbm: () => maxTxpowerDbm(bandKey, (br.ctrySel || ctrySel)?.value || initC, (br.chSel || chSel)?.value || san.value, (br.htSel || htSel)?.value || initHt),
    onChanged: () => changed(bandKey),
  });
  const hEl = h('div', { ref: (el) => { br.hEl = el; }, class: 'hint', style: { color: initHint.color } }, initHint.text);

  channels[bandKey] = () => {
    const country = (br.ctrySel || ctrySel).value;
    return is5g ? ch5gOpts((br.htSel || htSel).value, country) : ch2gOpts(country);
  };
  chHooks[bandKey] = (ch) => {
    const cSel = br.chSel || chSel;
    const hSel = br.htSel || htSel;
    const ctSel = br.ctrySel || ctrySel;
    const hintEl = br.hEl || hEl;
    const r = is5g ? fix5gCh(ch, hSel.value, ctSel.value) : fix2gCh(ch, ctSel.value);
    setOpts(cSel, is5g ? ch5gOpts(hSel.value, ctSel.value) : ch2gOpts(ctSel.value), r.value);
    pwr?.syncLimit?.();
    changed(bandKey);
    hintEl.textContent = `已采用推荐信道 ${r.value}，点击保存生效。`;
    hintEl.style.color = 'var(--blue)';
    ctx.store.toast(`${title} 已填入推荐信道 ${r.value}`, 'info');
  };

  const saveB = h('button', { ref: (el) => { br.saveB = el; }, type: 'submit', class: 'btn btn-primary', disabled: isReplay || !radio }, `保存 ${is5g ? '5G' : '2.4G'} 设置`);
  const form = h(
    'form',
    {
      class: 'stack',
      onInput: () => changed(bandKey),
      onChange: () => changed(bandKey),
      onSubmit: async (ev) => {
        ev.preventDefault();
        if (!radio) return;
        const pv = pwr.read();
        if (!pv.ok) return ctx.store.toast(pv.error, 'warn');
        const ssid = (br.ssidIn || ssidIn).value.trim();
        const enc = (br.encSel || encSel).value;
        const open = enc === 'none' || enc === 'owe';
        const key = (br.pwdIn || pwdIn).value;
        if (!ssidFailed && (pSsid || key) && !ssid) {
          return ctx.store.toast('无线名称不能为空', 'warn');
        }
        if (!ssidFailed && ssid) {
          if (utf8Len(ssid) > 32) return ctx.store.toast('无线名称不能超过 32 字节', 'warn');
          if (!open && !pSsid?.has_key && !key) return ctx.store.toast(`${title} 开启加密必须设密码`, 'warn');
          if (!open && key && (utf8Len(key) < 8 || utf8Len(key) > 63)) return ctx.store.toast('密码需在 8–63 字节之间', 'warn');
        }
        const curHt = (br.htSel || htSel).value;
        const curCountry = (br.ctrySel || ctrySel).value || 'CN';
        const curCh = (br.chSel || chSel).value;
        const initRadioEnabled = !radio.disabled;
        const curEnabled = Boolean((br.enSw || enSw).checked);
        if (is5g && !ch5gOpts(curHt, curCountry).some(([v]) => v === curCh)) {
          return ctx.store.toast('请按地区和频宽重新选择 5 GHz 信道', 'warn');
        }
        const safeCh = is5g ? curCh : fix2gCh(curCh, curCountry).value;

        const bandPayload = {
          action: 'save_band',
          name: radio.name,
          device: radio.name,
          band: radio.band || bandKey,
          disabled: !curEnabled,
          enabled: curEnabled,
          channel: safeCh,
          htmode: curHt,
          txpower: pv.value,
          country: curCountry,
        };

        if (!ssidFailed && ssid) {
          const prevSsid = String(pSsid?.ssid || '').trim();
          const prevEnc = String(pSsid?.encryption || 'none').trim();
          const reviveDisabledSsidOnRadioEnable = Boolean(pSsid?.disabled && !initRadioEnabled && curEnabled);
          const ssidChanged = !pSsid
            || ssid !== prevSsid
            || enc !== prevEnc
            || (!open && Boolean(key))
            || reviveDisabledSsidOnRadioEnable;
          if (ssidChanged) {
            const nextSsidDisabled = pSsid
              ? (reviveDisabledSsidOnRadioEnable ? false : Boolean(pSsid.disabled))
              : !curEnabled;
            const sp = {
              action: pSsid ? 'save' : 'create',
              ssid,
              device: radio.name,
              band: bandKey,
              mlo: false,
              encryption: enc,
              hidden: Boolean(pSsid?.hidden),
              isolate: Boolean(pSsid?.isolate),
              network: pSsid?.network || 'lan',
              disabled: nextSsidDisabled,
              enabled: !nextSsidDisabled,
            };
            if (pSsid) {
              sp.section = secRef(pSsid);
              sp.has_existing_key = Boolean(pSsid.has_key);
              if (pSsid.uci_section) sp.uci_section = pSsid.uci_section;
              else sp.name = pSsid.name;
            }
            if (!open && key) sp.key = key;
            bandPayload.ssid_patch = sp;
          }
        }

        const btn = br.saveB || saveB;
        if (btn.disabled) return;
        const rev = edits[bandKey];
        btn.disabled = true;
        btn.textContent = '保存中…';
        onSubmitStart();
        try {
          let rr;
          try {
            rr = await ctx.api.post('/api/wireless/radios', bandPayload, { timeoutMs: 60000 });
          } catch (re) {
            if (re?.status === 409 && re?.code === 'WIFI_BUSY') {
              await new Promise((r) => setTimeout(r, 600));
              if (isDisposed() || !isConnected()) return;
              if (rev !== edits[bandKey]) return ctx.store.toast('配置已修改，未重试旧提交，请重新保存', 'warn');
              rr = await ctx.api.post('/api/wireless/radios', bandPayload, { timeoutMs: 60000 });
            } else {
              throw re;
            }
          }
          if (isDisposed()) return;
          const pending = checkWirelessSave(rr);
          ctx.store.toast(`${title} ${pending ? '已提交，待确认' : '已保存并生效'}`, pending ? 'warn' : 'ok', 4000);
          clearTransientErr();
          if (rev === edits[bandKey]) dirty.delete(bandKey);
          scheduleSimpleRefresh(1500, true);
        } catch (e) {
          ctx.store.toast(`保存失败：${e?.message || e}`, 'danger');
        } finally {
          onSubmitEnd();
          const doneBtn = br.saveB || saveB;
          doneBtn.disabled = isReplay || !radio;
          doneBtn.textContent = `保存 ${is5g ? '5G' : '2.4G'} 设置`;
        }
      },
    },
    !radio
      ? h('div', { class: 'empty-box' }, `未检出 ${title} 硬件射频。`)
      : h(
          'div',
          { class: 'stack rf-band-form-body' },
          san.adjusted ? renderAlert('warn', '请核对固定信道', san.reason) : null,
          fld('无线名称 (SSID)', ssidIn),
          h('div', { class: 'grid-2' },
            fld('安全加密方式', encSel),
            fld('国家 / 地区码', ctrySel)),
          pwdF,
          h('div', { class: 'grid-2' },
            fld('固定信道', chSel),
            fld('协议与频宽', htSel)),
          pwr.el,
          hEl,
          h('div', { class: 'spread rf-band-foot' }, h('span', { class: 'hint mono' }, fmtLive(radio)), saveB)
        )
  );
  const card = renderCard(
    h('div', { class: 'spread', style: { width: '100%' } },
      row(8, dot(radio?.ap_enabled ? 'ok' : radio?.disabled ? '' : 'warn'), h('h3', null, title), renderBadge(is5g ? 'info' : 'ok', fmtLive(radio))),
      enSw),
    form,
    null,
    'rf-band-card'
  );
  card.setAttribute('data-key', `band-${bandKey}`);
  return card;
}

export function buildFlatSpectrumCard(ctx, { radio5g, radio2g, openByDefault, isReplay, onApply, channels, vs, onBusyChange = null }) {
  const r = {};
  const body = h('div', { class: 'stack', ref: (el) => { r.body = el; } });
  const scanBtn = h('button', { type: 'button', class: 'btn btn-sm', disabled: false, ref: (el) => { r.scanBtn = el; }, onClick: () => load() }, '采样信道环境');

  function fallbackRows() {
    const out = [];
    if (radio5g) out.push({ band: '5g', channel: radio5g.active_channel || radio5g.channel || null, htmode: radio5g.htmode, active_width_mhz: radio5g.active_width_mhz, noise_dbm: null, busy_pct: null });
    if (radio2g) out.push({ band: '2g', channel: radio2g.active_channel || radio2g.channel || null, htmode: radio2g.htmode, active_width_mhz: radio2g.active_width_mhz, noise_dbm: null, busy_pct: null });
    return out;
  }

  function paint(spec) {
    const hostEl = r.body || body;
    const apiRows = Array.isArray(spec?.channels) && spec.channels.length ? spec.channels : null;
    const rows = apiRows
      ? [...apiRows].sort((a, b) => (String(b.band || '').toLowerCase() === '5g' ? 1 : 0) - (String(a.band || '').toLowerCase() === '5g' ? 1 : 0))
      : fallbackRows();
    if (!rows.length) {
      patchChildren(hostEl, [h('div', { class: 'empty-box', 'data-key': 'spec-empty' }, spec?.telemetry_state === 'unsupported' ? '驱动不支持采样' : '暂未读取到无线射频信道环境信息。')]);
      return;
    }
    const grid = h('div', { class: 'dual-panel-grid rf-dual-grid', 'data-key': 'spec-grid' });
    for (const rowItem of rows) {
      const is5g = String(rowItem.band || '').toLowerCase() === '5g';
      const busy = rowItem.busy_pct != null && !Number.isNaN(Number(rowItem.busy_pct)) ? Number(rowItem.busy_pct) : null;
      const barCol = busy == null ? 'var(--muted)' : busy < 35 ? 'var(--green-dot)' : busy < 65 ? 'var(--amber-dot)' : 'var(--red-dot)';
      const bwTxt = rowItem.active_width_mhz ? `${rowItem.active_width_mhz} MHz` : rowItem.width_mhz ? `${rowItem.width_mhz} MHz` : rowItem.htmode || '--';
      const curCh = String(rowItem.channel || '');
      const band = is5g ? '5g' : '2g';
      const allowed = channels[band]?.() || [];
      const candidates = is5g ? ['149', '36'] : ['6', '11'];
      if (busy >= 50 && curCh === candidates[0]) candidates.reverse();
      const recCh = candidates.find((ch) => allowed.some(([v]) => v === ch));
      const unsupported = (rowItem.telemetry_state || spec?.telemetry_state) === 'unsupported';
      const missing = unsupported ? '驱动不支持采样' : spec ? '暂无读数' : vs.spectrumRequest ? '采样中…' : '待采样';

      grid.appendChild(
        h(
          'div',
          { class: 'metric-cell stack', 'data-key': is5g ? 'spec-5g' : 'spec-2g', style: { gap: '8px' } },
          h('div', { class: 'spread' },
            h('strong', { class: 'sub-head' }, is5g ? '5 GHz 空口环境' : '2.4 GHz 空口环境'),
            renderBadge(is5g ? 'info' : 'ok', `CH ${curCh || '--'} · ${bwTxt}`)),
          h('div', { class: 'grid-2' },
            h('div', null, h('span', { class: 't-micro t-muted' }, '环境底噪'), h('div', { class: 'mono t-body' }, rowItem.noise_dbm != null ? `${rowItem.noise_dbm} dBm` : missing)),
            h('div', null, h('span', { class: 't-micro t-muted' }, '空口繁忙度'), h('div', { class: 'mono t-body' }, busy != null ? `${busy}%` : missing))),
          busy != null
            ? h('div', { class: 'rf-busy-track' }, h('i', { class: 'rf-busy-fill', style: { width: `${Math.min(100, Math.max(0, busy))}%`, background: barCol } }))
            : null,
          onApply && recCh
            ? h('div', { class: 'spread' },
                h('span', { class: 'hint' }, `固定信道参考：CH ${recCh}`),
                h('button', { type: 'button', class: 'btn btn-sm', disabled: isReplay, onClick: () => onApply(band, recCh) }, `采用信道 ${recCh}`))
            : null
        )
      );
    }
    patchChildren(hostEl, [grid]);
  }

  async function load() {
    const btn = r.scanBtn || scanBtn;
    btn.disabled = true;
    btn.textContent = '采样中…';
    onBusyChange?.(true);
    try {
      vs.spectrumRequest ||= ctx.api.get('/api/wireless/spectrum');
      if (!vs.spectrumData) paint(null);
      const spec = await vs.spectrumRequest;
      vs.spectrumData = spec;
      paint(spec);
    } catch (e) {
      patchChildren(r.body || body, [renderAlert('danger', '读取信道环境失败', h('div', { class: 'spread' }, h('span', null, String(e?.message || e)), h('button', { type: 'button', class: 'btn btn-sm', onClick: load }, '重试')))]);
    } finally {
      vs.spectrumRequest = null;
      const doneBtn = r.scanBtn || scanBtn;
      doneBtn.disabled = false;
      doneBtn.textContent = '重新采样频谱';
      onBusyChange?.(false);
    }
  }

  if (vs.spectrumData) paint(vs.spectrumData);
  else if (openByDefault || vs.spectrumRequest) {
    vs.spectrumAutoFetched = true;
    load();
  } else paint(null);

  const card = renderCard(
    h('div', { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '10px' } },
      row(8, h('h3', null, '无线空口底噪与推荐信道'), renderBadge('muted', '参考值 · 非全频扫描')),
      scanBtn),
    body
  );
  card.setAttribute('data-key', 'spectrum-card');
  return { card, repaint: () => paint(vs.spectrumData) };
}
