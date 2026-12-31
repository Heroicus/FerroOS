// SPDX-License-Identifier: GPL-2.0-only
// FerroOS Wi-Fi 7 Radios — MLO Primary Unified Form + Guest / Independent SSIDs Table & Modals

import {
  h,
  renderPasswordToggle,
  renderSwitchRow,
  renderAlert,
  renderBadge,
  renderCard,
  renderDataTable,
} from '../../lib/ui-kit.js';
import { maxTxpowerDbm } from './wifi-smart.js';
import {
  COUNTRY_OPTIONS,
  ENC_OPTIONS,
  ENC_SHORT,
  MLO_ENC_OPTIONS,
  MLO_HTMODE_2G,
  MLO_HTMODE_5G,
  bandBadge,
  bandOf,
  buildSel,
  ch2gOpts,
  ch5gOpts,
  checkWirelessSave,
  devOf,
  dot,
  fix2gCh,
  fix5gCh,
  fld,
  fmtLive,
  isManagedMloRef,
  isThirdPartyMloItem,
  isValidMloEnc,
  isZmeshAp,
  isZmeshExt,
  pwdWrap,
  row,
  secRef,
  setOpts,
  unknownChannel,
  utf8Len,
} from './radios-helpers.js';
import { buildTxPower } from './radios-band-card.js';

export function openExtraModal(ctx, { mode, item = null, radioMap, isReplay, onDone }) {
  const isEdit = mode === 'edit' && item;
  if (isEdit && (item.readonly === true || isThirdPartyMloItem(item, radioMap) || bandOf(item, radioMap) === 'mlo')) {
    ctx.store.toast('只读或 MLD 接口禁止通过通用热点编辑器修改', 'warn');
    return;
  }
  let tpl = isEdit ? (item.isolate ? 'guest' : 'standard') : 'guest';
  const ssidIn = h('input', { class: 'input', type: 'text', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false', maxlength: 32, disabled: isReplay, placeholder: '1–32 字节名称', value: isEdit ? item.ssid || '' : 'FerroOS-Guest' });
  const bandOpts = [['2g', `2.4 GHz (${radioMap.r2g} · 智能家居兼容)`], ['5g', `5 GHz (${radioMap.r5g} · 高速频段)`]];
  const bInit = isEdit ? bandOf(item, radioMap) : '2g';
  const bandSel = buildSel(bandOpts, bandOpts.some(([v]) => v === bInit) ? bInit : '2g', isReplay);
  const encSel = buildSel(ENC_OPTIONS, isEdit ? String(item.encryption || 'none') : 'sae-mixed', isReplay, (v) => ENC_SHORT[v] || v);
  const pwdIn = h('input', { class: 'input mono', type: 'password', autocomplete: 'new-password', maxlength: 63, disabled: isReplay, style: { flex: '1 1 0', minWidth: 0 }, placeholder: isEdit && item.has_key ? '留空保持原密码不变' : '8–63 字节无线密码' });
  const pwdLbl = h('label', null, '无线密码');
  const pwdF = h('div', { class: 'field' }, pwdLbl, pwdWrap(pwdIn, renderPasswordToggle(pwdIn)));
  const openW = renderAlert('warn', '开放无密码网络', '周边设备无需密码即可接入，建议同时开启下方无线终端隔离。');
  const hidC = h('input', { type: 'checkbox', class: 'apple-switch', checked: Boolean(isEdit && item.hidden), disabled: isReplay });
  const isoC = h('input', { type: 'checkbox', class: 'apple-switch', checked: Boolean(isEdit ? item.isolate : true), disabled: isReplay });
  const enC = h('input', { type: 'checkbox', class: 'apple-switch', checked: isEdit ? !item.disabled : true, disabled: isReplay });

  const syncEnc = () => {
    const open = encSel.value === 'none' || encSel.value === 'owe';
    pwdF.style.display = open ? 'none' : 'flex';
    openW.style.display = encSel.value === 'none' ? 'block' : 'none';
    pwdLbl.textContent = !open && (!isEdit || !item.has_key) ? '无线密码（必填 · 8–63 字节）' : '无线密码（留空保持不变）';
  };
  encSel.addEventListener('change', syncEnc);
  syncEnc();

  const tplWrap = h('div', { class: 'scenario-pills' });
  if (!isEdit) {
    const btns = [];
    for (const [id, lbl, fn] of [
      ['guest', '访客 Wi-Fi', () => { isoC.checked = true; bandSel.value = '2g'; encSel.value = 'sae-mixed'; if (!ssidIn.value.trim() || ssidIn.value === 'FerroOS-IoT') ssidIn.value = 'FerroOS-Guest'; }],
      ['iot', '智能家居专网 (2.4G WPA2)', () => { isoC.checked = false; bandSel.value = '2g'; encSel.value = 'psk2'; if (!ssidIn.value.trim() || ssidIn.value === 'FerroOS-Guest') ssidIn.value = 'FerroOS-IoT'; }],
      ['standard', '自定义附加网络', () => { isoC.checked = false; if (ssidIn.value === 'FerroOS-Guest' || ssidIn.value === 'FerroOS-IoT') ssidIn.value = ''; }],
    ]) {
      const b = h('button', { type: 'button', class: `scenario-pill ${tpl === id ? 'active' : ''}`.trim(), onClick: () => { tpl = id; btns.forEach((x) => { x.b.className = `scenario-pill ${x.id === tpl ? 'active' : ''}`.trim(); }); fn(); syncEnc(); } }, lbl);
      btns.push({ id, b });
      tplWrap.appendChild(b);
    }
  }

  const subB = h('button', { type: 'button', class: 'btn btn-primary', disabled: isReplay }, isEdit ? '保存更改' : '创建无线网络');
  subB.addEventListener('click', async () => {
    const ssid = ssidIn.value.trim();
    if (!ssid || utf8Len(ssid) > 32) return ctx.store.toast('请输入 1–32 字节的无线名称', 'warn');
    const enc = encSel.value;
    const open = enc === 'none' || enc === 'owe';
    const key = pwdIn.value;
    if (!open && (!isEdit || !item.has_key) && !key) return ctx.store.toast('加密网络必须填写 8–63 字节密码', 'warn');
    if (!open && key && (utf8Len(key) < 8 || utf8Len(key) > 63)) return ctx.store.toast('无线密码需在 8–63 字节之间', 'warn');

    const payload = {
      action: isEdit ? 'save' : 'create',
      ssid,
      device: devOf(bandSel.value, radioMap),
      band: bandSel.value,
      mlo: false,
      encryption: enc,
      hidden: hidC.checked,
      isolate: isoC.checked,
      guest: isoC.checked,
      network: isEdit ? item.network || 'lan' : 'lan',
      disabled: !enC.checked,
      enabled: enC.checked,
    };
    if (isEdit) {
      payload.section = secRef(item);
      payload.has_existing_key = Boolean(item.has_key);
      if (item.uci_section) payload.uci_section = item.uci_section;
      else payload.name = item.name;
    }
    if (!open && key) payload.key = key;

    subB.disabled = true;
    subB.textContent = isEdit ? '保存中…' : '创建中…';
    try {
      const res = await ctx.api.post('/api/wireless/ssids', payload, { timeoutMs: 60000 });
      if (res?.ok === false) throw new Error(res?.message || res?.error || '操作被拒绝');
      ctx.store.closeModal();
      ctx.store.toast(isEdit ? `已更新「${ssid}」` : `已创建「${ssid}」`, 'ok');
      if (onDone) await onDone();
    } catch (e) {
      ctx.store.toast(`操作失败：${e?.message || e}`, 'danger');
      subB.disabled = isReplay;
      subB.textContent = isEdit ? '保存更改' : '创建无线网络';
    }
  });

  ctx.store.openModal(
    isEdit ? `编辑无线网络 · ${item.ssid || item.name}` : '新建访客 / 智能家居独立 Wi-Fi',
    h(
      'div',
      { class: 'stack', style: { gap: '12px' } },
      !isEdit ? h('div', { class: 'spread', style: { flexWrap: 'wrap', gap: '8px' } }, h('span', { class: 'hint' }, '快捷模板'), tplWrap) : null,
      fld('无线名称 (SSID)', ssidIn),
      h('div', { class: 'grid-2' }, fld('工作频段', bandSel), fld('安全加密方式', encSel)),
      pwdF,
      openW,
      renderSwitchRow('隐藏无线网络名称', '不对外广播名称，需手动输入名称连接', hidC),
      renderSwitchRow('无线终端隔离', '禁止接入该热点的设备互相访问，保护内网隐私', isoC),
      renderSwitchRow('启用该无线网络', '关闭后保留配置并停止信号广播', enC)
    ),
    row(8, h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'), subB)
  );
}

export function openDeleteModal(ctx, item, enabledCnt, radioMap, onDone) {
  if (!item.disabled && isZmeshAp(item)) {
    ctx.store.toast('Mesh 主用热点受保护，不可直接删除', 'warn');
    return;
  }
  const isActiveExt = !item.disabled && isZmeshExt(item);
  const delB = h('button', { type: 'button', class: 'btn btn-danger' }, '确认删除');
  delB.addEventListener('click', async () => {
    delB.disabled = true;
    delB.textContent = '删除中…';
    try {
      const res = await ctx.api.post(
        '/api/wireless/ssids',
        { action: 'delete', section: secRef(item), uci_section: item.uci_section || undefined, name: item.name, ssid: item.ssid || '' },
        { timeoutMs: 60000 }
      );
      if (res?.ok === false) throw new Error(res?.message || res?.error || '删除失败');
      ctx.store.closeModal();
      ctx.store.toast(`已删除「${item.ssid || item.name}」`, 'ok');
      if (onDone) await onDone();
    } catch (e) {
      ctx.store.toast(`删除失败：${e?.message || e}`, 'danger');
      delB.disabled = false;
      delB.textContent = '确认删除';
    }
  });
  ctx.store.openModal(
    isActiveExt ? '删除启用中的 Mesh 扩展网络' : '删除无线网络',
    h(
      'div',
      { class: 'stack', style: { gap: '12px' } },
      h('p', null, `确定删除无线网络「${item.ssid || item.name}」？当前已连设备将立即断开。`),
      row(8, h('span', { class: 'hint' }, '工作频段：'), bandBadge(item, radioMap)),
      isActiveExt
        ? renderAlert('warn', '启用中的 Mesh 扩展热点', `${secRef(item)} 由 Mesh 同步管理，删除后主路由及子节点将停止广播并断开已连设备。`)
        : null,
      !item.disabled && enabledCnt <= 1 ? renderAlert('warn', '最后一个启用中的热点', '删除后将无可用 Wi-Fi，请确认有线网口可管理。') : null
    ),
    row(8, h('button', { type: 'button', class: 'btn', onClick: () => ctx.store.closeModal() }, '取消'), delB)
  );
}

export function buildMloUnifiedCard(ctx, {
  primaryMlo,
  mlo,
  mloState,
  radio2g,
  radio5g,
  radioMap,
  roamEnabled,
  isReplay,
  ssidFailed,
  dirty,
  edits,
  changed,
  channels,
  chHooks,
  getRepaintSpectrum,
  renderMloAlerts,
  buildMruRow,
  onOpenDisableMlo,
  onSubmitStart,
  onSubmitEnd,
  isDisposed,
  clearTransientErr,
  scheduleSimpleRefresh,
  loadAndRender,
}) {
  const initCountry = radio5g?.country || radio2g?.country || 'CN';
  const initHt2 = MLO_HTMODE_2G.some(([v]) => v === radio2g?.htmode) ? radio2g.htmode : 'EHT40';
  const initHt5 = MLO_HTMODE_5G.some(([v]) => v === radio5g?.htmode) ? radio5g.htmode : 'EHT160';
  const s2 = fix2gCh(radio2g?.channel, initCountry);
  const s5 = fix5gCh(radio5g?.channel, initHt5, initCountry);
  const mr = {};

  const mloSw = h('input', {
    ref: (el) => { mr.mloSw = el; },
    type: 'checkbox',
    class: 'apple-switch',
    checked: true,
    disabled: isReplay || mloState.pending || !mloState.canDisable,
    'aria-label': 'MLO 总开关',
    onChange: () => {
      if (mr.mloSw) mr.mloSw.checked = true;
      onOpenDisableMlo(() => { if (mr.mloSw) mr.mloSw.disabled = true; });
    },
  });

  const mloTargetMissing = !primaryMlo;
  const mloEditDisabled = isReplay || ssidFailed || mloState.pending || mloTargetMissing;
  const bcSw = h('input', { ref: (el) => { mr.bcSw = el; }, type: 'checkbox', class: 'apple-switch', checked: primaryMlo ? !primaryMlo.disabled : false, disabled: mloEditDisabled });
  const ssidIn = h('input', { ref: (el) => { mr.ssidIn = el; }, class: 'input', type: 'text', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false', maxlength: 32, disabled: mloEditDisabled, placeholder: '统一无线名称 (1–32 字节)', value: primaryMlo?.ssid || mlo.ssid || '' });
  const pwdIn = h('input', { ref: (el) => { mr.pwdIn = el; }, class: 'input mono', type: 'password', autocomplete: 'new-password', maxlength: 63, disabled: mloEditDisabled, style: { flex: '1 1 0', minWidth: 0 }, placeholder: primaryMlo?.has_key ? '已设密码，留空保持不变' : '8–63 字节无线密码' });
  const pwdEye = renderPasswordToggle(pwdIn);
  const pwdLbl = h('label', { ref: (el) => { mr.pwdLbl = el; } }, primaryMlo?.has_key ? '无线密码（留空保持不变）' : '无线密码');
  const pwdField = h('div', { ref: (el) => { mr.pwdField = el; }, class: 'field' }, pwdLbl, pwdWrap(pwdIn, pwdEye));
  const rawMloEnc = String(primaryMlo?.encryption || mlo?.encryption || 'sae-mixed').trim().toLowerCase();
  const initMloEnc = isValidMloEnc(rawMloEnc) ? rawMloEnc : 'sae-mixed';
  const syncMloEnc = () => {
    const sel = mr.mloEncSel || mloEncSel;
    const pf = mr.pwdField || pwdField;
    const pi = mr.pwdIn || pwdIn;
    const pe = pwdEye.__ferroLive || pwdEye;
    const pl = mr.pwdLbl || pwdLbl;
    const isOwe = sel.value === 'owe';
    pf.style.display = isOwe ? 'none' : 'flex';
    pi.disabled = mloEditDisabled || isOwe;
    pe.disabled = mloEditDisabled || isOwe;
    if (isOwe) pi.value = '';
    pl.textContent = !isOwe && primaryMlo?.has_key ? '无线密码（留空保持不变）' : '无线密码';
  };
  const mloEncSel = buildSel(MLO_ENC_OPTIONS, initMloEnc, mloEditDisabled, null, {
    ref: (el) => { mr.mloEncSel = el; },
    onChange: syncMloEnc,
  });
  syncMloEnc();
  const hidChk = h('input', { ref: (el) => { mr.hidChk = el; }, type: 'checkbox', class: 'apple-switch', checked: Boolean(primaryMlo?.hidden), disabled: mloEditDisabled });

  const sync2 = () => {
    const c2 = mr.ch2Sel || ch2Sel;
    const ct = mr.ctrySel || ctrySel;
    const hh2 = mr.h2 || h2;
    const r = fix2gCh(c2.value, ct.value);
    setOpts(c2, ch2gOpts(ct.value), r.value);
    pwr2?.syncLimit?.();
    hh2.textContent = r.reason;
    hh2.style.color = r.adjusted ? 'var(--amber)' : 'var(--muted)';
  };
  const sync5 = () => {
    const c5 = mr.ch5Sel || ch5Sel;
    const t5 = mr.ht5Sel || ht5Sel;
    const ct = mr.ctrySel || ctrySel;
    const hh5 = mr.h5 || h5;
    const r = fix5gCh(c5.value, t5.value, ct.value);
    setOpts(c5, ch5gOpts(t5.value, ct.value), r.value);
    pwr5?.syncLimit?.();
    getRepaintSpectrum?.()?.();
    hh5.textContent = r.reason;
    hh5.style.color = r.adjusted || r.reason ? 'var(--amber)' : 'var(--muted)';
  };

  const ctrySel = buildSel(COUNTRY_OPTIONS, initCountry, isReplay || mloTargetMissing, (v) => `${v} · 自定义地区`, {
    ref: (el) => { mr.ctrySel = el; },
    onChange: () => { sync2(); sync5(); },
  });
  const ch5Sel = buildSel(ch5gOpts(initHt5, initCountry), s5.value, isReplay || !radio5g || mloTargetMissing, unknownChannel, {
    ref: (el) => { mr.ch5Sel = el; },
    onChange: sync5,
  });
  const ht5Sel = buildSel(MLO_HTMODE_5G, initHt5, isReplay || !radio5g || mloTargetMissing, null, {
    ref: (el) => { mr.ht5Sel = el; },
    onChange: sync5,
  });
  const pwr5 = buildTxPower(radio5g?.txpower ?? 'auto', isReplay || !radio5g || mloTargetMissing, {
    band: '5g',
    liveDbm: radio5g?.live_txpower_dbm ?? radio5g?.txpower_dbm ?? null,
    getMaxDbm: () => maxTxpowerDbm('5g', (mr.ctrySel || ctrySel)?.value || initCountry, (mr.ch5Sel || ch5Sel)?.value || s5.value, (mr.ht5Sel || ht5Sel)?.value || initHt5),
    onChanged: () => changed('mlo'),
  });
  const h5 = h('div', { ref: (el) => { mr.h5 = el; }, class: 'hint', style: { color: s5.adjusted || s5.reason ? 'var(--amber)' : 'var(--muted)' } }, s5.reason);

  const ch2Sel = buildSel(ch2gOpts(initCountry), s2.value, isReplay || !radio2g || mloTargetMissing, null, {
    ref: (el) => { mr.ch2Sel = el; },
    onChange: sync2,
  });
  const ht2Sel = buildSel(MLO_HTMODE_2G, initHt2, isReplay || !radio2g || mloTargetMissing, null, {
    ref: (el) => { mr.ht2Sel = el; },
  });
  const pwr2 = buildTxPower(radio2g?.txpower ?? 'auto', isReplay || !radio2g || mloTargetMissing, {
    band: '2g',
    liveDbm: radio2g?.live_txpower_dbm ?? radio2g?.txpower_dbm ?? null,
    getMaxDbm: () => maxTxpowerDbm('2g', (mr.ctrySel || ctrySel)?.value || initCountry, (mr.ch2Sel || ch2Sel)?.value || s2.value, (mr.ht2Sel || ht2Sel)?.value || initHt2),
    onChanged: () => changed('mlo'),
  });
  const h2 = h('div', { ref: (el) => { mr.h2 = el; }, class: 'hint', style: { color: s2.adjusted ? 'var(--amber)' : 'var(--muted)' } }, s2.reason);

  channels['5g'] = () => ch5gOpts((mr.ht5Sel || ht5Sel).value, (mr.ctrySel || ctrySel).value);
  channels['2g'] = () => ch2gOpts((mr.ctrySel || ctrySel).value);
  chHooks['2g'] = (ch) => {
    const c2 = mr.ch2Sel || ch2Sel;
    const ct = mr.ctrySel || ctrySel;
    const hh2 = mr.h2 || h2;
    const r = fix2gCh(ch, ct.value);
    setOpts(c2, ch2gOpts(ct.value), r.value);
    pwr2?.syncLimit?.();
    changed('mlo');
    hh2.textContent = `已采用推荐固定信道 ${r.value}，点击保存生效。`;
    hh2.style.color = 'var(--blue)';
    ctx.store.toast(`2.4 GHz 已填入推荐信道 ${r.value}`, 'info');
  };
  chHooks['5g'] = (ch) => {
    const c5 = mr.ch5Sel || ch5Sel;
    const t5 = mr.ht5Sel || ht5Sel;
    const ct = mr.ctrySel || ctrySel;
    const hh5 = mr.h5 || h5;
    const r = fix5gCh(ch, t5.value, ct.value);
    setOpts(c5, ch5gOpts(t5.value, ct.value), r.value);
    pwr5?.syncLimit?.();
    changed('mlo');
    hh5.textContent = `已采用推荐固定信道 ${r.value}，点击保存生效。`;
    hh5.style.color = 'var(--blue)';
    ctx.store.toast(`5 GHz 已填入推荐信道 ${r.value}`, 'info');
  };

  const saveBtn = h('button', { ref: (el) => { mr.saveBtn = el; }, type: 'submit', class: 'btn btn-primary', disabled: mloEditDisabled }, '保存无线配置');
  const form = h(
    'form',
    {
      class: 'stack',
      style: { gap: '16px' },
      onInput: () => changed('mlo'),
      onChange: () => changed('mlo'),
      onSubmit: async (ev) => {
        ev.preventDefault();
        if (mloTargetMissing) {
          return ctx.store.toast('未定位到受管 MLD 热点记录，已阻止保存以防覆盖', 'warn');
        }
        const ssid = (mr.ssidIn || ssidIn).value.trim();
        if (!ssid || utf8Len(ssid) > 32) return ctx.store.toast('请输入 1–32 字节的统一无线名称', 'warn');
        const curEncSel = mr.mloEncSel || mloEncSel;
        const enc = isValidMloEnc(curEncSel.value) ? curEncSel.value : 'sae-mixed';
        const isOwe = enc === 'owe';
        const key = isOwe ? '' : (mr.pwdIn || pwdIn).value;
        if (!isOwe && !primaryMlo?.has_key && !key) return ctx.store.toast('MLO 无线网络必须设置 8–63 字节密码', 'warn');
        if (!isOwe && key && (utf8Len(key) < 8 || utf8Len(key) > 63)) return ctx.store.toast('无线密码需在 8–63 字节之间', 'warn');
        const p2 = pwr2.read();
        if (!p2.ok) return ctx.store.toast(`2.4 GHz：${p2.error}`, 'warn');
        const p5 = pwr5.read();
        if (!p5.ok) return ctx.store.toast(`5 GHz：${p5.error}`, 'warn');

        const country = (mr.ctrySel || ctrySel).value || 'CN';
        const curHt2 = (mr.ht2Sel || ht2Sel).value;
        const curHt5 = (mr.ht5Sel || ht5Sel).value;
        const ch2 = fix2gCh((mr.ch2Sel || ch2Sel).value, country).value;
        const ch5 = (mr.ch5Sel || ch5Sel).value;
        if (radio5g && !ch5gOpts(curHt5, country).some(([v]) => v === ch5)) {
          return ctx.store.toast('请按地区和频宽重新选择 5 GHz 信道', 'warn');
        }
        const radiosPatch = [];
        if (radio2g || radioMap.r2g) {
          if (!MLO_HTMODE_2G.some(([v]) => v === curHt2)) {
            return ctx.store.toast('MLO 2.4 GHz 仅支持 Wi-Fi 7 EHT20 / EHT40 模式', 'warn');
          }
          radiosPatch.push({
            name: radio2g?.name || radioMap.r2g,
            band: '2g',
            channel: ch2,
            htmode: curHt2,
            txpower: p2.value,
            country,
          });
        }
        if (radio5g || radioMap.r5g) {
          if (!MLO_HTMODE_5G.some(([v]) => v === curHt5)) {
            return ctx.store.toast('MLO 5 GHz 仅支持 Wi-Fi 7 EHT20 / EHT40 / EHT80 / EHT160 模式', 'warn');
          }
          radiosPatch.push({
            name: radio5g?.name || radioMap.r5g,
            band: '5g',
            channel: ch5,
            htmode: curHt5,
            txpower: p5.value,
            country,
          });
        }
        const curBc = Boolean((mr.bcSw || bcSw).checked);
        const payload = {
          action: 'save_mlo_unified',
          ssid,
          encryption: enc,
          hidden: Boolean((mr.hidChk || hidChk).checked),
          disabled: !curBc,
          enabled: curBc,
          country,
          radios: radiosPatch,
        };
        if (!isOwe && key) payload.key = key;

        const bcChanged = Boolean(primaryMlo) && Boolean(primaryMlo.disabled) !== !curBc;
        const sb = mr.saveBtn || saveBtn;
        if (sb.disabled) return;
        const rev = edits.mlo;
        sb.disabled = true;
        sb.textContent = '正在平滑下发配置…';
        onSubmitStart();
        try {
          const res = await ctx.api.post('/api/wireless/radios', payload, { timeoutMs: 60000 });
          if (isDisposed()) return;
          const pending = checkWirelessSave(res);
          clearTransientErr();
          if (rev === edits.mlo) dirty.delete('mlo');
          ctx.store.toast(pending ? 'MLO 统一无线配置已提交，待确认' : bcChanged && !curBc ? '已关闭 MLO 广播，正在同步状态…' : 'MLO 统一无线配置已保存并生效', pending ? 'warn' : 'ok', 4000);
          scheduleSimpleRefresh(1500, true);
        } catch (e) {
          ctx.store.toast(`保存失败：${e?.message || e}`, 'danger');
        } finally {
          onSubmitEnd();
          const doneBtn = mr.saveBtn || saveBtn;
          doneBtn.disabled = mloEditDisabled;
          doneBtn.textContent = '保存无线配置';
        }
      },
    },
    ...renderMloAlerts(),
    mloTargetMissing
      ? renderAlert('warn', '未找到受管 MLD 热点详情', h('div', { class: 'spread', style: { gap: '10px', flexWrap: 'wrap' } }, h('span', null, '热点列表暂未返回受管 MLD 记录，已锁定保存按钮以防误覆盖。'), h('button', { type: 'button', class: 'btn btn-sm', onClick: () => loadAndRender() }, '重新核验')))
      : null,
    s2.adjusted || s5.adjusted
      ? renderAlert('warn', '请核对固定信道', `${[s5.adjusted ? `5G：${s5.reason}` : '', s2.adjusted ? `2.4G：${s2.reason}` : ''].filter(Boolean).join(' ')}`)
      : !mloState.active && mloState.reason
        ? renderAlert('warn', 'MLO 双链路尚未就绪', mloState.reason)
        : !mloState.canDisable && !mloState.pending && mloState.reason
          ? renderAlert('info', '当前暂不可关闭 MLO', mloState.reason)
          : null,

    h(
      'div',
      { class: 'mlo-shared-box' },
      h(
        'div',
        { class: 'spread', style: { flexWrap: 'wrap', gap: '10px' } },
        h('div', { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } },
          h('strong', { class: 'sub-head' }, '统一无线网络共用参数'),
          renderBadge('info', '5G + 2.4G 双频聚合共用'),
          renderBadge(roamEnabled ? 'ok' : 'muted', roamEnabled ? '无缝漫游 802.11k/v 已协同' : '漫游引导未开启'),
          ctx.store?.navigate
            ? h('button', { type: 'button', class: 'btn btn-sm', onClick: () => ctx.store.navigate('wireless/roaming') }, '漫游阈值 →')
            : null),
        h('label', { class: 'row t-body rf-sw-lbl', style: { cursor: mloEditDisabled ? 'not-allowed' : 'pointer' } }, '无线总广播', bcSw)
      ),
      h(
        'div',
        { class: 'form-grid' },
        fld('统一无线名称 (SSID)', ssidIn),
        fld('安全加密模式', mloEncSel),
        pwdField,
        fld('国家 / 地区码', ctrySel)
      ),
      h(
        'div',
        { class: 'dual-panel-grid' },
        renderSwitchRow('隐藏无线网络名称', '不广播无线名称，仅允许手动输入名称连接', hidChk),
        buildMruRow()
      )
    ),

    h(
      'div',
      { class: 'dual-panel-grid rf-dual-grid' },
      h(
        'div',
        { class: 'rf-band-col' },
        h('div', { class: 'rf-band-head' },
          row(7, dot(radio5g?.ap_enabled ? 'ok' : 'warn'), h('strong', { class: 'sub-head' }, '5G 射频独立参数')),
          renderBadge(radio5g?.ap_enabled ? 'info' : 'warn', `${fmtLive(radio5g)} · MLO 主高速链`)),
        h('div', { class: 'grid-2' },
          fld('固定信道', ch5Sel),
          fld('协议与频宽', ht5Sel)),
        pwr5.el,
        h5
      ),
      h(
        'div',
        { class: 'rf-band-col' },
        h('div', { class: 'rf-band-head' },
          row(7, dot(radio2g?.ap_enabled ? 'ok' : 'warn'), h('strong', { class: 'sub-head' }, '2.4G 射频独立参数')),
          renderBadge(radio2g?.ap_enabled ? 'ok' : 'warn', `${fmtLive(radio2g)} · MLO 广覆盖副链`)),
        h('div', { class: 'grid-2' },
          fld('固定信道', ch2Sel),
          fld('协议与频宽', ht2Sel)),
        pwr2.el,
        h2
      )
    ),
    h('div', { class: 'spread', style: { flexWrap: 'wrap', gap: '10px' } },
      h('span', { class: 'hint' }, '统一无线参数与双频物理射频一次原子提交生效（约 6–8 秒平滑重连）。'),
      saveBtn)
  );

  const mloCard = renderCard(
    h(
      'div',
      { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '10px' } },
      row(8, h('h3', null, 'Wi-Fi 7 MLO 统一无线网络'), renderBadge(mloState.tone, row(6, dot(mloState.tone === 'ok' ? 'ok' : 'warn'), mloState.badgeText))),
      row(10,
        h('label', { class: 'row t-body rf-sw-lbl', style: { cursor: isReplay || mloState.pending || !mloState.canDisable ? 'not-allowed' : 'pointer' } },
          mloState.pending ? '正在切换中…' : 'MLO 双频合一', mloSw))
    ),
    form
  );
  mloCard.setAttribute('data-key', 'mlo-unified-card');
  return mloCard;
}

export function buildExtraSsidsCard(ctx, { ssids, extraSsids, ssidsKnown, mloState, radioMap, isReplay, ssidFailed, onReload }) {
  const enabledCnt = ssids.filter((s) => !s.disabled).length;
  const extraCard = renderCard(
    h(
      'div',
      { class: 'spread', style: { width: '100%', flexWrap: 'wrap', gap: '10px' } },
      row(8, h('h3', null, `访客与智能家居独立网络 (${ssidsKnown ? extraSsids.length : '—'})`), mloState.managed ? renderBadge('muted', '独立 SSID · 不影响 MLO 主网') : null),
      h('button', { type: 'button', class: 'btn btn-primary', disabled: isReplay || ssidFailed, onClick: () => openExtraModal(ctx, { mode: 'create', radioMap, isReplay, onDone: onReload }) }, '+ 新建访客 / 独立 Wi-Fi')
    ),
    renderDataTable(
      [
        { key: 'ssid', label: '无线名称', render: (r) => row(6, h('strong', null, r.ssid || '(未命名)'), isThirdPartyMloItem(r, radioMap) ? renderBadge('warn', '第三方 MLD · 只读') : null, r.hidden ? renderBadge('muted', '隐藏') : null, r.isolate || r.network === 'guest' ? renderBadge('warn', '终端隔离') : null) },
        { key: 'device', label: '频段', render: (r) => bandBadge(r, radioMap) },
        { key: 'encryption', label: '加密模式', render: (r) => ENC_SHORT[r.encryption] || r.encryption || '开放无密码' },
        { key: 'ap_enabled', label: '广播状态', render: (r) => row(6, dot(r.disabled ? '' : r.ap_enabled ? 'ok' : 'warn'), r.disabled ? '已停用' : r.ap_enabled ? '广播中' : '待就绪') },
        {
          key: 'actions',
          label: '操作',
          align: 'right',
          render: (r) => {
            if (isThirdPartyMloItem(r, radioMap)) {
              return renderBadge('warn', '第三方 MLD · 只读');
            }
            const role = String(r.role || '').toLowerCase();
            const lockedPrimary = !r.disabled && (isZmeshAp(r) || role === 'mlo' || r.is_primary === true);
            const editLocked = isReplay || r.readonly === true || isManagedMloRef(r) || role === 'mlo';
            return h(
              'div',
              { class: 'row', style: { justifyContent: 'flex-end', gap: '6px' } },
              h('button', { type: 'button', class: 'btn btn-sm', disabled: editLocked, title: editLocked && !isReplay ? '受管或只读热点不可通过通用编辑器修改' : undefined, onClick: () => openExtraModal(ctx, { mode: 'edit', item: r, radioMap, isReplay, onDone: onReload }) }, '编辑'),
              h('button', { type: 'button', class: 'btn btn-sm btn-danger', disabled: isReplay || lockedPrimary, title: lockedPrimary ? '主用 / 受管热点受保护，不可直接删除' : undefined, onClick: () => openDeleteModal(ctx, r, enabledCnt, radioMap, onReload) }, '删除')
            );
          },
        },
      ],
      extraSsids,
      mloState.managed ? '暂无附加独立网络；如需连接仅支持 2.4G WPA2 的老旧智能家电，可点击右上角新建。' : '暂无访客或附加独立网络，点击右上角即可创建。',
      { rowKey: (r) => secRef(r) || r.ssid || '' }
    )
  );
  extraCard.setAttribute('data-key', 'extra-ssids-card');
  return extraCard;
}
