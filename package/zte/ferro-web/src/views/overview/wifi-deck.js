// SPDX-License-Identifier: GPL-2.0-only
// Wi-Fi 7 & MLO snapshot resolver, /api/wireless/{radios,ssids} merger & local QR code modal.

import {
  h, clearEl, copyText, renderAlert,
  renderPasswordToggle, renderSelect,
} from '../../lib/ui-kit.js';
import { formatWifiQrPayload, renderQrSvg } from './qr.js';
import {
  overviewCache, ENC_LABELS,
  el, btn, vis, bandLabel, deriveWifiStatus,
} from './helpers.js';

function isMloSsid(item) {
  if (!item || typeof item !== 'object') return false;
  const role = String(item.role || '').trim().toLowerCase();
  return Boolean(
    item.mlo
    || item.mld
    || String(item.device || '').includes(',')
    || role === 'mlo'
    || role === 'third_party_mlo'
  );
}

function isManagedMloSsid(item) {
  if (!item || typeof item !== 'object') return false;
  const role = String(item.role || '').trim().toLowerCase();
  const ref = String(item.uci_section || item.section || item.name || '').trim().toLowerCase();
  return item.managed === true || role === 'mlo' || ref === 'zte_wifi7_mlo';
}

export function mergeWirelessRadiosAndSsids(radiosRes, ssidsRes) {
  const base = radiosRes && typeof radiosRes === 'object' ? { ...radiosRes } : {};
  const sObj = ssidsRes && typeof ssidsRes === 'object' ? ssidsRes : null;
  const ssids = Array.isArray(sObj?.ssids)
    ? sObj.ssids
    : Array.isArray(base.ssids)
      ? base.ssids
      : [];
  const mloIfaces = Array.isArray(sObj?.mlo_ifaces)
    ? sObj.mlo_ifaces
    : (sObj ? ssids.filter(isMloSsid) : (Array.isArray(base.mlo_ifaces) && base.mlo_ifaces.length ? base.mlo_ifaces : ssids.filter(isMloSsid)));
  base.ssids = ssids;
  base.mlo_ifaces = mloIfaces;
  if (!base.wifi7_live && sObj?.wifi7_live) base.wifi7_live = sObj.wifi7_live;
  return base;
}

export function openWifiQrModal(ctx, wifiSnap) {
  const candidates = Array.isArray(wifiSnap?.qrOptions) && wifiSnap.qrOptions.length
    ? wifiSnap.qrOptions
    : [{
      ssid: wifiSnap?.ssid || '',
      encryption: wifiSnap?.encryption || 'sae-mixed',
      hasKey: wifiSnap?.hasKey !== false,
      key: '',
      hidden: Boolean(wifiSnap?.hidden),
      label: wifiSnap?.ssid || '主 Wi-Fi',
    }];
  let pickedIdx = 0;
  const sel = candidates.length > 1
    ? renderSelect(candidates.map((it, i) => [String(i), `${it.label} (${it.ssid})`]), '0')
    : null;
  const pwdIn = h('input', {
    class: 'input mono',
    type: 'password',
    autocomplete: 'off',
    placeholder: '输入 Wi-Fi 密码即可实时生成二维码',
  });
  const pwdField = el('div', 'field',
    el('label', null, 'Wi-Fi 密码（仅在本地浏览器生成二维码，不上传保存）'),
    el('div', 'input-action-row', pwdIn, renderPasswordToggle(pwdIn)));
  const qrHost = el('div', 'ov-qr-modal-box');

  const paintQr = () => {
    const cur = candidates[pickedIdx] || candidates[0];
    const enc = String(cur?.encryption || 'sae-mixed').toLowerCase();
    const isOpen = enc === 'none' || enc === 'owe' || cur?.hasKey === false;
    vis(pwdField, !isOpen);
    const pwd = isOpen ? '' : String(pwdIn.value || cur?.key || '');
    clearEl(qrHost);
    if (!cur?.ssid) {
      qrHost.appendChild(renderAlert('warn', '未读取到无线名称', '请先前往无线设置配置主网络 SSID。'));
      return;
    }
    if (!isOpen && !pwd) {
      qrHost.appendChild(renderAlert('info', `无线网络「${cur.ssid}」已启用加密 (${ENC_LABELS[enc] || enc})`, '设备接口不返回明文密码以保障安全，请在上方输入无线密码，系统将即时生成可直接扫码连网的二维码。'));
      return;
    }
    const payload = formatWifiQrPayload(cur.ssid, pwd, enc, Boolean(cur.hidden));
    const svg = renderQrSvg(payload, 196);
    if (!svg) {
      qrHost.appendChild(renderAlert('warn', '内容超出二维码长度上限', '请检查 SSID 与密码长度。'));
      return;
    }
    qrHost.appendChild(el('div', 'ov-qr-frame', svg));
    qrHost.appendChild(el('div', 't-caption t-muted', `手机相机扫码即可直连「${cur.ssid}」· ${ENC_LABELS[enc] || enc}${cur.hidden ? ' · 隐藏网络' : ''}`));
  };

  if (sel) {
    sel.addEventListener('change', () => {
      pickedIdx = Math.max(0, Math.min(candidates.length - 1, Number(sel.value) || 0));
      pwdIn.value = candidates[pickedIdx]?.key || '';
      paintQr();
    });
  }
  pwdIn.value = candidates[0]?.key || '';
  pwdIn.addEventListener('input', paintQr);
  paintQr();

  const copySsidBtn = btn('btn', '复制 Wi-Fi 名称', () => {
    const cur = candidates[pickedIdx] || candidates[0];
    copyText(ctx, cur?.ssid || '', `已复制 Wi-Fi 名称：${cur?.ssid || ''}`);
  });
  ctx.store.openModal('Wi-Fi 扫码连网', el('div', 'stack',
    sel ? el('div', 'field', el('label', null, '选择无线网络'), sel) : null,
    pwdField,
    qrHost
  ), el('div', 'row', copySsidBtn, btn('btn btn-primary', '无线设置 →', () => { ctx.store.closeModal(); ctx.store.navigate('wireless/radios'); })));
}

export function resolveWifiQrSnapshot(ov, radiosData = overviewCache.radios) {
  const wf = deriveWifiStatus(ov);
  const radios = Array.isArray(radiosData?.radios) ? radiosData.radios : [];
  const ssids = Array.isArray(radiosData?.ssids) ? radiosData.ssids : [];
  const mloIfs = Array.isArray(radiosData?.mlo_ifaces) && radiosData.mlo_ifaces.length
    ? radiosData.mlo_ifaces
    : ssids.filter(isMloSsid);
  const liveBands = Array.isArray(ov?.npu_live?.wifi?.bands) ? ov.npu_live.wifi.bands : [];
  let lb24 = null, lb5 = null;
  liveBands.forEach((b, i) => { if (bandLabel(b, i) === '2.4G') lb24 = b; else lb5 = b; });

  const r5 = radios.find((r) => /5/.test(String(r?.band || '')) || r?.name === 'radio1') || null;
  const r24 = radios.find((r) => /2/.test(String(r?.band || '')) || r?.name === 'radio0') || null;
  const isApSsid = (s) => s && (!s.mode || String(s.mode).toLowerCase() === 'ap');
  const isNonPrimaryRole = (s) => ['guest', 'iot', 'extra', 'backhaul'].includes(String(s?.role || '').toLowerCase()) || Boolean(s?.isolate);
  const isBand5 = (s) => isApSsid(s) && !isMloSsid(s) && (
    /5/.test(String(s?.band || ''))
    || (r5 ? s?.device === r5.name : s?.device === 'radio1')
    || String(s?.device || '').toLowerCase().includes('5g')
  );
  const isBand24 = (s) => isApSsid(s) && !isMloSsid(s) && (
    /2/.test(String(s?.band || ''))
    || (r24 ? s?.device === r24.name : s?.device === 'radio0')
    || String(s?.device || '').toLowerCase().includes('2g')
  );
  const pickSsid = (pred) => ssids.find((s) => !s?.disabled && (s?.is_primary || String(s?.role || '').toLowerCase() === 'primary') && pred(s))
    || ssids.find((s) => !s?.disabled && !isNonPrimaryRole(s) && pred(s))
    || ssids.find((s) => (s?.is_primary || String(s?.role || '').toLowerCase() === 'primary') && pred(s))
    || ssids.find((s) => !isNonPrimaryRole(s) && pred(s))
    || null;
  const pMlo = mloIfs.find((s) => !s?.disabled && isManagedMloSsid(s))
    || mloIfs.find((s) => !s?.disabled)
    || mloIfs.find(isManagedMloSsid)
    || mloIfs[0]
    || null;
  const p5 = pickSsid(isBand5);
  const p24 = pickSsid(isBand24);
  const mloActive = Boolean((wf.wifi7.active || radiosData?.wifi7_live?.mlo?.active) && pMlo && !pMlo.disabled);
  const fallbackEnabledAp = ssids.find((s) => !s?.disabled && isApSsid(s) && String(s?.role || '').toLowerCase() !== 'backhaul') || null;
  const primary = mloActive
    ? pMlo
    : ((p5 && !p5.disabled) ? p5 : (pMlo && !pMlo.disabled) ? pMlo : (p24 && !p24.disabled) ? p24 : (fallbackEnabledAp || p5 || pMlo || p24 || null));
  const mainSsid = String(primary?.ssid || wf.wifi7.ssid || p24?.ssid || '').trim();
  const enc = String(primary?.encryption || p5?.encryption || p24?.encryption || 'sae-mixed').toLowerCase();
  const isHidden = Boolean(primary?.hidden);

  const qrOpts = [];
  const addQr = (label, item) => {
    const ssid = String(item?.ssid || '').trim();
    if (!ssid || qrOpts.some((x) => x.ssid === ssid)) return;
    qrOpts.push({
      label,
      ssid,
      encryption: String(item.encryption || 'sae-mixed').toLowerCase(),
      hasKey: item.has_key !== false,
      key: item.key || '',
      hidden: Boolean(item.hidden),
    });
  };
  if (pMlo && !pMlo.disabled) addQr('MLO 双频合一', pMlo);
  if (p5 && !p5.disabled) addQr('5 GHz 主网络', p5);
  if (p24 && !p24.disabled) addQr('2.4 GHz 主网络', p24);
  for (const s of ssids) {
    if (!s || s.disabled || !isApSsid(s) || isMloSsid(s)) continue;
    const role = String(s.role || '').toLowerCase();
    if (role === 'backhaul') continue;
    const lbl = role === 'guest' ? '访客网络' : role === 'iot' ? '智能家居网络' : isBand5(s) ? '5 GHz 独立网络' : '2.4 GHz 独立网络';
    addQr(lbl, s);
  }
  if (!qrOpts.length && primary) addQr(primary === pMlo ? 'MLO 双频合一' : primary === p5 ? '5 GHz 主网络' : '2.4 GHz 主网络', primary);
  if (!qrOpts.length && mainSsid) qrOpts.push({ label: '主 Wi-Fi', ssid: mainSsid, encryption: enc, hasKey: primary?.has_key !== false, key: '', hidden: isHidden });
  return {
    wf, lb24, lb5, r5, r24, mainSsid, enc, isHidden,
    snap: { ssid: mainSsid, encryption: enc, hidden: isHidden, hasKey: primary?.has_key !== false, qrOptions: qrOpts },
  };
}
