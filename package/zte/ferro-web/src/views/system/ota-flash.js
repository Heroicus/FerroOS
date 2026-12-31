// SPDX-License-Identifier: GPL-2.0-only
// System Domain: General Info, Panel LED, Firmware Partitions, Local .bin Flash & Online OTA

import {
  h,
  clearEl as clr,
  renderButton as mkB,
  renderModalActions as mFoot,
  renderSwitchRow as swRow,
  fmtBytes,
  fmtDuration,
  renderAlert as A,
  renderBadge as B,
  renderCard as C,
} from '../../lib/ui-kit.js';
import { renderBrandLogoSvg } from '../../lib/icons.js';
import { renderBespokeSvg } from '../../lib/bespoke-svgs.js';
import { renderUnifiedPowerPanel } from './power-save.js';
import {
  HOST_RE, OTA_CH, OTA_MAX, T15, MN, MN_B, MN_S,
  isRo, goRoute, fld, hint, stk, row, hd, dot, kv, errRetry, mkTabs, sel,
  errS, clock, fVer, fTopo, uploadBin, readBootId, mountProbe,
} from './common.js';

const TZS = [
  ['Asia/Shanghai', 'CST-8', '中国标准时间', '+8'],
  ['Asia/Hong_Kong', 'HKT-8', '中国香港', '+8'],
  ['Asia/Taipei', 'CST-8', '中国台北', '+8'],
  ['Asia/Singapore', 'SGT-8', '新加坡', '+8'],
  ['Asia/Tokyo', 'JST-9', '东京', '+9'],
  ['Asia/Seoul', 'KST-9', '首尔', '+9'],
  ['Australia/Sydney', 'AEST-10', '悉尼', '+10'],
  ['UTC', 'UTC0', '协调世界时', '+0'],
  ['Europe/London', 'GMT0', '伦敦', '+0'],
  ['Europe/Berlin', 'CET-1', '柏林', '+1'],
  ['America/New_York', 'EST5', '纽约', '-5'],
  ['America/Los_Angeles', 'PST8', '洛杉矶', '-8'],
].map(([z, t, c, o]) => ({ z, t, l: `${c} (UTC${o}) · ${z}` }));

const NTP_PRESETS = [
  ['阿里云 + 苹果授时', 'ntp.aliyun.com, time.apple.com'],
  ['腾讯云 + 国家授时', 'ntp.tencent.com, ntp.ntsc.ac.cn'],
];

function panelLedSwitch(ctx, initial) {
  if (typeof initial !== 'boolean') return null;
  let enabled = initial;
  let busy = false;
  const status = h('span', { 'aria-live': 'polite' });
  const icon = renderBespokeSvg('led-panel-toggle', { width: 18, style: { '--fo-link': initial ? 'var(--ok)' : 'var(--ink-4)' } });
  const input = h('input', { type: 'checkbox', class: 'apple-switch', role: 'switch', 'aria-label': '面板指示灯', disabled: isRo(ctx) });
  const paint = (next) => {
    if (busy || typeof next !== 'boolean') return;
    enabled = next;
    input.checked = enabled;
    status.textContent = enabled ? '开启' : '已熄灯';
    icon.style?.setProperty?.('--fo-link', enabled ? 'var(--ok)' : 'var(--ink-4)');
  };
  paint(initial);
  input.addEventListener('change', async () => {
    if (busy || isRo(ctx)) return;
    const next = input.checked;
    busy = input.disabled = true;
    status.textContent = '正在切换…';
    try {
      const result = await ctx.api.post('/api/system/general', { action: 'set_led', enabled: next }, T15);
      if (!result?.applied_live || result.led_enabled !== next) throw new Error('设备未确认灯光状态');
      enabled = next;
      ctx.store.toast(enabled ? '面板指示灯已开启' : '面板指示灯已熄灭', 'ok');
    } catch (e) {
      ctx.store.toast('灯光切换失败：' + errS(e), 'danger');
    } finally {
      busy = false;
      if (input.isConnected !== false) input.disabled = isRo(ctx);
      paint(enabled);
    }
  });
  return { el: swRow(h('span', { class: 'bespoke-title-row' }, icon, '面板指示灯'), status, input), paint };
}

function genCard(ctx, g, genErr, ota, reload, ledRow, onSaved) {
  const dis = isRo(ctx) || Boolean(genErr);
  let dirty = false;
  let saving = false;
  const hIn = h('input', { class: 'input mono', type: 'text', value: g.hostname, disabled: dis, placeholder: '如 FerroOS-G100S' });
  hIn.value = g.hostname;
  const opts = TZS.some((o) => o.z === g.zonename) ? TZS : [{ z: g.zonename, t: g.timezone, l: `${g.zonename} (${g.timezone})` }, ...TZS];
  const zSel = sel(
    opts.map((o) => [o.z, o.l]),
    g.zonename,
    'select',
    { disabled: dis }
  );
  const tIn = h('input', { class: 'input mono', type: 'text', value: g.timezone, disabled: dis, placeholder: 'CST-8' });
  tIn.value = g.timezone;
  zSel.addEventListener('change', () => {
    const hit = opts.find((o) => o.z === zSel.value);
    if (hit) tIn.value = hit.t;
    dirty = true;
  });
  const ntpChk = h('input', { type: 'checkbox', class: 'apple-switch', role: 'switch', checked: Boolean(g.ntp_enabled), disabled: dis });
  ntpChk.checked = Boolean(g.ntp_enabled);
  const lanNtpChk = h('input', { type: 'checkbox', class: 'apple-switch', role: 'switch', checked: g.ntp_server_enabled !== false, disabled: dis });
  lanNtpChk.checked = g.ntp_server_enabled !== false;
  const ntpIn = h('input', {
    class: 'input mono',
    type: 'text',
    value: (g.ntp_servers || []).join(', '),
    disabled: dis,
    placeholder: 'ntp.aliyun.com, time.apple.com',
  });
  ntpIn.value = (g.ntp_servers || []).join(', ');
  for (const el of [hIn, tIn, ntpIn]) el.addEventListener('input', () => { dirty = true; });
  for (const el of [ntpChk, lanNtpChk]) el.addEventListener('change', () => { dirty = true; });

  const errBox = h('div', null);
  const svBtn = mkB(
    '保存常规设置',
    'btn-sm btn-primary',
    async () => {
      if (dis || saving) return;
      clr(errBox);
      const hostname = hIn.value.trim();
      const zonename = zSel.value.trim() || 'Asia/Shanghai';
      const timezone = tIn.value.trim() || 'CST-8';
      const ntp_enabled = Boolean(ntpChk.checked);
      const ntp_server_enabled = Boolean(lanNtpChk.checked);
      const ntp_servers = ntpIn.value
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      if (!hostname || hostname.length > 63 || !HOST_RE.test(hostname)) {
        errBox.appendChild(A('warn', '主机名格式无效', '仅支持字母、数字、连字符 - 与点号 .（1~63 位，不支持下划线 _）。'));
        return;
      }
      saving = true;
      svBtn.disabled = true;
      svBtn.textContent = '保存中…';
      try {
        await ctx.api.post('/api/system/general', { hostname, timezone, zonename, ntp_enabled, ntp_server_enabled, ntp_servers }, T15);
        dirty = false;
        ctx.store.toast(`常规与时间设置已保存 (${hostname})`, 'ok');
        onSaved(hostname, zonename);
      } catch (e) {
        errBox.appendChild(A('danger', '保存失败', errS(e)));
      } finally {
        saving = false;
        if (svBtn.isConnected !== false) {
          svBtn.disabled = dis;
          svBtn.textContent = '保存常规设置';
        }
      }
    },
    { disabled: dis }
  );

  const card = C(
    hd(row(8, h('h3', null, '常规信息与时间授时'), B('muted', ota.board_id || ctx.board?.board_id || 'Router')), svBtn),
    stk(
      12,
      genErr ? errRetry('读取常规设置失败', genErr, reload) : null,
      errBox,
      fld('路由器主机名', hIn, hint('显示于局域网设备发现与系统标识中')),
      ledRow,
      h('div', { class: 'form-grid' }, fld('所在地区与时区', zSel), fld('时区编码', tIn)),
      swRow('自动同步网络时间 (NTP)', g.current_time_utc ? `当前标准时 UTC ${g.current_time_utc}` : '连接互联网后自动校准系统时钟', ntpChk),
      swRow('局域网内网 NTP 授时服务', '为内网摄像头、智能家居与局域网主机提供本地高精度时间同步', lanNtpChk),
      fld(
        '上游授时服务器',
        ntpIn,
        row(
          6,
          hint('快捷填入：'),
          ...NTP_PRESETS.map(([lbl, val]) =>
            mkB(
              lbl,
              'btn-sm btn-ghost',
              () => {
                if (!dis) {
                  ntpIn.value = val;
                  dirty = true;
                }
              },
              { disabled: dis }
            )
          )
        )
      )
    )
  );
  card._busy = () => dirty || saving;
  return card;
}

function localFlashCard(ctx, ota, g) {
  const locked = isRo(ctx);
  const nandRo = Boolean(g.heyang_nand_read_only_guard || ota.heyang_read_only_guard);
  const dis = locked || nandRo;
  const ver = fVer(ota.current_version);
  let ph = 'idle';
  let err = '';
  let stg = null;
  let keep = true;
  let ctrl = null;
  let seq = 0;
  let stopP = null;
  let fName = '';
  let done = 0;
  let tot = 0;
  let note = '';
  let wrap = null;

  const bdg = B(dis || ota.boot_confirmed == null ? 'muted' : ota.boot_confirmed ? 'ok' : 'warn', locked ? '回放只读' : nandRo ? '只读保护' : ota.boot_confirmed == null ? '启动状态未知' : ota.boot_confirmed ? '分区状态正常' : '启动待确认');
  const setB = (t, s) => {
    bdg.className = `badge badge-${t}`;
    bdg.textContent = s;
  };
  const host = stk(12);
  const fIn = h('input', { type: 'file', accept: '.bin', style: { display: 'none' } });
  const clrSrv = async () => {
    try {
      await ctx.api.del('/api/system/ota/upload', undefined, T15);
    } catch (_) {}
  };

  async function cancelUp() {
    seq += 1;
    if (ctrl) {
      try {
        ctrl.abort();
      } catch (_) {}
      ctrl = null;
    }
    ph = 'idle';
    err = '';
    stg = null;
    await clrSrv();
    ctx.store.toast('已取消上传并清理临时固件文件', 'warn');
    paint();
  }

  async function startUp(file) {
    if (dis || !file) return;
    err = '';
    stg = null;
    const name = String(file.name || '').trim();
    const lo = name.toLowerCase();
    if (!name) {
      err = '无法读取所选固件文件名';
      paint();
      return;
    }
    if (lo.endsWith('.itb') || lo.includes('transit')) {
      err = '已拦截 .itb 过渡引导镜像，请选择正式的 *-sysupgrade.bin 升级固件。';
      ctx.store.toast('已拦截不兼容的 .itb 镜像', 'danger');
      paint();
      return;
    }
    if (!lo.endsWith('.bin')) {
      err = '仅支持 .bin 格式的路由器升级固件包';
      paint();
      return;
    }
    const sz = Number(file.size || 0);
    if (sz <= 0 || sz > OTA_MAX) {
      err = sz <= 0 ? '固件文件为空' : `固件大小 ${fmtBytes(sz)} 超过 64 MiB 安全上限`;
      paint();
      return;
    }

    const my = ++seq;
    const ac = typeof AbortController !== 'undefined' ? new AbortController() : null;
    ctrl = ac;
    ph = 'uploading';
    fName = name;
    done = 0;
    tot = sz;
    note = '正在分片上传至内存暂存区…';
    paint();
    try {
      let last = null;
      for (let off = 0; off < sz; off += OTA_CH) {
        if (my !== seq || ac?.signal?.aborted) return;
        const end = Math.min(sz, off + OTA_CH);
        const fin = end >= sz ? 1 : 0;
        const sl = file.slice(off, end);
        const buf = typeof sl.arrayBuffer === 'function' ? await sl.arrayBuffer() : sl;
        if (my !== seq || ac?.signal?.aborted) return;
        if (fin) {
          note = '正在完成完整性校验与硬件兼容性预检…';
          paint();
        }
        last = await uploadBin(ctx, `/api/system/ota/upload?offset=${off}&total=${sz}&filename=${encodeURIComponent(name)}&final=${fin}`, buf, { signal: ac?.signal });
        if (my !== seq || ac?.signal?.aborted) return;
        done = end;
        if (!fin) paint();
      }
      if (my !== seq || ac?.signal?.aborted) return;
      ctrl = null;
      stg = last || {};
      ph = 'staged';
      keep = true;
      ctx.store.toast(stg.sysupgrade_test_ok ? '本地固件兼容性预检通过' : '固件未通过兼容性校验', stg.sysupgrade_test_ok ? 'ok' : 'danger');
      paint();
    } catch (e) {
      if (my !== seq || e?.name === 'AbortError') return;
      ctrl = null;
      ph = 'idle';
      err = errS(e);
      await clrSrv();
      ctx.store.toast(`上传失败：${err}`, 'danger');
      paint();
    }
  }

  function confirmFlash() {
    if (!stg?.sysupgrade_test_ok || dis) return;
    const eBox = h('div', null);
    const go = mkB('确认立即刷写', 'btn-danger', async () => {
      clr(eBox);
      go.disabled = true;
      go.textContent = '刷写中…';
      try {
        const prevBootId = await readBootId();
        const r = await ctx.api.post('/api/system/ota/flash', { expected_sha256: stg.sha256, keep_config: Boolean(keep) }, { timeoutMs: 60000 });
        ctx.store.closeModal();
        if (stopP) stopP();
        ph = 'flashing';
        stopP = mountProbe(ctx, host, () => wrap, {
          waitSec: 90,
          prevBootId,
          title: '正在写入新固件并重启，请勿切断电源！',
          detail: `${(r?.keep_config ?? keep) ? '保留当前配置与已装插件列表' : '清除配置恢复初始设置'} · 校验指纹 ${String(r?.sha256 || stg.sha256 || '').slice(0, 16)}…`,
          onBadge: setB,
        });
      } catch (e) {
        eBox.appendChild(A('danger', '刷写失败', errS(e)));
        if (go.isConnected !== false) {
          go.disabled = false;
          go.textContent = '确认立即刷写';
        }
      }
    });
    ctx.store.openModal(
      '确认刷写本地固件',
      stk(
        12,
        A('danger', '升级期间请勿断电', keep ? '将写入新固件并无损保留现有宽带、无线与防火墙配置，耗时约 90 秒。' : '将清空全部个人配置并恢复出厂默认，请确认已完成配置备份！'),
        eBox,
        kv([
          ['固件文件名', stg.filename || fName, MN_B],
          ['固件体积', fmtBytes(stg.size_bytes || tot), MN],
          ['SHA-256 指纹', stg.sha256 || '--', MN_S],
          ['升级策略', keep ? '保留当前配置' : '清除全部配置'],
        ])
      ),
      mFoot(ctx, go)
    );
  }

  fIn.addEventListener('change', () => {
    const f = fIn.files?.[0];
    fIn.value = '';
    if (f) startUp(f);
  });

  function paint() {
    clr(host);
    if (ph === 'uploading') {
      const pct = tot > 0 ? Math.min(100, Math.round((done / tot) * 100)) : 0;
      setB('info', `上传中 ${pct}%`);
      host.appendChild(
        h(
          'div',
          { class: 'stack soft-panel' },
          h('div', { class: 'spread' }, h('strong', { class: 'mono t-body sys-brk' }, fName), h('span', { class: 'mono hint' }, `${fmtBytes(done)} / ${fmtBytes(tot)} (${pct}%)`)),
          h('div', { class: 'pbar' }, h('div', { style: { width: `${Math.max(2, pct)}%`, background: 'var(--accent)' } })),
          h('div', { class: 'spread' }, hint(note), mkB('取消上传', 'btn-sm btn-danger', cancelUp))
        )
      );
      return;
    }
    if (ph === 'staged' && stg) {
      const ok = Boolean(stg.sysupgrade_test_ok);
      setB(ok ? 'ok' : 'danger', ok ? '预检通过' : '预检未通过');
      const chk = h('input', { type: 'checkbox', class: 'apple-switch', role: 'switch', checked: keep, disabled: !ok || dis });
      chk.checked = keep;
      chk.addEventListener('change', () => {
        keep = Boolean(chk.checked);
      });
      host.appendChild(A(ok ? 'ok' : 'danger', ok ? '固件签名与机型兼容性校验通过' : '固件兼容性校验未通过', ok ? '已验证镜像完整且适配当前硬件，可安全升级。' : '当前镜像与本机硬件或分区不匹配，已拦截刷写。'));
      host.appendChild(
        kv([
          ['固件文件', stg.filename || fName, MN_B],
          ['镜像大小', fmtBytes(stg.size_bytes || tot), MN],
          ['SHA-256', stg.sha256 || '--', MN_S],
          ['兼容机型', `${stg.board || ota.compatible || '--'}`, MN],
        ])
      );
      if (stg.test_output && String(stg.test_output).trim()) {
        host.appendChild(h('pre', { class: 'code-block', style: { maxHeight: '100px' } }, String(stg.test_output).trim()));
      }
      host.appendChild(swRow('保留当前配置', '保留宽带账号、Wi-Fi 密码、端口转发及插件配置', chk));
      host.appendChild(
        h(
          'div',
          { class: 'spread', style: { gap: '10px' } },
          mkB(
            '取消并重选',
            '',
            async () => {
              await clrSrv();
              stg = null;
              ph = 'idle';
              err = '';
              ctx.store.toast('已清除暂存固件', 'info');
              paint();
            },
            { disabled: locked }
          ),
          mkB('立即刷写并重启', 'btn-primary', confirmFlash, { disabled: !ok || dis })
        )
      );
      return;
    }
    setB(dis || ota.boot_confirmed == null ? 'muted' : ota.boot_confirmed ? 'ok' : 'warn', locked ? '回放只读' : nandRo ? '只读保护' : ota.boot_confirmed == null ? '启动状态未知' : ota.boot_confirmed ? '分区正常' : '启动待确认');
    if (err) host.appendChild(A('danger', '本地固件校验未通过', err));
    if (nandRo) host.appendChild(A('warn', '闪存只读保护已开启', '当前硬件闪存处于只读保护模式，已锁定刷写操作。'));
    const dz = h(
      'div',
      { class: 'apk-dropzone soft-panel spread' },
      stk(
        2,
        h('strong', { class: 't-sub' }, dis ? (locked ? '回放只读模式已锁定本地升级' : '闪存只读保护已锁定刷写') : '拖放本地 .bin 固件包至此，或点击选择文件升级'),
        hint('自动核验 SHA-256 指纹与机型分区兼容性（默认保留全部用户配置）')
      ),
      mkB(
        '选择本地固件 (.bin)',
        'btn-primary',
        () => {
          if (!dis) fIn.click();
        },
        { disabled: dis }
      )
    );
    if (!dis) {
      const hl = (on) => {
        dz.style.borderColor = on ? 'var(--accent)' : '';
        dz.style.background = on ? 'var(--accent-soft)' : '';
      };
      dz.addEventListener('dragover', (e) => {
        e.preventDefault();
        hl(true);
      });
      dz.addEventListener('dragleave', () => hl(false));
      dz.addEventListener('drop', (e) => {
        e.preventDefault();
        hl(false);
        const f = e.dataTransfer?.files?.[0];
        if (f) startUp(f);
      });
    }
    host.appendChild(dz);
  }

  paint();
  const hasDualSlot = Boolean(ota.supports_automatic_slot_rollback || ota.backup_slot_version);
  const partitionTiles = h(
    'div',
    { class: 'grid-2' },
    h(
      'div',
      { class: 'metric-cell' },
      hd(h('span', { class: 't-caption t-muted' }, '当前运行系统'), dot(ota.boot_confirmed == null ? 'muted' : ota.boot_confirmed ? 'ok' : 'warn')),
      h('strong', { class: 'mono t-title' }, `FerroOS ${ver}`),
      hint(ota.boot_confirmed == null ? '启动状态未上报' : ota.boot_confirmed ? '启动正常 · 已确认持久化运行' : '启动验证中 · 待确认稳定运行')
    ),
    h(
      'div',
      { class: 'metric-cell' },
      hd(
        h('span', { class: 't-caption t-muted' }, hasDualSlot ? '备用回退分区' : '闪存分区与升级防损保护'),
        dot(hasDualSlot ? 'info' : 'ok')
      ),
      h(
        'strong',
        { class: 'mono t-sub' },
        hasDualSlot ? `FerroOS ${fVer(ota.backup_slot_version)}` : ota.layout_description || fTopo(ota.flash_topology)
      ),
      hint(ota.kernel_partition_bytes ? `内核分区上限 ${fmtBytes(ota.kernel_partition_bytes)}` : '内核分区上限未上报')
    )
  );

  wrap = C(hd(row(8, h('h3', null, '固件分区状态与本地升级 (.bin)'), bdg), null), stk(12, partitionTiles, fIn, host));
  wrap._uploadBusy = () => ph !== 'idle';
  wrap._cleanup = () => {
    seq += 1;
    if (ctrl) {
      try {
        ctrl.abort();
      } catch (_) {}
      ctrl = null;
    }
    if (stopP) {
      stopP();
      stopP = null;
    }
  };
  return wrap;
}

export async function otaTab(ctx, reload, stateRef) {
  const [oS, gS, pS] = await Promise.allSettled([
    ctx.api.get('/api/system/ota', T15),
    ctx.api.get('/api/system/general', T15),
    ctx.api.get('/api/system/power-save', T15),
  ]);
  const oErr = oS.status === 'rejected' ? errS(oS.reason) : '';
  const gErr = gS.status === 'rejected' ? errS(gS.reason) : '';
  const pErr = pS.status === 'rejected' ? errS(pS.reason) : '';
  const ota = oS.status === 'fulfilled' && oS.value ? oS.value : {};
  const gr = gS.status === 'fulfilled' && gS.value ? gS.value : {};
  const powerData = pS.status === 'fulfilled' && pS.value && typeof pS.value === 'object' ? pS.value : null;
  const g = {
    hostname: gr.hostname || 'FerroOS',
    timezone: gr.timezone || 'CST-8',
    zonename: gr.zonename || 'Asia/Shanghai',
    current_time_utc: gr.current_time_utc || '',
    ntp_enabled: gr.ntp_enabled !== false,
    ntp_server_enabled: gr.ntp_server_enabled !== false,
    ntp_servers: Array.isArray(gr.ntp_servers) ? gr.ntp_servers : [],
    log_size_kb: gr.log_size_kb || 512,
    log_ip: gr.log_ip || '',
    log_port: gr.log_port || 514,
    log_proto: gr.log_proto || 'udp',
    uptime_sec: gr.uptime_sec,
    loadavg: gr.loadavg || '',
    mem_total_kib: gr.mem_total_kib,
    mem_available_kib: gr.mem_available_kib,
    cpu_opp_max_mhz: gr.cpu_opp_max_mhz || 1200,
    cpu_cur_mhz: gr.cpu_cur_mhz,
    soc_temp_millic: gr.soc_temp_millic,
    cpufreq: gr.cpufreq || null,
    heyang_nand_read_only_guard: Boolean(gr.heyang_nand_read_only_guard || ota.heyang_read_only_guard),
  };

  const ver = fVer(ota.current_version);
  const memT = ota.mem_total_bytes || (g.mem_total_kib ? g.mem_total_kib * 1024 : 0);
  const memA = ota.mem_available_bytes || (g.mem_available_kib ? g.mem_available_kib * 1024 : 0);
  const locked = isRo(ctx);
  const nandRo = g.heyang_nand_read_only_guard;
  const defaultKeepFor = (s) => (s?.phase === 'ready' ? s.keep_config !== false : true);
  let st = { ...ota };
  let keep = defaultKeepFor(ota);
  let keepLocked = false;
  let autoAp = false;
  let pollTm = null;
  let pollGeneration = 0;
  let disposed = false;
  let pollBusy = false;
  let stopRb = null;
  let hero = null;
  const bn = h('div', { style: { display: 'none' } });
  const stopP = () => {
    ++pollGeneration;
    clearTimeout(pollTm);
    pollTm = null;
  };
  const busyP = (p) => p === 'downloading' || p === 'verifying';

  async function execApply() {
    autoAp = false;
    stopP();
    const gen = pollGeneration;
    try {
      const prevBootId = await readBootId();
      if (disposed || gen !== pollGeneration) return;
      const r = await ctx.api.post('/api/system/ota/apply', { action: 'apply', keep_config: keep }, { timeoutMs: 35000 });
      st = { ...st, phase: 'flashing', keep_config: keep, state_message: r?.message || '正在写入固件并重启…' };
      paintOta(st, '', prevBootId);
      ctx.store.toast('已启动固件升级刷写，请勿断电', 'warn');
    } catch (e) {
      st = { ...st, phase: 'error', state_error: errS(e) };
      keep = true;
      paintOta(st, '');
      ctx.store.toast(`刷写失败：${errS(e)}`, 'danger');
    }
  }

  function trigApply(forceConfirm) {
    if (locked || nandRo) return;
    if (forceConfirm || !keep) {
      const sv = fVer(st.state_version || st.latest_version || '新固件');
      const go = mkB('确认立即刷写', 'btn-danger', () => {
        ctx.store.closeModal();
        execApply();
      });
      ctx.store.openModal(
        `确认刷写 ${sv}`,
        A(
          keep ? 'warn' : 'danger',
          keep ? '升级期间请勿切断电源' : '高风险 · 将清除全部用户配置',
          keep ? `刷写 ${sv} 并完整保留现有配置，设备重启约需 90 秒。` : `您未勾选保留当前配置，刷写 ${sv} 后路由器将恢复出厂默认状态！`
        ),
        mFoot(ctx, go)
      );
      return;
    }
    execApply();
  }

  function startPoll() {
    stopP();
    const gen = pollGeneration;
    const schedule = () => {
      if (!disposed && gen === pollGeneration) pollTm = setTimeout(poll, 1500);
    };
    async function poll() {
      if (disposed || gen !== pollGeneration) return;
      if (pollBusy) return schedule();
      pollBusy = true;
      try {
        const r = await ctx.api.get('/api/system/ota', { timeoutMs: 12000, noCache: true });
        if (gen !== pollGeneration) return;
        st = { ...st, ...(r || {}) };
        if (st.phase === 'ready' && st.ready_to_flash && autoAp) return execApply();
        if (!busyP(st.phase) && st.phase !== 'flashing') {
          autoAp = false;
          keepLocked = false;
          keep = defaultKeepFor(st);
        }
        paintOta(st, '');
        if (!busyP(st.phase)) stopP();
      } catch (_) {
        // Retry transient read errors without overlapping the previous request.
      } finally {
        pollBusy = false;
        schedule();
      }
    }
    schedule();
  }

  function startUpgrade() {
    if (disposed || locked || nandRo) return;
    const nv = fVer(st.latest_version || st.target_version || '新版本');
    const go = mkB('开始下载并升级', 'btn-primary', async () => {
      ctx.store.closeModal();
      stopP();
      const gen = pollGeneration;
      autoAp = true;
      keepLocked = true;
      try {
        const r = await ctx.api.post('/api/system/ota/apply', { action: 'download', keep_config: keep }, { timeoutMs: 25000 });
        if (gen !== pollGeneration) return;
        st = { ...st, ...(r || {}), phase: r?.phase && r.phase !== 'idle' ? r.phase : 'downloading', state_error: null };
        paintOta(st, '');
        if (st.phase === 'ready' && st.ready_to_flash) await execApply();
        else startPoll();
      } catch (e) {
        if (gen !== pollGeneration) return;
        autoAp = false;
        keepLocked = false;
        keep = true;
        st = { ...st, phase: 'error', state_error: errS(e) };
        paintOta(st, '');
        ctx.store.toast(`启动下载失败：${errS(e)}`, 'danger');
      }
    });
    ctx.store.openModal(
      `确认在线升级至 ${nv}`,
      stk(
        12,
        A(keep ? 'warn' : 'danger', '升级期间请保持供电稳定', `${fVer(st.current_version)} → ${nv}（${keep ? '保留当前配置' : '清除配置恢复默认'}），下载校验通过后自动写入重启。`),
        st.release_notes ? h('div', { class: 'ota-notes' }, st.release_notes) : null
      ),
      mFoot(ctx, go)
    );
  }

  async function cancelOta() {
    if (disposed || locked) return;
    autoAp = false;
    stopP();
    const gen = pollGeneration;
    try {
      const r = await ctx.api.post('/api/system/ota/apply', { action: 'cancel' }, T15);
      if (gen !== pollGeneration) return;
      st = { ...st, ...(r || {}) };
      if (!busyP(st.phase)) {
        keepLocked = false;
        keep = defaultKeepFor(st);
      }
      paintOta(st, '');
      ctx.store.toast(st.phase === 'idle' ? '已取消在线升级任务' : `当前状态：${st.phase}`, st.phase === 'idle' ? 'info' : 'warn');
      if (busyP(st.phase)) startPoll();
    } catch (e) {
      if (gen !== pollGeneration) return;
      ctx.store.toast(`取消失败：${errS(e)}`, 'danger');
      startPoll();
    }
  }

  const mkKeep = () => {
    const dis = locked || keepLocked || autoAp || busyP(st.phase) || st.phase === 'flashing';
    const c = h('input', {
      type: 'checkbox',
      class: 'apple-switch',
      role: 'switch',
      checked: keep,
      disabled: dis,
      onChange: () => {
        keep = c.checked;
      },
    });
    c.checked = keep;
    return h('label', { class: `ota-keep-lbl${dis ? ' is-disabled' : ''}` }, c, h('span', null, '保留当前配置'));
  };

  function paintOta(s, at, prevBootId = '') {
    if (disposed) return;
    clr(bn);
    const ph = s.phase || 'idle';
    chkBtn.disabled = locked || busyP(ph) || ph === 'flashing';
    const vL = fVer(s.current_version || ota.current_version);
    const nv = s.latest_version || s.target_version || '';
    const sv = s.state_version || nv;
    if (ph === 'flashing') {
      stopP();
      bn.style.display = 'block';
      if (!stopRb) {
        stopRb = mountProbe(ctx, bn, () => hero, {
          waitSec: 90,
          prevBootId,
          targetVersion: sv ? fVer(sv) : '',
          title: `正在写入新固件 ${sv ? fVer(sv) : ''}`.trim(),
          detail: s.state_message || '正在写入闪存并重新引导设备，请勿断电。',
        });
      }
      return;
    }
    if (busyP(ph)) {
      const pct = Math.max(2, Math.min(100, +(s.percent || 0)));
      const info =
        s.bytes_total > 0
          ? `${fmtBytes(s.bytes_done)} / ${fmtBytes(s.bytes_total)} (${pct}%)${s.speed_bps > 0 ? ` · ${fmtBytes(s.speed_bps)}/s` : ''}${s.eta_sec > 0 ? ` · 预计剩余 ${s.eta_sec}s` : ''}`
          : s.state_message || '正在连接固件更新源…';
      bn.appendChild(
        h(
          'div',
          { class: 'ota-box stack' },
          h(
            'div',
            { class: 'spread' },
            h('strong', null, `${ph === 'verifying' ? '正在校验数字签名' : '正在下载更新包'} · ${fVer(sv)}`),
            mkB('取消下载', 'btn-sm btn-danger', cancelOta, { disabled: locked })
          ),
          h('div', { class: 'pbar' }, h('div', { style: { width: `${pct}%`, background: ph === 'verifying' ? 'var(--amber-dot)' : 'var(--accent)' } })),
          hint(info)
        )
      );
      bn.style.display = 'block';
      return;
    }
    if (ph === 'ready' && s.ready_to_flash) {
      bn.appendChild(
        stk(
          10,
          A('ok', `更新包 ${fVer(sv)} 已就绪`, s.state_message || '数字签名、SHA-256 指纹与硬件兼容性预检均已通过。'),
          h(
            'div',
            { class: 'spread' },
            mkKeep(),
            row(8, mkB('清除暂存包', 'btn-sm', cancelOta, { disabled: locked }), mkB('立即刷写并重启', 'btn-primary', () => trigApply(true), { disabled: locked || nandRo }))
          )
        )
      );
      bn.style.display = 'block';
      return;
    }
    const items = [];
    if (ph === 'error' || s.state_error || s.check_error || s.error) {
      items.push(A('warn', `更新状态提醒${at ? `（${at}）` : ''}`, String(s.state_error || s.check_error || s.error || '在线升级检测异常')));
    }
    if (s.update_available && nv) {
      const guardErr = nandRo
        ? '闪存只读保护已开启，禁止刷写'
        : s.board_supported === false
          ? '当前硬件型号不在支持列表中'
          : s.compat_matched === false
            ? '分区结构不兼容，需使用指定过渡包'
            : s.enough_ram === false
              ? s.ram_message || '当前可用内存不足，请重启释放内存后再试'
              : '';
      items.push(
        h(
          'div',
          { class: 'ota-box ota-box-hi stack' },
          h(
            'div',
            { class: 'spread' },
            h('strong', { style: { color: 'var(--accent)' } }, `发现新版本 ${fVer(nv)}${+s.download_size > 0 ? ` · ${fmtBytes(s.download_size)}` : ''}${at ? `（${at}）` : ''}`),
            B('info', `${vL} → ${fVer(nv)}`)
          ),
          s.release_notes || s.message ? h('div', { class: 'ota-notes' }, s.release_notes || s.message) : null,
          guardErr ? h('span', { class: 'hint', style: { color: 'var(--red)' } }, guardErr) : null,
          h('div', { class: 'spread' }, mkKeep(), mkB('立即升级', 'btn-primary', startUpgrade, { disabled: locked || Boolean(guardErr) }))
        )
      );
    } else if (at && !items.length) {
      const ok = +(s.checked_at || 0) > 0;
      items.push(
        A(
          ok ? (s.boot_confirmed ? 'ok' : 'warn') : 'warn',
          ok ? `已是最新版本 ${vL}（${at}）` : `未能连接更新源（${at}）`,
          ok ? s.check_message || s.message || (s.boot_confirmed ? '当前固件运行稳定。' : '当前分区启动状态待确认。') : '暂未获取到远程版本清单，请检查外网连接后重试。'
        )
      );
    }
    for (const n of items) bn.appendChild(n);
    bn.style.display = items.length ? 'block' : 'none';
  }

  let chkBusy = false;
  const chkBtn = mkB(
    '检查更新',
    'btn-primary',
    async () => {
      if (disposed || locked || chkBusy || busyP(st.phase) || st.phase === 'flashing') return;
      const gen = pollGeneration;
      chkBusy = true;
      chkBtn.disabled = true;
      chkBtn.textContent = '检查中…';
      try {
        const r = await ctx.api.get('/api/system/ota?check=1', { timeoutMs: 25000 });
        if (gen !== pollGeneration) return;
        st = { ...st, ...(r || {}) };
        keep = defaultKeepFor(st);
        paintOta(st, clock());
        if (busyP(st.phase)) startPoll();
        if (typeof window !== 'undefined') window.dispatchEvent(new CustomEvent('ferro:ota-updated', { detail: st }));
        const hasE = Boolean(st.check_error || st.error);
        const ok = +(st.checked_at || 0) > 0;
        ctx.store.toast(
          st.update_available
            ? `发现新版本：${fVer(st.latest_version)}`
            : hasE
              ? `检查异常：${st.check_error || st.error}`
              : ok
                ? `已是最新版本：${fVer(st.current_version)}`
                : '暂未获取到远程更新清单',
          st.update_available ? 'info' : hasE || !ok ? 'warn' : 'ok'
        );
      } catch (e) {
        if (gen !== pollGeneration) return;
        clr(bn);
        bn.appendChild(A('danger', '检查更新失败', errS(e)));
        bn.style.display = 'block';
        ctx.store.toast(`检查失败：${errS(e)}`, 'danger');
      } finally {
        chkBusy = false;
        if (chkBtn.isConnected !== false) {
          chkBtn.disabled = locked || busyP(st.phase) || st.phase === 'flashing';
          chkBtn.textContent = '检查更新';
        }
      }
    },
    { disabled: locked }
  );

  let liveHost = gr.hostname;
  let liveZone = gr.zonename;
  let liveUp = g.uptime_sec;
  let liveMemT = memT;
  let liveMemA = memA;
  const fmtMeta = () =>
    [
      liveHost,
      liveZone,
      liveUp != null ? `已运行 ${fmtDuration(liveUp)}` : '',
      liveMemA > 0 && liveMemT > 0 ? `可用内存 ${fmtBytes(liveMemA)} / ${fmtBytes(liveMemT)}` : '',
    ]
      .filter(Boolean)
      .join(' · ');
  const metaEl = h('div', { class: 't-caption t-muted mono' }, fmtMeta());

  const setupBtn = mkB('一键满速向导', '', () => goRoute(ctx, 'system/setup'));
  hero = C(
    null,
    stk(
      14,
      oErr ? errRetry('读取系统升级状态失败', oErr, reload) : null,
      h(
        'div',
        { class: 'ota-hero-row' },
        h(
          'div',
          { class: 'ota-hero-id' },
          renderBrandLogoSvg({ size: 38, variant: 'brand' }),
          h(
            'div',
            { class: 'ota-hero-copy' },
            row(
              8,
              h('h2', { class: 'section-title' }, ota.board_label || ota.board_id || ctx.board?.model || 'FerroOS 智能网关'),
              B('info', `FerroOS ${ver}`),
              h('span', { class: 'ota-boot-chip' }, dot(ota.boot_confirmed == null ? 'muted' : ota.boot_confirmed ? 'ok' : 'warn'), ota.boot_confirmed == null ? '启动状态未知' : ota.boot_confirmed ? '系统分区稳定' : '启动待确认')
            ),
            metaEl
          )
        ),
        h('div', { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } }, setupBtn, chkBtn)
      ),
      bn
    )
  );
  if (st.update_available || (st.phase && st.phase !== 'idle')) {
    paintOta(st, '');
    if (busyP(st.phase)) startPoll();
  }

  const led = !gErr ? panelLedSwitch(ctx, gr.led_enabled) : null;
  const general = genCard(ctx, g, gErr, ota, reload, led?.el, (hostname, zonename) => {
    liveHost = hostname;
    liveZone = zonename;
    metaEl.textContent = fmtMeta();
  });
  const flashCard = localFlashCard(ctx, ota, g);
  const powerPanel = renderUnifiedPowerPanel(ctx, { general: g, genErr: gErr, powerData, powerErr: pErr, onReload: reload });

  const overviewPane = stk(
    16,
    hero,
    h('div', { class: 'dual-panel-grid grid-2' }, general, flashCard)
  );
  const powerPane = stk(16, powerPanel.el);

  let activeTab = stateRef?.otaTab === 'power' ? 'power' : 'overview';
  const syncTab = (next) => {
    activeTab = next === 'power' ? 'power' : 'overview';
    if (stateRef) stateRef.otaTab = activeTab;
    tabs.sync(activeTab);
    overviewPane.hidden = activeTab !== 'overview';
    overviewPane.style.display = activeTab === 'overview' ? '' : 'none';
    powerPane.hidden = activeTab !== 'power';
    powerPane.style.display = activeTab === 'power' ? '' : 'none';
  };
  const tabs = mkTabs(
    [
      ['overview', '系统概览与固件升级'],
      ['power', '性能与能效管理'],
    ],
    activeTab,
    '常规与更新',
    syncTab
  );
  syncTab(activeTab);

  const wrap = stk(16, tabs.el, overviewPane, powerPane);
  wrap._handlesSse = true;
  let unsubGen = ctx.sse?.onTopic?.('sys_general.delta', (nextG) => {
    if (!nextG || typeof nextG !== 'object' || !wrap.isConnected || isRo(ctx) || ctx.store?.getState?.()?.livePaused) return;
    if (nextG.hostname) liveHost = nextG.hostname;
    if (nextG.zonename) liveZone = nextG.zonename;
    if (nextG.uptime_sec != null) liveUp = nextG.uptime_sec;
    if (nextG.mem_total_kib != null && +nextG.mem_total_kib > 0) liveMemT = +nextG.mem_total_kib * 1024;
    if (nextG.mem_available_kib != null && +nextG.mem_available_kib > 0) liveMemA = +nextG.mem_available_kib * 1024;
    metaEl.textContent = fmtMeta();
    powerPanel.patchLive(nextG);
    led?.paint(nextG.led_enabled);
  });
  wrap._sseBusy = () =>
    chkBusy
    || busyP(st.phase)
    || st.phase === 'flashing'
    || Boolean(general._busy?.())
    || Boolean(flashCard._uploadBusy?.())
    || Boolean(powerPanel.isBusy?.());
  wrap._cleanup = () => {
    disposed = true;
    autoAp = false;
    if (unsubGen) {
      const fn = unsubGen;
      unsubGen = null;
      fn();
    }
    stopP();
    if (stopRb) {
      stopRb();
      stopRb = null;
    }
    flashCard._cleanup?.();
  };
  return wrap;
}
