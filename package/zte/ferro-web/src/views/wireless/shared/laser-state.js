// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.5.0 Wireless Shared Leaf — FTTR 1490nm 3-State Model & 0/1/3/8s Readback Verification
// Layer 0 (zero view dependencies; breaks mesh.js -> fttr.js coupling).
// Safety invariant: NEVER infer laser=null/unknown as OFF; NEVER claim safe-to-look-at.

export const FTTR_API = '/api/wireless/fttr';
export const FTTR_LASER_API = '/api/wireless/fttr/laser';
export const READBACK_DELAYS_MS = Object.freeze([0, 1000, 3000, 8000]);

export function formatFttrOwnerLabel(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  if (/fttr/i.test(s)) return 'FTTR 光网主控';
  if (/miniolt/i.test(s)) return '旧版光口服务';
  if (/zwrt[-_]?olt|\bolt\b/i.test(s)) return '下联光口服务';
  return '其他光口服务';
}

export function extractFttrOnus(data) {
  const olt = data?.olt_live || null;
  const candidates = [
    olt?.['从光猫列表'],
    olt?.onus?.['从光猫列表'],
    data?.onus_live?.['从光猫列表'],
    data?.onus?.['从光猫列表'],
    olt?.onus,
    data?.onus,
  ];
  for (const c of candidates) {
    if (Array.isArray(c)) return c;
  }
  return null;
}

export function resolveLaserState(data, olt, opt) {
  const raw = olt?.['下行激光已开启'] ?? opt?.['激光已开启'] ?? olt?.laser_on ?? data?.laser_on;
  if (raw === true) {
    return { state: 'on', label: '下行激光已开启', shortLabel: '已开启', tone: 'ok', isOn: true, isOff: false, known: true };
  }
  if (raw === false) {
    return { state: 'off', label: '下行激光已关闭', shortLabel: '已关闭', tone: 'muted', isOn: false, isOff: true, known: true };
  }
  return { state: 'unknown', label: '激光状态待核验', shortLabel: '待核验', tone: 'warn', isOn: false, isOff: false, known: false };
}

export function resolveConfiguredState(data, ownership) {
  if (typeof data?.configured_enabled === 'boolean') return data.configured_enabled;
  return Array.isArray(ownership?.enabled_in_uci) ? ownership.enabled_in_uci.length > 0 : null;
}

export function resolveRunningState(data, olt, ownership) {
  const rawRun = String(olt?.['运行状态'] || '').toLowerCase();
  if (rawRun === 'failed' || rawRun === 'error' || olt?.['故障状态'] === true) {
    return { running: false, failed: true, unknown: false, label: '运行异常', tone: 'danger' };
  }
  if (rawRun === 'running' || olt?.running === true || data?.service_running === true) {
    return { running: true, failed: false, unknown: false, label: '服务运行中', tone: 'ok' };
  }
  if (ownership?.holder_alive && ownership?.active_owner) {
    return { running: true, failed: false, unknown: false, label: '服务运行中', tone: 'info' };
  }
  if (
    olt?.running === false
    || data?.service_running === false
    || ownership?.holder_alive === false
    || ['stopped', 'disabled', 'inactive', '已停用'].includes(rawRun)
  ) {
    return { running: false, failed: false, unknown: false, label: '已停用', tone: 'muted' };
  }
  return { running: false, failed: false, unknown: true, label: '状态未上报', tone: 'muted' };
}

export function readFttrSummary(fttr) {
  if (!fttr || typeof fttr !== 'object') return null;
  const supported = fttr?.capabilities?.supported;
  if (supported === false) return { supported: false };
  const ownership = fttr.ownership || {};
  const olt = fttr.olt_live || null;
  const opt = olt?.['光模块'] || {};
  const runState = resolveRunningState(fttr, olt, ownership);
  const laser = resolveLaserState(fttr, olt, opt);
  const configuredEnabled = resolveConfiguredState(fttr, ownership);
  const reportedOnus = extractFttrOnus(fttr);
  const onus = reportedOnus || [];
  const states = onus.map((o) => {
    if (typeof o?.online === 'boolean') return o.online;
    const st = String(o?.['状态'] || o?.state || '');
    if (/在线|已桥接|^o5$|^online$/i.test(st)) return true;
    if (/离线|^offline$/i.test(st)) return false;
    return null;
  });
  const totalRaw = olt?.['已登记从光猫总数'] ?? reportedOnus?.length ?? null;
  const complete = Boolean(reportedOnus && totalRaw != null && Number(totalRaw) === onus.length && !states.includes(null));
  const onlineRaw = olt?.['在线从光猫数'] ?? olt?.online_count ?? (complete ? states.filter(Boolean).length : null);
  const onlineCnt = onlineRaw != null && Number.isFinite(Number(onlineRaw)) ? Number(onlineRaw) : 0;
  const totalCnt = totalRaw != null && Number.isFinite(Number(totalRaw)) ? Number(totalRaw) : onlineCnt;
  const txDbm = opt?.['发射光功率dBm'] ?? olt?.olt_tx_dbm ?? null;
  const rxDbm = opt?.['接收光功率dBm'] ?? olt?.olt_rx_dbm ?? null;
  const forcedOffCount = olt?.laser_forced_off != null && Number.isFinite(Number(olt.laser_forced_off))
    ? Number(olt.laser_forced_off)
    : null;
  return {
    supported: supported !== false,
    running: runState.running,
    runState,
    laser,
    laserOn: laser.isOn,
    laserKnown: laser.known,
    configuredEnabled,
    onlineCnt,
    totalCnt,
    onlineReported: onlineRaw != null,
    totalReported: totalRaw != null,
    txDbm,
    rxDbm,
    forcedOffCount,
    hasConflict: Boolean(ownership.has_conflict),
    ownerLabel: formatFttrOwnerLabel(ownership.active_owner),
    supportsLaserOnlyOff: typeof fttr.supports_laser_only_off === 'boolean'
      ? fttr.supports_laser_only_off
      : (ownership.active_owner === 'zte-fttrd' || !ownership.active_owner),
  };
}

export function evaluateLaserReadback(action, snapshot, prevForcedOff = null) {
  const s = readFttrSummary(snapshot);
  if (!s || s.supported === false) {
    return { status: 'pending', tone: 'warn', label: '待核验', detail: '未收到最新光口遥测快照' };
  }
  const forcedOffIncreased = prevForcedOff != null
    && s.forcedOffCount != null
    && s.forcedOffCount > prevForcedOff;

  if (action === 'start' || action === 'laser_on') {
    if (forcedOffIncreased) {
      return {
        status: 'conflict',
        tone: 'danger',
        label: '安全保护触发关光',
        detail: '看门狗检测到异常并触发强制关光，请检查尾纤与光模块状态。',
      };
    }
    if (s.laser.isOn && s.running && (action !== 'start' || s.configuredEnabled !== false)) {
      return {
        status: 'fresh',
        tone: 'ok',
        label: '已核验 · 下行激光开启',
        detail: '设备已报告下行激光开启 · 刚刚核验',
      };
    }
    if (s.laser.isOn && !s.running) {
      return {
        status: 'conflict',
        tone: 'danger',
        label: '状态不一致',
        detail: '激光状态与控制服务运行态不一致，系统正在自动核验最新状态。',
      };
    }
    return { status: 'pending', tone: 'warn', label: '核验中', detail: '等待硬件回报激光开启读数…' };
  }

  if (action === 'laser_off') {
    if (s.laser.isOff) {
      return {
        status: 'fresh',
        tone: 'ok',
        label: '已核验 · 激光已关闭',
        detail: '设备已报告下行激光关闭 · 刚刚核验',
      };
    }
    return { status: 'pending', tone: 'warn', label: '核验中', detail: '等待硬件回报激光关闭读数…' };
  }

  if (action === 'stop') {
    if (s.laser.isOff && !s.running && s.configuredEnabled === false) {
      return {
        status: 'fresh',
        tone: 'ok',
        label: '已核验 · 服务已停用',
        detail: '设备已报告下行激光关闭且服务已停用 · 刚刚核验',
      };
    }
    if (s.laser.isOn && !s.running) {
      return {
        status: 'conflict',
        tone: 'danger',
        label: '状态不一致',
        detail: '服务已停止但激光读数仍报告开启，系统正在持续自动核验，请检查光口状态。',
      };
    }
    return { status: 'pending', tone: 'warn', label: '核验中', detail: '等待服务停用与关光读回确认…' };
  }

  return { status: 'fresh', tone: 'info', label: '已同步', detail: '已刷新最新光口状态' };
}

export async function verifyLaserActionReadback(ctx, action, {
  prevForcedOff = null,
  delaysMs = READBACK_DELAYS_MS,
  onProgress = null,
  isCancelled = null,
} = {}) {
  const schedule = Array.isArray(delaysMs) && delaysMs.length ? delaysMs : READBACK_DELAYS_MS;
  let lastSnapshot = null;
  let lastEval = { status: 'pending', tone: 'warn', label: '待核验', detail: '读回校验超时，页面将继续自动同步硬件状态。' };

  for (let i = 0; i < schedule.length; i += 1) {
    if (isCancelled?.()) return { cancelled: true, status: 'cancelled', snapshot: lastSnapshot };
    const wait = i === 0 ? schedule[0] : Math.max(0, schedule[i] - schedule[i - 1]);
    if (wait > 0) {
      await new Promise((r) => setTimeout(r, wait));
      if (isCancelled?.()) return { cancelled: true, status: 'cancelled', snapshot: lastSnapshot };
    }
    try {
      const snap = await ctx.api.get(FTTR_API, { force: true, noCache: true, bypassCache: true });
      lastSnapshot = snap;
      const ev = evaluateLaserReadback(action, snap, prevForcedOff);
      lastEval = ev;
      onProgress?.({ attempt: i + 1, total: schedule.length, eval: ev, snapshot: snap });
      if (ev.status === 'fresh' || ev.status === 'conflict') {
        return { ...ev, snapshot: snap, attempts: i + 1 };
      }
    } catch (_) {
      onProgress?.({ attempt: i + 1, total: schedule.length, eval: lastEval, snapshot: lastSnapshot });
    }
  }
  return {
    ...lastEval,
    status: lastEval.status === 'conflict' ? 'conflict' : 'pending',
    label: lastEval.status === 'conflict' ? lastEval.label : '待核验（读回超时）',
    detail: lastEval.status === 'conflict'
      ? lastEval.detail
      : '已下发指令，8 秒内尚未收到硬件最终确认，页面将继续自动同步最新状态。',
    snapshot: lastSnapshot,
    attempts: schedule.length,
  };
}
