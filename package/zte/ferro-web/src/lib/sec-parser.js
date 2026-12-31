// SPDX-License-Identifier: GPL-2.0-only
// Shared Hardware Crypto / BTTL SEC Telemetry Parser (zero view dependencies).
// Unified for both views/security/wireguard.js and views/lab/hwdiag.js.

export function parseSec(raw) {
  const s = String(raw || '').trim();
  const out = {
    has: Boolean(s),
    kat: null,
    gcm: false,
    aesGcm: false,
    sha: false,
    sm4: false,
    irqs: 0,
    pkts: 0,
    bytes: 0,
    err: 0,
    trng: 0,
    algs: [],
    fbk: 0,
  };
  if (!s) return out;

  const rx = (k) => new RegExp(`(?:^|\\n)\\s*${k}\\s*:\\s*([^\\n]+)`).exec(s)?.[1] || '';
  const kN = (line, k) => +(new RegExp(`(?:^|\\s)${k}=(\\d+)`).exec(line)?.[1] || 0);

  out.kat = (rx('kat_selftest').split(/\s+/)[0] || '').toUpperCase() || null;
  out.gcm = /^ENABLED/i.test(rx('aes_gcm_hw').trim());
  out.aesGcm = out.gcm;
  out.sm4 = rx('sm4_hw_opcodes').includes('cbc=0x');

  const l1 = rx('pd1_hw_fifo');
  const lcd = rx('cdev_crypto');
  out.irqs = kN(rx('pd0_hw_fifo'), 'irqs') + kN(rx('pd1_completion'), 'sec_irqs');
  out.trng = +rx('trng_bytes_out').split(/\s+/)[0] || 0;

  let aE = 0;
  let aC = 0;
  let aB = 0;
  let aEr = 0;
  const algIdx = s.search(/Algorithm\s+Enqueued/i);
  if (algIdx >= 0) {
    for (const m of s.slice(algIdx).matchAll(/(?:^|\n)\s*(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)/g)) {
      out.algs.push({
        name: m[1],
        completed: +m[3],
        bytes: +m[4],
        errors: +m[5],
        fallbacks: +m[6],
      });
      aE += +m[2];
      aC += +m[3];
      aB += +m[4];
      aEr += +m[5];
      out.fbk += +m[6];
      if (/sha256/i.test(m[1])) out.sha = true;
    }
  }
  out.pkts = (aC || kN(l1, 'cmp') || aE || kN(l1, 'enq')) + kN(lcd, 'ops');
  out.bytes = (aB || kN(l1, 'bytes')) + kN(lcd, 'bytes');
  out.err = (+rx('err_irqs').split(/\s+/)[0] || 0) + aEr + kN(lcd, 'err');
  return out;
}

export const parseSecStats = parseSec;
