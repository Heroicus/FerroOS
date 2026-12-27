// SPDX-License-Identifier: GPL-2.0-only
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import http from "node:http";
import path from "node:path";
import { describe, it, after } from "node:test";
import { fileURLToPath } from "node:url";

import {
  DEFAULT_PROTOCOL_VERSION,
  FerroClient,
  RESOURCES,
  TOOLS,
  parseConfigFromEnv,
  redactSecrets,
  redactString,
} from "./ferro-mcp.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SERVER_PATH = path.join(__dirname, "ferro-mcp.mjs");

// Deliberate canary secrets used only inside local mock responses to prove redaction
const CANARY_PASS = "FerroMockAdmin#2026!";
const CANARY_PSK = "SuperSecretIpsecPsk_998877";
const CANARY_SN = "ZTEG99A1B2C3";
const CANARY_VSSN = "99A1B2C3";
const CANARY_LOID = "10000888999";
const CANARY_REGID = "REGID_SECRET_4455";
const CANARY_PRIVKEY = "cGxhY2Vob2xkZXItd2ctcHJpdmF0ZS1rZXktMTIzNA==";
const CANARY_PEM =
  "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDummyKeyData\n-----END PRIVATE KEY-----";

/**
 * Start a faithful local mock of FerroOS `ferro-apid` implementing real session cookies,
 * `X-Ferro-CSRF` write protection, forbidden query token checks, and authentic JSON shapes.
 */
async function startMockFerroApid(options = {}) {
  const validUser = options.username ?? "root";
  const validPass = options.password ?? CANARY_PASS;
  const sessions = new Map();
  let sessionSeq = 0;
  let ledEnabled = true;
  let ipsecConflict = Boolean(options.ipsecConflict);

  if (options.seedSession) {
    sessions.set(options.seedSession.sid, {
      username: validUser,
      csrf: options.seedSession.csrf,
      expiresAtSec: Math.floor(Date.now() / 1000) + 3600,
    });
  }

  const requestLog = [];

  function parseCookies(header) {
    const out = {};
    if (!header) return out;
    for (const part of header.split(";")) {
      const idx = part.indexOf("=");
      if (idx > 0) {
        out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
      }
    }
    return out;
  }

  function sendJson(res, status, obj, extraHeaders = {}) {
    const body = JSON.stringify(obj);
    res.writeHead(status, {
      "Content-Type": "application/json; charset=utf-8",
      "Content-Length": Buffer.byteLength(body),
      "Cache-Control": "no-store",
      ...extraHeaders,
    });
    res.end(body);
  }

  function readBody(req) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
      req.on("error", reject);
    });
  }

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, "http://127.0.0.1");
    const method = req.method;
    // Match ferro-apid `http.rs::percent_decode_path_safe` (decodes `%3A` -> `:` for MAC paths)
    const pathname = url.pathname.replace(/%3a/gi, ":");

    // Enforce real ferro-apid smuggling guard (no Transfer-Encoding)
    if (req.headers["transfer-encoding"]) {
      return sendJson(res, 501, {
        code: "VALIDATION_ERROR",
        message: "Transfer-Encoding is not supported; send explicit Content-Length",
        request_id: "req-mock-te",
        details: {},
      });
    }

    // Enforce real ferro-apid query-token prohibition
    for (const key of url.searchParams.keys()) {
      if (["token", "access_token", "auth", "session"].includes(key.toLowerCase())) {
        return sendJson(res, 401, {
          code: "QUERY_TOKEN_FORBIDDEN",
          message: "URL query tokens are forbidden; authenticate via HttpOnly session cookie",
          request_id: "req-mock-qtok",
          details: { reason: "query_token_forbidden" },
        });
      }
    }

    const rawBody = method === "POST" || method === "PUT" || method === "PATCH" ? await readBody(req) : "";
    let jsonBody = null;
    if (rawBody) {
      try {
        jsonBody = JSON.parse(rawBody);
      } catch {
        jsonBody = null;
      }
    }

    requestLog.push({
      method,
      path: `${pathname}${url.search}`,
      hasCookie: Boolean(req.headers.cookie),
      csrfHeader: req.headers["x-ferro-csrf"] ?? null,
      body: jsonBody,
    });

    // 1. Public liveness probe
    if (method === "GET" && (pathname === "/api/healthz" || pathname === "/api/health")) {
      return sendJson(res, 200, {
        status: "ok",
        ok: true,
        service: "ferro-apid",
        boot_id: "mock-boot-0001",
        board_id: "g100s-17n3",
        compatible: "zte,g100s-17n3",
        control_plane_ready: true,
        head_valid: true,
        config_gen: 7,
        tx_phase: "idle",
        management_lan_ready: true,
        pon_interface_ready: true,
        uptime_ms: 912345,
      });
    }

    // 2. Auth login
    if (method === "POST" && pathname === "/api/auth/login") {
      if (!jsonBody || jsonBody.username !== validUser || jsonBody.password !== validPass) {
        return sendJson(res, 401, {
          code: "UNAUTHORIZED",
          message: "invalid username or password",
          request_id: "req-mock-auth",
          details: { reason: "invalid_credentials" },
        });
      }
      sessionSeq += 1;
      const sid = `sid_mock_${sessionSeq}_${"a".repeat(24)}`;
      const csrf = `csrf_mock_${sessionSeq}_${"b".repeat(24)}`;
      const expiresAtSec = Math.floor(Date.now() / 1000) + 43200;
      sessions.set(sid, { username: validUser, csrf, expiresAtSec });
      return sendJson(
        res,
        200,
        {
          authenticated: true,
          username: validUser,
          csrf_token: csrf,
          expires_at_sec: expiresAtSec,
          password_empty: false,
        },
        {
          "Set-Cookie": `ferro_session=${sid}; Path=/; Max-Age=43200; HttpOnly; SameSite=Strict`,
        }
      );
    }

    // 3. Auth status
    if (method === "GET" && (pathname === "/api/auth/status" || pathname === "/api/auth/session")) {
      const cookies = parseCookies(req.headers.cookie);
      const sess = cookies.ferro_session ? sessions.get(cookies.ferro_session) : null;
      if (sess) {
        return sendJson(res, 200, {
          require_auth: true,
          password_empty: false,
          authenticated: true,
          username: sess.username,
          csrf_token: sess.csrf,
          expires_at_sec: sess.expiresAtSec,
        });
      }
      return sendJson(res, 200, {
        require_auth: true,
        password_empty: false,
        authenticated: false,
        username: validUser,
      });
    }

    // 4. Enforce session cookie for all protected routes
    const cookies = parseCookies(req.headers.cookie);
    const sess = cookies.ferro_session ? sessions.get(cookies.ferro_session) : null;
    if (!sess) {
      return sendJson(res, 401, {
        code: "UNAUTHORIZED",
        message: "authentication required",
        request_id: "req-mock-401",
        details: { reason: "missing_session" },
      });
    }

    // 5. Enforce X-Ferro-CSRF on mutating methods
    if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
      const csrfHdr = req.headers["x-ferro-csrf"];
      if (!csrfHdr || csrfHdr !== sess.csrf) {
        return sendJson(res, 403, {
          code: "CSRF_VALIDATION_FAILED",
          message: "write request blocked by Origin/CSRF/replay guard",
          request_id: "req-mock-csrf",
          details: { reason: "csrf_validation_failed" },
        });
      }
    }

    // 6. Protected REST routes matching real ferro-apid
    if (method === "GET" && pathname === "/api/overview") {
      return sendJson(res, 200, {
        board_id: "g100s-17n3",
        compatible: "zte,g100s-17n3",
        config_gen: 7,
        freshness: "Fresh",
        evidence_state: "Direct",
        memory: { total_kb: 398784, available_kb: 245120, zram_used_kb: 4096 },
        npu: {
          zcam_ready: true,
          zcam_used: 49,
          zcam_capacity: 5120,
          conntrack_complete: true,
          ct_total: 128,
          ct_hw_offload: 112,
          ct_sw_offload: 4,
          hw_offload_pct: 87.5,
          sw_offload_pct: 3.13,
        },
        home: {
          pon_sn: CANARY_SN,
          active_loid: CANARY_LOID,
          rx_dbm: -18.42,
        },
        network_alerts: [
          {
            id: "ipsec-blackhole-1735000001",
            source: "ipsec_gw",
            severity: "error",
            state: "degraded_bypass",
            title: "IPsec 隧道黑洞，已自动直连绕行",
            message: `已发送 2584 个加密包但回包为 0 (debug psk=${CANARY_PSK})`,
            action_label: "检查 IPsec 设置",
            action_route: "#security/ipsec-gw",
            can_retry: true,
            since_ts: 1735000001,
            tunnel_encap: "esp",
            in_packets: 0,
            out_packets: 2584,
          },
          {
            id: "proxy-sing-box-recovered",
            source: "proxy",
            severity: "resolved",
            state: "recovered",
            title: "代理服务已恢复",
            message: "sing-box 已恢复正常",
            action_route: "#security/proxy",
            can_retry: false,
          },
        ],
      });
    }

    if (method === "GET" && pathname === "/api/capabilities") {
      return sendJson(res, 200, {
        board_id: "g100s-17n3",
        compatible: "zte,g100s-17n3",
        model: "ZTE ZXEN G100S-17N3",
        compat_version: "2.0",
        flash_topology: "single_ubi_no_rescue",
        cpu_opp_max_mhz: 1200,
        hw_rate_slots_max: 32,
        nand_read_only_guard: false,
      });
    }

    if (method === "GET" && pathname === "/api/clients") {
      return sendJson(res, 200, {
        board_id: "g100s-17n3",
        compatible: "zte,g100s-17n3",
        counts: {
          total: 3,
          online: 2,
          offline: 1,
          wired: 1,
          wireless: 2,
          hw_limited: 1,
          blocked: 0,
        },
        clients: [
          {
            mac: "aa:bb:cc:dd:ee:01",
            ip: "192.168.10.21",
            hostname: "macbook-pro",
            online: true,
            interface: "phy1-ap0",
            signal_dbm: -52,
            snr: 42,
            rx_bit_s: 125_000_000,
            tx_bit_s: 18_500_000,
            vendor: "Apple",
          },
          {
            mac: "aa:bb:cc:dd:ee:02",
            ip: "192.168.10.22",
            hostname: "nas-home",
            online: true,
            interface: "lan1",
            signal_dbm: null,
            snr: null,
            rx_bit_s: 800_000,
            tx_bit_s: 900_000,
            vendor: "Synology",
          },
          {
            mac: "aa:bb:cc:dd:ee:03",
            ip: "192.168.10.23",
            hostname: "old-tablet",
            online: false,
            interface: "phy0-ap0",
            signal_dbm: null,
            snr: null,
            rx_bit_s: 0,
            tx_bit_s: 0,
            vendor: "Samsung",
          },
        ],
      });
    }

    if (method === "GET" && pathname === "/api/clients/aa:bb:cc:dd:ee:01/detail") {
      return sendJson(res, 200, {
        board_id: "g100s-17n3",
        compatible: "zte,g100s-17n3",
        client: {
          mac: "aa:bb:cc:dd:ee:01",
          ip: "192.168.10.21",
          hostname: "macbook-pro",
          online: true,
          snr: 42,
        },
      });
    }

    if (method === "GET" && pathname === "/api/security/ipsec-gw") {
      return sendJson(res, 200, {
        ok: true,
        board_id: "g100s-17n3",
        compatible: "zte,g100s-17n3",
        installed: true,
        enabled: true,
        tunnel_up: true,
        sa_summary: `vps: ESTABLISHED, IKEv2 | ESP:AES_GCM_16-128 | psk=${CANARY_PSK}`,
        tunnel_encap_mode: "udp",
        sa_in_packets: 141219,
        sa_out_packets: 330873,
        dataplane_blackhole: false,
        failover_active: false,
        failover_reason: null,
        xfrm0_v4: "10.250.0.2/30",
        xfrm0_v6: "fd25::2/126",
        hw_enabled: true,
        hw_packets: 3238167,
        hw_bytes: 2957199244,
        hw_errors: 0,
        hw_fallbacks: 0,
        routed_packets: 816494,
        route_mode: "split",
        encap: true,
        has_psk: true,
        // Deliberately inject sensitive fields to verify redaction layer
        psk: CANARY_PSK,
        private_key: CANARY_PRIVKEY,
        pem_dump: CANARY_PEM,
        echoed_admin_pass: validPass,
        network_alerts: [],
      });
    }

    if (method === "POST" && pathname === "/api/security/ipsec-gw") {
      if (!jsonBody || jsonBody.action !== "restart") {
        return sendJson(res, 400, {
          code: "VALIDATION_ERROR",
          message: "expected action=restart",
          request_id: "req-mock-ipsec-400",
          details: {},
        });
      }
      if (ipsecConflict) {
        return sendJson(res, 409, {
          code: "CONFLICT",
          message: "CONFLICT: active ferro_tproxy owner (mihomo)",
          request_id: "req-mock-ipsec-409",
          details: {},
        });
      }
      return sendJson(res, 200, {
        ok: true,
        board_id: "g100s-17n3",
        compatible: "zte,g100s-17n3",
        action: "restart",
        applied_live: true,
        tunnel_up: true,
        message: "IPsec 隧道已重连",
        tx_id: "tx-mock-ipsec-01",
        confirm_required: true,
        tx: {
          id: "tx-mock-ipsec-01",
          domain: "ipsec_gw",
          phase: "pending_confirm",
          rollback_timeout_s: 90,
        },
      });
    }

    if (method === "GET" && pathname === "/api/traffic/npu") {
      return sendJson(res, 200, {
        board_id: "g100s-17n3",
        compatible: "zte,g100s-17n3",
        configuration_available: true,
        flow_offloading: true,
        flow_offloading_tunnels: true,
        flow_offloading_xfrm: false,
        zcam_ready: true,
        zcam_used: 49,
        zcam_capacity: 5120,
        flowtable_present: true,
        flowtable_warming: false,
        flowtable_hw: 24,
        flowtable_total: 24,
        flowtable_hw_pct: 100,
        bttl_present: true,
        bttl_active: true,
        bttl_hw_packets: 60000,
        bttl_hw_errors: 0,
        flow_op_available: true,
      });
    }

    if (method === "GET" && pathname === "/api/wan/pon") {
      return sendJson(res, 200, {
        board_id: "g100s-17n3",
        compatible: "zte,g100s-17n3",
        pon_hardware_present: true,
        enabled: true,
        mode: "xgpon",
        o_state: "O5",
        o_state_label: "O5 (Operation)",
        loid: CANARY_LOID,
        has_loid_password: true,
        serial_number: CANARY_SN,
        has_registration_id: true,
        registration_id: CANARY_REGID,
        has_enh_sec_psk: true,
        enh_sec_psk_kind: "custom",
        enh_sec_psk: CANARY_PSK,
        factory: {
          valid: true,
          sn: CANARY_SN,
          vssn: CANARY_VSSN,
          model: "G100S",
          vendor_id: "ZTEG",
        },
        optical_ddm: {
          rx_dbm: -18.42,
          tx_dbm: 2.31,
          temp_c: 44.5,
          voltage_v: 3.312,
          bias_ma: 14.2,
        },
        los: false,
        tx_laser: true,
        pll_lock: true,
      });
    }

    if (method === "GET" && pathname === "/api/system/resources") {
      return sendJson(res, 200, {
        board_id: "g100s-17n3",
        compatible: "zte,g100s-17n3",
        hostname: "FerroOS-G100S",
        timezone: "CST-8",
        zonename: "Asia/Shanghai",
        led_enabled: ledEnabled,
        ntp_enabled: true,
        uptime_sec: 86420,
        loadavg: "0.14 0.11 0.09 1/112 4210",
        mem_total_kib: 398784,
        mem_available_kib: 245120,
        mem_physical_kib: 524288,
        mem_hw_reserved_kib: 125504,
        cpu_opp_max_mhz: 1200,
        cpu_cur_mhz: 1200,
        soc_temp_millic: 53200,
        heyang_nand_read_only_guard: false,
      });
    }

    if (method === "POST" && pathname === "/api/system/general") {
      if (!jsonBody || jsonBody.action !== "set_led" || typeof jsonBody.enabled !== "boolean") {
        return sendJson(res, 400, {
          code: "VALIDATION_ERROR",
          message: "请指定面板指示灯开关状态",
          request_id: "req-mock-led-400",
          details: {},
        });
      }
      ledEnabled = jsonBody.enabled;
      return sendJson(res, 200, {
        board_id: "g100s-17n3",
        compatible: "zte,g100s-17n3",
        saved: true,
        applied_live: true,
        led_enabled: ledEnabled,
        receipt: {
          config_saved: true,
          runtime_applied: true,
          hw_programmed: "true",
          rollback_ready: true,
        },
      });
    }

    if (method === "GET" && pathname === "/api/system/ota") {
      const checkedLive = url.searchParams.get("check") === "1";
      return sendJson(res, 200, {
        board_id: "g100s-17n3",
        compatible: "zte,g100s-17n3",
        compat_version: "2.0",
        flash_topology: "single_ubi_no_rescue",
        current_version: "v6.1.0",
        latest_version: checkedLive ? "v6.1.1" : "v6.1.0",
        update_available: checkedLive,
        boot_confirmed: true,
        compat_matched: true,
        enough_ram: true,
        heyang_read_only_guard: false,
        live_checked: checkedLive,
      });
    }

    return sendJson(res, 404, {
      code: "NOT_FOUND",
      message: "endpoint not registered",
      request_id: "req-mock-404",
      details: {},
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  return {
    baseUrl,
    requestLog,
    clearSessions() {
      sessions.clear();
    },
    setIpsecConflict(val) {
      ipsecConflict = Boolean(val);
    },
    getLedEnabled() {
      return ledEnabled;
    },
    close() {
      return new Promise((resolve) => server.close(resolve));
    },
  };
}

/**
 * Spawn `ferro-mcp.mjs` over stdio and return an ergonomic JSON-RPC 2.0 client harness.
 */
function spawnMcpClient(envOverrides = {}) {
  const child = spawn(process.execPath, [SERVER_PATH], {
    env: {
      PATH: process.env.PATH,
      ...envOverrides,
    },
    stdio: ["pipe", "pipe", "pipe"],
  });

  let stdoutBuf = "";
  let stderrText = "";
  const pendingById = new Map();
  const unsolicited = [];
  let nextId = 1;

  child.stdout.setEncoding("utf8");
  child.stderr.setEncoding("utf8");
  child.stderr.on("data", (chunk) => {
    stderrText += chunk;
  });
  child.stdout.on("data", (chunk) => {
    stdoutBuf += chunk;
    let idx;
    while ((idx = stdoutBuf.indexOf("\n")) !== -1) {
      const line = stdoutBuf.slice(0, idx).trim();
      stdoutBuf = stdoutBuf.slice(idx + 1);
      if (!line) continue;
      const msg = JSON.parse(line);
      if (msg.id !== undefined && msg.id !== null && pendingById.has(msg.id)) {
        const { resolve } = pendingById.get(msg.id);
        pendingById.delete(msg.id);
        resolve(msg);
      } else {
        unsolicited.push(msg);
      }
    }
  });

  function request(method, params = {}) {
    const id = nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pendingById.delete(id);
        reject(new Error(`Timeout waiting for MCP response to ${method} (id=${id}). stderr=${stderrText}`));
      }, 5000);
      pendingById.set(id, {
        resolve: (msg) => {
          clearTimeout(timer);
          resolve(msg);
        },
      });
      child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    });
  }

  function notify(method, params = {}) {
    child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method, params })}\n`);
  }

  function writeRaw(line) {
    child.stdin.write(line);
  }

  async function close() {
    if (!child.killed) {
      child.stdin.end();
      await new Promise((resolve) => {
        const t = setTimeout(() => {
          child.kill("SIGKILL");
          resolve();
        }, 1500);
        child.once("exit", () => {
          clearTimeout(t);
          resolve();
        });
      });
    }
  }

  return {
    child,
    request,
    notify,
    writeRaw,
    close,
    getStderr: () => stderrText,
    getUnsolicited: () => unsolicited,
  };
}

// ============================================================================
// 1. Unit Tests: Config Parsing & Deep Redaction
// ============================================================================

describe("Unit: parseConfigFromEnv", () => {
  it("applies safe defaults and strict read-only mode", () => {
    const cfg = parseConfigFromEnv({});
    assert.equal(cfg.baseUrl, "http://192.168.10.1");
    assert.equal(cfg.username, "root");
    assert.equal(cfg.password, null);
    assert.equal(cfg.token, null);
    assert.equal(cfg.allowWrite, false);

    // Explicit empty FERRO_PASS="" is preserved for FerroOS fresh-flash empty-password onboarding
    const freshFlash = parseConfigFromEnv({ FERRO_PASS: "" });
    assert.equal(freshFlash.password, "");
  });

  it("enables write mode ONLY when FERRO_ALLOW_WRITE === '1'", () => {
    for (const val of [undefined, "", "0", "false", "true", "yes", "2"]) {
      const env = val === undefined ? {} : { FERRO_ALLOW_WRITE: val };
      assert.equal(parseConfigFromEnv(env).allowWrite, false, `value=${String(val)}`);
    }
    assert.equal(parseConfigFromEnv({ FERRO_ALLOW_WRITE: "1" }).allowWrite, true);
  });

  it("rejects unsafe FERRO_URL protocols, embedded credentials, or query strings", () => {
    assert.throws(() => parseConfigFromEnv({ FERRO_URL: "file:///etc/shadow" }), /protocol/i);
    assert.throws(
      () => parseConfigFromEnv({ FERRO_URL: "http://root:secret@192.168.10.1" }),
      /must not embed credentials/i
    );
    assert.throws(
      () => parseConfigFromEnv({ FERRO_URL: "http://192.168.10.1/?token=abc" }),
      /query parameters/i
    );
    assert.equal(
      parseConfigFromEnv({ FERRO_URL: "https://router.local:8443///" }).baseUrl,
      "https://router.local:8443"
    );
  });
});

describe("Unit: redactSecrets & redactString", () => {
  it("strips PSK, passwords, SN, VSSN, LOID, reg_id, private keys, and tokens while preserving safe telemetry", () => {
    const raw = {
      board_id: "g100s-17n3",
      snr: 42,
      rx_dbm: -18.42,
      has_psk: true,
      has_loid_password: true,
      has_registration_id: false,
      enh_sec_psk_kind: "custom",
      psk: CANARY_PSK,
      presharedKey: CANARY_PSK,
      password: "MyPassword123",
      loid_password: "LoidSecret99",
      serial_number: CANARY_SN,
      serialNumber: CANARY_SN,
      loid: CANARY_LOID,
      registration_id: CANARY_REGID,
      private_key: CANARY_PRIVKEY,
      privateKey: CANARY_PRIVKEY,
      csrf_token: "abcdef0123456789",
      factory: {
        valid: true,
        sn: CANARY_SN,
        vssn: CANARY_VSSN,
        model: "G100S",
      },
      nested: [
        {
          note: `log line password=InlinePass1 --authkey tskey-auth-k12345 Bearer eyJabc.def.ghi ferro_session=sid999`,
          pem: CANARY_PEM,
          jsonFrag: `{"psk":"${CANARY_PSK}","sn":"${CANARY_SN}"}`,
        },
      ],
    };

    const scrubbed = redactSecrets(raw, [CANARY_PASS]);
    const serialized = JSON.stringify(scrubbed);

    // Must preserve safe telemetry and metadata flags
    assert.equal(scrubbed.board_id, "g100s-17n3");
    assert.equal(scrubbed.snr, 42);
    assert.equal(scrubbed.rx_dbm, -18.42);
    assert.equal(scrubbed.has_psk, true);
    assert.equal(scrubbed.has_loid_password, true);
    assert.equal(scrubbed.has_registration_id, false);
    assert.equal(scrubbed.enh_sec_psk_kind, "custom");
    assert.equal(scrubbed.factory.valid, true);
    assert.equal(scrubbed.factory.model, "G100S");

    // Must scrub every sensitive field and inline pattern
    assert.equal(scrubbed.psk, "[REDACTED]");
    assert.equal(scrubbed.presharedKey, "[REDACTED]");
    assert.equal(scrubbed.password, "[REDACTED]");
    assert.equal(scrubbed.loid_password, "[REDACTED]");
    assert.equal(scrubbed.serial_number, "[REDACTED]");
    assert.equal(scrubbed.serialNumber, "[REDACTED]");
    assert.equal(scrubbed.loid, "[REDACTED]");
    assert.equal(scrubbed.registration_id, "[REDACTED]");
    assert.equal(scrubbed.private_key, "[REDACTED]");
    assert.equal(scrubbed.privateKey, "[REDACTED]");
    assert.equal(scrubbed.csrf_token, "[REDACTED]");
    assert.equal(scrubbed.factory.sn, "[REDACTED]");
    assert.equal(scrubbed.factory.vssn, "[REDACTED]");
    assert.equal(scrubbed.nested[0].pem, "[REDACTED_PRIVATE_KEY]");

    for (const secret of [
      CANARY_PSK,
      "MyPassword123",
      "LoidSecret99",
      CANARY_SN,
      CANARY_VSSN,
      CANARY_LOID,
      CANARY_REGID,
      CANARY_PRIVKEY,
      "abcdef0123456789",
      "InlinePass1",
      "tskey-auth-k12345",
      "eyJabc.def.ghi",
      "sid999",
      "DummyKeyData",
    ]) {
      assert.ok(!serialized.includes(secret), `Secret leaked after redaction: ${secret}`);
    }
  });

  it("scrubs runtime secret literals inside free-form strings", () => {
    const out = redactString(`echoed secret ${CANARY_PASS} in stderr`, [CANARY_PASS]);
    assert.equal(out, "echoed secret [REDACTED] in stderr");
  });
});

// ============================================================================
// 2. Full MCP Stdio Protocol Integration Tests (Read-Only Default Mode)
// ============================================================================

describe("Integration: MCP Stdio Protocol (Read-Only Default)", () => {
  let mock;
  let mcp;

  after(async () => {
    if (mcp) await mcp.close();
    if (mock) await mock.close();
  });

  it("completes MCP handshake, lists 10 tools and 6 resources, runs all 8 read-only tools, redacts secrets, and blocks writes", async () => {
    mock = await startMockFerroApid();
    mcp = spawnMcpClient({
      FERRO_URL: mock.baseUrl,
      FERRO_USER: "root",
      FERRO_PASS: CANARY_PASS,
      // Intentionally omit FERRO_ALLOW_WRITE to verify default strict read-only mode
    });

    // 1. Handshake: initialize + notifications/initialized + ping
    const initResp = await mcp.request("initialize", {
      protocolVersion: "2025-03-26",
      capabilities: {},
      clientInfo: { name: "test-harness", version: "1.0.0" },
    });
    assert.equal(initResp.jsonrpc, "2.0");
    assert.equal(initResp.result.protocolVersion, "2025-03-26");
    assert.equal(initResp.result.serverInfo.name, "ferro-mcp");
    assert.match(initResp.result.instructions, /READ-ONLY/);

    // Notification must not emit any response
    mcp.notify("notifications/initialized");
    const pingResp = await mcp.request("ping");
    assert.deepEqual(pingResp.result, {});
    assert.equal(mcp.getUnsolicited().length, 0);

    // 2. tools/list — verify exact 10 tools
    const listResp = await mcp.request("tools/list");
    const toolNames = listResp.result.tools.map((t) => t.name);
    assert.equal(toolNames.length, 10);
    assert.deepEqual(toolNames, [
      "ferro_overview",
      "ferro_clients",
      "ferro_network_alerts",
      "ferro_ipsec_status",
      "ferro_npu_status",
      "ferro_pon_status",
      "ferro_system_resources",
      "ferro_ota_check",
      "ferro_panel_led",
      "ferro_ipsec_retry",
    ]);
    for (const tool of listResp.result.tools) {
      assert.equal(tool.inputSchema.type, "object");
      assert.equal(typeof tool.annotations.readOnlyHint, "boolean");
    }

    // 3. Call all 8 read-only tools & verify authentic FerroOS data + zero secret leakage
    const callTool = async (name, args = {}) => {
      const resp = await mcp.request("tools/call", { name, arguments: args });
      assert.equal(resp.error, undefined, `unexpected JSON-RPC error on ${name}: ${JSON.stringify(resp.error)}`);
      const text = resp.result.content[0].text;
      // Assert no canary secret EVER appears in any tool response
      for (const secret of [
        CANARY_PASS,
        CANARY_PSK,
        CANARY_SN,
        CANARY_VSSN,
        CANARY_LOID,
        CANARY_REGID,
        CANARY_PRIVKEY,
        "DummyKeyData",
        "sid_mock_",
        "csrf_mock_",
      ]) {
        assert.ok(!text.includes(secret), `Secret '${secret}' leaked in tool '${name}' output!`);
      }
      return { isError: Boolean(resp.result.isError), data: JSON.parse(text) };
    };

    const ov = await callTool("ferro_overview");
    assert.equal(ov.isError, false);
    assert.equal(ov.data.board_id, "g100s-17n3");
    assert.equal(ov.data.npu.hw_offload_pct, 87.5);
    assert.equal(ov.data.home.pon_sn, "[REDACTED]");
    assert.equal(ov.data.home.active_loid, "[REDACTED]");

    const clientsAll = await callTool("ferro_clients", { online_only: true, search: "macbook", limit: 5 });
    assert.equal(clientsAll.isError, false);
    assert.equal(clientsAll.data.counts.total, 3);
    assert.equal(clientsAll.data.clients.length, 1);
    assert.equal(clientsAll.data.clients[0].hostname, "macbook-pro");
    assert.equal(clientsAll.data.clients[0].snr, 42);

    const clientOne = await callTool("ferro_clients", { mac: "AA-BB-CC-DD-EE-01" });
    assert.equal(clientOne.isError, false);
    assert.equal(clientOne.data.client.hostname, "macbook-pro");

    const badMac = await callTool("ferro_clients", { mac: "not-a-valid-mac" });
    assert.equal(badMac.isError, true);
    assert.equal(badMac.data.error.code, "INVALID_ARGUMENTS");

    const badLimit = await callTool("ferro_clients", { limit: 9999 });
    assert.equal(badLimit.isError, true);
    assert.equal(badLimit.data.error.code, "INVALID_ARGUMENTS");

    const badAlertSrc = await callTool("ferro_network_alerts", { source: "bogus" });
    assert.equal(badAlertSrc.isError, true);
    assert.equal(badAlertSrc.data.error.code, "INVALID_ARGUMENTS");

    const alerts = await callTool("ferro_network_alerts", { source: "ipsec_gw", active_only: true });
    assert.equal(alerts.isError, false);
    assert.equal(alerts.data.alert_count, 1);
    assert.equal(alerts.data.has_active_alerts, true);
    assert.equal(alerts.data.alerts[0].id, "ipsec-blackhole-1735000001");

    const ipsec = await callTool("ferro_ipsec_status");
    assert.equal(ipsec.isError, false);
    assert.equal(ipsec.data.tunnel_up, true);
    assert.equal(ipsec.data.hw_packets, 3238167);
    assert.equal(ipsec.data.has_psk, true);
    assert.equal(ipsec.data.psk, "[REDACTED]");
    assert.equal(ipsec.data.private_key, "[REDACTED]");
    assert.equal(ipsec.data.pem_dump, "[REDACTED_PRIVATE_KEY]");
    assert.equal(ipsec.data.echoed_admin_pass, "[REDACTED]");

    const npu = await callTool("ferro_npu_status");
    assert.equal(npu.isError, false);
    assert.equal(npu.data.zcam_used, 49);
    assert.equal(npu.data.flowtable_hw_pct, 100);
    assert.equal(npu.data.flow_op_available, true);

    const pon = await callTool("ferro_pon_status");
    assert.equal(pon.isError, false);
    assert.equal(pon.data.o_state, "O5");
    assert.equal(pon.data.optical_ddm.rx_dbm, -18.42);
    assert.equal(pon.data.has_loid_password, true);
    assert.equal(pon.data.loid, "[REDACTED]");
    assert.equal(pon.data.serial_number, "[REDACTED]");
    assert.equal(pon.data.registration_id, "[REDACTED]");
    assert.equal(pon.data.enh_sec_psk, "[REDACTED]");
    assert.equal(pon.data.factory.sn, "[REDACTED]");
    assert.equal(pon.data.factory.vssn, "[REDACTED]");

    const sysRes = await callTool("ferro_system_resources");
    assert.equal(sysRes.isError, false);
    assert.equal(sysRes.data.hostname, "FerroOS-G100S");
    assert.equal(sysRes.data.cpu_opp_max_mhz, 1200);
    assert.equal(sysRes.data.led_enabled, true);

    const otaCached = await callTool("ferro_ota_check");
    assert.equal(otaCached.isError, false);
    assert.equal(otaCached.data.update_available, false);
    assert.equal(otaCached.data.live_checked, false);

    const otaLive = await callTool("ferro_ota_check", { refresh: true });
    assert.equal(otaLive.isError, false);
    assert.equal(otaLive.data.update_available, true);
    assert.equal(otaLive.data.latest_version, "v6.1.1");
    assert.equal(otaLive.data.live_checked, true);

    // 4. Strict Read-Only Guard: write tools MUST be rejected without hitting the router
    const reqCountBefore = mock.requestLog.length;
    const ledBlocked = await callTool("ferro_panel_led", { enabled: false });
    assert.equal(ledBlocked.isError, true);
    assert.equal(ledBlocked.data.error.code, "READ_ONLY_MODE");

    const ipsecBlocked = await callTool("ferro_ipsec_retry", {});
    assert.equal(ipsecBlocked.isError, true);
    assert.equal(ipsecBlocked.data.error.code, "READ_ONLY_MODE");

    // Verify ZERO HTTP requests were made for blocked write attempts
    assert.equal(mock.requestLog.length, reqCountBefore);
    assert.equal(mock.getLedEnabled(), true);

    // 5. MCP Resources: resources/list + resources/read + unknown URI (-32002)
    const resList = await mcp.request("resources/list");
    assert.equal(resList.result.resources.length, RESOURCES.length);

    const resHealth = await mcp.request("resources/read", { uri: "ferro://router/health" });
    const healthJson = JSON.parse(resHealth.result.contents[0].text);
    assert.equal(healthJson.service, "ferro-apid");
    assert.equal(healthJson.control_plane_ready, true);

    const resCaps = await mcp.request("resources/read", { uri: "ferro://router/capabilities" });
    const capsJson = JSON.parse(resCaps.result.contents[0].text);
    assert.equal(capsJson.hw_rate_slots_max, 32);

    const resAlerts = await mcp.request("resources/read", { uri: "ferro://router/alerts" });
    const resAlertsText = resAlerts.result.contents[0].text;
    assert.ok(!resAlertsText.includes(CANARY_PSK), "resource read must also redact secrets");

    const resMissing = await mcp.request("resources/read", { uri: "ferro://router/nope" });
    assert.equal(resMissing.error.code, -32002);

    // 6. Session expiry transparent re-login (401 -> re-auth once -> retry succeeds)
    mock.clearSessions();
    const afterExpiry = await callTool("ferro_npu_status");
    assert.equal(afterExpiry.isError, false);
    assert.equal(afterExpiry.data.zcam_ready, true);

    // Verify login occurred exactly twice (initial + once after session clear)
    const loginCount = mock.requestLog.filter((r) => r.path === "/api/auth/login").length;
    assert.equal(loginCount, 2);

    // 7. Protocol & error handling edge cases
    const unknownTool = await mcp.request("tools/call", { name: "ferro_reboot_router", arguments: {} });
    assert.equal(unknownTool.error.code, -32602);

    const unknownMethod = await mcp.request("prompts/nonexistent");
    assert.equal(unknownMethod.error.code, -32601);

    // Malformed JSON triggers -32700 Parse error without crashing server
    mcp.writeRaw("{broken json\n");
    const pingAfterBadJson = await mcp.request("ping");
    assert.deepEqual(pingAfterBadJson.result, {});
    assert.ok(mcp.getUnsolicited().some((m) => m.error && m.error.code === -32700));

    // stderr must never contain any secret
    assert.equal(mcp.getStderr(), "");
  });
});

// ============================================================================
// 3. Full MCP Integration Tests: Guarded Writes (FERRO_ALLOW_WRITE=1) & FERRO_TOKEN
// ============================================================================

describe("Integration: Guarded Writes (FERRO_ALLOW_WRITE=1) & FERRO_TOKEN Auth", () => {
  let mock;
  let mcpWrite;
  let mcpToken;

  after(async () => {
    if (mcpWrite) await mcpWrite.close();
    if (mcpToken) await mcpToken.close();
    if (mock) await mock.close();
  });

  it("executes ferro_panel_led & ferro_ipsec_retry with X-Ferro-CSRF when FERRO_ALLOW_WRITE=1 and handles 409 conflicts", async () => {
    const seededSid = "sid_token_seeded_1234567890abcdef";
    const seededCsrf = "csrf_token_seeded_fedcba0987654321";
    mock = await startMockFerroApid({
      seedSession: { sid: seededSid, csrf: seededCsrf },
    });

    // A) Password auth + FERRO_ALLOW_WRITE=1
    mcpWrite = spawnMcpClient({
      FERRO_URL: mock.baseUrl,
      FERRO_USER: "root",
      FERRO_PASS: CANARY_PASS,
      FERRO_ALLOW_WRITE: "1",
    });

    const init = await mcpWrite.request("initialize", { protocolVersion: "2024-11-05" });
    assert.equal(init.result.protocolVersion, DEFAULT_PROTOCOL_VERSION);
    assert.match(init.result.instructions, /READ\+WRITE/);

    // Invalid argument validation before network call
    const badLed = await mcpWrite.request("tools/call", {
      name: "ferro_panel_led",
      arguments: { enabled: "off" },
    });
    assert.equal(badLed.result.isError, true);
    assert.equal(JSON.parse(badLed.result.content[0].text).error.code, "INVALID_ARGUMENTS");

    // Turn LED OFF -> verify POST /api/system/general with action=set_led & X-Ferro-CSRF
    const ledOff = await mcpWrite.request("tools/call", {
      name: "ferro_panel_led",
      arguments: { enabled: false },
    });
    assert.equal(Boolean(ledOff.result.isError), false);
    const ledOffData = JSON.parse(ledOff.result.content[0].text);
    assert.equal(ledOffData.saved, true);
    assert.equal(ledOffData.led_enabled, false);
    assert.equal(mock.getLedEnabled(), false);

    // Turn LED back ON
    const ledOn = await mcpWrite.request("tools/call", {
      name: "ferro_panel_led",
      arguments: { enabled: true },
    });
    assert.equal(Boolean(ledOn.result.isError), false);
    assert.equal(JSON.parse(ledOn.result.content[0].text).led_enabled, true);
    assert.equal(mock.getLedEnabled(), true);

    // Restart IPsec tunnel -> verify transactional tx_id returned
    const ipsecRetry = await mcpWrite.request("tools/call", {
      name: "ferro_ipsec_retry",
      arguments: {},
    });
    assert.equal(Boolean(ipsecRetry.result.isError), false);
    const retryData = JSON.parse(ipsecRetry.result.content[0].text);
    assert.equal(retryData.action, "restart");
    assert.equal(retryData.tx_id, "tx-mock-ipsec-01");
    assert.equal(retryData.confirm_required, true);

    // Verify 409 CONFLICT from FerroOS TPROXY mutual exclusion surfaces cleanly
    mock.setIpsecConflict(true);
    const conflictRes = await mcpWrite.request("tools/call", {
      name: "ferro_ipsec_retry",
      arguments: {},
    });
    assert.equal(conflictRes.result.isError, true);
    const conflictErr = JSON.parse(conflictRes.result.content[0].text).error;
    assert.equal(conflictErr.code, "CONFLICT");
    assert.equal(conflictErr.status, 409);
    assert.equal(conflictErr.request_id, "req-mock-ipsec-409");
    mock.setIpsecConflict(false);

    // B) FERRO_TOKEN mode (no FERRO_PASS): fetches csrf_token via /api/auth/status & executes write!
    mcpToken = spawnMcpClient({
      FERRO_URL: mock.baseUrl,
      FERRO_TOKEN: seededSid,
      FERRO_ALLOW_WRITE: "1",
    });
    await mcpToken.request("initialize", { protocolVersion: "2024-11-05" });
    const tokLedOff = await mcpToken.request("tools/call", {
      name: "ferro_panel_led",
      arguments: { enabled: false },
    });
    assert.equal(Boolean(tokLedOff.result.isError), false);
    const tokLedText = tokLedOff.result.content[0].text;
    assert.equal(JSON.parse(tokLedText).led_enabled, false);
    assert.ok(!tokLedText.includes(seededSid), "FERRO_TOKEN must never leak in output");
    assert.ok(!tokLedText.includes(seededCsrf), "CSRF token must never leak in output");
    assert.ok(
      mock.requestLog.some((r) => r.method === "GET" && r.path === "/api/auth/status"),
      "FERRO_TOKEN write flow must fetch csrf_token from /api/auth/status"
    );
  });
});

// ============================================================================
// 4. Clean Error Handling: Wrong Password, Unreachable Router & CLI Flags
// ============================================================================

describe("Integration: Clean Error Handling & CLI Flags", () => {
  let mock;
  let mcpBadAuth;
  let mcpDown;

  after(async () => {
    if (mcpBadAuth) await mcpBadAuth.close();
    if (mcpDown) await mcpDown.close();
    if (mock) await mock.close();
  });

  it("handles invalid credentials and unreachable routers cleanly without leaking secrets", async () => {
    mock = await startMockFerroApid();
    const wrongPass = "WrongSecretPassword_DoNotLeak!";

    mcpBadAuth = spawnMcpClient({
      FERRO_URL: mock.baseUrl,
      FERRO_USER: "root",
      FERRO_PASS: wrongPass,
    });
    await mcpBadAuth.request("initialize", {});
    const badRes = await mcpBadAuth.request("tools/call", {
      name: "ferro_overview",
      arguments: {},
    });
    assert.equal(badRes.result.isError, true);
    const badText = badRes.result.content[0].text;
    const badObj = JSON.parse(badText);
    assert.equal(badObj.error.code, "UNAUTHORIZED");
    assert.equal(badObj.error.status, 401);
    assert.ok(!badText.includes(wrongPass), "Wrong password must NEVER leak in tool error");
    assert.ok(!mcpBadAuth.getStderr().includes(wrongPass), "Wrong password must NEVER leak in stderr");

    // Unreachable router port -> clean NETWORK_ERROR while MCP process stays alive
    const deadServer = http.createServer();
    await new Promise((r) => deadServer.listen(0, "127.0.0.1", r));
    const deadPort = deadServer.address().port;
    await new Promise((r) => deadServer.close(r));

    mcpDown = spawnMcpClient({
      FERRO_URL: `http://127.0.0.1:${deadPort}`,
      FERRO_USER: "root",
      FERRO_PASS: CANARY_PASS,
      FERRO_TIMEOUT_MS: "2000",
    });
    await mcpDown.request("initialize", {});
    const netRes = await mcpDown.request("tools/call", {
      name: "ferro_system_resources",
      arguments: {},
    });
    assert.equal(netRes.result.isError, true);
    assert.equal(JSON.parse(netRes.result.content[0].text).error.code, "NETWORK_ERROR");
    // Server remains healthy after network failure
    const stillAlive = await mcpDown.request("ping");
    assert.deepEqual(stillAlive.result, {});
  });

  it("supports --version and --help CLI flags", async () => {
    const runFlag = (flag) =>
      new Promise((resolve, reject) => {
        const p = spawn(process.execPath, [SERVER_PATH, flag], { stdio: ["ignore", "pipe", "pipe"] });
        let out = "";
        p.stdout.setEncoding("utf8");
        p.stdout.on("data", (c) => (out += c));
        p.on("error", reject);
        p.on("exit", (code) => resolve({ code, out }));
      });

    const v = await runFlag("--version");
    assert.equal(v.code, 0);
    assert.match(v.out, /^ferro-mcp 1\.0\.0/);

    const h = await runFlag("--help");
    assert.equal(h.code, 0);
    assert.match(h.out, /FERRO_ALLOW_WRITE/);
  });

  it("exposes FerroClient unit behavior cleanly when router has require_auth=false", async () => {
    const fakeFetch = async (url) => {
      if (url.endsWith("/api/auth/status")) {
        return new Response(JSON.stringify({ require_auth: false, authenticated: false }), { status: 200 });
      }
      return new Response(JSON.stringify({ board_id: "g100s-17n3", ok: true }), { status: 200 });
    };
    const cfg = parseConfigFromEnv({ FERRO_URL: "http://192.168.10.1" });
    const client = new FerroClient(cfg, fakeFetch);
    const res = await client.request("GET", "/api/overview");
    assert.equal(res.board_id, "g100s-17n3");
    assert.equal(TOOLS.length, 10);
  });
});
