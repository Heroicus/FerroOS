#!/usr/bin/env node
// SPDX-License-Identifier: GPL-2.0-only
/**
 * ferro-mcp — Zero-dependency Node.js (ESM, Node 20+) Model Context Protocol (MCP)
 * stdio server for FerroOS (ferro-apid) routers.
 *
 * Security invariants:
 * - Credentials ONLY via environment variables (FERRO_URL, FERRO_USER, FERRO_PASS or FERRO_TOKEN).
 *   Never logged, never echoed, never persisted to disk, never passed in URL query strings.
 * - Strict read-only mode by default. Guarded write tools require explicit FERRO_ALLOW_WRITE=1.
 * - Automatic recursive + pattern-based response redaction stripping PSK, passwords, SN, VSSN,
 *   LOID, registration IDs, private keys, and session/auth tokens before returning to the LLM.
 */

import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

export const SERVER_NAME = "ferro-mcp";
export const SERVER_VERSION = "1.0.0";
export const SUPPORTED_PROTOCOL_VERSIONS = [
  "2025-06-18",
  "2025-03-26",
  "2024-11-05",
];
export const DEFAULT_PROTOCOL_VERSION = "2024-11-05";
export const DEFAULT_FERRO_URL = "http://192.168.10.1";
export const DEFAULT_FERRO_USER = "root";
export const DEFAULT_TIMEOUT_MS = 10_000;
export const OTA_REFRESH_TIMEOUT_MS = 50_000;

const REDACTED = "[REDACTED]";
const REDACTED_PRIVATE_KEY = "[REDACTED_PRIVATE_KEY]";

/**
 * Boolean/metadata key prefixes/suffixes that indicate presence without holding a secret.
 */
const SAFE_BOOLEAN_METADATA_RE =
  /^(has_|is_|supports_|allow_|require_|enable_|disable_)|(_empty|_present|_configured|_set|_enabled|_ok|_kind|_mode)$/i;

/**
 * Object keys whose non-boolean values must always be scrubbed before leaving ferro-mcp.
 */
const SENSITIVE_KEY_RE =
  /(^|_)(psk|preshared_?key|pre_?shared_?key|enh_?sec_?psk|enh_?custom_?psk|wpa_?psk|wifi_?psk|shared_?secret|password|passwd|passphrase|password_?hash|loid_?password|loid_?passwd|feat_?password|ploam_?password|ploam_?passwd|sn|vssn|serial|serial_?number|active_?sn|factory_?sn|onu_?sn|pon_?sn|gpon_?sn|loid|active_?loid|factory_?loid|regid|reg_?id|registration_?id|private_?key|priv_?key|privkey|secret|secret_?key|api_?key|apikey|auth_?key|authkey|wifi_?key|wpa_?key|ssh_?key|tls_?key|cert_?key|access_?token|refresh_?token|csrf_?token|session_?id|ddnsto_?token|token|cookie|set_?cookie|authorization|shadow)$/i;

const PEM_PRIVATE_KEY_RE =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;

const INLINE_SECRET_KV_RE =
  /(["']?)\b(psk|preshared_?key|pre_?shared_?key|enh_?sec_?psk|password|passwd|passphrase|loid_?password|loid_?passwd|feat_?password|ploam_?passwd|loid|serial_?number|vssn|reg_?id|regid|registration_?id|private_?key|secret|token|authkey|sn)\1\s*([=:])\s*("[^"]*"|'[^']*'|[^\s,;\]})]+)/gi;

const CLI_AUTHKEY_RE = /(--authkey(?:=|\s+))([^\s"';]+)/gi;
const TSKEY_RE = /\btskey-[A-Za-z0-9_-]+/g;
const BEARER_RE = /\b(Bearer\s+)[A-Za-z0-9._~+/-]+=*/gi;
const SESSION_COOKIE_RE = /\b(ferro_session=)[^\s;,"']+/gi;

/**
 * Scrub sensitive patterns and active secret literals from a string.
 */
export function redactString(input, runtimeSecrets = []) {
  if (typeof input !== "string" || input.length === 0) {
    return input;
  }
  let out = input;
  for (const secret of runtimeSecrets) {
    if (typeof secret === "string" && secret.length >= 4) {
      out = out.split(secret).join(REDACTED);
    }
  }
  out = out.replace(PEM_PRIVATE_KEY_RE, REDACTED_PRIVATE_KEY);
  out = out.replace(INLINE_SECRET_KV_RE, (_m, q, k, sep, rawVal) => {
    const clean = String(rawVal).replace(/^["']|["']$/g, "");
    if (
      clean === REDACTED ||
      clean === "***REDACTED***" ||
      clean === "" ||
      clean === "true" ||
      clean === "false" ||
      clean === "null"
    ) {
      return `${q}${k}${q}${sep}${rawVal}`;
    }
    const valWrapped = q === '"' && sep === ":" && String(rawVal).startsWith('"')
      ? `"${REDACTED}"`
      : REDACTED;
    return `${q}${k}${q}${sep}${valWrapped}`;
  });
  out = out.replace(CLI_AUTHKEY_RE, `$1${REDACTED}`);
  out = out.replace(TSKEY_RE, `tskey-${REDACTED}`);
  out = out.replace(BEARER_RE, `$1${REDACTED}`);
  out = out.replace(SESSION_COOKIE_RE, `$1${REDACTED}`);
  return out;
}

/**
 * Check whether a JSON object key name holds sensitive secret material.
 */
export function isSensitiveKey(key, value) {
  if (typeof key !== "string" || key.length === 0) {
    return false;
  }
  const normalized = key.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase();
  if (typeof value === "boolean" && SAFE_BOOLEAN_METADATA_RE.test(normalized)) {
    return false;
  }
  // Safe enum descriptors such as enh_sec_psk_kind ("sn_sn" | "zero" | "custom" | "")
  if (normalized === "enh_sec_psk_kind") {
    return false;
  }
  return SENSITIVE_KEY_RE.test(normalized);
}

/**
 * Recursively redact all secrets from any JSON-compatible value.
 */
export function redactSecrets(value, runtimeSecrets = [], seen = new WeakSet()) {
  if (value === null || value === undefined) {
    return value;
  }
  if (typeof value === "string") {
    return redactString(value, runtimeSecrets);
  }
  if (typeof value !== "object") {
    return value;
  }
  if (seen.has(value)) {
    return "[Circular]";
  }
  seen.add(value);

  if (Array.isArray(value)) {
    return value.map((item) => redactSecrets(item, runtimeSecrets, seen));
  }

  const result = {};
  for (const [k, v] of Object.entries(value)) {
    if (isSensitiveKey(k, v)) {
      if (v === null || v === undefined || v === "") {
        result[k] = v;
      } else {
        result[k] = REDACTED;
      }
      continue;
    }
    result[k] = redactSecrets(v, runtimeSecrets, seen);
  }
  return result;
}

/**
 * Parse and validate configuration strictly from environment variables.
 */
export function parseConfigFromEnv(env = process.env) {
  const rawUrl = (env.FERRO_URL ?? DEFAULT_FERRO_URL).trim();
  let parsedUrl;
  try {
    parsedUrl = new URL(rawUrl);
  } catch {
    throw new Error("Invalid FERRO_URL: must be a valid http:// or https:// URL");
  }
  if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
    throw new Error("Invalid FERRO_URL protocol: only http: and https: are supported");
  }
  if (parsedUrl.username || parsedUrl.password) {
    throw new Error(
      "FERRO_URL must not embed credentials; pass FERRO_USER and FERRO_PASS via environment variables"
    );
  }
  if (parsedUrl.search || parsedUrl.hash) {
    throw new Error("FERRO_URL must not contain query parameters or fragments");
  }

  const baseUrl = `${parsedUrl.origin}${parsedUrl.pathname.replace(/\/+$/, "")}`;
  const username = (env.FERRO_USER ?? DEFAULT_FERRO_USER).trim() || DEFAULT_FERRO_USER;
  const hasPassword = Object.prototype.hasOwnProperty.call(env, "FERRO_PASS") && env.FERRO_PASS !== undefined;
  const password = hasPassword ? String(env.FERRO_PASS) : null;
  const rawToken = typeof env.FERRO_TOKEN === "string" ? env.FERRO_TOKEN.trim() : "";
  const token = rawToken.length > 0 ? rawToken : null;
  const allowWrite = env.FERRO_ALLOW_WRITE === "1";

  let timeoutMs = DEFAULT_TIMEOUT_MS;
  if (env.FERRO_TIMEOUT_MS !== undefined && String(env.FERRO_TIMEOUT_MS).trim() !== "") {
    const parsedTimeout = Number.parseInt(String(env.FERRO_TIMEOUT_MS), 10);
    if (Number.isFinite(parsedTimeout)) {
      timeoutMs = Math.min(60_000, Math.max(1_000, parsedTimeout));
    }
  }

  return {
    baseUrl,
    username,
    password,
    token,
    allowWrite,
    timeoutMs,
  };
}

function extractSessionCookieFromHeaders(headers) {
  let setCookies = [];
  if (typeof headers.getSetCookie === "function") {
    setCookies = headers.getSetCookie();
  } else {
    const single = headers.get("set-cookie");
    if (single) {
      setCookies = [single];
    }
  }
  for (const raw of setCookies) {
    const firstPart = raw.split(";")[0]?.trim() ?? "";
    const eqIdx = firstPart.indexOf("=");
    if (eqIdx > 0) {
      const name = firstPart.slice(0, eqIdx).trim();
      const val = firstPart.slice(eqIdx + 1).trim();
      if (name === "ferro_session" && val.length > 0) {
        return val;
      }
    }
  }
  return null;
}

export class FerroApiError extends Error {
  constructor(message, { status = 0, code = "FERRO_API_ERROR", requestId = null, details = null } = {}) {
    super(message);
    this.name = "FerroApiError";
    this.status = status;
    this.code = code;
    this.requestId = requestId;
    this.details = details;
  }
}

/**
 * Lightweight zero-dependency HTTP client for FerroOS `ferro-apid`.
 * Manages in-memory session cookie + CSRF token lifecycle with zero disk persistence.
 */
export class FerroClient {
  constructor(config, fetchImpl = globalThis.fetch) {
    if (typeof fetchImpl !== "function") {
      throw new Error("Node.js 20+ global fetch API is required");
    }
    this.config = config;
    this.fetch = fetchImpl;
    this.sessionId = null;
    this.csrfToken = null;
    this.expiresAtSec = 0;
    this.authNotRequired = false;
    this.bearerHeader = null;
    this.rawCookieHeader = null;
    this._loginInFlight = null;

    if (config.token) {
      if (/^bearer\s+/i.test(config.token)) {
        this.bearerHeader = config.token;
      } else if (config.token.includes("=")) {
        this.rawCookieHeader = config.token;
        const m = /(?:^|;\s*)ferro_session=([^;]+)/.exec(config.token);
        if (m) {
          this.sessionId = m[1].trim();
        }
      } else {
        this.sessionId = config.token;
      }
    }
  }

  getRuntimeSecrets() {
    const secrets = [];
    if (this.config.password) secrets.push(this.config.password);
    if (this.config.token) secrets.push(this.config.token);
    if (this.sessionId) secrets.push(this.sessionId);
    if (this.csrfToken) secrets.push(this.csrfToken);
    return secrets;
  }

  _buildCookieHeader() {
    if (this.rawCookieHeader) {
      return this.rawCookieHeader;
    }
    if (this.sessionId) {
      return `ferro_session=${this.sessionId}`;
    }
    return null;
  }

  _isSessionNearExpiry() {
    if (!this.expiresAtSec) {
      return false;
    }
    const nowSec = Math.floor(Date.now() / 1000);
    return this.expiresAtSec - nowSec <= 60;
  }

  async _rawRequest(method, apiPath, { body = undefined, headers = {}, timeoutMs = this.config.timeoutMs } = {}) {
    if (!apiPath.startsWith("/")) {
      throw new FerroApiError("Internal error: API path must start with '/'", {
        code: "INVALID_PATH",
      });
    }
    const url = `${this.config.baseUrl}${apiPath}`;
    const reqHeaders = {
      Accept: "application/json",
      "User-Agent": `${SERVER_NAME}/${SERVER_VERSION}`,
      ...headers,
    };

    let bodyBuf;
    if (body !== undefined) {
      const jsonStr = typeof body === "string" ? body : JSON.stringify(body);
      bodyBuf = Buffer.from(jsonStr, "utf8");
      reqHeaders["Content-Type"] = "application/json; charset=utf-8";
      // ferro-apid rejects Transfer-Encoding: chunked (501); send explicit Content-Length.
      reqHeaders["Content-Length"] = String(bodyBuf.byteLength);
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let response;
    try {
      response = await this.fetch(url, {
        method,
        headers: reqHeaders,
        body: bodyBuf,
        redirect: "error",
        signal: controller.signal,
      });
    } catch (err) {
      clearTimeout(timer);
      if (err && err.name === "AbortError") {
        throw new FerroApiError(`Request to FerroOS timed out after ${timeoutMs}ms`, {
          code: "TIMEOUT",
        });
      }
      const reason = redactString(err?.cause?.code || err?.code || err?.message || "network failure", this.getRuntimeSecrets());
      throw new FerroApiError(`Failed to reach FerroOS at ${this.config.baseUrl}: ${reason}`, {
        code: "NETWORK_ERROR",
      });
    }
    clearTimeout(timer);

    const text = await response.text();
    let data = null;
    if (text.length > 0) {
      try {
        data = JSON.parse(text);
      } catch {
        data = null;
      }
    }
    return { response, data, text };
  }

  async login() {
    if (this._loginInFlight) {
      return this._loginInFlight;
    }
    this._loginInFlight = this._performLogin().finally(() => {
      this._loginInFlight = null;
    });
    return this._loginInFlight;
  }

  async _performLogin() {
    if (this.config.password === null) {
      throw new FerroApiError(
        "Authentication required: set FERRO_PASS (or FERRO_TOKEN) in environment variables",
        { status: 401, code: "AUTH_NOT_CONFIGURED" }
      );
    }

    const { response, data } = await this._rawRequest("POST", "/api/auth/login", {
      body: {
        username: this.config.username,
        password: this.config.password,
      },
    });

    if (!response.ok) {
      const code = data?.code || "AUTH_FAILED";
      const message = redactString(
        data?.message || `FerroOS authentication failed (HTTP ${response.status})`,
        this.getRuntimeSecrets()
      );
      throw new FerroApiError(message, {
        status: response.status,
        code,
        requestId: data?.request_id ?? null,
        details: redactSecrets(data?.details ?? null, this.getRuntimeSecrets()),
      });
    }

    const sid = extractSessionCookieFromHeaders(response.headers);
    if (!sid) {
      throw new FerroApiError("FerroOS login succeeded but did not issue ferro_session cookie", {
        status: response.status,
        code: "MISSING_SESSION_COOKIE",
      });
    }
    this.sessionId = sid;
    this.rawCookieHeader = null;
    this.csrfToken = typeof data?.csrf_token === "string" ? data.csrf_token : null;
    this.expiresAtSec = Number.isFinite(data?.expires_at_sec) ? Number(data.expires_at_sec) : 0;
  }

  async _fetchAuthStatus() {
    const headers = {};
    const cookie = this._buildCookieHeader();
    if (cookie) headers.Cookie = cookie;
    if (this.bearerHeader) headers.Authorization = this.bearerHeader;

    const { response, data } = await this._rawRequest("GET", "/api/auth/status", { headers });
    if (!response.ok || !data || typeof data !== "object") {
      return null;
    }
    if (data.require_auth === false) {
      this.authNotRequired = true;
    }
    if (data.authenticated === true && typeof data.csrf_token === "string") {
      this.csrfToken = data.csrf_token;
      if (Number.isFinite(data.expires_at_sec)) {
        this.expiresAtSec = Number(data.expires_at_sec);
      }
    }
    return data;
  }

  async ensureAuthenticated({ requireCsrf = false } = {}) {
    if (this.authNotRequired) {
      return;
    }

    // Token-based session (FERRO_TOKEN)
    if (this.config.token && (this.sessionId || this.rawCookieHeader || this.bearerHeader)) {
      if (requireCsrf && !this.csrfToken) {
        const status = await this._fetchAuthStatus();
        if (!this.authNotRequired && status && status.authenticated === false) {
          if (this.config.password !== null) {
            await this.login();
            return;
          }
          throw new FerroApiError("FERRO_TOKEN session is invalid or expired", {
            status: 401,
            code: "UNAUTHORIZED",
          });
        }
      }
      return;
    }

    // Password-based session (FERRO_USER + FERRO_PASS)
    if (this.config.password !== null) {
      if (!this.sessionId || this._isSessionNearExpiry() || (requireCsrf && !this.csrfToken)) {
        await this.login();
      }
      return;
    }

    // Neither FERRO_TOKEN nor FERRO_PASS provided: check whether router requires auth.
    const status = await this._fetchAuthStatus();
    if (status && status.require_auth === false) {
      this.authNotRequired = true;
      return;
    }
    throw new FerroApiError(
      "Authentication required: set FERRO_PASS (or FERRO_TOKEN) in environment variables",
      { status: 401, code: "AUTH_NOT_CONFIGURED" }
    );
  }

  async request(method, apiPath, { body = undefined, unauthenticated = false, timeoutMs = this.config.timeoutMs } = {}) {
    const isMutating = method === "POST" || method === "PUT" || method === "PATCH" || method === "DELETE";
    if (!unauthenticated) {
      await this.ensureAuthenticated({ requireCsrf: isMutating });
    }

    const doAttempt = async () => {
      const headers = {};
      if (!unauthenticated) {
        const cookie = this._buildCookieHeader();
        if (cookie) headers.Cookie = cookie;
        if (this.bearerHeader) headers.Authorization = this.bearerHeader;
        if (isMutating && this.csrfToken) {
          headers["X-Ferro-CSRF"] = this.csrfToken;
        }
      }
      return this._rawRequest(method, apiPath, { body, headers, timeoutMs });
    };

    let attempt = await doAttempt();

    // Transparent single retry on 401/expired session when password auth is configured
    if (!unauthenticated && attempt.response.status === 401 && this.config.password !== null) {
      this.sessionId = null;
      this.csrfToken = null;
      this.expiresAtSec = 0;
      await this.login();
      attempt = await doAttempt();
    }

    const { response, data, text } = attempt;
    if (!response.ok) {
      const secrets = this.getRuntimeSecrets();
      const code = typeof data?.code === "string" ? data.code : `HTTP_${response.status}`;
      const rawMsg =
        typeof data?.message === "string"
          ? data.message
          : text
          ? text.slice(0, 300)
          : `HTTP ${response.status}`;
      throw new FerroApiError(redactString(rawMsg, secrets), {
        status: response.status,
        code,
        requestId: typeof data?.request_id === "string" ? data.request_id : null,
        details: redactSecrets(data?.details ?? null, secrets),
      });
    }

    if (data === null) {
      throw new FerroApiError(`FerroOS returned non-JSON response on ${method} ${apiPath}`, {
        status: response.status,
        code: "INVALID_JSON_RESPONSE",
      });
    }

    return redactSecrets(data, this.getRuntimeSecrets());
  }
}

/**
 * 10 MCP Tools matching real FerroOS `ferro-apid` REST endpoints.
 */
export const TOOLS = [
  {
    name: "ferro_overview",
    description:
      "[Read-only] Get live FerroOS router overview (GET /api/overview): board hardware, memory layout, ZX279133 NPU/ZCAM/conntrack offload, WAN/Wi-Fi 7/SQM telemetry, and unified network alerts.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    write: false,
  },
  {
    name: "ferro_clients",
    description:
      "[Read-only] List connected LAN/Wi-Fi/Mesh clients (GET /api/clients) or inspect a single client by MAC (GET /api/clients/{mac}/detail), including online counts, signal, live throughput, and NPU HW rate-limit slot usage.",
    inputSchema: {
      type: "object",
      properties: {
        mac: {
          type: "string",
          description: "Optional client MAC address (e.g. aa:bb:cc:dd:ee:ff) to fetch single-client detail.",
        },
        online_only: {
          type: "boolean",
          description: "If true, only include currently online clients in the returned list.",
        },
        search: {
          type: "string",
          description: "Optional case-insensitive filter matching hostname, note, IP, MAC, vendor, or device_model.",
        },
        limit: {
          type: "integer",
          minimum: 1,
          maximum: 500,
          description: "Optional maximum number of client entries to return (counts still reflect full totals).",
        },
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    write: false,
  },
  {
    name: "ferro_network_alerts",
    description:
      "[Read-only] Retrieve unified FerroOS network alerts for IPsec tunnel failover/blackhole and transparent proxy engines (extracted from GET /api/overview network_alerts).",
    inputSchema: {
      type: "object",
      properties: {
        source: {
          type: "string",
          enum: ["all", "ipsec_gw", "proxy"],
          description: "Optional filter by alert source (default: 'all').",
        },
        active_only: {
          type: "boolean",
          description: "If true, omit resolved/recovered alerts and return only active degraded/error alerts.",
        },
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    write: false,
  },
  {
    name: "ferro_ipsec_status",
    description:
      "[Read-only] Inspect hardware-accelerated IPsec split-routing gateway status (GET /api/security/ipsec-gw): IKEv2/CHILD_SA tunnel state, UDP/ESP encapsulation, blackhole/failover flags, ZX279133 BTTL SEC AES-GCM counters, nftables routed counters, and GeoIP rule status. PSK is automatically redacted.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    write: false,
  },
  {
    name: "ferro_npu_status",
    description:
      "[Read-only] Inspect ZX279133 NPU/ZCAM/flowtable and BTTL SEC dataplane telemetry (GET /api/traffic/npu): flow_offloading flags, ZCAM entries/capacity, flowtable HW/total offload percentage, BTTL packet/error counters, and ioctl flow_op availability.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    write: false,
  },
  {
    name: "ferro_pon_status",
    description:
      "[Read-only] Inspect PON/FTTH optical transceiver status and DDM telemetry (GET /api/wan/pon): XGPON/XGSPON/GPON/10G-EPON mode, O-state, Rx/Tx optical power (dBm), temperature, voltage, bias current, LOS/laser/PLL lock, and L2 bridge offload. SN, VSSN, LOID, and passwords are automatically redacted.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    write: false,
  },
  {
    name: "ferro_system_resources",
    description:
      "[Read-only] Inspect FerroOS system resources and general status (GET /api/system/resources): hostname, uptime, loadavg, visible/available/physical/reserved RAM, CPUFreq governor & 1200 MHz OPP ceiling, SoC temperature, panel LED state, NTP, and NAND read-only guard.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    write: false,
  },
  {
    name: "ferro_ota_check",
    description:
      "[Read-only] Check FerroOS single-UBI OTA firmware status and available updates (GET /api/system/ota, or ?check=1 when refresh=true): current/latest versions, boot_confirmed, compat_version match, RAM headroom, and Heyang NAND guard. Strictly read-only; never flashes firmware.",
    inputSchema: {
      type: "object",
      properties: {
        refresh: {
          type: "boolean",
          description: "If true, pass ?check=1 to trigger an on-demand upstream version check on the router (read-only).",
        },
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    write: false,
  },
  {
    name: "ferro_panel_led",
    description:
      "[Guarded Write — requires FERRO_ALLOW_WRITE=1] Toggle FerroOS router front-panel LEDs ON or OFF via atomic transactional UCI endpoint (POST /api/system/general with action='set_led', auto-rollback on reload error).",
    inputSchema: {
      type: "object",
      properties: {
        enabled: {
          type: "boolean",
          description: "true to turn panel LEDs ON, false to turn panel LEDs OFF.",
        },
      },
      required: ["enabled"],
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    write: true,
  },
  {
    name: "ferro_ipsec_retry",
    description:
      "[Guarded Write — requires FERRO_ALLOW_WRITE=1] Restart and re-negotiate the FerroOS IPsec gateway tunnel via Class A timed-rollback transaction (POST /api/security/ipsec-gw with action='restart'). Automatic rollback protects router connectivity on failure.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false,
    },
    write: true,
  },
];

const TOOL_MAP = new Map(TOOLS.map((t) => [t.name, t]));

/**
 * MCP Resources exposing read-only FerroOS live snapshots.
 */
export const RESOURCES = [
  {
    uri: "ferro://router/overview",
    name: "FerroOS Router Overview",
    description: "Real-time FerroOS overview telemetry snapshot (GET /api/overview, redacted).",
    mimeType: "application/json",
  },
  {
    uri: "ferro://router/capabilities",
    name: "FerroOS Board Capabilities",
    description: "Honest ZX279133 board capability matrix (GET /api/capabilities, redacted).",
    mimeType: "application/json",
  },
  {
    uri: "ferro://router/alerts",
    name: "FerroOS Network Alerts",
    description: "Unified IPsec tunnel and transparent proxy network alerts (redacted).",
    mimeType: "application/json",
  },
  {
    uri: "ferro://router/system",
    name: "FerroOS System Resources",
    description: "CPUFreq, memory layout, SoC thermal, uptime, and LED policy (GET /api/system/resources).",
    mimeType: "application/json",
  },
  {
    uri: "ferro://router/clients",
    name: "FerroOS Connected Clients",
    description: "Connected LAN/Wi-Fi/Mesh clients and counts (GET /api/clients, redacted).",
    mimeType: "application/json",
  },
  {
    uri: "ferro://router/health",
    name: "FerroOS Control-Plane Health",
    description: "ferro-apid liveness and readiness probe (GET /api/healthz).",
    mimeType: "application/json",
  },
];

const MAC_RE = /^[0-9a-fA-F]{2}([:\-][0-9a-fA-F]{2}){5}$/;

function assertPlainObject(args) {
  if (args === undefined || args === null) {
    return {};
  }
  if (typeof args !== "object" || Array.isArray(args)) {
    throw new FerroApiError("Tool arguments must be a JSON object", {
      code: "INVALID_ARGUMENTS",
    });
  }
  return args;
}

function formatToolSuccess(payload) {
  return {
    content: [
      {
        type: "text",
        text: JSON.stringify(payload, null, 2),
      },
    ],
  };
}

function formatToolError(code, message, extras = {}) {
  return {
    isError: true,
    content: [
      {
        type: "text",
        text: JSON.stringify(
          {
            error: {
              code,
              message,
              ...extras,
            },
          },
          null,
          2
        ),
      },
    ],
  };
}

async function executeTool(client, config, toolName, rawArgs) {
  const tool = TOOL_MAP.get(toolName);
  if (!tool) {
    return null; // Caller turns unknown tool into JSON-RPC -32602
  }

  // Strict read-only guard before any network call or argument side effects
  if (tool.write && !config.allowWrite) {
    return formatToolError(
      "READ_ONLY_MODE",
      `Tool '${toolName}' is disabled in read-only mode. Set FERRO_ALLOW_WRITE=1 to opt in to guarded FerroOS write operations.`,
      { tool: toolName, write_required: true }
    );
  }

  let args;
  try {
    args = assertPlainObject(rawArgs);
  } catch (err) {
    return formatToolError("INVALID_ARGUMENTS", err.message);
  }

  try {
    switch (toolName) {
      case "ferro_overview": {
        const data = await client.request("GET", "/api/overview");
        return formatToolSuccess(data);
      }

      case "ferro_clients": {
        if (args.mac !== undefined) {
          if (typeof args.mac !== "string" || !MAC_RE.test(args.mac.trim())) {
            return formatToolError(
              "INVALID_ARGUMENTS",
              "Parameter 'mac' must be a valid MAC address (e.g. aa:bb:cc:dd:ee:ff)"
            );
          }
          const macParam = encodeURIComponent(args.mac.trim().toLowerCase().replace(/-/g, ":"));
          const detail = await client.request("GET", `/api/clients/${macParam}/detail`);
          return formatToolSuccess(detail);
        }

        const data = await client.request("GET", "/api/clients");
        let list = Array.isArray(data.clients) ? data.clients : [];

        if (args.online_only === true) {
          list = list.filter((c) => c && c.online === true);
        }
        if (typeof args.search === "string" && args.search.trim().length > 0) {
          const needle = args.search.trim().toLowerCase();
          list = list.filter((c) => {
            if (!c || typeof c !== "object") return false;
            const hay = [
              c.hostname,
              c.dhcp_hostname,
              c.note,
              c.ip,
              c.mac,
              c.vendor,
              c.device_model,
              c.interface,
            ]
              .filter((v) => typeof v === "string")
              .join(" ")
              .toLowerCase();
            return hay.includes(needle);
          });
        }
        const matchedTotal = list.length;
        if (args.limit !== undefined) {
          const lim = Number(args.limit);
          if (!Number.isInteger(lim) || lim < 1 || lim > 500) {
            return formatToolError("INVALID_ARGUMENTS", "Parameter 'limit' must be an integer between 1 and 500");
          }
          list = list.slice(0, lim);
        }

        return formatToolSuccess({
          ...data,
          clients: list,
          filter: {
            online_only: args.online_only === true,
            search: typeof args.search === "string" ? args.search : null,
            matched_total: matchedTotal,
            returned: list.length,
          },
        });
      }

      case "ferro_network_alerts": {
        const source = args.source ?? "all";
        if (!["all", "ipsec_gw", "proxy"].includes(source)) {
          return formatToolError("INVALID_ARGUMENTS", "Parameter 'source' must be one of: all, ipsec_gw, proxy");
        }
        const activeOnly = args.active_only === true;
        const overview = await client.request("GET", "/api/overview");
        let alerts = Array.isArray(overview.network_alerts) ? overview.network_alerts : [];
        if (source !== "all") {
          alerts = alerts.filter((a) => a && a.source === source);
        }
        if (activeOnly) {
          alerts = alerts.filter((a) => a && a.severity !== "resolved" && a.state !== "recovered");
        }
        const activeCount = alerts.filter(
          (a) => a && a.severity !== "resolved" && a.state !== "recovered"
        ).length;

        return formatToolSuccess({
          board_id: overview.board_id ?? null,
          compatible: overview.compatible ?? null,
          source_filter: source,
          active_only: activeOnly,
          alert_count: alerts.length,
          active_count: activeCount,
          has_active_alerts: activeCount > 0,
          alerts,
        });
      }

      case "ferro_ipsec_status": {
        const data = await client.request("GET", "/api/security/ipsec-gw");
        return formatToolSuccess(data);
      }

      case "ferro_npu_status": {
        const data = await client.request("GET", "/api/traffic/npu");
        return formatToolSuccess(data);
      }

      case "ferro_pon_status": {
        const data = await client.request("GET", "/api/wan/pon");
        return formatToolSuccess(data);
      }

      case "ferro_system_resources": {
        const data = await client.request("GET", "/api/system/resources");
        return formatToolSuccess(data);
      }

      case "ferro_ota_check": {
        const refresh = args.refresh === true;
        const endpoint = refresh ? "/api/system/ota?check=1" : "/api/system/ota";
        const timeoutMs = refresh
          ? Math.max(config.timeoutMs, OTA_REFRESH_TIMEOUT_MS)
          : config.timeoutMs;
        const data = await client.request("GET", endpoint, { timeoutMs });
        return formatToolSuccess(data);
      }

      case "ferro_panel_led": {
        if (typeof args.enabled !== "boolean") {
          return formatToolError(
            "INVALID_ARGUMENTS",
            "Parameter 'enabled' is required and must be a boolean (true=ON, false=OFF)"
          );
        }
        const data = await client.request("POST", "/api/system/general", {
          body: {
            action: "set_led",
            enabled: args.enabled,
          },
        });
        return formatToolSuccess(data);
      }

      case "ferro_ipsec_retry": {
        const data = await client.request("POST", "/api/security/ipsec-gw", {
          body: {
            action: "restart",
          },
        });
        return formatToolSuccess(data);
      }

      default:
        return null;
    }
  } catch (err) {
    if (err instanceof FerroApiError) {
      return formatToolError(err.code, err.message, {
        status: err.status || undefined,
        request_id: err.requestId || undefined,
        details: err.details || undefined,
      });
    }
    const safeMsg = redactString(err?.message || "Unexpected error", client.getRuntimeSecrets());
    return formatToolError("INTERNAL_ERROR", safeMsg);
  }
}

async function readResource(client, uri) {
  switch (uri) {
    case "ferro://router/overview":
      return client.request("GET", "/api/overview");
    case "ferro://router/capabilities":
      return client.request("GET", "/api/capabilities");
    case "ferro://router/alerts": {
      const ov = await client.request("GET", "/api/overview");
      const alerts = Array.isArray(ov.network_alerts) ? ov.network_alerts : [];
      return {
        board_id: ov.board_id ?? null,
        compatible: ov.compatible ?? null,
        alert_count: alerts.length,
        alerts,
      };
    }
    case "ferro://router/system":
      return client.request("GET", "/api/system/resources");
    case "ferro://router/clients":
      return client.request("GET", "/api/clients");
    case "ferro://router/health":
      return client.request("GET", "/api/healthz", { unauthenticated: true });
    default:
      return null;
  }
}

/**
 * Create a JSON-RPC 2.0 MCP message dispatcher bound to a FerroClient instance.
 */
export function createMcpServer({ config, client }) {
  const publicTools = TOOLS.map(({ write: _write, ...schema }) => schema);

  async function handleMessage(msg) {
    if (!msg || typeof msg !== "object" || Array.isArray(msg)) {
      return {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: "Invalid Request" },
      };
    }

    const hasId = Object.prototype.hasOwnProperty.call(msg, "id") && msg.id !== undefined;
    const id = hasId ? msg.id : null;

    if (msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
      if (!hasId) return null;
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32600, message: "Invalid JSON-RPC 2.0 Request" },
      };
    }

    const method = msg.method;
    const params = msg.params ?? {};

    // Notifications (no id) never get a JSON-RPC response
    if (!hasId) {
      return null;
    }

    switch (method) {
      case "initialize": {
        const requested = typeof params?.protocolVersion === "string" ? params.protocolVersion : "";
        const protocolVersion = SUPPORTED_PROTOCOL_VERSIONS.includes(requested)
          ? requested
          : DEFAULT_PROTOCOL_VERSION;
        return {
          jsonrpc: "2.0",
          id,
          result: {
            protocolVersion,
            capabilities: {
              tools: { listChanged: false },
              resources: { subscribe: false, listChanged: false },
            },
            serverInfo: {
              name: SERVER_NAME,
              version: SERVER_VERSION,
            },
            instructions:
              `Connected to FerroOS router (${config.baseUrl}). Mode: ${
                config.allowWrite ? "READ+WRITE (FERRO_ALLOW_WRITE=1)" : "READ-ONLY (default)"
              }. Sensitive fields (PSK, passwords, SN, LOID, private keys) are automatically redacted.`,
          },
        };
      }

      case "ping":
        return { jsonrpc: "2.0", id, result: {} };

      case "tools/list":
        return {
          jsonrpc: "2.0",
          id,
          result: {
            tools: publicTools,
          },
        };

      case "tools/call": {
        const toolName = params?.name;
        if (typeof toolName !== "string" || !TOOL_MAP.has(toolName)) {
          return {
            jsonrpc: "2.0",
            id,
            error: {
              code: -32602,
              message: `Unknown tool: ${String(toolName ?? "")}`,
            },
          };
        }
        const toolResult = await executeTool(client, config, toolName, params?.arguments);
        return {
          jsonrpc: "2.0",
          id,
          result: toolResult,
        };
      }

      case "resources/list":
        return {
          jsonrpc: "2.0",
          id,
          result: {
            resources: RESOURCES,
          },
        };

      case "resources/read": {
        const uri = params?.uri;
        if (typeof uri !== "string" || uri.length === 0) {
          return {
            jsonrpc: "2.0",
            id,
            error: { code: -32602, message: "Missing required resource uri" },
          };
        }
        try {
          const data = await readResource(client, uri);
          if (data === null) {
            return {
              jsonrpc: "2.0",
              id,
              error: { code: -32002, message: `Resource not found: ${uri}` },
            };
          }
          return {
            jsonrpc: "2.0",
            id,
            result: {
              contents: [
                {
                  uri,
                  mimeType: "application/json",
                  text: JSON.stringify(data, null, 2),
                },
              ],
            },
          };
        } catch (err) {
          const safeMsg = redactString(
            err?.message || "Failed reading resource",
            client.getRuntimeSecrets()
          );
          return {
            jsonrpc: "2.0",
            id,
            error: {
              code: -32603,
              message: safeMsg,
              data: err instanceof FerroApiError ? { code: err.code, status: err.status } : undefined,
            },
          };
        }
      }

      default:
        return {
          jsonrpc: "2.0",
          id,
          error: {
            code: -32601,
            message: `Method not found: ${method}`,
          },
        };
    }
  }

  return {
    handleMessage,
    redactError: (msg) => redactString(String(msg || "Internal error"), client.getRuntimeSecrets()),
  };
}

/**
 * Attach JSON-RPC 2.0 line-delimited stdio transport.
 */
export function runStdioServer(server, input = process.stdin, output = process.stdout) {
  let buffer = "";
  let pending = Promise.resolve();

  const writeResponse = (resp) => {
    if (resp !== null && resp !== undefined) {
      output.write(`${JSON.stringify(resp)}\n`);
    }
  };

  const processLine = (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;

    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      writeResponse({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: "Parse error" },
      });
      return;
    }

    // Queue responses sequentially per arrival order while safely isolating errors
    pending = pending
      .then(() => server.handleMessage(parsed))
      .then((resp) => writeResponse(resp))
      .catch((err) => {
        const id = parsed && typeof parsed === "object" && "id" in parsed ? parsed.id : null;
        if (id !== null && id !== undefined) {
          const safeMessage =
            typeof server.redactError === "function"
              ? server.redactError(err?.message)
              : "Internal error";
          writeResponse({
            jsonrpc: "2.0",
            id,
            error: {
              code: -32603,
              message: safeMessage,
            },
          });
        }
      });
  };

  input.setEncoding("utf8");
  input.on("data", (chunk) => {
    buffer += chunk;
    let newlineIdx;
    while ((newlineIdx = buffer.indexOf("\n")) !== -1) {
      const line = buffer.slice(0, newlineIdx);
      buffer = buffer.slice(newlineIdx + 1);
      processLine(line);
    }
  });
  input.on("end", () => {
    if (buffer.trim().length > 0) {
      processLine(buffer);
      buffer = "";
    }
  });
}

function main() {
  const argv = process.argv.slice(2);
  if (argv.includes("--version") || argv.includes("-v")) {
    process.stdout.write(`${SERVER_NAME} ${SERVER_VERSION}\n`);
    process.exit(0);
  }
  if (argv.includes("--help") || argv.includes("-h")) {
    process.stdout.write(
      [
        `${SERVER_NAME} ${SERVER_VERSION} — FerroOS Native MCP Stdio Server`,
        "",
        "Environment variables (credentials are NEVER logged or written to disk):",
        "  FERRO_URL          Router base URL (default: http://192.168.10.1)",
        "  FERRO_USER         Admin username (default: root)",
        "  FERRO_PASS         Admin password (for POST /api/auth/login)",
        "  FERRO_TOKEN        Optional existing ferro_session token or Bearer token",
        "  FERRO_ALLOW_WRITE  Set to '1' to enable guarded write tools (default: read-only)",
        "  FERRO_TIMEOUT_MS   HTTP timeout in ms (1000-60000, default: 10000)",
        "",
      ].join("\n")
    );
    process.exit(0);
  }

  let config;
  try {
    config = parseConfigFromEnv(process.env);
  } catch (err) {
    process.stderr.write(`[${SERVER_NAME}] Configuration error: ${err.message}\n`);
    process.exit(1);
  }

  const client = new FerroClient(config);
  const server = createMcpServer({ config, client });
  runStdioServer(server);
}

function resolveRealPathSafe(p) {
  try {
    return fs.realpathSync(p);
  } catch {
    return path.resolve(p);
  }
}

const isMain =
  Boolean(process.argv[1]) &&
  resolveRealPathSafe(process.argv[1]) === resolveRealPathSafe(fileURLToPath(import.meta.url));

if (isMain) {
  main();
}
