# `ferro-mcp` — Native AI / MCP Server for FerroOS

> **FerroOS — 全球首个原生 AI / MCP-Ready 开源 Rust 路由器操作系统**
> **FerroOS — The World's First Native AI / MCP-Ready Open-Source Rust Router OS**

`ferro-mcp` 是一个**零外部依赖**（Node.js 20+ 原生 ESM）的标准 **Model Context Protocol (MCP)** stdio 服务端，直接对接 FerroOS 内置 Rust 控制面 `ferro-apid` REST API，让 **Antigravity / Claude Desktop / Codex / Cursor** 等 AI 助手安全、实时地诊断与运维你的 FerroOS 路由器。

`ferro-mcp` is a **zero-dependency** Node.js 20+ ESM **Model Context Protocol (MCP)** stdio server talking directly to FerroOS's native Rust control plane (`ferro-apid`), enabling **Antigravity, Claude Desktop, Codex, and Cursor** to inspect and safely operate FerroOS routers in real time.

---

## 安全设计 / Security by Design

- **零依赖 / Zero Dependencies**：仅使用 Node.js 20+ 内置模块（无 `node_modules`，无需 `npm install`），开箱即用、易于审计。
- **默认严格只读 / Strict Read-Only by Default**：所有写操作默认被硬拦截；仅当显式设置 `FERRO_ALLOW_WRITE=1` 时才开放受保护的事务型写工具。
- **凭据最小暴露 / Env-Only Credentials**：仅通过环境变量传入 `FERRO_URL`、`FERRO_USER`、`FERRO_PASS` 或 `FERRO_TOKEN`；**绝不落盘、绝不打印到日志、绝不通过 URL Query 传参**，写操作自动附带 FerroOS `HttpOnly` 会话 Cookie 与 `X-Ferro-CSRF` 令牌。
- **返回体自动脱敏 / Automatic Secret Redaction**：在返回给 LLM 之前，递归剥离所有 `PSK`、密码、`SN`、`VSSN`、`LOID`、`registration_id`、私钥（含 PEM 块）与会话/CSRF Token。
- **事务与回滚保护 / Transactional Rollback Safety**：写工具全部调用 FerroOS 原生事务接口（UCI 原子写入 + 失败自动回滚 / Class A 定时回滚保护）。

---

## 环境变量 / Environment Variables

| 变量 / Variable | 必填 / Required | 默认值 / Default | 说明 / Description |
| --- | :---: | --- | --- |
| `FERRO_URL` | 否 / No | `http://192.168.10.1` | FerroOS 路由器地址（仅允许 `http://` 或 `https://`，禁止内嵌凭据） |
| `FERRO_USER` | 否 / No | `root` | 管理员用户名（与 `/etc/shadow` 一致） |
| `FERRO_PASS` | 推荐* | *(空)* | 管理员密码，调用 `POST /api/auth/login` 获取内存态会话 |
| `FERRO_TOKEN` | 可选* | *(空)* | 复用已有 `ferro_session` Token 或反向代理 `Bearer ...` Token（与 `FERRO_PASS` 二选一） |
| `FERRO_ALLOW_WRITE` | 否 / No | *(关闭)* | 设为 `1` 时启用受保护写工具；其他值或未设置均为严格只读 |
| `FERRO_TIMEOUT_MS` | 否 / No | `10000` | 单次请求超时毫秒数（范围 `1000`–`60000`） |

---

## 暴露的 10 个 MCP 工具 / Exposed MCP Tools (10)

### 只读工具 / Read-Only Tools (8 — 默认可用)

| 工具名 / Tool | FerroOS REST API | 说明 / Description |
| --- | --- | --- |
| `ferro_overview` | `GET /api/overview` | 整机总览：板型、内存布局、ZX279133 NPU/ZCAM/Conntrack 硬件卸载、WAN/Wi-Fi 7/SQM 与网络告警 |
| `ferro_clients` | `GET /api/clients`<br>`GET /api/clients/{mac}/detail` | 在线/离线终端列表与单终端详情（支持 `online_only`、`search`、`mac`、`limit`） |
| `ferro_network_alerts` | `GET /api/overview` (`network_alerts`) | 统一网络告警：IPsec 隧道黑洞/绕行状态与透明代理异常告警（支持 `source`、`active_only`） |
| `ferro_ipsec_status` | `GET /api/security/ipsec-gw` | 硬件加速 IPsec 分流网关状态：IKEv2/SA、UDP/ESP 封装、BTTL SEC 加解密计数、分流计数（PSK 自动脱敏） |
| `ferro_npu_status` | `GET /api/traffic/npu` | ZX279133 NPU/ZCAM/流表与 BTTL SEC 数据面遥测及 XFRM 软件流表开关状态 |
| `ferro_pon_status` | `GET /api/wan/pon` | PON 光模块与 DDM 遥测（O-State、收发光功率 dBm、温度、电压、L2 桥接卸载；SN/LOID/密码自动脱敏） |
| `ferro_system_resources` | `GET /api/system/resources` | 主机名、运行时间、负载、物理/可见/保留内存、CPUFreq（1200 MHz OPP 上限）、SoC 温度与指示灯状态 |
| `ferro_ota_check` | `GET /api/system/ota`<br>`GET /api/system/ota?check=1` | 单 UBI 分区 OTA 版本与启动确认状态查询（`refresh: true` 触发只读远端检查；绝不刷机） |

### 受保护写工具 / Guarded Write Tools (2 — 需 `FERRO_ALLOW_WRITE=1`)

| 工具名 / Tool | FerroOS REST API | 说明 / Description |
| --- | --- | --- |
| `ferro_panel_led` | `POST /api/system/general`<br>`{"action":"set_led","enabled":bool}` | 开关路由器面板指示灯（UCI 原子同步事务，重载失败自动回滚） |
| `ferro_ipsec_retry` | `POST /api/security/ipsec-gw`<br>`{"action":"restart"}` | 重启并重新协商 IPsec 网关隧道（Class A 定时回滚事务保护） |

### 只读 MCP Resources (6)

`ferro://router/overview` · `ferro://router/capabilities` · `ferro://router/alerts` · `ferro://router/system` · `ferro://router/clients` · `ferro://router/health`

---

## 一键接入配置 / 1-Click Copy-Paste MCP Configs

先将路径 `/path/to/FerroOS/tools/ferro-mcp/ferro-mcp.mjs` 替换为你本机的实际路径，并填入路由器地址与凭据（如需写操作，在 `env` 中增加 `"FERRO_ALLOW_WRITE": "1"`）。

### 1. Antigravity

编辑 `~/.gemini/antigravity/mcp_config.json`：

```json
{
  "mcpServers": {
    "ferroos": {
      "command": "node",
      "args": ["/path/to/FerroOS/tools/ferro-mcp/ferro-mcp.mjs"],
      "env": {
        "FERRO_URL": "http://192.168.10.1",
        "FERRO_USER": "root",
        "FERRO_PASS": "YOUR_ROUTER_PASSWORD"
      }
    }
  }
}
```

### 2. Claude Desktop

编辑 `~/Library/Application Support/Claude/claude_desktop_config.json`（macOS）或 `%APPDATA%\Claude\claude_desktop_config.json`（Windows）：

```json
{
  "mcpServers": {
    "ferroos": {
      "command": "node",
      "args": ["/path/to/FerroOS/tools/ferro-mcp/ferro-mcp.mjs"],
      "env": {
        "FERRO_URL": "http://192.168.10.1",
        "FERRO_USER": "root",
        "FERRO_PASS": "YOUR_ROUTER_PASSWORD"
      }
    }
  }
}
```

### 3. OpenAI Codex CLI

编辑 `~/.codex/config.toml`：

```toml
[mcp_servers.ferroos]
command = "node"
args = ["/path/to/FerroOS/tools/ferro-mcp/ferro-mcp.mjs"]

[mcp_servers.ferroos.env]
FERRO_URL = "http://192.168.10.1"
FERRO_USER = "root"
FERRO_PASS = "YOUR_ROUTER_PASSWORD"
# FERRO_ALLOW_WRITE = "1"
```

### 4. Cursor

编辑项目内 `.cursor/mcp.json` 或全局 `~/.cursor/mcp.json`：

```json
{
  "mcpServers": {
    "ferroos": {
      "command": "node",
      "args": ["/path/to/FerroOS/tools/ferro-mcp/ferro-mcp.mjs"],
      "env": {
        "FERRO_URL": "http://192.168.10.1",
        "FERRO_USER": "root",
        "FERRO_PASS": "YOUR_ROUTER_PASSWORD"
      }
    }
  }
}
```

---

## 对话示例 / Example Prompts

- 「帮我检查一下 FerroOS 路由器的光衰、NPU 硬件卸载率和当前在线设备数。」
- 「看看 IPsec 隧道有没有黑洞或告警，如果异常且已授权写入就帮我重连一下。」
- 「晚上太亮了，把 FerroOS 路由器面板灯关掉。」
- *"Check FerroOS PON optical power, ZX279133 NPU ZCAM offload ratio, and whether a new OTA release is available."*

---

## 本地测试 / Local Test Suite

无需真实路由器，内置本地 Mock `ferro-apid` 服务（完整校验 Cookie/CSRF、只读拦截、受保护写入、全量密钥脱敏与异常处理）：

```bash
cd /path/to/FerroOS/tools/ferro-mcp
node --test test_ferro_mcp.mjs
```

---

## License

`GPL-2.0-only` — Part of [Heroicus/FerroOS](https://github.com/Heroicus/FerroOS).
