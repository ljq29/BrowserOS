# browseros-ext-mcp

BrowserOS neo 扩展开发专用 **Streamable HTTP MCP** 服务与实时调试视频流。

- 版本：`0.1.0-ext-dev.0`
- Crate 位置：`agent/crates/browseros-ext-mcp`
- 测试 fixture：`tests/fixtures/mv3-extension`
- 自动化测试与打包脚本：`tests/extension-dev-mcp/`
- 许可证：`AGPL-3.0-or-later`

## 1. 架构概览

本实现**不修改 Chromium C++ 源码、不需要 Chromium 私有补丁仓库**。它是纯外层 Rust 服务，复用仓库现有：

- `rmcp 3.2`：官方维护的 Rust MCP SDK，原生实现 Streamable HTTP、`server/discover` 协议发现、`2026-07-28` 无会话状态模型与 `2025-11-25`（及更早）会话生命周期。
- `browseros-cdp`：仓库现有 CDP 客户端，支持 flat session、epoch 断线恢复、`Target` 生命周期、定向事件订阅与断连时拒绝在途请求。
- Chromium 标准 CDP 域：
  - `Extensions`：`loadUnpacked`、`getExtensions`、`uninstall`、`triggerAction`、`get/set/remove/clearStorageItems`。
  - `Target` / `Runtime` / `Debugger`：Target 发现与附加、执行上下文（含 isolated world）、异步脚本执行、Console、异常与 sourceMap 链接。
  - `Network`：按 Target session 开启的网络采集、请求/响应/完成/失败事件、`Network.getResponseBody` 落盘。
  - `Performance` / `HeapProfiler` / `Tracing`：页面指标、V8 Heap Snapshot、`Tracing` ReportEvents 真实 Trace。
  - `Page`：`Page.startScreencast` / `Page.screencastFrameAck` / `Page.stopScreencast` 与 `Page.captureScreenshot`。

数据流：

```
MCP Client ── Streamable HTTP (/mcp, Bearer 或 ?token=) ──> rmcp ServerHandler ──> AppContext 各服务
                                                                │
浏览器扩展 Target ◄── browseros-cdp (flat sessions) ◄─────────────┘
      │ Page.screencastFrame (每帧立即 ACK) ──> StreamHandle (fps 限速 + broadcast 有界环形)
      │                                                     ├─ HTTP MJPEG (/v1/streams/{id}/mjpeg)
      │                                                     ├─ WS frames (/v1/streams/{id}/frames)
      │                                                     └─ HTTP JPEG (/v1/streams/{id}/latest.jpg)
```

所有非 `/healthz` 路由都在同一个 axum 路由上经过统一 `security_guard` 中间件：Host 校验 → Origin/CORS 白名单 → OPTIONS 预检 → IP 令牌桶限流 → Token 鉴权 → 请求完成日志（只记 method、path、status、latency，**不记录 query 或 Authorization**）。

## 2. HTTP 端点

| 方法 | 路径 | 鉴权 | 说明 |
| --- | --- | --- | --- |
| GET | `/healthz` | 无需鉴权 | 仅返回 `{"status":"ok"}`（`Cache-Control: no-store`），不泄露配置、Token、Profile 或扩展数据 |
| POST | `/mcp` | Bearer 或 `?token=` | Streamable HTTP MCP；2026-07-28 走无会话请求，2025-11-25 等旧版本走会话模式 |
| GET | `/mcp` | Bearer 或 `?token=` | 旧会话（2025-11-25 等）的 SSE 通知流（由 rmcp 处理） |
| DELETE | `/mcp` | Bearer 或 `?token=` | 旧会话（2025-11-25 等）会话销毁（由 rmcp 处理） |
| GET | `/v1/streams/{streamId}/mjpeg` | Bearer 或 `?token=` | `multipart/x-mixed-replace; boundary=frame` 实时 JPEG 帧流 |
| GET | `/v1/streams/{streamId}/frames` | Bearer 或 `?token=`（WebSocket 升级） | WebSocket 帧流，每条消息为 JSON：`{"type":"frame","streamId","seq","timestampMs","target":{...},"width","height","mimeType":"image/jpeg","format":"jpeg","dataBase64":"..."}` |
| GET | `/v1/streams/{streamId}/latest.jpg` | Bearer 或 `?token=` | 当前最新一帧 JPEG |

**不支持旧版专用 HTTP+SSE 传输（`SSEClientTransport` 端点）**：旧客户端应使用 `@modelcontextprotocol/sdk` 的 `StreamableHTTPClientTransport`（已实测）。MJPEG 仅含视频，**不含音频**，也不是 H.264/WebRTC 会议流。

## 3. 协议版本与兼容

`ServerHandler::supported_protocol_versions` 声明：

- `2026-07-28`（首选）：无握手/无 `Mcp-Session-Id` 生命周期；支持 `server/discover` 发现、`MCP-Protocol-Version` 版本头、`ttlMs`/`cacheScope` 列表缓存字段、`subscriptions/listen`。
- `2025-11-25`、`2025-06-18`、`2025-03-26`、`2024-11-05`：由 rmcp 使用 `LocalSessionManager` 维持 `initialize` 握手、`Mcp-Session-Id`、GET SSE 与 DELETE 会话语义，与 2026-07-28 无会话模式按请求协议版本隔离，不混用。

实测客户端矩阵（`tests/extension-dev-mcp/` 自动化断言）：

- 官方 `@modelcontextprotocol/client@2.4.0`：
  - `versionNegotiation: { mode: 'auto' }`：`server/discover` 探测并协商为 `2026-07-28`（`getNegotiatedProtocolVersion()` 返回 `2026-07-28`、`getProtocolEra()` 返回 `modern`）。
  - `versionNegotiation: { mode: { pin: '2026-07-28' } }`：固定 `2026-07-28` 现代模式。
  - 默认/`legacy` 模式与 `@modelcontextprotocol/sdk@1.32.2`：协商 `2025-11-25`，携带 `Mcp-Session-Id`，开启 GET SSE，`terminateSession()` 发送 DELETE。

## 4. Token 与安全边界

### Token 来源与校验

- 服务从环境变量 **`BROWSEROS_EXT_MCP_TOKEN`** 读取 Token（可用 `--token-env` 指定变量名）。**没有任何默认 Token**。
- 未设置、为空或长度少于 8 字符时服务拒绝启动。
- 方式 A：`Authorization: Bearer <token>`；方式 B：`?token=<token>`。
- 两种方式同时出现但值不一致、多个不同的 `token` query 参数、`Basic` 等非 Bearer 头、缺失或错误 Token 均返回 **401**（带 `WWW-Authenticate: Bearer`）。
- 比较使用 SHA-256 固定 32 字节摘要的常量时间异或累积，避免内容长度/前缀时序侧信道。

### Query Token 风险说明

`?token=xxx` 主要用于 `<img>` 标签、部分视频播放器或无法设置自定义 Header 的 WebSocket/MJPEG 客户端。**Query Token 可能进入浏览器历史记录、URL 复制、反向代理访问日志和 Referer 头**。普通 MCP 客户端调用请一律使用 `Authorization: Bearer` Header。服务端返回的所有流 URL **绝不附带 Token**，需由客户端使用 Header 或自行追加受保护的 query 参数。

### HTTP 与网络安全

- 默认监听 `127.0.0.1:8788`，MCP 路径 `/mcp`（可通过 `MCP_BIND`、`MCP_PORT`、`MCP_PATH` 或同名 CLI 参数调整）。
- 绑定非回环地址必须显式传入 `--allow-non-loopback`（或 `BROWSEROS_EXT_MCP_ALLOW_NON_LOOPBACK=true`）。**非回环监听必须在可信反向代理后终止 TLS（HTTPS），不得裸暴露 Token 与脚本执行能力。**
- Host 校验：仅允许 `127.0.0.1`、`localhost`、`[::1]` 或配置的监听 IP，其余 Host 返回 `403`（防 DNS rebinding）。
- Origin/CORS 白名单：`--allowed-origin`（可重复，或 `BROWSEROS_EXT_MCP_ALLOWED_ORIGINS` 逗号分隔）。默认白名单为空，携带未授权 `Origin` 的请求（含 `null` 或 `*`）返回 `403`。允许的 Origin 精确回显 `Access-Control-Allow-Origin` 并带 `Vary: Origin`，**从不使用 `*`**，也不开放凭据通配。
- 请求体上限：默认 2 MiB（`--max-body-bytes` 或 `BROWSEROS_EXT_MCP_MAX_BODY_BYTES`），由 rmcp 流式读取强制执行，超限返回 `413`。
- 基本限流：按来源 IP 令牌桶（默认 60 req/s、burst 120；`--rate-limit-per-sec`、`--rate-limit-burst`），超限返回 `429`。
- 权限不足返回 `403` 语义：Host/Origin 拒绝直接返回 HTTP `403`；服务以 `--read-only` 启动时变更类工具与脚本执行被禁用，MCP 返回 `isError: true` 且 `structuredContent` 为 `{ "code": "FORBIDDEN", "httpStatus": 403, ... }`。
- 路径白名单：`--authorized-dir`（可重复，或 `BROWSEROS_EXT_MCP_ALLOWED_DIRS`，平台路径分隔符分隔）指定允许读写的项目/扩展根目录，启动时 canonicalize；所有 scaffold/build/watch/package/install 路径都必须位于其中，符号链接与 `..` 越界被拒绝。`--artifact-dir`（或 `ARTIFACT_DIR`，默认 `dist/release`）单独授权用于 Trace、Heap、响应体与包产物输出。CRX 私钥必须位于已授权的项目根目录内。
- Token 脱敏：日志只输出 method/path/status；所有错误消息与工具结构化输出递归清除真实 Token 及 `token=`/Bearer 模式；网络采集在写入内存前即脱敏 `Authorization`、`Proxy-Authorization`、`Cookie`、`Set-Cookie`、`X-Api-Key` 等敏感头与含 `token`/`secret`/`api_key` 的 URL 参数。
- 浏览器 Profile 与沙箱：工具**不会**连接或读取日常浏览器 Profile。`--launch-browser` 使用全新临时目录（或带 `.ext-dev-mcp-profile` 标记的空/受管目录），拒绝非空的日常 `User Data` 目录，并附带 `--disable-browseros-server` 避免拉起浏览器内置 sidecar。测试环境在隔离临时 Profile 上显式使用了 `--no-sandbox`；生产本机开发默认可不传 `--no-sandbox`（Chrome 原生沙箱开启）。默认给开发浏览器传入 `--disable-background-timer-throttling`、`--disable-backgrounding-occluded-windows`、`--disable-renderer-backgrounding` 以减少后台节流对帧流的影响。

### 工具级授权约束

- `extension_build`：只读取项目内 `extension.dev.json` 的 `build` 配置；可执行程序只允许 `node`/`bun`（拒绝 `cmd`、`.cmd`、`.bat` 等 shell 包装），参数必须包含项目内的脚本文件（`.js/.mjs/.cjs/.ts`），禁止 `-e`/`--eval`/`-p`/`--print` 内联代码和 shell 运算符。子进程 `Command` 直接 spawn、不经过 shell。
- `extension_send_message` 必须 `confirm: true`。
- `extension_storage_write` 必须 `confirm: true`，且扩展必须是本服务安装的或由 `--authorized-dir` 内路径加载的；`remove` 需要非空 `keys`，`clear`/`remove`/`set` 全部要求显式 `confirm`。非授权扩展返回 `FORBIDDEN`。
- 所有工具具有 JSON Schema、描述、注解和超时；错误以 MCP 工具级失败返回（`isError: true`），`structuredContent` 包含 `code`、脱敏 `message`、`httpStatus` 与可选 `details`。常见 `code`：`INVALID_ARGUMENT`、`FORBIDDEN`（403）、`NOT_FOUND`（404）、`NON_VISUAL_TARGET`（422）、`BUILD_FAILED`（422，含 exitCode/stderr）、`TARGET_OR_WORKER_GONE`（409）、`TIMEOUT`（504）、`STREAM_LIMIT_GLOBAL`/`STREAM_LIMIT_TARGET`（429）。

## 5. 快速开始

### 方式一：服务拉起隔离的开发浏览器（推荐）

Windows PowerShell：

```powershell
$env:BROWSEROS_EXT_MCP_TOKEN = "<用密码学随机数生成的本地 Token，至少 16 字符>"
browseros-ext-mcp.exe `
  --port 8788 `
  --launch-browser "C:\path\to\BrowserOS-neo\chrome.exe" `
  --authorized-dir "C:\path\to\ext-projects" `
  --artifact-dir "C:\path\to\ext-projects\artifacts"
```

Bash：

```bash
export BROWSEROS_EXT_MCP_TOKEN="<cryptographically-random-local-token>"
browseros-ext-mcp \
  --port 8788 \
  --launch-browser /path/to/chrome \
  --authorized-dir /path/to/ext-projects \
  --artifact-dir /path/to/ext-projects/artifacts
```

`--launch-browser` 会自动添加 `--remote-debugging-port=0`、隔离 `--user-data-dir`、`--enable-unsafe-extension-debugging`（CDP `Extensions` 域需要）与 `--disable-browseros-server`，并在正常退出时终止浏览器子进程和清理自建临时 Profile（`--keep-profile` 可保留）。若 Chromium 沙箱在解压目录受限环境中报沙箱权限错误，可在隔离测试环境显式加 `--no-sandbox`。

### 方式二：连接已启动的 BrowserOS neo / Chromium

浏览器需用隔离的 `--user-data-dir` 启动并开启调试端口（CDP `Extensions` 域需要开发者/安全调试标志）：

```bash
chrome.exe --user-data-dir=/tmp/ext-dev-profile --remote-debugging-port=9222 --enable-unsafe-extension-debugging --disable-browseros-server about:blank

export BROWSEROS_EXT_MCP_TOKEN="<token>"
browseros-ext-mcp --port 8788 --cdp-port 9222 --authorized-dir /path/to/ext-projects
```

`browseros-ext-mcp --help` 可查看全部参数；`browseros-ext-mcp --version` 输出 `browseros-ext-mcp 0.1.0-ext-dev.0`。

## 6. 客户端配置示例

### MCP 客户端 JSON（Streamable HTTP + Header Token）

```json
{
  "mcpServers": {
    "browseros-ext-dev": {
      "type": "http",
      "url": "http://127.0.0.1:8788/mcp",
      "headers": {
        "Authorization": "Bearer ${BROWSEROS_EXT_MCP_TOKEN}"
      }
    }
  }
}
```

注意：部分客户端不会展开 `${...}` 环境变量占位符；若客户端不支持展开，请在本机私有配置中直接填入本地 Token（不要将真实 Token 提交到仓库或放入 Release Notes）。

### 官方 TypeScript SDK — 2026-07-28 现代模式（已实测）

```ts
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';

const transport = new StreamableHTTPClientTransport(new URL('http://127.0.0.1:8788/mcp'), {
  requestInit: { headers: { Authorization: `Bearer ${process.env.BROWSEROS_EXT_MCP_TOKEN}` } },
});
const client = new Client(
  { name: 'ext-dev-agent', version: '1.0.0' },
  { versionNegotiation: { mode: 'auto' } }, // 或 { mode: { pin: '2026-07-28' } }
);
await client.connect(transport);
console.log(client.getNegotiatedProtocolVersion(), client.getProtocolEra()); // 2026-07-28 modern
const tools = await client.listTools();
const res = await client.callTool({ name: 'extension_list', arguments: {} });
```

### 官方 TypeScript SDK — 2025-11-25 会话模式（已实测）

```ts
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';

const transport = new StreamableHTTPClientTransport(new URL('http://127.0.0.1:8788/mcp'), {
  requestInit: { headers: { Authorization: `Bearer ${process.env.BROWSEROS_EXT_MCP_TOKEN}` } },
});
const client = new Client({ name: 'legacy-agent', version: '1.0.0' });
await client.connect(transport); // 协商 2025-11-25，维护 Mcp-Session-Id
const tools = await client.listTools();
await transport.terminateSession(); // 发送 DELETE /mcp
await transport.close();
```

### curl 调用示例（Streamable HTTP）

请求 `/mcp` 必须带 `Content-Type: application/json` 和 `Accept: application/json, text/event-stream`（Streamable HTTP 规范要求）。

2026-07-28 现代无会话模式（必须带 `MCP-Protocol-Version` 和 `Mcp-Method` 路由头，参数带 `_meta`；已用 curl 实测 HTTP 200、无 `Mcp-Session-Id` 且返回 `text/event-stream` `data:` 帧）：

```bash
TOKEN="$BROWSEROS_EXT_MCP_TOKEN"
META='{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"curl-modern","version":"1.0.0"},"io.modelcontextprotocol/clientCapabilities":{}}'

# 协议发现 server/discover
curl -sS -X POST http://127.0.0.1:8788/mcp   -H "Authorization: Bearer $TOKEN"   -H 'Content-Type: application/json'   -H 'Accept: application/json, text/event-stream'   -H 'MCP-Protocol-Version: 2026-07-28'   -H 'Mcp-Method: server/discover'   -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server/discover\",\"params\":{\"_meta\":$META}}"

# 无会话 tools/list（同样无需 initialize 和 Mcp-Session-Id）
curl -sS -X POST http://127.0.0.1:8788/mcp   -H "Authorization: Bearer $TOKEN"   -H 'Content-Type: application/json'   -H 'Accept: application/json, text/event-stream'   -H 'MCP-Protocol-Version: 2026-07-28'   -H 'Mcp-Method: tools/list'   -d "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{\"_meta\":$META}}"
```

2025-11-25 会话模式：

```bash
TOKEN="$BROWSEROS_EXT_MCP_TOKEN"

# 1. initialize 并提取 Mcp-Session-Id 响应头（jq 解析 JSON 部分）
INIT_RESP=$(curl -sS -D headers.txt -X POST http://127.0.0.1:8788/mcp \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -H 'MCP-Protocol-Version: 2025-11-25' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"curl-client","version":"1.0.0"}}}')
SESSION_ID=$(grep -i '^mcp-session-id:' headers.txt | tr -d '\r' | awk '{print $2}')

# 2. initialized 通知
curl -sS -X POST http://127.0.0.1:8788/mcp \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -H 'MCP-Protocol-Version: 2025-11-25' \
  -H "Mcp-Session-Id: $SESSION_ID" \
  -d '{"jsonrpc":"2.0","method":"notifications/initialized"}'

# 3. tools/list 与 tools/call（响应为 SSE data: 行或 JSON）
curl -sS -X POST http://127.0.0.1:8788/mcp \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -H 'MCP-Protocol-Version: 2025-11-25' \
  -H "Mcp-Session-Id: $SESSION_ID" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'

curl -sS -X POST http://127.0.0.1:8788/mcp \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -H 'MCP-Protocol-Version: 2025-11-25' \
  -H "Mcp-Session-Id: $SESSION_ID" \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"extension_list","arguments":{}}}'

# 4. DELETE 关闭会话
curl -sS -X DELETE http://127.0.0.1:8788/mcp \
  -H "Authorization: Bearer $TOKEN" \
  -H "Mcp-Session-Id: $SESSION_ID" \
  -H 'MCP-Protocol-Version: 2025-11-25'
```

`?token=` 方式调用（例如媒体端点）：

```bash
curl -sS http://127.0.0.1:8788/healthz
curl -N "http://127.0.0.1:8788/v1/streams/<streamId>/mjpeg?token=$BROWSEROS_EXT_MCP_TOKEN"
# 或使用 Header（推荐）：
curl -N -H "Authorization: Bearer $BROWSEROS_EXT_MCP_TOKEN" \
  http://127.0.0.1:8788/v1/streams/<streamId>/mjpeg
curl -H "Authorization: Bearer $BROWSEROS_EXT_MCP_TOKEN" \
  -o frame.jpg http://127.0.0.1:8788/v1/streams/<streamId>/latest.jpg
```

## 7. 工具参考（32 个）

### A. 项目、构建与生命周期

| 工具 | 关键参数 | 说明 |
| --- | --- | --- |
| `extension_scaffold` | `directory`, `name?` | 生成最小 MV3（manifest、SW、popup、3 种尺寸 PNG 图标、`extension.dev.json` 与构建脚本），预检所有文件后 `create_new` 写入，绝不覆盖已有文件 |
| `extension_validate` | `directory`, `compareDirectory?` | 检查 MV3 manifest、SW、资源引用、权限/host_permissions、CSP（拒绝 unsafe-eval 与远程脚本）、PNG 图标；权限 diff（`compareDirectory` 为基准，added 为 `directory` 多出项） |
| `extension_build` | `directory`, `timeoutMs?` | 执行 `extension.dev.json` 受限构建（无配置则按源目录直装模式返回文件清单），返回 `exitCode`/`timedOut`/`stdout`/`stderr`（64 KiB 尾部）/产物列表（大小与 SHA256）及构建前后与源-产物权限对比 |
| `extension_watch_start` | `directory`, `debounceMs?`, `autoReload?`, `extensionId?` | 轮询快照 + 去抖构建；**只有构建成功才 reload**，失败记录真实 stderr 且不触碰最后可用 `dist`、不 reload |
| `extension_watch_stop` / `extension_watch_list` | `watchId` / — | 停止并清理 watch 任务 / 查询去抖构建与 reload 历史统计 |
| `extension_package` | `directory`, `outputPath?`, `signing?` | 生成 ZIP（CRC32/DEFLATE）；默认不签名。仅当显式给出 `signing.privateKeyPath`（必须在授权目录内）时通过 openssl RSA-PSS 生成 CRX3，私钥绝不硬编码 |
| `extension_install_unpacked` | `path`（授权目录内绝对路径）, `enableInIncognito?` | CDP `Extensions.loadUnpacked`，返回真实 32 字符 `extensionId` 与校验结果 |
| `extension_list` | — | ID、名称、版本、`enabled`、manifest 校验错误、可识别 Target 与 SW generation/restart 状态 |
| `extension_reload` | `extensionId` | 有磁盘路径时用 `Extensions.loadUnpacked(path)` 完整重读 manifest 与代码（保持 ID），否则 `chrome.runtime.reload()`；尽力唤醒 SW 并返回新旧 Target 与 generation |
| `extension_trigger_action` | `extensionId`, `targetId?`（tab target） | 使用 `Target.getTargets` 的 `type:"tab"` 过滤解析真实 tab target，调用 `Extensions.triggerAction`；有 `default_popup` 时打开真实 popup |
| `extension_uninstall` | `extensionId` | `Extensions.uninstall` 并通过 `Extensions.getExtensions` 二次确认卸载完成 |
| `extension_open_page` | `extensionId`, `page?`（`popup`/`options`/`side_panel`/`offscreen`/相对文件路径）, `mode?`（`tab`/`window`） | `Target.createTarget` 打开扩展页面并返回 `logicalKind`/`actualCdpTargetType`；`side_panel` 额外返回浏览器用户手势限制的 `uiConstraint` |

### B. Target、上下文与 MV3 生命周期

- **Target 类型分类**（`extension_list_targets`）：返回 `kind`（`service_worker`、`popup`、`options`、`side_panel`、`offscreen_document`、`extension_page`、`tab`、`page` 等）、`cdpTargetType`（原生 CDP type，offscreen 常为 `background_page`）、`declaredPageRole`（manifest 声明角色）与 `classificationSource`。优先用 `chrome.runtime.getContexts({})` 的 `contextType` 精确识别真实上下文，不可用时按 manifest 路径回退并如实标注来源。
- **Content script 建模**：不是独立 CDP Target。每个 `contexts[]` 条目给出数字 `contextId`（传给 `extension_evaluate.contextId`）、`isIsolatedWorld`、`extensionId`（优先 origin，必要时在 context 内求值 `chrome.runtime.id`）、`isContentScriptContext: true`、`separateCdpTarget: false`。测试实测同一页面主世界读不到 isolated world 的 `window` 变量，但可见 content script 修改的 DOM。

| 工具 | 说明 |
| --- | --- |
| `extension_evaluate` | 在 `targetId`（或 `extensionId` 对应 SW）及可选数字 `contextId` 中执行同步/异步脚本（`awaitPromise`/`returnByValue`/`userGesture` 可调，默认 15s 超时），返回 JSON 值与 `sessionId`；异常返回 `EVALUATE_EXCEPTION` 详情。Worker 停止时在途请求被会话存活 token 快速取消，返回明确错误而不静默挂起 |
| `extension_console_read` | 有界 2000 条缓冲，支持 `level`（`warning` 归一为 `warn`）、`targetId`、`extensionId`、`includeServiceWorker`/`serviceWorkerOnly`、`sinceSeq`/`cursor` 游标或 `page`/`pageSize`、`textContains`；跨 Worker 重启保留且按原始时间戳/上下文/文本去重，返回 `nextCursor` |
| `extension_exception_read` | 未捕获异常与 unhandled rejection（`Runtime.exceptionThrown`），含栈帧及 `Debugger.scriptParsed` 收集的 `sourceMapUrl`；支持过滤和分页 |
| `extension_send_message` | `confirm: true` 授权后测试 `runtime` 或 `tab` 消息通道；默认优先使用已有扩展页面 sender 让 SW 收到消息（必要时打开临时 helper 页并在结束后关闭）；支持 `tabId` 或 `urlPattern` 定位 Chrome tab |
| `extension_storage_read` / `extension_storage_write` | 通过扩展会话上的 CDP `Extensions.*StorageItems` 读写 local/session/sync/managed；支持 `keys` 过滤；写入/删除/清空需 `confirm: true` 与目录授权 |

**MV3 Worker 逻辑会话模型**：服务端维护 `extensionId -> { lastTargetId, currentSessionId, generation, restartCount, running, history }`。监听 `Target.targetCreated`/`targetDestroyed`/`detachedFromTarget` 并每 1 秒对账；Worker 重启（**Chromium 可能复用同一个 `targetId`，但会分配新 `sessionId`、新进程与新 `bootId`**）后自动重新附加并启用 `Runtime`/`Debugger` 域，`generation` 递增。网络采集在 `followWorker: true`（默认）时自动在新 SW session 上重新 `Network.enable`。

### D. 网络调试

- `extension_network_start`：参数 `targetId`/`targetIds`/`extensionId`（三选一），`followWorker`（默认 true）、`includeBodies`（默认 false）、`maxBodyBytes`（默认 64 KiB，最大 256 KiB）。**在返回 `captureId` 之前已对所有相关 session 完成 `Network.enable`**，保证动作之前开启。
- `extension_network_stop`：停止采集并释放无其他采集使用的 session 的 `Network` 域；已采记录保留可读。
- `extension_network_read`：过滤 `urlContains`、`method`、`targetId`、`failedOnly`、`afterOrder`/`cursor`、`limit`；记录含 URL（已脱敏）、method、resourceType、initiator、status、耗时、完成/失败状态与脱敏头；同时返回 `activeCaptureTargets`（当前已启用 Network 的 session/target 列表，便于在动作前确认采集覆盖）。
- 默认不抓响应体。`includeBodies: true` 时通过 `Network.getResponseBody` 拉取（最多 4 并发），截断到 `maxBodyBytes` 后写入 `artifact_dir/network/<captureId>/`，工具只返回 `bodyPath`、`bodyBytes`、`bodySha256`、`bodyTruncated`，绝不把响应体塞进 MCP 上下文。

### E. 性能与诊断

- `extension_metrics_read`：页面 Target 使用 `Performance.enable`/`getMetrics` 并采集 `PerformanceObserver` longtask；Service Worker 的 Chromium CDP 会话不支持 `Performance` 域，返回真实 `Runtime.getHeapUsage`（`JSHeapUsedSize`/`JSHeapTotalSize` 等）与脚本 CPU/定时器周转测量及 Worker generation/restart/异常计数，**不虚构 LCP/CLS**。
- `extension_trace_start` / `extension_trace_stop`：真实 `Tracing.start`（`ReportEvents`）采集，`trace_stop` 等待 `Tracing.tracingComplete`（15s 上限，超时如实标记 `timedOutWaitingTracingComplete`），写入 `trace.json.gz`（并在 ≤100 MiB 时附带 `trace.json`）到 `artifact_dir/traces/<id>/`，返回大小、SHA-256、事件总数、时长、长任务计数与高频事件/类别摘要。
- `extension_heap_snapshot`：`HeapProfiler.takeHeapSnapshot` 写入 `artifact_dir/heap/*.heapsnapshot`，只返回路径、大小、SHA-256。

### F. 实时视频流与图像

- `extension_stream_start`：`targetId`（仅视觉 `page` target；SW/offscreen `background_page` 返回 `NON_VISUAL_TARGET`，content script 视频用宿主页面 `targetId`），`fps`（默认 10，受服务端 `max_stream_fps` 上限约束）、`maxWidth`/`maxHeight`、`quality`、`format: "jpeg"`。每个流使用独立 attach 的 flat session 开启 `Page.startScreencast`，避免单 session 冲突。
- **ACK 与背压**：捕获循环每收到一帧（包括被 fps 限速丢弃的帧）都立即发送 `Page.screencastFrameAck`。投递通过容量 16 的 `broadcast` 环形通道，慢客户端收到 `Lagged` 直接跳到新帧，绝不无限积压或阻塞 CDP 主循环。MJPEG 用 `unfold` 流式产出 `multipart` 分块并附带 `Content-Length`、`X-Frame-Seq`、`X-Frame-Timestamp-Ms`；WebSocket 单帧写入超时 10s 自动断开慢连接。
- **上限与清理**：全局流上限（默认 16）、单 Target 流上限（默认 4）与 fps 上限（默认 30）可通过 CLI 配置。最后连接的客户端断开、显式 `extension_stream_stop`、Target 关闭/消失或服务停止时，都会取消流任务、调用 `Page.stopScreencast`、`Target.detachFromTarget` 并移除流记录。启动后长时间无客户端连接的流也会在 `unconsumedTimeoutSec`（默认 300s）后自动回收。
- `extension_stream_list`：返回流 ID、Target 元数据、状态、目标/实测 fps、最新帧宽高、客户端数、帧/丢帧计数、配置上限和不含 Token 的端点 URL。
- `extension_snapshot`：`Page.captureScreenshot` 返回 MCP `image` content（`image/jpeg`）与摘要，也可 `savePath` 写入授权目录（写文件路径时默认不内嵌图片，可 `returnImage: true` 同时返回）。
- `extension_stream_latest_frame`：从活跃流读取最新帧，返回符合 MCP 规范的 `image` content block（base64 JPEG）与 `sha256`/`seq` 元数据。供 Agent 看图，不替代连续流。

## 8. 自动化测试

本 crate 测试命令：

```bash
cd agent
cargo fmt -p browseros-ext-mcp -- --check
cargo clippy -p browseros-ext-mcp --all-targets -- -D warnings
cargo test -p browseros-ext-mcp --locked
```

Rust 测试覆盖：常量时间比较与 Header/query/冲突/畸形鉴权、Host 规则、Origin/CORS 与预检（非 `*`）、限流 429、启动拒绝（缺 Token/非回环未授权/通配 Origin）、路径与穿越边界、脱敏、ZIP CRC32/DEFLATE 逐条解压校验、CRX3 openssl RSA-PSS 签名及密码学 `verify` 和越权 key 拒绝。

浏览器 E2E 使用官方 MCP 客户端与真实 BrowserOS neo Chromium（公网仅用于预先下载测试浏览器二进制，测试运行本身只访问本地 `127.0.0.1` 测试 HTTP 服务与本地扩展）：

```bash
# 构建 server（debug 或 release），并准备 BrowserOS neo chrome.exe
node tests/extension-dev-mcp/run-all.mjs \
  --binary agent/target/debug/browseros-ext-mcp.exe \
  --browser /path/to/Chrome-bin/chrome.exe \
  --label local --out-dir dist/release
```

E2E 覆盖 A 协议、B 鉴权/安全、C 全生命周期与 watch、D MV3 Worker 停止/重启、E 网络/性能/Trace/Heap、F 实时流（30 秒连续动画流、慢客户端停读、最后客户端断开清理、连续 20 次启停与句柄/RSS 检查）以及全量 Token 泄露审计。报告输出到 `dist/release/test-report-<label>.json` 与 `.md`。

## 9. 已知限制

1. **Side panel UI**：`chrome.sidePanel.open()` 受浏览器用户手势约束；`extension_open_page` 打开其 HTML 时是普通扩展页（contextType 通常为 `TAB`），工具会返回明确的 `uiConstraint` 字段。若运行环境允许用户手势打开真实侧边栏，服务端会通过 `getContexts` 将真实 `SIDE_PANEL` 标为 `side_panel`。
2. **Popup 上下文**：通过 `extension_open_page` 在标签页打开 `popup.html` 时 contextType 为 `TAB`（`declaredPageRole` 为 `popup`）；通过 `extension_trigger_action` 触发的原生弹窗才有真实 popup 窗口。
3. **Content script**：必须依附宿主页面 Target 和 `contextId` 调试，不能单独作为 Target 附加；其网络请求包含在宿主页面 Target 的 `Network` 域事件中（与页面主世界请求共享 session，可按 URL/目标区分）。
4. **Worker 重启与在途命令**：Chromium 重启 SW 时可能复用 `targetId`；逻辑 Worker 以 `extensionId + generation + sessionId` 追踪。Worker 停止时在途脚本返回明确错误（不自动重放非幂等脚本以免副作用重复），调用方可用幂等读取自行重试。服务端不阻止 MV3 空闲休眠。
5. **Worker Performance 指标**：Chromium 不向 MV3 Worker session 暴露 `Performance` 域，因此 Worker 指标来自 `Runtime.getHeapUsage` 与实测 CPU/定时器探针，无页面 LCP/CLS。
6. **音频与非可视 Target**：MJPEG/帧流不含音频；Service Worker、Worker 与 offscreen `background_page` 不支持视频流。
7. **平台验证范围**：GitHub Actions 矩阵构建并实测 5 个平台包：`windows-x64`（`x86_64-pc-windows-msvc`）、`windows-x86`（`i686-pc-windows-msvc` 32 位 x86，在 x64 runner 上以 WOW64 原生运行完整 E2E，PE machine 强制校验 `0x014c`）、`linux-x64`（`x86_64-unknown-linux-gnu`）、`macos-arm64`（`aarch64-apple-darwin`）与 `macos-x64`（`x86_64-apple-darwin`）。Windows 包用 BrowserOS neo `0.54.0.7` 验收，Linux/macOS 包用 Chrome for Testing `159.0.8154.112`（固定 SHA256 校验）验收。所有平台签名状态均为 `unsigned-development`；其他未列出架构未构建验证。Linux/macOS 解压包内二进制已带 `0755` 权限，若手动解压丢失权限请执行 `chmod +x browseros-ext-mcp`。
8. **CRX 安装限制**：Chrome/BrowserOS 对商店外 CRX 安装有策略限制；扩展安装调试用 `extension_install_unpacked`，`extension_package` 生成的 CRX 用于签名与分发打包验证。

## 10. 回滚与服务关闭

- 关闭服务：正常终止进程会触发 `AppContext::shutdown()`，依次取消 Token/流/网络/Trace/Worker token、关闭 `Page.startScreencast`、终止 `--launch-browser` 拉起的浏览器子进程并断开 CDP。所有外部 MJPEG/WS 连接随进程退出关闭。
- 卸载测试扩展：调用 `extension_uninstall`（返回前验证 `Extensions.getExtensions` 已不含该 ID）。
- 回滚代码与发布：在 fork 仓库撤销 merge 或 `git revert` 对应提交；如需撤回 GitHub Release，删除对应 Release 与 Tag 或回退指向，无需修改 Chromium 源码或补丁仓库。
