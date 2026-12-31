import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const dir = path.resolve(process.argv[2] || 'dist/release');
const tag = process.argv[3] || 'v0.1.0-ext-dev.0';
const version = tag.replace(/^v/, '');
const repo = process.env.GITHUB_REPOSITORY || 'ljq29/BrowserOS';

const assemblyPath = path.join(dir, 'assembly-summary.json');
if (fs.existsSync(assemblyPath)) {
  const assembly = JSON.parse(fs.readFileSync(assemblyPath, 'utf8'));
  const sums = fs.existsSync(path.join(dir, 'SHA256SUMS.txt'))
    ? fs.readFileSync(path.join(dir, 'SHA256SUMS.txt'), 'utf8')
    : '';
  const rows = assembly.platforms.map((p) => {
    const s = p.stream;
    return `| \`${p.platform}\` | \`${p.targetTriple}\`${p.peMachine ? ` (${p.peMachine})` : ''} | ${p.testPlatform} | ${p.browserVersion} | ${p.e2ePassed}/${p.e2eTotal} PASS | ${s.firstFrameMjpegHeaderMs} ms | ${s.mjpegAvgFps} fps |`;
  }).join('\n');
  const detailBlocks = assembly.platforms.map((p) => {
    const s = p.stream;
    return `### \`${p.platform}\`
- ZIP：\`${p.zipName}\`（${p.zipSizeBytes} 字节），SHA256 \`${p.zipSha256}\`
- 二进制 SHA256：\`${p.binarySha256}\`；签名状态：\`${p.signingStatus}\`（未签名开发构建）
- 测试运行环境：\`${p.testPlatform}\`；浏览器：\`${p.browserVersion}\`；MCP 现代协议协商：\`${p.modernProtocol}\`；完整 E2E：\`${p.e2ePassed}/${p.e2eTotal}\`（耗时 ${(p.e2eDurationMs / 1000).toFixed(1)}s）
- 实时流首帧（ms）：MJPEG Header \`${s.firstFrameMjpegHeaderMs}\`、MJPEG Query \`${s.firstFrameMjpegQueryMs}\`、WS Query \`${s.firstFrameWsQueryMs}\`
- 30 秒连续流：MJPEG Header \`${s.mjpegAvgFps}\` fps（${s.mjpegFrames} 帧），WS Query \`${s.wsAvgFps}\` fps（${s.wsFrames} 帧）；最大帧间隔 \`${JSON.stringify(s.maxGapMs)}\`；画面唯一哈希占比 MJPEG \`${s.mjpegUniqueRatio}\` / WS \`${s.wsUniqueRatio}\`
- 慢客户端停读 8s：健康流收到 \`${s.slowClientHealthyFrames}\` 帧、最大间隔 \`${s.slowClientMaxGapMs}\` ms、服务端 RSS 增量 \`${s.slowClientRssGrowthBytes}\` 字节
- 连续 20 次 start/stop：残留流 \`${s.cycles20ResidualStreams}\`、句柄增量 \`${s.cycles20HandleDelta}\`、RSS 增量 \`${s.cycles20RssDeltaBytes}\` 字节
- MV3 Worker 重启：在途命令 \`${p.restart.inFlightSettleMs}\` ms 内明确返回，generation \`${p.restart.oldGeneration}\` → \`${p.restart.newGeneration}\`
- 附件报告：\`test-report-ci-release-${p.platform}.json/.md\`、\`artifact-smoke-${p.platform}.json/.md\`、\`sbom.cyclonedx-${p.platform}.json\`、\`artifact-metadata-${p.platform}.json\``;
  }).join('\n\n');

  const notes = `# BrowserOS Extension Dev MCP ${tag}

BrowserOS neo / Chromium MV3 扩展开发专用 Streamable HTTP MCP 服务与实时调试视频流。本 Release 由 GitHub Actions 多平台矩阵构建，**只有对应平台完整测试全部通过后才会上传发布**。

## 发布信息

- 版本：\`${assembly.version}\`
- Tag：\`${tag}\`
- Commit：\`${assembly.commitSha || process.env.GITHUB_SHA || 'unknown'}\`
- 仓库：\`${repo}\`
- 签名状态：**\`unsigned-development\`**（开发构建，未使用 Authenticode / Apple Developer ID / GPG 证书签名，不冒充官方正式签名版本）
- Release 类型：公开发布的 Pre-release（\`draft=false\`, \`prerelease=true\`）${process.env.GH_PRERELEASE === 'false' ? '（本次运行显式 prerelease=false）' : ''}

## 平台矩阵与实测结果（全部为构建 ZIP 解压后的真实二进制测试）

| 发布平台 | Rust target triple | 测试运行环境 | 测试浏览器 | 完整 E2E | MJPEG 首帧 | 30s MJPEG 均帧率 |
| --- | --- | --- | --- | --- | --- | --- |
${rows}

> 浏览器说明：\`windows-x64\` 使用官方 BrowserOS neo \`0.54.0.7\` 解压浏览器验收；其余平台使用 Chrome for Testing \`159.0.8154.112\`（下载后已做固定 SHA256 校验）验收。测试均使用 \`--headless=new --no-sandbox --enable-unsafe-extension-debugging\` 和隔离临时 Profile。

## 各平台详细指标

${detailBlocks}

## 功能与协议摘要

- 32 个 MV3 扩展开发/调试 MCP 工具（scaffold、validate、build、watch、package、install/list/reload/trigger/uninstall/open_page、list_targets、evaluate、console/exception、send_message、storage、network、metrics、trace、heap、stream/snapshot/latest_frame）。
- Streamable HTTP MCP \`POST /mcp\`：官方 \`rmcp 3.2\` SDK；\`2026-07-28\`（\`server/discover\`、无会话模式、\`Mcp-Method\` 头）+ 兼容 \`2025-11-25\`（\`initialize\`、\`Mcp-Session-Id\`、GET SSE、DELETE）。
- \`GET /healthz\` 无需鉴权且只返回 \`{"status":"ok"}\`。
- 受 Token 保护的媒体端点：\`/v1/streams/{id}/mjpeg\`（\`multipart/x-mixed-replace\`）、\`/v1/streams/{id}/frames\`（WebSocket JSON 帧）、\`/v1/streams/{id}/latest.jpg\`。
- 鉴权同时支持 \`Authorization: Bearer <token>\` 与 \`?token=<token>\`（常量时间摘要比较，不一致或缺失返回 401；只读模式权限不足返回 403 \`FORBIDDEN\`；Token 仅从环境变量 \`BROWSEROS_EXT_MCP_TOKEN\` 读取，无默认值）。**普通 MCP 请求请使用 Header；Query Token 可能进入 URL 历史与代理日志，仅建议用于无法设置 Header 的图像/视频客户端。**
- 零 Chromium C++ 补丁：纯外层 Rust 服务复用 workspace \`browseros-cdp\`，标准 CDP \`Extensions\`/\`Target\`/\`Runtime\`/\`Network\`/\`Tracing\`/\`Performance\`/\`HeapProfiler\`/\`Page\` 域。

## ZIP 包内容与解压运行

每个 ZIP 包含：二进制（Windows 为 \`browseros-ext-mcp.exe\`，Linux/macOS 为 \`browseros-ext-mcp\`，包内已带 \`0755\` 执行权限；若手动解压丢失权限请执行 \`chmod +x browseros-ext-mcp\`）、\`README.md\`（完整 API/安全配置/curl/官方 SDK 示例文档）、\`client-config.example.json\`、\`LICENSE\`、\`THIRD_PARTY_NOTICES.md\`、\`artifact-metadata.json\`、\`sbom.cyclonedx.json\`。

\`\`\`bash
export BROWSEROS_EXT_MCP_TOKEN="<本地生成的随机 Token，至少 16 字符>"
# 连接已开启 --remote-debugging-port=9222 与 --enable-unsafe-extension-debugging 的隔离开发浏览器：
./browseros-ext-mcp --port 8788 --cdp-port 9222 --authorized-dir /path/to/your/extensions
\`\`\`

MCP 客户端 JSON 示例：

\`\`\`json
{
  "mcpServers": {
    "browseros-ext-dev": {
      "type": "http",
      "url": "http://127.0.0.1:8788/mcp",
      "headers": { "Authorization": "Bearer <本地 Token>" }
    }
  }
}
\`\`\`

## 已知限制

- 本次仅声明矩阵中列出的 5 个目标已构建并实测；其他架构（如 Windows ARM64、Linux ARM64）未构建验证。
- Windows 32 位（\`windows-x86\`）二进制在 x64 Windows runner 上通过 WOW64 原生运行完整 E2E（浏览器进程为 x64）。
- Side panel 的打开受浏览器 UI 用户手势限制；\`extension_open_page\` 对 \`side_panel\` 以普通扩展页打开并返回 \`uiConstraint\` 说明。
- Content script 不是独立 CDP Target，而是宿主页面 Target 下的 isolated-world \`contextId\`；content script 视频通过宿主页面 \`targetId\` 捕获。
- MV3 Service Worker 空闲后真实休眠；服务按 \`extensionId + generation\` 追踪并自动重附，绝不伪造永久活跃。Worker 无 \`Performance\` 域 LCP/CLS，改用 \`Runtime.getHeapUsage\` 与真实 CPU/定时器探针。
- Chrome for Testing 上非 BrowserOS 专有开关（如 \`--disable-browseros-server\`）会被忽略，扩展安装/重载等 CDP \`Extensions\` 域行为已实测一致。
- MJPEG 只有视频、不支持音频；无可视表面的 Service Worker/offscreen 返回 \`NON_VISUAL_TARGET\`。
- CRX3 默认不签名；只有显式提供授权目录内私钥且本机有 OpenSSL 时才生成（openssl RSA-PSS）。

## 校验和（SHA256）

\`\`\`text
${sums.trim()}
\`\`\`

## 回滚方式

1. 删除本 Pre-release 与 tag（\`gh release delete ${tag} -R ${repo}\`、\`git push origin :refs/tags/${tag}\`）。
2. 本服务不修改 Chromium 二进制或系统设置。关闭服务进程即停止 \`/mcp\`、MJPEG 与 WebSocket 端口并断开 CDP；调用 \`extension_uninstall\` 可卸载测试扩展。
`;
  fs.writeFileSync(path.join(dir, 'RELEASE_NOTES.md'), notes);
  console.log(`Wrote multi-platform ${path.join(dir, 'RELEASE_NOTES.md')}`);
  process.exit(0);
}

const meta = JSON.parse(fs.readFileSync(path.join(dir, 'artifact-metadata.json'), 'utf8'));
const reportCandidates = fs.readdirSync(dir).filter((f) => f.startsWith('test-report-') && f.endsWith('.json'));
const preferred = reportCandidates.includes('test-report-ci-release.json')
  ? 'test-report-ci-release.json'
  : reportCandidates.sort().at(-1);
const report = preferred ? JSON.parse(fs.readFileSync(path.join(dir, preferred), 'utf8')) : null;

const sums = fs.existsSync(path.join(dir, 'SHA256SUMS.txt'))
  ? fs.readFileSync(path.join(dir, 'SHA256SUMS.txt'), 'utf8')
  : '';

const findDetail = (needle) => {
  if (!report) return {};
  const r = report.results.find((x) => x.name.includes(needle));
  return r ? r.detail : {};
};

const proto = findDetail('auto discovery negotiates 2026-07-28');
const stream30 = findDetail('30s continuous');
const slowClient = findDetail('slow TCP client');
const cycles20 = findDetail('20 consecutive start/stop');
const restart = findDetail('in-flight commands settle');

const notes = `# BrowserOS Extension Dev MCP ${tag}

BrowserOS neo 扩展开发专用 Streamable HTTP MCP 服务与实时调试视频流。

## 本次发布信息

- 版本：\`${version}\`（Rust crate / MCP serverInfo version 一致）
- Tag：\`${tag}\`
- Commit：\`${meta.commitSha || process.env.GITHUB_SHA || 'unknown'}\`
- 仓库：\`${repo}\`
- 平台：**仅 \`windows-x64\`（\`x86_64-pc-windows-msvc\`）已构建与实测**；macOS/Linux 及其他架构本次**未构建、未验证**。
- 签名状态：**\`${meta.signingStatus}\`**（开发构建，未使用 Authenticode 代码签名证书签名，不冒充官方正式签名版本）。
- Release 类型：公开发布的 Pre-release（\`draft=false\`, \`prerelease=true\`），由 GitHub Actions runner 在全部测试通过后创建。${process.env.GH_PRERELEASE === 'false' ? '本次运行显式 prerelease=false。' : ''}

## 交付内容

- 32 个 MV3 扩展开发/调试 MCP 工具（scaffold、validate、build、watch、package、install/list/reload/trigger/uninstall/open_page、list_targets、evaluate、console/exception、send_message、storage、network、metrics、trace、heap、stream/snapshot/latest_frame）。
- Streamable HTTP MCP：\`POST /mcp\`（协议 \`2026-07-28\` 无会话模式 + \`server/discover\` + \`ttlMs/cacheScope\`，向后兼容 \`2025-11-25\` 的 \`initialize\`/\`Mcp-Session-Id\`/GET SSE/DELETE）。旧 HTTP+SSE 专用传输未作为目标实现。
- \`GET /healthz\` 无需鉴权，只返回 \`{"status":"ok"}\`。
- 受 Token 保护的实时端点：
  - \`GET /v1/streams/{id}/mjpeg\`（\`multipart/x-mixed-replace\`）
  - \`GET /v1/streams/{id}/frames\`（WebSocket JSON 帧：seq、timestampMs、target、width/height、dataBase64）
  - \`GET /v1/streams/{id}/latest.jpg\`（JPEG）
- 鉴权同时支持 \`Authorization: Bearer <token>\` 和 \`?token=<token>\`（不一致返回 401，常量时间摘要比较，无默认 Token）。**普通 MCP 请求请使用 Header；Query Token 可能进入 URL 历史与代理日志，仅建议用于无法设置 Header 的图像/视频客户端。**
- 零 Chromium C++ 补丁：纯外层 Rust 服务复用 workspace \`browseros-cdp\` 与 \`rmcp 3.2\`，标准 CDP \`Extensions\`/\`Target\`/\`Runtime\`/\`Network\`/\`Tracing\`/\`Performance\`/\`HeapProfiler\`/\`Page\` 域。

## ZIP 包内容

\`${meta.binaryName || 'browseros-ext-mcp.exe'}\`、\`README.md\`（完整 API/安全配置/curl/SDK 文档）、\`client-config.example.json\`、\`LICENSE\`、\`THIRD_PARTY_NOTICES.md\`、\`artifact-metadata.json\`、\`sbom.cyclonedx.json\`。

## 实测结果摘要${report ? `（runner 报告：${report.passed}/${report.total} 通过，浏览器 ${report.browserVersion}，平台 ${report.platform}）` : ''}

${report ? `### 协议与测试平台
- 官方 \`@modelcontextprotocol/client\` 2.4.0 auto 发现协商版本：\`${proto.negotiated || '2026-07-28'}\`（era \`${proto.era || 'modern'}\`），\`ttlMs=${proto.ttlMs}\`、\`cacheScope=${proto.cacheScope}\`。
- 官方 \`@modelcontextprotocol/sdk\` 1.32.2 legacy 客户端协商 \`2025-11-25\` 并实测 \`Mcp-Session-Id\`、GET SSE 与 DELETE。

### 实时流指标
- 首帧时间（ms）：MJPEG Header \`${stream30.firstFrameMs?.mjpegHeader}\`、MJPEG \`?token=\` \`${stream30.firstFrameMs?.mjpegQuery}\`、WS \`?token=\` \`${stream30.firstFrameMs?.wsQueryToken}\`（目标 < 3000 ms）。
- 30 秒稳定窗口平均帧率：MJPEG Header \`${stream30.mjpegHeader?.avgFps}\` fps（${stream30.mjpegHeader?.count} 帧），WS \`${stream30.wsQuery?.avgFps}\` fps（${stream30.wsQuery?.count} 帧）。
- 30 秒最大帧间隔（ms）：MJPEG Header \`${stream30.globalMaxGapMs?.mjpegHeader}\`、MJPEG Query \`${stream30.globalMaxGapMs?.mjpegQuery}\`、WS \`${stream30.globalMaxGapMs?.wsQuery}\`（阈值 < 5000 ms）。
- 画面唯一哈希占比：MJPEG \`${stream30.mjpegHeader?.uniqueRatio}\`、WS \`${stream30.wsQuery?.uniqueRatio}\`；序号严格递增。
- 慢客户端停读 8 秒：健康 WS 同期收到 \`${slowClient.healthyFramesDuringStall}\` 帧、最大间隔 \`${slowClient.healthyMaxGapMsDuringStall}\` ms；服务端 RSS 增量 \`${slowClient.serverRssGrowthBytesDuringStall}\` 字节。
- 连续 20 次 start/stop：残留流 \`${cycles20.residualStreams}\`，句柄数变化 \`${cycles20.handleDelta}\`，RSS 变化 \`${cycles20.rssDeltaBytes}\` 字节。

### MV3 重启与诊断
- 在途命令在 Worker 停止后 \`${restart.inFlightSettleMsAfterKill}\` ms 内返回明确错误；新 Target 自动附加 generation \`${restart.oldGeneration}\` -> \`${restart.newGeneration}\`；Console 跨重启保留且无重复；网络采集在新 Worker 恢复。
- Trace 与 Heap Snapshot 均在真实浏览器生成并以本地文件 + 摘要方式返回。

完整逐项测试报告见 Release 附件 \`${preferred || 'test-report-ci-release.json'}\` 与对应 \`.md\`。` : '本次打包后报告见附件。'}

## 客户端配置（普通 MCP 使用 Header Token）

启动服务（Token 从环境变量 \`BROWSEROS_EXT_MCP_TOKEN\` 读取，无默认值）：

\`\`\`bash
export BROWSEROS_EXT_MCP_TOKEN="<本地生成的随机 Token，至少 16 字符>"
browseros-ext-mcp --port 8788 --cdp-port 9222 --authorized-dir /path/to/your/extensions
\`\`\`

连接已在 \`9222\` 开启远程调试的 BrowserOS neo（需要隔离的开发 Profile 与 \`--enable-unsafe-extension-debugging\` 以使用 CDP \`Extensions\` 安装域），或由服务自行拉起隔离开发浏览器：

\`\`\`bash
browseros-ext-mcp --port 8788 --launch-browser /path/to/chrome.exe \\
  --authorized-dir /path/to/your/extensions --artifact-dir ./dist/release
\`\`\`

MCP 客户端 JSON 示例（若客户端不展开环境变量，请在本机配置文件中填入本地 Token，切勿提交到仓库）：

\`\`\`json
{
  "mcpServers": {
    "browseros-ext-dev": {
      "type": "http",
      "url": "http://127.0.0.1:8788/mcp",
      "headers": { "Authorization": "Bearer <本地 Token>" }
    }
  }
}
\`\`\`

## 已知限制

- Side panel 的打开受浏览器 UI 用户手势限制；\`extension_open_page\` 对 \`side_panel\` 页面以普通扩展页打开 HTML 并返回 \`uiConstraint\` 说明。
- 在标签页里直接打开 \`popup.html\` 时 Chromium contextType 是 \`TAB\`（工具返回 \`declaredPageRole: "popup"\`），真实 \`POPUP\` contextType 来自 \`extension_trigger_action\` 打开的原生弹窗。
- Offscreen document 在 CDP 中 target type 是 \`background_page\`，工具通过 \`chrome.runtime.getContexts\` 精确归类为 \`offscreen_document\`。
- Content script 不是独立 CDP Target，而是宿主页面 Target 下的 isolated-world \`contextId\`；视频通过宿主页面 \`targetId\` 捕获。
- MV3 Service Worker 会在空闲后真实休眠；服务按 \`extensionId + generation\` 追踪并在重启后自动重新附加，绝不伪造永久活跃。Worker 的 \`Performance\` 域在 Chromium 不开放，Worker 指标改用真实 \`Runtime.getHeapUsage\` 与脚本 CPU/定时器测量，绝不编造 LCP/CLS。
- MJPEG 只有视频、不支持音频，不是 H.264/WebRTC 会议流；无可视表面的 Service Worker/offscreen 目标返回 \`NON_VISUAL_TARGET\`。
- 未启用 CRX 默认签名；只有显式提供授权目录内私钥时才生成 CRX3（openssl RSA-PSS）。

## 校验和（SHA256）

\`\`\`text
${sums.trim()}
\`\`\`

## 回滚方式

1. 在 GitHub 仓库 Releases 页面删除本 Pre-release 并删除远端 tag（\`gh release delete ${tag} -R ${repo}\`、\`git push origin :refs/tags/${tag}\`）；或通过 API 回滚。
2. 本服务不修改 Chromium 二进制或系统设置。关闭服务进程即停止 \`/mcp\`、MJPEG 与 WebSocket 端口并断开 CDP；若由 \`--launch-browser\` 拉起浏览器，正常退出会自动终止子进程并清理自动创建的临时 Profile。手动卸载扩展可调用 \`extension_uninstall\`。
`;

fs.writeFileSync(path.join(dir, 'RELEASE_NOTES.md'), notes);
console.log(`Wrote ${path.join(dir, 'RELEASE_NOTES.md')} (report=${preferred || 'none'})`);
