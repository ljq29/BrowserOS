import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import {
  repoRoot,
  connectModernV2,
  assertToolOk,
  assert,
  callTool,
  launchBrowser,
  startMcpServer,
  freePort,
  sleep,
} from './helpers.mjs';
import { startLocalServer } from './local-server.mjs';
import { runProtocolAuthSuite } from './suite-protocol-auth.mjs';
import { runLifecycleSuite } from './suite-lifecycle.mjs';
import { runWorkerDiagSuite } from './suite-worker-diag.mjs';
import { runStreamSuite } from './suite-stream.mjs';

function parseArgs(argv) {
  const out = {};
  for (let i = 2; i < argv.length; i++) {
    if (argv[i].startsWith('--')) {
      const key = argv[i].slice(2);
      const next = argv[i + 1];
      if (next && !next.startsWith('--')) {
        out[key] = next;
        i++;
      } else {
        out[key] = true;
      }
    }
  }
  return out;
}

const args = parseArgs(process.argv);
const label = args.label || 'dev';
const binary = path.resolve(args.binary || path.join(repoRoot, 'agent/target/debug', process.platform === 'win32' ? 'browseros-ext-mcp.exe' : 'browseros-ext-mcp'));
const browserExe = path.resolve(args.browser || process.env.BROWSEROS_TEST_BINARY || path.join(repoRoot, '.tmp-dev/Chrome-bin/chrome.exe'));
const outDir = path.resolve(args['out-dir'] || path.join(repoRoot, 'dist/release'));
const suitesFilter = args.suites ? new Set(String(args.suites).split(',')) : null;

if (!fs.existsSync(binary)) throw new Error(`Server binary not found: ${binary}`);
if (!fs.existsSync(browserExe)) throw new Error(`Browser executable not found: ${browserExe}`);
fs.mkdirSync(outDir, { recursive: true });

const runRoot = path.join(outDir, 'test-artifacts', label);
fs.rmSync(runRoot, { recursive: true, force: true });
fs.mkdirSync(runRoot, { recursive: true });
const authorizedRoot = path.join(runRoot, 'work');
fs.mkdirSync(authorizedRoot, { recursive: true });

const token = 'tok_' + crypto.randomBytes(24).toString('hex');
const startedAtIso = new Date().toISOString();
const suiteStartMs = Date.now();

const results = [];
const redact = (v) => {
  if (typeof v === 'string') return v.split(token).join('[REDACTED]');
  if (Array.isArray(v)) return v.map(redact);
  if (v && typeof v === 'object') {
    const o = {};
    for (const [k, val] of Object.entries(v)) o[k] = redact(val);
    return o;
  }
  return v;
};

let local = null;
let browser = null;
let server = null;
let mainClient = null;

async function runTest(group, name, fn) {
  const t0 = Date.now();
  const entry = { group, name, status: 'failed', durationMs: 0 };
  try {
    const detail = await fn();
    entry.status = 'passed';
    entry.durationMs = Date.now() - t0;
    entry.detail = redact(detail === undefined ? {} : detail);
    results.push(entry);
    console.log(`PASS [${group}] ${name} (${entry.durationMs}ms)`);
  } catch (e) {
    entry.durationMs = Date.now() - t0;
    entry.error = redact(e && e.stack ? e.stack.split('\n').slice(0, 5).join(' | ') : String(e));
    results.push(entry);
    console.error(`FAIL [${group}] ${name} (${entry.durationMs}ms): ${entry.error}`);
  }
}

function writeReports(summary) {
  const jsonPath = path.join(outDir, `test-report-${label}.json`);
  const mdPath = path.join(outDir, `test-report-${label}.md`);
  fs.writeFileSync(jsonPath, JSON.stringify(summary, null, 2));

  const lines = [
    `# Extension Dev MCP 测试报告 (${label})`,
    '',
    `- 生成时间: ${new Date().toISOString()}`,
    `- 测试二进制: \`${binary}\``,
    `- 二进制 SHA256: \`${summary.binarySha256}\``,
    `- 平台: ${summary.platform} (Node ${summary.nodeVersion})`,
    `- 浏览器: ${summary.browserVersion} (\`${browserExe}\`)`,
    `- 启动参数: \`${summary.browserFlags.join(' ')}\`（显式测试环境参数如实记录）`,
    `- 测试范围过滤: ${summary.suitesFilter ? summary.suitesFilter.join(',') : '无（完整运行全部必需套件）'}`,
    `- 总耗时: ${(summary.durationMs / 1000).toFixed(1)}s`,
    `- 结果: **${summary.passed} 通过 / ${summary.failed} 失败 / 共 ${summary.total} 项**`,
    '',
    '## 逐项结果',
    '',
    '| 分组 | 测试项 | 状态 | 耗时 (ms) |',
    '| --- | --- | --- | --- |',
    ...results.map((r) => `| ${r.group} | ${r.name} | ${r.status === 'passed' ? 'PASS' : 'FAIL'} | ${r.durationMs} |`),
  ];

  if (results.some((r) => r.status === 'failed')) {
    lines.push('', '## 失败详情', '');
    for (const r of results.filter((r) => r.status === 'failed')) {
      lines.push(`- **${r.group} / ${r.name}**: ${r.error}`);
    }
  }

  for (const r of results) {
    if (r.detail && Object.keys(r.detail).length) {
      lines.push('', `### ${r.group} — ${r.name}`, '', '```json', JSON.stringify(r.detail, null, 2), '```');
    }
  }
  fs.writeFileSync(mdPath, lines.join('\n') + '\n');
  return { jsonPath, mdPath };
}

try {
  local = await startLocalServer();
  const browserPortRequested = await freePort();
  browser = await launchBrowser({ browserExe, profileDir: path.join(runRoot, 'browser-profile'), port: browserPortRequested });
  const serverPort = await freePort();
  server = await startMcpServer({
    binary,
    workDir: path.join(runRoot, 'server'),
    port: serverPort,
    token,
    cdpPort: browser.port,
    authorizedDirs: [authorizedRoot],
    artifactDir: path.join(runRoot, 'artifacts'),
    extraArgs: ['--allowed-origin', 'http://localhost:7777', '--rate-limit-per-sec', '500', '--rate-limit-burst', '1000'],
  });
  const modern = await connectModernV2(server.mcpUrl, token, 'auto');
  mainClient = modern.client;

  const ctx = {
    binary,
    browserExe,
    browser,
    server,
    token,
    local,
    workDir: authorizedRoot,
    client: mainClient,
  };

  if (!suitesFilter || suitesFilter.has('protocol-auth')) {
    await runProtocolAuthSuite(ctx, runTest);
  }
  if (!suitesFilter || suitesFilter.has('lifecycle')) {
    await runLifecycleSuite(ctx, runTest);
  }
  if (!suitesFilter || suitesFilter.has('worker-diag')) {
    await runWorkerDiagSuite(ctx, runTest);
  }
  if (!suitesFilter || suitesFilter.has('stream')) {
    await runStreamSuite(ctx, runTest);
  }

  // Token leak check on all logs & entire report.
  const stderrAll = server.readStderr();
  await runTest('B-auth', 'final audit: real token absent from full server stderr and full structured test report', async () => {
    assert(!stderrAll.includes(token), 'real token found in accumulated server stderr');
    const serialized = JSON.stringify(results);
    assert(!serialized.includes(token), 'real token found in structured results');
    return { stderrLength: stderrAll.length, reportLeaks: 0 };
  });

  const passed = results.filter((r) => r.status === 'passed').length;
  const failed = results.filter((r) => r.status === 'failed').length;
  const summary = {
    label,
    version: mainClient.getServerVersion?.()?.version || '0.1.0-ext-dev.0',
    platform: `${process.platform}-${process.arch}`,
    osRelease: os.release(),
    nodeVersion: process.version,
    browserVersion: browser.versionInfo.Browser,
    browserFlags: [
      '--headless=new',
      '--no-sandbox',
      '--disable-background-timer-throttling',
      '--disable-backgrounding-occluded-windows',
      '--disable-renderer-backgrounding',
      '--enable-unsafe-extension-debugging',
    ],
    binaryPath: binary,
    binaryTargetTriple: args['target-triple'] || null,
    binarySha256: crypto.createHash('sha256').update(fs.readFileSync(binary)).digest('hex'),
    startedAt: startedAtIso,
    durationMs: Date.now() - suiteStartMs,
    suitesFilter: suitesFilter ? [...suitesFilter] : null,
    passed,
    failed,
    total: results.length,
    results,
  };
  // Audit token before writing summary object itself.
  const summaryStr = JSON.stringify(summary);
  summary.reportTokenAudit = !summaryStr.includes(token) && !stderrAll.includes(token) ? 'clean' : 'LEAK_FOUND';
  const paths = writeReports(summary);
  console.log(`\nSummary (${label}): ${passed} passed, ${failed} failed -> ${paths.jsonPath}`);
  process.exitCode = failed === 0 ? 0 : 1;
} catch (e) {
  console.error('FATAL SUITE ERROR', e);
  process.exitCode = 2;
} finally {
  try {
    if (mainClient) await mainClient.transport.close();
  } catch {
    // ignore
  }
  if (server) await server.stop().catch(() => {});
  if (browser) {
    try {
      await Promise.race([
        browser.cdp.send('Browser.close'),
        new Promise((r) => setTimeout(r, 3000)),
      ]);
    } catch {
      // ignore
    }
    browser.cdp.close();
    try {
      browser.proc.kill('SIGKILL');
    } catch {
      // ignore
    }
  }
  if (local) await local.close().catch(() => {});
  // Remove large transient browser profile after browser exit, preserving logs and trace artifacts.
  if (browser) {
    await sleep(500);
    try {
      fs.rmSync(browser.profileDir, { recursive: true, force: true });
    } catch {
      // Keep profile dir if OS file locks linger; path is reported under runRoot.
    }
  }
}
