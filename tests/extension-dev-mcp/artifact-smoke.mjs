import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { execFileSync } from 'node:child_process';
import {
  connectModernV2,
  connectLegacyV1,
  callTool,
  assertToolOk,
  assert,
  launchBrowser,
  startMcpServer,
  freePort,
  sleep,
  copyDir,
  repoRoot,
} from './helpers.mjs';
import { startLocalServer } from './local-server.mjs';
import { startMjpegClient, startWsFrameClient } from './stream-utils.mjs';

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  return (c ^ 0xffffffff) >>> 0;
}

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

/** Minimal ZIP reader that verifies local headers and CRC32 of every entry. */
function extractZip(zipPath, destDir) {
  const buf = fs.readFileSync(zipPath);
  // Find EOCD signature from tail.
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65557); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) throw new Error('ZIP EOCD not found');
  const count = buf.readUInt16LE(eocd + 10);
  let pos = buf.readUInt32LE(eocd + 16);
  const files = [];
  for (let n = 0; n < count; n++) {
    if (buf.readUInt32LE(pos) !== 0x02014b50) throw new Error('bad central directory signature');
    const method = buf.readUInt16LE(pos + 10);
    const crc = buf.readUInt32LE(pos + 16);
    const compSize = buf.readUInt32LE(pos + 20);
    const nameLen = buf.readUInt16LE(pos + 28);
    const extraLen = buf.readUInt16LE(pos + 30);
    const commentLen = buf.readUInt16LE(pos + 32);
    const localOff = buf.readUInt32LE(pos + 42);
    const name = buf.toString('utf8', pos + 46, pos + 46 + nameLen);
    pos += 46 + nameLen + extraLen + commentLen;

    if (buf.readUInt32LE(localOff) !== 0x04034b50) throw new Error(`bad local header for ${name}`);
    const lNameLen = buf.readUInt16LE(localOff + 26);
    const lExtraLen = buf.readUInt16LE(localOff + 28);
    const dataStart = localOff + 30 + lNameLen + lExtraLen;
    const comp = buf.subarray(dataStart, dataStart + compSize);
    const data = method === 0 ? Buffer.from(comp) : method === 8 ? zlib.inflateRawSync(comp) : (() => { throw new Error(`unsupported zip method ${method}`); })();
    if (crc32(data) !== crc) throw new Error(`ZIP CRC mismatch for ${name}`);
    const outPath = path.join(destDir, name);
    if (!outPath.startsWith(destDir + path.sep)) throw new Error('ZIP entry path traversal');
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, data);
    files.push(name);
  }
  return files;
}

function parseOpt(argv) {
  const o = {};
  for (let i = 0; i < argv.length; i += 2) o[argv[i].replace(/^--/, '')] = argv[i + 1];
  return o;
}

async function main() {
  const opts = parseOpt(process.argv.slice(2));
  const zipPath = path.resolve(opts.zip);
  const browserExe = path.resolve(opts.browser);
  const outDir = path.resolve(opts['out-dir'] || path.join(repoRoot, 'dist/release'));
  fs.mkdirSync(outDir, { recursive: true });

  const sumsPath = path.join(outDir, 'SHA256SUMS.txt');
  if (fs.existsSync(sumsPath)) {
    const lines = fs.readFileSync(sumsPath, 'utf8').split('\n').filter(Boolean);
    const entry = lines.find((l) => l.endsWith(`  ${path.basename(zipPath)}`));
    if (entry) {
      const expected = entry.split(/\s+/)[0];
      assert(sha256Hex(fs.readFileSync(zipPath)) === expected, 'release zip sha256 does not match SHA256SUMS.txt');
    }
  }

  const extractDir = path.join(os.tmpdir(), `browseros-ext-mcp-pkg-smoke-${crypto.randomBytes(4).toString('hex')}`);
  fs.rmSync(extractDir, { recursive: true, force: true });
  fs.mkdirSync(extractDir, { recursive: true });
  const files = extractZip(zipPath, extractDir);
  const binaryName = files.includes('browseros-ext-mcp.exe') ? 'browseros-ext-mcp.exe' : 'browseros-ext-mcp';
  for (const required of [
    binaryName,
    'README.md',
    'client-config.example.json',
    'LICENSE',
    'THIRD_PARTY_NOTICES.md',
    'artifact-metadata.json',
    'sbom.cyclonedx.json',
  ]) {
    assert(files.includes(required), `ZIP missing required file ${required}`);
  }

  const extractedBinaryPath = path.join(extractDir, binaryName);
  if (process.platform !== 'win32') fs.chmodSync(extractedBinaryPath, 0o755);
  const meta = JSON.parse(fs.readFileSync(path.join(extractDir, 'artifact-metadata.json'), 'utf8'));
  const verOutput = execVersion(extractedBinaryPath);
  assert(verOutput.includes(meta.version), `binary --version (${verOutput}) != metadata version (${meta.version})`);
  const actualBinSha = sha256Hex(fs.readFileSync(extractedBinaryPath));
  assert(actualBinSha === meta.binarySha256, 'extracted binary sha256 differs from artifact-metadata.json');
  assert(meta.signingStatus === 'unsigned-development', `unexpected signingStatus ${meta.signingStatus}`);

  const token = 'tok_' + crypto.randomBytes(24).toString('hex');
  const workDir = path.join(extractDir, 'smoke-work');
  fs.mkdirSync(workDir, { recursive: true });
  copyDir(path.join(repoRoot, 'tests/fixtures/mv3-extension'), path.join(workDir, 'fixture'));
  fs.rmSync(path.join(workDir, 'fixture', 'dist'), { recursive: true, force: true });

  let local = null;
  let browser = null;
  let server = null;
  let clientV2 = null;
  const startedMs = Date.now();
  const smokeChecks = {};

  try {
    local = await startLocalServer();
    browser = await launchBrowser({
      browserExe,
      profileDir: path.join(extractDir, 'browser-profile'),
      port: 0,
    });
    server = await startMcpServer({
      binary: extractedBinaryPath,
      workDir: path.join(extractDir, 'server'),
      port: await freePort(),
      token,
      cdpPort: browser.port,
      authorizedDirs: [workDir],
      artifactDir: path.join(extractDir, 'artifacts'),
    });

    const h = await (await fetch(`${server.baseUrl}/healthz`)).json();
    assert(h.status === 'ok' && Object.keys(h).length === 1, 'healthz invalid');

    const modern = await connectModernV2(server.mcpUrl, token, 'auto');
    clientV2 = modern.client;
    smokeChecks.modernNegotiated = modern.client.getNegotiatedProtocolVersion?.();
    assert(smokeChecks.modernNegotiated === '2026-07-28', `modern negotiated ${smokeChecks.modernNegotiated}`);
    const listed = await modern.client.listTools();
    smokeChecks.toolCount = listed.tools.length;
    assert(listed.tools.length >= 30, 'tool count below expected');

    const legacy = await connectLegacyV1(server.mcpUrl, token);
    try {
      const lt = await legacy.client.listTools();
      assert(lt.tools.length === listed.tools.length, 'legacy tool count differs');
      smokeChecks.legacyProtocol = legacy.transport.protocolVersion;
      assert(smokeChecks.legacyProtocol === '2025-11-25', `legacy protocol ${smokeChecks.legacyProtocol}`);
    } finally {
      await legacy.transport.close();
    }

    const okTool = async (name, args) => assertToolOk(await callTool(modern.client, name, args), name);
    await okTool('extension_build', { directory: path.join(workDir, 'fixture') });
    const inst = await okTool('extension_install_unpacked', { path: path.join(workDir, 'fixture/dist') });
    const extId = inst.extensionId;
    smokeChecks.extensionIdInstalled = true;
    const ltTargets = await okTool('extension_list_targets', { extensionId: extId });
    const sw = ltTargets.targets.find((t) => t.kind === 'service_worker');
    assert(sw, 'SW target not found after packaged install');
    const ev = await okTool('extension_evaluate', { targetId: sw.targetId, expression: 'chrome.runtime.getManifest().version' });
    assert(ev.value === '1.0.0', 'SW evaluate failed in packaged smoke');
    const trig = await okTool('extension_trigger_action', { extensionId: extId });
    assert(trig.triggered === true, 'trigger action failed in packaged smoke');
    const rel = await okTool('extension_reload', { extensionId: extId });
    assert(rel.ok === true, 'reload failed in packaged smoke');
    for (const pt of trig.extensionPageTargetsAfterTrigger || []) {
      await browser.cdp.send('Target.closeTarget', { targetId: pt.targetId }).catch(() => {});
    }

    // Network capture on SW before action.
    const lt2 = await okTool('extension_list_targets', { extensionId: extId });
    const sw2 = lt2.targets.find((t) => t.kind === 'service_worker') || sw;
    const net = await okTool('extension_network_start', { targetId: sw2.targetId });
    const f = await okTool('extension_send_message', {
      extensionId: extId, message: { type: 'background-fetch', url: `${local.origin}/api/pkg-smoke` }, confirm: true,
    });
    assert(f.response?.status === 200, 'packaged smoke SW fetch failed');
    const netRead = await okTool('extension_network_read', { captureId: net.captureId, urlContains: '/api/pkg-smoke' });
    await okTool('extension_network_stop', { captureId: net.captureId });
    assert(netRead.requests.length >= 1, 'packaged smoke network capture missed fetch');
    assert(!JSON.stringify(netRead.requests).includes('fixture-sw-secret-token'), 'packaged smoke leaked auth header');

    // Live MJPEG + WS + latest.jpg smoke on animated page.
    const pageCreated = await browser.cdp.send('Target.createTarget', { url: `${local.origin}/anim` });
    await sleep(800);
    await browser.cdp.send('Target.activateTarget', { targetId: pageCreated.targetId });
    const st = await okTool('extension_stream_start', { targetId: pageCreated.targetId, fps: 12, quality: 75 });
    const mjpeg = startMjpegClient(st.urls.mjpegUrl, { Authorization: `Bearer ${token}` });
    const ws = startWsFrameClient(`${st.urls.framesWsUrl}?token=${encodeURIComponent(token)}`);
    const deadline = Date.now() + 4000;
    while ((mjpeg.frames.length < 2 || ws.frames.length < 2) && Date.now() < deadline) await sleep(50);
    const lj = await fetch(st.urls.latestJpgUrl, { headers: { Authorization: `Bearer ${token}` } });
    const ljBuf = Buffer.from(await lj.arrayBuffer());
    assert(mjpeg.frames.length >= 2 && ws.frames.length >= 2 && mjpeg.firstFrameMs < 3000, 'packaged stream frames missing or first frame slow');
    assert(lj.status === 200 && ljBuf[0] === 0xff, 'packaged latest.jpg failed');
    await okTool('extension_stream_stop', { streamId: st.streamId });
    await mjpeg.close();
    await ws.close();

    const con = await okTool('extension_console_read', { extensionId: extId, limit: 50 });
    assert(con.entries.length >= 1, 'packaged console read empty');
    const un = await okTool('extension_uninstall', { extensionId: extId });
    assert(un.uninstalled === true, 'packaged uninstall failed');
    await browser.cdp.send('Target.closeTarget', { targetId: pageCreated.targetId }).catch(() => {});

    smokeChecks.streamFirstFrameMs = mjpeg.firstFrameMs;
    smokeChecks.mjpegFramesReceived = mjpeg.frames.length;
    smokeChecks.wsFramesReceived = ws.frames.length;
    smokeChecks.networkRequestsCaptured = netRead.requests.length;
    smokeChecks.allCoreSmokePassed = true;

    const stderrText = server.readStderr();
    assert(!stderrText.includes(token), 'packaged server stderr leaked token');
  } finally {
    try {
      if (clientV2) await clientV2.transport.close();
    } catch {
      // ignore
    }
    if (server) await server.stop().catch(() => {});
    if (browser) {
      try {
        await Promise.race([browser.cdp.send('Browser.close'), new Promise((r) => setTimeout(r, 3000))]);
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
  }

  const report = {
    version: meta.version,
    zipPath,
    zipName: path.basename(zipPath),
    zipSha256: sha256Hex(fs.readFileSync(zipPath)),
    extractedBinaryPath,
    extractedExeVersionOutput: verOutput,
    binarySha256Verified: actualBinSha,
    signingStatus: meta.signingStatus,
    platform: `${process.platform}-${process.arch}`,
    browserVersion: browser?.versionInfo?.Browser || null,
    durationMs: Date.now() - startedMs,
    passed: true,
    checks: smokeChecks,
  };
  fs.writeFileSync(path.join(outDir, 'artifact-smoke.json'), JSON.stringify(report, null, 2) + '\n');
  fs.writeFileSync(
    path.join(outDir, 'artifact-smoke.md'),
    `# 发布包产物冒烟测试报告\n\n- 结果：**PASS**\n- ZIP：\`${path.basename(zipPath)}\`\n- ZIP SHA256：\`${report.zipSha256}\`\n- 二进制 --version：\`${verOutput}\`\n- 平台：\`${report.platform}\`\n- 签名状态：\`${report.signingStatus}\`（未签名开发构建，如实标注）\n- 现代协议协商：\`${smokeChecks.modernNegotiated}\`；旧版协议协商：\`${smokeChecks.legacyProtocol}\`\n- MJPEG 首帧：\`${smokeChecks.streamFirstFrameMs} ms\`；MJPEG 帧数 ${smokeChecks.mjpegFramesReceived}，WS 帧数 ${smokeChecks.wsFramesReceived}\n- 核心链路（ZIP 校验 → 解包二进制启动 → MCP v2/v1 → build/install/list/trigger/reload → SW evaluate/console → 网络采集与脱敏 → MJPEG/WS/latest.jpg → uninstall）：全部实测通过。\n`,
  );
  console.log(JSON.stringify({ passed: true, ...smokeChecks, extractedBinaryPath }, null, 2));
}

function execVersion(exe) {
  return execFileSync(exe, ['--version'], { encoding: 'utf8' }).trim();
}

main().catch((e) => {
  console.error('ARTIFACT SMOKE FAILED:', e);
  process.exit(1);
});
