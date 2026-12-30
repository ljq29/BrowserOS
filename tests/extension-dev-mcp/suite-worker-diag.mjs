import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import {
  callTool,
  assertToolOk,
  assert,
  sleep,
  waitFor,
  copyDir,
  repoRoot,
} from './helpers.mjs';

async function ok(client, name, args, timeoutMs) {
  return assertToolOk(await callTool(client, name, args, timeoutMs), name);
}

function headerValCaseInsensitive(obj, name) {
  if (!obj || typeof obj !== 'object') return undefined;
  const k = Object.keys(obj).find((key) => key.toLowerCase() === name.toLowerCase());
  return k ? obj[k] : undefined;
}

export async function runWorkerDiagSuite(ctx, test) {
  const { client, workDir, browser, local } = ctx;
  const fixtureSrc = path.join(repoRoot, 'tests/fixtures/mv3-extension');
  const proj = path.join(workDir, 'diag-project');
  copyDir(fixtureSrc, proj);
  fs.rmSync(path.join(proj, 'dist'), { recursive: true, force: true });

  let extId = null;
  const openedTids = [];
  let workerCaptureId = null;
  let bodyCaptureId = null;
  let beforeFirstSessionId = null;

  try {
    await test('D-MV3-restart', 'setup fresh built fixture and verify SW auto-attach + console boot capture', async () => {
      await ok(client, 'extension_build', { directory: proj }, 120000);
      const inst = await ok(client, 'extension_install_unpacked', { path: path.join(proj, 'dist') });
      extId = inst.extensionId;
      const lt = await waitFor(async () => {
        const r = await callTool(client, 'extension_list_targets', { extensionId: extId });
        const sw = r.sc?.targets?.find((t) => t.kind === 'service_worker' && t.attached);
        return sw ? r.sc : false;
      }, { timeoutMs: 15000, label: 'attached service worker in list_targets' });
      ctx.diagSwTargetId = lt.targets.find((t) => t.kind === 'service_worker').targetId;
      const host = await browser.cdp.send('Target.createTarget', { url: `${local.origin}/page` });
      openedTids.push(host.targetId);
      await sleep(1000);
      return { extensionId: extId, swTargetId: ctx.diagSwTargetId, hostTargetId: host.targetId };
    });

    if (!extId) return;

    let oldSw = null;
    let captureBeforeCount = 0;

    await test('D-MV3-restart', 'network capture started before action catches real SW fetch and redacts secrets, excludes page requests', async () => {
      const lt = await ok(client, 'extension_list_targets', { extensionId: extId });
      oldSw = lt.targets.find((t) => t.kind === 'service_worker');
      assert(oldSw, 'initial SW target not found');
      const net = await ok(client, 'extension_network_start', { targetId: oldSw.targetId, includeBodies: false });
      workerCaptureId = net.captureId;

      const fetchRes = await ok(client, 'extension_send_message', {
        extensionId: extId, message: { type: 'background-fetch', url: `${local.origin}/api/background-data-before` }, confirm: true,
      });
      assert(fetchRes.response?.status === 200, `SW fetch status ${JSON.stringify(fetchRes.response)}`);

      // Unrelated page request must not appear in SW-target capture.
      const pageTargetInfos = await browser.cdp.send('Target.getTargets');
      const ordinaryPage = pageTargetInfos.targetInfos.find((t) => t.type === 'page' && !t.url.startsWith('chrome-extension://'));
      if (ordinaryPage) {
        const { sessionId } = await browser.cdp.send('Target.attachToTarget', { targetId: ordinaryPage.targetId, flatten: true });
        await browser.cdp.send('Runtime.evaluate', {
          expression: `fetch('${local.origin}/api/page-unrelated-not-sw').then(r=>r.text())`,
          awaitPromise: true,
        }, sessionId).catch(() => {});
      }
      await sleep(800);

      const read = await ok(client, 'extension_network_read', { captureId: workerCaptureId, urlContains: '/api/background-data-before' });
      assert(read.requests.length >= 1, 'SW background fetch not in capture');
      const rec = read.requests[0];
      captureBeforeCount = read.requests.length;
      beforeFirstSessionId = rec.sessionId;

      // Prove server also saw the real fetch (ground-truth local HTTP server log).
      assert(local.requests.some((r) => r.url.includes('/api/background-data-before')), 'local HTTP server never received background fetch');

      const serialized = JSON.stringify(read.requests);
      for (const secret of [
        'fixture-sw-secret-token',
        'fixture-api-key-secret',
        'query-secret-in-url-12345',
        'server-set-cookie-secret',
      ]) {
        assert(!serialized.includes(secret), `network capture leaked secret: ${secret}`);
      }
      assert(headerValCaseInsensitive(rec.requestHeaders, 'Authorization') === '[REDACTED]', `Authorization not redacted: ${JSON.stringify(rec.requestHeaders)}`);
      assert(headerValCaseInsensitive(rec.requestHeaders, 'X-Api-Key') === '[REDACTED]', `X-Api-Key not redacted`);
      const setCookieHdr = headerValCaseInsensitive(rec.responseHeaders, 'Set-Cookie');
      if (setCookieHdr !== undefined) assert(setCookieHdr === '[REDACTED]', `Set-Cookie header value not redacted: ${JSON.stringify(rec.responseHeaders)}`);
      assert(rec.url.includes('REDACTED') && rec.method === 'GET' && rec.status === 200, `url/method/status ${rec.url} ${rec.method} ${rec.status}`);
      assert(rec.extensionId === extId, `record extensionId ${rec.extensionId} != ${extId}`);

      const unrelated = await ok(client, 'extension_network_read', { captureId: workerCaptureId, urlContains: 'page-unrelated-not-sw' });
      assert(unrelated.requests.length === 0, 'SW capture included unrelated page request');
      return { capturedBefore: captureBeforeCount, redactedHeaders: true, queryTokenRedacted: true, pageUnrelatedExcluded: true };
    });

    await test('E-network-perf', 'response bodies disabled by default and stored to disk with bounded size when enabled', async () => {
      // Default capture did not store body files.
      const defaultRead = await ok(client, 'extension_network_read', { captureId: workerCaptureId, urlContains: '/api/background-data-before' });
      assert(defaultRead.requests.every((r) => !r.bodyPath), 'default capture stored response body file unexpectedly');

      const bnet = await ok(client, 'extension_network_start', { targetId: oldSw.targetId, includeBodies: true, maxBodyBytes: 4096 });
      bodyCaptureId = bnet.captureId;
      await ok(client, 'extension_send_message', {
        extensionId: extId, message: { type: 'background-fetch', url: `${local.origin}/api/background-with-body` }, confirm: true,
      });
      const rec = await waitFor(async () => {
        const r = await callTool(client, 'extension_network_read', { captureId: bodyCaptureId, urlContains: '/api/background-with-body' });
        const found = r.sc?.requests?.find((x) => x.bodyPath);
        return found || false;
      }, { timeoutMs: 10000, label: 'response body written to local artifact file' });
      const fileBytes = fs.readFileSync(rec.bodyPath);
      assert(fileBytes.length > 10 && fileBytes.toString('utf8').includes('local-api'), 'body file content not real response');
      assert(rec.bodySha256 && rec.bodyBytes === fileBytes.length, 'body sha256/bytes metadata wrong');
      assert(!JSON.stringify(rec).includes('local-api'), 'body content inlined into MCP context despite disk storage policy');
      await ok(client, 'extension_network_stop', { captureId: bodyCaptureId });
      return { bodyPath: rec.bodyPath, bodyBytes: rec.bodyBytes, bodyTotalDecodedBytes: rec.bodyTotalDecodedBytes, truncated: rec.bodyTruncated };
    });

    await test('D-MV3-restart', 'in-flight commands settle with explicit error when worker is stopped and restarted, console retained, network resumed', async () => {
      const ltBefore = await ok(client, 'extension_list_targets', { extensionId: extId });
      const swBefore = ltBefore.targets.find((t) => t.kind === 'service_worker');
      const oldTargetId = swBefore.targetId;
      const oldGeneration = swBefore.serviceWorker?.generation || 1;
      const oldEval = await ok(client, 'extension_evaluate', { targetId: oldTargetId, expression: 'performance.now()', timeoutMs: 10000 });
      const oldSessionId = oldEval.sessionId;

      // Open a real popup page as a stable message sender context.
      const pop = await ok(client, 'extension_open_page', { extensionId: extId, page: 'popup' });
      openedTids.push(pop.targetId);
      await sleep(500);
      const oldPing = await ok(client, 'extension_send_message', {
        extensionId: extId, targetId: pop.targetId, message: { type: 'ping' }, confirm: true,
      });
      const oldBootId = oldPing.response.bootId;

      const preMarker = `pre-restart-keep-${crypto.randomBytes(5).toString('hex')}`;
      await ok(client, 'extension_evaluate', { targetId: oldTargetId, expression: `console.log('${preMarker}'); 'ok'` });
      await sleep(300);
      const preBootLogs = await ok(client, 'extension_console_read', { extensionId: extId, serviceWorkerOnly: true, textContains: 'fixture-sw-boot', limit: 100 });
      const boot1Text = preBootLogs.entries.length ? preBootLogs.entries[preBootLogs.entries.length - 1].text : null;

      const inflightEvalP = callTool(client, 'extension_evaluate', {
        targetId: oldTargetId,
        expression: "new Promise(r => setTimeout(() => r('LATE_TIMER_FIRED'), 12000))",
        timeoutMs: 20000,
      }, 25000).then((v) => ({ kind: 'result', v }), (e) => ({ kind: 'thrown', message: e.message }));
      const inflightMsgP = callTool(client, 'extension_send_message', {
        extensionId: extId, targetId: pop.targetId, message: { type: 'slow-async', delayMs: 11000 }, confirm: true,
      }, 25000).then((v) => ({ kind: 'result', v }), (e) => ({ kind: 'thrown', message: e.message }));

      await sleep(500);
      const pageInfo = (await browser.cdp.send('Target.getTargets')).targetInfos.find((t) => t.type === 'page' && t.targetId !== pop.targetId)
        || (await browser.cdp.send('Target.getTargets')).targetInfos.find((t) => t.type === 'page');
      const { sessionId: swMgmtSession } = await browser.cdp.send('Target.attachToTarget', { targetId: pageInfo.targetId, flatten: true });
      const versions = [];
      const verListener = (e) => {
        const m = JSON.parse(e.data);
        if (m.method === 'ServiceWorker.workerVersionUpdated' && m.sessionId === swMgmtSession) {
          versions.push(...(m.params.versions || []));
        }
      };
      browser.cdp.ws.addEventListener('message', verListener);
      await browser.cdp.send('ServiceWorker.enable', {}, swMgmtSession);
      await sleep(400);
      const extVersions = versions.filter((v) => v.scriptURL?.includes(extId));
      const exactVer = extVersions.find((v) => v.targetId === oldTargetId) || extVersions[extVersions.length - 1];
      assert(exactVer, `no ServiceWorkerVersion found for ${extId}`);

      const killStart = Date.now();
      await browser.cdp.send('ServiceWorker.stopWorker', { versionId: exactVer.versionId }, swMgmtSession);
      browser.cdp.ws.removeEventListener('message', verListener);
      await browser.cdp.send('ServiceWorker.disable', {}, swMgmtSession).catch(() => {});
      await browser.cdp.send('Target.detachFromTarget', { sessionId: swMgmtSession }).catch(() => {});

      const goneConfirmed = await waitFor(async () => {
        const list = (await browser.cdp.send('Target.getTargets')).targetInfos;
        return !list.some((t) => t.targetId === oldTargetId);
      }, { timeoutMs: 4000, intervalMs: 50, label: 'old SW target gone after stopWorker' }).then(() => true).catch(() => false);

      const [evalOutcome, msgOutcome] = await Promise.all([inflightEvalP, inflightMsgP]);
      const settleMs = Date.now() - killStart;
      assert(settleMs < 8000, `in-flight commands took ${settleMs}ms to settle after worker stop (expected prompt error)`);
      const fakeEvalSuccess = evalOutcome.kind === 'result' && (evalOutcome.v.value === 'LATE_TIMER_FIRED' || evalOutcome.v.sc?.value === 'LATE_TIMER_FIRED') && !evalOutcome.v.isError;
      assert(!fakeEvalSuccess, 'in-flight evaluate returned fake timer success after worker stop');
      const msgGotSuccess = msgOutcome.kind === 'result' && msgOutcome.v.sc?.response?.done === true && !msgOutcome.v.isError;
      assert(!msgGotSuccess, 'in-flight slow message resolved done=true after worker stop');
      const evalIsErr = evalOutcome.kind === 'thrown' || evalOutcome.v.isError === true;
      const msgIsErr = msgOutcome.kind === 'thrown' || msgOutcome.v.isError === true;
      assert(evalIsErr && msgIsErr, `in-flight commands must report explicit errors: eval=${JSON.stringify(evalOutcome).slice(0, 200)} msg=${JSON.stringify(msgOutcome).slice(0, 200)}`);

      // Restart worker via runtime message from the real popup page: new bootId proves fresh worker instance.
      const pingAfter = await waitFor(async () => {
        const r = await callTool(client, 'extension_send_message', {
          extensionId: extId, targetId: pop.targetId, message: { type: 'ping' }, confirm: true,
        }, 12000);
        return !r.isError && r.sc?.response?.pong === true && r.sc?.response?.bootId !== oldBootId ? r.sc.response : false;
      }, { timeoutMs: 25000, intervalMs: 300, label: 'restarted worker responds with new bootId' });

      const attachedInfo = await waitFor(async () => {
        const lt = await callTool(client, 'extension_list_targets', { extensionId: extId });
        const swNew = lt.sc?.targets?.find((t) => t.kind === 'service_worker' && t.attached && (t.serviceWorker?.generation || 0) > oldGeneration);
        return swNew || false;
      }, { timeoutMs: 15000, label: 'server auto-attached restarted worker with generation bump' });

      const newTargetId = attachedInfo.targetId;
      const newGeneration = attachedInfo.serviceWorker.generation;
      const newEval = await ok(client, 'extension_evaluate', { targetId: newTargetId, expression: '1+1', timeoutMs: 10000 });
      const newSessionId = newEval.sessionId;
      assert(newSessionId !== oldSessionId, `CDP sessionId did not change across worker restart: ${oldSessionId}`);

      const postMarker = `post-restart-live-${crypto.randomBytes(5).toString('hex')}`;
      await ok(client, 'extension_evaluate', { targetId: newTargetId, expression: `console.log('${postMarker}'); 'ok'` });
      await sleep(300);
      const allConsole = await ok(client, 'extension_console_read', { extensionId: extId, limit: 500 });
      const preCount = allConsole.entries.filter((e) => e.text === preMarker).length;
      const postCount = allConsole.entries.filter((e) => e.text === postMarker).length;
      assert(preCount === 1, `pre-restart console count ${preCount} (expected 1: preserved & not duplicated)`);
      assert(postCount === 1, `post-restart console count ${postCount}`);
      const seqs = allConsole.entries.map((e) => e.seq);
      assert(new Set(seqs).size === seqs.length, 'duplicate console sequence numbers');
      if (boot1Text) {
        const boot1Count = allConsole.entries.filter((e) => e.text === boot1Text).length;
        assert(boot1Count <= 1, `pre-restart boot console duplicated ${boot1Count} times on re-attach`);
      }

      // Confirm Network capture is active on the new worker session BEFORE issuing post-restart fetch.
      await waitFor(async () => {
        const r = await callTool(client, 'extension_network_read', { captureId: workerCaptureId, limit: 1 });
        const targets = r.sc?.activeCaptureTargets || [];
        return targets.some((t) => t.sessionId === newSessionId);
      }, { timeoutMs: 10000, label: 'Network.enable active on restarted worker session before fetch' });
      const postFetch = await ok(client, 'extension_send_message', {
        extensionId: extId, targetId: pop.targetId, message: { type: 'background-fetch', url: `${local.origin}/api/background-after-restart` }, confirm: true,
      });
      assert(postFetch.response?.status === 200, 'post-restart background fetch failed');
      const postNet = await waitFor(async () => {
        const r = await callTool(client, 'extension_network_read', { captureId: workerCaptureId, urlContains: '/api/background-after-restart' });
        return r.sc?.requests?.length ? r.sc : false;
      }, { timeoutMs: 10000, label: 'network capture resumed on restarted SW session' });
      assert(postNet.requests.some((r) => r.sessionId === newSessionId || (r.targetId === newTargetId && r.sessionId !== oldSessionId)), 'post-restart network record missing on new session');
      if (beforeFirstSessionId) assert(postNet.requests.every((r) => r.sessionId !== beforeFirstSessionId), `post-restart network records came from old session: oldSession=${oldSessionId} beforeFirst=${beforeFirstSessionId} newSession=${newSessionId} recs=${JSON.stringify(postNet.requests.map(r=>({s:r.sessionId,t:r.targetId,u:r.url})))}`);

      const wList = await ok(client, 'extension_list', {});
      const wEntry = wList.extensions.find((e) => e.id === extId);
      const restartCount = wEntry?.serviceWorker?.restartCount || newGeneration - 1;

      await ok(client, 'extension_network_stop', { captureId: workerCaptureId });

      return {
        oldTargetId,
        newTargetId,
        targetIdReusedByChromium: oldTargetId === newTargetId,
        oldSessionId,
        newSessionId,
        sessionIdChanged: oldSessionId !== newSessionId,
        oldBootId,
        newBootId: pingAfter.bootId,
        bootIdChanged: oldBootId !== pingAfter.bootId,
        workerTargetGoneAfterStop: goneConfirmed,
        oldGeneration,
        newGeneration,
        restartCount,
        inFlightSettleMsAfterKill: settleMs,
        inFlightEvalOutcome: evalOutcome.kind === 'result' ? { isError: evalOutcome.v.isError, code: evalOutcome.v.sc?.code, message: String(evalOutcome.v.sc?.message || '').slice(0, 160) } : evalOutcome,
        inFlightMessageOutcome: msgOutcome.kind === 'result' ? { isError: msgOutcome.v.isError, code: msgOutcome.v.sc?.code, message: String(msgOutcome.v.sc?.message || '').slice(0, 160) } : msgOutcome,
        consolePreservedAcrossRestart: preCount === 1,
        consoleDuplicateFree: true,
        networkResumedOnNewWorker: true,
      };
    });

    await test('E-network-perf', 'metrics differ for Service Worker vs page and never fabricate worker LCP/CLS', async () => {
      const lt = await ok(client, 'extension_list_targets', { extensionId: extId });
      const sw = lt.targets.find((t) => t.kind === 'service_worker');
      const swMetrics = await ok(client, 'extension_metrics_read', { targetId: sw.targetId });
      assert(swMetrics.serviceWorker === true && swMetrics.worker, 'worker metrics metadata missing');
      assert(!('lcpMs' in swMetrics) && !swMetrics.metrics.LargestContentfulPaint && !swMetrics.metrics.CumulativeLayoutShift, 'fabricated LCP/CLS on worker');
      const pageTargets = await browser.cdp.send('Target.getTargets');
      const host = pageTargets.targetInfos.find((t) => t.type === 'page' && t.url.startsWith(local.origin));
      let pageMetricsInfo = null;
      if (host) {
        const pm = await ok(client, 'extension_metrics_read', { targetId: host.targetId });
        assert(pm.serviceWorker === false && typeof pm.metrics === 'object' && Array.isArray(pm.longTasks), 'page metrics shape wrong');
        assert(pm.metrics.JSHeapUsedSize || pm.metrics.TaskDuration, `page metrics empty ${JSON.stringify(pm.metrics)}`);
        pageMetricsInfo = { metricKeys: Object.keys(pm.metrics).slice(0, 12), longTaskCount: pm.longTasks.length };
      }
      return { swMetricKeys: Object.keys(swMetrics.metrics), workerGeneration: swMetrics.worker.generation, page: pageMetricsInfo };
    });

    await test('E-network-perf', 'real Trace written to .json.gz, gzip-decompresses and contains real trace events; heap snapshot written', async () => {
      const pageTargets = await browser.cdp.send('Target.getTargets');
      const host = pageTargets.targetInfos.find((t) => t.type === 'page' && t.url.startsWith(local.origin));
      assert(host, 'host page target for trace not found');
      await browser.cdp.send('Target.activateTarget', { targetId: host.targetId }).catch(() => {});
      const ts = await ok(client, 'extension_trace_start', { targetId: host.targetId });
      // Generate deterministic CPU + timer activity during trace window (no foreground rAF dependency).
      await ok(client, 'extension_evaluate', {
        targetId: host.targetId,
        expression: "new Promise(r => { let n = 0; function step() { for (let i=0;i<150000;i++) Math.sqrt(i); if (++n < 30) setTimeout(step, 25); else r(n); } step(); })",
        timeoutMs: 15000,
      });
      await sleep(800);
      const te = await ok(client, 'extension_trace_stop', { traceId: ts.traceId }, 60000);
      assert(te.ok && te.traceEventCount > 50, `trace too small: count=${te.traceEventCount}`);
      assert(fs.existsSync(te.traceJsonGzPath), '.json.gz trace file missing');
      const gzBytes = fs.readFileSync(te.traceJsonGzPath);
      assert(gzBytes.length > 500, 'trace gz file too small');
      const parsed = JSON.parse(zlib.gunzipSync(gzBytes).toString('utf8'));
      assert(Array.isArray(parsed.traceEvents) && parsed.traceEvents.length === te.traceEventCount, 'gunzipped traceEvents count mismatch');
      assert(te.summary && typeof te.summary.durationMs === 'number', 'trace summary duration missing');

      const lt = await ok(client, 'extension_list_targets', { extensionId: extId });
      const sw = lt.targets.find((t) => t.kind === 'service_worker');
      const hs = await ok(client, 'extension_heap_snapshot', { targetId: sw.targetId }, 70000);
      const heapParsed = JSON.parse(fs.readFileSync(hs.path, 'utf8'));
      assert(heapParsed.snapshot && Array.isArray(heapParsed.nodes), 'heap snapshot file not a real V8 snapshot');
      return {
        tracePath: te.traceJsonGzPath,
        traceGzBytes: te.sizeBytes,
        traceEventCount: te.traceEventCount,
        traceDurationMs: te.summary.durationMs,
        traceTopEvents: te.summary.topEventNames?.slice(0, 4),
        heapPath: hs.path,
        heapBytes: hs.sizeBytes,
      };
    });
  } finally {
    if (workerCaptureId) await callTool(client, 'extension_network_stop', { captureId: workerCaptureId }).catch(() => {});
    if (bodyCaptureId) await callTool(client, 'extension_network_stop', { captureId: bodyCaptureId }).catch(() => {});
    if (extId) {
      await callTool(client, 'extension_uninstall', { extensionId: extId }).catch(() => {});
    }
    for (const tid of openedTids) {
      await browser.cdp.send('Target.closeTarget', { targetId: tid }).catch(() => {});
    }
  }
}
