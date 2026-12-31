import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import {
  callTool,
  assertToolOk,
  assert,
  sleep,
  waitFor,
  getProcessStats,
} from './helpers.mjs';
import { startMjpegClient, startWsFrameClient, summarizeFrames } from './stream-utils.mjs';

async function ok(client, name, args, timeoutMs) {
  return assertToolOk(await callTool(client, name, args, timeoutMs), name);
}

export async function runStreamSuite(ctx, test) {
  const { client, server, token, browser, local, workDir } = ctx;

  // Open continuous animation page and bring it to front.
  const created = await browser.cdp.send('Target.createTarget', { url: `${local.origin}/anim` });
  const pageTargetId = created.targetId;
  await sleep(1200);
  await browser.cdp.send('Target.activateTarget', { targetId: pageTargetId });

  const allStreamsStarted = new Set();
  let mjpegHeaderClient = null;
  let mjpegQueryClient = null;
  let wsQueryClient = null;
  let mainStreamId = null;

  try {
    await test('F-stream', 'stream tool schema/auth rules: SW non-visual rejected, fps/limits clamped, URLs never embed token', async () => {
      const swTargets = await browser.cdp.send('Target.getTargets');
      const swInfo = swTargets.targetInfos.find((t) => t.type === 'service_worker');
      assert(swInfo, 'no service worker available for non-visual test');
      const swStream = await callTool(client, 'extension_stream_start', { targetId: swInfo.targetId });
      assert(swStream.isError && swStream.sc?.code === 'NON_VISUAL_TARGET', `SW stream should fail NON_VISUAL_TARGET: ${JSON.stringify(swStream.sc)}`);

      const st = await ok(client, 'extension_stream_start', { targetId: pageTargetId, fps: 999, quality: 50, maxWidth: 640, maxHeight: 400 });
      allStreamsStarted.add(st.streamId);
      assert(st.fps <= 30 && st.fps >= 1, `fps not clamped: ${st.fps}`);
      assert(st.audioSupported === false && st.codec === 'mjpeg-screencast', 'MJPEG mislabeled as audio/WebRTC');
      const jsonText = JSON.stringify(st);
      assert(!jsonText.includes(token) && !st.urls.mjpegUrl.includes('token=') && !st.urls.framesWsUrl.includes('token='), 'stream URLs embed token');
      await ok(client, 'extension_stream_stop', { streamId: st.streamId });
      allStreamsStarted.delete(st.streamId);
      return { swCode: swStream.sc.code, clampedFps: st.fps, urlsTokenFree: true, audioSupported: st.audioSupported };
    });


    await test('F-stream', '30s continuous MJPEG (Header and ?token=) and WebSocket (?token=) stream with first frame <3s, increasing seq and changing pixels', async () => {
      const st = await ok(client, 'extension_stream_start', {
        targetId: pageTargetId, fps: 15, maxWidth: 960, maxHeight: 600, quality: 80, format: 'jpeg',
      });
      mainStreamId = st.streamId;
      allStreamsStarted.add(st.streamId);

      mjpegHeaderClient = startMjpegClient(st.urls.mjpegUrl, { Authorization: `Bearer ${token}` });
      mjpegQueryClient = startMjpegClient(`${st.urls.mjpegUrl}?token=${encodeURIComponent(token)}`);
      wsQueryClient = startWsFrameClient(`${st.urls.framesWsUrl}?token=${encodeURIComponent(token)}`);
      await wsQueryClient.ready;

      await waitFor(() => mjpegHeaderClient.firstFrameMs !== null, { timeoutMs: 3000, label: 'MJPEG header first frame' });
      await waitFor(() => mjpegQueryClient.firstFrameMs !== null, { timeoutMs: 3000, label: 'MJPEG query first frame' });
      await waitFor(() => wsQueryClient.firstFrameMs !== null, { timeoutMs: 3000, label: 'WS query first frame' });

      const firstFrameMs = {
        mjpegHeader: mjpegHeaderClient.firstFrameMs,
        mjpegQuery: mjpegQueryClient.firstFrameMs,
        wsQueryToken: wsQueryClient.firstFrameMs,
      };
      assert(firstFrameMs.mjpegHeader < 3000 && firstFrameMs.mjpegQuery < 3000 && firstFrameMs.wsQueryToken < 3000,
        `first frame exceeded 3s: ${JSON.stringify(firstFrameMs)}`);

      const steadyStart = Date.now();
      await sleep(5000);
      const midList = await ok(client, 'extension_stream_list', {});
      const midEntry = midList.streams.find((s) => s.streamId === mainStreamId);
      assert(midEntry && midEntry.clients === 3, `expected 3 clients on stream in list: ${JSON.stringify(midEntry)}`);
      assert(midEntry.resolution && midEntry.resolution.width > 0, 'stream resolution missing');
      await sleep(25000);

      const mSummary = summarizeFrames(mjpegHeaderClient.frames, steadyStart);
      const mqSummary = summarizeFrames(mjpegQueryClient.frames, steadyStart);
      const wSummary = summarizeFrames(wsQueryClient.frames, steadyStart);

      // Global max inter-arrival gap across the whole run for each stream.
      const globalGap = (arr) => {
        let maxGap = 0;
        for (let i = 1; i < arr.length; i++) maxGap = Math.max(maxGap, arr[i].receivedAtMs - arr[i - 1].receivedAtMs);
        return maxGap;
      };
      const globalMaxGapMs = {
        mjpegHeader: globalGap(mjpegHeaderClient.frames),
        mjpegQuery: globalGap(mjpegQueryClient.frames),
        wsQuery: globalGap(wsQueryClient.frames),
      };

      assert(mSummary.count > 30 && wSummary.count > 30 && mqSummary.count > 30, `too few frames in 30s: ${mSummary.count}/${mqSummary.count}/${wSummary.count}`);
      assert(mSummary.monotonicSeq && mqSummary.monotonicSeq && wSummary.monotonicSeq, 'frame sequence not strictly increasing');
      assert(mSummary.invalidJpegCount === 0 && wSummary.invalidJpegCount === 0, 'invalid JPEG frames received');
      assert(mSummary.uniqueRatio > 0.6 && wSummary.uniqueRatio > 0.6 && mSummary.uniqueHashes > 50 && wSummary.uniqueHashes > 50,
        `frames look static/repeated: uniqueRatio mjpeg=${mSummary.uniqueRatio} ws=${wSummary.uniqueRatio}`);
      assert(globalMaxGapMs.mjpegHeader < 5000 && globalMaxGapMs.mjpegQuery < 5000 && globalMaxGapMs.wsQuery < 5000,
        `5s frame stall detected: ${JSON.stringify(globalMaxGapMs)}`);
      assert(mjpegHeaderClient.error === null && mjpegQueryClient.error === null && wsQueryClient.error === null, 'stream client error occurred');

      // latest.jpg with Header, ?token= and auth failure without token.
      const latestHeader = await fetch(st.urls.latestJpgUrl, { headers: { Authorization: `Bearer ${token}` } });
      const latestJpegBytes = Buffer.from(await latestHeader.arrayBuffer());
      const latestQuery = await fetch(`${st.urls.latestJpgUrl}?token=${encodeURIComponent(token)}`);
      await latestQuery.arrayBuffer();
      const latestNoToken = await fetch(st.urls.latestJpgUrl);
      assert(latestHeader.status === 200 && latestHeader.headers.get('content-type')?.startsWith('image/jpeg') && latestJpegBytes[0] === 0xff, 'latest.jpg Header auth failed');
      assert(latestQuery.status === 200 && latestNoToken.status === 401, 'latest.jpg query/no-token auth failed');

      // MCP image content block for latest frame and snapshot.
      const lf = await callTool(client, 'extension_stream_latest_frame', { streamId: mainStreamId });
      assert(!lf.isError && lf.content.some((c) => c.type === 'image' && c.mimeType === 'image/jpeg'), 'latest_frame missing MCP image content');
      const imgBlock = lf.content.find((c) => c.type === 'image');
      const imgBytes = Buffer.from(imgBlock.data, 'base64');
      assert(imgBytes[0] === 0xff && imgBytes[1] === 0xd8 && lf.sc.sha256, 'latest_frame image data invalid');

      const snapPath = path.join(workDir, 'artifacts', 'snapshot-proof.jpg');
      const snap = await callTool(client, 'extension_snapshot', { targetId: pageTargetId, savePath: snapPath, returnImage: true });
      assert(!snap.isError && snap.content.some((c) => c.type === 'image') && fs.existsSync(snapPath), 'extension_snapshot image/file failed');

      // Explicit stop while 3 clients are connected -> stream resources released and clients closed.
      const stopRes = await ok(client, 'extension_stream_stop', { streamId: mainStreamId });
      assert(stopRes.stopped === true, 'stream_stop failed while clients active');
      await sleep(800);
      const afterStopList = await ok(client, 'extension_stream_list', {});
      assert(!afterStopList.streams.some((s) => s.streamId === mainStreamId), 'stopped stream still listed');
      await mjpegHeaderClient.close();
      await mjpegQueryClient.close();
      await wsQueryClient.close();
      allStreamsStarted.delete(mainStreamId);
      mainStreamId = null;

      return {
        firstFrameMs,
        steadyWindowSec: 30,
        mjpegHeader: mSummary,
        mjpegQuery: mqSummary,
        wsQuery: wSummary,
        globalMaxGapMs,
        clientsObservedMidRun: midEntry.clients,
        measuredResolution: midEntry.resolution,
        latestJpgHeaderAndQueryOk: true,
        mcpLatestFrameImageSeq: lf.sc.seq,
        snapshotSavedAndImageOk: true,
        explicitStopReleasedAllClients: true,
      };
    });

    await test('F-stream', 'slow TCP client (stops reading 8s) does not starve healthy client or grow server memory; last disconnect auto-cleans stream', async () => {
      const st = await ok(client, 'extension_stream_start', { targetId: pageTargetId, fps: 15, quality: 75, maxWidth: 960, maxHeight: 600 });
      const sid = st.streamId;
      allStreamsStarted.add(sid);
      const healthyWs = startWsFrameClient(`${st.urls.framesWsUrl}?token=${encodeURIComponent(token)}`);
      await healthyWs.ready;
      await waitFor(() => healthyWs.frames.length >= 2, { timeoutMs: 3000, label: 'healthy WS initial frames' });

      // Raw TCP client that reads HTTP headers then pauses socket reads (true OS-level backpressure).
      const slowSocket = net.createConnection({ host: '127.0.0.1', port: server.port });
      await new Promise((resolve, reject) => {
        slowSocket.once('connect', resolve);
        slowSocket.once('error', reject);
      });
      const gotHeaders = new Promise((resolve, reject) => {
        let headerBuf = Buffer.alloc(0);
        const timer = setTimeout(() => reject(new Error('slow client HTTP headers timeout')), 3000);
        slowSocket.on('data', function onData(chunk) {
          headerBuf = Buffer.concat([headerBuf, chunk]);
          if (headerBuf.includes('\r\n\r\n')) {
            clearTimeout(timer);
            slowSocket.off('data', onData);
            resolve(headerBuf.toString('latin1', 0, headerBuf.indexOf('\r\n\r\n')));
          }
        });
      });
      slowSocket.write(`GET /v1/streams/${sid}/mjpeg HTTP/1.1\r\nHost: 127.0.0.1:${server.port}\r\nAuthorization: Bearer ${token}\r\nConnection: close\r\n\r\n`);
      const headerText = await gotHeaders;
      assert(headerText.includes('200'), `slow client initial HTTP status not 200: ${headerText.split('\r\n')[0]}`);
      slowSocket.pause(); // Stop consuming from TCP stack.

      const beforeStats = getProcessStats(server.pid);
      const healthyBefore = healthyWs.frames.length;
      const stallStart = Date.now();
      await sleep(8000);
      const stallEnd = Date.now();
      const afterStats = getProcessStats(server.pid);
      const rssGrowthBytes = afterStats.rssBytes - beforeStats.rssBytes;

      const duringStall = healthyWs.frames.filter((f) => f.receivedAtMs >= stallStart && f.receivedAtMs <= stallEnd);
      let maxHealthyGap = 0;
      for (let i = 1; i < duringStall.length; i++) {
        maxHealthyGap = Math.max(maxHealthyGap, duringStall[i].receivedAtMs - duringStall[i - 1].receivedAtMs);
      }
      assert(duringStall.length >= 10, `healthy WS starved during slow-client stall (only ${duringStall.length} frames in 8s)`);
      assert(maxHealthyGap < 5000, `healthy WS gap ${maxHealthyGap}ms exceeded 5s during slow client stall`);
      assert(rssGrowthBytes < 128 * 1024 * 1024, `server RSS grew ${(rssGrowthBytes / 1048576).toFixed(1)} MiB during slow client stall`);

      // Slow client disconnects while healthy still connected -> stream survives.
      slowSocket.destroy();
      await sleep(500);
      const midList = await ok(client, 'extension_stream_list', {});
      const midEntry = midList.streams.find((s) => s.streamId === sid);
      assert(midEntry, 'stream stopped when one of two clients disconnected');

      // Last client disconnects -> stream auto-stopped and removed.
      await healthyWs.close();
      await waitFor(async () => {
        const l = await ok(client, 'extension_stream_list', {});
        return !l.streams.some((s) => s.streamId === sid);
      }, { timeoutMs: 8000, label: 'last client disconnect auto stream cleanup' });
      allStreamsStarted.delete(sid);

      return {
        stallDurationMs: 8000,
        healthyFramesDuringStall: duringStall.length,
        healthyMaxGapMsDuringStall: maxHealthyGap,
        serverRssGrowthBytesDuringStall: rssGrowthBytes,
        serverHandleDeltaDuringStall: afterStats.handles - beforeStats.handles,
        lastClientDisconnectAutoCleaned: true,
      };
    });

    await test('F-stream', 'per-target stream limit and 20 consecutive start/stop cycles without residual streams, crashes or handle leaks', async () => {
      // Per-target concurrency limit (default max 4).
      const four = [];
      try {
        for (let i = 0; i < 4; i++) {
          const st = await ok(client, 'extension_stream_start', { targetId: pageTargetId, fps: 2, quality: 40, maxWidth: 480, maxHeight: 320 });
          four.push(st.streamId);
        }
        const fifth = await callTool(client, 'extension_stream_start', { targetId: pageTargetId, fps: 2, quality: 40, maxWidth: 480, maxHeight: 320 });
        assert(fifth.isError && fifth.sc?.code === 'STREAM_LIMIT_TARGET', `5th stream on same target should hit limit: ${JSON.stringify(fifth.sc)}`);
      } finally {
        for (const id of four) await callTool(client, 'extension_stream_stop', { streamId: id }).catch(() => {});
      }
      await sleep(500);

      const listBefore = await ok(client, 'extension_stream_list', {});
      const baselineCount = listBefore.count;
      const beforeStats = getProcessStats(server.pid);
      const startWall = Date.now();
      const cycleStats = [];

      for (let i = 1; i <= 20; i++) {
        const t0 = Date.now();
        const st = await ok(client, 'extension_stream_start', { targetId: pageTargetId, fps: 10, quality: 60, maxWidth: 640, maxHeight: 400 });
        let quickClient = null;
        if (i % 2 === 0) {
          // Half cycles stop with a live MJPEG client attached.
          quickClient = startMjpegClient(`${st.urls.mjpegUrl}?token=${encodeURIComponent(token)}`);
          await waitFor(() => quickClient.frames.length >= 1, { timeoutMs: 4000, label: `cycle ${i} first frame` });
        } else {
          // Other half: latest.jpg then immediate stop before any client connects.
          const lj = await fetch(st.urls.latestJpgUrl, { headers: { Authorization: `Bearer ${token}` } });
          assert(lj.status === 200, `cycle ${i} latest.jpg status ${lj.status}`);
          await lj.arrayBuffer();
        }
        const stop = await ok(client, 'extension_stream_stop', { streamId: st.streamId });
        assert(stop.stopped === true, `cycle ${i} stop failed`);
        if (quickClient) await quickClient.close();
        cycleStats.push(Date.now() - t0);
      }
      await sleep(800);
      const listAfter = await ok(client, 'extension_stream_list', {});
      assert(listAfter.count === baselineCount, `residual streams after 20 cycles: ${listAfter.count} != ${baselineCount}`);
      const afterStats = getProcessStats(server.pid);
      const handleDelta = afterStats.handles - beforeStats.handles;
      const rssDelta = afterStats.rssBytes - beforeStats.rssBytes;
      if (beforeStats.handles >= 0 && afterStats.handles >= 0) {
        assert(handleDelta < 300, `handle count grew by ${handleDelta} over 20 start/stop cycles`);
      }
      assert(rssDelta < 150 * 1024 * 1024, `RSS grew by ${(rssDelta / 1048576).toFixed(1)} MiB over 20 start/stop cycles`);

      return {
        cycles: 20,
        perTargetLimitEnforcedAt: 4,
        totalElapsedMs: Date.now() - startWall,
        avgCycleMs: Math.round(cycleStats.reduce((a, b) => a + b, 0) / cycleStats.length),
        residualStreams: listAfter.count - baselineCount,
        processAliveAfter20: server.proc.exitCode === null,
        handleCountBefore: beforeStats.handles,
        handleCountAfter: afterStats.handles,
        handleDelta,
        rssBeforeBytes: beforeStats.rssBytes,
        rssAfterBytes: afterStats.rssBytes,
        rssDeltaBytes: rssDelta,
      };
    });
  } finally {
    if (mainStreamId) {
      await callTool(client, 'extension_stream_stop', { streamId: mainStreamId }).catch(() => {});
    }
    for (const sid of allStreamsStarted) {
      await callTool(client, 'extension_stream_stop', { streamId: sid }).catch(() => {});
    }
    await browser.cdp.send('Target.closeTarget', { targetId: pageTargetId }).catch(() => {});
  }
}
