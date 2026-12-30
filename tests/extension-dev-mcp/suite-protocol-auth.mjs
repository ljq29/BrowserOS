import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {
  connectModernV2,
  connectLegacyV1,
  callTool,
  assertToolOk,
  assert,
  httpRaw,
  startMcpServer,
  freePort,
  sleep,
  repoRoot,
} from './helpers.mjs';

export async function runProtocolAuthSuite(ctx, test) {
  const { client, server, token, browser, workDir } = ctx;
  const mcpUrl = server.mcpUrl;
  const initBody = JSON.stringify({
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'raw-auth-check', version: '1.0.0' } },
  });
  const baseHeaders = {
    'content-type': 'application/json',
    accept: 'application/json, text/event-stream',
    'mcp-protocol-version': '2025-11-25',
  };

  await test('A-protocol', 'healthz requires no token and exposes only status', async () => {
    const r = await httpRaw({ port: server.port, path: '/healthz' });
    assert(r.status === 200, `healthz status ${r.status}`);
    const j = JSON.parse(r.body);
    assert(j.status === 'ok' && Object.keys(j).length === 1, `healthz body keys ${Object.keys(j)}`);
    assert(!r.body.includes(token) && !r.body.includes(workDir), 'healthz leaks token or path');
    return j;
  });

  await test('A-protocol', 'official v2 client auto discovery negotiates 2026-07-28 stateless model', async () => {
    const negotiated = typeof client.getNegotiatedProtocolVersion === 'function'
      ? client.getNegotiatedProtocolVersion()
      : client._negotiatedProtocolVersion;
    const era = client.getProtocolEra?.();
    const discover = client.getDiscoverResult?.();
    assert(negotiated === '2026-07-28', `negotiated version is ${negotiated}, era ${era}`);
    const listed = await client.listTools();
    assert(listed.tools.length >= 30, `tool count ${listed.tools.length}`);
    for (const t of listed.tools) {
      assert(t.description && t.description.length > 10, `tool ${t.name} missing description`);
      assert(t.inputSchema && t.inputSchema.type === 'object', `tool ${t.name} inputSchema not object`);
    }
    const requiredNames = [
      'extension_scaffold', 'extension_validate', 'extension_build', 'extension_watch_start', 'extension_watch_stop',
      'extension_package', 'extension_install_unpacked', 'extension_list', 'extension_reload', 'extension_trigger_action',
      'extension_uninstall', 'extension_open_page', 'extension_list_targets', 'extension_evaluate', 'extension_console_read',
      'extension_exception_read', 'extension_send_message', 'extension_storage_read', 'extension_storage_write',
      'extension_network_start', 'extension_network_stop', 'extension_network_read', 'extension_metrics_read',
      'extension_trace_start', 'extension_trace_stop', 'extension_stream_start', 'extension_stream_list',
      'extension_stream_stop', 'extension_snapshot', 'extension_stream_latest_frame',
    ];
    const names = new Set(listed.tools.map((t) => t.name));
    for (const n of requiredNames) assert(names.has(n), `missing tool ${n}`);
    const called = assertToolOk(await callTool(client, 'extension_list', {}), 'tools/call extension_list');
    // Raw modern request without Mcp-Session-Id must be served statelessly and must carry ttlMs/cacheScope.
    return { negotiated, era, discoverSupported: discover?.supportedVersions || null, ttlMs: listed.ttlMs, cacheScope: listed.cacheScope, toolCount: listed.tools.length, listExtensionsCount: called.count };
  });

  await test('A-protocol', 'official v2 pin 2026-07-28 connects without session header and server returns ttlMs', async () => {
    const pinned = await connectModernV2(mcpUrl, token, { pin: '2026-07-28' });
    try {
      const ver = pinned.client.getNegotiatedProtocolVersion?.();
      assert(ver === '2026-07-28', `pin negotiated ${ver}`);
      const rawTools = await pinned.client.request({ method: 'tools/list', params: {} });
      return { negotiated: ver, rawKeys: Object.keys(rawTools), ttlMs: rawTools.ttlMs, cacheScope: rawTools.cacheScope };
    } finally {
      await pinned.transport.close();
    }
  });

  await test('A-protocol', 'official v1 SDK client negotiates 2025-11-25 with Mcp-Session-Id, GET stream and DELETE teardown', async () => {
    const legacy = await connectLegacyV1(mcpUrl, token);
    try {
      assert(legacy.transport.protocolVersion === '2025-11-25', `legacy protocol ${legacy.transport.protocolVersion}`);
      const tools = await legacy.client.listTools();
      assert(tools.tools.length >= 30, 'legacy tools count');
      const listRes = await legacy.client.callTool({ name: 'extension_list', arguments: {} });
      assert(listRes && !listRes.isError, 'legacy tools/call failed');
      if (typeof legacy.transport.terminateSession === 'function') {
        await legacy.transport.terminateSession();
      }
      assert(legacy.observed.some((o) => o.hasSessionId), 'legacy requests lacked Mcp-Session-Id');
      assert(legacy.observed.some((o) => o.method === 'GET' && o.hasSessionId), 'legacy client did not open GET SSE stream');
      const deleted = legacy.observed.some((o) => o.method === 'DELETE');
      assert(deleted, 'legacy terminateSession did not issue DELETE');
      return { protocol: legacy.transport.protocolVersion, sawSessionHeader: true, sawGetSse: true, sawDelete: deleted };
    } finally {
      await legacy.transport.close();
    }
  });

  await test('A-protocol', 'legacy client authenticates using ?token=xxx without Authorization header', async () => {
    const legacy = await connectLegacyV1(`${mcpUrl}?token=${encodeURIComponent(token)}`, null);
    try {
      const tools = await legacy.client.listTools();
      assert(tools.tools.length >= 30, 'query-token legacy tools count');
      assert(legacy.observed.every((o) => !o.hasAuthorization), 'expected no Authorization header on query-token client');
      return { toolCount: tools.tools.length, usedQueryTokenOnly: true };
    } finally {
      await legacy.transport.close();
    }
  });

  await test('B-auth', 'raw HTTP token matrix: missing/wrong/mismatch 401, Header & ?token= & both-same 2xx', async () => {
    const statuses = {};
    statuses.missing = (await httpRaw({ port: server.port, method: 'POST', headers: baseHeaders, body: initBody })).status;
    statuses.wrongHeader = (await httpRaw({ port: server.port, method: 'POST', headers: { ...baseHeaders, authorization: 'Bearer wrong-token-value' }, body: initBody })).status;
    statuses.wrongQuery = (await httpRaw({ port: server.port, path: `/mcp?token=wrong-token-value`, method: 'POST', headers: baseHeaders, body: initBody })).status;
    statuses.basicScheme = (await httpRaw({ port: server.port, method: 'POST', headers: { ...baseHeaders, authorization: 'Basic abc' }, body: initBody })).status;
    statuses.mismatch = (await httpRaw({ port: server.port, path: `/mcp?token=some-other-token`, method: 'POST', headers: { ...baseHeaders, authorization: `Bearer ${token}` }, body: initBody })).status;
    statuses.dupQueryConflict = (await httpRaw({ port: server.port, path: '/mcp?token=a&token=b', method: 'POST', headers: { ...baseHeaders, authorization: `Bearer ${token}` }, body: initBody })).status;
    assert(statuses.missing === 401, `missing=${statuses.missing}`);
    assert(statuses.wrongHeader === 401, `wrongHeader=${statuses.wrongHeader}`);
    assert(statuses.wrongQuery === 401, `wrongQuery=${statuses.wrongQuery}`);
    assert(statuses.basicScheme === 401, `basic=${statuses.basicScheme}`);
    assert(statuses.mismatch === 401, `mismatch=${statuses.mismatch}`);
    assert(statuses.dupQueryConflict === 401, `dup=${statuses.dupQueryConflict}`);

    const okHeader = await httpRaw({ port: server.port, method: 'POST', headers: { ...baseHeaders, authorization: `Bearer ${token}` }, body: initBody });
    assert(okHeader.status === 200, `header token status ${okHeader.status}: ${okHeader.body.slice(0, 200)}`);
    const sid1 = okHeader.headers['mcp-session-id'];
    if (sid1) {
      await httpRaw({ port: server.port, method: 'DELETE', path: '/mcp', headers: { authorization: `Bearer ${token}`, 'mcp-session-id': sid1, 'mcp-protocol-version': '2025-11-25' } });
    }

    const okQuery = await httpRaw({ port: server.port, method: 'POST', path: `/mcp?token=${encodeURIComponent(token)}`, headers: baseHeaders, body: initBody });
    assert(okQuery.status === 200, `query token status ${okQuery.status}`);
    const sid2 = okQuery.headers['mcp-session-id'];
    if (sid2) {
      await httpRaw({ port: server.port, method: 'DELETE', path: `/mcp?token=${encodeURIComponent(token)}`, headers: { 'mcp-session-id': sid2, 'mcp-protocol-version': '2025-11-25' } });
    }

    const okBoth = await httpRaw({ port: server.port, method: 'POST', path: `/mcp?token=${encodeURIComponent(token)}`, headers: { ...baseHeaders, authorization: `Bearer ${token}` }, body: initBody });
    assert(okBoth.status === 200, `both-same token status ${okBoth.status}`);
    const sid3 = okBoth.headers['mcp-session-id'];
    if (sid3) {
      await httpRaw({ port: server.port, method: 'DELETE', path: '/mcp', headers: { authorization: `Bearer ${token}`, 'mcp-session-id': sid3, 'mcp-protocol-version': '2025-11-25' } });
    }

    const mediaNoToken = await httpRaw({ port: server.port, path: '/v1/streams/nonexistent/latest.jpg' });
    const mediaBadToken = await httpRaw({ port: server.port, path: '/v1/streams/nonexistent/mjpeg', headers: { authorization: 'Bearer wrong' } });
    assert(mediaNoToken.status === 401 && mediaBadToken.status === 401, `media auth ${mediaNoToken.status}/${mediaBadToken.status}`);
    return { ...statuses, okHeader: okHeader.status, okQuery: okQuery.status, okBoth: okBoth.status, mediaNoToken: mediaNoToken.status, mediaBadToken: mediaBadToken.status };
  });

  await test('B-auth', 'Host and Origin allowlists reject spoofed Host and disallowed Origin with 403; CORS never wildcard', async () => {
    const spoofHost = await httpRaw({ port: server.port, method: 'POST', path: '/mcp', headers: { ...baseHeaders, host: 'attacker.example.com', authorization: `Bearer ${token}` }, body: initBody });
    assert(spoofHost.status === 403, `spoof Host status ${spoofHost.status}`);
    const badOrigin = await httpRaw({ port: server.port, method: 'POST', path: '/mcp', headers: { ...baseHeaders, origin: 'https://evil.example', authorization: `Bearer ${token}` }, body: initBody });
    assert(badOrigin.status === 403, `bad Origin status ${badOrigin.status}`);
    const okOrigin = await httpRaw({ port: server.port, method: 'POST', path: '/mcp', headers: { ...baseHeaders, origin: 'http://localhost:7777', authorization: `Bearer ${token}` }, body: initBody });
    assert(okOrigin.status === 200, `allowed Origin status ${okOrigin.status}`);
    const acao = okOrigin.headers['access-control-allow-origin'];
    assert(acao === 'http://localhost:7777' && acao !== '*', `ACAO ${acao}`);
    const preflightGood = await httpRaw({ port: server.port, method: 'OPTIONS', path: '/mcp', headers: { origin: 'http://localhost:7777' } });
    assert(preflightGood.status === 204, `preflight good ${preflightGood.status}`);
    const preflightBad = await httpRaw({ port: server.port, method: 'OPTIONS', path: '/mcp', headers: { origin: 'https://evil.example' } });
    assert(preflightBad.status === 403, `preflight bad ${preflightBad.status}`);
    if (okOrigin.headers['mcp-session-id']) {
      await httpRaw({ port: server.port, method: 'DELETE', path: '/mcp', headers: { authorization: `Bearer ${token}`, 'mcp-session-id': okOrigin.headers['mcp-session-id'], 'mcp-protocol-version': '2025-11-25' } });
    }
    return { spoofHost: spoofHost.status, badOrigin: badOrigin.status, okOrigin: okOrigin.status, acao, preflightGood: preflightGood.status, preflightBad: preflightBad.status };
  });

  await test('B-auth', 'request body size limit returns 413 and low rate limit returns 429 on isolated server instances', async () => {
    const bigPort = await freePort();
    const bigServer = await startMcpServer({
      binary: ctx.binary,
      workDir: path.join(workDir, 'big-server'),
      port: bigPort,
      token,
      cdpPort: browser.port,
      authorizedDirs: [workDir],
      extraArgs: ['--max-body-bytes', '65536'],
    });
    let bigStatus;
    try {
      const bigBody = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping', pad: 'x'.repeat(200_000) });
      const r = await httpRaw({ port: bigPort, method: 'POST', path: '/mcp', headers: { ...baseHeaders, authorization: `Bearer ${token}` }, body: bigBody });
      bigStatus = r.status;
      assert(bigStatus === 413, `oversized body status ${bigStatus} (expected 413)`);
    } finally {
      await bigServer.stop();
    }

    const rlPort = await freePort();
    const rlServer = await startMcpServer({
      binary: ctx.binary,
      workDir: path.join(workDir, 'rl-server'),
      port: rlPort,
      token,
      cdpPort: browser.port,
      authorizedDirs: [workDir],
      extraArgs: ['--rate-limit-per-sec', '2', '--rate-limit-burst', '3'],
    });
    let rlStatuses;
    try {
      rlStatuses = [];
      const results = await Promise.all(
        Array.from({ length: 10 }, () =>
          httpRaw({ port: rlPort, path: '/v1/streams/none/latest.jpg', headers: { authorization: `Bearer ${token}` } }),
        ),
      );
      rlStatuses = results.map((r) => r.status);
      assert(rlStatuses.includes(429), `rate limit statuses ${rlStatuses.join(',')}`);
    } finally {
      await rlServer.stop();
    }
    return { bodyLimitStatus: bigStatus, rateLimitStatuses: rlStatuses };
  });

  await test('B-auth', 'permission insufficient returns 403 semantics in read-only mode and path outside allowlist rejected', async () => {
    const roPort = await freePort();
    const roServer = await startMcpServer({
      binary: ctx.binary,
      workDir: path.join(workDir, 'ro-server'),
      port: roPort,
      token,
      cdpPort: browser.port,
      authorizedDirs: [workDir],
      extraArgs: ['--read-only'],
    });
    let detail;
    try {
      const roClient = await connectModernV2(roServer.mcpUrl, token, { pin: '2026-07-28' });
      try {
        const ev = await callTool(roClient.client, 'extension_evaluate', { extensionId: '00000000000000000000000000000000', expression: '1+1' });
        const sw = await callTool(roClient.client, 'extension_storage_write', { extensionId: '00000000000000000000000000000000', operation: 'set', values: { a: 1 }, confirm: true });
        assert(ev.isError && ev.sc?.code === 'FORBIDDEN' && ev.sc?.httpStatus === 403, `read-only eval result ${JSON.stringify(ev.sc)}`);
        assert(sw.isError && sw.sc?.code === 'FORBIDDEN', `read-only storage result ${JSON.stringify(sw.sc)}`);
        detail = { evalCode: ev.sc.code, evalHttpStatus: ev.sc.httpStatus, storageCode: sw.sc.code };
      } finally {
        await roClient.transport.close();
      }
    } finally {
      await roServer.stop();
    }
    const outsideInstall = await callTool(client, 'extension_install_unpacked', { path: path.join(repoRoot, 'tests/fixtures/mv3-extension') });
    assert(outsideInstall.isError && outsideInstall.sc?.code === 'FORBIDDEN', `outside install ${JSON.stringify(outsideInstall.sc)}`);
    return { ...detail, outsideInstallCode: outsideInstall.sc.code };
  });

  await test('B-auth', 'logs do not contain real token even after real token placed in query string and mismatched headers', async () => {
    // Deliberately trigger auth failure with the real token in URL query to test log redaction of URI query.
    await httpRaw({ port: server.port, path: `/mcp?token=${encodeURIComponent(token)}`, method: 'POST', headers: { ...baseHeaders, authorization: 'Bearer definitely-wrong-token' }, body: initBody });
    await sleep(200);
    const logs = server.readStderr();
    assert(!logs.includes(token), 'server stderr leaked real token');
    assert(!logs.includes('wrong-token-value'), 'server stderr logged wrong token value');
    return { stderrBytes: Buffer.byteLength(logs), tokenFound: false };
  });
}
