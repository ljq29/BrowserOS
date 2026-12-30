import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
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

export async function runLifecycleSuite(ctx, test) {
  const { client, workDir, browser, local } = ctx;
  const fixtureSrc = path.join(repoRoot, 'tests/fixtures/mv3-extension');
  const proj = path.join(workDir, 'fixture-project');
  copyDir(fixtureSrc, proj);
  fs.rmSync(path.join(proj, 'dist'), { recursive: true, force: true });

  let fixtureId = null;
  let openedTargets = [];
  const trackOpen = (tid) => {
    if (tid) openedTargets.push(tid);
    return tid;
  };

  await test('C-lifecycle', 'extension_scaffold creates MV3 project and refuses overwrite', async () => {
    const dir = path.join(workDir, 'scaffolded');
    const r1 = await ok(client, 'extension_scaffold', { directory: dir, name: 'Scaffolded Fixture' });
    const again = await callTool(client, 'extension_scaffold', { directory: dir });
    assert(again.isError && again.sc?.code === 'DIRECTORY_NOT_EMPTY', `second scaffold should fail without overwriting: ${JSON.stringify(again.sc)}`);
    const v = await ok(client, 'extension_validate', { directory: dir });
    assert(v.ok === true && v.errors.length === 0, `scaffold validation errors ${JSON.stringify(v.errors)}`);
    const b = await ok(client, 'extension_build', { directory: dir }, 120000);
    assert(b.artifacts.length > 0, 'scaffold build artifacts empty');
    const inst = await ok(client, 'extension_install_unpacked', { path: path.join(dir, 'dist') });
    assert(/^[a-p]{32}$/.test(inst.extensionId), `scaffold extension id ${inst.extensionId}`);
    const listed = await ok(client, 'extension_list', {});
    const entry = listed.extensions.find((e) => e.id === inst.extensionId);
    assert(entry && entry.enabled === true, 'scaffolded extension not enabled in list');
    const un = await ok(client, 'extension_uninstall', { extensionId: inst.extensionId });
    assert(un.uninstalled === true, 'scaffolded extension uninstall failed');
    return { createdFiles: r1.filesCreated, versionValidated: v.version, builtArtifacts: b.artifacts.length, installedId: inst.extensionId, uninstalled: un.uninstalled };
  });

  await test('C-lifecycle', 'extension_validate catches MV2 manifest, unsafe-eval CSP and missing icon; build blocks arbitrary shell/eval', async () => {
    const badDir = path.join(workDir, 'bad-manifest');
    fs.mkdirSync(path.join(badDir, 'icons'), { recursive: true });
    fs.writeFileSync(
      path.join(badDir, 'manifest.json'),
      JSON.stringify({
        manifest_version: 2,
        name: 'Bad',
        version: 'x.y',
        background: { scripts: ['sw.js'] },
        content_security_policy: "script-src 'self' 'unsafe-eval' https://evil.example;",
        icons: { '16': 'missing.png' },
      }),
    );
    fs.writeFileSync(path.join(badDir, 'sw.js'), 'console.log(1);');
    const vRes = await callTool(client, 'extension_validate', { directory: badDir });
    assert(!vRes.isError && vRes.sc?.ok === false && vRes.sc?.errors?.length >= 4, `expected validation errors report, got ${JSON.stringify(vRes.sc)}`);
    const v = vRes.sc;

    const badBuild = path.join(workDir, 'bad-build');
    await ok(client, 'extension_scaffold', { directory: badBuild, name: 'Bad Build' });
    fs.writeFileSync(
      path.join(badBuild, 'extension.dev.json'),
      JSON.stringify({ build: { command: 'cmd.exe', args: ['/c', 'echo injected'] } }),
    );
    const shellRes = await callTool(client, 'extension_build', { directory: badBuild });
    assert(shellRes.isError && shellRes.sc?.code === 'FORBIDDEN', `shell build not rejected: ${JSON.stringify(shellRes.sc)}`);
    fs.writeFileSync(
      path.join(badBuild, 'extension.dev.json'),
      JSON.stringify({ build: { command: 'node', args: ['-e', 'require("fs").writeFileSync("pwned","1")'] } }),
    );
    const evalRes = await callTool(client, 'extension_build', { directory: badBuild });
    assert(evalRes.isError && evalRes.sc?.code === 'FORBIDDEN', `node -e build not rejected: ${JSON.stringify(evalRes.sc)}`);
    assert(!fs.existsSync(path.join(badBuild, 'pwned')), 'inline code executed during build test');
    return { validatorErrors: v.errors, shellCode: shellRes.sc.code, evalCode: evalRes.sc.code };
  });

  await test('C-lifecycle', 'extension_validate source, extension_build restricted script and permission diff report', async () => {
    const sv = await ok(client, 'extension_validate', { directory: proj });
    assert(sv.ok === true && sv.errors.length === 0, `fixture source invalid: ${JSON.stringify(sv.errors)}`);
    const b1 = await ok(client, 'extension_build', { directory: proj }, 120000);
    assert(b1.ok && b1.exitCode === 0, `fixture build failed: ${JSON.stringify(b1).slice(0, 500)}`);
    assert(b1.permissionChanges && b1.permissionChanges.sourceVsBuildOutput, 'permissionChanges missing');

    fs.writeFileSync(path.join(proj, 'build-extra.json'), JSON.stringify({ permissions: ['contextMenus'] }));
    const b2 = await ok(client, 'extension_build', { directory: proj }, 120000);
    const added = b2.permissionChanges?.sourceVsBuildOutput?.addedPermissions || [];
    assert(added.includes('contextMenus'), `expected contextMenus added permission in ${JSON.stringify(b2.permissionChanges)}`);
    const cmpVal = await ok(client, 'extension_validate', { directory: path.join(proj, 'dist'), compareDirectory: proj });
    assert((cmpVal.permissionChanges?.addedPermissions || []).includes('contextMenus'), 'validate compareDirectory diff missing contextMenus');

    fs.rmSync(path.join(proj, 'build-extra.json'), { force: true });
    const b3 = await ok(client, 'extension_build', { directory: proj }, 120000);
    const removed = b3.permissionChanges?.sourceVsBuildOutput?.removedPermissions || [];
    return { sourcePermissions: sv.permissions, addedAfterExtra: added, removedAfterCleanup: removed };
  });

  await test('C-lifecycle', 'extension_package produces valid ZIP and unsigned default plus CRX3 only with explicit authorized key', async () => {
    const outDir = path.join(workDir, 'packages');
    fs.mkdirSync(outDir, { recursive: true });
    const zipPath = path.join(outDir, 'fixture-dist.zip');
    const p1 = await ok(client, 'extension_package', { directory: path.join(proj, 'dist'), outputPath: zipPath });
    assert(p1.signed === false && p1.crxPath === null, 'default package must be unsigned ZIP');
    assert(p1.fileCount >= 8 && p1.sizeBytes > 1000, `zip too small ${JSON.stringify(p1)}`);
    const zipCheck = execFileSync(
      'python',
      ['-c', 'import zipfile,sys; z=zipfile.ZipFile(sys.argv[1]); assert z.testzip() is None; assert "manifest.json" in z.namelist(); print(len(z.namelist()))', zipPath],
      { encoding: 'utf8' },
    ).trim();

    const keysDir = path.join(workDir, 'keys');
    fs.mkdirSync(keysDir, { recursive: true });
    const keyPath = path.join(keysDir, 'signing-key.pem');
    execFileSync('openssl', ['genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048', '-out', keyPath]);
    const p2 = await ok(client, 'extension_package', { directory: path.join(proj, 'dist'), signing: { privateKeyPath: keyPath } }, 60000);
    assert(p2.signed === true && p2.crxPath && fs.existsSync(p2.crxPath), 'CRX not generated with explicit key');
    const crxBuf = fs.readFileSync(p2.crxPath);
    assert(crxBuf.subarray(0, 4).toString('ascii') === 'Cr24', 'CRX magic mismatch');
    assert(crxBuf.readUInt32LE(4) === 3, 'CRX version must be 3');
    const hdrLen = crxBuf.readUInt32LE(8);
    const embeddedZip = crxBuf.subarray(12 + hdrLen);
    assert(embeddedZip.length === fs.statSync(p2.zipPath).size, 'CRX embedded ZIP length mismatch');

    const outsideKey = path.join(repoRoot, '.tmp-dev', `outside-key-${crypto.randomBytes(4).toString('hex')}.pem`);
    fs.mkdirSync(path.dirname(outsideKey), { recursive: true });
    fs.copyFileSync(keyPath, outsideKey);
    let outsideRejected = false;
    try {
      const bad = await callTool(client, 'extension_package', { directory: path.join(proj, 'dist'), signing: { privateKeyPath: outsideKey } });
      outsideRejected = bad.isError === true;
    } finally {
      fs.rmSync(outsideKey, { force: true });
    }
    assert(outsideRejected, 'CRX signing with key outside authorized dirs was not rejected');
    return { zipEntries: Number(zipCheck), zipSha256: p1.sha256, zipSize: p1.sizeBytes, crxId: p2.crxId, crxSize: p2.crxSizeBytes, outsideKeyRejected: outsideRejected };
  });

  await test('C-lifecycle', 'install, list, trigger_action, open_page popup/options, messages and storage with permission checks', async () => {
    const inst = await ok(client, 'extension_install_unpacked', { path: path.join(proj, 'dist') });
    fixtureId = inst.extensionId;
    ctx.fixtureId = fixtureId;
    ctx.fixturePath = path.join(proj, 'dist');
    assert(/^[a-p]{32}$/.test(fixtureId), `bad extensionId ${fixtureId}`);

    await waitFor(async () => {
      const l = await callTool(client, 'extension_list', {});
      const e = l.sc?.extensions?.find((x) => x.id === fixtureId);
      return e && e.enabled;
    }, { label: 'installed fixture enabled in list' });

    const listed = await ok(client, 'extension_list', {});
    const entry = listed.extensions.find((e) => e.id === fixtureId);
    assert(entry.name === 'ExtDevMcpFixture' && entry.version === '1.0.0', `unexpected extension info ${JSON.stringify(entry)}`);
    assert(Array.isArray(entry.targets) && entry.targets.length >= 1, 'extension_list has no recognizable targets');

    const trig = await ok(client, 'extension_trigger_action', { extensionId: fixtureId });
    assert(trig.triggered === true, 'trigger_action not triggered');
    assert(trig.popupOpened === true || (trig.extensionPageTargetsAfterTrigger || []).length >= 1, `triggerAction did not open popup page: ${JSON.stringify(trig)}`);
    // Close popup windows possibly opened by triggerAction to keep context assertions deterministic.
    for (const pt of trig.extensionPageTargetsAfterTrigger || []) {
      try {
        await browser.cdp.send('Target.closeTarget', { targetId: pt.targetId });
      } catch {
        // Already closed.
      }
    }
    await sleep(500);

    // Storage write/read/remove/clear with explicit confirmation.
    const w1 = await ok(client, 'extension_storage_write', {
      extensionId: fixtureId, storageArea: 'local', operation: 'set', values: { e2eKey: { answer: 42 } }, confirm: true,
    });
    const r1 = await ok(client, 'extension_storage_read', { extensionId: fixtureId, storageArea: 'local', keys: ['e2eKey'] });
    assert(r1.data.e2eKey?.answer === 42, `storage read mismatch ${JSON.stringify(r1.data)}`);
    const noConfirm = await callTool(client, 'extension_storage_write', {
      extensionId: fixtureId, storageArea: 'local', operation: 'clear', confirm: false,
    });
    assert(noConfirm.isError && noConfirm.sc?.code === 'FORBIDDEN', 'storage clear without confirm must be forbidden');
    const w2 = await ok(client, 'extension_storage_write', {
      extensionId: fixtureId, storageArea: 'local', operation: 'remove', keys: ['e2eKey'], confirm: true,
    });
    const r2 = await ok(client, 'extension_storage_read', { extensionId: fixtureId, storageArea: 'local', keys: ['e2eKey'] });
    assert(r2.data.e2eKey === undefined, 'removed key still present in storage');

    // Popup page opened and ping button clicked.
    const pop = await ok(client, 'extension_open_page', { extensionId: fixtureId, page: 'popup' });
    trackOpen(pop.targetId);
    const opt = await ok(client, 'extension_open_page', { extensionId: fixtureId, page: 'options' });
    trackOpen(opt.targetId);

    const popTargets = await ok(client, 'extension_list_targets', { extensionId: fixtureId });
    const popTarget = popTargets.targets.find((t) => t.targetId === pop.targetId);
    const optTarget = popTargets.targets.find((t) => t.targetId === opt.targetId);
    assert(popTarget && (popTarget.declaredPageRole === 'popup' || popTarget.kind === 'popup'), `popup classification ${JSON.stringify(popTarget)}`);
    assert(optTarget && (optTarget.declaredPageRole === 'options' || optTarget.kind === 'options'), `options classification ${JSON.stringify(optTarget)}`);

    await sleep(400);
    const clickRes = await ok(client, 'extension_evaluate', {
      targetId: pop.targetId,
      expression: "(async () => { document.getElementById('ping').click(); await new Promise(r => setTimeout(r, 600)); return { status: document.getElementById('popup-status').textContent, reply: document.getElementById('reply').textContent }; })()",
    });
    assert(clickRes.value?.status === 'popup-ready', `popup status ${JSON.stringify(clickRes.value)}`);
    assert((clickRes.value?.reply || '').includes('pong'), `popup button reply ${clickRes.value?.reply}`);

    const optEval = await ok(client, 'extension_evaluate', {
      targetId: opt.targetId,
      expression: '({ text: document.getElementById("options-status").textContent, hasApi: typeof chrome.storage.local.get })',
    });
    assert(optEval.value?.text === 'options-ready', `options eval ${JSON.stringify(optEval.value)}`);

    // Unauthorized extension storage write: load outside fixture via raw CDP (bypasses MCP auth only for test setup).
    const outsideCopy = path.join(repoRoot, '.tmp-dev', `unauthorized-ext-${crypto.randomBytes(4).toString('hex')}`);
    copyDir(fixtureSrc, outsideCopy);
    let unauthId = null;
    try {
      const rawLoad = await browser.cdp.send('Extensions.loadUnpacked', { path: outsideCopy });
      unauthId = rawLoad.id;
      const denied = await callTool(client, 'extension_storage_write', {
        extensionId: unauthId, storageArea: 'local', operation: 'set', values: { x: 1 }, confirm: true,
      });
      assert(denied.isError && denied.sc?.code === 'FORBIDDEN', `unauthorized extension storage write was not forbidden: ${JSON.stringify(denied.sc)}`);
    } finally {
      if (unauthId) {
        await ok(client, 'extension_uninstall', { extensionId: unauthId });
      }
      fs.rmSync(outsideCopy, { recursive: true, force: true });
    }

    return {
      extensionId: fixtureId,
      extensionName: entry.name,
      version: entry.version,
      actionTriggered: trig.triggered,
      popupStatus: clickRes.value.status,
      popupPingReplyReceived: true,
      optionsText: optEval.value.text,
      storageVerified: true,
      unauthorizedStorageWriteForbidden: true,
    };
  });

  await test('C-lifecycle', 'service worker console, exceptions, runtime/tab messages and open_page side_panel constraint', async () => {
    assert(fixtureId, 'fixture not installed');
    // Runtime message to SW.
    const pong = await ok(client, 'extension_send_message', {
      extensionId: fixtureId, kind: 'runtime', message: { type: 'ping' }, confirm: true,
    });
    assert(pong.response?.pong === true && pong.response?.from === 'service_worker', `ping response ${JSON.stringify(pong.response)}`);
    const noConfirmMsg = await callTool(client, 'extension_send_message', { extensionId: fixtureId, message: { type: 'ping' } });
    assert(noConfirmMsg.isError && noConfirmMsg.sc?.code === 'FORBIDDEN', 'send_message without confirm must fail');

    // Open side_panel HTML via tool and assert documented UI constraint is returned.
    const sp = await ok(client, 'extension_open_page', { extensionId: fixtureId, page: 'side_panel' });
    trackOpen(sp.targetId);
    assert(sp.uiConstraint && sp.uiConstraint.includes('user gesture'), 'side_panel uiConstraint missing');

    // Attempt real sidePanel.open() with CDP userGesture=true and record actual browser behavior.
    const spTargets = await ok(client, 'extension_list_targets', { extensionId: fixtureId });
    const swT = spTargets.targets.find((t) => t.kind === 'service_worker');
    let realSidePanel = { attempted: true, opened: false, detail: null };
    if (swT) {
      const openRes = await ok(client, 'extension_evaluate', {
        targetId: swT.targetId,
        expression: "(async () => { try { const w = await chrome.windows.getLastFocused(); await chrome.sidePanel.open({ windowId: w.id }); return { ok: true }; } catch (e) { return { ok: false, error: String(e) }; } })()",
      }).catch((e) => ({ isError: true, sc: { message: e.message } }));
      realSidePanel.detail = openRes.value || openRes.sc || openRes;
      if (openRes.value?.ok) {
        await sleep(800);
        const afterSp = await ok(client, 'extension_list_targets', { extensionId: fixtureId });
        realSidePanel.opened = afterSp.targets.some((t) => t.kind === 'side_panel');
      }
    }
    const spEval = await ok(client, 'extension_evaluate', {
      targetId: sp.targetId,
      expression: 'document.getElementById("sidepanel-status").textContent',
    });
    assert(spEval.value === 'sidepanel-ready', `sidepanel html eval ${JSON.stringify(spEval.value)}`);

    // Console filters.
    const lt = await ok(client, 'extension_list_targets', { extensionId: fixtureId });
    const swTarget = lt.targets.find((t) => t.kind === 'service_worker');
    await ok(client, 'extension_evaluate', {
      targetId: swTarget.targetId,
      expression: "console.warn('fixture-warn-tag'); console.error('fixture-error-tag'); 'logged'",
    });
    await sleep(300);
    const errs = await ok(client, 'extension_console_read', { extensionId: fixtureId, level: 'error', pageSize: 50 });
    assert(errs.entries.length > 0 && errs.entries.every((e) => e.level === 'error'), 'level=error console filter failed');
    assert(errs.entries.some((e) => e.text.includes('fixture-error-tag')), 'fixture-error-tag not in error console');
    const swOnly = await ok(client, 'extension_console_read', { extensionId: fixtureId, serviceWorkerOnly: true, pageSize: 200 });
    assert(swOnly.entries.every((e) => e.isServiceWorker), 'serviceWorkerOnly filter leaked non-SW console');
    const noSw = await ok(client, 'extension_console_read', { extensionId: fixtureId, includeServiceWorker: false, pageSize: 200 });
    assert(noSw.entries.every((e) => !e.isServiceWorker), 'includeServiceWorker=false leaked SW console');
    const page1 = await ok(client, 'extension_console_read', { extensionId: fixtureId, page: 1, pageSize: 2 });
    assert(page1.entries.length <= 2, 'console pageSize violated');

    // Uncaught exception and unhandled rejection.
    await ok(client, 'extension_send_message', { extensionId: fixtureId, message: { type: 'uncaught-error' }, confirm: true });
    await ok(client, 'extension_send_message', { extensionId: fixtureId, message: { type: 'unhandled-rejection' }, confirm: true });
    const exc = await waitFor(async () => {
      const r = await callTool(client, 'extension_exception_read', { extensionId: fixtureId, limit: 200 });
      const list = r.sc?.exceptions || [];
      const u = list.find((e) => (e.description || '').includes('fixture-uncaught-error-'));
      const rej = list.find((e) => (e.description || '').includes('fixture-unhandled-rejection-'));
      return u && rej ? { u, rej } : false;
    }, { timeoutMs: 10000, label: 'uncaught error and unhandled rejection captured' });
    assert(exc.u.stackFrames.length >= 1, 'uncaught exception stackFrames empty');

    return {
      pingResponseFrom: pong.response.from,
      sidePanelHtmlText: spEval.value,
      realSidePanelAttempt: realSidePanel,
      errorConsoleCount: errs.totalMatching,
      uncaughtExceptionCaptured: true,
      unhandledRejectionCaptured: true,
    };
  });

  await test('C-lifecycle', 'offscreen document context and content script isolated-world context + DOM mutation', async () => {
    const lt0 = await ok(client, 'extension_list_targets', { extensionId: fixtureId });
    const swT = lt0.targets.find((t) => t.kind === 'service_worker');
    const offCreate = await ok(client, 'extension_evaluate', {
      targetId: swT.targetId,
      expression: "(async () => { const has = await chrome.offscreen.hasDocument(); if (!has) await chrome.offscreen.createDocument({ url: 'offscreen.html', reasons: ['DOM_SCRAPING'], justification: 'e2e test' }); return 'offscreen-ready'; })()",
    });
    assert(offCreate.value === 'offscreen-ready', `offscreen create failed ${JSON.stringify(offCreate)}`);
    await sleep(800);

    const lt = await ok(client, 'extension_list_targets', { extensionId: fixtureId });
    const offTarget = lt.targets.find((t) => t.kind === 'offscreen_document');
    assert(offTarget, `offscreen_document kind missing in ${JSON.stringify(lt.targets.map((t) => ({ kind: t.kind, url: t.url, cdp: t.cdpTargetType })))}`);
    const offEval = await ok(client, 'extension_evaluate', {
      targetId: offTarget.targetId,
      expression: '({ text: document.getElementById("offscreen-status").textContent, title: document.title })',
    });
    assert(offEval.value?.text === 'offscreen-ready', `offscreen dom ${JSON.stringify(offEval.value)}`);
    // Offscreen network capture per target.
    const offNet = await ok(client, 'extension_network_start', { targetId: offTarget.targetId });
    await ok(client, 'extension_evaluate', {
      targetId: offTarget.targetId,
      expression: `fetch('${local.origin}/api/offscreen-from-doc?token=offscreen-secret-q').then(r => r.status)`,
    });
    await sleep(500);
    const offNetRead = await ok(client, 'extension_network_read', { captureId: offNet.captureId });
    await ok(client, 'extension_network_stop', { captureId: offNet.captureId });
    assert(offNetRead.requests.some((r) => r.url.includes('/api/offscreen-from-doc')), 'offscreen fetch not captured on offscreen target');
    assert(!JSON.stringify(offNetRead.requests).includes('offscreen-secret-q'), 'offscreen URL token leaked');

    // Host page with content script.
    const hostUrl = `${local.origin}/page`;
    const created = await browser.cdp.send('Target.createTarget', { url: hostUrl });
    const hostTargetId = trackOpen(created.targetId);
    await sleep(1500);
    const ltAll = await ok(client, 'extension_list_targets', {});
    const hostTarget = ltAll.targets.find((t) => t.targetId === hostTargetId);
    assert(hostTarget, 'host page target not listed');
    const csCtx = (hostTarget.contexts || []).find((c) => c.kind === 'content_script' && c.extensionId === fixtureId);
    const mainCtx = (hostTarget.contexts || []).find((c) => c.kind === 'main_world');
    assert(csCtx && csCtx.isIsolatedWorld && csCtx.separateCdpTarget === false, `content script context model wrong: ${JSON.stringify(hostTarget.contexts)}`);
    assert(mainCtx, 'main world context missing');

    const csEval = await ok(client, 'extension_evaluate', {
      targetId: hostTargetId,
      contextId: csCtx.contextId,
      expression: '({ marker: window.__csIsolatedMarker, domFlag: document.documentElement.getAttribute("data-fixture-cs"), runtimeId: chrome.runtime.id })',
    });
    assert(csEval.value?.marker?.startsWith('cs-isolated-') && csEval.value?.domFlag === 'loaded' && csEval.value?.runtimeId === fixtureId,
      `isolated context eval ${JSON.stringify(csEval.value)}`);
    const mainEval = await ok(client, 'extension_evaluate', {
      targetId: hostTargetId,
      contextId: mainCtx.contextId,
      expression: '({ leakedVar: window.__csIsolatedMarker === undefined ? null : window.__csIsolatedMarker, domFlag: document.documentElement.getAttribute("data-fixture-cs") })',
    });
    assert(mainEval.value?.leakedVar === null && mainEval.value?.domFlag === 'loaded', `main world saw isolated var ${JSON.stringify(mainEval.value)}`);

    // tabs.sendMessage into content script listener.
    const csPing = await ok(client, 'extension_send_message', {
      extensionId: fixtureId, kind: 'tab', urlPattern: `${local.origin}/*`, message: { type: 'cs-ping' }, confirm: true,
    });
    assert(csPing.response?.from === 'content-script' && csPing.response?.domFlag === 'loaded', `tabs.sendMessage response ${JSON.stringify(csPing.response)}`);

    // Page network capture catches content script fetch (not SW-only fetch).
    const pageNet = await ok(client, 'extension_network_start', { targetId: hostTargetId });
    const csFetch = await ok(client, 'extension_evaluate', {
      targetId: hostTargetId,
      contextId: csCtx.contextId,
      expression: `fetch('${local.origin}/api/content-script-fetch?token=cs-url-token-secret').then(r => r.text()).then(t => t.slice(0, 40))`,
    });
    await sleep(600);
    const pageNetRead = await ok(client, 'extension_network_read', { captureId: pageNet.captureId });
    await ok(client, 'extension_network_stop', { captureId: pageNet.captureId });
    assert(csFetch.value && pageNetRead.requests.some((r) => r.url.includes('/api/content-script-fetch')), 'content script fetch missing in page network capture');
    assert(!JSON.stringify(pageNetRead.requests).includes('cs-url-token-secret'), 'content script URL token not redacted');

    ctx.hostPageTargetId = hostTargetId;
    return {
      offscreenKind: offTarget.kind,
      offscreenCdpTargetType: offTarget.cdpTargetType,
      contentScriptContextId: csCtx.contextId,
      isolatedMarkerMatches: csEval.value.marker,
      mainWorldSeesMarker: mainEval.value.leakedVar,
      domMutatedForBoth: true,
      csPingFrom: csPing.response.from,
      csNetworkCapturedOnPage: true,
    };
  });

  await test('C-lifecycle', 'watch debounce, success auto-reload applies new version, failure keeps last good build and running extension', async () => {
    const wproj = path.join(workDir, 'watch-project');
    copyDir(fixtureSrc, wproj);
    fs.rmSync(path.join(wproj, 'dist'), { recursive: true, force: true });
    await ok(client, 'extension_build', { directory: wproj }, 120000);
    const winst = await ok(client, 'extension_install_unpacked', { path: path.join(wproj, 'dist') });
    const wid = winst.extensionId;
    let watchId = null;
    try {
      const ws = await ok(client, 'extension_watch_start', { directory: wproj, debounceMs: 350, autoReload: true, extensionId: wid });
      watchId = ws.watchId;

      const bgPath = path.join(wproj, 'background.js');
      const origBg = fs.readFileSync(bgPath, 'utf8');
      const manifestPath = path.join(wproj, 'manifest.json');
      const origManifestText = fs.readFileSync(manifestPath, 'utf8');

      // Three rapid writes 70ms apart should coalesce via debounce into <= 2 builds.
      fs.appendFileSync(bgPath, '\n// debounce-a\n');
      await sleep(70);
      fs.appendFileSync(bgPath, '\n// debounce-b\n');
      await sleep(70);
      fs.appendFileSync(bgPath, '\n// debounce-c\n');

      await waitFor(async () => {
        const l = await ok(client, 'extension_watch_list', {});
        const w = l.watches.find((x) => x.watchId === watchId);
        return w && w.buildCount >= 1 && w.lastBuildOk === true;
      }, { timeoutMs: 25000, label: 'first watch build ok' });
      await sleep(1500);
      const afterBurst = await ok(client, 'extension_watch_list', {});
      const wAfterBurst = afterBurst.watches.find((x) => x.watchId === watchId);
      assert(wAfterBurst.buildCount <= 2, `debounce failed: 3 rapid writes caused ${wAfterBurst.buildCount} builds`);

      // Successful change bumping manifest version to 1.0.1 -> auto reload -> version visible in Extensions.getExtensions.
      const m1 = JSON.parse(origManifestText);
      m1.version = '1.0.1';
      fs.writeFileSync(manifestPath, JSON.stringify(m1, null, 2));
      const burstBuildCount = wAfterBurst.buildCount;
      await waitFor(async () => {
        const l = await callTool(client, 'extension_list', {});
        const e = l.sc?.extensions?.find((x) => x.id === wid);
        if (!(e && e.version === '1.0.1' && e.enabled)) return false;
        const wl = await callTool(client, 'extension_watch_list', {});
        const w = wl.sc?.watches?.find((x) => x.watchId === watchId);
        return w && w.buildCount > burstBuildCount && w.lastBuildOk === true && w.reloadCount >= 1;
      }, { timeoutMs: 30000, label: 'auto reload applied version 1.0.1 and watch counters updated' });
      const wAfterGood = (await ok(client, 'extension_watch_list', {})).watches.find((x) => x.watchId === watchId);
      assert(wAfterGood.reloadCount >= 1 && wAfterGood.lastBuildOk === true, 'watch reloadCount not incremented');

      const pingAfterReload = await ok(client, 'extension_send_message', {
        extensionId: wid, message: { type: 'ping' }, confirm: true,
      });
      assert(pingAfterReload.response?.pong === true, 'extension SW did not respond after watch reload');

      // Broken JS build -> watch records real error, reloadCount unchanged, dist intact, extension still working.
      const distBgBefore = fs.readFileSync(path.join(wproj, 'dist', 'background.js'), 'utf8');
      const reloadsBeforeFail = wAfterGood.reloadCount;
      fs.writeFileSync(bgPath, origBg + '\nfunction broken( {\n');
      await waitFor(async () => {
        const l = await ok(client, 'extension_watch_list', {});
        const w = l.watches.find((x) => x.watchId === watchId);
        return w && w.lastBuildOk === false;
      }, { timeoutMs: 25000, label: 'watch failure state recorded' });
      await sleep(1200);
      const wFail = (await ok(client, 'extension_watch_list', {})).watches.find((x) => x.watchId === watchId);
      assert(wFail.lastBuildOk === false && !!wFail.lastError, `watch lastError missing ${JSON.stringify(wFail)}`);
      assert(wFail.reloadCount === reloadsBeforeFail, `failed build triggered reload (${wFail.reloadCount} != ${reloadsBeforeFail})`);
      const distBgAfter = fs.readFileSync(path.join(wproj, 'dist', 'background.js'), 'utf8');
      assert(distBgAfter === distBgBefore, 'failed build modified last good dist/background.js');
      const stillWorks = await ok(client, 'extension_send_message', { extensionId: wid, message: { type: 'ping' }, confirm: true });
      assert(stillWorks.response?.pong === true, 'extension broken after failed build');

      // Recovery.
      fs.writeFileSync(bgPath, origBg + '\n// recovered\n');
      const m2 = JSON.parse(origManifestText);
      m2.version = '1.0.2';
      fs.writeFileSync(manifestPath, JSON.stringify(m2, null, 2));
      await waitFor(async () => {
        const l = await callTool(client, 'extension_list', {});
        const e = l.sc?.extensions?.find((x) => x.id === wid);
        if (!(e && e.version === '1.0.2')) return false;
        const wl = await callTool(client, 'extension_watch_list', {});
        const w = wl.sc?.watches?.find((x) => x.watchId === watchId);
        return w && w.lastBuildOk === true && w.buildCount > wFail.buildCount;
      }, { timeoutMs: 30000, label: 'watch recovered to version 1.0.2' });

      const stopped = await ok(client, 'extension_watch_stop', { watchId });
      assert(stopped.stopped === true, 'watch_stop failed');
      watchId = null;
      return {
        debounceBuildsForThreeWrites: wAfterBurst.buildCount,
        versionAfterAutoReload: '1.0.1',
        failedBuildLastErrorSample: String(wFail.lastError).slice(0, 160),
        lastGoodDistPreservedOnFailure: true,
        extensionStillWorkingOnFailedBuild: true,
        versionAfterRecovery: '1.0.2',
      };
    } finally {
      if (watchId) {
        await callTool(client, 'extension_watch_stop', { watchId }).catch(() => {});
      }
      await callTool(client, 'extension_uninstall', { extensionId: wid }).catch(() => {});
    }
  });

  await test('C-lifecycle', 'extension_reload keeps extension ID and updates worker session; cleanup installed fixture and pages', async () => {
    const rel = await ok(client, 'extension_reload', { extensionId: fixtureId });
    assert(rel.ok === true && rel.extensionId === fixtureId, `reload failed ${JSON.stringify(rel)}`);
    const afterList = await ok(client, 'extension_list', {});
    const entry = afterList.extensions.find((e) => e.id === fixtureId);
    assert(entry && entry.enabled === true, 'extension missing or disabled after extension_reload');
    const pong = await ok(client, 'extension_send_message', { extensionId: fixtureId, message: { type: 'ping' }, confirm: true });
    assert(pong.response?.pong === true, 'extension did not respond after reload');

    // Uninstall main fixture and verify absent, close pages opened in lifecycle suite.
    const un = await ok(client, 'extension_uninstall', { extensionId: fixtureId });
    assert(un.uninstalled === true, 'fixture uninstall failed');
    const listAfter = await ok(client, 'extension_list', {});
    assert(!listAfter.extensions.some((e) => e.id === fixtureId), 'uninstalled fixture still in extension_list');
    for (const tid of openedTargets) {
      try {
        await browser.cdp.send('Target.closeTarget', { targetId: tid });
      } catch {
        // Already closed.
      }
    }
    openedTargets = [];
    return { reloadedMethod: rel.method, newTargetCount: (rel.newTargetIds || []).length, pongAfterReload: true, uninstalledVerified: true };
  });
}
