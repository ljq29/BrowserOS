const BOOT_ID = crypto.randomUUID();
const STARTED_AT = Date.now();

console.log('fixture-sw-boot', BOOT_ID);

chrome.runtime.onInstalled.addListener(() => {
  console.log('fixture-on-installed');
  chrome.storage.local.set({ installedByFixture: true });
});

chrome.runtime.onStartup.addListener(() => {
  console.log('fixture-on-startup');
});

try {
  chrome.alarms.create('fixture-heartbeat', { periodInMinutes: 0.5 });
} catch (e) {
  console.warn('fixture-alarm-create-failed', String(e));
}
chrome.alarms.onAlarm.addListener((alarm) => {
  console.log('fixture-alarm-fired', alarm && alarm.name);
});

chrome.storage.local.set({ lastBootId: BOOT_ID, lastBootAt: STARTED_AT });

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || typeof msg !== 'object') return false;
  if (msg.type === 'ping') {
    sendResponse({ pong: true, bootId: BOOT_ID, from: 'service_worker', startedAt: STARTED_AT });
    return false;
  }
  if (msg.type === 'background-fetch') {
    const target = String(msg.url || '') + (String(msg.url || '').includes('?') ? '&' : '?') + 'tag=sw&token=query-secret-in-url-12345';
    fetch(target, {
      headers: {
        Authorization: 'Bearer fixture-sw-secret-token',
        'X-Api-Key': 'fixture-api-key-secret',
        'X-Fixture-Marker': 'sw-fetch',
      },
    })
      .then(async (r) => ({
        ok: r.ok,
        status: r.status,
        marker: 'sw-fetch',
        body: await r.text(),
      }))
      .then(sendResponse, (err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  }
  if (msg.type === 'uncaught-error') {
    sendResponse({ scheduled: true, kind: 'uncaught-error' });
    setTimeout(() => {
      throw new Error('fixture-uncaught-error-' + Date.now());
    }, 25);
    return false;
  }
  if (msg.type === 'unhandled-rejection') {
    sendResponse({ scheduled: true, kind: 'unhandled-rejection' });
    setTimeout(() => {
      Promise.reject(new Error('fixture-unhandled-rejection-' + Date.now()));
    }, 25);
    return false;
  }
  if (msg.type === 'slow-async') {
    setTimeout(() => {
      try {
        sendResponse({ done: true, afterMs: msg.delayMs || 10000 });
      } catch (_) {
        // Context torn down before timer fired.
      }
    }, msg.delayMs || 10000);
    return true;
  }
  return false;
});

self.addEventListener('unhandledrejection', (event) => {
  console.log('fixture-saw-unhandledrejection');
});
