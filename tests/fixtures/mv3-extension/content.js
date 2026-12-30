window.__csIsolatedMarker = 'cs-isolated-' + Math.random().toString(36).slice(2, 10);
document.documentElement.setAttribute('data-fixture-cs', 'loaded');
console.log('fixture-content-script-loaded', location.pathname);

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || typeof msg !== 'object') return false;
  if (msg.type === 'cs-ping') {
    sendResponse({
      from: 'content-script',
      domFlag: document.documentElement.getAttribute('data-fixture-cs'),
      isolatedMarker: window.__csIsolatedMarker,
      href: location.href,
    });
    return false;
  }
  if (msg.type === 'cs-fetch') {
    fetch(String(msg.url || ''), {
      headers: { Authorization: 'Bearer content-secret-token', 'X-Fixture-Marker': 'cs-fetch' },
    })
      .then(async (r) => ({ status: r.status, body: await r.text() }))
      .then(sendResponse, (err) => sendResponse({ error: String(err) }));
    return true;
  }
  return false;
});
