console.log('fixture-offscreen-loaded');

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || typeof msg !== 'object') return false;
  if (msg.type === 'offscreen-ping') {
    sendResponse({ from: 'offscreen-document', href: location.href });
    return false;
  }
  if (msg.type === 'offscreen-fetch') {
    fetch(String(msg.url || ''), {
      headers: { Authorization: 'Bearer offscreen-secret-token' },
    })
      .then(async (r) => ({ status: r.status, body: await r.text() }))
      .then(sendResponse, (err) => sendResponse({ error: String(err) }));
    return true;
  }
  return false;
});
