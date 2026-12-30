console.log('fixture-popup-loaded');
document.getElementById('popup-status').textContent = 'popup-ready';
window.__popupContext = 'popup-dom';

document.getElementById('ping').addEventListener('click', () => {
  chrome.runtime.sendMessage({ type: 'ping' }, (resp) => {
    document.getElementById('reply').textContent = JSON.stringify(resp || null);
  });
});
