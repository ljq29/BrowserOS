console.log('fixture-options-loaded');
document.getElementById('options-status').textContent = 'options-ready';
chrome.storage.local.get(null, (items) => {
  window.__optionsStorageCount = Object.keys(items || {}).length;
});
