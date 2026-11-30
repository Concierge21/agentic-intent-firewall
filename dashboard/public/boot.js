// Boot helper (external file so the strict CSP needs no inline script). Removes the loading screen once the app
// module has run, and shows a plain-text message if it fails to start. Never uses innerHTML.
(function () {
  function bootEl() { return document.getElementById('boot'); }
  window.addEventListener('error', function (e) {
    var b = bootEl(); if (!b) return;
    while (b.firstChild) b.removeChild(b.firstChild);
    var box = document.createElement('div'); box.className = 'boot-error';
    box.textContent = 'Failed to start the dashboard: ' + String(e && e.message || 'unknown error');
    b.appendChild(box);
  });
  window.addEventListener('aif:ready', function () { var b = bootEl(); if (b) b.remove(); });
})();
