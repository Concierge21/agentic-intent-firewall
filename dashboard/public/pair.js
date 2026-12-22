// Pairing page for a remote device. The only script an unpaired device can load. The session it receives is an HttpOnly cookie.
(function () {
  var f = document.getElementById('pair'), code = document.getElementById('code'), msg = document.getElementById('msg'), b = f.querySelector('button');
  code.focus();
  f.addEventListener('submit', function (e) {
    e.preventDefault(); b.disabled = true; msg.className = ''; msg.textContent = '';
    fetch('/host/api/pair', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ code: code.value }), credentials: 'same-origin', cache: 'no-store' })
      .then(function (r) { return r.json(); })
      .then(function (j) { if (j.ok) { location.replace('/'); return; } throw new Error(j.error && j.error.message || 'Pairing did not work.'); })
      .catch(function (x) { msg.className = 'banner err'; msg.textContent = x instanceof TypeError ? 'The host computer does not answer.' : x.message; b.disabled = false; code.value = ''; code.focus(); });
  });
})();
