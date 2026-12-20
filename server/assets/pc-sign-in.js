(function () {
  var el = document.getElementById('pc-sign-in');
  if (!el || !window.fetch) return;
  var d = el.dataset, root = document.documentElement, done = false;
  function fail() {
    if (done) return;
    done = true;
    if (d.fallback) location.replace(d.fallback);
    else root.classList.remove('pc-trying');
  }
  root.classList.add('pc-trying');
  // A refusal comes back at once; this only caps a PC host that never answers.
  var ctl = window.AbortController ? new AbortController() : null;
  var timer = ctl ? setTimeout(function () { ctl.abort(); }, 5000) : 0;
  fetch(d.codeUrl, { credentials: 'include', cache: 'no-store', signal: ctl ? ctl.signal : undefined })
    .then(function (r) { if (!r.ok) throw new Error('no code'); return r.json(); })
    .then(function (b) {
      clearTimeout(timer);
      var body = { code: b.code, callbackURL: d.callbackUrl };
      return fetch(d.redeemUrl, {
        method: 'POST', credentials: 'same-origin',
        headers: { 'content-type': 'application/json' }, body: JSON.stringify(body)
      });
    })
    .then(function (r) { if (!r.ok) throw new Error('not redeemed'); return r.json(); })
    .then(function (b) {
      if (!b || typeof b.url !== 'string') throw new Error('nowhere to go');
      done = true;
      location.replace(b.url);
    })
    .catch(fail);
})();
