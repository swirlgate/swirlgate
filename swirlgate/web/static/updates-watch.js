/* Follows a running upgrade on System -> Updates.
   The upgrade restarts the console under itself for a few seconds to half a minute. A page that reloads
   by meta refresh and lands in that gap stays on the browser's error page; this script keeps asking for
   the page instead, carries on through refused connections, and reloads when the page says the run has
   ended (<meta name="swirlgate-upgrade" content="idle">). "unknown" (the root helper not up yet) and any
   page that does not say are not the end. A redirect (a session that ended) reloads at once, so the browser
   shows the sign-in page; an error status reloads after one more interval (the console may be half up), so
   the browser shows the error rather than a stale "running". */
(function () {
  var note = document.getElementById("upgrade-watch");
  var text = document.getElementById("upgrade-watch-text");
  if (!note || !text || !window.fetch) { return; }
  var up = text.textContent;
  var down = note.getAttribute("data-down") || up;
  var every = 4000;
  function show(s) { if (text.textContent !== s) { text.textContent = s; } }
  function poll() {
    fetch(location.pathname, {credentials: "same-origin", cache: "no-store", redirect: "manual"})
      .then(function (r) {
        if (r.type === "opaqueredirect") { location.reload(); return null; }
        if (!r.ok) { setTimeout(function () { location.reload(); }, every); return null; }
        return r.text();
      })
      .then(function (html) {
        if (html === null) { return; }
        var m = /name="swirlgate-upgrade" content="(\w+)"/.exec(html);
        if (m && m[1] === "idle") { location.reload(); return; }
        show(up);
        setTimeout(poll, every);
      })
      .catch(function () { show(down); setTimeout(poll, every); });
  }
  setTimeout(poll, every);
}());
