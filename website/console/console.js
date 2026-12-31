// The console tour: full-page pictures of every console page, with the console's own top bar and
// sub-bars clickable on the picture. shots/pages.json comes from tools/website-shots.py.
(function () {
  var root = document.documentElement;
  var frame = document.getElementById("ui-frame");
  var img = document.getElementById("ui-img");
  var spots = document.getElementById("ui-spots");
  var pick = document.getElementById("ui-pick");
  var title = document.getElementById("ui-title");
  var pages = null;

  function dark() {
    return root.dataset.theme ? root.dataset.theme === "dark"
                              : matchMedia("(prefers-color-scheme: dark)").matches;
  }

  function show() {
    if (!pages) return;
    var id = decodeURIComponent(location.hash.slice(1)) || "status";
    if (!pages[id]) id = "status";
    var p = pages[id], scheme = dark() ? "dark" : "light", h = p.h[scheme] || p.h.light;
    img.src = "shots/" + id + (scheme === "dark" ? "-dark" : "") + ".webp";
    img.width = p.w; img.height = h;
    img.alt = "The console's " + p.title + " page";
    frame.style.aspectRatio = p.w + " / " + h;
    title.textContent = p.title;
    pick.value = id;
    spots.textContent = "";
    p.links.forEach(function (l) {
      var a = document.createElement("a");
      a.href = "#" + l.to;
      a.title = l.label;
      a.setAttribute("aria-label", l.label);
      a.style.left = (100 * l.x / p.w) + "%";
      a.style.top = (100 * l.y / h) + "%";
      a.style.width = (100 * l.w / p.w) + "%";
      a.style.height = (100 * l.h / h) + "%";
      if (l.hover) {
        // the link as the console draws it under the mouse, taken from the console itself
        var hi = document.createElement("img");
        hi.src = "shots/hover/" + l.hover + (scheme === "dark" ? "-dark" : "") + ".webp";
        hi.alt = "";
        a.appendChild(hi);
      }
      spots.appendChild(a);
    });
  }

  function fill() {
    // Group the pages the way the console does: each top-bar entry, the sub-bar under it, and an entry's tabs after it.
    var top = pages.status.links.filter(function (l) { return !l.sub && !l.tab; });
    var placed = {};
    top.forEach(function (t) {
      var g = document.createElement("optgroup");
      g.label = t.label;
      var members = [t.to];
      pages[t.to].links.filter(function (l) { return l.sub; }).forEach(function (l) {
        members.push(l.to);
        pages[l.to].links.filter(function (tab) { return tab.tab; }).forEach(function (tab) { members.push(tab.to); });
      });
      members.forEach(function (id) {
        if (placed[id] || !pages[id]) return;
        placed[id] = true;
        g.appendChild(new Option(pages[id].title, id));
      });
      pick.appendChild(g);
    });
    var rest = Object.keys(pages).filter(function (id) { return !placed[id]; });
    if (rest.length) {
      var g = document.createElement("optgroup");
      g.label = "More";
      rest.forEach(function (id) { g.appendChild(new Option(pages[id].title, id)); });
      pick.appendChild(g);
    }
  }

  pick.addEventListener("change", function () { location.hash = pick.value; });
  window.addEventListener("hashchange", function () {
    show();
    // every move starts at the top of the page, whatever the picture's height
    window.scrollTo({ top: 0, behavior: "instant" });
  });
  document.addEventListener("themechange", show);
  matchMedia("(prefers-color-scheme: dark)").addEventListener("change", show);

  fetch("shots/pages.json").then(function (r) { return r.json(); }).then(function (data) {
    pages = data;
    fill();
    show();
  });
})();
