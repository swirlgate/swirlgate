// Light/dark: the system decides until the reader picks one with the header button; the pick is
// kept in localStorage. Loaded in <head> so the page never flashes the other theme.
(function () {
  var root = document.documentElement, key = "swirlgate-theme";
  var saved = null;
  try { saved = localStorage.getItem(key); } catch (e) {}
  if (saved === "light" || saved === "dark") root.dataset.theme = saved;
  function current() {
    return root.dataset.theme || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
  }
  document.addEventListener("DOMContentLoaded", function () {
    var b = document.querySelector(".theme-toggle");
    if (!b) return;
    b.hidden = false;
    b.addEventListener("click", function () {
      var next = current() === "dark" ? "light" : "dark";
      root.dataset.theme = next;
      try { localStorage.setItem(key, next); } catch (e) {}
      document.dispatchEvent(new CustomEvent("themechange"));
    });
  });
})();
