// The landing page of swirlgate.org. No framework: one class for the reveal, one scroll effect, one pointer light.
// Without this file the whole page is visible and still; with "reduce motion" on, nothing moves.
document.documentElement.classList.add('js');
document.addEventListener('DOMContentLoaded', function(){
  var reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
  var els = document.querySelectorAll('.reveal');
  if (!('IntersectionObserver' in window) || reduce) { els.forEach(function(e){e.classList.add('in')}); }
  else {
    var io = new IntersectionObserver(function(es){ es.forEach(function(x){ if (x.isIntersecting){ x.target.classList.add('in'); io.unobserve(x.target); } }); }, {rootMargin:'0px 0px -8% 0px', threshold:.08});
    els.forEach(function(e){ io.observe(e); });
  }
  if (reduce) return;
  // the hero screen stands up as it scrolls into view
  var scr = document.getElementById('screen'), tick = false, base = matchMedia('(max-width:900px)').matches ? 8 : 14;
  function place(){
    tick = false;
    var r = scr.getBoundingClientRect(), vh = innerHeight;
    var t = Math.min(1, Math.max(0, (vh - r.top) / (vh * .85)));
    scr.style.setProperty('--tilt', (base * (1 - t)).toFixed(2) + 'deg');
    scr.style.setProperty('--lift', (-18 * t).toFixed(1) + 'px');
  }
  addEventListener('scroll', function(){ if (!tick){ tick = true; requestAnimationFrame(place); } }, {passive:true});
  addEventListener('resize', place); place();
  // a soft light follows the pointer inside a card
  document.querySelectorAll('.card').forEach(function(c){
    c.addEventListener('pointermove', function(e){ var r = c.getBoundingClientRect(); c.style.setProperty('--mx', (e.clientX - r.left) + 'px'); c.style.setProperty('--my', (e.clientY - r.top) + 'px'); });
  });
});
