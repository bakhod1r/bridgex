// Classic (non-module) script loaded in <head>: applies the saved theme before first paint.
(function () {
  try {
    var t = localStorage.getItem('bx-theme');
    if (t === 'light' || t === 'dark') document.documentElement.setAttribute('data-theme', t);
  } catch (e) { /* storage blocked: follow the system theme */ }
})();
