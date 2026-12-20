// Läuft vor dem Rendern (kein Aufblitzen des falschen Designs).
(function () {
  var t = 'auto';
  try { t = localStorage.getItem('theme') || 'auto'; } catch (e) { /* gesperrt */ }
  if (t === 'light' || t === 'dark' || t === 'sand' || t === 'moos') document.documentElement.setAttribute('data-theme', t);
})();
