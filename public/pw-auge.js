// Passwortfelder: Auge-Symbol rechts zeigt/verbirgt die Eingabe.
(function () {
  function bauen(inp) {
    if (inp.dataset.pwAuge) return; inp.dataset.pwAuge = '1';
    var wrap = document.createElement('span'); wrap.className = 'pw-wrap';
    inp.parentNode.insertBefore(wrap, inp); wrap.appendChild(inp);
    var b = document.createElement('button'); b.type = 'button'; b.className = 'pw-auge';
    b.setAttribute('aria-label', 'Passwort anzeigen'); b.setAttribute('aria-pressed', 'false'); b.textContent = '👁';
    b.addEventListener('click', function () {
      var zeigen = inp.type === 'password'; inp.type = zeigen ? 'text' : 'password';
      b.setAttribute('aria-pressed', zeigen ? 'true' : 'false');
      b.setAttribute('aria-label', zeigen ? 'Passwort verbergen' : 'Passwort anzeigen');
    });
    wrap.appendChild(b);
  }
  function alle() { document.querySelectorAll('input[type="password"]').forEach(bauen); }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', alle); else alle();
})();
