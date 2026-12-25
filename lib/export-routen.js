// Fertige Express-Routen für den Standard „Export, Verschlüsselung, 2FA“ (AppFactory 3.19). CommonJS, abhängigkeitsfrei
// (außer dem übergebenen express). Eigene, in sich geschlossene Seiten unter <basis> (Standard /admin/export); das Aussehen
// kommt aus <basis>/stil.css, das Verhalten aus <basis>/skript.js (CSP-tauglich: keine Inline-Skripte oder -Stile).
'use strict';
const ev = require('./export-verschluesselung');

const E = (t) => String(t == null ? '' : t).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

const CSS = `:root{color-scheme:light dark;--bg:#f6f7f9;--card:#fff;--ink:#1d2330;--mut:#5b6475;--acc:#1f6feb;--err:#b3261e;--errbg:#fdecea;--ok:#1b6e3c;--line:#d8dce3}
@media(prefers-color-scheme:dark){:root{--bg:#14171c;--card:#1d222a;--ink:#e8ebf0;--mut:#9aa3b2;--acc:#6ea8ff;--err:#ff9189;--errbg:#3a1d1b;--ok:#7bd29a;--line:#323a46}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,sans-serif}
main{max-width:46rem;margin:0 auto;padding:1rem}.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:1.1rem;margin:0 0 1rem}
h1{font-size:1.4rem;margin:.2rem 0 .8rem}h2{font-size:1.1rem;margin:1.1rem 0 .4rem}.mut{color:var(--mut);font-size:.92rem}
.hinweis{border-left:4px solid var(--err);background:var(--errbg);color:var(--err);padding:.6rem .8rem;border-radius:4px;margin:.6rem 0}.hinweis.ok{border-color:var(--ok);color:var(--ok);background:transparent}
label{display:block;margin:.7rem 0 .25rem;font-weight:600}input,textarea{width:100%;padding:.65rem;font:inherit;color:inherit;background:var(--bg);border:1px solid var(--line);border-radius:8px;min-height:44px}
button,.knopf{display:inline-block;min-height:44px;padding:.6rem 1rem;margin:.6rem .4rem 0 0;font:inherit;font-weight:600;border:1px solid var(--acc);background:var(--acc);color:#fff;border-radius:8px;cursor:pointer;text-decoration:none}
button.zweit,.knopf.zweit{background:transparent;color:var(--acc)}
code{display:block;font:1.25rem/1.5 ui-monospace,monospace;word-break:break-all;padding:.7rem;background:var(--bg);border:1px solid var(--line);border-radius:8px;user-select:all}
ol.woerter{columns:3;column-gap:1.5rem;padding-left:1.8rem;font-size:1.15rem;line-height:2}@media(max-width:600px){ol.woerter{columns:2}}
@media print{.nodruck,button,form{display:none!important}body{background:#fff;color:#000}}`;
const JS = `document.querySelectorAll('[data-print]').forEach(function(b){b.addEventListener('click',function(){window.print()})});
document.querySelectorAll('[data-copy]').forEach(function(b){b.addEventListener('click',function(){var e=document.getElementById(b.getAttribute('data-copy'));if(e&&navigator.clipboard)navigator.clipboard.writeText(e.textContent).then(function(){b.textContent='Kopiert'})})});`;

/**
 * opts:
 *  app, express, requireAdmin (Middleware), appName, version,
 *  basis = '/admin/export', zurueck = '/' (Link zurück zur App),
 *  lade(): Datensatz|null (async erlaubt), speichere(datensatz): void (async erlaubt),
 *  benutzer(req): Name für das Protokoll, hat2fa(req): bool, pruefe2fa(req, code): bool (async erlaubt),
 *  eintraege(req): Iterable/AsyncIterable der ZIP-Einträge, audit(req, aktion, ok): void,
 *  zusatzFelder(req): optional, HTML mit versteckten Feldern (z. B. CSRF-Token) für jedes Formular
 *  nachEinrichtung(): optional (z. B. neue Sicherung erzeugen)
 */
function registriere(o) {
  const basis = o.basis || '/admin/export';
  const zurueck = o.zurueck || '/';
  const wartend = new Map();
  const fehlversuche = new Map();
  const sperre = (req) => { const k = o.benutzer(req); const e = fehlversuche.get(k); return !!e && Date.now() < e.bis && e.n >= 8; };
  const fehl = (req) => { const k = o.benutzer(req); const e = fehlversuche.get(k); if (!e || Date.now() > e.bis) fehlversuche.set(k, { n: 1, bis: Date.now() + 600000 }); else e.n += 1; };
  const ok = (req) => fehlversuche.delete(o.benutzer(req));
  const seite = (res, status, titel, html) => {
    res.status(status).set('Cache-Control', 'no-store').type('html').send(`<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex"><title>${E(titel)} · ${E(o.appName)}</title><link rel="stylesheet" href="${basis}/stil.css"><script src="${basis}/skript.js" defer></script></head><body><main>${html}</main></body></html>`);
  };
  const fehlerSeite = (res, status, text) => seite(res, status, 'Hinweis', `<div class="card"><p class="hinweis" role="alert">${E(text)}</p><p><a class="knopf zweit" href="${basis}">Zurück</a></p></div>`);
  const ff = (req) => (o.zusatzFelder ? o.zusatzFelder(req) : '');
  const form = o.express.urlencoded({ extended: false, limit: '20kb' });
  const code2fa = (tfa) => (tfa ? '<label for="c">2FA-Code (oder Wiederherstellungscode)</label><input id="c" name="code" inputmode="numeric" autocomplete="one-time-code" required>' : '');
  const pruefe = async (req) => !(await o.hat2fa(req)) || !!(await o.pruefe2fa(req, req.body && req.body.code));

  o.app.get(basis + '/stil.css', (req, res) => res.type('css').set('Cache-Control', 'public, max-age=3600').send(CSS));
  o.app.get(basis + '/skript.js', (req, res) => res.type('js').set('Cache-Control', 'public, max-age=3600').send(JS));

  o.app.get(basis, o.requireAdmin, async (req, res) => {
    const ds = await o.lade();
    const tfa = await o.hat2fa(req);
    if (!ds) {
      return seite(res, 200, 'Export und Schlüssel', `<div class="card"><h1>Export und Schlüssel</h1>
        <p class="hinweis" role="status"><strong>Noch nicht eingerichtet.</strong> Ohne Schlüssel gibt es keinen verschlüsselten Export.</p>
        <p>Beim Einrichten erhältst du einen <strong>Entschlüsselungsschlüssel</strong> (das Passwort der Export-Datei) und <strong>12 Wiederherstellungs-Wörter</strong>. Beides wird nur einmal angezeigt; bitte ausdrucken und getrennt vom Server aufbewahren. Der Hersteller hat keine Kopie.</p>
        <form method="post" action="${basis}/start">${ff(req)}<button type="submit">Schlüssel einrichten</button></form>
        <p><a href="${zurueck}">Zurück zur App</a></p></div>`);
    }
    seite(res, 200, 'Export und Schlüssel', `<div class="card"><h1>Export und Schlüssel</h1>
      <h2>Alles exportieren (ZIP, AES-256)</h2>
      <p class="mut">Alle Daten und Dateien, strukturiert (CSV und JSON, Dateien im Original), ohne Sperren. Das Passwort der Datei ist dein Entschlüsselungsschlüssel. Öffnen mit 7-Zip, WinZip, Keka oder The Unarchiver.</p>
      <form method="post" action="${basis}/download">${ff(req)}<label for="s">Entschlüsselungsschlüssel</label><input id="s" type="password" name="schluessel" required autocomplete="off" spellcheck="false">${code2fa(tfa)}
      <button type="submit">Export herunterladen</button></form>
      <h2>Schlüssel vergessen?</h2>
      <form method="post" action="${basis}/wiederherstellen">${ff(req)}<label for="w">Die 12 Wiederherstellungs-Wörter</label><textarea id="w" name="woerter" rows="2" required autocomplete="off" spellcheck="false"></textarea>${code2fa(tfa).replace('id="c"', 'id="c2"').replace('for="c"', 'for="c2"')}
      <button type="submit" class="zweit">Schlüssel anzeigen</button><button type="submit" class="zweit" formaction="${basis}/erneuern">Neuen Schlüssel setzen (alte Exporte bleiben nur mit dem alten Schlüssel lesbar)</button></form>
      <p class="mut">Sind Schlüssel <em>und</em> Wörter verloren, ist eine alte Exportdatei nicht mehr zu öffnen; aus dem laufenden System geht ein neuer Export jederzeit. Der Hersteller hat keine Kopie und keine Hintertür.</p>
      <p><a href="${zurueck}">Zurück zur App</a></p></div>`);
  });

  const zeigeSchluessel = (req, res, titel, schluessel, woerter, bestaetigen) => seite(res, 200, titel, `<div class="card"><h1>${E(titel)}</h1>
    <p class="hinweis" role="alert"><strong>Nur jetzt sichtbar.</strong> Bitte ausdrucken oder abschreiben und getrennt vom Server aufbewahren.</p>
    <h2>Entschlüsselungsschlüssel</h2><code id="k">${E(schluessel)}</code><button type="button" class="zweit nodruck" data-copy="k">Kopieren</button>
    ${woerter ? `<h2>Wiederherstellungs-Wörter</h2><ol class="woerter">${woerter.map((w) => `<li>${E(w)}</li>`).join('')}</ol><p class="mut">Mit den 12 Wörtern lässt sich der Schlüssel zurückholen oder neu setzen. Das Programm erzeugt sie zufällig, selbst ausgedachte Wörter wären zu leicht zu erraten.</p>` : ''}
    <button type="button" class="zweit nodruck" data-print>Drucken</button>
    ${bestaetigen ? `<form method="post" action="${basis}/bestaetigen">${ff(req)}<h2>Abschreiben bestätigen</h2><label for="b">Gib die 12 Wörter zur Kontrolle noch einmal ein</label><textarea id="b" name="woerter" rows="3" required autocomplete="off" spellcheck="false"></textarea><button type="submit">Bestätigen und einrichten</button></form>` : `<p><a class="knopf nodruck" href="${basis}">Fertig</a></p>`}</div>`);

  o.app.post(basis + '/start', form, o.requireAdmin, async (req, res) => {
    if (await o.lade()) return fehlerSeite(res, 409, 'Der Schlüssel ist bereits eingerichtet.');
    const e = ev.einrichten();
    wartend.set(o.benutzer(req), { ...e, bis: Date.now() + 900000 });
    zeigeSchluessel(req, res, 'Schlüssel einrichten', e.schluessel, e.wortfolge, true);
  });
  o.app.post(basis + '/bestaetigen', form, o.requireAdmin, async (req, res) => {
    if (await o.lade()) return fehlerSeite(res, 409, 'Der Schlüssel ist bereits eingerichtet.');
    const w = wartend.get(o.benutzer(req));
    if (!w || Date.now() > w.bis) { wartend.delete(o.benutzer(req)); return fehlerSeite(res, 400, 'Die Einrichtung ist abgelaufen. Bitte neu starten.'); }
    const n = ev.normalisiereWortfolge(req.body.woerter);
    if (!n || n.join(' ') !== w.wortfolge.join(' ')) return fehlerSeite(res, 400, 'Die Wörter stimmen nicht mit der Anzeige überein. Bitte die Einrichtung neu starten (es wird ein neuer Schlüssel erzeugt).');
    wartend.delete(o.benutzer(req));
    await o.speichere(w.datensatz);
    o.audit(req, 'export-schluessel-eingerichtet', true);
    if (o.nachEinrichtung) { try { await o.nachEinrichtung(); } catch (e) { console.error('[export] Nacharbeit:', e.message); } }
    res.redirect(basis);
  });
  o.app.post(basis + '/download', form, o.requireAdmin, async (req, res) => {
    if (sperre(req)) return fehlerSeite(res, 429, 'Zu viele Fehlversuche. Bitte in einigen Minuten erneut versuchen.');
    const ds = await o.lade();
    if (!ds) return fehlerSeite(res, 409, 'Der Schlüssel ist noch nicht eingerichtet.');
    const schluessel = String(req.body.schluessel || '');
    if (!(await pruefe(req)) || !ev.pruefeSchluessel(ds, schluessel)) { fehl(req); o.audit(req, 'export', false); return fehlerSeite(res, 403, 'Schlüssel oder 2FA-Code stimmt nicht.'); }
    ok(req);
    o.audit(req, 'export', true);
    res.set({ 'Content-Type': 'application/zip', 'Content-Disposition': `attachment; filename="${o.appName.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-export-${new Date().toISOString().slice(0, 10)}.zip"`, 'Cache-Control': 'no-store' });
    try { await ev.zipSchreibe(await o.eintraege(req), ev.normalisiereSchluessel(schluessel), res); } catch (e) { console.error('[export]', e.message); res.destroy(); }
  });
  o.app.post(basis + '/wiederherstellen', form, o.requireAdmin, async (req, res) => {
    if (sperre(req)) return fehlerSeite(res, 429, 'Zu viele Fehlversuche. Bitte in einigen Minuten erneut versuchen.');
    const k = (await pruefe(req)) ? ev.wiederherstelle(await o.lade(), req.body.woerter) : null;
    if (!k) { fehl(req); o.audit(req, 'export-schluessel-zeigen', false); return fehlerSeite(res, 403, 'Die Wörter oder der 2FA-Code stimmen nicht.'); }
    ok(req); o.audit(req, 'export-schluessel-zeigen', true);
    zeigeSchluessel(req, res, 'Dein Entschlüsselungsschlüssel', k, null, false);
  });
  o.app.post(basis + '/erneuern', form, o.requireAdmin, async (req, res) => {
    if (sperre(req)) return fehlerSeite(res, 429, 'Zu viele Fehlversuche. Bitte in einigen Minuten erneut versuchen.');
    const n = (await pruefe(req)) ? ev.erneuereSchluessel(await o.lade(), req.body.woerter) : null;
    if (!n) { fehl(req); o.audit(req, 'export-schluessel-erneuert', false); return fehlerSeite(res, 403, 'Die Wörter oder der 2FA-Code stimmen nicht.'); }
    ok(req);
    await o.speichere(n.datensatz);
    o.audit(req, 'export-schluessel-erneuert', true);
    zeigeSchluessel(req, res, 'Neuer Entschlüsselungsschlüssel', n.schluessel, null, false);
  });
}

/** Dauerhafter 2FA-Hinweis (HTML) für Seiten oder als Text für Oberflächen. */
const HINWEIS_2FA = 'Zwei-Faktor-Anmeldung ist noch nicht eingerichtet. Ohne sie genügt ein gestohlenes oder erratenes Passwort für den Zugriff auf deine Daten. Die Verantwortung für den Schutz der Daten liegt bei dir als Betreiber bzw. Nutzer.';

module.exports = { registriere, HINWEIS_2FA, CSS, JS };
