'use strict';
// Verwaltungsseite der Server-Freigaben. Alle Prüfungen passieren auf dem Server.
(function () {
  const $ = id => document.getElementById(id);
  let st = null; let pfad = ''; let teilPfad = ''; let eintraege = [];
  function el(tag, props, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) { if (k === 'class') n.className = v; else if (k === 'text') n.textContent = v; else if (k.startsWith('on')) n.addEventListener(k.slice(2), v); else n.setAttribute(k, v); }
    for (const kid of kids.flat()) if (kid != null) n.append(kid);
    return n;
  }
  async function api(url, { method = 'GET', body, form } = {}) {
    const init = { method, headers: { 'X-Requested-With': 'ftp-webpage' }, credentials: 'same-origin', cache: 'no-store' };
    if (body !== undefined) { init.headers['Content-Type'] = 'application/json'; init.body = JSON.stringify(body); }
    if (form) init.body = form;
    const r = await fetch('/api/server' + url, init);
    const d = await r.json().catch(() => ({}));
    if (r.status === 401) { location.href = '/'; }
    if (!r.ok) throw new Error(d.error || `Fehler ${r.status}`);
    return d;
  }
  let uhr;
  function melde(text, art = 'ok') { const m = $('meldung'); m.textContent = text; m.className = `meldung ${art}`; m.hidden = false; clearTimeout(uhr); uhr = setTimeout(() => { m.hidden = true; }, art === 'ok' ? 4000 : 9000); }
  const tue = fn => async (...a) => { try { await fn(...a); } catch (err) { melde(err.message, 'fehler'); } };
  const gr = b => { if (b == null) return ''; const e = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0; while (b >= 1024 && i < 4) { b /= 1024; i += 1; } return `${i ? b.toFixed(1).replace('.', ',') : b} ${e[i]}`; };
  const zeit = ms => new Date(ms).toLocaleString('de-DE', { dateStyle: 'short', timeStyle: 'short' });
  async function kopiere(text) { try { await navigator.clipboard.writeText(text); melde('Kopiert.'); } catch { window.prompt('Kopieren:', text); } }
  const linkVon = token => `${st.einstellungen.adresse || `http://${location.hostname}:${st.externPort}`}/${token}`;

  // ---------- Status ----------
  async function ladeStatus() {
    st = await api('/status');
    const h = $('hinweise'); h.textContent = '';
    const hinweis = (...t) => h.append(el('div', { class: 'hinweis' }, ...t));
    if (!st.vorhanden) hinweis('Noch kein Server-Ordner eingebunden. In Unraid den Container bearbeiten und unter „Server-Freigaben“ den Ordner eintragen, den du hier nutzen möchtest, zum Beispiel ', el('code', { text: '/mnt/user/Medien' }), '. Für mehrere Ordner je einen weiteren Pfad mit Container-Pfad ', el('code', { text: `${st.ordner}/<Name>` }), ' anlegen.');
    else {
      if (!st.externPort) hinweis('Der Außenzugang ist abgeschaltet (EXTERN_PORT=0).');
      if (!st.einstellungen.aktiv) hinweis('Der Außenzugang ist ausgeschaltet. Alle Links zeigen eine leere Seite.');
      if (!st.einstellungen.adresse.startsWith('https:')) hinweis('Für Empfänger außerhalb des Heimnetzes fehlt noch die öffentliche HTTPS-Adresse (Reiter „Außenzugang“). Bis dahin funktionieren die Links nur im Heimnetz.');
      else if (!st.vertrautProxy) hinweis('TRUST_PROXY ist nicht gesetzt. Zugriffe über einen Reverse-Proxy werden abgewiesen, weil die App die echte Adresse nicht kennt.');
    }
    if (!st.totp) hinweis('Für dein Konto ist keine 2FA eingerichtet. Von außerhalb des Heimnetzes sind die Server-Ordner deshalb gesperrt.');
    const frei = st.freigaben.filter(f => f.gesperrtBis);
    $('sperre').hidden = !(st.bereich || frei.length || st.adressen.length);
    $('sperreTitel').textContent = st.bereich ? `Außenzugang gesperrt bis ${zeit(st.bereich.bis)}` : frei.length ? `${frei.length} Freigabe(n) vorübergehend gesperrt` : `${st.adressen.length} Adresse(n) gesperrt`;
    $('sperreText').textContent = st.bereich ? st.bereich.grund : frei.length ? `${frei.map(f => f.name).join(', ')}: zweite Verbindung` : 'Der Außenzugang ist für alle anderen offen.';
    $('aktiv').checked = st.einstellungen.aktiv; $('adresse').value = st.einstellungen.adresse;
    $('portText').textContent = st.externPort ? `Im Reverse-Proxy diese Adresse auf den Außenzugang des Containers leiten (Container-Port ${st.externPort}), nicht auf die normale Weboberfläche. Von außen ist dann nur die Empfängerseite erreichbar, keine Anmeldung. Im Container TRUST_PROXY=true setzen.` : '';
    zeigeFreigaben(); zeigeAdressen();
  }
  function zeigeAdressen() {
    const b = $('adressen'); b.textContent = '';
    if (!st.adressen.length) return b.append(el('p', { class: 'klein', text: 'Keine.' }));
    for (const a of st.adressen) b.append(el('div', { class: 'zeile-frei' }, el('span', { class: 'meta', text: `${a.ip} · bis ${zeit(a.bis)}` }), el('button', { class: 'knopf klein', type: 'button', text: 'Freigeben', onclick: tue(async () => { await api('/entsperren', { method: 'POST', body: { ip: a.ip } }); await ladeStatus(); }) })));
  }
  function zeigeFreigaben() {
    const b = $('freigaben'); b.textContent = '';
    if (!st.freigaben.length) return b.append(el('div', { class: 'leer' }, el('strong', { text: 'Noch keine Freigaben' }), 'Im Reiter „Ordner“ bei einem Ordner oder einer Datei „Freigeben“ wählen.'));
    for (const f of st.freigaben) {
      const text = f.gesperrtBis ? `gesperrt bis ${zeit(f.gesperrtBis)}` : f.verbunden ? `verbunden: ${f.verbunden}` : { aktiv: 'aktiv', abgelaufen: 'abgelaufen', ruht: 'ruht (Konto gesperrt)', widerrufen: 'widerrufen' }[f.status];
      const akt = el('div', { class: 'zeilen-aktionen' });
      if (f.token) akt.append(el('button', { class: 'knopf klein', type: 'button', text: 'Link kopieren', onclick: () => kopiere(linkVon(f.token)) }));
      if (f.verbunden) akt.append(el('button', { class: 'knopf klein', type: 'button', text: 'Trennen', onclick: tue(async () => { await api('/trennen', { method: 'POST', body: { id: f.id } }); await ladeStatus(); }) }));
      if (f.status === 'aktiv') akt.append(el('button', { class: 'knopf klein gefahr', type: 'button', text: 'Widerrufen', onclick: tue(async () => { if (!window.confirm(`Freigabe „${f.name}“ widerrufen? Laufende Downloads brechen ab.`)) return; await api(`/freigaben/${f.id}`, { method: 'DELETE' }); melde('Freigabe widerrufen.'); await ladeStatus(); }) }));
      b.append(el('div', { class: 'zeile-frei' }, el('div', {}, el('div', { class: 'umbruch', text: f.pfad }), el('span', { class: 'meta', text: `${text} · bis ${zeit(f.ablauf)}` })), akt));
    }
    return undefined;
  }

  // ---------- Ordner ----------
  function krumen() {
    const n = $('krumen'); n.textContent = ''; const t = pfad ? pfad.split('/') : [];
    const mk = (text, p, letzte) => (letzte ? el('span', { text, 'aria-current': 'page' }) : el('a', { href: `#/${p.split('/').map(encodeURIComponent).join('/')}`, text }));
    n.append(mk('Server', '', !t.length));
    t.forEach((x, i) => n.append(el('span', { class: 'trenner', text: '/', 'aria-hidden': 'true' }), mk(x, t.slice(0, i + 1).join('/'), i === t.length - 1)));
    for (const id of ['teilen', 'neu', 'hoch']) $(id).hidden = !pfad;
  }
  async function ladeListe() {
    try { pfad = decodeURIComponent(location.hash.replace(/^#\/?/, '')); } catch { pfad = ''; }
    const l = $('liste'); l.textContent = '';
    krumen();
    if (!st || !st.vorhanden) return l.append(el('div', { class: 'leer' }, el('strong', { text: 'Kein Server-Ordner eingebunden' }), 'Siehe Hinweis oben.'));
    const ziel = pfad; const d = await api(`/liste?pfad=${encodeURIComponent(ziel)}`);
    if (ziel !== pfad) return undefined;
    l.textContent = '';
    if (!d.items.length) return l.append(el('div', { class: 'leer' }, el('strong', { text: 'Dieser Ordner ist leer' })));
    for (const i of d.items) {
      const o = i.type === 'directory';
      const url = o ? `#/${i.path.split('/').map(encodeURIComponent).join('/')}` : `/api/server/datei?pfad=${encodeURIComponent(i.path)}`;
      l.append(el('div', { class: 'zeile-frei' },
        el('div', { class: 'umbruch' }, el('a', o ? { href: url, text: `📁 ${i.name}` } : { href: url, text: i.name, download: i.name }), el('div', { class: 'meta', text: `${o ? '' : gr(i.size) + ' · '}${zeit(i.mtime)}` })),
        el('div', { class: 'zeilen-aktionen' }, el('button', { class: 'knopf klein', type: 'button', text: 'Freigeben', 'aria-label': `${i.name} freigeben`, onclick: () => teile(i.path) }))));
    }
    return undefined;
  }
  $('hoch').addEventListener('click', () => $('wahl').click());
  $('wahl').addEventListener('change', async e => {
    const dateien = [...e.target.files]; e.target.value = ''; const ziel = pfad; const f = $('fortschritt'); f.hidden = false; let ok = 0;
    for (const d of dateien) {
      f.textContent = `Lade hoch (${ok + 1} von ${dateien.length}): ${d.name}`;
      const form = new FormData(); form.append('files', d, d.name);
      try { if (d.size > st.maxUploadMb * 1048576) throw new Error(`zu groß (höchstens ${st.maxUploadMb} MB)`); await api(`/hochladen?pfad=${encodeURIComponent(ziel)}`, { method: 'POST', form }); ok += 1; } catch (err) { melde(`${d.name}: ${err.message}`, 'fehler'); }
    }
    f.hidden = true; if (ok) { if (ok === dateien.length) melde(`${ok} Datei(en) hochgeladen.`); await tue(ladeListe)(); }
  });
  $('neu').addEventListener('click', tue(async () => { const name = window.prompt('Name des neuen Ordners:'); if (!name) return; await api('/ordner', { method: 'POST', body: { pfad, name } }); melde('Ordner angelegt.'); await ladeListe(); }));

  // ---------- Freigeben ----------
  function teile(p) { teilPfad = p; $('teilPfad').textContent = p; $('teilPw').value = ''; $('teilFehler').hidden = true; $('teilErgebnis').hidden = true; $('teilEingabe').hidden = false; $('teilLos').hidden = false; $('teilDlg').showModal(); }
  $('teilen').addEventListener('click', () => teile(pfad));
  $('teilZu').addEventListener('click', () => $('teilDlg').close());
  $('teilDlg').addEventListener('close', () => { $('ergPw').value = ''; $('teilPw').value = ''; });
  document.querySelectorAll('[data-kopie]').forEach(b => b.addEventListener('click', () => kopiere($(b.dataset.kopie).value)));
  $('teilForm').addEventListener('submit', async e => {
    e.preventDefault(); $('teilFehler').hidden = true;
    if ($('teilLos').hidden) return;
    try {
      const d = await api('/freigaben', { method: 'POST', body: { pfad: teilPfad, tage: Number($('teilTage').value), passwort: $('teilPw').value } });
      $('ergLink').value = linkVon(d.token); $('ergPw').value = d.passwort; $('teilErgebnis').hidden = false; $('teilEingabe').hidden = true; $('teilLos').hidden = true;
      $('teilErgebnis').scrollIntoView({ block: 'nearest' });
      await ladeStatus();
    } catch (err) { $('teilFehler').textContent = err.message; $('teilFehler').hidden = false; }
  });

  // ---------- Protokoll ----------
  const NAME = { seite: 'Link aufgerufen', offen: 'Geöffnet', falsch: 'Falsches Passwort', liste: 'Ordner', datei: 'Download', 'datei-ende': 'Download', ende: 'Beendet', verweigert: 'Verweigert', 'sperre-bereich': 'SPERRE Außenzugang', 'sperre-freigabe': 'SPERRE Freigabe', 'sperre-adresse': 'SPERRE Adresse', blockiert: 'Blockiert', unbekannt: 'Unbekannt', umgebung: 'Abgewiesen' };
  const WICHTIG = new Set(['falsch', 'verweigert', 'sperre-bereich', 'sperre-freigabe', 'sperre-adresse', 'blockiert', 'umgebung', 'admin-abgelehnt']);
  const ZUGRIFF = new Set(['offen', 'liste', 'datei', 'datei-ende', 'ende']);
  function zeigeProtokoll() {
    const f = $('filter').value; const b = $('protokoll'); b.textContent = '';
    const l = eintraege.filter(e => !f || (f === 'wichtig' ? WICHTIG.has(e.art) : f === 'zugriff' ? ZUGRIFF.has(e.art) : e.art.startsWith('admin')));
    if (!l.length) b.append(el('tr', {}, el('td', { colspan: '4', text: 'Keine Einträge.' })));
    for (const e of l) b.append(el('tr', { class: WICHTIG.has(e.art) ? 'wichtig' : '' }, el('td', { text: zeit(e.t) }), el('td', {}, el('b', { text: NAME[e.art] || 'Administrator' }), el('div', { class: 'klein', text: e.text + (e.n ? ` (${e.n} weitere in dieser Minute)` : '') })), el('td', { title: e.ua || '', text: e.wer ? `${e.wer} (${e.ip})` : e.ip }), el('td', { text: e.freigabe ? e.freigabe.name : '' })));
  }
  const ladeProtokoll = async () => { eintraege = (await api('/protokoll')).eintraege; zeigeProtokoll(); };
  $('filter').addEventListener('change', zeigeProtokoll);
  $('neuLaden').addEventListener('click', tue(ladeProtokoll));

  // ---------- Außenzugang ----------
  $('aufheben').addEventListener('click', tue(async () => { await api('/entsperren', { method: 'POST', body: {} }); melde('Alle Sperren aufgehoben.'); await ladeStatus(); }));
  $('aktiv').addEventListener('change', tue(async () => { await api('/einstellungen', { method: 'PUT', body: { aktiv: $('aktiv').checked } }); await ladeStatus(); }));
  $('adresseForm').addEventListener('submit', tue(async e => { e.preventDefault(); await api('/einstellungen', { method: 'PUT', body: { adresse: $('adresse').value.trim() } }); melde('Gespeichert.'); await ladeStatus(); }));

  document.querySelectorAll('[data-reiter]').forEach(b => b.addEventListener('click', tue(async () => {
    document.querySelectorAll('[data-reiter]').forEach(x => { x.setAttribute('aria-pressed', String(x === b)); $(`r-${x.dataset.reiter}`).hidden = x !== b; });
    await ladeStatus(); if (b.dataset.reiter === 'protokoll') await ladeProtokoll();
  })));
  window.addEventListener('hashchange', tue(ladeListe));
  tue(async () => { await ladeStatus(); await ladeListe(); })();
})();
