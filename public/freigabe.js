'use strict';
// Empfängerseite einer privaten Freigabe. Alle Prüfungen passieren auf dem Server; diese Seite zeigt nur an.
(function () {
  const H = { 'X-Requested-With': 'ftp-webpage' };
  const token = decodeURIComponent(location.pathname.replace(/^\/s\//, '').replace(/\/+$/, ''));
  const base = `/api/s/${encodeURIComponent(token)}`;
  const $ = id => document.getElementById(id);
  const state = { info: null, dir: '' };

  function el(tag, props, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) {
      if (k === 'class') n.className = v; else if (k === 'text') n.textContent = v; else if (k.startsWith('on')) n.addEventListener(k.slice(2), v); else n.setAttribute(k, v);
    }
    for (const kid of kids.flat()) if (kid != null) n.append(kid);
    return n;
  }
  function melde(text, kind) {
    const m = $('meldung'); m.textContent = text; m.className = kind === 'fehler' ? 'meldung fehler' : 'meldung'; m.hidden = false;
    clearTimeout(melde._t); melde._t = setTimeout(() => { m.hidden = true; }, 4000);
  }
  function zeige(id) { ['sperrkarte', 'pwkarte', 'inhaltkarte'].forEach(k => { $(k).hidden = k !== id; }); }
  async function api(url, opts = {}) {
    const init = { method: opts.method || 'GET', headers: { ...H }, credentials: 'same-origin', cache: 'no-store' };
    if (opts.body !== undefined) { init.headers['Content-Type'] = 'application/json'; init.body = JSON.stringify(opts.body); }
    if (opts.form) init.body = opts.form;
    const res = await fetch(url, init);
    let data = null; try { data = await res.json(); } catch { /* leer */ }
    if (!res.ok) { const e = new Error((data && data.error) || `Fehler ${res.status}`); e.status = res.status; e.data = data; throw e; }
    return data;
  }
  function fmtSize(n) { if (n == null) return ''; if (n < 1024) return `${n} B`; if (n < 1048576) return `${(n / 1024).toFixed(1).replace('.', ',')} KB`; return n < 1073741824 ? `${(n / 1048576).toFixed(1).replace('.', ',')} MB` : `${(n / 1073741824).toFixed(2).replace('.', ',')} GB`; }
  const bedeutung = { download: 'Herunterladen', upload: 'Hochladen', both: 'Herunterladen und Hochladen' };

  async function start() {
    try { state.info = await api(`${base}/info`); } catch (err) {
      if (err.status === 404) return zeige('sperrkarte');
      return zeige('sperrkarte');
    }
    const i = state.info;
    if (i.gesperrtBis && Date.now() < i.gesperrtBis) return sperrePasswort(i);
    if (!i.entsperrt) return zeigePasswort(i);
    return zeigeInhalt(i);
  }

  function sperrePasswort(i) {
    $('pwTitel').textContent = 'Passwort eingeben';
    $('pwInfo').textContent = 'Diese Freigabe ist wegen mehrerer Fehlversuche vorübergehend gesperrt. Bitte später erneut versuchen.';
    $('pwForm').hidden = true;
    zeige('pwkarte');
  }

  function zeigePasswort(i) {
    $('pwForm').hidden = false;
    $('pwTitel').textContent = 'Passwort eingeben';
    $('pwInfo').textContent = `${bedeutung[i.modus] || ''} · gültig bis ${new Date(i.ablauf).toLocaleString('de-DE')}`;
    zeige('pwkarte');
    $('pwFeld').focus();
  }

  $('pwForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    $('pwFehler').hidden = true;
    try {
      await api(`${base}/entsperren`, { method: 'POST', body: { passwort: $('pwFeld').value } });
      $('pwFeld').value = '';
      state.info = await api(`${base}/info`);
      zeigeInhalt(state.info);
    } catch (err) {
      if (err.status === 404) return zeige('sperrkarte');
      if (err.status === 429) { $('pwForm').hidden = true; $('pwInfo').textContent = err.message; return; }
      $('pwFehler').textContent = err.message; $('pwFehler').hidden = false; $('pwFeld').select();
    }
  });

  function zeigeInhalt(i) {
    zeige('inhaltkarte');
    $('inhaltTitel').textContent = i.name;
    $('inhaltInfo').textContent = `${bedeutung[i.modus] || ''} · gültig bis ${new Date(i.ablauf).toLocaleString('de-DE')}`;
    const kannLaden = i.modus !== 'upload';
    const kannHochladen = i.modus !== 'download' && i.art === 'ordner';
    $('downloadBereich').hidden = !kannLaden;
    $('uploadBereich').hidden = !kannHochladen;
    $('upInfo').textContent = kannLaden ? 'Dateien landen im geöffneten Ordner. Löschen ist nicht möglich.' : 'Dateien landen im Ordner der Freigabe. Du kannst sie danach nicht mehr einsehen oder löschen.';
    if (kannLaden) ladeListe('');
    else $('frgKrumen').textContent = '';
  }

  function renderKrumen() {
    const nav = $('frgKrumen'); nav.textContent = '';
    if (state.info.art === 'datei') return;
    const teile = state.dir ? state.dir.split('/') : [];
    const knopf = (text, pfad) => el('a', { href: '#', text, onclick: (e) => { e.preventDefault(); ladeListe(pfad); } });
    nav.append(knopf(state.info.name, ''));
    teile.forEach((t, idx) => { nav.append(el('span', { class: 'trenner', text: '/', 'aria-hidden': 'true' }), knopf(t, teile.slice(0, idx + 1).join('/'))); });
  }

  async function ladeListe(dir) {
    state.dir = dir;
    const box = $('frgListe'); box.textContent = '';
    try {
      const q = state.info.art === 'datei' ? '' : `?dir=${encodeURIComponent(dir)}`;
      const d = await api(`${base}/liste${q}`);
      renderKrumen();
      if (!d.items.length) { box.append(el('div', { class: 'leer', text: 'Keine Dateien in dieser Freigabe.' })); return; }
      const sortiert = d.items.slice().sort((a, b) => (a.type === b.type ? a.name.localeCompare(b.name, 'de', { numeric: true }) : a.type === 'directory' ? -1 : 1));
      for (const it of sortiert) {
        const isDir = it.type === 'directory';
        const rel = it.path;
        const name = isDir
          ? el('a', { href: '#', text: it.name, onclick: (e) => { e.preventDefault(); ladeListe(rel); } })
          : el('a', { href: `${base}/datei?pfad=${encodeURIComponent(rel)}`, text: it.name, download: it.name });
        box.append(el('div', { class: 'zeile' },
          el('div', { class: 'name' }, name),
          el('span', { class: 'meta groesse', text: isDir ? '' : fmtSize(it.size) }),
          el('span'), el('span'), el('span')));
      }
    } catch (err) {
      if (err.status === 401) return zeigePasswort(state.info);
      if (err.status === 404) return zeige('sperrkarte');
      melde(err.message, 'fehler');
    }
  }

  $('upKnopf').addEventListener('click', async () => {
    $('upFehler').hidden = true; $('upOk').hidden = true;
    const dateien = $('upFeld').files;
    if (!dateien || !dateien.length) { $('upFehler').textContent = 'Bitte zuerst Dateien auswählen.'; $('upFehler').hidden = false; return; }
    const form = new FormData();
    for (const f of dateien) form.append('files', f, f.name);
    $('upKnopf').disabled = true; $('upKnopf').textContent = 'Wird hochgeladen …';
    try {
      const d = await api(`${base}/hochladen?dir=${encodeURIComponent(state.dir)}`, { method: 'POST', form });
      $('upFeld').value = '';
      $('upOk').textContent = `${d.files.length} Datei(en) hochgeladen.`; $('upOk').hidden = false;
      if (state.info.modus === 'both') ladeListe(state.dir);
    } catch (err) {
      if (err.status === 401) return zeigePasswort(state.info);
      $('upFehler').textContent = err.message; $('upFehler').hidden = false;
    } finally { $('upKnopf').disabled = false; $('upKnopf').textContent = 'Hochladen'; }
  });

  start();
})();
