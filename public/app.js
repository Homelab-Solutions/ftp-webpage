'use strict';
(function () {
  const $ = id => document.getElementById(id);
  const H = { 'X-Requested-With': 'ftp-webpage' };
  const state = { user: null, anon: true, maxMb: 500, maxFiles: 20, dir: '', items: [], sort: 'name', desc: false };

  // ---------- Hilfen ----------
  function el(tag, props, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) {
      if (k === 'class') n.className = v; else if (k === 'text') n.textContent = v; else if (k.startsWith('on')) n.addEventListener(k.slice(2), v); else n.setAttribute(k, v);
    }
    for (const kid of kids.flat()) if (kid != null) n.append(kid);
    return n;
  }
  const ICON = {
    ordner: 'M3 6a2 2 0 0 1 2-2h4.2a2 2 0 0 1 1.5.7L12 6h7a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z',
    datei: 'M6 2h8l6 6v12a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2zm7 1.5V9h5.5z',
  };
  function icon(kind) {
    const s = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    s.setAttribute('viewBox', '0 0 24 24'); s.setAttribute('class', 'ico' + (kind === 'ordner' ? ' ordner' : '')); s.setAttribute('aria-hidden', 'true');
    const p = document.createElementNS('http://www.w3.org/2000/svg', 'path');
    p.setAttribute('d', ICON[kind]); p.setAttribute('fill', 'currentColor'); s.append(p);
    return s;
  }
  const fmtSize = b => (b == null ? '' : b < 1024 ? `${b} B` : b < 1048576 ? `${(b / 1024).toFixed(1)} KB` : b < 1073741824 ? `${(b / 1048576).toFixed(1)} MB` : `${(b / 1073741824).toFixed(2)} GB`).replace('.', ',');
  const fmtDate = ms => new Date(ms).toLocaleString('de-DE', { dateStyle: 'medium', timeStyle: 'short' });
  const encPath = p => p.split('/').map(encodeURIComponent).join('/');
  const downloadUrl = p => `/download/${encPath(p)}`;

  async function api(url, opts = {}) {
    const init = { method: opts.method || 'GET', headers: { ...H }, credentials: 'same-origin' };
    if (opts.body !== undefined) { init.headers['Content-Type'] = 'application/json'; init.body = JSON.stringify(opts.body); }
    const res = await fetch(url, init);
    let data = {};
    try { data = await res.json(); } catch { /* leer */ }
    if (!res.ok) { const e = new Error(data.error || `Fehler ${res.status}`); e.status = res.status; throw e; }
    return data;
  }
  let msgTimer;
  function melde(text, kind = 'ok') {
    const m = $('meldung');
    m.textContent = text; m.className = `meldung ${kind}`; m.hidden = false;
    clearTimeout(msgTimer);
    msgTimer = setTimeout(() => { m.hidden = true; }, kind === 'ok' ? 4000 : 9000);
  }
  function zeigeFehler(id, text) { const p = $(id); p.textContent = text || ''; p.hidden = !text; }

  // ---------- Design ----------
  const sel = $('themeSelect');
  try { sel.value = localStorage.getItem('theme') || 'auto'; } catch { /* gesperrt */ }
  sel.addEventListener('change', () => {
    const v = sel.value;
    if (v === 'auto') document.documentElement.removeAttribute('data-theme'); else document.documentElement.setAttribute('data-theme', v);
    try { localStorage.setItem('theme', v); } catch { /* gesperrt */ }
  });

  // ---------- Sitzung ----------
  async function ladeSitzung() {
    const s = await api('/api/session');
    Object.assign(state, { user: s.user, erstzugang: !!s.erstzugang, registration: !!s.registration, regMax: s.registrationMax, require2fa: !!s.require2fa, anon: s.anonymousDownload, maxMb: s.maxUploadMb, maxFiles: s.maxFiles });
    const u = state.user;
    $('kontoMenue').hidden = !u;
    if (u) { $('userChip').textContent = ''; $('userChip').append(el('b', { text: u.username }), ` · ${u.role === 'admin' ? 'Administrator' : 'Benutzer'}`); $('kontoMenue').open = false; }
    $('loginBtn').hidden = !!u; $('logoutBtn').hidden = !u; $('pwBtn').hidden = !u; $('tfaBtn').hidden = !u;
    $('adminBtn').hidden = !(u && u.role === 'admin'); $('serverBtn').hidden = $('adminBtn').hidden;
    $('uploadBtn').hidden = !u; $('mkdirBtn').hidden = !u; $('freigabeBtn').hidden = !u;
    const h = $('hinweis');
    if (!u) {
      h.hidden = false;
      h.textContent = state.anon ? 'Du bist nicht angemeldet. Herunterladen ist ohne Anmeldung möglich, Hochladen nur mit Konto.' : 'Bitte anmelden, um die Dateien zu sehen.';
    } else h.hidden = true;
    if (u && u.mustChange) { oeffnePw(true); return; }
    if (u && state.require2fa && !u.totp) { h.hidden = false; h.textContent = 'Der Administrator verlangt 2FA. Bitte jetzt einrichten (Knopf „2FA“).'; if (!state.tfaGezeigt) { state.tfaGezeigt = true; oeffneTfa(); } }
    else if (u && !u.totp) { h.hidden = false; h.textContent = 'Zwei-Faktor-Anmeldung ist noch nicht eingerichtet. Ohne sie genügt ein gestohlenes oder erratenes Passwort für den Zugriff auf deine Daten. Die Verantwortung für den Schutz der Daten liegt bei dir als Betreiber bzw. Nutzer. Einrichten über den Knopf „2FA“.'; }
  }

  // ---------- Liste ----------
  function sortiert(items) {
    const f = state.desc ? -1 : 1;
    return [...items].sort((a, b) => {
      if (a.type !== b.type) return a.type === 'directory' ? -1 : 1;
      let r;
      if (state.sort === 'size') r = (a.size || 0) - (b.size || 0);
      else if (state.sort === 'date') r = a.mtime - b.mtime;
      else r = a.name.localeCompare(b.name, 'de', { numeric: true });
      return r * f;
    });
  }
  function darfLoeschen(it) {
    const u = state.user;
    return !!u && (u.role === 'admin' || it.owner === u.username);
  }
  function renderKrumen() {
    const nav = $('krumen'); nav.textContent = '';
    const teile = state.dir ? state.dir.split('/') : [];
    const mk = (label, pfad, last) => (last ? el('span', { text: label, 'aria-current': 'page' }) : el('a', { href: `#/${encPath(pfad)}`, text: label }));
    nav.append(mk('Start', '', teile.length === 0));
    teile.forEach((t, i) => { nav.append(el('span', { class: 'trenner', text: '/', 'aria-hidden': 'true' }), mk(t, teile.slice(0, i + 1).join('/'), i === teile.length - 1)); });
  }
  function render() {
    renderKrumen();
    const box = $('liste'); box.textContent = '';
    const q = $('suche').value.trim().toLowerCase();
    const items = sortiert(state.items).filter(i => !q || i.name.toLowerCase().includes(q));
    const pfeil = k => (state.sort === k ? (state.desc ? ' ↓' : ' ↑') : '');
    const sortBtn = (k, t) => el('button', { type: 'button', onclick: () => { state.desc = state.sort === k ? !state.desc : false; state.sort = k; render(); }, text: t + pfeil(k) });
    if (!items.length) {
      box.append(el('div', { class: 'leer' }, el('strong', { text: q ? 'Nichts gefunden' : 'Dieser Ordner ist leer' }),
        q ? 'Anderen Suchbegriff versuchen.' : (state.user ? 'Ziehe Dateien hierher oder nutze „Hochladen“.' : 'Zum Hochladen bitte anmelden.')));
      return;
    }
    box.append(el('div', { class: 'liste-kopf' }, sortBtn('name', 'Name'), sortBtn('size', 'Größe'), sortBtn('date', 'Geändert'), el('span')));
    for (const it of items) {
      const isDir = it.type === 'directory';
      const nameNode = isDir ? el('a', { href: `#/${encPath(it.path)}`, text: it.name }) : el('a', { href: downloadUrl(it.path), download: it.name, text: it.name });
      const aktionen = el('div', { class: 'zeilen-aktionen' });
      if (!isDir) {
        aktionen.append(
          el('a', { class: 'knopf klein', href: downloadUrl(it.path), download: it.name, 'aria-label': `${it.name} herunterladen`, text: 'Laden' }),
          el('button', { class: 'knopf klein', type: 'button', 'aria-label': `Link zu ${it.name} kopieren`, onclick: () => kopiereLink(it), text: 'Link' }));
      }
      if (state.user) aktionen.append(el('button', { class: 'knopf klein', type: 'button', 'aria-label': `${it.name} freigeben`, onclick: () => oeffneFreigabe(it.path, it.name), text: 'Teilen' }));
      if (darfLoeschen(it)) aktionen.append(el('button', { class: 'knopf klein gefahr', type: 'button', 'aria-label': `${it.name} löschen`, onclick: () => loesche(it), text: 'Löschen' }));
      const metaText = isDir ? fmtDate(it.mtime) : `${fmtSize(it.size)} · ${fmtDate(it.mtime)}`;
      box.append(el('div', { class: 'zeile' },
        el('div', { class: 'name' }, icon(isDir ? 'ordner' : 'datei'), nameNode),
        el('span', { class: 'meta groesse', text: fmtSize(it.size) }),
        el('span', { class: 'meta datum', text: fmtDate(it.mtime) }),
        el('span', { class: 'meta-mobil', text: metaText }),
        aktionen));
    }
  }
  async function ladeListe() {
    try {
      const d = await api(`/api/files?dir=${encodeURIComponent(state.dir)}`);
      state.items = d.items; state.dir = d.dir;
      render();
    } catch (err) {
      state.items = [];
      if (err.status === 401) { $('liste').textContent = ''; $('liste').append(el('div', { class: 'leer' }, el('strong', { text: 'Anmeldung erforderlich' }), 'Der anonyme Zugriff ist ausgeschaltet.')); renderKrumen(); }
      else if (err.status === 404 || err.status === 400) { location.hash = '#/'; }
      else melde(err.message, 'fehler');
    }
  }
  function ausHash() {
    let h = location.hash.replace(/^#\/?/, '');
    try { h = decodeURIComponent(h); } catch { h = ''; }
    state.dir = h.replace(/\/+$/, '');
    ladeListe();
  }

  // navigator.clipboard gibt es nur über HTTPS; im Heimnetz (HTTP) bleibt das Fenster zum Kopieren.
  async function kopiere(text, ok, titel) { try { await navigator.clipboard.writeText(text); melde(ok); } catch { window.prompt(titel, text); } }
  async function kopiereLink(it) {
    const url = new URL(downloadUrl(it.path), location.href).href;
    await kopiere(url, 'Download-Link kopiert.', 'Download-Link:');
  }
  async function loesche(it) {
    const txt = it.type === 'directory' ? `Ordner „${it.name}“ samt Inhalt wirklich löschen?` : `„${it.name}“ wirklich löschen?`;
    if (!window.confirm(txt)) return;
    try { await api('/api/delete', { method: 'POST', body: { path: it.path } }); melde('Gelöscht.'); ladeListe(); } catch (err) { melde(err.message, 'fehler'); }
  }

  // ---------- Dialoge ----------
  function oeffne(dlg) { if (!dlg.open) dlg.showModal(); }
  document.querySelectorAll('dialog [data-schliessen]').forEach(b => b.addEventListener('click', () => b.closest('dialog').close()));

  $('loginBtn').addEventListener('click', () => { $('erstzugang').hidden = !state.erstzugang; $('loginInfo').textContent = state.anon ? 'Zum Herunterladen brauchst du keine Anmeldung. Hochladen ist nur mit Konto möglich.' : 'Dateien sehen, herunterladen und hochladen geht nur mit Konto. Für Freigaben genügt der zugeschickte Link.'; $('regLinkZeile').hidden = !state.registration; zeigeFehler('loginErr'); state.ticket = null; $('loginCodeBox').hidden = true; $('loginPass').value = ''; oeffne($('loginDlg')); $('loginUser').focus(); });
  $('loginForm').addEventListener('submit', async e => {
    e.preventDefault(); zeigeFehler('loginErr');
    try {
      let r;
      if (state.ticket) r = await api('/api/login/2fa', { method: 'POST', body: { ticket: state.ticket, code: $('loginCode').value } });
      else r = await api('/api/login', { method: 'POST', body: { username: $('loginUser').value.trim(), password: $('loginPass').value } });
      if (r.needs2fa) { state.ticket = r.ticket; $('loginCodeBox').hidden = false; $('loginCode').value = ''; $('loginCode').focus(); return; }
      state.ticket = null; $('loginCodeBox').hidden = true; $('loginCode').value = '';
      $('loginPass').value = ''; $('loginDlg').close();
      await ladeSitzung(); await ladeListe(); melde('Angemeldet.');
    } catch (err) { zeigeFehler('loginErr', err.message); if (state.ticket && /abgelaufen|erneut anmelden/.test(err.message)) { state.ticket = null; $('loginCodeBox').hidden = true; } }
  });
  $('regOeffnen').addEventListener('click', () => { $('loginDlg').close(); zeigeFehler('regErr'); $('regOk').hidden = true; $('regUser').value = ''; $('regPass').value = ''; $('regWebsite').value = ''; state.regStart = Date.now(); oeffne($('regDlg')); $('regUser').focus(); });
  $('regForm').addEventListener('submit', async e => {
    e.preventDefault(); zeigeFehler('regErr'); $('regOk').hidden = true;
    try {
      const r = await api('/api/register', { method: 'POST', body: { username: $('regUser').value.trim(), password: $('regPass').value, website: $('regWebsite').value, t: state.regStart } });
      $('regPass').value = ''; $('regOk').textContent = r.message || 'Antrag gesendet. Der Administrator muss dein Konto freigeben.'; $('regOk').hidden = false;
    } catch (err) { zeigeFehler('regErr', err.message); }
  });
  $('logoutBtn').addEventListener('click', async () => { await api('/api/logout', { method: 'POST' }).catch(() => {}); await ladeSitzung(); await ladeListe(); melde('Abgemeldet.'); });

  // ---------- Private Freigaben ----------
  function oeffneFreigabe(pfad, name) {
    // Im Hauptordner gibt es nichts zu teilen, die bestehenden Freigaben sind trotzdem erreichbar.
    zeigeFehler('frgErr'); $('frgErgebnis').hidden = true; $('freigabeForm').hidden = !pfad; $('frgWurzel').hidden = !!pfad;
    $('frgPfad').value = name ? `${pfad}` : pfad; $('frgPass').value = '';
    $('frgModus').value = 'download'; $('frgTage').value = '7';
    const istDatei = state.items.some(i => i.path === pfad && i.type === 'file');
    $('frgModus').disabled = istDatei;
    if (istDatei) $('frgModus').value = 'download';
    oeffne($('freigabeDlg'));
    ladeFreigaben();
  }
  const frgKopie = (feld, text) => kopiere(text, 'Kopiert.', 'Kopieren:');
  async function ladeFreigaben() {
    const box = $('frgListe'); box.textContent = '';
    try {
      const { freigaben } = await api('/api/freigaben');
      if (!freigaben.length) { box.append(el('p', { class: 'klein', text: 'Noch keine Freigaben.' })); return; }
      for (const f of freigaben) {
        const status = f.status === 'aktiv' ? (Date.now() < f.ablauf ? 'aktiv' : 'abgelaufen') : f.status === 'gesperrt' ? 'nach Fehlversuchen gesperrt' : 'widerrufen';
        const modus = { download: 'Herunterladen', upload: 'Hochladen', both: 'Herunterladen und Hochladen' }[f.modus] || f.modus;
        const aktionen = el('div', { class: 'zeilen-aktionen' });
        if (f.link) aktionen.append(el('button', { class: 'knopf klein', type: 'button', text: 'Link kopieren', onclick: () => frgKopie(null, new URL(f.link, location.origin).href) }));
        if (f.status === 'aktiv') aktionen.append(el('button', { class: 'knopf klein gefahr', type: 'button', text: 'Widerrufen', onclick: async () => {
          if (!window.confirm(`Freigabe „${f.name}“ widerrufen? Der Link funktioniert danach nicht mehr.`)) return;
          try { await api(`/api/freigaben/${encodeURIComponent(f.id)}`, { method: 'DELETE' }); melde('Freigabe widerrufen.'); ladeFreigaben(); } catch (err) { melde(err.message, 'fehler'); }
        } }));
        box.append(el('div', { class: 'zeile' },
          el('div', { class: 'name', text: `${f.name} · ${modus}` }),
          el('span', { class: 'meta', text: `${status} · bis ${new Date(f.ablauf).toLocaleDateString('de-DE')}${f.besitzer && state.user && f.besitzer !== state.user.username ? ` · von ${f.besitzer}` : ''}` }),
          el('span'), el('span'), aktionen));
      }
    } catch (err) { zeigeFehler('frgErr', err.message); }
  }
  $('freigabeBtn').addEventListener('click', () => oeffneFreigabe(state.dir, state.dir.split('/').pop()));
  $('freigabeForm').addEventListener('submit', async e => {
    e.preventDefault(); zeigeFehler('frgErr');
    try {
      const pfad = $('frgPfad').value;
      const d = await api('/api/freigaben', { method: 'POST', body: { pfad, modus: $('frgModus').value, tage: Number($('frgTage').value), passwort: $('frgPass').value } });
      $('frgLink').value = new URL(d.link, location.origin).href;
      $('frgPwAnzeige').value = d.passwort;
      $('frgLinkKopie').onclick = () => frgKopie(null, $('frgLink').value);
      $('frgPwKopie').onclick = () => frgKopie(null, $('frgPwAnzeige').value);
      $('frgErgebnis').hidden = false;
      $('frgErgebnis').scrollIntoView({ block: 'center' });
      ladeFreigaben();
    } catch (err) { zeigeFehler('frgErr', err.message); }
  });
  $('mkdirBtn').addEventListener('click', () => { zeigeFehler('mkdirErr'); $('mkdirName').value = ''; oeffne($('mkdirDlg')); $('mkdirName').focus(); });
  $('mkdirForm').addEventListener('submit', async e => {
    e.preventDefault();
    try { await api('/api/mkdir', { method: 'POST', body: { parent: state.dir, name: $('mkdirName').value.trim() } }); $('mkdirDlg').close(); melde('Ordner angelegt.'); ladeListe(); }
    catch (err) { zeigeFehler('mkdirErr', err.message); }
  });

  function oeffnePw(zwang) {
    state.zwang = !!zwang; $('pwZwang').hidden = !zwang;
    $('pwDlg').querySelectorAll('[data-schliessen]').forEach(b => { b.hidden = !!zwang; });
    zeigeFehler('pwErr'); $('pwOld').value = ''; $('pwNew').value = ''; oeffne($('pwDlg')); $('pwOld').focus();
  }
  $('pwBtn').addEventListener('click', () => oeffnePw(false));
  // Beim Pflicht-Wechsel lässt sich der Dialog nicht mit Esc wegschalten.
  $('pwDlg').addEventListener('cancel', e => { if (state.zwang) e.preventDefault(); });
  $('pwForm').addEventListener('submit', async e => {
    e.preventDefault();
    try {
      await api('/api/password', { method: 'POST', body: { oldPassword: $('pwOld').value, newPassword: $('pwNew').value } });
      state.zwang = false; $('pwDlg').close(); melde('Passwort geändert.');
      await ladeSitzung(); await ladeListe();
    } catch (err) { zeigeFehler('pwErr', err.message); }
  });
  // Konto-Menü: nach einer Auswahl wieder schließen, ebenso bei Klick daneben.
  $('kontoMenue').addEventListener('click', e => { if (e.target.closest('.menue-liste .knopf')) $('kontoMenue').open = false; });
  document.addEventListener('click', e => { if (!e.target.closest('#kontoMenue')) $('kontoMenue').open = false; });

  // ---------- 2FA ----------
  function tfaAnsicht() {
    const an = !!(state.user && state.user.totp);
    $('tfaInfo').textContent = an ? '2FA ist aktiv. Bei der Anmeldung wird nach dem Passwort ein Code verlangt.' : '2FA schützt das Konto zusätzlich zum Passwort. Dafür wird eine Authenticator-App benötigt.';
    $('tfaStartBtn').hidden = an; $('tfaSetup').hidden = true; $('tfaCodes').hidden = true; $('tfaOffForm').hidden = !an || state.require2fa;
    zeigeFehler('tfaErr');
  }
  function oeffneTfa() { tfaAnsicht(); oeffne($('tfaDlg')); }
  $('tfaBtn').addEventListener('click', oeffneTfa);
  $('tfaStartBtn').addEventListener('click', async () => {
    zeigeFehler('tfaErr');
    try { const r = await api('/api/2fa/start', { method: 'POST' }); $('tfaQr').src = r.qr; $('tfaKey').textContent = r.geheimnis; $('tfaSetup').hidden = false; $('tfaStartBtn').hidden = true; $('tfaCode').value = ''; $('tfaCode').focus(); }
    catch (err) { zeigeFehler('tfaErr', err.message); }
  });
  $('tfaForm').addEventListener('submit', async e => {
    e.preventDefault(); zeigeFehler('tfaErr');
    try {
      const r = await api('/api/2fa/activate', { method: 'POST', body: { code: $('tfaCode').value } });
      $('tfaSetup').hidden = true; $('tfaCodes').hidden = false; $('tfaCodeListe').textContent = r.codes.join('\n'); $('tfaInfo').textContent = '2FA ist jetzt aktiv.';
      await ladeSitzung(); await ladeListe();
    } catch (err) { zeigeFehler('tfaErr', err.message); }
  });
  $('tfaOffForm').addEventListener('submit', async e => {
    e.preventDefault(); zeigeFehler('tfaErr');
    try { await api('/api/2fa/disable', { method: 'POST', body: { password: $('tfaOffPass').value, code: $('tfaOffCode').value } }); $('tfaOffPass').value = ''; $('tfaOffCode').value = ''; await ladeSitzung(); tfaAnsicht(); melde('2FA ist ausgeschaltet.'); }
    catch (err) { zeigeFehler('tfaErr', err.message); }
  });

  // ---------- Verwaltung ----------
  async function ladeUsers() {
    const { users } = await api('/api/users');
    const body = $('userRows'); body.textContent = '';
    for (const u of users) {
      const self = state.user && u.username === state.user.username;
      const act = (text, fn, cls = '') => el('button', { class: `knopf klein ${cls}`, type: 'button', onclick: fn, text });
      const tun = async (fn, ok) => { zeigeFehler('adminErr'); try { await fn(); if (ok) melde(ok); await ladeUsers(); } catch (err) { zeigeFehler('adminErr', err.message); } };
      body.append(el('tr', {},
        el('td', { text: u.username + (self ? ' (du)' : '') }),
        el('td', { text: u.role === 'admin' ? 'Administrator' : 'Benutzer' }),
        el('td', { text: (u.pending ? 'wartet auf Freigabe' : u.disabled ? 'gesperrt' : 'aktiv') + (u.totp ? ' · 2FA' : '') }),
        el('td', {},
          act(u.role === 'admin' ? 'Zum Benutzer' : 'Zum Admin', () => tun(() => api(`/api/users/${encodeURIComponent(u.username)}`, { method: 'PATCH', body: { role: u.role === 'admin' ? 'user' : 'admin' } }))),
          ' ', act(u.pending ? 'Freigeben' : u.disabled ? 'Entsperren' : 'Sperren', () => tun(() => api(`/api/users/${encodeURIComponent(u.username)}`, { method: 'PATCH', body: { disabled: !u.disabled } }))),
          u.totp ? [' ', act('2FA zurücksetzen', () => { if (window.confirm(`2FA für „${u.username}“ zurücksetzen?`)) tun(() => api(`/api/users/${encodeURIComponent(u.username)}`, { method: 'PATCH', body: { resetTotp: true } }), '2FA zurückgesetzt.'); })] : null,
          ' ', act('Passwort', () => { const pw = window.prompt(`Neues Passwort für ${u.username} (mind. 10 Zeichen):`); if (pw) tun(() => api(`/api/users/${encodeURIComponent(u.username)}`, { method: 'PATCH', body: { password: pw } }), 'Passwort gesetzt.'); }),
          ' ', act('Löschen', () => { if (window.confirm(`Benutzer „${u.username}“ löschen? Hochgeladene Dateien bleiben erhalten.`)) tun(() => api(`/api/users/${encodeURIComponent(u.username)}`, { method: 'DELETE' })); }, 'gefahr'))));
    }
  }
  $('adminBtn').addEventListener('click', async () => {
    zeigeFehler('adminErr'); $('anonToggle').checked = state.anon; $('tfaPflicht').checked = state.require2fa; $('regToggle').checked = !!state.registration; $('regMax').value = state.regMax ?? 10; oeffne($('adminDlg'));
    try { await ladeUsers(); } catch (err) { zeigeFehler('adminErr', err.message); }
  });
  $('anonToggle').addEventListener('change', async () => {
    try { await api('/api/settings', { method: 'PUT', body: { anonymousDownload: $('anonToggle').checked } }); state.anon = $('anonToggle').checked; melde(state.anon ? 'Anonymes Herunterladen ist erlaubt.' : 'Anonymes Herunterladen ist ausgeschaltet.'); }
    catch (err) { $('anonToggle').checked = state.anon; zeigeFehler('adminErr', err.message); }
  });
  $('regToggle').addEventListener('change', async () => {
    try { await api('/api/settings', { method: 'PUT', body: { registration: $('regToggle').checked } }); state.registration = $('regToggle').checked; melde(state.registration ? 'Selbstregistrierung ist eingeschaltet.' : 'Selbstregistrierung ist ausgeschaltet.'); }
    catch (err) { $('regToggle').checked = !!state.registration; zeigeFehler('adminErr', err.message); }
  });
  $('regMax').addEventListener('change', async () => {
    const n = Number($('regMax').value);
    try { await api('/api/settings', { method: 'PUT', body: { registrationMax: n } }); state.regMax = n; melde(`Höchstens ${n} Registrierungsanträge je Stunde.`); }
    catch (err) { $('regMax').value = state.regMax ?? 10; zeigeFehler('adminErr', err.message); }
  });
  $('tfaPflicht').addEventListener('change', async () => {
    try { await api('/api/settings', { method: 'PUT', body: { require2fa: $('tfaPflicht').checked } }); state.require2fa = $('tfaPflicht').checked; melde(state.require2fa ? '2FA ist jetzt Pflicht.' : '2FA ist nicht mehr Pflicht.'); }
    catch (err) { $('tfaPflicht').checked = state.require2fa; zeigeFehler('adminErr', err.message); }
  });
  $('userForm').addEventListener('submit', async e => {
    e.preventDefault(); zeigeFehler('adminErr');
    try {
      await api('/api/users', { method: 'POST', body: { username: $('newUser').value.trim(), password: $('newPass').value, role: $('newRole').value } });
      $('newUser').value = ''; $('newPass').value = ''; melde('Benutzer angelegt.'); await ladeUsers();
    } catch (err) { zeigeFehler('adminErr', err.message); }
  });

  // ---------- Upload ----------
  function sendeDatei(file, dir, row, bar) {
    return new Promise(resolve => {
      const fd = new FormData(); fd.append('files', file, file.name);
      const x = new XMLHttpRequest();
      x.open('POST', `/api/upload?dir=${encodeURIComponent(dir)}`);
      x.setRequestHeader('X-Requested-With', 'ftp-webpage');
      x.upload.onprogress = ev => { if (ev.lengthComputable) bar.style.width = `${Math.round(ev.loaded / ev.total * 100)}%`; };
      x.onload = () => {
        let d = {}; try { d = JSON.parse(x.responseText); } catch { /* leer */ }
        if (x.status === 200) { row.classList.add('fertig'); bar.style.width = '100%'; resolve(true); }
        else { row.classList.add('fehler'); row.firstChild.textContent = `${file.name}: ${d.error || 'Fehler ' + x.status}`; resolve(false); }
      };
      x.onerror = () => { row.classList.add('fehler'); row.firstChild.textContent = `${file.name}: Verbindung unterbrochen`; resolve(false); };
      x.send(fd);
    });
  }
  async function lade(files) {
    if (!state.user) { melde('Zum Hochladen bitte anmelden.', 'fehler'); return; }
    const list = [...files];
    if (!list.length) return;
    const tooBig = list.filter(f => f.size > state.maxMb * 1048576);
    if (tooBig.length) melde(`Zu groß (max. ${state.maxMb} MB): ${tooBig.map(f => f.name).join(', ')}`, 'fehler');
    const ok = list.filter(f => f.size <= state.maxMb * 1048576);
    const panel = $('uploads'); panel.textContent = ''; panel.hidden = false;
    let done = 0;
    const dir = state.dir;
    for (const f of ok) {
      const bar = el('i'); const row = el('div', { class: 'upload-zeile' }, el('span', { text: f.name }), el('div', { class: 'balken' }, bar));
      panel.append(row);
      if (await sendeDatei(f, dir, row, bar)) done += 1;
    }
    if (done) { melde(`${done} Datei(en) hochgeladen.`); ladeListe(); }
    setTimeout(() => { panel.hidden = true; }, ok.length === done ? 2500 : 12000);
  }
  $('uploadBtn').addEventListener('click', () => $('fileInput').click());
  $('fileInput').addEventListener('change', e => { lade(e.target.files); e.target.value = ''; });
  let drag = 0;
  const hatDateien = e => e.dataTransfer && [...e.dataTransfer.types].includes('Files');
  window.addEventListener('dragenter', e => { if (hatDateien(e)) { drag += 1; if (state.user) $('dropHinweis').hidden = false; } });
  window.addEventListener('dragleave', e => { if (hatDateien(e) && --drag <= 0) { drag = 0; $('dropHinweis').hidden = true; } });
  window.addEventListener('dragover', e => { if (hatDateien(e)) e.preventDefault(); });
  window.addEventListener('drop', e => { if (!hatDateien(e)) return; e.preventDefault(); drag = 0; $('dropHinweis').hidden = true; lade(e.dataTransfer.files); });

  // ---------- Start ----------
  $('refreshBtn').addEventListener('click', ladeListe);
  $('suche').addEventListener('input', render);
  window.addEventListener('hashchange', ausHash);
  (async () => { try { await ladeSitzung(); } catch (err) { melde(err.message, 'fehler'); } ausHash(); })();
})();
