'use strict';
const express = require('express');
const fs = require('fs');
const path = require('path');
const multer = require('multer');
const { pipeline } = require('stream');
const { createAuth } = require('./lib/auth');
const { erzeugeSchutz, nichtGefunden, haerteServer } = require('./lib/schutz.cjs');
const { createFiles } = require('./lib/files');
const QRCode = require('qrcode');
const { createStatisch } = require('./lib/statisch');
const ev = require('./lib/export-verschluesselung');
const ruhe = require('./lib/ruhe-verschluesselung');
const { registriere } = require('./lib/export-routen');
const { pruefeAblage } = require('./lib/ablage');
const { createServerOrdner } = require('./lib/server-ordner');
const { createWache } = require('./lib/server-wache');
const { createServerRoutes } = require('./lib/server-routen');
const { createExtern } = require('./lib/server-extern');
const { installiere: installiereFreigaben } = require('./lib/freigaben-routen');

const MAX_UPLOAD_MB = Number(process.env.MAX_UPLOAD_MB) > 0 ? Number(process.env.MAX_UPLOAD_MB) : 500;
const MAX_FILES = 20;
const EXTERN_PORT = process.env.EXTERN_PORT === undefined || process.env.EXTERN_PORT === '' ? 3004 : Number(process.env.EXTERN_PORT) || 0;

async function createApp(opts = {}) {
  const baseDir = opts.baseDir || __dirname;
  const dataDir = opts.dataDir || process.env.DATA_DIR || path.join(baseDir, 'data');
  const htmlDir = opts.htmlDir || path.join(baseDir, 'html');
  const filesDir = opts.filesDir || process.env.FILES_DIR || path.join(htmlDir, 'files');
  const quiet = opts.quiet ? { log() {}, error() {} } : console;

  const auth = createAuth(dataDir, quiet);
  await auth.init();
  const store = createFiles(filesDir, dataDir);
  pruefeAblage(store.root, opts.ablage);

  // --- Einstellungen (nur: anonymer Download an/aus) ---
  const settingsFile = path.join(dataDir, 'settings.json');
  // Standard: aus. Ohne Anmeldung sind nur Freigaben (Link + Passwort) erreichbar.
  let settings = { anonymousDownload: process.env.ANONYMOUS_DOWNLOAD === 'true', require2fa: false, registration: false, registrationMax: 10 };
  const datenKey = ev.datenschluessel(dataDir);
  try { Object.assign(settings, ruhe.leseJson(settingsFile, datenKey, {})); } catch { /* Standard */ }
  const saveSettings = () => ruhe.schreibeJson(settingsFile, settings, datenKey);

  const app = express();
  app.disable('x-powered-by');
  // "false"/"0"/leer = kein Proxy-Vertrauen. Ohne diese Prüfung übergibt Express den Text "false" als IP-Liste und der Start scheitert.
  const trustProxy = (process.env.TRUST_PROXY || '').trim().toLowerCase();
  const vertraue = trustProxy && !['false', '0', 'no', 'off'].includes(trustProxy) ? (trustProxy === 'true' ? 1 : process.env.TRUST_PROXY.trim()) : null;
  if (vertraue) app.set('trust proxy', vertraue);

  // Schutz gegen Suchläufe, Rateversuche, Massen-Registrierung (lib/schutz.cjs). Interne Adressen werden nie gesperrt.
  // Entsperren: Adresse in data/entsperren.txt schreiben oder Neustart.
  const hinterProxy = process.env.HINTER_PROXY !== '0';
  const schutz = erzeugeSchutz({
    hinterProxy, maxJeMinute: 600,
    registrierungenJeStunde: () => settings.registrationMax,
    entsperrDatei: path.join(dataDir, 'entsperren.txt'),
    melde: async (liste) => { for (const e of liste) quiet.log(`[schutz] ${e.grund}: ${e.adresse}${e.bis ? ` gesperrt bis ${e.bis}` : ''}`); },
  });
  app.locals.schutz = schutz;
  app.use(schutz.middleware);

  app.use((req, res, next) => {
    res.set({
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'same-origin',
      'X-Frame-Options': 'DENY',
      'Cross-Origin-Opener-Policy': 'same-origin',
      'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=()',
      'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'self'",
    });
    if (req.secure) res.set('Strict-Transport-Security', 'max-age=15552000');
    next();
  });
  app.use(express.json({ limit: '100kb' }));

  // Schreibende Anfragen: nur vom eigenen Ursprung und mit Kopfzeile (CSRF-Schutz zusätzlich zu SameSite=Strict).
  app.use((req, res, next) => {
    if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
    const origin = req.headers.origin;
    if (origin) {
      let host;
      try { host = new URL(origin).host; } catch { host = ''; }
      if (host !== req.headers.host) return res.status(403).json({ error: 'Ursprung nicht erlaubt.' });
    }
    if (req.path.startsWith('/admin/export-alles') && origin) return next(); // Formularseiten: Ursprung ist geprüft
    if (req.headers['x-requested-with'] !== 'ftp-webpage') return res.status(403).json({ error: 'Anfrage nicht erlaubt.' });
    next();
  });

  app.use((req, res, next) => { req.user = auth.userFromRequest(req); next(); });
  // Erstpasswort noch nicht geändert oder verlangte 2FA nicht eingerichtet: alles gesperrt außer dem ausdrücklich Erlaubten.
  const immerFrei = p => p === '/' || p === '/api/session' || p === '/api/logout' || ['/assets/', '/s/', '/api/s/'].some(x => p.startsWith(x));
  app.use((req, res, next) => {
    if (!req.user || immerFrei(req.path)) return next();
    if (req.user.mc) {
      if (req.path === '/api/password') return next();
      return res.status(403).json({ error: 'Bitte zuerst das Erstpasswort ändern.', mustChange: true });
    }
    if (settings.require2fa && !req.user.ton && !req.path.startsWith('/api/2fa/')) {
      return res.status(403).json({ error: 'Bitte zuerst 2FA einrichten (Der Administrator verlangt sie).', need2fa: true });
    }
    next();
  });

  const fail = (res, err) => {
    const status = err.status || 500;
    if (status === 500) quiet.error('[fehler]', err);
    res.status(status).json({ error: status === 500 ? 'Interner Fehler.' : err.message });
  };
  const needLogin = (req, res, next) => (req.user ? next() : res.status(401).json({ error: 'Bitte anmelden.' }));
  const needAdmin = (req, res, next) => (req.user && req.user.role === 'admin' ? next() : res.status(req.user ? 403 : 401).json({ error: 'Nur für Administratoren.' }));
  const canRead = (req, res, next) => (settings.anonymousDownload || req.user ? next() : res.status(401).json({ error: 'Bitte anmelden.' }));

  // --- Sitzung ---
  app.get('/api/session', (req, res) => {
    res.set('Cache-Control', 'no-store');
    res.json({
      user: req.user ? auth.publicUser(req.user) : null,
      anonymousDownload: settings.anonymousDownload,
      require2fa: settings.require2fa,
      erstzugang: auth.erstzugangAktiv(),
      registration: settings.registration,
      registrationMax: req.user && req.user.role === 'admin' ? settings.registrationMax : undefined,
      maxUploadMb: MAX_UPLOAD_MB,
      maxFiles: MAX_FILES,
    });
  });
  // --- Selbstregistrierung (vom Administrator ein-/ausschaltbar, Standard aus): Antrag, Freigabe durch den Administrator ---
  const regVersuche = new Map(); // IP -> Zeitstempel der letzten Stunde
  app.post('/api/register', async (req, res) => {
    try {
      if (!settings.registration) return res.status(403).json({ error: 'Die Registrierung ist ausgeschaltet.' });
      const { username, password, website, t } = req.body || {};
      const jetzt = Date.now();
      const liste = (regVersuche.get(req.ip) || []).filter(x => jetzt - x < 3600e3);
      if (liste.length >= 5) return res.status(429).json({ error: 'Zu viele Anträge. Bitte später erneut versuchen.' });
      liste.push(jetzt); regVersuche.set(req.ip, liste); if (regVersuche.size > 5000) regVersuche.clear();
      if (website) return res.status(202).json({ ok: true }); // verstecktes Feld ausgefüllt: Bot, neutral antworten
      const dauer = jetzt - Number(t);
      if (!(dauer >= 3000 && dauer < 6 * 3600e3)) return res.status(400).json({ error: 'Bitte das Formular in Ruhe ausfüllen und erneut senden.' });
      const grenze = schutz.registrierung(req.schutzQuelle);
      if (!grenze.ok) return res.status(grenze.status).json({ error: grenze.meldung });
      const r = await auth.registriere(String(username || ''), password);
      res.status(r.status).json(r.error ? { error: r.error } : { ok: true, message: 'Antrag gesendet. Der Administrator muss dein Konto freigeben.' });
    } catch (err) { fail(res, err); }
  });
  app.post('/api/login', async (req, res) => {
    try {
      const { username, password } = req.body || {};
      const r = await auth.login(req, res, String(username || ''), password);
      if (r.status === 401) schutz.vermerke(req.schutzQuelle, 'abgewiesen');
      res.status(r.status).json(r.error ? { error: r.error } : r.needs2fa ? { needs2fa: true, ticket: r.ticket } : { user: r.user });
    } catch (err) { fail(res, err); }
  });
  app.post('/api/login/2fa', async (req, res) => {
    try {
      const { ticket, code } = req.body || {};
      const r = await auth.login2fa(req, res, ticket, code);
      if (r.status === 401) schutz.vermerke(req.schutzQuelle, 'abgewiesen');
      res.status(r.status).json(r.error ? { error: r.error } : { user: r.user });
    } catch (err) { fail(res, err); }
  });
  app.post('/api/2fa/start', needLogin, async (req, res) => {
    try {
      const r = auth.totpStart(req.user);
      if (r.error) return res.status(r.status).json({ error: r.error });
      res.json({ geheimnis: r.geheimnis, qr: await QRCode.toDataURL(r.uri, { margin: 1, width: 220 }) });
    } catch (err) { fail(res, err); }
  });
  app.post('/api/2fa/activate', needLogin, (req, res) => {
    const r = auth.totpAktivieren(req.user, (req.body || {}).code);
    res.status(r.status).json(r.error ? { error: r.error } : { codes: r.codes });
  });
  app.post('/api/2fa/disable', needLogin, async (req, res) => {
    try {
      if (settings.require2fa) return res.status(409).json({ error: 'Der Administrator verlangt 2FA. Sie kann nicht ausgeschaltet werden.' });
      const { password, code } = req.body || {};
      const r = await auth.totpAusschalten(req.user, password, code, req);
      res.status(r.status).json(r.error ? { error: r.error } : { ok: true });
    } catch (err) { fail(res, err); }
  });
  app.post('/api/logout', (req, res) => { auth.logout(req, res); res.json({ ok: true }); });
  app.post('/api/password', needLogin, async (req, res) => {
    try {
      const { oldPassword, newPassword } = req.body || {};
      const r = await auth.changeOwnPassword(req.user, oldPassword, newPassword, req, res);
      res.status(r.status).json(r.error ? { error: r.error } : { ok: true });
    } catch (err) { fail(res, err); }
  });

  // --- Dateien ---
  app.get('/api/files', canRead, (req, res) => {
    try {
      res.set('Cache-Control', 'no-store');
      res.json(store.list(req.query.dir));
    } catch (err) { fail(res, err); }
  });

  app.get('/download/*', canRead, (req, res) => {
    try {
      const { full } = store.resolve(req.params[0]);
      if (!fs.statSync(full).isFile()) return res.status(404).json({ error: 'Nicht gefunden.' });
      res.set('X-Content-Type-Options', 'nosniff');
      // Dateien liegen verschlüsselt auf der Platte (AFENC2) und werden hier entschlüsselt ausgeliefert.
      res.attachment(path.basename(full));
      res.set('Content-Length', String(ruhe.groesseKlar(full)));
      const strom = ruhe.oeffneLesestrom(full, datenKey);
      pipeline(strom, res, () => {}); // schließt die Datei auch bei abgebrochenem Download
    } catch (err) { fail(res, err); }
  });

  // Eigene Speicherung: der Upload wird beim Schreiben verschlüsselt, es entsteht keine Klartextdatei.
  const verschluesselndeAblage = {
    _handleFile(req, file, cb) {
      let full;
      try {
        ({ full } = store.resolve(req.query.dir));
        if (!fs.statSync(full).isDirectory()) throw Object.assign(new Error('Zielordner ungültig.'), { status: 400 });
      } catch (err) { return cb(err); }
      store.ablegen(file.stream, full, file.originalname).then((r) => cb(null, r), cb);
    },
    _removeFile(req, file, cb) { if (!file.path) return cb(null); fs.unlink(file.path, () => cb(null)); },
  };
  const upload = multer({
    storage: verschluesselndeAblage,
    limits: { fileSize: MAX_UPLOAD_MB * 1024 * 1024, files: MAX_FILES },
  });

  app.post('/api/upload', needLogin, (req, res) => {
    upload.array('files', MAX_FILES)(req, res, err => {
      if (err) {
        const msg = err.code === 'LIMIT_FILE_SIZE' ? `Datei zu groß (höchstens ${MAX_UPLOAD_MB} MB).`
          : err.code === 'LIMIT_FILE_COUNT' || err.code === 'LIMIT_UNEXPECTED_FILE' ? `Höchstens ${MAX_FILES} Dateien auf einmal.`
          : err.status ? err.message : 'Upload fehlgeschlagen.';
        if (!err.status && !err.code) quiet.error('[upload]', err);
        return res.status(err.status || (err.code ? 413 : 500)).json({ error: msg });
      }
      if (!req.files || !req.files.length) return res.status(400).json({ error: 'Keine Datei empfangen.' });
      const dir = store.resolve(req.query.dir).rel;
      const names = req.files.map(f => {
        store.setOwner(dir ? `${dir}/${f.filename}` : f.filename, req.user.username);
        return f.filename;
      });
      res.json({ ok: true, files: names });
    });
  });

  app.post('/api/mkdir', needLogin, (req, res) => {
    try {
      const { parent, name } = req.body || {};
      res.json({ ok: true, path: store.mkdir(parent, name, req.user.username) });
    } catch (err) { fail(res, err); }
  });

  app.post('/api/delete', needLogin, (req, res) => {
    try {
      const { path: rel } = req.body || {};
      const { rel: r, full } = store.resolve(rel);
      const isDir = fs.statSync(full).isDirectory();
      const own = store.owner(r) === req.user.username;
      const allowed = req.user.role === 'admin' || (own && (!isDir || store.isEmptyDir(r)));
      if (!allowed) return res.status(403).json({ error: isDir && own ? 'Nur leere Ordner dürfen selbst gelöscht werden.' : 'Du darfst nur eigene Uploads löschen.' });
      store.remove(r);
      freigaben.widerrufePfad(r);
      res.json({ ok: true });
    } catch (err) { fail(res, err); }
  });

  // --- Private Freigaben (Link + Passwort, je Ordner oder Datei) ---
  const besitzerAktiv = name => { const u = auth.find(name); return !!u && !u.disabled; };
  const freigaben = installiereFreigaben(app, { besitzerAktiv, store, datenKey, dataDir, quiet, needLogin, fail, maxUploadMb: MAX_UPLOAD_MB, maxFiles: MAX_FILES, publicDir: path.join(baseDir, 'public'), schutz });

  // --- Server-Freigaben: eigener Bereich neben den normalen Dateien, Außenzugang auf eigenem Port ---
  const serverOrdner = createServerOrdner(opts.serverDir || process.env.SERVER_DIR || '/freigaben', { cleanName: store.cleanName });
  const wache = createWache({ dataDir, datenKey, quiet, besitzerDarf: name => { const u = auth.find(name); return !!u && !u.disabled && u.role === 'admin'; } });
  app.use('/api/server', createServerRoutes({ wache, ordner: serverOrdner, quiet, maxUploadMb: MAX_UPLOAD_MB, maxFiles: MAX_FILES, externPort: EXTERN_PORT }));
  app.get('/server', (req, res) => (req.user && req.user.role === 'admin' ? statisch.sende(req, res, path.join(baseDir, 'public', 'server.html')) : res.redirect('/')));
  app.locals.wache = wache;
  app.locals.extern = serverOrdner.vorhanden() && EXTERN_PORT ? createExtern({ wache, ordner: serverOrdner, publicDir: path.join(baseDir, 'public'), trustProxy: vertraue, quiet, schutz, hinterProxy }) : null;

  // --- Verwaltung (Administrator) ---
  app.get('/api/users', needAdmin, (req, res) => res.json({ users: auth.listUsers() }));
  app.post('/api/users', needAdmin, async (req, res) => {
    try {
      const { username, password, role } = req.body || {};
      const r = await auth.createUser(String(username || ''), password, role || 'user');
      res.status(r.status).json(r.error ? { error: r.error } : { user: r.user });
    } catch (err) { fail(res, err); }
  });
  app.patch('/api/users/:name', needAdmin, async (req, res) => {
    try {
      const { password, role, disabled, resetTotp } = req.body || {};
      if (resetTotp === true) {
        const z = auth.totpZuruecksetzen(req.params.name);
        return res.status(z.status).json(z.error ? { error: z.error } : { user: z.user });
      }
      const r = await auth.updateUser(req.params.name, { password, role, disabled });
      res.status(r.status).json(r.error ? { error: r.error } : { user: r.user });
    } catch (err) { fail(res, err); }
  });
  app.delete('/api/users/:name', needAdmin, (req, res) => {
    const r = auth.deleteUser(req.params.name);
    if (!r.error) freigaben.widerrufeVon(req.params.name);
    res.status(r.status).json(r.error ? { error: r.error } : { ok: true });
  });
  app.put('/api/settings', needAdmin, (req, res) => {
    const { anonymousDownload, require2fa, registration, registrationMax } = req.body || {};
    if (registrationMax !== undefined) {
      if (!Number.isInteger(registrationMax) || registrationMax < 0 || registrationMax > 1000) return res.status(400).json({ error: 'Ungültige Einstellung.' });
      settings.registrationMax = registrationMax; saveSettings();
      if (registration === undefined && anonymousDownload === undefined && require2fa === undefined) return res.json({ ok: true, registrationMax });
    }
    if (registration !== undefined) {
      if (typeof registration !== 'boolean') return res.status(400).json({ error: 'Ungültige Einstellung.' });
      settings.registration = registration; saveSettings();
      if (anonymousDownload === undefined && require2fa === undefined) return res.json({ ok: true, registration });
    }
    if (anonymousDownload !== undefined && typeof anonymousDownload !== 'boolean') return res.status(400).json({ error: 'Ungültige Einstellung.' });
    if (require2fa !== undefined && typeof require2fa !== 'boolean') return res.status(400).json({ error: 'Ungültige Einstellung.' });
    if (anonymousDownload === undefined && require2fa === undefined) return res.status(400).json({ error: 'Ungültige Einstellung.' });
    if (anonymousDownload !== undefined) settings.anonymousDownload = anonymousDownload;
    if (require2fa !== undefined) settings.require2fa = require2fa;
    saveSettings();
    res.json({ ok: true, anonymousDownload: settings.anonymousDownload, require2fa: settings.require2fa, registration: settings.registration });
  });

  // --- Oberfläche ---
  const statisch = createStatisch(path.join(baseDir, 'public'));

  // --- Export, Schlüssel (Standard AppFactory 3.19): eigene Formularseiten unter /admin/export-alles ---
  const schluesselDatei = path.join(dataDir, 'export-schluessel.json');
  async function* exportEintraege() {
    yield { name: 'LIESMICH.txt', daten: `Dateien-Webseite – vollständiger Export (${new Date().toISOString().slice(0, 10)})\n\ndateien/  alle Dateien im Original (Ordnerstruktur wie in der Anwendung)\nkonten/   Benutzer (Name, Rolle, Status, ob 2FA aktiv; ohne Passwort-Prüfwerte und 2FA-Geheimnisse)\neinstellungen.json  Einstellungen\nserver-freigaben/  Server-Freigaben (ohne Links und Passwörter) und Zugriffsprotokoll; die Server-Ordner selbst sind nicht enthalten\n\nDie ZIP-Datei ist mit AES-256 verschlüsselt (Passwort = Entschlüsselungsschlüssel). Öffnen mit 7-Zip, WinZip, Keka oder The Unarchiver.\nSind Schlüssel und 12 Wiederherstellungs-Wörter verloren, lässt sich diese Datei nicht mehr öffnen.\n` };
    yield* ev.tabellenEintraege('konten', 'benutzer', auth.listUsers());
    yield { name: 'einstellungen.json', daten: JSON.stringify(settings, null, 2) };
    yield* ev.tabellenEintraege('server-freigaben', 'freigaben', wache.status().freigaben.map(({ token, ...f }) => f));
    yield { name: 'server-freigaben/protokoll.json', daten: JSON.stringify(wache.leseAudit({ max: 100000 }), null, 1) };
    const stapel = [''];
    while (stapel.length) {
      const rel = stapel.pop();
      let r; try { r = store.list(rel); } catch { continue; }
      for (const it of r.items) {
        if (it.type === 'directory') { stapel.push(it.path); continue; }
        let voll; try { voll = store.resolve(it.path).full; } catch { continue; }
        yield { name: 'dateien/' + it.path, daten: () => ruhe.oeffneLesestrom(voll, datenKey) };
      }
    }
  }
  const exportRouter = express.Router();
  registriere({
    app: exportRouter, express, requireAdmin: (req, res, next) => (req.user && req.user.role === 'admin' ? next() : res.status(req.user ? 403 : 401).type('text').send('Nur für Administratoren (bitte anmelden).')),
    appName: 'Dateien', version: '', basis: '/admin/export-alles', zurueck: '/',
    lade: () => { try { return JSON.parse(fs.readFileSync(schluesselDatei, 'utf8')); } catch { return null; } },
    speichere: (d) => fs.writeFileSync(schluesselDatei, JSON.stringify(d), { mode: 0o600 }),
    benutzer: (req) => req.user.username, hat2fa: (req) => !!req.user.ton,
    pruefe2fa: (req, code) => auth.pruefeZweitfaktor(req.user, code),
    eintraege: () => exportEintraege(),
    audit: (req, aktion, ok) => quiet.log('[audit] ' + aktion + ' ' + req.user.username + (ok ? '' : ' (abgelehnt)')),
  });
  app.use(exportRouter);
  app.use('/assets', statisch.assets);
  app.get('/', (req, res) => {
    // Eine eigene html/index.html (ältere Installationen) hat weiter Vorrang.
    const custom = path.join(htmlDir, 'index.html');
    statisch.sende(req, res, fs.existsSync(custom) ? custom : path.join(baseDir, 'public', 'index.html'), { maxAge: 0 });
  });

  app.use('/api', (req, res) => res.status(404).json({ error: 'Nicht gefunden.' }));
  app.use(nichtGefunden); // knappe 404 ohne Einzelheiten
  app.use((err, req, res, next) => { // eslint-disable-line no-unused-vars
    if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'Ungültige Anfrage.' });
    fail(res, err);
  });
  // Bestand verschlüsseln (einmalig, wiederholbar): JSON-Dateien und hochgeladene Dateien.
  for (const f of ['users.json', 'meta.json', 'settings.json']) {
    const p = path.join(dataDir, f);
    try {
      if (fs.existsSync(p) && !ev.istRuheVerschluesselt(fs.readFileSync(p))) ruhe.schreibeJson(p, ruhe.leseJson(p, datenKey, {}), datenKey);
    } catch (err) { quiet.error('[verschlüsselung]', f, err.message); }
  }
  try {
    store.raeumeAuf();
    const n = await ruhe.verschluesselOrdner(store.root, datenKey);
    if (n) quiet.log(`[verschlüsselung] ${n} vorhandene Datei(en) verschlüsselt.`);
  } catch (err) { quiet.error('[verschlüsselung] Dateien:', err.message); }
  return app;
}

module.exports = { createApp };

if (require.main === module) {
  const PORT = Number(process.env.PORT) || 3003;
  createApp().then(app => {
    const server = app.listen(PORT, process.env.BIND_HOST || '0.0.0.0', () => console.log(`FTP Webpage läuft auf Port ${PORT}`));
    // Node bricht Anfragen sonst nach 5 Minuten ab: große Uploads über langsame Leitungen kämen nie an.
    haerteServer(server, { requestMs: 6 * 60 * 60 * 1000 });
    let extern = null;
    if (app.locals.extern) {
      extern = app.locals.extern.listen(EXTERN_PORT, process.env.BIND_HOST || '0.0.0.0', () => console.log(`Außenzugang der Server-Freigaben auf Port ${EXTERN_PORT}`));
      extern.requestTimeout = 20 * 1000; extern.headersTimeout = 10 * 1000; extern.maxConnections = 200;
      extern.on('clientError', (err, socket) => socket.destroy()); // fehlerhafte Anfragen: Verbindung schließen, keine Fehlermeldung
    }
    // Sauber beenden (docker stop), statt nach 10 s hart abgebrochen zu werden.
    const ende = () => { app.locals.wache.schliesse(); if (extern) { extern.close(); extern.closeIdleConnections(); } server.close(() => process.exit(0)); server.closeIdleConnections(); setTimeout(() => process.exit(0), 8000).unref(); };
    process.on('SIGTERM', ende); process.on('SIGINT', ende);
  }).catch(err => { console.error('Start fehlgeschlagen:', err.message); process.exit(1); });
}
