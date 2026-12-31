'use strict';
// HTTP-Routen für private Freigaben (siehe lib/freigaben.js für die Sicherheitsregeln).
const fs = require('fs');
const path = require('path');
const { pipeline } = require('stream');
const multer = require('multer');
const ruhe = require('./ruhe-verschluesselung');
const { createFreigaben, COOKIE_PREFIX } = require('./freigaben');

const NICHT_VERFUEGBAR = 'Diese Freigabe ist nicht (mehr) verfügbar.';

function installiere(app, { store, datenKey, dataDir, quiet, needLogin, fail, maxUploadMb, maxFiles, publicDir, besitzerAktiv, schutz }) {
  const frg = createFreigaben({ dataDir, store, datenKey, quiet, besitzerAktiv });
  const ohneCache = (res) => { res.set('Cache-Control', 'no-store'); res.set('Referrer-Policy', 'no-referrer'); res.set('X-Robots-Tag', 'noindex, nofollow'); };
  const httpFehler = (res, err) => {
    const status = err.status || 500;
    if (status === 500) quiet.error('[freigabe]', err);
    res.status(status).json({ error: status === 500 ? 'Interner Fehler.' : err.message });
  };

  // ---------- Besitzer / Verwaltung (Anmeldung nötig) ----------
  app.get('/api/freigaben', needLogin, (req, res) => {
    res.set('Cache-Control', 'no-store');
    const sichtbar = frg.alle().filter(f => req.user.role === 'admin' || f.besitzer === req.user.username);
    res.json({ freigaben: sichtbar.map(f => ({ ...frg.oeffentlich(f), link: f.status === 'aktiv' ? `/s/${f.token}` : null })) });
  });

  app.post('/api/freigaben', needLogin, async (req, res) => {
    try {
      const { pfad, modus, passwort, tage } = req.body || {};
      if (typeof pfad !== 'string') return res.status(400).json({ error: 'Bitte einen Ordner oder eine Datei wählen.' });
      const { eintrag, passwort: pw } = await frg.erstelle({ pfad, modus, passwort, tage, besitzer: req.user.username });
      res.set('Cache-Control', 'no-store');
      res.json({ ok: true, id: eintrag.id, link: `/s/${eintrag.token}`, passwort: pw, ablauf: eintrag.ablauf, modus: eintrag.modus });
    } catch (err) { httpFehler(res, err); }
  });

  app.delete('/api/freigaben/:id', needLogin, (req, res) => {
    const f = frg.finde(String(req.params.id));
    if (!f || (req.user.role !== 'admin' && f.besitzer !== req.user.username)) return res.status(404).json({ error: 'Nicht gefunden.' });
    frg.widerrufe(f, 'widerrufen');
    quiet.log(`[freigabe] ${f.id} widerrufen von ${req.user.username}`);
    res.json({ ok: true });
  });

  // ---------- Empfänger (öffentlich, nur mit Link und Passwort) ----------
  // Die Seite selbst verrät nichts: unbekannter, abgelaufener oder widerrufener Link = dieselbe Antwort.
  app.get('/s/:token', (req, res) => {
    ohneCache(res);
    res.sendFile(path.join(publicDir, 'freigabe.html'), (err) => { if (err && !res.headersSent) res.status(500).end(); });
  });

  // Gemeinsame Prüfung für alle Freigabe-Routen (Link gültig, IP nicht gesperrt, Freischaltung vorhanden).
  function zugang(req, res, { nurInfo = false, modus } = {}) {
    ohneCache(res);
    const f = frg.laden(String(req.params.token || '').slice(0, 100));
    if (!f) { res.status(404).json({ error: NICHT_VERFUEGBAR }); return null; }
    if (!nurInfo && !frg.freigeschaltet(req, f)) { res.status(401).json({ error: 'Bitte zuerst das Passwort eingeben.', passwortNoetig: true }); return null; }
    if (modus === 'download' && f.modus === 'upload') { res.status(403).json({ error: 'Diese Freigabe erlaubt nur Hochladen.' }); return null; }
    if (modus === 'upload' && f.modus === 'download') { res.status(403).json({ error: 'Diese Freigabe erlaubt nur Herunterladen.' }); return null; }
    return f;
  }

  app.get('/api/s/:token/info', (req, res) => {
    const f = zugang(req, res, { nurInfo: true });
    if (!f) return;
    const entsperrt = frg.freigeschaltet(req, f);
    res.json({
      ...(entsperrt ? { name: f.name, art: f.art } : {}), // vor dem Passwort auch keinen Ordner- oder Dateinamen verraten
      modus: f.modus, ablauf: f.ablauf, entsperrt,
      gesperrtBis: frg.sperreWirkt(f) ? f.gesperrtBis : null,
    });
  });

  app.post('/api/s/:token/entsperren', (req, res) => {
    ohneCache(res);
    const token = String(req.params.token || '').slice(0, 100);
    const ip = req.ip || 'unbekannt';
    const f = frg.laden(token);
    if (!f) return res.status(404).json({ error: NICHT_VERFUEGBAR });
    const st = frg.versuchStarten(f, ip);
    if (st === 'ip') return res.status(429).json({ error: 'Zu viele Fehlversuche von dieser Adresse. Bitte später erneut versuchen.' });
    if (st === 'widerrufen') return res.status(404).json({ error: NICHT_VERFUEGBAR });
    if (st === 'gesperrt') return res.status(429).json({ error: 'Zu viele Fehlversuche. Diese Freigabe ist vorübergehend gesperrt.', gesperrtBis: f.gesperrtBis });
    const pw = req.body && typeof req.body.passwort === 'string' ? req.body.passwort.slice(0, 200) : '';
    frg.passwortPruefen(pw, f.hash).then((ok) => {
      frg.versuchEnde(f, ip, ok);
      if (!ok) schutz?.vermerke(req.schutzQuelle, 'abgewiesen');
      if (ok) {
        const c = frg.cookieFuer(f);
        res.set('Set-Cookie', `${c.name}=${c.wert}; Path=/; Max-Age=${Math.floor((c.exp - Date.now()) / 1000)}; HttpOnly; SameSite=Strict${req.secure || process.env.COOKIE_SECURE === 'true' ? '; Secure' : ''}`);
        return res.json({ ok: true });
      }
      if (frg.sperreWirkt(f)) return res.status(429).json({ error: 'Zu viele Fehlversuche. Diese Freigabe ist vorübergehend gesperrt.', gesperrtBis: f.gesperrtBis });
      if (f.status !== 'aktiv') return res.status(404).json({ error: NICHT_VERFUEGBAR });
      return res.status(401).json({ error: 'Passwort falsch.' });
    }, () => { frg.versuchEnde(f, ip, false); res.status(500).json({ error: 'Interner Fehler.' }); });
  });

  app.get('/api/s/:token/liste', (req, res) => {
    const f = zugang(req, res, { modus: 'download' });
    if (!f) return;
    try {
      if (f.art === 'datei') return res.json({ name: f.name, dir: '', items: [{ name: f.name, path: '', type: 'file', size: ruhe.groesseKlar(store.resolve(f.pfad).full) }] });
      const t = frg.imBereich(f, req.query.dir);
      const l = store.list(t.rel);
      const base = f.pfad;
      const items = l.items.map(it => ({ ...it, path: it.path.slice(base.length + 1), owner: undefined }));
      res.json({ name: f.name, dir: t.rel === base ? '' : t.rel.slice(base.length + 1), items });
    } catch (err) { httpFehler(res, err); }
  });

  app.get('/api/s/:token/datei', (req, res) => {
    const f = zugang(req, res, { modus: 'download' });
    if (!f) return;
    try {
      const t = frg.imBereich(f, req.query.pfad); // bei Einzeldatei: nur leerer Pfad erlaubt
      if (!fs.statSync(t.full).isFile()) return res.status(404).json({ error: 'Nicht gefunden.' });
      res.set('X-Content-Type-Options', 'nosniff');
      res.attachment(path.basename(t.full));
      res.set('Content-Length', String(ruhe.groesseKlar(t.full)));
      const strom = ruhe.oeffneLesestrom(t.full, datenKey);
      pipeline(strom, res, () => {}); // schließt die Datei auch bei abgebrochenem Download
    } catch (err) { httpFehler(res, err); }
  });

  // Upload: Zielordner wird vor dem Empfang geprüft; die Datei landet verschlüsselt im Freigabe-Ordner, sonst nirgends.
  const ablage = {
    _handleFile(req, file, cb) {
      const ziel = req.freigabeZiel;
      store.ablegen(file.stream, ziel.full, file.originalname).then((r) => cb(null, { ...r, rel: ziel.rel }), cb);
    },
    _removeFile(req, file, cb) { if (!file.path) return cb(null); fs.unlink(file.path, () => cb(null)); },
  };
  const upload = multer({ storage: ablage, limits: { fileSize: maxUploadMb * 1024 * 1024, files: maxFiles } });

  app.post('/api/s/:token/hochladen', (req, res, next) => {
    const f = zugang(req, res, { modus: 'upload' });
    if (!f) return;
    try {
      if (f.art !== 'ordner') return res.status(403).json({ error: 'Diese Freigabe erlaubt nur Herunterladen.' });
      const t = frg.imBereich(f, req.query.dir);
      if (!fs.statSync(t.full).isDirectory()) return res.status(400).json({ error: 'Zielordner ungültig.' });
      req.freigabeZiel = t;
      req.freigabeEintrag = f;
      next();
    } catch (err) { httpFehler(res, err); }
  }, (req, res) => {
    upload.array('files', maxFiles)(req, res, (err) => {
      if (err) {
        const msg = err.code === 'LIMIT_FILE_SIZE' ? `Datei zu groß (höchstens ${maxUploadMb} MB).`
          : err.code === 'LIMIT_FILE_COUNT' || err.code === 'LIMIT_UNEXPECTED_FILE' ? `Höchstens ${maxFiles} Dateien auf einmal.`
          : err.status ? err.message : 'Upload fehlgeschlagen.';
        if (!err.status && !err.code) quiet.error('[freigabe-upload]', err);
        return res.status(err.status || (err.code ? 413 : 500)).json({ error: msg });
      }
      if (!req.files || !req.files.length) return res.status(400).json({ error: 'Keine Datei empfangen.' });
      const f = req.freigabeEintrag;
      const names = req.files.map(file => {
        store.setOwner(`${req.freigabeZiel.rel}/${file.filename}`, `Gast (Freigabe „${f.name}“)`);
        return file.filename;
      });
      quiet.log(`[freigabe] ${names.length} Datei(en) hochgeladen in ${f.id}`);
      res.json({ ok: true, files: names });
    });
  });

  app.locals.freigaben = frg; // für Tests (Sperr-Zeiten, Ablauf)
  return frg;
}

module.exports = { installiere, COOKIE_PREFIX };
