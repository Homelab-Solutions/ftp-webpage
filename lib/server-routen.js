'use strict';
// Verwaltung der Server-Freigaben (nur Administrator, normaler Port): Ordner ansehen, hochladen, Freigaben, Sperren, Protokoll.
const express = require('express');
const path = require('path');
const multer = require('multer');
const { herkunft } = require('./server-wache');
const { sende } = require('./server-ordner');

function createServerRoutes({ wache, ordner, quiet, maxUploadMb, maxFiles, externPort }) {
  const r = express.Router();
  r.use((req, res, next) => {
    res.set('Cache-Control', 'no-store');
    if (!req.user) return res.status(401).json({ error: 'Bitte anmelden.' });
    if (req.user.role !== 'admin') return res.status(403).json({ error: 'Nur für Administratoren.' });
    const h = herkunft(req);
    // Von außen genügt ein Passwort allein nicht für den Zugriff auf Serverdaten.
    if (h.extern && !req.user.ton) {
      wache.audit('admin-abgelehnt', { ip: h.ip, wer: req.user.username, text: 'Server-Ordner von außen ohne 2FA abgelehnt' });
      return res.status(403).json({ error: 'Von außerhalb des Heimnetzes sind die Server-Ordner nur mit eingerichteter 2FA erreichbar.' });
    }
    req.notiere = (art, text, freigabe) => wache.audit(art, { ip: h.ip, wer: req.user.username, ua: req.headers['user-agent'], text, freigabe });
    return next();
  });
  const sicher = fn => async (req, res) => {
    try { await fn(req, res); } catch (err) {
      const status = err.status || 500;
      if (status === 500) quiet.error('[server-freigabe]', err);
      if (res.headersSent) return res.destroy();
      return res.status(status).json({ error: status === 500 ? 'Interner Fehler.' : err.message });
    }
  };

  r.get('/status', sicher(async (req, res) => {
    const s = wache.status();
    res.json({ ...s, vorhanden: ordner.vorhanden(), ordner: ordner.pfad, externPort, vertrautProxy: !!req.app.get('trust proxy'), maxUploadMb, maxFiles, totp: !!req.user.ton });
  }));
  r.get('/liste', sicher(async (req, res) => { res.json(await ordner.liste(req.query.pfad)); }));
  r.get('/datei', sicher(async (req, res) => {
    const d = await ordner.oeffne(req.query.pfad);
    req.notiere('admin-datei', `Geladen: ${d.rel}`);
    await sende(req, res, d);
  }));
  const upload = multer({
    storage: {
      _handleFile: (req, file, cb) => { ordner.ablegen(file.stream, req.query.pfad, file.originalname).then(name => cb(null, { filename: name }), cb); },
      _removeFile: (req, file, cb) => cb(null), // fertige Dateien bleiben, halbe räumt ablegen() selbst weg
    },
    limits: { fileSize: maxUploadMb * 1024 * 1024, files: maxFiles },
  }).array('files', maxFiles);
  r.post('/hochladen', (req, res) => upload(req, res, err => {
    const namen = (req.files || []).map(f => f.filename);
    if (namen.length) req.notiere('admin-hochladen', `Hochgeladen nach ${req.query.pfad}: ${namen.join(', ')}`);
    if (err) {
      if (!err.status && !err.code) quiet.error('[server-freigabe]', err);
      return res.status(err.status || (err.code ? 413 : 500)).json({ error: err.code === 'LIMIT_FILE_SIZE' ? `Datei zu groß (höchstens ${maxUploadMb} MB).` : err.status ? err.message : 'Upload fehlgeschlagen.' });
    }
    if (!namen.length) return res.status(400).json({ error: 'Keine Datei empfangen.' });
    return res.json({ ok: true, files: namen });
  }));
  r.post('/ordner', sicher(async (req, res) => {
    const { pfad, name } = req.body || {};
    const neu = await ordner.neuerOrdner(pfad, name);
    req.notiere('admin-ordner', `Ordner angelegt: ${neu}`);
    res.json({ ok: true, pfad: neu });
  }));
  r.post('/freigaben', sicher(async (req, res) => {
    const { pfad, passwort, tage } = req.body || {};
    const z = await ordner.art(pfad);
    if (!z.rel || !z.art) return res.status(400).json({ error: 'Bitte einen Ordner oder eine Datei wählen.' });
    const { freigabe: f, passwort: pw } = await wache.erstelle({ pfad: z.rel, art: z.art, name: path.basename(z.rel), passwort, tage, besitzer: req.user.username });
    req.notiere('admin-freigabe', `Freigabe erstellt: ${f.pfad}, ${tage} Tag(e)`, f);
    return res.json({ ok: true, id: f.id, token: f.token, passwort: pw, ablauf: f.ablauf });
  }));
  r.delete('/freigaben/:id', sicher(async (req, res) => {
    const f = wache.finde(req.params.id);
    if (!f) return res.status(404).json({ error: 'Nicht gefunden.' });
    wache.beende(f);
    req.notiere('admin-widerruf', `Freigabe widerrufen: ${f.pfad}`, f);
    return res.json({ ok: true });
  }));
  r.post('/trennen', sicher(async (req, res) => {
    const f = wache.finde(String((req.body || {}).id));
    if (!f) return res.status(404).json({ error: 'Nicht gefunden.' });
    wache.beendeSitzung(f.id);
    req.notiere('admin-trennen', 'Verbindung getrennt', f);
    return res.json({ ok: true });
  }));
  r.post('/entsperren', sicher(async (req, res) => {
    const ip = (req.body || {}).ip;
    if (ip !== undefined && (typeof ip !== 'string' || !ip)) return res.status(400).json({ error: 'Ungültige Adresse.' });
    wache.hebeAuf(ip);
    req.notiere('admin-entsperren', ip ? `Adresse freigegeben: ${ip}` : 'Alle Sperren aufgehoben');
    return res.json({ ok: true });
  }));
  r.put('/einstellungen', sicher(async (req, res) => {
    const { aktiv, adresse } = req.body || {}; const neu = {};
    if (aktiv !== undefined) { if (typeof aktiv !== 'boolean') return res.status(400).json({ error: 'Ungültige Einstellung.' }); neu.aktiv = aktiv; }
    if (adresse !== undefined) {
      let u = null; try { u = adresse === '' ? '' : new URL(adresse); } catch { /* ungültig */ }
      if (u === null || (u && (!['http:', 'https:'].includes(u.protocol) || u.pathname !== '/' || u.search || u.username))) return res.status(400).json({ error: 'Bitte nur die Adresse eingeben, z. B. https://freigabe.example.com' });
      neu.adresse = u ? u.origin : '';
    }
    wache.setzeEinstellungen(neu);
    if (aktiv !== undefined) req.notiere('admin-schalter', aktiv ? 'Außenzugang eingeschaltet' : 'Außenzugang ausgeschaltet');
    return res.json({ ok: true });
  }));
  r.get('/protokoll', sicher(async (req, res) => { res.json({ eintraege: wache.leseAudit({ max: 300 }) }); }));
  return r;
}

module.exports = { createServerRoutes };
