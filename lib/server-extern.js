'use strict';
// Außenzugang der Server-Freigaben: eigene, winzige App auf einem eigenen Port. Sie kennt nur die Empfängerseite – keine Anmeldung,
// keine Verwaltung, kein Hochladen. Alles, was nicht erlaubt ist, bekommt dieselbe leere Seite (200, ohne Inhalt): falscher Link,
// gesperrte Adresse, gesperrter Zugang und Pause sind von außen nicht zu unterscheiden.
const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { herkunft } = require('./server-wache');
const { quelle } = require('./schutz.cjs');
const { sende } = require('./server-ordner');

const COOKIE = 's';
const FORM = /^\/([A-Za-z0-9_-]{43})(?:\/(offen|liste|datei|ende))?$/;
const METHODE = { undefined: 'GET', offen: 'POST', liste: 'GET', datei: 'GET', ende: 'POST' };

function createExtern({ wache, ordner, publicDir, trustProxy, quiet, schutz, hinterProxy }) {
  const seite = fs.readFileSync(path.join(publicDir, 'server-empfang.html'), 'utf8');
  const hash = tag => [...seite.matchAll(new RegExp(`<${tag}>([\\s\\S]*?)</${tag}>`, 'g'))].map(m => `'sha256-${crypto.createHash('sha256').update(m[1]).digest('base64')}'`).join(' ');
  const csp = `default-src 'none'; style-src ${hash('style')}; script-src ${hash('script')}; connect-src 'self'; img-src data:; form-action 'none'; base-uri 'none'; frame-ancestors 'none'`;

  const app = express();
  app.disable('x-powered-by'); app.disable('etag');
  app.set('query parser', 'simple');
  if (trustProxy) app.set('trust proxy', trustProxy);

  function leer(res) {
    if (res.headersSent) return res.destroy();
    for (const h of ['Content-Range', 'Content-Disposition', 'Accept-Ranges', 'Set-Cookie']) res.removeHeader(h);
    return res.status(200).set({ 'Content-Type': 'text/html; charset=utf-8', 'Content-Length': '0' }).end();
  }
  const cookieVon = req => { const m = new RegExp(`(?:^|;\\s*)${COOKIE}=([A-Za-z0-9_-]{43})(?:;|$)`).exec(String(req.headers.cookie || '')); return m ? m[1] : null; };
  const koerper = express.json({ limit: '2kb' });

  // Pfad innerhalb der Freigabe. Die Teile werden geprüft, bevor sie an den freigegebenen Ordner angehängt werden.
  function imBereich(f, roh) {
    const teile = String(roh || '').split('/').filter(Boolean);
    if (teile.some(t => t.startsWith('.'))) throw Object.assign(new Error('Ungültiger Pfad.'), { status: 400 });
    if (f.art === 'datei' && teile.length) throw Object.assign(new Error('Ungültiger Pfad.'), { status: 400 });
    return [f.pfad, ...teile].join('/');
  }

  async function behandle(req, res) {
    res.set({
      'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY',
      'X-Robots-Tag': 'noindex, nofollow, noarchive', 'Content-Security-Policy': csp, 'Cross-Origin-Resource-Policy': 'same-origin',
    });
    const h = herkunft(req); const ip = h.ip; const ua = String(req.headers['user-agent'] || '');
    if (req.secure) res.set('Strict-Transport-Security', 'max-age=15552000');
    if (h.unklar) { wache.audit('umgebung', { ip, ua, text: 'Abgewiesen: Anfrage kommt über einen Proxy, aber TRUST_PROXY ist nicht gesetzt' }); return leer(res); }
    if (h.extern && !req.secure) { wache.audit('umgebung', { ip, ua, text: 'Abgewiesen: Zugriff von außen ohne HTTPS' }); return leer(res); }

    // Köderwege, Sammel-Bots und Flut: auch hier nur die leere Seite, damit von außen nichts unterscheidbar ist.
    const sip = schutz ? quelle(req, hinterProxy) : null;
    if (schutz && !schutz.pruefe(sip, req.path, ua).ok) return leer(res);

    const m = FORM.exec(req.path);
    if (wache.adresseGesperrt(ip)) { wache.audit('blockiert', { ip, ua, text: 'Zugriffsversuch einer gesperrten Adresse' }); return leer(res); }
    if (wache.bereichGesperrt() || !wache.aktiv()) {
      if (m) wache.audit('blockiert', { ip, ua, freigabe: wache.findeToken(m[1]), text: 'Zugriffsversuch bei gesperrtem Außenzugang' });
      return leer(res);
    }
    if (!m) { if (!['/', '/favicon.ico', '/robots.txt'].includes(req.path)) wache.meldeUnbekannt(ip, ua, false, req.path); return leer(res); }
    const [, token, was] = m;
    const f = wache.findeToken(token);
    if (!f) { wache.meldeUnbekannt(ip, ua, !wache.beendeterLink(token), ''); return leer(res); }
    if (f.gesperrtBis > Date.now()) { wache.audit('blockiert', { ip, ua, freigabe: f, text: 'Zugriffsversuch auf gesperrte Freigabe' }); return leer(res); }
    if (req.method !== METHODE[was]) return leer(res);

    if (!was) {
      if (!wache.meldeAufruf(f, ip, ua)) return leer(res);
      wache.audit('seite', { ip, ua, freigabe: f, text: 'Link aufgerufen' });
      return res.type('html').send(seite);
    }
    if (req.method === 'POST') {
      let ursprung = ''; try { ursprung = new URL(req.headers.origin).host; } catch { /* fehlt */ }
      if (ursprung !== req.headers.host || req.headers['x-requested-with'] !== 'freigabe') return leer(res);
    }
    if (was === 'offen') {
      if (!wache.meldeAufruf(f, ip, ua)) return leer(res);
      await new Promise((ok, nein) => koerper(req, res, e => (e ? nein(e) : ok())));
      const r = await wache.entsperre(f, ip, ua, req.body && typeof req.body.passwort === 'string' ? req.body.passwort : '');
      if (r.art === 'leer') return leer(res);
      if (r.art === 'falsch') { schutz?.vermerke(sip, 'abgewiesen'); return res.json({ ok: false }); }
      res.set('Set-Cookie', `${COOKIE}=${r.wert}; Path=/${token}; HttpOnly; SameSite=Strict${req.secure ? '; Secure' : ''}`);
      return res.json({ ok: true });
    }
    // Ab hier nur mit bestehender Sitzung.
    const s = wache.sitzungVon(f, ip, ua, cookieVon(req));
    if (!s) return leer(res);
    if (was === 'ende') { wache.beendeSitzung(f.id); wache.audit('ende', { ip, ua, freigabe: f, text: 'Verbindung beendet' }); return res.json({ ok: true }); }
    try {
      const ziel = imBereich(f, req.query.pfad);
      const kopf = { name: f.name, art: f.art, ablauf: f.ablauf };
      if (was === 'liste') {
        if (f.art === 'datei') {
          const d = await ordner.oeffne(ziel); await d.griff.close();
          return res.json({ ...kopf, items: [{ name: d.name, path: '', type: 'file', size: d.groesse }] });
        }
        const l = await ordner.liste(ziel);
        wache.audit('liste', { ip, ua, freigabe: f, text: `Ordner angesehen: ${ziel}` });
        return res.json({ ...kopf, items: l.items.map(i => ({ ...i, path: i.path.slice(f.pfad.length + 1) })) });
      }
      if (s.strecken.size >= wache.REGEL.uebertragungen) return res.status(429).json({ error: 'Es laufen schon mehrere Downloads. Bitte warten, bis einer fertig ist.' });
      s.strecken.add(res);
      const frei = () => { s.strecken.delete(res); s.zuletzt = Date.now(); };
      res.once('close', frei);
      let d;
      try { d = await ordner.oeffne(ziel); } catch (err) { frei(); throw err; }
      // Zwischen Prüfung und Öffnen gesperrt? Dann nichts mehr ausliefern.
      if (res.destroyed) { await d.griff.close(); return undefined; }
      wache.audit('datei', { ip, ua, freigabe: f, text: `Download gestartet: ${ziel}` });
      const fertig = await sende(req, res, d);
      return wache.audit('datei-ende', { ip, ua, freigabe: f, text: `${fertig ? 'Übertragen' : 'Abgebrochen'}: ${ziel}` });
    } catch (err) {
      if (!err.status || err.status >= 500) quiet.error('[server-freigabe]', err.message);
      if (res.headersSent) return res.destroy();
      wache.audit('verweigert', { ip, ua, freigabe: f, text: `Nicht ausgeliefert: ${String(req.query.pfad || '').slice(0, 200)}` });
      return res.status(404).json({ error: 'Nicht verfügbar.' });
    }
  }
  app.use((req, res) => { behandle(req, res).catch(err => { if (!err.status) quiet.error('[server-freigabe]', err.message); leer(res); }); });
  app.use((err, req, res, next) => leer(res)); // eslint-disable-line no-unused-vars
  return app;
}

module.exports = { createExtern };
