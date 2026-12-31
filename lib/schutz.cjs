// Schutz gegen Suchläufe, Rateversuche, Massen-Registrierung und Überlastung (docs/schutzstandard.md, 30.12.2026).
// Abhängigkeitsfrei. CommonJS; ESM-Projekte: import schutz from './schutz.cjs'.
//
// Interne Quellen (LAN, Tailscale, Docker, eigener Proxy, localhost) werden nie gesperrt. Sperren und Zähler liegen
// im Arbeitsspeicher: Ein Neustart löscht sie. Entsperren ohne Neustart: Adresse in die entsperrDatei schreiben.
'use strict';
const fs = require('fs');

const KOEDER = /^\/+(\.env|\.git|\.aws|\.ssh|wp-login\.php|wp-admin|wp-content|wp-includes|xmlrpc\.php|phpmyadmin|pma|vendor|actuator|cgi-bin|server-status)(\/|$|\.)/i;
// Das fragen normale Browser und Dienste von selbst an; zählt nie als Suchlauf.
const HARMLOS = /^\/(favicon[^/]*|apple-touch-icon[^/]*|robots\.txt|sitemap\.xml|manifest[^/]*|site\.webmanifest|sw\.js|\.well-known\/.*|.*\.map)$/i;
const SAMMELBOTS = /(sqlmap|nikto|nmap scripting|masscan|zgrab|nuclei|dirbuster|gobuster|wpscan|GPTBot|ClaudeBot|CCBot|Bytespider|Amazonbot|PetalBot|SemrushBot|AhrefsBot|MJ12bot|DotBot|DataForSeoBot|Scrapy)/i;
const STUNDE = 3_600_000;
const DAUER = [STUNDE, 4 * STUNDE, 24 * STUNDE];
const FENSTER = 5 * 60_000;
const MAX_QUELLEN = 20_000;
const REGISTRIERUNG_GESPERRT = 'Bitte melden Sie sich beim Administrator.';

function istIntern(adresse) {
  const a = String(adresse || '').toLowerCase().replace(/^::ffff:/, '');
  const v4 = /^(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}$/.exec(a);
  if (v4) {
    const x = Number(v4[1]);
    const y = Number(v4[2]);
    return x === 10 || x === 127 || (x === 172 && y >= 16 && y <= 31) || (x === 192 && y === 168) || (x === 169 && y === 254) || (x === 100 && y >= 64 && y <= 127);
  }
  if (a.includes(':')) return a === '::1' || /^f[cd]/.test(a) || /^fe[89ab]/.test(a);
  return true; // unbekannt: nie sperren
}

// X-Forwarded-For zählt nur, wenn der Aufruf vom eigenen (internen) Proxy kommt, und davon nur der letzte Eintrag.
function quelle(req, hinterProxy) {
  const direkt = req.socket?.remoteAddress || 'unbekannt';
  if (!hinterProxy || !istIntern(direkt)) return direkt;
  const weitergereicht = String(req.headers['x-forwarded-for'] || '').split(',').pop().trim();
  return weitergereicht.slice(0, 64) || direkt;
}

// Kopfzeilen-Zeitlimit gegen langsame Verbindungen; requestMs großzügig lassen, wenn große Uploads möglich sind.
function haerteServer(server, { kopfMs = 15_000, requestMs = 300_000 } = {}) {
  server.headersTimeout = kopfMs;
  server.requestTimeout = requestMs;
  server.maxHeadersCount = 100;
  return server;
}

function erzeugeSchutz({
  jetzt = () => Date.now(),
  melde = null,             // async (eintraege) => {} – höchstens eine Sammelmeldung je Stunde
  hinterProxy = false,
  maxUnbekannt = 20,
  maxAbgewiesen = 10,
  maxJeMinute = 300,
  registrierungenJeStunde = 10, // Zahl oder Funktion (Admin-Einstellung)
  eigeneWege = [],          // Köderwege, die es in diesem Projekt wirklich gibt (Anfang des Pfads)
  sammelBots = true,
  entsperrDatei = null,
} = {}) {
  const quellen = new Map();
  const zaehler = new Map(); // zusätzliche Begrenzungen: schluessel -> Zeitpunkte
  let registrierungen = [];  // { t, ip }
  let registrierungGemeldet = 0;
  let offen = [];
  let zuletztGemeldet = 0;
  let wecker = null;
  let dateiGeprueft = 0;

  function sammle(eintrag) {
    if (!melde) return;
    offen.push(eintrag);
    if (offen.length > 50) offen.shift();
    const sende = () => {
      wecker = null;
      if (!offen.length) return;
      const liste = offen;
      offen = [];
      zuletztGemeldet = jetzt();
      Promise.resolve().then(() => melde(liste)).catch(() => {});
    };
    const warte = zuletztGemeldet + STUNDE - jetzt();
    if (warte <= 0) sende();
    else if (!wecker) { wecker = setTimeout(sende, warte); wecker.unref?.(); }
  }

  function zustand(ip) {
    let z = quellen.get(ip);
    if (!z) {
      if (quellen.size >= MAX_QUELLEN) quellen.delete(quellen.keys().next().value);
      z = { unbekannt: [], abgewiesen: [], minute: 0, anzahl: 0, bis: 0, stufe: 0, grund: '', seit: 0 };
      quellen.set(ip, z);
    }
    return z;
  }

  function sperre(ip, z, grund, dauerMs) {
    const t = jetzt();
    if (z.bis < t - 7 * 24 * STUNDE) z.stufe = 0;
    const dauer = dauerMs || DAUER[Math.min(z.stufe, DAUER.length - 1)];
    z.stufe += 1;
    z.bis = t + dauer;
    z.grund = grund;
    z.seit = t;
    z.unbekannt = [];
    z.abgewiesen = [];
    sammle({ adresse: ip, grund, bis: new Date(z.bis).toISOString() });
  }

  function leseEntsperrDatei() {
    if (!entsperrDatei || jetzt() - dateiGeprueft < 5000) return;
    dateiGeprueft = jetzt();
    try {
      for (const ip of fs.readFileSync(entsperrDatei, 'utf8').split(/\s+/)) if (ip) quellen.delete(ip);
      fs.unlinkSync(entsperrDatei);
    } catch { /* keine Datei */ }
  }

  const rest = (z) => ({ ok: false, status: 403, warteSek: Math.ceil((z.bis - jetzt()) / 1000) });

  // Vor jeder Anfrage. { ok: true } oder { ok: false, status, warteSek }.
  function pruefe(ip, pfad, userAgent = '') {
    leseEntsperrDatei();
    if (istIntern(ip)) return { ok: true };
    const t = jetzt();
    const z = zustand(ip);
    if (z.bis > t) return rest(z);
    if (KOEDER.test(pfad) && !eigeneWege.some((w) => pfad.startsWith(w))) { sperre(ip, z, 'Köderweg'); return rest(z); }
    if (sammelBots && SAMMELBOTS.test(userAgent)) return { ok: false, status: 403, warteSek: 3600 };
    const minute = Math.floor(t / 60_000);
    if (z.minute !== minute) { z.minute = minute; z.anzahl = 0; }
    z.anzahl += 1;
    return z.anzahl > maxJeMinute ? { ok: false, status: 429, warteSek: 60 } : { ok: true };
  }

  // art: 'unbekannt' (Weg gibt es nicht) oder 'abgewiesen' (Anmeldung/Schlüssel falsch).
  function vermerke(ip, art, pfad = '') {
    if (istIntern(ip) || (art === 'unbekannt' && HARMLOS.test(pfad))) return;
    const t = jetzt();
    const z = zustand(ip);
    if (z.bis > t) return;
    z[art] = [...z[art].filter((x) => t - x < FENSTER), t];
    if (art === 'unbekannt' && z[art].length > maxUnbekannt) sperre(ip, z, 'viele unbekannte Wege');
    if (art === 'abgewiesen' && z[art].length >= maxAbgewiesen) sperre(ip, z, 'viele abgewiesene Anmeldungen');
  }

  // Strengere Grenze für einzelne teure Wege (Anmeldung, Reset, Export, Suche). false = ablehnen (429).
  function begrenze(schluessel, max, fensterMs = 60_000) {
    const t = jetzt();
    const liste = (zaehler.get(schluessel) || []).filter((x) => t - x < fensterMs);
    if (liste.length >= max) { zaehler.set(schluessel, liste); return false; }
    liste.push(t);
    if (!zaehler.has(schluessel) && zaehler.size >= MAX_QUELLEN) zaehler.delete(zaehler.keys().next().value);
    zaehler.set(schluessel, liste);
    return true;
  }

  // Vor dem Anlegen eines Kontos durch Selbstregistrierung. Zählt den Versuch, wenn er erlaubt ist.
  // Vom Admin angelegte Konten gehören nicht hier hinein.
  function registrierung(ip) {
    const t = jetzt();
    registrierungen = registrierungen.filter((r) => t - r.t < STUNDE);
    const roh = Number(typeof registrierungenJeStunde === 'function' ? registrierungenJeStunde() : registrierungenJeStunde);
    const max = Number.isInteger(roh) && roh >= 0 ? roh : 10;
    if (registrierungen.length < max) {
      registrierungen.push({ t, ip });
      return { ok: true };
    }
    if (!istIntern(ip)) {
      const z = zustand(ip);
      if (z.bis <= t && registrierungen.filter((r) => r.ip === ip).length >= 3) sperre(ip, z, 'Registrierungsgrenze', 24 * STUNDE);
    }
    if (t - registrierungGemeldet >= STUNDE) {
      registrierungGemeldet = t;
      sammle({ adresse: ip, grund: `Registrierungsgrenze erreicht (${max} je Stunde)` });
    }
    return { ok: false, status: 429, meldung: REGISTRIERUNG_GESPERRT };
  }

  const liste = () => [...quellen].filter(([, z]) => z.bis > jetzt())
    .map(([adresse, z]) => ({ adresse, grund: z.grund, seit: new Date(z.seit).toISOString(), bis: new Date(z.bis).toISOString() }))
    .sort((a, b) => b.seit.localeCompare(a.seit));

  const hebeAuf = (ip) => quellen.delete(String(ip));

  // Express/Connect und reines http: vor allen Routen einhängen. Antworten mit 404 zählen als unbekannter Weg.
  function middleware(req, res, next) {
    const ip = quelle(req, hinterProxy);
    const pfad = String(req.url || '/').split('?')[0];
    req.schutzQuelle = ip;
    const p = pruefe(ip, pfad, req.headers['user-agent']);
    if (!p.ok) {
      res.writeHead(p.status, { 'Retry-After': p.warteSek, 'Content-Length': 0, Connection: 'close' });
      return res.end();
    }
    res.on('finish', () => { if (res.statusCode === 404) vermerke(ip, 'unbekannt', pfad); });
    return next();
  }

  return { middleware, pruefe, vermerke, begrenze, registrierung, liste, hebeAuf };
}

// Letzte Route: knappe Antwort ohne Seite und ohne Einzelheiten.
function nichtGefunden(req, res) {
  res.writeHead(404, { 'Content-Length': 0 });
  res.end();
}

module.exports = { erzeugeSchutz, nichtGefunden, haerteServer, istIntern, quelle, REGISTRIERUNG_GESPERRT };
