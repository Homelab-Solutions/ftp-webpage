'use strict';
// Private Freigaben: ein Link + Passwort für genau einen Ordner oder eine Datei.
// Sicherheitsregeln (alle serverseitig, die Oberfläche ist nur Anzeige):
//  - Der Link trägt 256 Bit Zufall; gespeichert wird er nur verschlüsselt, das Passwort nur als scrypt-Hash.
//  - Jeder Zugriff prüft Status, Ablauf, Passwort-Freischaltung (signiertes Cookie je Freigabe) und den Pfad innerhalb der Freigabe.
//  - Sperre: 5 Fehlversuche je Freigabe → 15 min gesperrt (ohne Passwortprüfung); 15 Fehlversuche ohne Erfolg → Freigabe wird automatisch widerrufen.
//  - Zusätzlich 40 Fehlversuche je IP in einer Stunde (über alle Freigaben) → IP gesperrt.
//  - Änderung, Widerruf oder Sperre erhöhen `rev`; Cookies mit alter Revision sind sofort wertlos.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { promisify } = require('util');
const ruhe = require('./ruhe-verschluesselung');

const scrypt = promisify(crypto.scrypt);
const MODI = ['download', 'upload', 'both'];
const TAGE = [1, 7, 30];
const SPERRE_NACH = 5;
const SPERRE_MS = 15 * 60 * 1000;
const AUTO_WIDERRUF_NACH = 15;
const IP_MAX = 40;
const IP_FENSTER_MS = 60 * 60 * 1000;
const FREISCHALT_MS = 8 * 60 * 60 * 1000;
const ALPHABET = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789';
const AUFBEWAHREN_MS = 30 * 24 * 60 * 60 * 1000; // abgelaufene Einträge danach aus der Übersicht entfernen
const COOKIE_PREFIX = 'afs_';

const sha256 = s => crypto.createHash('sha256').update(s).digest('hex');

function erzeugePasswort(laenge = 14) {
  let out = '';
  for (let i = 0; i < laenge; i++) out += ALPHABET[crypto.randomInt(ALPHABET.length)];
  return out;
}

async function hashPasswort(pw) {
  const salt = crypto.randomBytes(16);
  const key = await scrypt(pw, salt, 64);
  return `scrypt$${salt.toString('hex')}$${key.toString('hex')}`;
}

async function pruefePasswort(pw, stored) {
  const [kind, saltHex, keyHex] = String(stored || '').split('$');
  if (kind !== 'scrypt' || !saltHex || !keyHex) return false;
  const expected = Buffer.from(keyHex, 'hex');
  const key = await scrypt(pw, Buffer.from(saltHex, 'hex'), expected.length);
  return key.length === expected.length && crypto.timingSafeEqual(key, expected);
}

function createFreigaben({ dataDir, store, datenKey, quiet, besitzerAktiv = () => true }) {
  const datei = path.join(dataDir, 'freigaben.json');
  let db;
  try { db = ruhe.leseJson(datei, datenKey, null); } catch (err) {
    // Nicht lesbar: beiseitelegen statt überschreiben.
    const weg = `${datei}.unlesbar-${Date.now()}`;
    try { fs.renameSync(datei, weg); } catch { /* nichts zu retten */ }
    quiet.error(`[freigabe] freigaben.json nicht lesbar (${err.message}), beiseitegelegt als ${path.basename(weg)}`);
  }
  if (!db || typeof db !== 'object') db = { geheimnis: crypto.randomBytes(32).toString('hex'), liste: [] };
  for (const f of db.liste) f.laufend = 0; // laufende Prüfungen überleben keinen Neustart
  const raeumeAuf = () => { const grenze = Date.now() - AUFBEWAHREN_MS; db.liste = db.liste.filter(f => f.ablauf > grenze); };
  raeumeAuf();
  const speichern = () => ruhe.schreibeJson(datei, db, datenKey);
  speichern();

  const ipFehler = new Map(); // IP -> { n, first }
  const ipGesperrt = ip => {
    const f = ipFehler.get(ip);
    if (!f) return false;
    if (Date.now() - f.first > IP_FENSTER_MS) { ipFehler.delete(ip); return false; }
    return f.n >= IP_MAX;
  };
  const ipFehlerNotieren = ip => {
    const f = ipFehler.get(ip);
    if (!f || Date.now() - f.first > IP_FENSTER_MS) ipFehler.set(ip, { n: 1, first: Date.now() });
    else f.n += 1;
    if (ipFehler.size > 5000) ipFehler.clear();
  };

  const finde = id => db.liste.find(f => f.id === id);
  const findeNachToken = token => {
    const h = sha256(String(token || ''));
    return db.liste.find(f => f.tokenHash === h) || null;
  };
  const aktiv = f => f.status === 'aktiv' && Date.now() < f.ablauf && besitzerAktiv(f.besitzer);
  const oeffentlich = f => ({
    id: f.id, name: f.name, pfad: f.pfad, art: f.art, modus: f.modus, status: f.status,
    erstellt: f.erstellt, ablauf: f.ablauf, besitzer: f.besitzer, gesperrtBis: f.gesperrtBis || null,
  });

  // Pfad innerhalb der Freigabe prüfen (relativ zum Wurzelordner der Freigabe). Wirft bei allem, was daneben liegt.
  function imBereich(f, relInFreigabe) {
    const sub = String(relInFreigabe || '').replace(/\\/g, '/').split('/').filter(Boolean).join('/');
    if (f.art === 'datei') {
      if (sub) throw Object.assign(new Error('Ungültiger Pfad.'), { status: 400 });
      return { full: store.resolve(f.pfad).full, rel: f.pfad };
    }
    const ziel = sub ? `${f.pfad}/${sub}` : f.pfad;
    const t = store.resolve(ziel);
    if (t.rel !== f.pfad && !t.rel.startsWith(f.pfad + '/')) throw Object.assign(new Error('Ungültiger Pfad.'), { status: 400 });
    return t;
  }

  function cookieWert(f, exp) {
    const mac = crypto.createHmac('sha256', db.geheimnis).update(`${f.id}|${f.rev}|${exp}`).digest('hex');
    return `${exp}.${mac}`;
  }
  function freigeschaltet(req, f) {
    const name = COOKIE_PREFIX + f.id;
    const eintrag = String(req.headers.cookie || '').split(';').map(s => s.trim()).find(s => s.startsWith(name + '='));
    if (!eintrag) return false;
    const [exp, mac] = eintrag.slice(name.length + 1).split('.');
    if (!/^[0-9]+$/.test(exp || '') || !/^[0-9a-f]+$/.test(mac || '')) return false;
    if (Number(exp) < Date.now()) return false;
    const a = Buffer.from(mac, 'hex'); const b = Buffer.from(cookieWert(f, exp).split('.')[1], 'hex');
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }

  function sperreWirkt(f) { return f.gesperrtBis && Date.now() < f.gesperrtBis; }
  function sperreSetzen(f) { f.gesperrtBis = Date.now() + SPERRE_MS; f.fehlSeit = 0; f.rev += 1; quiet.log(`[freigabe] ${f.id} für 15 min gesperrt (Fehlversuche)`); speichern(); }

  async function erstelle({ pfad, modus, passwort, tage, besitzer }) {
    if (!MODI.includes(modus)) throw Object.assign(new Error('Unbekannter Modus.'), { status: 400 });
    if (!TAGE.includes(Number(tage))) throw Object.assign(new Error('Gültigkeit: 1, 7 oder 30 Tage.'), { status: 400 });
    const ziel = store.resolve(pfad);
    if (!ziel.rel) throw Object.assign(new Error('Der Hauptordner kann nicht freigegeben werden.'), { status: 400 });
    const stat = fs.statSync(ziel.full);
    const art = stat.isDirectory() ? 'ordner' : stat.isFile() ? 'datei' : null;
    if (!art) throw Object.assign(new Error('Nur Ordner oder Dateien.'), { status: 400 });
    if (art === 'datei' && modus !== 'download') throw Object.assign(new Error('Eine einzelne Datei kann nur zum Herunterladen freigegeben werden.'), { status: 400 });
    let pw = passwort;
    if (pw === undefined || pw === '') pw = erzeugePasswort();
    if (typeof pw !== 'string' || pw.length < 8 || pw.length > 200) throw Object.assign(new Error('Passwort: mindestens 8 Zeichen.'), { status: 400 });
    const token = crypto.randomBytes(32).toString('base64url');
    const eintrag = {
      id: crypto.randomBytes(8).toString('hex'),
      tokenHash: sha256(token),
      token, // verschlüsselt auf der Platte (datenKey); nur der Besitzer sieht den Link
      art: art === 'ordner' ? 'ordner' : 'datei',
      pfad: ziel.rel,
      name: path.basename(ziel.rel),
      modus,
      hash: await hashPasswort(pw),
      erstellt: Date.now(),
      ablauf: Date.now() + Number(tage) * 24 * 60 * 60 * 1000,
      besitzer,
      status: 'aktiv',
      rev: 1,
      fehlSeit: 0,
      fehlGesamt: 0,
      laufend: 0,
      gesperrtBis: null,
    };
    raeumeAuf();
    db.liste.push(eintrag);
    speichern();
    quiet.log(`[freigabe] erstellt ${eintrag.id} (${eintrag.art}, ${modus}) von ${besitzer}`);
    return { eintrag, passwort: pw, token };
  }

  function widerrufe(f, grund) {
    f.status = grund || 'widerrufen';
    f.rev += 1;
    speichern();
  }

  // Gelöschter Ordner/Datei oder gelöschtes Konto: zugehörige Freigaben enden, sonst gälte der alte Link
  // für später neu angelegte Inhalte gleichen Namens.
  function widerrufeWo(passt) { for (const f of db.liste) if (f.status === 'aktiv' && passt(f)) widerrufe(f, 'widerrufen'); }
  const widerrufePfad = rel => widerrufeWo(f => f.pfad === rel || f.pfad.startsWith(rel + '/'));
  const widerrufeVon = name => widerrufeWo(f => f.besitzer.toLowerCase() === String(name).toLowerCase());

  // Laden für öffentliche Routen: nur gültige Freigabe, sonst null (ohne Hinweis, warum).
  function laden(token) {
    const f = findeNachToken(token);
    if (!f || !aktiv(f)) return null;
    return f;
  }

  return {
    erstelle, widerrufe, widerrufePfad, widerrufeVon, finde, oeffentlich, laden, imBereich, freigeschaltet, cookieWert, sperreWirkt,
    alle: () => db.liste.slice(),
    passwortPruefen: pruefePasswort,
    ipGesperrt, ipFehler,
    // Versuch VOR der Passwortprüfung eintragen: gleichzeitige Anfragen zählen mit (laufend),
    // sonst könnten beliebig viele parallel geprüft werden, bevor die Sperre greift.
    // Ergebnis: 'ok' (prüfen), 'ip' (Adresse gesperrt), 'gesperrt' (Freigabe kurz gesperrt), 'widerrufen' (automatisch beendet).
    versuchStarten(f, ip) {
      if (ipGesperrt(ip)) return 'ip';
      if (sperreWirkt(f)) return 'gesperrt';
      if (f.fehlGesamt + (f.laufend || 0) >= AUTO_WIDERRUF_NACH) { f.status = 'gesperrt'; f.rev += 1; speichern(); return 'widerrufen'; }
      if (f.fehlSeit + (f.laufend || 0) >= SPERRE_NACH) { sperreSetzen(f); return 'gesperrt'; }
      f.laufend = (f.laufend || 0) + 1;
      return 'ok';
    },
    versuchEnde(f, ip, ok) {
      f.laufend = Math.max(0, (f.laufend || 0) - 1);
      if (ok) { f.fehlSeit = 0; f.fehlGesamt = 0; f.gesperrtBis = null; speichern(); return; }
      f.fehlSeit += 1; f.fehlGesamt += 1; ipFehlerNotieren(ip);
      if (f.fehlGesamt >= AUTO_WIDERRUF_NACH) { f.status = 'gesperrt'; f.rev += 1; quiet.log(`[freigabe] ${f.id} nach ${f.fehlGesamt} Fehlversuchen automatisch gesperrt`); }
      else if (f.fehlSeit >= SPERRE_NACH) sperreSetzen(f);
      speichern();
    },
    cookieFuer(f) { const exp = Date.now() + Math.min(FREISCHALT_MS, Math.max(0, f.ablauf - Date.now())); return { name: COOKIE_PREFIX + f.id, wert: cookieWert(f, exp), exp }; },
    speichern,
    MODI, TAGE, FREISCHALT_MS,
  };
}

module.exports = { createFreigaben, erzeugePasswort, MODI, TAGE, COOKIE_PREFIX };
