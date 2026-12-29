'use strict';
// Wächter für Server-Freigaben: Freigaben, Sitzungen, Sperren und Protokoll. Getrennt von den normalen Freigaben (lib/freigaben.js).
//  - 3 falsche Passwörter (je Freigabe oder je Adresse, 24 h) → der ganze Außenzugang ist gesperrt: 1 Stunde, bei Wiederholung am selben Tag 24 Stunden.
//  - Zu viele fremde Adressen an gültigen Links oder beim Raten von Links → ebenfalls Sperre des Außenzugangs.
//  - Je Freigabe genau eine Sitzung (gebunden an Adresse und Browser). Eine zweite sperrt die Freigabe für 15 Minuten.
//  - Sperren stehen verschlüsselt auf der Platte, ein Neustart hebt sie nicht auf. Sitzungen enden mit dem Neustart.
const crypto = require('crypto');
const fs = require('fs');
const net = require('net');
const path = require('path');
const { promisify } = require('util');
const ruhe = require('./ruhe-verschluesselung');
const ev = require('./export-verschluesselung');

const scrypt = promisify(crypto.scrypt);
const MIN = 60 * 1000; const STD = 60 * MIN; const TAG = 24 * STD;
const REGEL = {
  falschMax: 3, falschFenster: TAG,
  bereichKurz: STD, bereichLang: TAG,
  freigabeSperre: 15 * MIN,
  fremdeAdressen: 5, fremdeFenster: STD,       // verschiedene Adressen, die gültige Links ohne Erfolg aufrufen
  rateAdressen: 5, rateFenster: 10 * MIN,      // verschiedene Adressen, die unbekannte Links in richtiger Form aufrufen
  unbekanntMax: 20, unbekanntFenster: 10 * MIN, adressSperre: TAG,
  leerlauf: 15 * MIN, sitzungMax: 8 * STD, uebertragungen: 3,
};
const TAGE = [1, 7, 30];
const AUDIT_MAX = 5 * 1024 * 1024;
const sha256 = s => crypto.createHash('sha256').update(s).digest('hex');
const gleich = (a, b) => { const x = Buffer.from(String(a)); const y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); };
const fehler = (status, text) => Object.assign(new Error(text), { status });

// Adresse vereinheitlichen; IPv6-Anschlüsse haben ein ganzes /64-Netz und zählen als eine Adresse.
function netz(ip) {
  let a = String(ip || '').toLowerCase().split('%')[0];
  const v4 = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(a);
  if (v4) a = v4[1];
  if (!net.isIPv6(a)) return a || 'unbekannt';
  const [links, rechts] = a.split('::');
  const l = links ? links.split(':') : []; const r = rechts ? rechts.split(':') : [];
  const voll = a.includes('::') ? [...l, ...Array(Math.max(0, 8 - l.length - r.length)).fill('0'), ...r] : l;
  if (a === '::1') return a;
  return voll.slice(0, 4).map(x => parseInt(x || '0', 16).toString(16)).join(':') + '::/64';
}
const PRIVAT = new net.BlockList();
for (const [n, b] of [['10.0.0.0', 8], ['172.16.0.0', 12], ['192.168.0.0', 16], ['127.0.0.0', 8], ['169.254.0.0', 16], ['100.64.0.0', 10]]) PRIVAT.addSubnet(n, b, 'ipv4');
for (const [n, b] of [['fc00::', 7], ['fe80::', 10], ['::1', 128]]) PRIVAT.addSubnet(n, b, 'ipv6');
function istPrivat(ip) {
  const a = String(ip || '').replace(/^::ffff:(?=\d+\.)/i, '').split('%')[0];
  return net.isIPv4(a) ? PRIVAT.check(a, 'ipv4') : net.isIPv6(a) ? PRIVAT.check(a, 'ipv6') : false;
}
// Gateway des Containers: Docker (IPv6, Userland-Proxy) und manche Router reichen Zugriffe von außen mit dieser Adresse durch.
// Dahinter kann also jeder stecken, sie zählt deshalb nicht als Heimnetz.
function leseGateways(text) {
  const out = new Set();
  for (const z of text.split('\n').slice(1)) { const [, ziel, gw] = z.trim().split(/\s+/); if (ziel === '00000000' && gw && gw !== '00000000') out.add(gw.match(/../g).reverse().map(x => parseInt(x, 16)).join('.')); }
  return out;
}
let gateways = new Set();
try { gateways = leseGateways(fs.readFileSync('/proc/net/route', 'utf8')); } catch { /* kein Linux */ }
// Woher kommt die Anfrage? "unklar" = Proxy davor, dem die App nicht vertraut (dann ist die echte Adresse unbekannt).
function herkunft(req) {
  const ueberProxy = ['x-forwarded-for', 'forwarded', 'x-real-ip', 'cf-connecting-ip'].some(h => req.headers[h] !== undefined);
  const unklar = ueberProxy && !req.app.get('trust proxy');
  return { ip: netz(req.ip), unklar, extern: unklar || !istPrivat(req.ip) || gateways.has(netz(req.ip)) };
}

const ZEICHEN = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789';
function neuesPasswort() {
  let s;
  do { s = Array.from({ length: 20 }, () => ZEICHEN[crypto.randomInt(ZEICHEN.length)]).join(''); } while (passwortMangel(s, ''));
  return s;
}
function passwortMangel(pw, name) {
  if (typeof pw !== 'string' || pw.length > 200) return 'Ungültiges Passwort.';
  if (pw.length < 14) return 'Zu kurz: mindestens 14 Zeichen.';
  const arten = [/[a-zäöüß]/, /[A-ZÄÖÜ]/, /[0-9]/, /[^a-zäöüßA-ZÄÖÜ0-9]/].filter(r => r.test(pw)).length;
  if (arten < 3) return 'Zu schwach: mindestens drei von vier Zeichenarten verwenden (klein, groß, Ziffer, Sonderzeichen).';
  if (new Set(pw).size < 8) return 'Zu schwach: zu viele gleiche Zeichen.';
  if (/passwor|password|qwert|12345|abcde|admin/i.test(pw)) return 'Zu schwach: enthält eine leicht erratbare Folge.';
  if (name && name.length >= 4 && pw.toLowerCase().includes(name.toLowerCase())) return 'Zu schwach: enthält den Namen des Ordners.';
  return null;
}

function createWache({ dataDir, datenKey, quiet, besitzerDarf = () => true }) {
  // ---------- Speicher ----------
  const datei = path.join(dataDir, 'server-freigaben.json');
  const LEER = () => ({ liste: [], bereich: { bis: 0, seit: 0, grund: '' }, adressen: {}, falsch: [], einstellungen: { aktiv: true, adresse: '' } });
  let db = null;
  try { db = ruhe.leseJson(datei, datenKey, null); } catch (err) {
    const weg = `${datei}.unlesbar-${Date.now()}`;
    try { fs.renameSync(datei, weg); } catch { /* nichts zu retten */ }
    quiet.error(`[server-freigabe] Speicher nicht lesbar (${err.message}), beiseitegelegt als ${path.basename(weg)}`);
  }
  db = Object.assign(LEER(), db || {});
  function speichern() {
    const jetzt = Date.now();
    db.liste = db.liste.filter(f => f.ablauf > jetzt - 30 * TAG);
    db.falsch = db.falsch.filter(x => x.t > jetzt - REGEL.falschFenster);
    for (const [ip, bis] of Object.entries(db.adressen)) if (bis < jetzt) delete db.adressen[ip];
    const ips = Object.keys(db.adressen);
    if (ips.length > 5000) for (const ip of ips.sort((a, b) => db.adressen[a] - db.adressen[b]).slice(0, ips.length - 5000)) delete db.adressen[ip];
    ruhe.schreibeJson(datei, db, datenKey);
  }

  // ---------- Protokoll: wichtige Ereignisse und Rauschen getrennt, damit ein Angreifer die wichtigen nicht verdrängt ----------
  const LAERM = new Set(['unbekannt', 'blockiert', 'umgebung']);
  const auditDatei = laerm => path.join(dataDir, laerm ? 'server-audit-versuche.jsonl' : 'server-audit.jsonl');
  const gebuendelt = new Map(); // Schlüssel -> { bis, n, e }
  function schreibe(e) {
    const f = auditDatei(LAERM.has(e.art));
    try {
      try { if (fs.statSync(f).size > AUDIT_MAX) fs.renameSync(f, f + '.1'); } catch { /* neu */ }
      fs.appendFileSync(f, ev.verschluessleFeld(JSON.stringify(e), datenKey) + '\n', { mode: 0o600 });
    } catch (err) { quiet.error('[server-freigabe] Protokoll:', err.message); }
  }
  function leereBuendel(alle) {
    const jetzt = Date.now();
    for (const [k, b] of gebuendelt) if (alle || b.bis < jetzt) { gebuendelt.delete(k); if (b.n) schreibe({ ...b.e, t: jetzt, n: b.n }); }
  }
  const uhr = setInterval(leereBuendel, MIN); uhr.unref();
  // Häufige, gleichartige Ereignisse je Adresse werden für eine Minute zusammengefasst; Fehlversuche, Sperren und Admin-Aktionen nie.
  const BUENDELN = new Set([...LAERM, 'seite', 'liste', 'datei', 'datei-ende', 'verweigert']);
  function audit(art, { ip = '', freigabe = null, text = '', wer = '', ua = '' } = {}) {
    const e = { t: Date.now(), art, ip, freigabe: freigabe ? { id: freigabe.id, name: freigabe.name } : null, text: String(text).slice(0, 300), wer, ua: String(ua || '').slice(0, 120) };
    if (!BUENDELN.has(art)) { schreibe(e); return; }
    let k = [art, ip, e.freigabe && e.freigabe.id, LAERM.has(art) ? '' : e.text, wer].join('|');
    if (LAERM.has(art) && gebuendelt.size > 500 && !gebuendelt.has(k)) { k = art + '|viele'; e.ip = 'viele Adressen'; e.freigabe = null; }
    const b = gebuendelt.get(k);
    if (b && b.bis > e.t) { b.n += 1; return; }
    if (b && b.n) schreibe({ ...b.e, t: e.t, n: b.n });
    gebuendelt.set(k, { bis: e.t + MIN, n: 0, e });
    schreibe(e);
  }
  function leseAudit({ max = 300, nur = '' } = {}) {
    leereBuendel(true);
    const out = [];
    for (const laerm of [false, true]) for (const f of [auditDatei(laerm), auditDatei(laerm) + '.1']) {
      let zeilen; try { zeilen = fs.readFileSync(f, 'utf8').split('\n').filter(Boolean); } catch { continue; }
      let n = 0;
      for (let i = zeilen.length - 1; i >= 0 && n < max; i--) {
        try { const e = JSON.parse(ev.entschluessleFeld(zeilen[i], datenKey)); if (!nur || e.art === nur) { out.push(e); n += 1; } } catch { /* beschädigte Zeile */ }
      }
    }
    return out.sort((a, b) => b.t - a.t).slice(0, max);
  }

  // ---------- Sitzungen ----------
  const sitzungen = new Map(); // Freigabe-ID -> { hash, ip, ua, start, zuletzt, strecken:Set }
  function beendeSitzung(id) {
    const s = sitzungen.get(id);
    if (!s) return;
    sitzungen.delete(id);
    for (const res of s.strecken) res.destroy();
  }
  function aktiveSitzung(id) {
    const s = sitzungen.get(id); const jetzt = Date.now();
    if (!s) return null;
    if (jetzt - s.start > REGEL.sitzungMax || (!s.strecken.size && jetzt - s.zuletzt > REGEL.leerlauf)) { beendeSitzung(id); return null; }
    return s;
  }

  // ---------- Sperren ----------
  const bereichGesperrt = () => db.bereich.bis > Date.now();
  function sperreBereich(grund, info = {}) {
    if (bereichGesperrt()) return;
    const jetzt = Date.now();
    const wiederholt = db.bereich.seit > jetzt - TAG;
    db.bereich = { seit: jetzt, bis: jetzt + (wiederholt ? REGEL.bereichLang : REGEL.bereichKurz), grund };
    if (info.ip) db.adressen[info.ip] = jetzt + REGEL.adressSperre;
    db.falsch = []; fremde.clear(); raten.clear();
    for (const id of [...sitzungen.keys()]) beendeSitzung(id);
    speichern();
    audit('sperre-bereich', { ...info, text: `${grund}. Außenzugang gesperrt für ${wiederholt ? '24 Stunden' : '1 Stunde'}.` });
    quiet.log(`[server-freigabe] Außenzugang gesperrt: ${grund}`);
  }
  function sperreFreigabe(f, ip, ua) {
    f.gesperrtBis = Date.now() + REGEL.freigabeSperre;
    beendeSitzung(f.id);
    speichern();
    audit('sperre-freigabe', { ip, ua, freigabe: f, text: 'Zweite Verbindung auf dieselbe Freigabe. Freigabe 15 Minuten gesperrt.' });
  }
  function sperreAdresse(ip, grund) {
    db.adressen[ip] = Date.now() + REGEL.adressSperre;
    speichern();
    audit('sperre-adresse', { ip, text: `${grund}. Adresse 24 Stunden gesperrt.` });
  }
  const adresseGesperrt = ip => (db.adressen[ip] || 0) > Date.now();

  const fremde = new Map(); // Adresse -> Zeit (gültiger Link ohne Erfolg)
  const raten = new Map(); // Adresse -> Zeit (unbekannter Link in richtiger Form)
  const unbekannt = new Map(); // Adresse -> { n, seit }
  function zaehle(map, ip, fenster) {
    const jetzt = Date.now();
    map.set(ip, jetzt);
    for (const [k, t] of map) if (jetzt - t > fenster) map.delete(k);
    return map.size;
  }
  function meldeUnbekannt(ip, ua, linkForm, pfad) {
    audit('unbekannt', { ip, ua, text: linkForm ? 'Unbekannter oder beendeter Link' : `Unbekannte Adresse ${String(pfad).slice(0, 80)}` });
    const jetzt = Date.now();
    const u = unbekannt.get(ip);
    if (!u || jetzt - u.seit > REGEL.unbekanntFenster) { if (unbekannt.size > 5000) unbekannt.delete(unbekannt.keys().next().value); unbekannt.set(ip, { n: 1, seit: jetzt }); }
    else if (++u.n >= REGEL.unbekanntMax) { unbekannt.delete(ip); sperreAdresse(ip, 'Ungewöhnlich viele Zugriffsversuche'); }
    if (linkForm && zaehle(raten, ip, REGEL.rateFenster) >= REGEL.rateAdressen) sperreBereich('Viele Adressen probieren unbekannte Links', { ip });
  }
  // Aufruf eines gültigen Links ohne Anmeldung. false = dadurch wurde gesperrt.
  function meldeAufruf(f, ip, ua) {
    const s = aktiveSitzung(f.id);
    if (s && s.ip === ip) return true;
    if (f.bekannt && f.bekannt.includes(ip)) return true; // war schon einmal mit richtigem Passwort da
    if (zaehle(fremde, ip, REGEL.fremdeFenster) >= REGEL.fremdeAdressen) { sperreBereich('Ungewöhnlich viele fremde Adressen an gültigen Links', { ip, ua, freigabe: f }); return false; }
    return true;
  }

  // ---------- Freigaben ----------
  const laeuft = f => f.status === 'aktiv' && Date.now() < f.ablauf && besitzerDarf(f.besitzer);
  const findeToken = token => { const h = sha256(token); const f = db.liste.find(x => gleich(x.tokenHash, h)); return f && laeuft(f) ? f : null; };
  const beendeterLink = token => { const h = sha256(token); return db.liste.some(x => gleich(x.tokenHash, h)); };
  const finde = id => db.liste.find(f => f.id === id) || null;

  async function erstelle({ pfad, art, name, passwort, tage, besitzer }) {
    if (!TAGE.includes(Number(tage))) throw fehler(400, 'Gültigkeit: 1, 7 oder 30 Tage.');
    const pw = passwort === undefined || passwort === '' ? neuesPasswort() : passwort;
    const mangel = passwortMangel(pw, name);
    if (mangel) throw fehler(400, mangel);
    const token = crypto.randomBytes(32).toString('base64url');
    const salz = crypto.randomBytes(16);
    const f = {
      id: crypto.randomBytes(8).toString('hex'), tokenHash: sha256(token), token, pfad, art, name, besitzer,
      hash: `${salz.toString('hex')}$${(await scrypt(pw, salz, 64)).toString('hex')}`,
      erstellt: Date.now(), ablauf: Date.now() + Number(tage) * TAG, status: 'aktiv', gesperrtBis: 0, bekannt: [], laeuftGerade: 0,
    };
    db.liste.push(f); speichern();
    return { freigabe: f, passwort: pw };
  }
  function beende(f) { f.status = 'widerrufen'; f.token = ''; beendeSitzung(f.id); speichern(); }

  // Passwort prüfen. Jeder Versuch zählt schon vor der Prüfung, gleichzeitige Anfragen kommen nicht an der Grenze vorbei.
  const pruefend = []; // { ip, id }
  async function entsperre(f, ip, ua, pw) {
    const offen = x => x.id === f.id || x.ip === ip;
    if (db.falsch.filter(offen).length + pruefend.filter(offen).length >= REGEL.falschMax) return { art: 'leer' };
    const lauf = { ip, id: f.id };
    pruefend.push(lauf);
    let ok = false;
    try {
      const [salz, soll] = f.hash.split('$').map(x => Buffer.from(x, 'hex'));
      ok = crypto.timingSafeEqual(await scrypt(String(pw).slice(0, 200), salz, 64), soll);
    } finally { pruefend.splice(pruefend.indexOf(lauf), 1); }
    // Während der Prüfung kann gesperrt oder widerrufen worden sein: auch das richtige Passwort zählt dann nicht mehr.
    if (bereichGesperrt() || adresseGesperrt(ip) || !laeuft(f) || f.gesperrtBis > Date.now()) return { art: 'leer' };
    if (!ok) {
      db.falsch.push({ t: Date.now(), ip, id: f.id });
      audit('falsch', { ip, ua, freigabe: f, text: `Falsches Passwort (${db.falsch.filter(x => x.id === f.id).length}. Versuch)` });
      if (db.falsch.filter(x => x.id === f.id).length >= REGEL.falschMax || db.falsch.filter(x => x.ip === ip).length >= REGEL.falschMax) {
        sperreBereich('Dreimal falsches Passwort', { ip, ua, freigabe: f });
        return { art: 'leer' };
      }
      speichern();
      return { art: 'falsch' };
    }
    const uaHash = sha256(String(ua || ''));
    const alt = aktiveSitzung(f.id);
    if (alt && !(alt.ip === ip && alt.ua === uaHash)) { sperreFreigabe(f, ip, ua); return { art: 'leer' }; }
    beendeSitzung(f.id);
    const wert = crypto.randomBytes(32).toString('base64url');
    sitzungen.set(f.id, { hash: sha256(wert), ip, ua: uaHash, start: Date.now(), zuletzt: Date.now(), strecken: new Set() });
    db.falsch = db.falsch.filter(x => !(x.id === f.id && x.ip === ip));
    f.bekannt = [ip, ...(f.bekannt || []).filter(x => x !== ip)].slice(0, 20);
    fremde.delete(ip);
    speichern();
    audit('offen', { ip, ua, freigabe: f, text: 'Mit richtigem Passwort geöffnet' });
    return { art: 'ok', wert };
  }
  // Gültige Sitzung zu Cookie, Adresse und Browser. Gültiges Cookie von anderswo = zweite Verbindung → Sperre.
  function sitzungVon(f, ip, ua, cookie) {
    const s = aktiveSitzung(f.id);
    if (!s || !cookie || !gleich(sha256(cookie), s.hash)) return null;
    if (s.ip !== ip || s.ua !== sha256(String(ua || ''))) { sperreFreigabe(f, ip, ua); return null; }
    s.zuletzt = Date.now();
    return s;
  }

  function status() {
    const jetzt = Date.now();
    return {
      einstellungen: { ...db.einstellungen },
      bereich: bereichGesperrt() ? { bis: db.bereich.bis, grund: db.bereich.grund } : null,
      adressen: Object.entries(db.adressen).filter(([, bis]) => bis > jetzt).map(([ip, bis]) => ({ ip, bis })).slice(0, 200),
      freigaben: db.liste.map(f => ({
        id: f.id, name: f.name, pfad: f.pfad, art: f.art, erstellt: f.erstellt, ablauf: f.ablauf, besitzer: f.besitzer,
        status: f.status !== 'aktiv' ? f.status : laeuft(f) ? 'aktiv' : f.ablauf <= jetzt ? 'abgelaufen' : 'ruht',
        gesperrtBis: f.gesperrtBis > jetzt ? f.gesperrtBis : null, verbunden: aktiveSitzung(f.id) ? sitzungen.get(f.id).ip : null, token: laeuft(f) ? f.token : null,
      })).reverse(),
    };
  }
  function hebeAuf(ip) {
    if (ip) delete db.adressen[ip];
    else { db.bereich = { bis: 0, seit: 0, grund: '' }; db.adressen = {}; db.falsch = []; fremde.clear(); raten.clear(); unbekannt.clear(); for (const f of db.liste) f.gesperrtBis = 0; }
    speichern();
  }
  function setzeEinstellungen(neu) {
    Object.assign(db.einstellungen, neu);
    if (!db.einstellungen.aktiv) for (const id of [...sitzungen.keys()]) beendeSitzung(id);
    speichern();
  }
  return {
    REGEL, audit, leseAudit, status, hebeAuf, setzeEinstellungen, erstelle, beende, finde, findeToken, beendeterLink, entsperre, sitzungVon, beendeSitzung,
    meldeUnbekannt, meldeAufruf, adresseGesperrt, bereichGesperrt, aktiv: () => db.einstellungen.aktiv,
    schliesse: () => { clearInterval(uhr); leereBuendel(true); },
    _db: () => db, _sitzungen: sitzungen,
  };
}

module.exports = { createWache, herkunft, leseGateways, netz, istPrivat, passwortMangel, neuesPasswort, sha256 };
