'use strict';
// Benutzer, Passwörter (scrypt), signierte Sitzungs-Cookies, Login-Bremse.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { promisify } = require('util');
const totp = require('./totp');
const ev = require('./export-verschluesselung');
const ruhe = require('./ruhe-verschluesselung');

const scrypt = promisify(crypto.scrypt);

const SESSION_COOKIE = 'ftp_session';
const SESSION_DAYS = Number(process.env.SESSION_DAYS) > 0 ? Number(process.env.SESSION_DAYS) : 7;
const USER_RE = /^[a-zA-Z0-9._-]{3,32}$/;
const MIN_PASSWORD = 10;
const ROLES = ['admin', 'user'];

function createAuth(dataDir, log = console) {
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  const usersFile = path.join(dataDir, 'users.json');
  const secretFile = path.join(dataDir, 'session.key');

  const datenKey = ev.datenschluessel(dataDir);

  function writeAtomic(file, text, mode = 0o600) {
    const tmp = `${file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, text, { mode });
    fs.renameSync(tmp, file);
  }

  // --- Geheimnis für die Cookie-Signatur ---
  let secret;
  if (process.env.SESSION_SECRET && process.env.SESSION_SECRET.length >= 16) {
    secret = Buffer.from(process.env.SESSION_SECRET);
  } else if (fs.existsSync(secretFile)) {
    secret = Buffer.from(fs.readFileSync(secretFile, 'utf8').trim(), 'hex');
  } else {
    secret = crypto.randomBytes(32);
    writeAtomic(secretFile, secret.toString('hex'));
  }

  // --- Benutzerspeicher ---
  let db = { users: [] };
  function load() {
    try {
      db = ruhe.leseJson(usersFile, datenKey, { users: [] });
    } catch (err) {
      throw new Error('users.json nicht lesbar: ' + err.message);
    }
    if (!Array.isArray(db.users)) db.users = [];
  }
  function save() { ruhe.schreibeJson(usersFile, db, datenKey); }

  const find = name => db.users.find(u => u.username.toLowerCase() === String(name || '').toLowerCase());
  const publicUser = u => ({ username: u.username, role: u.role, disabled: !!u.disabled, pending: !!u.pending, created: u.created, totp: !!u.ton, mustChange: !!u.mc });
  // Solange ein Administrator noch das Erstpasswort hat, zeigt die Anmeldeseite den Hinweis auf admin/admin.
  const erstzugangAktiv = () => db.users.some(u => u.mc && u.role === 'admin' && !u.disabled);

  async function hashPassword(pw) {
    const salt = crypto.randomBytes(16);
    const key = await scrypt(pw, salt, 64);
    return `scrypt$${salt.toString('hex')}$${key.toString('hex')}`;
  }
  async function verifyPassword(pw, stored) {
    const [kind, saltHex, keyHex] = String(stored || '').split('$');
    if (kind !== 'scrypt' || !saltHex || !keyHex) return false;
    const expected = Buffer.from(keyHex, 'hex');
    const key = await scrypt(pw, Buffer.from(saltHex, 'hex'), expected.length);
    return crypto.timingSafeEqual(key, expected);
  }
  let DUMMY_HASH = null; // gleicht die Antwortzeit bei unbekanntem Benutzer an

  function checkPassword(pw) {
    if (typeof pw !== 'string' || pw.length < MIN_PASSWORD) return `Passwort: mindestens ${MIN_PASSWORD} Zeichen.`;
    if (pw.length > 200) return 'Passwort: höchstens 200 Zeichen.';
    return null;
  }

  // --- Start: ersten Administrator anlegen ---
  async function init() {
    load();
    raeumePendingAuf();
    DUMMY_HASH = await hashPassword('dummy-passwort-fuer-zeitausgleich');
    if (db.users.length) return;
    const username = (process.env.ADMIN_USER || 'admin').trim();
    const gesetzt = process.env.ADMIN_PASSWORD;
    // Ohne ADMIN_PASSWORD: Erstzugang admin/admin, der Wechsel beim ersten Login ist Pflicht (serverseitig erzwungen).
    // Mit ADMIN_PASSWORD (mind. 10 Zeichen) gilt der vom Betreiber gesetzte Wert ohne Zwang.
    const ausUmgebung = !!gesetzt && !checkPassword(gesetzt);
    const password = ausUmgebung ? gesetzt : 'admin';
    if (!USER_RE.test(username)) throw new Error('ADMIN_USER ungültig (3–32 Zeichen: Buchstaben, Ziffern, . _ -)');
    const u = { username, role: 'admin', hash: await hashPassword(password), pwv: 1, created: new Date().toISOString() };
    if (!ausUmgebung) u.mc = true;
    db.users.push(u);
    save();
    log.log(ausUmgebung ? `[auth] Administrator "${username}" mit Passwort aus ADMIN_PASSWORD angelegt.`
      : `[auth] Administrator "${username}" mit dem Erstzugang admin/admin angelegt. Das Passwort muss bei der ersten Anmeldung geändert werden.`);
  }

  // --- 2FA: Geheimnis verschlüsselt im Benutzerspeicher ---
  const tkey = crypto.createHash('sha256').update(Buffer.concat([secret, Buffer.from('totp-v1')])).digest();
  function enc(text) {
    const iv = crypto.randomBytes(12);
    const c = crypto.createCipheriv('aes-256-gcm', tkey, iv);
    const data = Buffer.concat([c.update(text, 'utf8'), c.final()]);
    return [iv, c.getAuthTag(), data].map(b => b.toString('base64')).join(':');
  }
  function dec(payload) {
    const [iv, tag, data] = String(payload || '').split(':').map(x => Buffer.from(x || '', 'base64'));
    const d = crypto.createDecipheriv('aes-256-gcm', tkey, iv, { authTagLength: 16 });
    d.setAuthTag(tag);
    return Buffer.concat([d.update(data), d.final()]).toString('utf8');
  }
  const pendingSetup = new Map(); // Benutzer -> { secret, exp }

  // --- Sitzungs-Token (zustandslos, signiert) ---
  const sign = payload => crypto.createHmac('sha256', secret).update(payload).digest('base64url');
  function makeToken(u) {
    const body = Buffer.from(JSON.stringify({ u: u.username, v: u.pwv, e: Date.now() + SESSION_DAYS * 864e5 })).toString('base64url');
    return `${body}.${sign(body)}`;
  }
  function parseCookies(req) {
    const out = {};
    for (const part of String(req.headers.cookie || '').split(';')) {
      const i = part.indexOf('=');
      if (i <= 0) continue;
      const wert = part.slice(i + 1).trim();
      // Fremde Cookies desselben Hosts können ungültig kodiert sein; das darf die Anfrage nicht scheitern lassen.
      try { out[part.slice(0, i).trim()] = decodeURIComponent(wert); } catch { out[part.slice(0, i).trim()] = wert; }
    }
    return out;
  }
  function userFromRequest(req) {
    const token = parseCookies(req)[SESSION_COOKIE];
    if (!token) return null;
    const [body, sig] = token.split('.');
    if (!body || !sig) return null;
    const good = Buffer.from(sign(body));
    const got = Buffer.from(sig);
    if (good.length !== got.length || !crypto.timingSafeEqual(good, got)) return null;
    let data;
    try { data = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')); } catch { return null; }
    if (!data || data.e < Date.now()) return null;
    const u = find(data.u);
    if (!u || u.disabled || u.pwv !== data.v) return null;
    return u;
  }
  function setCookie(req, res, token) {
    const secure = req.secure || process.env.COOKIE_SECURE === 'true';
    const maxAge = token ? SESSION_DAYS * 86400 : 0;
    res.append('Set-Cookie',
      `${SESSION_COOKIE}=${token || ''}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAge}${secure ? '; Secure' : ''}`);
  }

  // --- Login-Bremse (im Speicher): 8 Fehlversuche je 15 min pro IP und Benutzer ---
  const fails = new Map();
  const WINDOW = 15 * 60 * 1000;
  const MAX_FAILS = 8;
  function failKey(req, username) { return `${req.ip}|${String(username).toLowerCase()}`; }
  function blocked(key) {
    const f = fails.get(key);
    if (!f) return 0;
    if (Date.now() - f.first > WINDOW) { fails.delete(key); return 0; }
    return f.count >= MAX_FAILS ? Math.ceil((WINDOW - (Date.now() - f.first)) / 1000) : 0;
  }
  function noteFail(key) {
    const f = fails.get(key);
    if (!f || Date.now() - f.first > WINDOW) fails.set(key, { count: 1, first: Date.now() });
    else f.count += 1;
    if (fails.size > 5000) fails.clear();
  }

  // Zusätzliche Bremse je IP (alle Benutzernamen): schützt vor Passwort-Sprühen über viele Konten.
  const IP_MAX = 40;
  const ipKey = req => `${req.ip}|*`;
  function ipGesperrt(req) {
    const f = fails.get(ipKey(req));
    if (!f) return 0;
    if (Date.now() - f.first > WINDOW) { fails.delete(ipKey(req)); return 0; }
    return f.count >= IP_MAX ? Math.ceil((WINDOW - (Date.now() - f.first)) / 1000) : 0;
  }
  // Versuch VOR der (langsamen) Passwortprüfung zählen, sonst rutschen gleichzeitige Anfragen an der Bremse vorbei.
  // Bei Erfolg nimmt die zurückgegebene Funktion den Versuch wieder heraus.
  function reserviere(...keys) {
    keys.forEach(noteFail);
    return () => keys.forEach(k => {
      if (!k.endsWith('|*')) { fails.delete(k); return; }
      const f = fails.get(k);
      if (f) f.count = Math.max(0, f.count - 1);
    });
  }
  const zuViele = wait => ({ status: 429, error: `Zu viele Versuche. Bitte in ${Math.ceil(wait / 60)} Min. erneut versuchen.` });

  async function login(req, res, username, password) {
    const key = failKey(req, username);
    const wait = blocked(key) || ipGesperrt(req);
    if (wait) return zuViele(wait);
    const u = find(username);
    const erfolg = reserviere(key, ipKey(req));
    const ok = await verifyPassword(String(password || ''), u ? u.hash : DUMMY_HASH);
    if (u && ok && u.pending) erfolg();
    if (u && ok && u.pending) return { status: 403, error: 'Dein Konto wartet noch auf die Freigabe durch den Administrator.' };
    if (!u || !ok || u.disabled) return { status: 401, error: 'Benutzername oder Passwort falsch.' };
    erfolg();
    if (u.ton) {
      const body = Buffer.from(JSON.stringify({ p: u.username, e: Date.now() + 5 * 60 * 1000 })).toString('base64url');
      return { status: 200, needs2fa: true, ticket: `${body}.${sign(body)}` };
    }
    setCookie(req, res, makeToken(u));
    return { status: 200, user: publicUser(u) };
  }

  // Zweiter Schritt: Ticket aus dem Passwort-Schritt (5 min) + Code oder Wiederherstellungscode
  async function login2fa(req, res, ticket, code) {
    const [body, sig] = String(ticket || '').split('.');
    let data;
    try {
      const good = Buffer.from(sign(body || ''));
      const got = Buffer.from(sig || '');
      if (good.length !== got.length || !crypto.timingSafeEqual(good, got)) throw new Error('sig');
      data = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    } catch { return { status: 401, error: 'Bitte erneut anmelden.' }; }
    if (!data.p || data.e < Date.now()) return { status: 401, error: 'Die Anmeldung ist abgelaufen. Bitte erneut anmelden.' };
    const key = `${failKey(req, data.p)}|2fa`;
    const wait = blocked(key) || ipGesperrt(req);
    if (wait) return zuViele(wait);
    const u = find(data.p);
    if (!u || u.disabled || !u.ton || !(await pruefeZweitfaktor(u, code))) {
      noteFail(key); noteFail(ipKey(req));
      return { status: 401, error: 'Der Code stimmt nicht.' };
    }
    fails.delete(key);
    setCookie(req, res, makeToken(u));
    return { status: 200, user: publicUser(u) };
  }

  async function pruefeZweitfaktor(u, eingabe) {
    const text = String(eingabe || '').trim();
    const z = totp.pruefeCode(dec(u.t), text, u.tc || 0);
    if (z !== null) { u.tc = z; save(); return true; }
    const rest = totp.verbrauche(u.tr || [], text);
    if (rest) { u.tr = rest; save(); return true; }
    return false;
  }
  function totpStart(u) {
    if (u.ton) return { status: 409, error: '2FA ist schon aktiv.' };
    const geheimnis = totp.neuesGeheimnis();
    pendingSetup.set(u.username, { geheimnis, exp: Date.now() + 15 * 60 * 1000 });
    return { status: 200, geheimnis, uri: totp.otpauthUri(geheimnis, u.username, 'Dateien') };
  }
  function totpAktivieren(u, code) {
    const p = pendingSetup.get(u.username);
    if (!p || p.exp < Date.now()) return { status: 400, error: 'Bitte die Einrichtung neu starten.' };
    const z = totp.pruefeCode(p.geheimnis, code);
    if (z === null) return { status: 400, error: 'Der Code stimmt nicht.' };
    const r = totp.neueWiederherstellungscodes();
    Object.assign(u, { t: enc(p.geheimnis), ton: true, tc: z, tr: r.hashes });
    pendingSetup.delete(u.username);
    save();
    return { status: 200, codes: r.klar };
  }
  async function totpAusschalten(u, password, code, req) {
    const sk = req ? `${failKey(req, u.username)}|aus` : null;
    if (sk && blocked(sk)) return zuViele(blocked(sk));
    if (!u.ton) return { status: 409, error: '2FA ist nicht aktiv.' };
    const erfolg = sk ? reserviere(sk) : () => {};
    if (!(await verifyPassword(String(password || ''), u.hash)) || !(await pruefeZweitfaktor(u, code))) return { status: 403, error: 'Passwort oder Code stimmt nicht.' };
    erfolg();
    Object.assign(u, { ton: false, t: undefined, tc: undefined, tr: undefined });
    save();
    return { status: 200 };
  }
  // Heikle Aktion (Version wechseln) mit Passwort und, falls aktiv, 2FA-Code bestätigen.
  async function bestaetige(u, password, code, req) {
    const sk = `${failKey(req, u.username)}|aktion`;
    if (blocked(sk)) return zuViele(blocked(sk));
    const erfolg = reserviere(sk);
    if (!(await verifyPassword(String(password || ''), u.hash)) || (u.ton && !(await pruefeZweitfaktor(u, code)))) return { status: 403, error: 'Passwort oder Code stimmt nicht.' };
    erfolg();
    return { status: 200 };
  }
  function totpZuruecksetzen(username) {
    const u = find(username);
    if (!u) return { status: 404, error: 'Benutzer nicht gefunden.' };
    Object.assign(u, { ton: false, t: undefined, tc: undefined, tr: undefined });
    u.pwv = (u.pwv || 1) + 1; // beendet bestehende Sitzungen
    save();
    return { status: 200, user: publicUser(u) };
  }
  function logout(req, res) { setCookie(req, res, null); }

  // --- Verwaltung ---
  const admins = () => db.users.filter(u => u.role === 'admin' && !u.disabled);

  async function createUser(username, password, role = 'user') {
    if (!USER_RE.test(username || '')) return { status: 400, error: 'Benutzername: 3–32 Zeichen (Buchstaben, Ziffern, . _ -).' };
    if (!ROLES.includes(role)) return { status: 400, error: 'Unbekannte Rolle.' };
    const pwErr = checkPassword(password);
    if (pwErr) return { status: 400, error: pwErr };
    const hash = await hashPassword(password); // vor der Namensprüfung, damit gleichzeitige Anfragen kein Konto doppelt anlegen
    if (find(username)) return { status: 409, error: 'Benutzername ist schon vergeben.' };
    const u = { username, role, hash, pwv: 1, created: new Date().toISOString() };
    db.users.push(u);
    save();
    return { status: 201, user: publicUser(u) };
  }
  // Selbstregistrierung: Konto ist gesperrt und "pending", bis der Administrator es freigibt (Entsperren).
  const PENDING_TAGE = 14;
  const MAX_PENDING = 50;
  function raeumePendingAuf() {
    const grenze = Date.now() - PENDING_TAGE * 864e5;
    const vorher = db.users.length;
    db.users = db.users.filter(u => !(u.pending && Date.parse(u.created) < grenze));
    if (db.users.length !== vorher) save();
  }
  async function registriere(username, password) {
    if (!USER_RE.test(username || '')) return { status: 400, error: 'Benutzername: 3–32 Zeichen (Buchstaben, Ziffern, . _ -).' };
    const pwErr = checkPassword(password);
    if (pwErr) return { status: 400, error: pwErr };
    const hash = await hashPassword(password);
    raeumePendingAuf();
    if (db.users.filter(u => u.pending).length >= MAX_PENDING) return { status: 503, error: 'Zurzeit sind keine neuen Anträge möglich. Bitte später erneut versuchen.' };
    if (find(username)) return { status: 202 }; // neutral: verrät nicht, ob der Name vergeben ist
    db.users.push({ username, role: 'user', hash, pwv: 1, created: new Date().toISOString(), disabled: true, pending: true });
    save();
    return { status: 202 };
  }
  async function updateUser(username, { password, role, disabled }) {
    const u = find(username);
    if (!u) return { status: 404, error: 'Benutzer nicht gefunden.' };
    let hash;
    if (password !== undefined) {
      const pwErr = checkPassword(password);
      if (pwErr) return { status: 400, error: pwErr };
      hash = await hashPassword(password);
    }
    const wasActiveAdmin = u.role === 'admin' && !u.disabled;
    const nextRole = role === undefined ? u.role : role;
    const nextDisabled = disabled === undefined ? !!u.disabled : !!disabled;
    if (!ROLES.includes(nextRole)) return { status: 400, error: 'Unbekannte Rolle.' };
    if (wasActiveAdmin && (nextRole !== 'admin' || nextDisabled) && admins().length <= 1) {
      return { status: 409, error: 'Der letzte aktive Administrator kann nicht herabgestuft oder gesperrt werden.' };
    }
    if (hash) {
      u.hash = hash;
      u.pwv = (u.pwv || 1) + 1; // beendet bestehende Sitzungen
    }
    if (nextDisabled && !u.disabled) u.pwv = (u.pwv || 1) + 1;
    if (u.pending && disabled === false) delete u.pending; // Freigabe eines beantragten Kontos
    u.role = nextRole;
    u.disabled = nextDisabled;
    save();
    return { status: 200, user: publicUser(u) };
  }
  function deleteUser(username) {
    const u = find(username);
    if (!u) return { status: 404, error: 'Benutzer nicht gefunden.' };
    if (u.role === 'admin' && !u.disabled && admins().length <= 1) {
      return { status: 409, error: 'Der letzte aktive Administrator kann nicht gelöscht werden.' };
    }
    db.users = db.users.filter(x => x !== u);
    save();
    return { status: 200 };
  }
  async function changeOwnPassword(u, oldPw, newPw, req, res) {
    const sk = `${failKey(req, u.username)}|pw`;
    if (blocked(sk)) return zuViele(blocked(sk));
    const erfolg = reserviere(sk);
    if (!(await verifyPassword(String(oldPw || ''), u.hash))) return { status: 403, error: 'Das bisherige Passwort stimmt nicht.' };
    erfolg();
    if (typeof newPw === 'string' && (newPw === oldPw || newPw.toLowerCase() === 'admin' || newPw.toLowerCase() === u.username.toLowerCase())) {
      return { status: 400, error: 'Das neue Passwort muss anders sein als das bisherige und darf nicht „admin“ oder der Benutzername sein.' };
    }
    const r = await updateUser(u.username, { password: newPw });
    if (r.status === 200) { delete u.mc; save(); }
    if (r.status === 200) setCookie(req, res, makeToken(find(u.username))); // aktuelle Sitzung bleibt gültig
    return r;
  }

  return {
    pruefeZweitfaktor, bestaetige, init, userFromRequest, login, login2fa, logout, totpStart, totpAktivieren, totpAusschalten, totpZuruecksetzen, find, createUser, updateUser, deleteUser, changeOwnPassword, registriere, erstzugangAktiv,
    listUsers: () => db.users.map(publicUser), publicUser, ROLES,
  };
}

module.exports = { createAuth, SESSION_COOKIE, MIN_PASSWORD };
