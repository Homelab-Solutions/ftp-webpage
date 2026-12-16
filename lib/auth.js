'use strict';
// Benutzer, Passwörter (scrypt), signierte Sitzungs-Cookies, Login-Bremse.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { promisify } = require('util');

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
  const initialFile = path.join(dataDir, 'initial-admin-password.txt');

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
      if (fs.existsSync(usersFile)) db = JSON.parse(fs.readFileSync(usersFile, 'utf8'));
    } catch (err) {
      throw new Error('users.json nicht lesbar: ' + err.message);
    }
    if (!Array.isArray(db.users)) db.users = [];
  }
  function save() { writeAtomic(usersFile, JSON.stringify(db, null, 2)); }

  const find = name => db.users.find(u => u.username.toLowerCase() === String(name || '').toLowerCase());
  const publicUser = u => ({ username: u.username, role: u.role, disabled: !!u.disabled, created: u.created });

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
    DUMMY_HASH = await hashPassword('dummy-passwort-fuer-zeitausgleich');
    if (db.users.length) return;
    const username = (process.env.ADMIN_USER || 'admin').trim();
    let password = process.env.ADMIN_PASSWORD;
    let generated = false;
    if (!password || checkPassword(password)) {
      password = crypto.randomBytes(12).toString('base64url');
      generated = true;
    }
    if (!USER_RE.test(username)) throw new Error('ADMIN_USER ungültig (3–32 Zeichen: Buchstaben, Ziffern, . _ -)');
    db.users.push({
      username, role: 'admin', hash: await hashPassword(password), pwv: 1, created: new Date().toISOString(),
    });
    save();
    if (generated) {
      writeAtomic(initialFile, `Benutzer: ${username}\nPasswort: ${password}\nNach der ersten Anmeldung ändern und diese Datei löschen.\n`);
      log.log(`[auth] Administrator "${username}" angelegt. Startpasswort steht in ${initialFile} (Rechte 600).`);
    } else {
      log.log(`[auth] Administrator "${username}" mit Passwort aus ADMIN_PASSWORD angelegt.`);
    }
  }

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
      if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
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

  async function login(req, res, username, password) {
    const key = failKey(req, username);
    const wait = blocked(key);
    if (wait) return { status: 429, error: `Zu viele Versuche. Bitte in ${Math.ceil(wait / 60)} Min. erneut versuchen.` };
    const u = find(username);
    const ok = await verifyPassword(String(password || ''), u ? u.hash : DUMMY_HASH);
    if (!u || !ok || u.disabled) {
      noteFail(key);
      return { status: 401, error: 'Benutzername oder Passwort falsch.' };
    }
    fails.delete(key);
    setCookie(req, res, makeToken(u));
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
    if (find(username)) return { status: 409, error: 'Benutzername ist schon vergeben.' };
    const u = { username, role, hash: await hashPassword(password), pwv: 1, created: new Date().toISOString() };
    db.users.push(u);
    save();
    return { status: 201, user: publicUser(u) };
  }
  async function updateUser(username, { password, role, disabled }) {
    const u = find(username);
    if (!u) return { status: 404, error: 'Benutzer nicht gefunden.' };
    const wasActiveAdmin = u.role === 'admin' && !u.disabled;
    const nextRole = role === undefined ? u.role : role;
    const nextDisabled = disabled === undefined ? !!u.disabled : !!disabled;
    if (!ROLES.includes(nextRole)) return { status: 400, error: 'Unbekannte Rolle.' };
    if (wasActiveAdmin && (nextRole !== 'admin' || nextDisabled) && admins().length <= 1) {
      return { status: 409, error: 'Der letzte aktive Administrator kann nicht herabgestuft oder gesperrt werden.' };
    }
    if (password !== undefined) {
      const pwErr = checkPassword(password);
      if (pwErr) return { status: 400, error: pwErr };
      u.hash = await hashPassword(password);
      u.pwv = (u.pwv || 1) + 1; // beendet bestehende Sitzungen
    }
    if (nextDisabled && !u.disabled) u.pwv = (u.pwv || 1) + 1;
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
    if (!(await verifyPassword(String(oldPw || ''), u.hash))) return { status: 403, error: 'Das bisherige Passwort stimmt nicht.' };
    const r = await updateUser(u.username, { password: newPw });
    if (r.status === 200) setCookie(req, res, makeToken(find(u.username))); // aktuelle Sitzung bleibt gültig
    return r;
  }

  return {
    init, userFromRequest, login, logout, createUser, updateUser, deleteUser, changeOwnPassword,
    listUsers: () => db.users.map(publicUser), publicUser, ROLES,
  };
}

module.exports = { createAuth, SESSION_COOKIE, MIN_PASSWORD };
