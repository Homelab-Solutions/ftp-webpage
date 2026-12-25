'use strict';
// Sicherer Zugriff auf den Dateiordner: Pfadprüfung, Namensbereinigung, Besitzer-Merkliste.
const fs = require('fs');
const path = require('path');
const ev = require('./export-verschluesselung');
const ruhe = require('./ruhe-verschluesselung');

function createFiles(filesDir, dataDir) {
  fs.mkdirSync(filesDir, { recursive: true });
  const root = fs.realpathSync(filesDir);
  const metaFile = path.join(dataDir, 'meta.json');
  const datenKey = ev.datenschluessel(dataDir);
  let meta = {};
  try { meta = ruhe.leseJson(metaFile, datenKey, {}); } catch { meta = {}; }
  const saveMeta = () => {
    ruhe.schreibeJson(metaFile, meta, datenKey);
  };

  // Relativen Pfad prüfen und absolut auflösen. Wirft bei Ausbruchsversuchen.
  function resolve(rel, { mustExist = true } = {}) {
    const text = String(rel || '').replace(/\\/g, '/');
    if (text.includes('\0')) throw bad('Ungültiger Pfad.');
    const parts = text.split('/').filter(Boolean);
    if (parts.some(p => p === '..' || p === '.' || p.startsWith('.'))) throw bad('Ungültiger Pfad.');
    const full = path.join(root, ...parts);
    if (full !== root && !full.startsWith(root + path.sep)) throw bad('Ungültiger Pfad.');
    // Jede vorhandene Stufe darf kein Symlink sein.
    let cur = root;
    for (const p of parts) {
      cur = path.join(cur, p);
      let st;
      try { st = fs.lstatSync(cur); } catch { if (mustExist) throw notFound(); break; }
      if (st.isSymbolicLink()) throw bad('Ungültiger Pfad.');
    }
    return { full, rel: parts.join('/') };
  }

  // Dateinamen bereinigen (Pfade, Steuerzeichen, Sonderzeichen, Länge).
  function cleanName(name) {
    let n = String(name || '');
    // multer liefert Namen als latin1 – zurück nach UTF-8, wenn das gültig ist.
    const re = Buffer.from(n, 'latin1').toString('utf8');
    if (!re.includes('�')) n = re;
    n = n.split(/[\\/]/).pop().normalize('NFC');
    n = n.replace(/[\u0000-\u001f\u007f<>:"|?*]/g, '_').trim().replace(/^\.+/, '').replace(/[ .]+$/, '');
    while (Buffer.byteLength(n) > 200) n = n.slice(0, -1);
    return n || 'datei';
  }
  function uniqueName(dir, name) {
    if (!fs.existsSync(path.join(dir, name))) return name;
    const ext = path.extname(name);
    const base = name.slice(0, name.length - ext.length);
    for (let i = 1; i < 10000; i++) {
      const c = `${base} (${i})${ext}`;
      if (!fs.existsSync(path.join(dir, c))) return c;
    }
    return `${base}-${Date.now()}${ext}`;
  }

  function list(rel) {
    const { full, rel: r } = resolve(rel);
    if (!fs.statSync(full).isDirectory()) throw bad('Kein Ordner.');
    const items = [];
    for (const e of fs.readdirSync(full, { withFileTypes: true })) {
      if (e.name.startsWith('.') || e.isSymbolicLink()) continue;
      const p = r ? `${r}/${e.name}` : e.name;
      let st;
      try { st = fs.statSync(path.join(full, e.name)); } catch { continue; }
      items.push({
        name: e.name, path: p, type: e.isDirectory() ? 'directory' : 'file',
        size: e.isDirectory() ? null : (ruhe.istDateiVerschluesselt(path.join(full, e.name)) ? ruhe.klartextGroesse(st.size) : st.size), mtime: st.mtimeMs, owner: (meta[p] && meta[p].owner) || null,
      });
    }
    items.sort((a, b) => (a.type === b.type ? a.name.localeCompare(b.name, 'de', { numeric: true }) : a.type === 'directory' ? -1 : 1));
    return { dir: r, items };
  }

  const owner = rel => (meta[rel] && meta[rel].owner) || null;
  function setOwner(rel, user) { meta[rel] = { owner: user, at: Date.now() }; saveMeta(); }
  function remove(rel) {
    const { full, rel: r } = resolve(rel);
    if (!r) throw bad('Der Hauptordner kann nicht gelöscht werden.');
    const st = fs.lstatSync(full);
    if (st.isDirectory()) fs.rmSync(full, { recursive: true, force: true }); else fs.unlinkSync(full);
    for (const k of Object.keys(meta)) if (k === r || k.startsWith(r + '/')) delete meta[k];
    saveMeta();
  }
  function isEmptyDir(rel) {
    const { full } = resolve(rel);
    return fs.statSync(full).isDirectory() && fs.readdirSync(full).length === 0;
  }
  function mkdir(parentRel, name, user) {
    const clean = cleanName(name);
    if (clean !== String(name).trim() || clean.startsWith('.')) throw bad('Ordnername enthält unzulässige Zeichen.');
    const parent = resolve(parentRel);
    if (!fs.statSync(parent.full).isDirectory()) throw bad('Zielordner ungültig.');
    const rel = parent.rel ? `${parent.rel}/${clean}` : clean;
    const target = resolve(rel, { mustExist: false });
    if (fs.existsSync(target.full)) throw Object.assign(bad('Ordner existiert bereits.'), { status: 409 });
    fs.mkdirSync(target.full);
    setOwner(rel, user);
    return rel;
  }

  return { root, resolve, cleanName, uniqueName, list, owner, setOwner, remove, isEmptyDir, mkdir };
}

function bad(msg) { return Object.assign(new Error(msg), { status: 400 }); }
function notFound() { return Object.assign(new Error('Nicht gefunden.'), { status: 404 }); }

module.exports = { createFiles };
