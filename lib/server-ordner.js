'use strict';
// Zugriff auf eingebundene Server-Ordner (z. B. Unraid-Freigaben unter /freigaben). Diese Dateien gehören nicht der App:
// Sie werden nie verschlüsselt, verändert, umbenannt oder gelöscht. Möglich sind nur Lesen, neue Datei und neuer Ordner (Administrator).
const fs = require('fs');
const fsp = require('fs/promises');
const path = require('path');
const crypto = require('crypto');
const { pipeline } = require('stream/promises');

const fehler = (status, text) => Object.assign(new Error(text), { status });
const LESEN = fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK;

// Betriebssystemfehler in verständliche Meldungen übersetzen (nur der Administrator sieht sie).
function uebersetze(err) {
  if (err.status) return err;
  if (['ENOENT', 'ENOTDIR'].includes(err.code)) return fehler(404, 'Nicht gefunden.');
  if (['ELOOP', 'ENAMETOOLONG'].includes(err.code)) return fehler(400, 'Ungültiger Pfad.');
  if (['EACCES', 'EPERM'].includes(err.code)) return fehler(403, 'Keine Berechtigung auf dem Server (PUID/PGID des Containers prüfen).');
  if (err.code === 'EROFS') return fehler(403, 'Dieser Server-Ordner ist nur lesbar eingebunden.');
  if (err.code === 'ENOSPC') return fehler(507, 'Kein Speicherplatz frei.');
  return err;
}

function createServerOrdner(wurzelPfad, { cleanName }) {
  let wurzel = null;
  try { if (fs.statSync(wurzelPfad).isDirectory()) wurzel = fs.realpathSync(wurzelPfad); } catch { /* nichts eingebunden */ }

  function teile(rel) {
    if (typeof rel !== 'string' && rel != null) throw fehler(400, 'Ungültiger Pfad.');
    const text = String(rel || '');
    if (text.includes('\0') || text.length > 4096) throw fehler(400, 'Ungültiger Pfad.');
    const t = text.split('/').filter(Boolean);
    if (t.some(p => p.startsWith('.'))) throw fehler(400, 'Ungültiger Pfad.'); // auch "." und ".." sowie versteckte Dateien
    return t;
  }
  // Ergebnis: geprüfter Pfad. realpath muss exakt der erwartete Pfad sein, damit ist jede Verknüpfung auf dem Weg ausgeschlossen.
  async function loese(rel) {
    if (!wurzel) throw fehler(404, 'Kein Server-Ordner eingebunden.');
    const t = teile(rel);
    const voll = path.join(wurzel, ...t);
    try { if (await fsp.realpath(voll) !== voll) throw fehler(400, 'Ungültiger Pfad.'); } catch (err) { throw uebersetze(err); }
    return { voll, rel: t.join('/') };
  }
  async function art(rel) {
    const z = await loese(rel);
    const st = await fsp.lstat(z.voll);
    return { ...z, art: st.isDirectory() ? 'ordner' : st.isFile() ? 'datei' : null };
  }
  async function liste(rel) {
    const z = await loese(rel);
    try {
      const eintraege = (await fsp.readdir(z.voll, { withFileTypes: true })).filter(e => !e.name.startsWith('.') && (e.isDirectory() || e.isFile()));
      const items = [];
      for (let i = 0; i < eintraege.length; i += 64) {
        items.push(...(await Promise.all(eintraege.slice(i, i + 64).map(async e => {
          const st = await fsp.lstat(path.join(z.voll, e.name)).catch(() => null);
          if (!st || !(st.isDirectory() || st.isFile())) return null;
          return { name: e.name, path: z.rel ? `${z.rel}/${e.name}` : e.name, type: st.isDirectory() ? 'directory' : 'file', size: st.isDirectory() ? null : st.size, mtime: st.mtimeMs };
        }))).filter(Boolean));
      }
      items.sort((a, b) => (a.type === b.type ? a.name.localeCompare(b.name, 'de', { numeric: true }) : a.type === 'directory' ? -1 : 1));
      return { dir: z.rel, items };
    } catch (err) { throw uebersetze(err); }
  }
  // Datei öffnen und am geöffneten Griff prüfen, dass es wirklich die erwartete ist (schließt Austausch zwischen Prüfung und Öffnen aus).
  async function oeffne(rel) {
    const z = await loese(rel);
    let h;
    try {
      h = await fsp.open(z.voll, LESEN);
      const st = await h.stat();
      if (!st.isFile()) throw fehler(404, 'Nicht gefunden.');
      if (await fsp.readlink(`/proc/self/fd/${h.fd}`) !== z.voll) throw fehler(400, 'Ungültiger Pfad.');
      return { griff: h, groesse: st.size, name: path.basename(z.voll), rel: z.rel };
    } catch (err) { if (h) await h.close().catch(() => {}); throw uebersetze(err); }
  }
  async function ablegen(strom, ordnerRel, originalname) {
    const z = await loese(ordnerRel);
    if (!z.rel) throw fehler(400, 'Bitte zuerst einen Ordner öffnen.');
    const tmp = path.join(z.voll, `.upload-${crypto.randomBytes(8).toString('hex')}.tmp`);
    let ziel = null;
    try {
      await pipeline(strom, fs.createWriteStream(tmp, { flags: 'wx', mode: 0o664 }));
      if (strom.truncated) throw fehler(413, 'Datei zu groß.');
      const name = cleanName(originalname); const ext = path.extname(name); const stamm = name.slice(0, name.length - ext.length);
      for (let i = 0; !ziel; i++) {
        if (i > 9999) throw fehler(409, 'Kein freier Dateiname.');
        const kandidat = path.join(z.voll, i ? `${stamm} (${i})${ext}` : name);
        // Namen unteilbar reservieren (leere Datei, nur wenn noch nicht vorhanden): Vorhandenes wird nie überschrieben.
        try { await (await fsp.open(kandidat, 'wx', 0o664)).close(); ziel = kandidat; } catch (err) { if (err.code !== 'EEXIST') throw err; }
      }
      await fsp.rename(tmp, ziel);
      await fsp.chmod(ziel, 0o664).catch(() => {});
      return path.basename(ziel);
    } catch (err) {
      await fsp.rm(tmp, { force: true }).catch(() => {});
      if (ziel) await fsp.rm(ziel, { force: true }).catch(() => {});
      throw uebersetze(err);
    }
  }
  async function neuerOrdner(elternRel, name) {
    const z = await loese(elternRel);
    if (!z.rel) throw fehler(400, 'Bitte zuerst einen Ordner öffnen.');
    const roh = String(name || '').trim().normalize('NFC');
    if (!roh || cleanName(roh) !== roh) throw fehler(400, 'Ordnername enthält unzulässige Zeichen.');
    try { await fsp.mkdir(path.join(z.voll, roh), { mode: 0o775 }); } catch (err) { throw err.code === 'EEXIST' ? fehler(409, 'Ordner existiert bereits.') : uebersetze(err); }
    return `${z.rel}/${roh}`;
  }
  return { vorhanden: () => !!wurzel, pfad: wurzelPfad, loese, art, liste, oeffne, ablegen, neuerOrdner };
}

// Datei mit Range-Unterstützung senden (Fortsetzen großer Downloads). Liefert true, wenn vollständig übertragen.
async function sende(req, res, datei) {
  const { griff, groesse, name } = datei;
  let start = 0; let ende = groesse - 1; let status = 200;
  const m = /^bytes=(\d*)-(\d*)$/.exec(req.headers.range || '');
  if (m && (m[1] || m[2])) {
    if (m[1]) { start = Number(m[1]); if (m[2]) ende = Math.min(Number(m[2]), groesse - 1); } else start = Math.max(0, groesse - Number(m[2]));
    if (!(start <= ende)) { await griff.close(); res.status(416).set('Content-Range', `bytes */${groesse}`).end(); return false; }
    status = 206; res.set('Content-Range', `bytes ${start}-${ende}/${groesse}`);
  }
  res.status(status);
  res.attachment(name);
  res.set({ 'Accept-Ranges': 'bytes', 'Content-Type': 'application/octet-stream', 'Content-Length': String(Math.max(0, ende - start + 1)) });
  if (!groesse) { await griff.close(); res.end(); return true; }
  try { await pipeline(griff.createReadStream({ start, end: ende }), res); return true; } catch { return false; }
}

module.exports = { createServerOrdner, sende };
