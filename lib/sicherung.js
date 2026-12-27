'use strict';
// Sicherung und Wiederherstellung des Datenordners (Benutzer, Einstellungen, Schlüssel, Dateien).
//   Sichern:          node lib/sicherung.js sichern <ziel.tar.gz>
//   Wiederherstellen: node lib/sicherung.js wiederherstellen <sicherung.tar.gz>   (Container vorher stoppen)
// Im Container:  docker exec <Name> node lib/sicherung.js sichern /app/data/sicherung.tar.gz
// Liegt der Dateiordner (FILES_DIR) außerhalb des Datenordners, wird er mitgesichert.
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const dataDir = path.resolve(process.env.DATA_DIR || path.join(__dirname, '..', 'data'));
const filesDir = path.resolve(process.env.FILES_DIR || path.join(__dirname, '..', 'html', 'files'));

const tar = args => spawnSync('tar', args, { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
const innen = (eltern, kind) => kind === eltern || kind.startsWith(eltern + path.sep);

// Nicht mitsichern: halbe Uploads, Zwischenstände der App und frühere Sicherungen (sonst wächst jede Sicherung um die vorige).
const NICHT_SICHERN = /(^\.upload-[0-9a-f]+\.tmp$|\.\d+\.tmp$|\.tar\.gz(\.dateien)?$)/;
function archiviere(quelle, out) {
  const eintraege = fs.readdirSync(quelle).filter(n => quelle === filesDir || !NICHT_SICHERN.test(n)).map(n => './' + n);
  if (!eintraege.length) eintraege.push('.');
  const alt = process.umask(0o077);
  const r = tar(['-czf', out, '-C', quelle, '--exclude=.upload-*.tmp', ...eintraege]);
  process.umask(alt);
  if (r.status !== 0) throw new Error('tar fehlgeschlagen: ' + (r.stderr || '').trim());
  fs.chmodSync(out, 0o600);
}
// Datenordner -> <ziel>; liegt der Dateiordner außerhalb, zusätzlich <ziel>.dateien (ohne Verknüpfungen).
function sichern(ziel) {
  const out = path.resolve(ziel);
  if (!out.endsWith('.tar.gz')) throw new Error('Zieldatei muss auf .tar.gz enden.');
  archiviere(dataDir, out);
  if (fs.existsSync(filesDir) && !innen(dataDir, filesDir)) archiviere(filesDir, out + '.dateien');
  return out;
}

function pruefeArchiv(datei) {
  const l = tar(['-tzf', datei]);
  if (l.status !== 0) throw new Error('Archiv nicht lesbar: ' + (l.stderr || '').trim());
  const namen = l.stdout.split('\n').filter(Boolean);
  if (!namen.length) throw new Error('Archiv ist leer.');
  for (const n of namen) {
    if (n.startsWith('/') || n.split('/').includes('..')) throw new Error(`Unzulässiger Eintrag im Archiv: ${n}`);
  }
  const v = tar(['-tzvf', datei]);
  if (v.stdout.split('\n').some(z => /^[lh]/.test(z))) throw new Error('Das Archiv enthält Verknüpfungen und wird abgelehnt.');
  return namen;
}

function entpacke(datei, ziel, pflichtDatei) {
  const namen = pruefeArchiv(datei);
  const tmp = fs.mkdtempSync(path.join(require('os').tmpdir(), 'ftpweb-restore-'));
  try {
    const r = tar(['-xzf', datei, '-C', tmp]);
    if (r.status !== 0) throw new Error('Entpacken fehlgeschlagen: ' + (r.stderr || '').trim());
    if (pflichtDatei && !fs.existsSync(path.join(tmp, pflichtDatei))) throw new Error(`Das Archiv enthält keine ${pflichtDatei} – abgebrochen, nichts verändert.`);
    fs.mkdirSync(ziel, { recursive: true, mode: 0o700 });
    fs.cpSync(tmp, ziel, { recursive: true, force: true, preserveTimestamps: true });
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
  return namen.length;
}
// Vorhandene Dateien gleichen Namens werden überschrieben, nichts anderes wird gelöscht.
function wiederherstellen(datei) {
  const quelle = path.resolve(datei);
  let n = entpacke(quelle, dataDir, 'users.json');
  if (fs.existsSync(quelle + '.dateien')) n += entpacke(quelle + '.dateien', filesDir, null);
  return n;
}

module.exports = { sichern, wiederherstellen, pruefeArchiv };

if (require.main === module) {
  const [befehl, datei] = process.argv.slice(2);
  try {
    if (befehl === 'sichern' && datei) console.log('Sicherung geschrieben:', sichern(datei));
    else if (befehl === 'wiederherstellen' && datei) console.log(`Wiederhergestellt (${wiederherstellen(datei)} Einträge). Jetzt den Container neu starten.`);
    else { console.error('Aufruf: node lib/sicherung.js sichern|wiederherstellen <datei.tar.gz>'); process.exit(1); }
  } catch (e) { console.error('Fehler:', e.message); process.exit(1); }
}
