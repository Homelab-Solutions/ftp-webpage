'use strict';
// Schutz des Dateiordners (FILES_DIR). Die App verschlüsselt beim Start alles, was darin unverschlüsselt liegt. Zeigt der Ordner
// versehentlich auf eine bestehende Server-Freigabe (z. B. /mnt/user/Medien), dürfen fremde Dateien nicht angefasst werden.
const fs = require('fs');
const path = require('path');
const ruhe = require('./ruhe-verschluesselung');

const MARKE = '.ftp-webpage-ablage';

function istEinbindung(ordner) {
  try { return fs.readFileSync('/proc/self/mountinfo', 'utf8').split('\n').some(z => (z.split(' ')[4] || '').replace(/\\040/g, ' ') === ordner); } catch { return false; }
}
function* dateien(ordner) {
  for (const e of fs.readdirSync(ordner, { withFileTypes: true })) {
    if (e.name.startsWith('.')) continue;
    const voll = path.join(ordner, e.name);
    if (e.isDirectory()) yield* dateien(voll); else if (e.isFile()) yield voll;
  }
}
// Wirft, wenn der Ordner fremde Dateien enthält. Sonst wird er einmalig gekennzeichnet.
function pruefeAblage(ordner, { eingebunden = istEinbindung(ordner) } = {}) {
  const marke = path.join(ordner, MARKE);
  if (!eingebunden || fs.existsSync(marke)) return; // Unterordner des eigenen Datenordners: nichts zu prüfen
  // Eigene Dateien sind seit Version 1.5 immer verschlüsselt; schon eine unverschlüsselte ist fremd.
  let fremde = false;
  for (const d of dateien(ordner)) if (!ruhe.istDateiVerschluesselt(d)) { fremde = true; break; }
  if (fremde) {
    throw new Error(`Der Dateiordner ${ordner} enthält bereits fremde Dateien. Zum Schutz startet die App nicht und verändert nichts. `
      + 'Bitte für „Hochgeladene Dateien“ einen leeren, eigenen Ordner wählen. Bestehende Server-Ordner gehören unter „Server-Freigaben“ (/freigaben).');
  }
  fs.writeFileSync(marke, 'Dieser Ordner gehört zu FTP Webpage. Die Dateien darin sind verschlüsselt; der Schlüssel liegt im Datenordner der App (.data-key).\n');
}
module.exports = { pruefeAblage, MARKE };
