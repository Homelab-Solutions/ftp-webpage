'use strict';
// Verschlüsselung ruhender Daten: JSON-Dateien und große Dateien (AES-256-GCM, Schlüssel aus datenschluessel()).
// Abhängigkeitsfrei. Große Dateien: Format AFENC2 = 'AFENC2' + 12 Byte Basis-Nonce + Blöcke (je bis 64 KiB Klartext + 16 Byte Tag).
// Der letzte Block ist im AAD markiert (Schutz gegen Abschneiden), die Nonce zählt je Block hoch (Schutz gegen Umsortieren).
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { Transform } = require('stream');
const basis = require('./export-verschluesselung');

const MAGIC2 = Buffer.from('AFENC2');
const KOPF = MAGIC2.length + 12;
const BLOCK = 65536;
const TAG = 16;
const BLOCK_CT = BLOCK + TAG;

function nonce(basisNonce, zaehler) {
  const n = Buffer.from(basisNonce);
  n.writeUInt32BE((n.readUInt32BE(8) ^ zaehler) >>> 0, 8);
  return n;
}
function blockVerschluesseln(key, basisNonce, zaehler, klar, letzter) {
  const c = crypto.createCipheriv('aes-256-gcm', key, nonce(basisNonce, zaehler), { authTagLength: TAG });
  c.setAAD(Buffer.from([letzter ? 1 : 0]));
  return Buffer.concat([c.update(klar), c.final(), c.getAuthTag()]);
}
function blockEntschluesseln(key, basisNonce, zaehler, ct, letzter) {
  const d = crypto.createDecipheriv('aes-256-gcm', key, nonce(basisNonce, zaehler), { authTagLength: TAG });
  d.setAAD(Buffer.from([letzter ? 1 : 0]));
  d.setAuthTag(ct.subarray(ct.length - TAG));
  return Buffer.concat([d.update(ct.subarray(0, ct.length - TAG)), d.final()]);
}

/** Transform: Klartext rein, AFENC2 raus. */
function verschluesselStrom(key) {
  const bn = crypto.randomBytes(12);
  let kopfGesendet = false;
  let puffer = Buffer.alloc(0);
  let zaehler = 0;
  return new Transform({
    transform(chunk, _enc, cb) {
      try {
        if (!kopfGesendet) { this.push(Buffer.concat([MAGIC2, bn])); kopfGesendet = true; }
        puffer = Buffer.concat([puffer, chunk]);
        // Immer mindestens einen Block zurückhalten (er könnte der letzte sein).
        while (puffer.length > BLOCK) {
          this.push(blockVerschluesseln(key, bn, zaehler++, puffer.subarray(0, BLOCK), false));
          puffer = puffer.subarray(BLOCK);
        }
        cb();
      } catch (e) { cb(e); }
    },
    flush(cb) {
      try {
        if (!kopfGesendet) this.push(Buffer.concat([MAGIC2, bn]));
        this.push(blockVerschluesseln(key, bn, zaehler++, puffer, true));
        cb();
      } catch (e) { cb(e); }
    },
  });
}

/** Transform: AFENC2 rein, Klartext raus. Fehler bei Manipulation oder Abschneiden. */
function entschluesselStrom(key) {
  let kopf = Buffer.alloc(0);
  let bn = null;
  let puffer = Buffer.alloc(0);
  let zaehler = 0;
  return new Transform({
    transform(chunk, _enc, cb) {
      try {
        puffer = Buffer.concat([puffer, chunk]);
        if (!bn) {
          if (puffer.length < KOPF) return cb();
          if (!puffer.subarray(0, MAGIC2.length).equals(MAGIC2)) return cb(new Error('Keine verschlüsselte Datei'));
          bn = puffer.subarray(MAGIC2.length, KOPF);
          puffer = puffer.subarray(KOPF);
        }
        // Einen vollen Block zurückhalten: er könnte der letzte sein.
        while (puffer.length > BLOCK_CT) {
          this.push(blockEntschluesseln(key, bn, zaehler++, puffer.subarray(0, BLOCK_CT), false));
          puffer = puffer.subarray(BLOCK_CT);
        }
        cb();
      } catch (e) { cb(new Error('Entschlüsselung fehlgeschlagen (falscher Schlüssel oder beschädigt)')); }
    },
    flush(cb) {
      try {
        if (!bn || puffer.length < TAG) return cb(new Error('Datei abgeschnitten'));
        this.push(blockEntschluesseln(key, bn, zaehler++, puffer, true));
        cb();
      } catch (e) { cb(new Error('Entschlüsselung fehlgeschlagen (falscher Schlüssel oder beschädigt)')); }
    },
  });
}

function istDateiVerschluesselt(datei) {
  let fd;
  try {
    fd = fs.openSync(datei, 'r');
    const b = Buffer.alloc(MAGIC2.length);
    const n = fs.readSync(fd, b, 0, b.length, 0);
    return n === b.length && b.equals(MAGIC2);
  } catch { return false; } finally { if (fd !== undefined) fs.closeSync(fd); }
}

/** Liest einen Klartext-Bereich [start, ende] (inklusive) aus einer AFENC2-Datei, nur die nötigen Blöcke werden entschlüsselt.
 *  Unverschlüsselte Altdateien werden als normaler Bereich gelesen. Asynchroner Generator von Buffern. */
async function* leseBereich(datei, key, start, ende) {
  if (!istDateiVerschluesselt(datei)) { yield* fs.createReadStream(datei, { start, end: ende }); return; }
  const fh = await fs.promises.open(datei, 'r');
  try {
    const gesamt = (await fh.stat()).size;
    const rest = gesamt - KOPF;
    const n = Math.floor(rest / BLOCK_CT) + (rest % BLOCK_CT ? 1 : 0);
    const kopf = Buffer.alloc(KOPF);
    await fh.read(kopf, 0, KOPF, 0);
    const bn = kopf.subarray(MAGIC2.length);
    const von = Math.floor(start / BLOCK);
    const bis = Math.min(n - 1, Math.floor(ende / BLOCK));
    for (let b = von; b <= bis; b++) {
      const len = Math.min(BLOCK_CT, rest - b * BLOCK_CT);
      const ct = Buffer.alloc(len);
      await fh.read(ct, 0, len, KOPF + b * BLOCK_CT);
      let klar;
      try { klar = blockEntschluesseln(key, bn, b, ct, b === n - 1); } catch { throw new Error('Entschlüsselung fehlgeschlagen (falscher Schlüssel oder beschädigt)'); }
      const a = b === von ? start - b * BLOCK : 0;
      const e = b === bis ? ende - b * BLOCK + 1 : klar.length;
      yield klar.subarray(a, e);
    }
  } finally { await fh.close(); }
}
/** Klartextgröße aus der Größe der verschlüsselten Datei (Anzeige in Listen). */
function klartextGroesse(chiffratGroesse) {
  const rest = chiffratGroesse - KOPF;
  if (rest < TAG) return 0;
  const voll = Math.floor(rest / BLOCK_CT);
  const r = rest % BLOCK_CT;
  return voll * BLOCK + (r ? Math.max(0, r - TAG) : 0);
}
/** Lesestrom (Klartext) einer Datei; unverschlüsselte Altdateien werden unverändert gelesen. */
function oeffneLesestrom(datei, key) {
  const roh = fs.createReadStream(datei);
  if (!istDateiVerschluesselt(datei)) return roh;
  const aus = roh.pipe(entschluesselStrom(key));
  roh.on('error', (e) => aus.destroy(e));
  aus.on('close', () => roh.destroy());
  return aus;
}
function groesseKlar(datei) {
  const st = fs.statSync(datei);
  return istDateiVerschluesselt(datei) ? klartextGroesse(st.size) : st.size;
}
/** Schreibt einen Klartext-Strom verschlüsselt in eine Datei (über .tmp, dann umbenennen). Liefert ein Promise. */
function schreibeVerschluesselt(quelle, ziel, key, mode = 0o600) {
  return new Promise((ok, fehler) => {
    const tmp = `${ziel}.${process.pid}.${crypto.randomBytes(3).toString('hex')}.tmp`;
    const aus = fs.createWriteStream(tmp, { mode });
    const enc = verschluesselStrom(key);
    const abbruch = (e) => { try { fs.unlinkSync(tmp); } catch { /* weg */ } fehler(e); };
    quelle.on('error', abbruch); enc.on('error', abbruch); aus.on('error', abbruch);
    aus.on('finish', () => { try { fs.renameSync(tmp, ziel); ok(); } catch (e) { abbruch(e); } });
    quelle.pipe(enc).pipe(aus);
  });
}
/** Verschlüsselt eine vorhandene Klartextdatei an Ort und Stelle (Migration). Schon verschlüsselte Dateien bleiben. */
async function verschluesselDatei(datei, key) {
  if (istDateiVerschluesselt(datei)) return false;
  const mode = fs.statSync(datei).mode & 0o777;
  await schreibeVerschluesselt(fs.createReadStream(datei), datei, key, mode);
  return true;
}
/** Verschlüsselt alle Dateien unter einem Ordner (rekursiv, ohne Symlinks, ohne Punkt-Dateien). Liefert die Anzahl. */
async function verschluesselOrdner(ordner, key, filter = () => true) {
  let n = 0;
  for (const e of fs.readdirSync(ordner, { withFileTypes: true })) {
    if (e.name.startsWith('.') || e.isSymbolicLink()) continue;
    const voll = path.join(ordner, e.name);
    if (e.isDirectory()) n += await verschluesselOrdner(voll, key, filter);
    else if (e.isFile() && filter(voll)) { if (await verschluesselDatei(voll, key)) n++; }
  }
  return n;
}

// ---------- JSON-Dateien ----------
function leseJson(datei, key, fallback) {
  let roh;
  try { roh = fs.readFileSync(datei); } catch (e) { if (e.code === 'ENOENT') return fallback; throw e; }
  if (basis.istRuheVerschluesselt(roh)) roh = basis.entschluessleRuhe(roh, key);
  return JSON.parse(roh.toString('utf8'));
}
function schreibeJson(datei, objekt, key, mode = 0o600) {
  const tmp = `${datei}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, basis.verschluessleRuhe(Buffer.from(JSON.stringify(objekt), 'utf8'), key), { mode });
  fs.renameSync(tmp, datei);
}
/** Ein Text-Blob (z. B. JSON-Text) lesen/schreiben. */
function leseText(datei, key) {
  let roh = fs.readFileSync(datei);
  if (basis.istRuheVerschluesselt(roh)) roh = basis.entschluessleRuhe(roh, key);
  return roh.toString('utf8');
}
function schreibeText(datei, text, key, mode = 0o600) {
  const tmp = `${datei}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, basis.verschluessleRuhe(Buffer.from(text, 'utf8'), key), { mode });
  fs.renameSync(tmp, datei);
}

module.exports = {
  leseBereich, verschluesselStrom, entschluesselStrom, istDateiVerschluesselt, klartextGroesse, oeffneLesestrom, groesseKlar,
  schreibeVerschluesselt, verschluesselDatei, verschluesselOrdner, leseJson, schreibeJson, leseText, schreibeText,
};
