// Abhängigkeitsfreies TOTP (RFC 6238, SHA-1, 6 Stellen, 30 s) plus Wiederherstellungscodes. CommonJS; für ESM: createRequire oder kopieren.
// Das Geheimnis muss in der App verschlüsselt gespeichert werden (nie im Klartext in die DB).
'use strict';
const crypto = require('crypto');

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const SCHRITT = 30;

function base32Kodiere(buf) {
  let bits = '';
  for (const b of buf) bits += b.toString(2).padStart(8, '0');
  let out = '';
  for (let i = 0; i < bits.length; i += 5) out += ALPHABET[parseInt(bits.slice(i, i + 5).padEnd(5, '0'), 2)];
  return out;
}

function base32Dekodiere(text) {
  let bits = '';
  for (const c of String(text).toUpperCase().replace(/[\s=-]/g, '')) {
    const i = ALPHABET.indexOf(c);
    if (i < 0) throw new Error('ungültiges Geheimnis');
    bits += i.toString(2).padStart(5, '0');
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(bytes);
}

const neuesGeheimnis = () => base32Kodiere(crypto.randomBytes(20));

function codeFuer(geheimnis, zaehler) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(zaehler));
  const h = crypto.createHmac('sha1', base32Dekodiere(geheimnis)).update(msg).digest();
  const o = h[h.length - 1] & 15;
  const n = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(n % 1e6).padStart(6, '0');
}

// Prüft einen Code (±1 Zeitfenster). letzterZaehler verhindert Wiederverwendung. Rückgabe: Zähler des Treffers oder null.
function pruefeCode(geheimnis, eingabe, letzterZaehler = 0, jetzt = Date.now()) {
  const code = String(eingabe || '').replace(/\s/g, '');
  if (!/^\d{6}$/.test(code)) return null;
  const aktuell = Math.floor(jetzt / 1000 / SCHRITT);
  for (const z of [aktuell - 1, aktuell, aktuell + 1]) {
    if (z <= Number(letzterZaehler)) continue;
    const a = Buffer.from(codeFuer(geheimnis, z));
    if (crypto.timingSafeEqual(a, Buffer.from(code))) return z;
  }
  return null;
}

const otpauthUri = (geheimnis, konto, aussteller) =>
  `otpauth://totp/${encodeURIComponent(aussteller)}:${encodeURIComponent(konto)}?secret=${geheimnis}&issuer=${encodeURIComponent(aussteller)}&algorithm=SHA1&digits=6&period=${SCHRITT}`;

const hashCode = (c) => crypto.createHash('sha256').update(String(c).toUpperCase().replace(/[^A-Z0-9]/g, '')).digest('hex');

// 8 Codes im Format XXXXX-XXXXX; gespeichert werden nur Hashes
function neueWiederherstellungscodes(anzahl = 8) {
  const klar = Array.from({ length: anzahl }, () => {
    const t = base32Kodiere(crypto.randomBytes(7)).slice(0, 10);
    return `${t.slice(0, 5)}-${t.slice(5)}`;
  });
  return { klar, hashes: klar.map(hashCode) };
}

// Verbraucht einen Wiederherstellungscode; Rückgabe: verbleibende Hashes oder null
function verbrauche(hashes, eingabe) {
  const h = hashCode(eingabe);
  const i = hashes.indexOf(h);
  return i < 0 ? null : hashes.filter((_, k) => k !== i);
}

module.exports = { neuesGeheimnis, pruefeCode, otpauthUri, neueWiederherstellungscodes, verbrauche, codeFuer, base32Kodiere, base32Dekodiere };
