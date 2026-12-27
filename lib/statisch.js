'use strict';
// Auslieferung der Oberfläche: gzip (im Speicher zwischengespeichert), ETag; der Browser fragt immer nach (nach einem Versionswechsel sonst Mischstand).
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const crypto = require('crypto');

const TYPEN = { '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.html': 'text/html; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon' };
const KOMPRIMIERBAR = new Set(['.js', '.css', '.html', '.svg']);

function createStatisch(dir) {
  const root = fs.realpathSync(dir);
  const cache = new Map(); // Datei -> { mtime, raw, gz, etag }
  function lade(full) {
    const st = fs.statSync(full);
    const c = cache.get(full);
    if (c && c.mtime === st.mtimeMs) return c;
    const raw = fs.readFileSync(full);
    const ext = path.extname(full).toLowerCase();
    const e = {
      mtime: st.mtimeMs, raw, ext,
      gz: KOMPRIMIERBAR.has(ext) ? zlib.gzipSync(raw, { level: 9 }) : null,
      etag: `"${crypto.createHash('sha1').update(raw).digest('base64url').slice(0, 20)}"`,
    };
    cache.set(full, e);
    return e;
  }
  function sende(req, res, full, { maxAge = 0 } = {}) {
    const e = lade(full);
    res.set({ 'Content-Type': TYPEN[e.ext] || 'application/octet-stream', ETag: e.etag, 'Cache-Control': maxAge ? `public, max-age=${maxAge}` : 'no-cache', Vary: 'Accept-Encoding' });
    if (req.headers['if-none-match'] === e.etag) return res.status(304).end();
    if (e.gz && /\bgzip\b/.test(req.headers['accept-encoding'] || '')) { res.set({ 'Content-Encoding': 'gzip', 'Content-Length': e.gz.length }); return res.end(e.gz); }
    res.set('Content-Length', e.raw.length);
    return res.end(e.raw);
  }
  // /assets/<name>: nur Dateien direkt im Ordner, keine versteckten, keine Unterordner.
  function assets(req, res, next) {
    if (req.method !== 'GET' && req.method !== 'HEAD') return next();
    let name;
    try { name = decodeURIComponent(req.path.replace(/^\/+/, '')); } catch { return res.status(404).end(); }
    if (!name || name.includes('/') || name.includes('\\') || name.startsWith('.') || name.includes('\0')) return res.status(404).end();
    const full = path.join(root, name);
    try { if (!fs.statSync(full).isFile()) return res.status(404).end(); } catch { return res.status(404).end(); }
    return sende(req, res, full);
  }
  return { assets, sende };
}

module.exports = { createStatisch };
