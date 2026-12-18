// Notfall: setzt das Passwort eines Kontos neu (z. B. vergessen).
// Aufruf im Container:  docker exec -it <Containername> node lib/passwort-zuruecksetzen.js <benutzername> "<neues Passwort>"
// Danach den Container neu starten (docker restart), damit die Änderung geladen wird.
const path = require('path');
const { createAuth } = require('./auth');
const [name, neu] = [process.argv[2], process.argv[3]];
if (!name || !neu) { console.error('Aufruf: node lib/passwort-zuruecksetzen.js <benutzername> "<neues Passwort>"'); process.exit(1); }
const dataDir = process.env.DATA_DIR || path.join(__dirname, '..', 'data');
(async () => {
  const auth = createAuth(dataDir, { log() {}, error() {} });
  await auth.init();
  const r = await auth.updateUser(name, { password: neu });
  if (r && r.error) { console.error(r.error); process.exit(1); }
  console.log('Passwort gesetzt. Jetzt den Container neu starten (docker restart).');
})().catch((e) => { console.error(e.message); process.exit(1); });
