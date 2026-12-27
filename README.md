# FTP Webpage

Ein schlanker Datei-Manager im Browser für das eigene Netz: Dateien ansehen, herunterladen, hochladen und teilen. Läuft als kleiner Container, braucht keine Datenbank.

![Dateien](docs/screenshots/titelbild-ftp_webpage.png)
## Funktionen

- **Private Freigaben:** ein Ordner oder eine Datei per Link **und Passwort** teilen – nur herunterladen, nur hochladen oder beides; Gültigkeit 1, 7 oder 30 Tage; jederzeit widerrufbar. Der Empfänger braucht kein Konto.
- Standard: **ohne Anmeldung ist nichts sichtbar** (anonymer Zugriff ist abschaltbar und ist standardmäßig aus)
- Hochladen im Konto nur mit Anmeldung
- Ordner-Navigation, Filter, Sortierung nach Name, Größe und Datum, Download-Link pro Datei
- Mehrfach-Upload mit Fortschritt und Drag-and-Drop; vorhandene Dateien werden nie überschrieben („Name (1)“)
- Benutzerverwaltung im Browser, Selbstregistrierung (aus, bis der Administrator sie einschaltet; Freigabe durch den Administrator)
- Zwei-Faktor-Anmeldung (Authenticator-App, QR-Code, Wiederherstellungscodes)
- Vier Designs (Hell, Dunkel, Sand, Moos) und „Automatisch“, auf dem Telefon bedienbar

## Schnellstart

```bash
docker run -d --name ftp-webpage -p 3003:3003 -v ./daten:/app/data ghcr.io/homelab-solutions/ftp-webpage:latest
```

Dann `http://<Server>:3003` öffnen und mit **admin / admin** anmelden. Das Passwort muss sofort geändert werden, vorher ist nichts anderes möglich. Unraid: Vorlage `templates/ftp-webpage.xml`.

Ohne Docker: `npm install && npm start` (Node.js 26 oder neuer).

## Einstellungen

| Variable | Standard | Bedeutung |
|---|---|---|
| `PORT` | `3003` | Port der Weboberfläche |
| `ADMIN_USER` | `admin` | Name des ersten Administrators (nur beim allerersten Start) |
| `ADMIN_PASSWORD` | leer | Leer: Erstzugang admin/admin mit Pflichtwechsel. Gesetzt (mind. 10 Zeichen): gilt ohne Zwang |
| `ANONYMOUS_DOWNLOAD` | `false` | Download und Liste ohne Anmeldung (nur `true` schaltet es ein); in der Verwaltung änderbar |
| `MAX_UPLOAD_MB` | `500` | Größte Datei beim Upload |
| `SESSION_DAYS` | `7` | Dauer der Anmeldung |
| `PUID` / `PGID` | `99` / `100` | Besitzer der Daten (die App läuft nie als root) |
| `COOKIE_SECURE`, `TRUST_PROXY` | – | Hinter einem HTTPS-Proxy auf `true` setzen |

In der Verwaltung (Menü oben rechts): anonymer Download, 2FA-Pflicht, Selbstregistrierung, Benutzer anlegen, sperren, Passwort setzen, 2FA zurücksetzen.

## Betrieb als Container

- **Daten:** Alles liegt unter `/app/data` (Benutzer, Einstellungen, Sitzungsschlüssel, die Dateien unter `data/files`).
- **Update:** neues Image ziehen, Container neu erstellen – die Daten bleiben im Volume.
- **Backup:**
  ```bash
  docker exec ftp-webpage node lib/sicherung.js sichern /app/data/sicherung.tar.gz
  ```
  Die Datei (nur für den Besitzer lesbar) liegt dann im Datenordner; an einen sicheren Ort kopieren. Alternativ den ganzen Datenordner sichern.
- **Wiederherstellen** (Container vorher stoppen oder in einem frischen Container mit leerem Datenordner):
  ```bash
  docker run --rm -v ./daten:/app/data -v ./sicherung.tar.gz:/tmp/s.tar.gz:ro ghcr.io/homelab-solutions/ftp-webpage node lib/sicherung.js wiederherstellen /tmp/s.tar.gz
  ```
  Archive mit Verknüpfungen oder ohne `users.json` werden abgelehnt.
- **Passwort vergessen:** Diese App versendet keine E-Mails. Ein Administrator setzt das Passwort in der Verwaltung neu. Ist der Administrator betroffen: `docker exec -it ftp-webpage node lib/passwort-zuruecksetzen.js <Benutzer> "<neues Passwort>"` und danach `docker restart ftp-webpage`.
- **Hinter einem Proxy:** HTTPS davorsetzen, `COOKIE_SECURE=true` und `TRUST_PROXY=true`.

## Sicherheit

- Passwörter mit scrypt, Sitzungen als signierte Cookies (`HttpOnly`, `SameSite=Strict`), Anmeldebremse je Benutzer und je IP
- Alle schreibenden Aufrufe prüfen Sitzung und Rolle auf dem Server; CSRF-Schutz über Ursprung und Kopfzeile
- Downloads immer als Anhang mit `nosniff`; keine `..`-Pfade, keine versteckten Dateien, keine Symlinks
- Strenge Content-Security-Policy ohne Inline-Skripte, `X-Frame-Options: DENY`
- Private Freigaben: Link mit 256 Bit Zufall (nur verschlüsselt gespeichert), Passwort nur als scrypt-Hash; Zugriff nur mit Freischaltcookie je Freigabe (`HttpOnly`, `SameSite=Strict`); Pfadprüfung innerhalb der Freigabe, Symlinks blockiert; endet mit Löschen des Ordners oder Kontos, ruht bei gesperrtem Konto; vor dem Passwort wird kein Name angezeigt
- Sperre: 5 Fehlversuche je Freigabe → 15 min gesperrt; 15 Fehlversuche ohne Erfolg → Freigabe wird automatisch widerrufen; 40 Fehlversuche je Adresse je Stunde → Adresse gesperrt. Versuche werden vor der Prüfung gezählt, gleichzeitige Anfragen umgehen die Sperre nicht
- Grenzen: keine Speicherplatz-Quote, keine Virenprüfung, Anmeldebremse und Freigabe-Sperren nur im Arbeitsspeicher bzw. in `freigaben.json` (verschlüsselt). Hinter einem Proxy `TRUST_PROXY` setzen, sonst zählt die Adresse des Proxys für alle

## Bilder

| | |
|---|---|
| ![Dunkel](docs/screenshots/04-dunkel.png) | ![Ordner](docs/screenshots/02-ordner-dunkel.png) |
| ![Sand](docs/screenshots/07-sand.png) | ![Moos](docs/screenshots/08-moos.png) |
| ![Anmeldung](docs/screenshots/03-anmeldung.png) | ![Verwaltung](docs/screenshots/05-verwaltung.png) |
| ![Telefon](docs/screenshots/06-telefon.png) | ![Ohne Anmeldung](docs/screenshots/09-ohne-anmeldung.png) |

Alle Bilder zeigen eine Test-Instanz mit erfundenen Dateien.

## Entwicklung

```bash
npm test    # Tests mit temporären Ordnern
```

Eine eigene `html/index.html` ersetzt die Standardoberfläche (sie muss mit der strengen Content-Security-Policy auskommen).

## Lizenz und Support

MIT, siehe `LICENSE`. Support: info@mildenberger.ms

---

**English:** FTP Webpage is a lightweight browser file manager (Node.js/Express, no database). Access needs a login by default (anonymous download can be enabled); folders and files can be shared privately by link and password. Start the container, open port 3003 and sign in with `admin` / `admin` – you must change the password right away. Back up with `node lib/sicherung.js sichern <file>` inside the container.
