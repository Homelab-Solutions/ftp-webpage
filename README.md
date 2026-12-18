# FTP Webpage - File Browser
Eine minimalistische Webanwendung zur Anzeige und zum Herunterladen von Dateien aus einem lokalen Verzeichnis.

![Startansicht](docs/screenshots/01-startseite.png)

## Features

- 🌐 **Anonymes Herunterladen** (abschaltbar), **Hochladen nur mit Konto**
- 👥 Benutzerverwaltung im Browser (Rollen Administrator und Benutzer, sperren, Passwort setzen)
- 📁 Ordner-Navigation mit Pfadleiste, Filter, Sortierung nach Name, Größe und Datum
- ⬆️ Mehrfach-Upload mit Fortschritt und Drag-and-Drop, nie ein stilles Überschreiben (Doppelte werden „Name (1)“)
- 🔗 Download-Link pro Datei zum Teilen
- 🎨 Responsives Design, Hell, Dunkel oder Automatisch
- 🔒 Passwörter mit scrypt, signierte Sitzungs-Cookies, Login-Bremse, CSRF-Schutz, Schutz gegen Pfad-Ausbrüche und Symlinks

## Screenshots

| Ansicht | Beschreibung |
|---|---|
| ![Startansicht](docs/screenshots/01-startseite.png) | Startansicht als Administrator: Ordner und Dateien mit Größe und Datum, Hochladen, Neuer Ordner, Laden, Link und Löschen. |
| ![Ordner im dunklen Design](docs/screenshots/02-ordner-dunkel.png) | Unterordner mit Pfadleiste, nach Größe absteigend sortiert, im dunklen Design. |
| ![Ohne Anmeldung](docs/screenshots/03-ohne-anmeldung.png) | Ohne Anmeldung: Ansehen und Herunterladen, kein Hochladen und Löschen. |
| ![Hochladen](docs/screenshots/04-hochladen.png) | Mehrfach-Upload per Drag-and-Drop mit Fortschritt; eine doppelte Datei wird zu „Bauplan_v3 (1).pdf“, ein Benutzer darf nur eigene Uploads löschen. |
| ![Verwaltung](docs/screenshots/05-verwaltung.png) | Verwaltung: anonymes Herunterladen an/aus, Benutzer anlegen, Rolle ändern, sperren, Passwort setzen, löschen. |
| ![Telefonansicht](docs/screenshots/06-telefon.png) | Schmale Ansicht auf dem Telefon. |

Alle Bilder zeigen eine Demo-Instanz mit erfundenen Dateien und Benutzernamen.

## Voraussetzungen

Docker mit Docker Compose oder Node.js 20+ (siehe „Verwendung“). Für den Betrieb im Internet einen HTTPS-Reverse-Proxy davorsetzen und `COOKIE_SECURE=true` sowie `TRUST_PROXY=true` setzen.

## Zugang und Benutzer

- **Ohne Anmeldung:** Dateien ansehen und herunterladen. Das lässt sich im Dialog „Verwaltung“ abschalten (oder per `ANONYMOUS_DOWNLOAD=false`).
- **Benutzer:** zusätzlich hochladen, Ordner anlegen und **eigene** Uploads (und eigene leere Ordner) löschen.
- **Administrator:** zusätzlich alles löschen, Benutzer anlegen, sperren, löschen, Passwörter setzen und den anonymen Download umschalten. Der letzte aktive Administrator ist vor Löschen und Sperren geschützt.
- **Erster Start:** Es wird ein Administrator angelegt (`ADMIN_USER`, Standard `admin`). Ohne `ADMIN_PASSWORD` entsteht ein Zufallspasswort in `data/initial-admin-password.txt` (Rechte 600). Nach der ersten Anmeldung Passwort ändern und die Datei löschen.
- Benutzer und Einstellungen liegen in `data/` (nicht im Repository, nicht im Docker-Image). Dieser Ordner gehört in jedes Backup.
- Passwörter: mindestens 10 Zeichen, gespeichert als scrypt-Hash. Nach 8 Fehlversuchen je IP und Benutzername gilt 15 Minuten Sperre. Passwortwechsel oder Sperren beendet bestehende Sitzungen.

## Bedienung

1. Seite öffnen (Standard: Port 3003). Ordner anklicken zum Öffnen, Dateiname oder „Laden“ zum Herunterladen, „Link“ kopiert die Download-Adresse.
2. Oben rechts **Anmelden**. Danach erscheinen **Hochladen** (oder Dateien einfach auf die Seite ziehen) und **Neuer Ordner**.
3. Oben rechts wechselst du zwischen Automatisch, Hell und Dunkel.

## Daten und Backup

Dateien: `html/files/`. Benutzer, Einstellungen, Besitzerliste und Sitzungsschlüssel: `data/`. Beides sichern.

## Update und Fehlersuche

- Update: neuen Stand des Projektordners einspielen, dann `docker compose up -d`.
- Seite nicht erreichbar: `docker compose ps` prüfen, Port 3003 muss frei sein (`PORT` anpassbar).
- Datei erscheint nicht: **Refresh** klicken; versteckte Dateien (Name beginnt mit `.`) werden bewusst ignoriert.

## Struktur

```
ftp_webpage/
├── server.js              # Express-App (Routen, Rechte, Header)
├── lib/auth.js            # Benutzer, scrypt, Sitzungen, Login-Bremse
├── lib/files.js           # sichere Pfade, Namen, Besitzer
├── public/                # Oberfläche (index.html, app.js, styles.css, theme.js)
├── test/api.test.js       # Tests (npm test)
├── docker-compose.yml
├── data/                  # entsteht beim Start: Benutzer, Einstellungen
└── html/files/            # die Dateien
```

## Verwendung

```bash
npm install
npm start          # http://localhost:3003
npm test           # 8 Tests mit temporären Ordnern
docker compose up -d
```

Eine eigene `html/index.html` ersetzt weiterhin die Standardoberfläche (sie muss mit der strengen Content-Security-Policy auskommen: keine Inline-Skripte).

## API (Auszug)

| Methode und Pfad | Zugriff |
|---|---|
| `GET /api/files?dir=` , `GET /download/<pfad>` | anonym, solange erlaubt |
| `POST /api/login`, `/api/logout`, `/api/password` | Anmeldung bzw. angemeldet |
| `POST /api/upload?dir=` (Feld `files`), `/api/mkdir`, `/api/delete` | angemeldet (Löschen: eigene Dateien oder Administrator) |
| `GET/POST /api/users`, `PATCH/DELETE /api/users/:name`, `PUT /api/settings` | Administrator |

Schreibende Anfragen brauchen die Kopfzeile `X-Requested-With: ftp-webpage` (CSRF-Schutz).

## Sicherheit

- Uploads nur mit Anmeldung, jede Schreib-API prüft Sitzung und Rolle serverseitig.
- Downloads werden immer als Anhang mit `nosniff` ausgeliefert, damit hochgeladenes HTML/SVG nie auf dieser Adresse läuft. Der Dateiordner wird nicht als statischer Inhalt veröffentlicht.
- Pfade: kein `..`, keine versteckten Dateien, keine Symlinks; Dateinamen werden bereinigt, vorhandene Dateien werden nie überschrieben.
- Content-Security-Policy ohne Inline-Skripte, Cookie `HttpOnly` und `SameSite=Strict`.
- Bekannte Grenzen: keine Speicherplatz-Quote, keine Virenprüfung, Login-Bremse nur im Arbeitsspeicher (nach Neustart zurückgesetzt).

## Download

Über **Code → Download ZIP** oder unter **Releases** auf GitHub.

## Lizenz

MIT-Lizenz, siehe die Datei `LICENSE` im Projekt.

---

## English summary

FTP Webpage is a lightweight browser file manager (Node.js/Express, no database). Anyone can browse and download files (switchable); uploading, creating folders and deleting require a login. Admins manage users in the browser. Start with `docker compose up -d` (port 3003); the first admin password is written to `data/initial-admin-password.txt` unless `ADMIN_PASSWORD` is set.

## Container-Image und Unraid

Image: `ghcr.io/homelab-solutions/ftp-webpage`, Daten unter `/app/data`, Unraid-Vorlage: `templates/ftp-webpage.xml`.
Ohne `ADMIN_PASSWORD` steht das zufällige Startpasswort in einer Datei im Datenordner.

## Support

E-Mail: info@mildenberger.ms

## Zwei-Faktor-Anmeldung (2FA)

Jedes Konto kann 2FA mit einer Authenticator-App (TOTP, z. B. Aegis, Google oder Microsoft Authenticator) einschalten: in den Einstellungen bzw. im Konto „2FA einrichten“, QR-Code scannen, Code bestätigen. Dabei werden einmalig acht Wiederherstellungscodes angezeigt (jeder gilt einmal, bitte notieren). Verliert jemand Telefon und Wiederherstellungscodes, setzt der Administrator 2FA in der Benutzerverwaltung zurück.
