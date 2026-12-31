# Changelog

## 1.8.0 - 2026-12-30

- Neu: Schutz gegen Suchläufe und Angriffe. Aufrufe typischer Köderwege (`/.env`, `/wp-login.php` …), viele unbekannte Adressen oder viele falsche Anmeldungen sperren die fremde Adresse zeitweise (1 Stunde, bei Wiederholung länger). Geräte im eigenen Netz werden nie gesperrt. Entsperren: Adresse in `entsperren.txt` im Datenordner schreiben oder neu starten.
- Neu: Höchstzahl der Registrierungsanträge je Stunde (Standard 10), in der Verwaltung einstellbar.
- Unbekannte Adressen erhalten eine leere Antwort ohne Einzelheiten.

## 1.7.0 - 2026-12-29

- Neu: **Server-Freigaben**, ein eigener Bereich neben den normalen Dateien (Konto-Menü → „Server-Freigaben“, nur Administrator). Ausgewählte Server-Ordner, z. B. Unraid-Freigaben unter `/freigaben`, lassen sich ansehen, per Link und starkem Passwort freigeben und vom Administrator befüllen. Empfänger können nur ansehen und herunterladen.
- Eigener Port für Empfänger (`EXTERN_PORT`, Standard 3004): Von außen ist nur die Empfängerseite erreichbar, keine Anmeldung und keine Verwaltung. Zugriff aus dem Internet nur über HTTPS.
- Sperren: drei falsche Passwörter oder auffällig viele fremde Adressen sperren den ganzen Außenzugang (1 Stunde, bei Wiederholung am selben Tag 24 Stunden). Je Freigabe eine Verbindung; ein zweites Gerät sperrt sie für 15 Minuten. Gesperrte und unbekannte Aufrufe erhalten dieselbe leere Seite.
- Protokoll aller Zugriffe und Versuche mit Adresse, verschlüsselt gespeichert. Sperren lassen sich mit einem Klick aufheben.
- Neu: eigener Pfad „Hochgeladene Dateien“ in der Unraid-Vorlage, damit die Dateien in einer Unraid-Freigabe liegen können. Enthält der Ordner schon fremde Dateien, startet die App nicht und verändert nichts.
- Beide Ports sind bei der Installation frei wählbar (Compose: `HOST_PORT`).

## 1.6.1 - 2026-12-26

Fehlerbehebungen aus einer Gesamtprüfung, Update empfohlen.

- Sicherheit: Pflicht zur 2FA und zum Wechsel des Erstpassworts galt nicht für `/download` (2FA) und den Komplett-Export; jetzt ist alles gesperrt, was nicht ausdrücklich erlaubt ist.
- Sicherheit: Die Anmeldebremse zählt Versuche vor der Passwortprüfung, gleichzeitige Anfragen kommen nicht mehr daran vorbei.
- Sicherheit: Freigaben enden, wenn Ordner oder Datei gelöscht wird oder das Konto des Erstellers gelöscht wird; bei gesperrtem Konto ruhen sie. Vor der Passworteingabe wird der Name von Ordner oder Datei nicht mehr angezeigt.
- Datenverlust: Gleichzeitige Uploads mit demselben Namen konnten sich überschreiben. Laufende Uploads sind bis zum Abschluss unsichtbar.
- Abgebrochene Downloads, Uploads und Exporte ließen Dateien geöffnet (nach langer Laufzeit drohte Stillstand).
- Uploads, die länger als 5 Minuten dauern, werden nicht mehr abgebrochen (Grenze jetzt 6 Stunden).
- Export: Archive über 4 GiB oder mit mehr als 65.535 Dateien waren nicht lesbar (jetzt ZIP64).
- Sicherung: frühere Sicherungen im Datenordner werden nicht mehr mitgesichert; hochgeladene Dateien mit Endung `.tmp` schon.
- Ungültige fremde Cookies führten zu „Interner Fehler“; Ordnernamen wie „Łuk“ wurden abgelehnt; lange Dateinamen verloren die Endung.
- Oberfläche: „Kopieren“ bei Freigaben funktioniert auch ohne HTTPS; „Freigaben“ ist im Hauptordner erreichbar; Sperrhinweis und Auge-Symbol auf der Empfängerseite; nach einem Update wird sofort die neue Oberfläche geladen.
- Der Ordner `html/files` (hochgeladene Dateien einer Entwicklungsinstanz) gehört nicht mehr zum Quellumfang.
- Der Container beendet sich bei `docker stop` sauber. Unraid-Vorlage: `ANONYMOUS_DOWNLOAD` steht für neue Installationen auf `false`.

## 1.6.0 - 2026-12-25

- Neu: **Private Freigaben**: Ordner oder Datei über Link und Passwort teilen (nur herunterladen, nur hochladen oder beides; 1, 7 oder 30 Tage; Widerruf jederzeit). Der Empfänger braucht kein Konto. Verwaltung über „Freigaben“ bzw. „Teilen“ je Zeile.
- Geändert: anonymer Zugriff (Liste und Download ohne Anmeldung) ist **standardmäßig aus**; `ANONYMOUS_DOWNLOAD=true` schaltet ihn ein. Bestehende Installationen mit `ANONYMOUS_DOWNLOAD=true` bleiben unverändert.
- Sperren: 5 Fehlversuche je Freigabe → 15 min gesperrt; 15 Fehlversuche ohne Erfolg → Freigabe automatisch widerrufen; 40 Fehlversuche je Adresse und Stunde → Adresse gesperrt. Versuche werden vor der Passwortprüfung gezählt, gleichzeitige Anfragen umgehen die Sperre nicht.
- Fehlerbehebung: `TRUST_PROXY=false` ließ den Start scheitern (siehe 1.5.1).
- Tests: 21 neue Tests für Freigaben (Passwort, Sperre, Pfadgrenzen, Modi, Cookie-Trennung, Widerruf, Ablauf, Verschlüsselung der Links und Passwörter).

## 1.5.1 - 2026-12-25

- Fehlerbehebung: Steht `TRUST_PROXY=false` in der `.env` (so liefert es die `.env.example`), scheiterte der Start mit „invalid IP address: false“ und der Container startete in einer Neustart-Schleife. `false`, `0`, `no`, `off` und leer bedeuten jetzt „kein Proxy-Vertrauen“.

## 1.5.0 - 2026-12-25
- Neu: **Ruhe-Verschlüsselung** (AES-256-GCM): hochgeladene Dateien, Benutzerliste, Einstellungen und Besitzer-Merkliste liegen verschlüsselt auf der Platte; Schlüssel unter `data/.data-key` oder per `DATA_KEY`. Bestand wird beim Start einmalig verschlüsselt. Hinweis: Wer die Sicherung samt `.data-key` hat, kann lesen – Schlüssel getrennt aufbewahren (`DATA_KEY`).
- Neu: **Alles exportieren (verschlüsselt)** (Verwaltung → Link): Einrichtung von Entschlüsselungsschlüssel und 12 Wiederherstellungs-Wörtern, ZIP mit AES-256 mit allen Dateien im Original, Benutzerliste (ohne Prüfwerte) und Einstellungen; 2FA-Code wenn aktiv; Fehlversuche begrenzt.
- Neu: dauerhafter Hinweis, solange die 2FA nicht eingerichtet ist.
- Offen: Dateien liegen unverschlüsselt auf dem Datenträger.

## 1.4.0 - 2026-12-19

- Erstzugang `admin`/`admin`, wenn kein `ADMIN_PASSWORD` gesetzt ist: Der Passwortwechsel wird beim ersten Login serverseitig erzwungen (bis dahin ist alles außer Sitzung, Abmelden und Passwortwechsel gesperrt); die Anmeldeseite weist darauf hin, solange der Erstzugang gilt. Die Datei `initial-admin-password.txt` entfällt.
- Sicherheit: Anmeldebremse zusätzlich je IP (gegen Passwort-Sprühen über viele Konten), Bremse auch beim Passwortwechsel und beim Ausschalten von 2FA, neues Passwort darf nicht „admin“/Benutzername/altes Passwort sein, Header `X-Frame-Options`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, HSTS hinter HTTPS.
- Neues Design: vier Paletten (Hell, Dunkel, Sand, Moos) plus „Automatisch“, eigene Schrift- und Farbwahl, Konto-Menü, bessere Bedienung auf dem Telefon (Bedienelemente mindestens 44 px), Kontrast aller Textpaare mindestens 4,5:1, `prefers-reduced-motion` beachtet.
- Schneller: Oberfläche wird mit gzip (zwischengespeichert) und ETag ausgeliefert, Übertragung der Startseite samt Skript und Stil von rund 40 KB auf rund 13 KB.
- Sicherung und Wiederherstellung: `node lib/sicherung.js sichern|wiederherstellen <datei.tar.gz>` (Archive mit Verknüpfungen oder ohne `users.json` werden abgelehnt).
- Neues Icon, neue Beispielbilder, README überarbeitet; Tests für Erstzugang, Header/gzip, Bremse und Sicherung ergänzt (`npm test` führt jetzt alle Tests aus).

## 1.3.1 - 2026-12-18

- Sicherheit: `qs` auf 6.17.2 angehoben (bekannte Schwachstelle GHSA-6pq8-jhm2-2vcw in der von Express 4 mitgelieferten Version 6.16.0) per `overrides`.

## 1.3.0 - 2026-12-18

- Selbstregistrierung: Der Administrator kann sie in der Verwaltung ein- und ausschalten (Standard: aus). Anträge sind erst nach Freigabe durch den Administrator nutzbar; Schutz durch Begrenzung je IP, verstecktes Feld und Mindestzeit; unbearbeitete Anträge verfallen nach 14 Tagen. Konten kann der Administrator weiterhin jederzeit selbst anlegen.

## 1.2.0 - 2026-12-18

- Passwortfelder mit Auge-Symbol (anzeigen/verbergen).
- „Passwort vergessen?“: Hinweis auf der Anmeldeseite mit Anleitung zur Wiederherstellung auf dem Server, dazu ein Notfall-Werkzeug im Container.

## 1.1.0 - 2026-12-18

- Neu: Zwei-Faktor-Anmeldung (2FA) mit Authenticator-App (TOTP), QR-Code, einmaligen Wiederherstellungscodes und Notfall-Zurücksetzen durch den Administrator.
- Der Administrator kann 2FA für alle Benutzer verlangen.

## 1.0.4 - 2026-12-18

- Sicherheit: veraltete Abhängigkeiten aktualisiert, AES-GCM-Entschlüsselung mit fester Tag-Länge.

## 1.0.3 - 2026-12-16

- Support-Adresse info@mildenberger.ms in der README ergänzt.

## 1.0.2 - 2026-12-16

- Image-Bau: Basis-Image kommt aus dem Spiegel mirror.gcr.io, weil die Anmeldung bei Docker Hub auf GitHub scheiterte.

## 1.0.1 - 2026-12-16

- Container-Image und Unraid-Vorlage.
