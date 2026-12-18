# Changelog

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
