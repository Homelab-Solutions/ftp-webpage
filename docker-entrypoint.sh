#!/bin/sh
# AppFactory - Image-Vorlage: Startskript. Wird im Projekt zu "docker-entrypoint.sh" (hier angepasst: Schutz fuer eingebundene Dateiordner).
# Unraid legt den appdata-Ordner als root an; ein chown im Image wirkt nicht auf Bind-Mounts. Deshalb: als root starten,
# Besitzer nur bei Bedarf anpassen, dann die App als PUID:PGID ausfuehren. PUID/PGID 0 wird abgelehnt (die App laeuft nie als root).
set -eu

# Container bereits ohne root gestartet (docker --user): nichts aendern
[ "$(id -u)" = "0" ] || exec "$@"

PUID="${PUID:-99}"
PGID="${PGID:-100}"
for wert in "$PUID" "$PGID"; do
  case "$wert" in
    ''|*[!0-9]*|0) echo "PUID und PGID muessen Zahlen groesser 0 sein." >&2; exit 1 ;;
  esac
done

DATA_DIR="${DATA_DIR:?DATA_DIR fehlt}"
mkdir -p "$DATA_DIR"
anpassen() { # Besitzer nur bei Bedarf ändern; $2 (optional) = Unterordner, der ausgelassen wird
  if [ -n "$(find "$1" -path "${2:-/keiner}" -prune -o \( ! -user "$PUID" -o ! -group "$PGID" \) -print | head -n 1)" ]; then
    find "$1" -path "${2:-/keiner}" -prune -o -exec chown -h "$PUID:$PGID" {} +
  fi
}
# Ist der Dateiordner eigens eingebunden, könnte er versehentlich auf eine bestehende Server-Freigabe zeigen: Besitzer dort nur
# ändern, wenn der Ordner leer ist oder die Kennzeichnung der App trägt. /freigaben (Server-Freigaben) wird nie angefasst.
if [ -n "${FILES_DIR:-}" ] && [ -d "$FILES_DIR" ] && awk '{print $5}' /proc/self/mountinfo | grep -qxF "$FILES_DIR"; then
  anpassen "$DATA_DIR" "$FILES_DIR"
  if [ -e "$FILES_DIR/.ftp-webpage-ablage" ] || [ -z "$(ls -A "$FILES_DIR")" ]; then anpassen "$FILES_DIR"; fi
else
  anpassen "$DATA_DIR"
fi

exec su-exec "$PUID:$PGID" "$@"
