#!/usr/bin/env bash
# =============================================================================
#  🍯 HoneyPotServer – One-Click-Installer (Proxmox VE)
#  https://github.com/HatchetMan111/HoneyPotServer
#
#  Erstellt einen unprivilegierten LXC-Container und installiert darin einen
#  kompletten Low-/Medium-Interaction-Honeypot:
#    - Cowrie (SSH 22 + Telnet 23): emulierte Shell, Login-Versuche, Befehle,
#      Datei-Uploads/-Downloads (werden nur gespeichert, nie ausgeführt)
#    - OpenCanary (FTP 21, HTTP 80, HTTPS 443, MySQL 3306, MSSQL 1433,
#      Redis 6379, VNC 5900, RDP 3389, MongoDB 27017): Low-Interaction-Köder
#    - HoneyPotServer-Backend (FastAPI + SQLite): Collector, ARTEX-Heuristik,
#      Alerts per Apprise (ntfy, Telegram, E-Mail, Webhook …), Web-UI (Port 8785)
#    - React/Vite-Frontend (wird beim Install im CT gebaut)
#    - systemd-Units: honeypot-server, honeypot-cowrie, honeypot-opencanary
#
#  Installation (auf dem Proxmox-Host als root):
#    bash -c "$(wget -qLO - https://raw.githubusercontent.com/HatchetMan111/HoneyPotServer/main/install/honeypot.sh)"
#
#  Mit Optionen (direkt hinter dem schließenden Anführungszeichen):
#    ... " --id 250 --port 8785 --memory 2048 --ip 192.168.1.60/24 --gateway 192.168.1.1
#    ... " --alert-url ntfy://ntfy.sh/mein-thema
#
#  Update / Status / Deinstall / Debug:
#    ... " --update   |   ... " --status   |   ... " --uninstall   |   ... " --debug
# =============================================================================

# shellcheck disable=SC1111  # deutsche Anführungszeichen („…“) sind Absicht
set -Eeuo pipefail

# ── Defaults / Metadaten ────────────────────────────────────────────────────
INSTALLER_VERSION="1.0.6"
APP_NAME="HoneyPotServer"
APP_SLUG="honeypot-server"
CT_HOSTNAME_DEFAULT="honeypot"
SERVICE_NAME="honeypot-server"
COWRIE_SERVICE="honeypot-cowrie"
OPENCANARY_SERVICE="honeypot-opencanary"
INSTALL_DIR="/opt/honeypot-server"
DATA_DIR="/var/lib/honeypot-server"
HEALTH_PATH="/health"
APP_PORT="${PORT:-8785}"
PORT_SET="false"
ALERT_URL="${ALERT_URL:-}"
UI_PASSWORD="${UI_PASSWORD:-}"
UPSTREAM_OWNER="HatchetMan111"
UPSTREAM_REPO="HoneyPotServer"
UPSTREAM_BRANCH="main"
UPSTREAM_TARBALL_URL="https://codeload.github.com/${UPSTREAM_OWNER}/${UPSTREAM_REPO}/tar.gz/refs/heads/${UPSTREAM_BRANCH}"
NODE_MIN_MAJOR=18

# shellcheck disable=SC2016  # Absicht: Literal für Ausgabe/Hinweise
ONE_LINER='bash -c "$(wget -qLO - https://raw.githubusercontent.com/HatchetMan111/HoneyPotServer/main/install/honeypot.sh)"'

# Container-Defaults: Collector + Node-Build + Cowrie + OpenCanary
CT_ID="${CTID:-}"
CT_HOSTNAME="${HOSTNAME_CT:-honeypot}"   # Standard: honeypot (per --hostname änderbar)
CT_STORAGE="${STORAGE:-}"
CT_ROOTFS="${DISK:-8}"                   # GB – Debian + venvs + einmaliger Node-Build + Logs
CT_CORES="${CPU:-2}"                     # vCPU – Build + Collector
CT_MEMORY="${RAM:-2048}"                 # MB – Python + Cowrie + OpenCanary
CT_SWAP="${SWAP:-512}"                   # MB – Puffer für Build/Spitzen
CT_BRIDGE="${BRIDGE:-vmbr0}"
CT_IP="${STATIC_IP:-}"
CT_GATEWAY="${GATEWAY:-}"
CT_PASSWORD="${CT_PASSWORD:-}"
CT_UNPRIV="${UNPRIV:-1}"
EXISTING_CT_ID=""

# Aktionen
UPDATE="false"
UNINSTALL="false"
STATUS_CHECK="false"
FORCE_RECREATE="false"
ASSUME_YES="false"
NON_INTERACTIVE=0

# Laufzeit-Zustand
TMP_DIR=""
CT_IP_ADDR=""
TEMPLATE_VOLID=""
CURRENT_STAGE="Initialisierung"
ERROR_REPORTED="0"

# ── Farben & Logging ────────────────────────────────────────────────────────
if [[ -t 1 ]]; then
  GN=$'\033[1;32m'; YW=$'\033[1;33m'; RD=$'\033[1;31m'
  BL=$'\033[1;34m'; CY=$'\033[1;36m'; BOLD=$'\033[1m'; CL=$'\033[0m'
else
  GN=""; YW=""; RD=""; BL=""; CY=""; BOLD=""; CL=""
fi
info()  { printf '%s[INFO]%s %s\n' "$BL" "$CL" "$*"; }
ok()    { printf '%s[ OK ]%s %s\n' "$GN" "$CL" "$*"; }
warn()  { printf '%s[WARN]%s %s\n' "$YW" "$CL" "$*" >&2; }
err()   { printf '%s[FAIL]%s %s\n' "$RD" "$CL" "$*" >&2; }
header(){ printf '\n%s━━━ %s ━━━%s\n' "$CY" "$*" "$CL"; }
die() {
  local line="${BASH_LINENO[0]:-$LINENO}"
  err "$*"
  if [[ "${ERROR_REPORTED:-0}" != "1" ]]; then
    on_error 1 "$line" "die: $*"
  fi
  exit 1
}

# ── Aufräumen & vollständige Fehlerkette ────────────────────────────────────
cleanup() {
  if [[ -n "${TMP_DIR:-}" && -d "${TMP_DIR:-}" ]]; then
    rm -rf "$TMP_DIR"
  fi
}

on_error() {
  local exit_code=$1 line=$2 cmd=$3
  ERROR_REPORTED="1"
  trap - ERR
  {
    printf '\n==================== FEHLER ====================\n'
    printf 'Exit-Code : %s\n' "$exit_code"
    printf 'Zeile     : %s\n' "$line"
    printf 'Befehl    : %s\n' "$cmd"
    printf 'Phase     : %s\n' "$CURRENT_STAGE"
    printf 'CTID      : %s\n' "${CT_ID:-<noch nicht gesetzt>}"
    printf '================================================\n'
    if [[ -n "${CT_ID:-}" ]] && command -v pct >/dev/null 2>&1; then
      if pct status "$CT_ID" &>/dev/null; then
        printf '\n--- Container-Diagnose (%s) ---\n' "$CT_ID"
        pct status "$CT_ID" 2>&1 || true
        if pct status "$CT_ID" 2>/dev/null | grep -q running; then
          pct exec "$CT_ID" -- systemctl status "$SERVICE_NAME" --no-pager -l 2>&1 || true
          pct exec "$CT_ID" -- journalctl -u "$SERVICE_NAME" -n 30 --no-pager 2>&1 || true
        fi
      fi
    fi
    printf 'Komplette Ausgabe steht oben. Container bleibt zur Inspektion bestehen:\n'
    printf '  pct enter %s\n' "${CT_ID:-<id>}"
    printf 'Für den vollen bash -x-Trace erneut mit --debug starten.\n'
  } >&2
}

on_exit() {
  local ec=$?
  if (( ec != 0 )) && [[ "${ERROR_REPORTED:-0}" != "1" ]]; then
    on_error "$ec" "${BASH_LINENO[0]:-$LINENO}" "(Exit ohne ERR-Trap)"
  fi
  cleanup
}
trap on_exit EXIT
trap 'on_error "$?" "$LINENO" "$BASH_COMMAND"' ERR

# ── Hilfe ───────────────────────────────────────────────────────────────────
usage() {
  cat <<EOF
${APP_NAME} – Proxmox-VE-Installer (v${INSTALLER_VERSION})

  bash honeypot.sh [Optionen]

Aktion (ohne Angabe = Installation):
  --update             Vorhandene Installation aktualisieren (Code/Frontend, Daten bleiben)
  --uninstall          Container stoppen und löschen (ALLE Daten gehen verloren!)
  --status             Status der Installation anzeigen
  --debug              Bash-Trace (set -x) für vollständige Fehlersuche
  --non-interactive    Keine Rückfragen, Defaults + Umgebungsvariablen verwenden
  --yes, -y            Rückfragen überspringen (z. B. bei --uninstall)

Container:
  --id ID              Container-ID (Default: nächste freie ID ab pvesh nextid)
  --hostname NAME      Container-Hostname (Default: ${CT_HOSTNAME_DEFAULT})
  --storage NAME       Storage fürs rootfs (Default: automatisch, Thin-Pool bevorzugt)
  --rootfs GB          Disk-Größe in GB (Default: ${CT_ROOTFS})
  --cores N            vCPUs (Default: ${CT_CORES})
  --memory MB          RAM in MB (Default: ${CT_MEMORY})
  --swap MB            Swap in MB (Default: ${CT_SWAP})
  --bridge BR          Netzwerk-Bridge (Default: ${CT_BRIDGE})
  --ip CIDR            Statt DHCP, z. B. 192.168.1.60/24 (+ --gateway 192.168.1.1)
  --gateway GW         Gateway für statische IP
  --password PW        Root-Passwort des CTs (Default: automatisch generiert)
  --privileged         Privileged Container (nicht empfohlen)
  --unprivileged       Unprivileged Container (Default)
  --force              Vorhandenen CT gleichen Hostnamens löschen und neu anlegen

App:
  --port PORT          Web-UI/API-Port im Container (Default: ${APP_PORT}, min. 1024)
  --alert-url URL      Apprise-URL für Alerts (z. B. ntfy://ntfy.sh/thema)
  --ui-password PW     UI-Passwort (Default: automatisch generiert, min. 8 Zeichen)

Umgebungsvariablen: CTID CPU RAM DISK SWAP UNPRIV BRIDGE STATIC_IP GATEWAY
                    STORAGE CT_PASSWORD PORT ALERT_URL UI_PASSWORD
EOF
}

# ── Argumente ───────────────────────────────────────────────────────────────
need_val() {
  if (( $2 < 2 )); then
    err "Option $1 braucht einen Wert."
    usage >&2
    exit 1
  fi
}

parse_args() {
  if [[ "${0:-}" == --* ]]; then
    set -- "$0" "$@"
  fi

  local -a norm=()
  local a
  for a in "$@"; do
    if [[ "$a" == --*=* ]]; then
      norm+=("${a%%=*}" "${a#*=}")
    else
      norm+=("$a")
    fi
  done
  set -- ${norm[@]+"${norm[@]}"}

  while (($#)); do
    case "$1" in
      --id|--ctid)       need_val "$1" "$#"; CT_ID="$2"; shift 2 ;;
      --hostname)        need_val "$1" "$#"; CT_HOSTNAME="$2"; shift 2 ;;
      --storage)         need_val "$1" "$#"; CT_STORAGE="$2"; shift 2 ;;
      --rootfs)          need_val "$1" "$#"; CT_ROOTFS="$2"; shift 2 ;;
      --cores)           need_val "$1" "$#"; CT_CORES="$2"; shift 2 ;;
      --memory)          need_val "$1" "$#"; CT_MEMORY="$2"; shift 2 ;;
      --swap)            need_val "$1" "$#"; CT_SWAP="$2"; shift 2 ;;
      --bridge)          need_val "$1" "$#"; CT_BRIDGE="$2"; shift 2 ;;
      --ip)              need_val "$1" "$#"; CT_IP="$2"; shift 2 ;;
      --gateway)         need_val "$1" "$#"; CT_GATEWAY="$2"; shift 2 ;;
      --password)        need_val "$1" "$#"; CT_PASSWORD="$2"; shift 2 ;;
      --port)            need_val "$1" "$#"; APP_PORT="$2"; PORT_SET="true"; shift 2 ;;
      --alert-url)       need_val "$1" "$#"; ALERT_URL="$2"; shift 2 ;;
      --ui-password)     need_val "$1" "$#"; UI_PASSWORD="$2"; shift 2 ;;
      --privileged)      CT_UNPRIV="0"; shift ;;
      --unprivileged)    CT_UNPRIV="1"; shift ;;
      --force)           FORCE_RECREATE="true"; shift ;;
      --yes|-y)          ASSUME_YES="true"; shift ;;
      --non-interactive) NON_INTERACTIVE=1; ASSUME_YES="true"; shift ;;
      --update)          UPDATE="true"; shift ;;
      --uninstall)       UNINSTALL="true"; shift ;;
      --status)          STATUS_CHECK="true"; shift ;;
      --debug|-x)        set -x; shift ;;
      -h|--help)         usage; exit 0 ;;
      -*)                err "Unbekannte Option: $1"; usage >&2; exit 1 ;;
      *)                 err "Unerwartetes Argument: $1"; usage >&2; exit 1 ;;
    esac
  done
}

valid_ipv4() {
  local ip="$1" octet
  local -a octets
  [[ "$ip" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
  octets=("${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}" "${BASH_REMATCH[4]}")
  for octet in "${octets[@]}"; do
    [[ "$octet" =~ ^(0|[1-9][0-9]{0,2})$ ]] || return 1
    (( 10#$octet <= 255 )) || return 1
  done
  return 0
}

validate_args() {
  local pair name val ip_addr="" ip_prefix=""
  if ! [[ "$APP_PORT" =~ ^[0-9]+$ ]] || (( APP_PORT < 1024 || APP_PORT > 65535 )); then
    die "Ungültiger Port: '$APP_PORT' (1024–65535 erwartet; der Dienst läuft als non-root)."
  fi
  for pair in "CPU:$CT_CORES" "RAM:$CT_MEMORY" "Disk:$CT_ROOTFS" "Swap:$CT_SWAP"; do
    name="${pair%%:*}"
    val="${pair#*:}"
    if ! [[ "$val" =~ ^[0-9]+$ ]] || (( val < 1 )); then
      die "Ungültiger Wert für ${name}: '${val}' (positive Zahl erwartet)."
    fi
  done
  if [[ "$CT_UNPRIV" != "0" && "$CT_UNPRIV" != "1" ]]; then
    die "UNPRIV muss 0 oder 1 sein (ist: '$CT_UNPRIV')."
  fi
  if ! [[ "$CT_HOSTNAME" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?$ ]] || (( ${#CT_HOSTNAME} > 63 )); then
    die "Ungültiger Hostname '$CT_HOSTNAME' (nur a–z, 0–9 und -; max. 63 Zeichen)."
  fi
  if ! [[ "$CT_BRIDGE" =~ ^[A-Za-z0-9._-]+$ ]]; then
    die "Ungültige Bridge '$CT_BRIDGE'."
  fi
  if [[ -n "$CT_IP" ]]; then
    if [[ "$CT_IP" =~ ^([^/]+)/([0-9]{1,2})$ ]]; then
      ip_addr="${BASH_REMATCH[1]}"
      ip_prefix="${BASH_REMATCH[2]}"
    fi
    if [[ -z "$ip_addr" ]] || ! valid_ipv4 "$ip_addr" \
      || ! [[ "$ip_prefix" =~ ^(0|[1-9][0-9]?)$ ]] || (( 10#$ip_prefix > 32 )); then
      die "Ungültige statische IP '$CT_IP' (CIDR erwartet, z. B. 192.168.1.60/24)."
    fi
    if [[ -n "$CT_GATEWAY" ]] && ! valid_ipv4 "$CT_GATEWAY"; then
      die "Ungültiges Gateway '$CT_GATEWAY' (IPv4 erwartet)."
    fi
  elif [[ -n "$CT_GATEWAY" ]]; then
    die "--gateway erfordert eine statische IP (--ip CIDR)."
  fi
  if [[ -n "$ALERT_URL" ]] && ! [[ "$ALERT_URL" =~ ^[A-Za-z][A-Za-z0-9+.-]*://[^[:space:]]+$ ]]; then
    die "Ungültige Alert-URL '${ALERT_URL}' (Apprise-URL erwartet, z. B. ntfy://ntfy.sh/thema)."
  fi
  if [[ -n "$UI_PASSWORD" ]]; then
    if ! [[ "$UI_PASSWORD" =~ ^[^[:space:]]{8,128}$ ]]; then
      die "Ungültiges UI-Passwort (min. 8 Zeichen, keine Leerzeichen)."
    fi
  fi
  if [[ -n "$CT_ID" ]] && ! [[ "$CT_ID" =~ ^[0-9]+$ ]]; then
    die "CT-ID muss numerisch sein (ist: '$CT_ID')."
  fi
}

require_root() {
  if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
    die "Bitte als root ausführen (Proxmox-Shell oder sudo -i)."
  fi
}

require_pct() {
  if ! command -v pct >/dev/null 2>&1; then
    die "pct nicht gefunden – das Script muss auf einem Proxmox-VE-Host laufen."
  fi
}

# ── Proxmox-Helfer ──────────────────────────────────────────────────────────
id_in_use() {
  local id="$1"
  if pct status "$id" &>/dev/null; then return 0; fi
  if qm status "$id" &>/dev/null; then return 0; fi
  if pct list 2>/dev/null | awk -v id="$id" 'NR>1 && $1==id {found=1} END {exit !found}'; then return 0; fi
  if qm list 2>/dev/null | awk -v id="$id" '$1==id {found=1} END {exit !found}'; then return 0; fi
  return 1
}

find_ct_id_by_hostname() {
  pct list 2>/dev/null \
    | awk -v h="$CT_HOSTNAME" 'NR>1 && $1 ~ /^[0-9]+$/ && $0 ~ ("(^|[[:space:]])" h "([[:space:]]|$)") {print $1; exit}'
}

find_free_id() {
  local id=""
  id=$(pvesh get /cluster/nextid --output-format json 2>/dev/null | tr -d '"[:space:]' || true)
  if ! [[ "$id" =~ ^[0-9]+$ ]] || (( id < 100 )); then id=200; fi
  while id_in_use "$id"; do id=$((id + 1)); done
  printf '%s\n' "$id"
}

ctid_problem() {
  local id="$1"
  if ! [[ "$id" =~ ^[0-9]+$ ]]; then echo "muss numerisch sein"; return 0; fi
  if (( id < 100 || id > 999999999 )); then echo "muss zwischen 100 und 999999999 liegen"; return 0; fi
  if [[ -n "${EXISTING_CT_ID:-}" && "$id" == "$EXISTING_CT_ID" && "$FORCE_RECREATE" == "true" ]]; then
    return 0
  fi
  if id_in_use "$id"; then echo "ist bereits belegt (CT oder VM)"; return 0; fi
  return 0
}

validate_ctid_for_install() {
  local id="$1" problem=""
  problem=$(ctid_problem "$id")
  if [[ -n "$problem" ]]; then
    die "Ungültige CT-ID '${id}': ${problem}."
  fi
}

get_ct_ip() {
  local id="$1"
  if [[ -n "${CT_IP_ADDR:-}" ]]; then echo "$CT_IP_ADDR"; return 0; fi
  if [[ -n "$CT_IP" ]]; then echo "${CT_IP%%/*}"; return 0; fi
  pct exec "$id" -- hostname -I 2>/dev/null | awk '{print $1}' || true
}

get_ct_port() {
  local id="$1" p=""
  p=$(pct exec "$id" -- sh -c 'sed -n "s/^HONEYPOT_PORT=//p" /opt/honeypot-server/.env.runtime 2>/dev/null' 2>/dev/null \
      | head -n1 | tr -d '[:space:]' || true)
  if [[ "$p" =~ ^[0-9]+$ ]]; then echo "$p"; fi
}

get_ct_ui_password() {
  local id="$1"
  pct exec "$id" -- sh -c 'sed -n "s/^HONEYPOT_UI_PASSWORD=//p" /opt/honeypot-server/.env.runtime 2>/dev/null' 2>/dev/null \
    | head -n1 | tr -d '[:space:]' || true
}

wait_for_ct_ip() {
  CURRENT_STAGE="Container-Start"
  local id="$1" i ip=""
  for ((i = 1; i <= 60; i++)); do
    if pct status "$id" 2>/dev/null | grep -q running; then
      if [[ -n "$CT_IP" ]]; then
        ip="${CT_IP%%/*}"
        break
      fi
      ip=$(pct exec "$id" -- hostname -I 2>/dev/null | awk '{print $1}' || true)
      if [[ -n "$ip" ]]; then break; fi
    fi
    sleep 1
  done
  if [[ -z "$ip" ]]; then
    pct status "$id" 2>&1 || true
    pct exec "$id" -- ip addr 2>&1 || true
    die "Container ${id} läuft nicht oder hat keine IPv4-Adresse erhalten."
  fi
  CT_IP_ADDR="$ip"
  ok "Container-IP: ${ip}"
}

verify_ct_dns() {
  CURRENT_STAGE="DNS-Prüfung"
  local id="$1" ok_count=0 tries=0 host_ns="" ns_list=""
  info "Prüfe DNS im Container (3x hintereinander) ..."
  while true; do
    if pct exec "$id" -- getent hosts codeload.github.com >/dev/null 2>&1; then
      ok_count=$((ok_count + 1))
      if (( ok_count >= 3 )); then
        ok "DNS im Container funktioniert (3x bestätigt)"
        return 0
      fi
    else
      ok_count=0
    fi
    tries=$((tries + 1))
    if (( tries >= 10 )); then break; fi
    sleep 2
  done

  host_ns=$(grep -h '^nameserver' /etc/resolv.conf 2>/dev/null | awk '{print $2}' | grep -v '^127\.' | head -n1 || true)
  ns_list="1.1.1.1 8.8.8.8 9.9.9.9"
  if [[ -n "$host_ns" ]]; then ns_list="${host_ns} ${ns_list}"; fi
  warn "DNS im Container gestört – schreibe Fallback-Nameserver (${ns_list}) nach /etc/resolv.conf"
  # shellcheck disable=SC2086  # ns_list ist eine bewusst leerzeichengetrennte Liste
  pct exec "$id" -- sh -c "printf 'nameserver %s\n' ${ns_list} > /etc/resolv.conf"
  pct exec "$id" -- bash -c 'mkdir -p /etc/dhcp/dhclient-enter-hooks.d && printf "make_resolv_conf() { :; }\n" > /etc/dhcp/dhclient-enter-hooks.d/no-dns'
  if pct exec "$id" -- getent hosts codeload.github.com >/dev/null 2>&1; then
    ok "DNS-Fallback aktiv und gegen DHCP-Überschreiben geschützt – Auflösung funktioniert"
    return 0
  fi
  die "DNS im Container weiterhin ohne Funktion (auch mit Fallback).
  Prüfe: pct exec ${id} -- cat /etc/resolv.conf && pct exec ${id} -- ping -c2 1.1.1.1
  Firewall/Router: ausgehende DNS-Anfragen (Port 53) am Bridge-Netz erlauben."
}

ensure_ct_running() {
  local id="$1" state=""
  state=$(pct status "$id" 2>/dev/null || echo "unknown")
  if [[ "$state" == *running* ]]; then return 0; fi
  warn "Container ${id} läuft nicht (Status: ${state}) – starte ihn ..."
  if ! pct start "$id"; then
    die "Container ${id} konnte nicht gestartet werden. Manuell prüfen: pct start ${id}"
  fi
  CT_IP_ADDR=""
  wait_for_ct_ip "$id"
}

resolve_ct_id_or_die() {
  if [[ -n "$CT_ID" ]]; then
    if ! [[ "$CT_ID" =~ ^[0-9]+$ ]]; then
      die "CT-ID '${CT_ID}' ist nicht numerisch."
    fi
    if ! id_in_use "$CT_ID"; then
      die "Container ${CT_ID} existiert nicht."
    fi
  else
    CT_ID=$(find_ct_id_by_hostname || true)
    if [[ -z "$CT_ID" ]]; then
      die "Kein Container mit Hostname '${CT_HOSTNAME}' gefunden.
  Installieren: ${ONE_LINER}"
    fi
  fi
}

# ── Storage: Thin-Pools zuerst, Host-Root vermeiden, freien Platz prüfen ───
select_storage() {
  CURRENT_STAGE="Storage-Auswahl"
  local listing="" name="" type="" avail="" need_kib=""
  listing=$(pvesm status --content rootdir 2>/dev/null || true)
  if [[ -z "$listing" ]]; then
    die "pvesm status --content rootdir lieferte keine Storage-Liste. Läuft das Script auf einem Proxmox-Host?"
  fi
  # Benötigt: Disk-Größe + 1 GiB Reserve (damit der Pool nicht vollläuft).
  need_kib=$(( (CT_ROOTFS + 1) * 1024 * 1024 ))

  if [[ -n "$CT_STORAGE" ]]; then
    if ! awk 'NR>1 {print $1}' <<< "$listing" | grep -qx "$CT_STORAGE"; then
      die "Storage '${CT_STORAGE}' existiert nicht oder unterstützt kein rootdir (pvesm status --content rootdir)."
    fi
    avail=$(awk -v s="$CT_STORAGE" 'NR>1 && $1==s {print $6; exit}' <<< "$listing" || true)
    if [[ "$avail" =~ ^[0-9]+$ ]] && (( avail < need_kib )); then
      warn "Storage '${CT_STORAGE}' hat nur $((avail / 1024)) MB frei (benötigt: $((need_kib / 1024)) MB inkl. 1 GB Reserve) – Installation könnte den Storage füllen!"
    fi
    ok "Storage (explizit): ${CT_STORAGE}"
    return 0
  fi

  local -a thin=() other=() skipped=()
  while read -r name type _ _ _ avail _; do
    [[ -n "$name" ]] || continue
    [[ "$avail" =~ ^[0-9]+$ ]] || avail=0
    case "$type" in
      lvmthin|zfspool|btrfs)
        if (( avail >= need_kib )); then
          thin+=("$name")
        else
          skipped+=("${name} (${type}, $((avail / 1024)) MB frei)")
        fi
        ;;
      dir|lvm)
        if (( avail >= need_kib )); then
          other+=("$name")
        else
          skipped+=("${name} (${type}, $((avail / 1024)) MB frei)")
        fi
        ;;
    esac
  done < <(awk 'NR>1 {print $1, $2, $3, $4, $5, $6, $7}' <<< "$listing")

  if (( ${#thin[@]} > 0 )); then
    CT_STORAGE="${thin[0]}"
    info "Storage automatisch gewählt: ${CT_STORAGE} (Thin-Pool, genug Platz für ${CT_ROOTFS} GB + 1 GB Reserve)"
  elif (( ${#other[@]} > 0 )); then
    for name in "${other[@]}"; do
      if [[ "$name" == "local-lvm" ]]; then CT_STORAGE="$name"; break; fi
    done
    if [[ -z "$CT_STORAGE" ]]; then CT_STORAGE="${other[0]}"; fi
    if (( ${#skipped[@]} > 0 )); then
      warn "Storage mit zu wenig Platz übersprungen: ${skipped[*]} – nutze stattdessen '${CT_STORAGE}'."
    else
      warn "Kein Thin-Pool verfügbar – nutze '${CT_STORAGE}' (${other[*]}). Prüfe den freien Platz!"
    fi
  else
    die "Kein Storage hat genug freien Platz für ${CT_ROOTFS} GB (+ 1 GB Reserve). Übersprungen: ${skipped[*]:-keine}.
  Prüfe: pvesm status --content rootdir – oder --storage <name> explizit angeben."
  fi
}

# ── Template ────────────────────────────────────────────────────────────────
select_template() {
  CURRENT_STAGE="Template"
  local existing="" avail="" tpl=""

  existing=$(pveam list local 2>/dev/null | awk '{print $1}' | grep -E 'debian-12[^ /]*standard' | sort -V | tail -n1 || true)
  if [[ -z "$existing" ]]; then
    existing=$(pveam list local 2>/dev/null | awk '{print $1}' | grep -E 'debian-13[^ /]*standard' | sort -V | tail -n1 || true)
  fi
  if [[ -n "$existing" ]]; then
    TEMPLATE_VOLID="$existing"
    ok "Template (vorhanden): ${TEMPLATE_VOLID}"
    return 0
  fi

  info "Aktualisiere Template-Liste (pveam update)"
  pveam update >/dev/null 2>&1 || true
  avail=$(pveam available --section system 2>/dev/null || true)
  if [[ -z "$avail" ]]; then
    avail=$(pveam available 2>/dev/null || true)
  fi

  tpl=$(awk '{print $2}' <<< "$avail" | grep -E '^debian-12[^ ]*standard' | sort -V | tail -n1 || true)
  if [[ -z "$tpl" ]]; then
    tpl=$(awk '{print $2}' <<< "$avail" | grep -E '^debian-13[^ ]*standard' | sort -V | tail -n1 || true)
  fi
  if [[ -z "$tpl" ]]; then
    die "Kein Debian-12/13-Template in pveam available gefunden. Prüfe: pveam available --section system | grep debian"
  fi

  info "Lade Template ${tpl} nach local ..."
  pveam download local "$tpl" >/dev/null 2>&1 || true
  TEMPLATE_VOLID=$(pveam list local 2>/dev/null | awk '{print $1}' | grep -F "$tpl" | head -n1 || true)
  if [[ -z "$TEMPLATE_VOLID" ]]; then
    die "Template ${tpl} wurde nach dem Download nicht in 'local' gefunden (pveam list local)."
  fi
  ok "Template geladen: ${TEMPLATE_VOLID}"
}

# ── Interaktive Abfragen ────────────────────────────────────────────────────
ask_text() {
  local prompt="$1" default="$2" __var="$3" answer=""
  if [[ -n "$default" ]]; then
    read -r -p "${prompt} [${default}]: " answer || answer=""
  else
    read -r -p "${prompt}: " answer || answer=""
  fi
  printf -v "$__var" '%s' "${answer:-$default}"
}

ask_positive_int() {
  local prompt="$1" default="$2" __var="$3" min="$4" max="$5" answer=""
  while true; do
    read -r -p "${prompt} [${default}]: " answer || answer=""
    answer="${answer:-$default}"
    if [[ "$answer" =~ ^[0-9]+$ ]] && (( answer >= min && answer <= max )); then
      printf -v "$__var" '%s' "$answer"
      return 0
    fi
    warn "Bitte eine Zahl zwischen ${min} und ${max} eingeben."
  done
}

ask_yes_no() {
  local prompt="$1" default="${2:-y}" answer=""
  while true; do
    read -r -p "${prompt} [j/N, Standard: ${default}]: " answer || answer=""
    answer="${answer:-$default}"
    case "${answer,,}" in
      j|ja|y|yes) return 0 ;;
      n|nein|no) return 1 ;;
      *) warn "Bitte j oder n eingeben." ;;
    esac
  done
}

prompt_install_options() {
  if (( NON_INTERACTIVE > 0 )) || [[ "$ASSUME_YES" == "true" ]] || [[ ! -t 0 ]]; then
    return 0
  fi
  header "⚙️  Einstellungen (Enter = Standardwert)"
  local input="" problem=""

  ask_text "Container-ID" "$CT_ID" input
  while true; do
    problem=$(ctid_problem "$input")
    if [[ -z "$problem" ]]; then CT_ID="$input"; break; fi
    warn "CT-ID '${input}': ${problem}"
    ask_text "Container-ID" "$CT_ID" input
  done

  ask_positive_int "CPU-Kerne" "$CT_CORES" CT_CORES 1 64
  ask_positive_int "RAM in MB" "$CT_MEMORY" CT_MEMORY 512 65536
  ask_positive_int "Disk in GB" "$CT_ROOTFS" CT_ROOTFS 4 512

  if ask_yes_no "Unprivileged Container (empfohlen)?" "j"; then
    CT_UNPRIV="1"
  else
    CT_UNPRIV="0"
    warn "Privileged Container: mehr Rechte im Host-Kernel. Nur wenn die App es zwingend braucht."
  fi

  ask_text "Statische IP in CIDR (leer = DHCP)" "${CT_IP:-}" CT_IP
  if [[ -n "$CT_IP" ]]; then
    ask_text "Gateway" "${CT_GATEWAY:-}" CT_GATEWAY
  fi

  ask_text "Root-Passwort für den Container (leer = generieren)" "" input
  if [[ -n "$input" ]]; then CT_PASSWORD="$input"; fi
  validate_args
}

# ── Container ───────────────────────────────────────────────────────────────
create_container() {
  CURRENT_STAGE="Container-Erstellung"
  local ip_opt="dhcp" net="" desc=""
  if [[ -n "$CT_IP" ]]; then
    ip_opt="$CT_IP"
    if [[ -n "$CT_GATEWAY" ]]; then ip_opt+=",gw=${CT_GATEWAY}"; fi
  fi
  net="name=eth0,bridge=${CT_BRIDGE},ip=${ip_opt}"
  desc="${APP_NAME} (${APP_SLUG}) – Honeypot LXC – ${UPSTREAM_OWNER}/${UPSTREAM_REPO}"

  local -a args=(
    "$CT_ID" "$TEMPLATE_VOLID"
    --hostname "$CT_HOSTNAME"
    --cores "$CT_CORES"
    --memory "$CT_MEMORY"
    --swap "$CT_SWAP"
    --rootfs "${CT_STORAGE}:${CT_ROOTFS}"
    --net0 "$net"
    --unprivileged "$CT_UNPRIV"
    --features "nesting=1,keyctl=1"
    --onboot 1
    --start 1
    --password "$CT_PASSWORD"
    --description "$desc"
  )
  info "Erstelle Container ${CT_ID}: ${CT_CORES} vCPU, ${CT_MEMORY} MB RAM, ${CT_ROOTFS} GB Disk auf ${CT_STORAGE}, unprivileged=${CT_UNPRIV}"
  if ! pct create "${args[@]}"; then
    die "pct create ${CT_ID} fehlgeschlagen."
  fi
  ok "Container ${CT_ID} erstellt und gestartet"
}

# ── In-Container-Setup-Script (idempotent) ─────────────────────────────────
# ACHTUNG: QUOTETER Heredoc ('INNEREOF') – nichts wird vom HOST-Script expandiert.
# Alle dynamischen Werte kommen als Umgebungsvariablen via `pct exec -- env …`.
write_inner_script() {
  cat > "$TMP_DIR/setup-inner.sh" <<'INNEREOF'
#!/usr/bin/env bash
# =============================================================================
# HoneyPotServer – In-Container-Setup (idempotent, safe für Update & Re-Run)
# Variablen via env: PORT, HOST_DNS, UI_PASSWORD, ALERT_URL, UPSTREAM_TARBALL_URL
# =============================================================================
set -Eeuo pipefail
trap 'echo "✘ Setup-Fehler: exit $? in Zeile $LINENO: $BASH_COMMAND" >&2' ERR
export DEBIAN_FRONTEND=noninteractive
export LC_ALL=C

err()  { echo "✘ $1" >&2; }
die()  { err "$1"; exit 1; }

: "${PORT:?PORT fehlt (env)}"
: "${UPSTREAM_TARBALL_URL:?UPSTREAM_TARBALL_URL fehlt (env)}"
: "${HOST_DNS:=1.1.1.1}"
: "${UI_PASSWORD:=}"
: "${ALERT_URL:=}"

echo ">>> Pakete installieren (python3, venv, curl, openssl, Build-Tools – ohne Recommends) ..."
apt-get update -qq
apt-get install -y -qq --no-install-recommends python3 python3-venv python3-pip curl ca-certificates \
  openssl build-essential libssl-dev libffi-dev libpython3-dev iproute2 gnupg >/dev/null

echo ">>> Python-Version prüfen (>= 3.11 für Cowrie) ..."
python3 -c 'import sys; assert sys.version_info >= (3, 11), "Python >= 3.11 nötig (Debian 12/13)"' \
  || die "Python zu alt – Cowrie braucht Python >= 3.11."
echo "    Python $(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')"

node_major() {
  local v=""
  v=$(node -v 2>/dev/null || true)
  v="${v#v}"
  echo "${v%%.*}"
}
NODE_MAJOR="$(node_major)"
if ! [[ "$NODE_MAJOR" =~ ^[0-9]+$ ]] || (( NODE_MAJOR < NODE_MIN_MAJOR )); then
  echo ">>> Installiere Node.js 22 von NodeSource (statt Debian-npm mit vielen Paketen) ..."
  curl -fsSL --retry 3 "https://deb.nodesource.com/setup_22.x" -o /tmp/nodesource-setup.sh
  bash /tmp/nodesource-setup.sh >/dev/null
  apt-get install -y -qq --no-install-recommends nodejs >/dev/null
  rm -f /tmp/nodesource-setup.sh
  NODE_MAJOR="$(node_major)"
  if ! [[ "$NODE_MAJOR" =~ ^[0-9]+$ ]] || (( NODE_MAJOR < NODE_MIN_MAJOR )); then
    die "Node.js >= ${NODE_MIN_MAJOR} konnte nicht installiert werden."
  fi
fi
echo "    node: $(node -v 2>/dev/null || echo unbekannt)  npm: $(npm -v 2>/dev/null || echo unbekannt)"

echo ">>> DNS festschreiben (DHCP-DNS ggf. unzuverlässig) ..."
mkdir -p /etc/dhcp/dhclient-enter-hooks.d
printf '# HoneyPotServer: resolv.conf nicht von DHCP überschreiben lassen\nmake_resolv_conf() { :; }\n' > /etc/dhcp/dhclient-enter-hooks.d/no-dns
printf 'domain home.arpa\nsearch home.arpa\nnameserver %s\nnameserver 1.1.1.1\nnameserver 8.8.8.8\nnameserver 9.9.9.9\n' "${HOST_DNS}" > /etc/resolv.conf

echo ">>> HoneyPotServer-Quellcode von GitHub laden ..."
curl -fSL --retry 3 "${UPSTREAM_TARBALL_URL}" -o /tmp/honeypot-server.tar.gz
rm -rf /tmp/honeypot-server-src && mkdir -p /tmp/honeypot-server-src
tar -xzf /tmp/honeypot-server.tar.gz -C /tmp/honeypot-server-src --strip-components=1
for f in app/main.py app/requirements.txt web/package.json \
         deploy/honeypot-server.service deploy/honeypot-cowrie.service \
         deploy/honeypot-opencanary.service deploy/opencanary.conf deploy/cowrie.cfg; do
  [[ -f "/tmp/honeypot-server-src/$f" ]] || die "Unerwartete Repo-Struktur: $f fehlt im Tarball."
done

echo ">>> Systemuser + Verzeichnisse ..."
if ! id -u honeypot &>/dev/null; then
  useradd --system --home-dir /var/lib/honeypot-server --no-create-home --shell /usr/sbin/nologin honeypot
fi
mkdir -p /opt/honeypot-server /var/lib/honeypot-server/cowrie /etc/opencanaryd /etc/ssl/opencanary

# Vorhandene Runtime-Werte (Update) ermitteln, bevor die Datei neu geschrieben wird
OLD_ENV=/opt/honeypot-server/.env.runtime
OLD_PASSWORD=""
OLD_ALERT_URL=""
if [[ -f "$OLD_ENV" ]]; then
  OLD_PASSWORD=$(sed -n 's/^HONEYPOT_UI_PASSWORD=//p' "$OLD_ENV" | head -n1 || true)
  OLD_ALERT_URL=$(sed -n 's/^HONEYPOT_ALERT_URLS=//p' "$OLD_ENV" | head -n1 || true)
fi
if [[ -z "$UI_PASSWORD" ]]; then
  if [[ -n "$OLD_PASSWORD" ]]; then
    UI_PASSWORD="$OLD_PASSWORD"
  else
    UI_PASSWORD=$(openssl rand -base64 18 | tr -d '/+=' | cut -c1-16)
  fi
fi
if [[ -z "$ALERT_URL" && -n "$OLD_ALERT_URL" ]]; then
  ALERT_URL="$OLD_ALERT_URL"
fi

echo ">>> Quellcode nach /opt/honeypot-server kopieren ..."
rm -rf /opt/honeypot-server/app /opt/honeypot-server/web
mkdir -p /opt/honeypot-server/app /opt/honeypot-server/web
cp -a /tmp/honeypot-server-src/app/. /opt/honeypot-server/app/
cp -a /tmp/honeypot-server-src/web/. /opt/honeypot-server/web/

echo ">>> Backend-venv + Python-Abhängigkeiten ..."
python3 -m venv /opt/honeypot-server/.venv
/opt/honeypot-server/.venv/bin/pip install --quiet --upgrade pip
/opt/honeypot-server/.venv/bin/pip install --quiet -r /opt/honeypot-server/app/requirements.txt

echo ">>> Frontend bauen (npm ci + vite build) ..."
cd /opt/honeypot-server/web
if [[ -f package-lock.json ]]; then
  if ! npm ci --no-audit --no-fund --loglevel=error; then
    echo "    npm ci fehlgeschlagen – versuche npm install ..."
    npm install --no-audit --no-fund --loglevel=error
  fi
else
  npm install --no-audit --no-fund --loglevel=error
fi
npm run build
if [[ ! -f /opt/honeypot-server/app/static/index.html ]]; then
  die "Frontend-Build fehlgeschlagen: /opt/honeypot-server/app/static/index.html fehlt."
fi
rm -rf /opt/honeypot-server/web/node_modules
echo "    Frontend gebaut."

echo ">>> Honeypot-Laufzeiten installieren (Cowrie + OpenCanary in eigenen venvs) ..."
mkdir -p /opt/honeypot-server/venvs
python3 -m venv /opt/honeypot-server/venvs/cowrie
/opt/honeypot-server/venvs/cowrie/bin/pip install --quiet --upgrade pip
/opt/honeypot-server/venvs/cowrie/bin/pip install --quiet cowrie
python3 -m venv /opt/honeypot-server/venvs/opencanary
/opt/honeypot-server/venvs/opencanary/bin/pip install --quiet --upgrade pip
/opt/honeypot-server/venvs/opencanary/bin/pip install --quiet opencanary

COWRIE_VERSION=$(/opt/honeypot-server/venvs/cowrie/bin/pip show cowrie 2>/dev/null \
  | awk '/^Version:/ {print $2; exit}' || true)
OPENCANARY_VERSION=$(/opt/honeypot-server/venvs/opencanary/bin/python \
  -c 'import opencanary; print(getattr(opencanary, "__version__", "?"))' 2>/dev/null || true)
{
  echo "COWRIE_VERSION=${COWRIE_VERSION:-unbekannt}"
  echo "OPENCANARY_VERSION=${OPENCANARY_VERSION:-unbekannt}"
} > /opt/honeypot-server/.versions
echo "    Cowrie: ${COWRIE_VERSION:-unbekannt} · OpenCanary: ${OPENCANARY_VERSION:-unbekannt}"

echo ">>> Cowrie initialisieren ..."
chown -R honeypot:honeypot /var/lib/honeypot-server/cowrie
if [[ ! -f /var/lib/honeypot-server/cowrie/etc/cowrie.cfg ]]; then
  runuser -u honeypot -- env HOME=/var/lib/honeypot-server \
    PATH="/opt/honeypot-server/venvs/cowrie/bin:$PATH" \
    bash -c 'cd /var/lib/honeypot-server/cowrie && cowrie init' || die "cowrie init fehlgeschlagen."
fi
install -m 0644 -o honeypot -g honeypot \
  /tmp/honeypot-server-src/deploy/cowrie.cfg /var/lib/honeypot-server/cowrie/etc/cowrie.cfg
mkdir -p /var/lib/honeypot-server/cowrie/var/log/cowrie \
         /var/lib/honeypot-server/cowrie/var/lib/cowrie/downloads \
         /var/lib/honeypot-server/cowrie/var/lib/cowrie/tty \
         /var/lib/honeypot-server/cowrie/var/run
chown -R honeypot:honeypot /var/lib/honeypot-server/cowrie

echo ">>> OpenCanary konfigurieren ..."
install -m 0640 -o root -g honeypot \
  /tmp/honeypot-server-src/deploy/opencanary.conf /etc/opencanaryd/opencanary.conf
if [[ ! -s /etc/ssl/opencanary/opencanary.pem || ! -s /etc/ssl/opencanary/opencanary.key ]]; then
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout /etc/ssl/opencanary/opencanary.key \
    -out /etc/ssl/opencanary/opencanary.pem \
    -days 3650 -subj "/CN=honeypot-server" >/dev/null 2>&1
fi
chown root:honeypot /etc/ssl/opencanary/opencanary.key /etc/ssl/opencanary/opencanary.pem
chmod 0640 /etc/ssl/opencanary/opencanary.key /etc/ssl/opencanary/opencanary.pem

echo ">>> systemd-Units installieren ..."
install -m 0644 /tmp/honeypot-server-src/deploy/honeypot-server.service /etc/systemd/system/honeypot-server.service
install -m 0644 /tmp/honeypot-server-src/deploy/honeypot-cowrie.service /etc/systemd/system/honeypot-cowrie.service
install -m 0644 /tmp/honeypot-server-src/deploy/honeypot-opencanary.service /etc/systemd/system/honeypot-opencanary.service

echo ">>> Laufzeit-Konfiguration schreiben ..."
cat > "$OLD_ENV" <<ENVEOF
HONEYPOT_PORT=${PORT}
HONEYPOT_DATA=/var/lib/honeypot-server
HONEYPOT_COWRIE_LOG=/var/lib/honeypot-server/cowrie/var/log/cowrie/cowrie.json
HONEYPOT_OPENCANARY_LOG=/var/lib/honeypot-server/opencanary.log
HONEYPOT_COWRIE_DOWNLOADS=/var/lib/honeypot-server/cowrie/var/lib/cowrie/downloads
HONEYPOT_HTTP_DECOY_ENABLED=1
HONEYPOT_HTTP_DECOY_PORTS=80,443
HONEYPOT_HTTP_DECOY_LOG=/var/lib/honeypot-server/http-decoy.jsonl
HONEYPOT_HTTP_DECOY_CERT=/etc/ssl/opencanary/opencanary.pem
HONEYPOT_HTTP_DECOY_KEY=/etc/ssl/opencanary/opencanary.key
HONEYPOT_UI_PASSWORD=${UI_PASSWORD}
HONEYPOT_ALERT_URLS=${ALERT_URL}
HONEYPOT_RETENTION_DAYS=30
HONEYPOT_PAYLOAD_RETENTION_DAYS=7
HONEYPOT_COLLECTOR_ENABLED=1
PYTHONUNBUFFERED=1
ENVEOF

chown -R honeypot:honeypot /opt/honeypot-server /var/lib/honeypot-server
chown root:honeypot "$OLD_ENV"
chmod 0640 "$OLD_ENV"
touch /var/lib/honeypot-server/opencanary.log
chown honeypot:honeypot /var/lib/honeypot-server/opencanary.log
chmod 0640 /var/lib/honeypot-server/opencanary.log

cat > /root/honeypot-server-login.txt <<LOGINEOF
HoneyPotServer (HonigWacht) – Zugangsdaten
Web-UI:      http://<CT-IP>:${PORT}
UI-Passwort: ${UI_PASSWORD}
Hinweis:     UI nur aus LAN/VPN erreichbar machen; Port ${PORT} nicht ins Internet freigeben.
LOGINEOF
chmod 0600 /root/honeypot-server-login.txt

echo ">>> Template-sshd deaktivieren (Port 22 gehört Cowrie) ..."
systemctl disable --now ssh.socket ssh.service >/dev/null 2>&1 || true
systemctl mask ssh.socket ssh.service >/dev/null 2>&1 || true

echo ">>> Dienste aktivieren + starten ..."
systemctl daemon-reload
systemctl enable honeypot-opencanary honeypot-cowrie honeypot-server >/dev/null 2>&1 || true
systemctl restart honeypot-opencanary || true
systemctl restart honeypot-cowrie || true
systemctl restart honeypot-server || true

echo ">>> Healthcheck im Container (Port ${PORT}) ..."
PORT_OK=""
for _ in $(seq 1 30); do
  if curl -fsS -o /dev/null --max-time 2 "http://127.0.0.1:${PORT}/health"; then
    PORT_OK=1
    break
  fi
  sleep 1
done
if [[ -z "$PORT_OK" ]]; then
  echo "--- journalctl -u honeypot-server ---" >&2
  journalctl -u honeypot-server -n 40 --no-pager >&2 || true
  die "honeypot-server lauscht nach Start nicht auf Port ${PORT}."
fi
for svc in honeypot-opencanary honeypot-cowrie honeypot-server; do
  if ! systemctl is-active --quiet "$svc"; then
    echo "--- $svc Zustand ---" >&2
    systemctl status "$svc" --no-pager -l >&2 || true
    journalctl -u "$svc" -n 30 --no-pager >&2 || true
    die "Dienst $svc läuft nicht."
  fi
done

echo ">>> Prüfe Köder-Ports (21,22,23,80,443,1433,3306,3389,5900,6379,27017) ..."
PORTS_OK=""
for _ in $(seq 1 15); do
  MISSING_PORTS=""
  for port in 21 22 23 80 443 1433 3306 3389 5900 6379 27017; do
    if ! ss -tln 2>/dev/null | grep -qE "[:.]${port}[[:space:]]"; then
      MISSING_PORTS+=" ${port}"
    fi
  done
  if [[ -z "$MISSING_PORTS" ]]; then
    PORTS_OK=1
    break
  fi
  sleep 1
done
if [[ -z "$PORTS_OK" ]]; then
  echo "--- Aktuelle TCP-Listener ---" >&2
  ss -tlnp >&2 || true
  echo "--- honeypot-cowrie (letzte Zeilen) ---" >&2
  journalctl -u honeypot-cowrie -n 25 --no-pager >&2 || true
  echo "--- honeypot-opencanary (letzte Zeilen) ---" >&2
  journalctl -u honeypot-opencanary -n 25 --no-pager >&2 || true
  die "Köder-Ports lauschen nicht:${MISSING_PORTS}"
fi
echo "    Alle Köder-Ports lauschen."
echo ">>> Healthcheck OK (HTTP 200 auf /health, alle drei Dienste aktiv, alle Köder-Ports offen)."

rm -rf /tmp/honeypot-server-src /tmp/honeypot-server.tar.gz /tmp/nodesource-setup.sh
echo ">>> Setup abgeschlossen."
INNEREOF
}

run_inner_setup() {
  CURRENT_STAGE="App-Installation"
  local ct_id="$1" host_dns=""
  header "⚙️  Installiere HoneyPotServer im Container ${ct_id}"
  host_dns=$(grep -h '^nameserver' /etc/resolv.conf 2>/dev/null \
             | awk '{print $2}' | grep -v '^127\.' | head -n1 || true)
  if [[ -z "$host_dns" ]]; then host_dns="1.1.1.1"; fi
  write_inner_script
  pct push "$ct_id" "$TMP_DIR/setup-inner.sh" /root/setup-inner.sh
  pct exec "$ct_id" -- env PORT="$APP_PORT" HOST_DNS="$host_dns" \
      UI_PASSWORD="$UI_PASSWORD" ALERT_URL="$ALERT_URL" \
      UPSTREAM_TARBALL_URL="$UPSTREAM_TARBALL_URL" NODE_MIN_MAJOR="$NODE_MIN_MAJOR" \
      bash -c 'set -o pipefail; bash /root/setup-inner.sh 2>&1 | tee /var/log/honeypot-server-setup.log'
}

get_installed_versions() {
  pct exec "$1" -- sh -c 'cat /opt/honeypot-server/.versions 2>/dev/null' 2>/dev/null || true
}

# ── Verifikation ───────────────────────────────────────────────────────────
verify_installation() {
  CURRENT_STAGE="Verifikation"
  local ct_id="$1" tries=0 code="" ct_ip="" host_code="" diag="" missing=""

  header "✅ Verifikation"

  while true; do
    missing=""
    for svc in "$SERVICE_NAME" "$COWRIE_SERVICE" "$OPENCANARY_SERVICE"; do
      if ! pct exec "$ct_id" -- systemctl is-active --quiet "$svc" 2>/dev/null; then
        missing+=" ${svc}"
      fi
    done
    if [[ -z "$missing" ]]; then
      ok "Services laufen: ${SERVICE_NAME}, ${COWRIE_SERVICE}, ${OPENCANARY_SERVICE}"
      break
    fi
    tries=$((tries + 1))
    if (( tries >= 30 )); then
      diag=""
      for svc in $missing; do
        diag+=$(pct exec "$ct_id" -- sh -c "echo '--- ${svc} ---'; systemctl status ${svc} --no-pager -l 2>/dev/null | head -n 20; journalctl -u ${svc} -n 15 --no-pager 2>/dev/null" 2>/dev/null || true)
        diag+=$'\n'
      done
      die "Diese Services laufen nicht:${missing}
${diag}
  Debug: pct exec ${ct_id} -- journalctl -u ${SERVICE_NAME} -e"
    fi
    sleep 1
  done

  if pct exec "$ct_id" -- test -f /opt/honeypot-server/app/static/index.html 2>/dev/null; then
    ok "Frontend-Build vorhanden (/opt/honeypot-server/app/static/index.html)"
  else
    die "static/index.html fehlt im Container – Build fehlgeschlagen.
  Debug: pct exec ${ct_id} -- tail -n 50 /var/log/honeypot-server-setup.log"
  fi

  tries=0
  while true; do
    code=$(pct exec "$ct_id" -- curl -s -o /dev/null --max-time 3 -w '%{http_code}' \
           "http://127.0.0.1:${APP_PORT}${HEALTH_PATH}" 2>/dev/null || true)
    if [[ "$code" == "200" ]]; then
      ok "Web-UI/API antwortet im Container (HTTP 200 auf ${HEALTH_PATH})"
      break
    fi
    tries=$((tries + 1))
    if (( tries >= 30 )); then
      diag=$(pct exec "$ct_id" -- sh -c "
          echo '--- Listener auf Port ${APP_PORT} (ss -tlnp) ---'
          ss -tlnp 2>/dev/null | grep -E '[:.]${APP_PORT}' || echo '  (KEIN Listener auf Port ${APP_PORT})'
          echo '--- journalctl -u ${SERVICE_NAME} (letzte Zeilen) ---'
          journalctl -u ${SERVICE_NAME} --no-pager 2>/dev/null | tail -n 12 || true" 2>/dev/null || true)
      die "Web-UI/API antwortet nicht (letzter HTTP-Code: ${code:-unbekannt}) auf Port ${APP_PORT}.

${diag}
  Debug: pct exec ${ct_id} -- journalctl -u ${SERVICE_NAME} -e"
    fi
    sleep 1
  done

  ct_ip=$(get_ct_ip "$ct_id")
  if [[ -n "$ct_ip" ]]; then
    host_code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 \
                "http://${ct_ip}:${APP_PORT}${HEALTH_PATH}" || true)
    if [[ "$host_code" == "200" ]]; then
      ok "Vom Host erreichbar: http://${ct_ip}:${APP_PORT} (HTTP 200)"
    else
      warn "Im Container OK, aber vom Proxmox-Host nicht erreichbar (HTTP ${host_code:-000} über http://${ct_ip}:${APP_PORT})."
      info "Prüfe CT-Firewall/Bridge: pct config ${ct_id} | grep -E 'net0|firewall'"
    fi
  fi
}

# ── Zusammenfassung ────────────────────────────────────────────────────────
print_summary() {
  header "🍯 HoneyPotServer ist bereit!"
  local ct_ip="" storage_info="" versions="" cowrie_ver="unbekannt" oc_ver="unbekannt"
  local shown_pw="$UI_PASSWORD"
  ct_ip=$(get_ct_ip "$CT_ID")
  if [[ -z "$ct_ip" ]]; then ct_ip="<IP-ADRESSE>"; fi
  if [[ -z "$shown_pw" ]]; then shown_pw=$(get_ct_ui_password "$CT_ID" || true); fi
  if [[ -z "$shown_pw" ]]; then
    shown_pw=$(pct exec "$CT_ID" -- sed -n 's/^UI-Passwort: //p' /root/honeypot-server-login.txt 2>/dev/null | head -n1 || true)
  fi
  storage_info=$(pct config "$CT_ID" 2>/dev/null \
    | awk -F': ' '/^rootfs/ {split($2, a, ":"); print a[1]; exit}' || true)
  if [[ -z "$storage_info" ]]; then storage_info="$CT_STORAGE"; fi
  versions=$(get_installed_versions "$CT_ID" || true)
  cowrie_ver=$(printf '%s\n' "$versions" | sed -n 's/^COWRIE_VERSION=//p' | head -n1)
  oc_ver=$(printf '%s\n' "$versions" | sed -n 's/^OPENCANARY_VERSION=//p' | head -n1)

  echo ""
  echo -e "  ${GN}${BOLD}════════════════════════════════════════════════════════════${CL}"
  echo -e "  ${GN}  🌐 Web-UI:        http://${ct_ip}:${APP_PORT}${CL}"
  echo -e "  ${GN}  🔑 UI-Passwort:   ${shown_pw:-<siehe /root/honeypot-server-login.txt>}${CL}"
  echo -e "  ${GN}  📝 Login-Datei:   /root/honeypot-server-login.txt (im CT, chmod 600)${CL}"
  echo -e "  ${GN}  🔌 API-Health:    http://${ct_ip}:${APP_PORT}${HEALTH_PATH}${CL}"
  echo -e "  ${GN}  🐚 Terminal:      pct enter ${CT_ID}${CL}"
  if [[ -n "$CT_PASSWORD" ]]; then
    echo -e "  ${GN}  🔑 Root-PW (CT):  ${CT_PASSWORD}${CL}"
  fi
  echo -e "  ${GN}  🕸  Honeypots:     Cowrie ${cowrie_ver:-unbekannt} · OpenCanary ${oc_ver:-unbekannt}${CL}"
  echo -e "  ${GN}  📊 Ressourcen:    ${CT_CORES} vCPU, ${CT_MEMORY} MB RAM, ${CT_ROOTFS} GB Disk (${storage_info})${CL}"
  echo -e "  ${GN}  📁 App:           ${INSTALL_DIR}${CL}"
  echo -e "  ${GN}  💾 Daten:         ${DATA_DIR} (im CT, bleibt bei --update)${CL}"
  echo -e "  ${GN}  🔧 Installer:     v${INSTALLER_VERSION}${CL}"
  echo -e "  ${GN}${BOLD}════════════════════════════════════════════════════════════${CL}"
  echo ""
  echo -e "  ${CY}Nächste Schritte:${CL}"
  echo "  1. Web-UI öffnen: http://${ct_ip}:${APP_PORT} (UI-Passwort oben; nur LAN/VPN!)"
  echo "  2. Tab „Einstellungen“ → Alert-URL eintragen (z. B. ntfy://ntfy.sh/dein-thema) + Testalarm"
  echo "  3. Im Router NUR gewünschte Köder-Ports auf ${ct_ip} weiterleiten:"
  echo "     SSH 22 · Telnet 23 · FTP 21 · HTTP 80 · HTTPS 443 · MySQL 3306 · MSSQL 1433"
  echo "     Redis 6379 · VNC 5900 · RDP 3389 · MongoDB 27017"
  echo "     NICHT weiterleiten: UI ${APP_PORT} und kein Admin-SSH."
  echo "  4. Isolation prüfen: Egress ins LAN blockieren (Proxmox-Firewall, siehe README „Sicherheit“)."
  echo ""
  echo -e "  ${CY}Nützliche Befehle (exakt kopierbar):${CL}"
  echo "  Status:    ${ONE_LINER} --status"
  echo "  Update:    ${ONE_LINER} --update"
  echo "  Deinstall: ${ONE_LINER} --uninstall"
  echo "  Logs:      pct exec ${CT_ID} -- journalctl -u ${SERVICE_NAME} -f"
  echo "  Honeypots: pct exec ${CT_ID} -- journalctl -u ${COWRIE_SERVICE} -f"
  echo "             pct exec ${CT_ID} -- journalctl -u ${OPENCANARY_SERVICE} -f"
}

# ── Install ────────────────────────────────────────────────────────────────
do_install() {
  header "🍯 Installiere HoneyPotServer (LXC)"
  info "Installer-Version: v${INSTALLER_VERSION}"
  require_root
  require_pct
  validate_args

  local existing=""
  existing=$(find_ct_id_by_hostname || true)
  if [[ -n "$existing" ]]; then
    if [[ "$FORCE_RECREATE" == "true" ]]; then
      warn "Container ${existing} (${CT_HOSTNAME}) existiert – --force: wird vor der Neuinstallation gelöscht."
      EXISTING_CT_ID="$existing"
      if [[ -z "$CT_ID" ]]; then CT_ID="$existing"; fi
    else
      die "Container ${existing} mit Hostname '${CT_HOSTNAME}' existiert bereits.
  Update:         ${ONE_LINER} --update
  Neu aufsetzen:  ${ONE_LINER} --force"
    fi
  fi

  if [[ -z "$CT_ID" ]]; then
    CT_ID=$(find_free_id)
    info "Nächste freie CT-ID: ${CT_ID}"
  fi

  prompt_install_options
  validate_ctid_for_install "$CT_ID"

  if [[ -z "$CT_PASSWORD" ]]; then
    CT_PASSWORD=$(openssl rand -base64 12 2>/dev/null | tr -d '/+=' | cut -c1-16 || true)
    if [[ -z "$CT_PASSWORD" ]]; then CT_PASSWORD="honeypot-$(date +%s)"; fi
  fi
  if [[ -z "$UI_PASSWORD" ]]; then
    UI_PASSWORD=$(openssl rand -base64 18 2>/dev/null | tr -d '/+=' | cut -c1-16 || true)
    if [[ -z "$UI_PASSWORD" ]]; then UI_PASSWORD="honig-$(date +%s)"; fi
  fi

  if [[ -n "$EXISTING_CT_ID" && "$FORCE_RECREATE" == "true" ]]; then
    if id_in_use "$EXISTING_CT_ID"; then
      warn "Lösche vorhandenen Container ${EXISTING_CT_ID} (--force) ..."
      pct stop "$EXISTING_CT_ID" >/dev/null 2>&1 || true
      pct destroy "$EXISTING_CT_ID" --purge || die "Vorhandener Container ${EXISTING_CT_ID} konnte nicht gelöscht werden."
    fi
    if [[ "$CT_ID" != "$EXISTING_CT_ID" ]]; then
      validate_ctid_for_install "$CT_ID"
    fi
  fi

  select_storage
  select_template
  create_container
  wait_for_ct_ip "$CT_ID"
  verify_ct_dns "$CT_ID"
  run_inner_setup "$CT_ID"
  verify_installation "$CT_ID"
  print_summary
}

# ── Update ─────────────────────────────────────────────────────────────────
do_update() {
  CURRENT_STAGE="Update"
  header "🔄 Update HoneyPotServer"
  require_root
  require_pct
  validate_args
  resolve_ct_id_or_die
  ensure_ct_running "$CT_ID"

  if [[ "$PORT_SET" != "true" ]]; then
    local detected=""
    detected=$(get_ct_port "$CT_ID")
    if [[ -n "$detected" ]]; then APP_PORT="$detected"; fi
  fi
  if ! [[ "$APP_PORT" =~ ^[0-9]+$ ]] || (( APP_PORT < 1024 || APP_PORT > 65535 )); then
    APP_PORT="8785"
  fi
  if [[ -z "$UI_PASSWORD" ]]; then
    UI_PASSWORD=$(get_ct_ui_password "$CT_ID" || true)
  fi

  verify_ct_dns "$CT_ID"
  run_inner_setup "$CT_ID"
  verify_installation "$CT_ID"
  ok "Update abgeschlossen – Ereignisse, Einstellungen, Downloads unter ${DATA_DIR} blieben erhalten."
  print_summary
}

# ── Uninstall ──────────────────────────────────────────────────────────────
do_uninstall() {
  CURRENT_STAGE="Deinstallation"
  header "🗑️  Deinstalliere HoneyPotServer"
  require_root
  require_pct

  if [[ -n "$CT_ID" ]]; then
    if ! [[ "$CT_ID" =~ ^[0-9]+$ ]]; then
      die "CT-ID '${CT_ID}' ist nicht numerisch."
    fi
    if ! id_in_use "$CT_ID"; then
      warn "Container ${CT_ID} existiert nicht – nichts zu tun."
      return 0
    fi
  else
    CT_ID=$(find_ct_id_by_hostname || true)
    if [[ -z "$CT_ID" ]]; then
      warn "Kein Container mit Hostname '${CT_HOSTNAME}' gefunden – nichts zu tun."
      return 0
    fi
  fi

  warn "Container ${CT_ID} (${CT_HOSTNAME}) wird GESTOPPT und GELÖSCHT."
  warn "Ereignisse, Einstellungen, Payloads und Konfiguration liegen im Container – sie gehen dabei verloren."
  if [[ "$ASSUME_YES" != "true" ]]; then
    local answer=""
    if ! read -r -t 60 -p "Wirklich löschen? (ja/NEIN): " answer; then
      die "Keine Bestätigung erhalten (nicht-interaktiv?) – nichts gelöscht.
  Erzwingen: ${ONE_LINER} --uninstall --yes"
    fi
    if [[ "${answer,,}" != "ja" && "${answer,,}" != "j" ]]; then
      info "Abgebrochen – nichts gelöscht."
      return 0
    fi
  fi

  pct stop "$CT_ID" >/dev/null 2>&1 || true
  if ! pct destroy "$CT_ID" --purge; then
    die "Container ${CT_ID} konnte nicht gelöscht werden."
  fi
  ok "Container ${CT_ID} gelöscht."
}

# ── Status ─────────────────────────────────────────────────────────────────
do_status() {
  CURRENT_STAGE="Status"
  header "📊 Status HoneyPotServer"
  info "Installer-Version: v${INSTALLER_VERSION}"
  require_root
  require_pct

  local ct_id=""
  if [[ -n "$CT_ID" ]]; then
    if ! [[ "$CT_ID" =~ ^[0-9]+$ ]]; then
      die "CT-ID '${CT_ID}' ist nicht numerisch."
    fi
    if ! id_in_use "$CT_ID"; then
      warn "Container ${CT_ID} existiert nicht."
      return 0
    fi
    ct_id="$CT_ID"
  else
    ct_id=$(find_ct_id_by_hostname || true)
    if [[ -z "$ct_id" ]]; then
      warn "Kein Container mit Hostname '$CT_HOSTNAME' gefunden."
      info "Installieren: ${ONE_LINER}"
      return 0
    fi
  fi
  CT_ID="$ct_id"

  local state=""
  state=$(pct status "$ct_id" 2>/dev/null | awk '{print $2}' || true)
  pct list 2>/dev/null | awk -v id="$ct_id" -v st="$state" -v hn="$CT_HOSTNAME" \
    '$1==id {print "Container:  " $1 " (" hn ") – " st}' || true

  if [[ "$state" != "running" ]]; then
    warn "Container ${ct_id} ist nicht gestartet (${state:-unbekannt}) – Service/Version/Web-UI ohne Start nicht prüfbar."
    info "Starten:    pct start ${ct_id}"
    return 0
  fi

  local port=""
  port=$(get_ct_port "$ct_id")
  if [[ -z "$port" ]]; then port="$APP_PORT"; fi

  local svc
  for svc in "$SERVICE_NAME" "$COWRIE_SERVICE" "$OPENCANARY_SERVICE"; do
    if pct exec "$ct_id" -- systemctl is-active --quiet "$svc" 2>/dev/null; then
      ok "Service:    ${svc} läuft"
    else
      err "Service:    ${svc} läuft NICHT"
      info "Logs:       pct exec ${ct_id} -- journalctl -u ${svc} -e"
    fi
  done

  local versions="" cowrie_ver="" oc_ver=""
  versions=$(get_installed_versions "$ct_id" || true)
  cowrie_ver=$(printf '%s\n' "$versions" | sed -n 's/^COWRIE_VERSION=//p' | head -n1)
  oc_ver=$(printf '%s\n' "$versions" | sed -n 's/^OPENCANARY_VERSION=//p' | head -n1)
  if [[ -n "$cowrie_ver" || -n "$oc_ver" ]]; then
    info "Version:    Cowrie ${cowrie_ver:-?} · OpenCanary ${oc_ver:-?}"
  else
    warn "Version:    nicht ermittelbar (App installiert?)"
  fi

  local ip="" code=""
  ip=$(get_ct_ip "$ct_id")
  if [[ -n "$ip" ]]; then
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://${ip}:${port}${HEALTH_PATH}" || true)
    if [[ "$code" == "200" ]]; then
      ok "Web-UI:     http://${ip}:${port}  (HTTP 200)"
    else
      warn "Web-UI:     HTTP-Code ${code:-unbekannt} von http://${ip}:${port}"
    fi
    info "Passwort:   im Container: pct exec ${ct_id} -- cat /root/honeypot-server-login.txt"
  else
    warn "Container hat keine IP (läuft er?)."
  fi
}

# ── Main ───────────────────────────────────────────────────────────────────
parse_args "$@"
TMP_DIR=$(mktemp -d)

if [[ "$UNINSTALL" == "true" ]]; then
  do_uninstall
elif [[ "$UPDATE" == "true" ]]; then
  do_update
elif [[ "$STATUS_CHECK" == "true" ]]; then
  do_status
else
  do_install
fi
