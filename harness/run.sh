#!/usr/bin/env bash
# =============================================================================
#  🧪 HoneyPotServer – Mock-Harness
#  Testet install/honeypot.sh End-to-End gegen eine gemockte Proxmox-Umgebung:
#   - `unshare -rm` mappt den Harness-User auf root (EUID-Prüfung des Scripts)
#   - pct/qm/pveam/pvesm/pvesh/curl/sleep als Mocks (Fakebin), echte Binaries
#     per Symlink
#   - Getestet: --help, Argument-Validierung, Install (Happy Path, Storage-
#     Wahl Thin vor dir, Template-Auswahl/download, In-Container-Setup-Aufruf,
#     Frontend-/Health-Verifikation, Summary), Idempotenz, --force, --update
#     (inkl. Port-/Passwort-Erhalt), --status, --uninstall, DNS-Fallback,
#     Fehlerkette, explizite Optionen (IP/Gateway/Port/Alert-URL/UI-Passwort).
#  Usage: bash harness/run.sh [-v]   (Exit 0 = alle Cases grün)
# =============================================================================
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
INSTALLER="$REPO_ROOT/install/honeypot.sh"
[[ -f "$INSTALLER" ]] || { echo "✘ Installer fehlt: $INSTALLER"; exit 1; }

WORK_DIR="$(mktemp -d /tmp/honeypot-harness.XXXXXX)"
KEEP="${HARNESS_KEEP:-0}"
cleanup() {
  if [[ "$KEEP" == "1" ]]; then echo "(Behalten: $WORK_DIR)"; else rm -rf "$WORK_DIR"; fi
}
trap cleanup EXIT

STATE="$WORK_DIR/state"
HOSTBIN="$WORK_DIR/bin-host"
mkdir -p "$STATE" "$HOSTBIN"
export MOCK_STATE_DIR="$STATE"
export REPO_ROOT

PASS=0; FAIL=0; CUR=""; OUT=""; RC=0; CASE_DIR=""

pass() { PASS=$((PASS+1)); echo "  ✔ $CUR – $1"; }
fail() { FAIL=$((FAIL+1)); echo "  ✘ $CUR – $1"; if [[ -n "${2:-}" ]]; then echo "      ↳ $2"; fi; }
t() { CUR="$1"; CASE_DIR=$(mktemp -d "$WORK_DIR/case.XXXXXX"); echo "→ $CUR"; }

# ── Echte Binaries in die Fakebin verlinken ─────────────────────────────────
realbin() { env -i /bin/sh -c "command -v $1" || { echo "✘ real binary fehlt: $1" >&2; exit 1; }; }
link_real() {
  local dest="$1"; shift
  local b
  for b in "$@"; do ln -sf "$(realbin "$b")" "$dest/$b"; done
}
link_real "$HOSTBIN" bash sh env awk sed grep cut head tail tr od mktemp tee openssl \
  seq cat mv cp rm mkdir chmod dirname basename sort uniq readlink date printf ls touch stat wc install

# ── Mock-Binaries ───────────────────────────────────────────────────────────
cat > "$WORK_DIR/mock-sleep" <<'MOCK'
#!/usr/bin/env bash
exit 0
MOCK
chmod +x "$WORK_DIR/mock-sleep"
ln -sf "$WORK_DIR/mock-sleep" "$HOSTBIN/sleep"

cat > "$WORK_DIR/mock-pct" <<'MOCK'
#!/usr/bin/env bash
set -u
STATE="${MOCK_STATE_DIR:?}"
mkdir -p "$STATE"
cmd="${1:-}"; shift || true
printf 'pct %s %s\n' "$cmd" "$*" >> "$STATE/calls.log"

is_active_file() {
  local id="$1" svc="$2" f=""
  case "$svc" in
    honeypot-server)     f="$STATE/$id.service-active" ;;
    honeypot-cowrie)     f="$STATE/$id.cowrie-active" ;;
    honeypot-opencanary) f="$STATE/$id.opencanary-active" ;;
    *) return 1 ;;
  esac
  [[ -f "$f" ]]
}

case "$cmd" in
  list)
    echo "VMID       Status     Lock Name"
    echo "--------------------------------------"
    cat "$STATE/list.txt" 2>/dev/null || true
    ;;
  status)
    id="${1:-}"
    if [[ -f "$STATE/$id.status" ]]; then
      printf 'status: %s\n' "$(cat "$STATE/$id.status")"
      exit 0
    fi
    exit 255
    ;;
  create)
    id="${1:-}"; shift || true
    hostname="honeypot"; rootfs=""
    args=("$@")
    for ((i = 0; i < ${#args[@]}; i++)); do
      case "${args[$i]}" in
        --hostname) hostname="${args[$((i + 1))]:-}" ;;
        --rootfs)   rootfs="${args[$((i + 1))]:-}" ;;
      esac
    done
    if [[ -f "$STATE/create_fail" ]]; then echo "mock: pct create absichtlich fehlgeschlagen" >&2; exit 1; fi
    tmpl="${1:-}"
    base="${tmpl##*/}"
    if [[ -n "$tmpl" && ! -f "$STATE/templates/$base" ]]; then
      echo "mock: Template $tmpl fehlt" >&2
      exit 2
    fi
    echo "running" > "$STATE/$id.status"
    echo "10.120.5.$((id % 250 + 1))" > "$STATE/$id.ip"
    echo "$id running - $hostname" >> "$STATE/list.txt"
    printf '%s\n' "$rootfs" > "$STATE/$id.rootfs"
    { echo "TEMPLATE=$tmpl"; echo "HOSTNAME=$hostname"; echo "ARGS=$*"; } > "$STATE/$id.create"
    ;;
  start)
    id="${1:-}"
    [[ -f "$STATE/$id.status" ]] || exit 2
    echo "running" > "$STATE/$id.status"
    sed -i "s/^\($id\) stopped /\1 running /" "$STATE/list.txt" 2>/dev/null || true
    ;;
  stop)
    id="${1:-}"
    [[ -f "$STATE/$id.status" ]] || exit 2
    echo "stopped" > "$STATE/$id.status"
    sed -i "s/^\($id\) running /\1 stopped /" "$STATE/list.txt" 2>/dev/null || true
    ;;
  destroy)
    id="${1:-}"
    if [[ -f "$STATE/destroy_fail" ]]; then exit 1; fi
    sed -i "/^$id /d" "$STATE/list.txt" 2>/dev/null || true
    rm -f "$STATE/$id.status" "$STATE/$id.ip" "$STATE/$id.env" "$STATE/$id.versions" \
          "$STATE/$id.setup-env" "$STATE/$id.service-active" "$STATE/$id.cowrie-active" \
          "$STATE/$id.opencanary-active" "$STATE/$id.create" "$STATE/$id.rootfs"
    ;;
  push)
    src="${2:-}"; dst="${3:-}"
    mkdir -p "$STATE/pushed"
    cp "$src" "$STATE/pushed/$(basename "$dst")"
    ;;
  config)
    echo "rootfs: local-lvm:8"
    ;;
  exec)
    id="${1:-}"; shift || true
    if [[ "${1:-}" == "--" ]]; then shift; fi
    if [[ "${1:-}" == "env" ]]; then
      shift
      while [[ $# -gt 0 && "$1" == *=* ]]; do export "$1"; shift; done
    fi
    cmd2="${1:-}"; shift || true
    case "$cmd2" in
      hostname)
        cat "$STATE/$id.ip" 2>/dev/null || echo "10.120.5.$((id % 250 + 1))"
        ;;
      getent)
        if [[ -f "$STATE/dns-broken" && ! -f "$STATE/dns-fixed" ]]; then exit 2; fi
        exit 0
        ;;
      ip)
        cat "$STATE/$id.ip" 2>/dev/null || true
        ;;
      sh)
        script="${2:-}"
        if [[ "$script" == *".env.runtime"* ]]; then
          if [[ -f "$STATE/$id.env" ]]; then
            case "$script" in
              *HONEYPOT_PORT*) grep '^HONEYPOT_PORT=' "$STATE/$id.env" | cut -d= -f2- ;;
              *HONEYPOT_UI_PASSWORD*) grep '^HONEYPOT_UI_PASSWORD=' "$STATE/$id.env" | cut -d= -f2- ;;
              *) cat "$STATE/$id.env" ;;
            esac
          fi
          exit 0
        fi
        if [[ "$script" == *".versions"* ]]; then
          cat "$STATE/$id.versions" 2>/dev/null || true
          exit 0
        fi
        if [[ "$script" == *"nameserver"* && "$script" == *"resolv.conf"* ]]; then
          touch "$STATE/dns-fixed"
          exit 0
        fi
        if [[ "$script" == *"journalctl"* || "$script" == *"ss -tlnp"* ]]; then
          echo "mock: keine Listener/Logs"
          exit 0
        fi
        echo "mock sh"
        ;;
      bash)
        script="${2:-}"
        if [[ "$script" == *"setup-inner.sh"* ]]; then
          if [[ -f "$STATE/setup_fail" ]]; then echo "mock: setup-inner.sh fehlgeschlagen" >&2; exit 1; fi
          mkdir -p "$STATE/$id.opt"
          echo "<html>mock</html>" > "$STATE/$id.opt/index.html"
          printf 'COWRIE_VERSION=3.1.12\nOPENCANARY_VERSION=0.9.10\n' > "$STATE/$id.versions"
          cat > "$STATE/$id.env" <<ENV
HONEYPOT_PORT=${PORT:-8785}
HONEYPOT_UI_PASSWORD=${UI_PASSWORD:-}
HONEYPOT_ALERT_URLS=${ALERT_URL:-}
HONEYPOT_COLLECTOR_ENABLED=1
ENV
          {
            echo "PORT=${PORT:-}"
            echo "UI_PASSWORD=${UI_PASSWORD:-}"
            echo "ALERT_URL=${ALERT_URL:-}"
            echo "UPSTREAM_TARBALL_URL=${UPSTREAM_TARBALL_URL:-}"
          } > "$STATE/$id.setup-env"
          touch "$STATE/$id.service-active" "$STATE/$id.cowrie-active" "$STATE/$id.opencanary-active"
          if [[ -f "$STATE/service_inactive" ]]; then rm -f "$STATE/$id.cowrie-active"; fi
          echo "mock: setup-inner.sh ausgeführt (Port ${PORT:-?})"
          exit 0
        fi
        if [[ "$script" == *"dhclient-enter-hooks"* ]]; then exit 0; fi
        exit 0
        ;;
      systemctl)
        sub="${1:-}"; shift || true
        quiet=0; svc=""
        for a in "$@"; do
          if [[ "$a" == "--quiet" ]]; then quiet=1
          elif [[ "$a" == -* ]]; then :
          else svc="$a"; fi
        done
        if [[ "$sub" == "is-active" ]]; then
          if is_active_file "$id" "$svc"; then
            [[ "$quiet" == "0" ]] && echo "active"
            exit 0
          fi
          [[ "$quiet" == "0" ]] && echo "inactive"
          exit 3
        fi
        if [[ "$sub" == "status" ]]; then
          echo "mock systemctl status $svc"
          exit 0
        fi
        echo "mock systemctl $*"
        ;;
      test)
        if [[ "$*" == *"static/index.html"* || "$*" == *"opt/honeypot-server"* ]]; then
          if [[ -f "$STATE/no_static" ]]; then exit 1; fi
          exit 0
        fi
        exit 0
        ;;
      curl)
        if [[ "$*" == *"%{http_code}"* ]]; then
          if [[ -f "$STATE/health_fail" ]]; then echo "000"; else echo "200"; fi
          exit 0
        fi
        exit 0
        ;;
      journalctl)
        echo "mock journalctl: keine Einträge"
        ;;
      *)
        echo "mock pct exec($id): $cmd2 $*"
        ;;
    esac
    ;;
  *)
    echo "mock pct: $cmd $*"
    ;;
esac
exit 0
MOCK
chmod +x "$WORK_DIR/mock-pct"
ln -sf "$WORK_DIR/mock-pct" "$HOSTBIN/pct"

cat > "$WORK_DIR/mock-qm" <<'MOCK'
#!/usr/bin/env bash
set -u
STATE="${MOCK_STATE_DIR:?}"
cmd="${1:-}"; shift || true
printf 'qm %s %s\n' "$cmd" "$*" >> "$STATE/calls.log"
case "$cmd" in
  status)
    id="${1:-}"
    if grep -q "^$id " "$STATE/qm-list.txt" 2>/dev/null; then echo "status: stopped"; exit 0; fi
    exit 255
    ;;
  list)
    echo "      VMID NAME                 STATUS     MEM(MB)    BOOTDISK(GB) PID"
    cat "$STATE/qm-list.txt" 2>/dev/null || true
    ;;
esac
exit 0
MOCK
chmod +x "$WORK_DIR/mock-qm"
ln -sf "$WORK_DIR/mock-qm" "$HOSTBIN/qm"

cat > "$WORK_DIR/mock-pveam" <<'MOCK'
#!/usr/bin/env bash
set -u
STATE="${MOCK_STATE_DIR:?}"
printf 'pveam %s\n' "$*" >> "$STATE/calls.log"
case "${1:-}" in
  list)
    cat "$STATE/templates.list" 2>/dev/null || true
    ;;
  available)
    if [[ -f "$STATE/templates.avail" ]]; then
      while IFS= read -r tpl; do
        [[ -n "$tpl" ]] && printf 'system  %s\n' "$tpl"
      done < "$STATE/templates.avail"
    fi
    ;;
  update)
    exit 0
    ;;
  download)
    tpl="${3:-}"
    if [[ -n "$tpl" ]]; then
      echo "local:vztmpl/$tpl" >> "$STATE/templates.list"
      mkdir -p "$STATE/templates"
      touch "$STATE/templates/$tpl"
    fi
    ;;
esac
exit 0
MOCK
chmod +x "$WORK_DIR/mock-pveam"
ln -sf "$WORK_DIR/mock-pveam" "$HOSTBIN/pveam"

cat > "$WORK_DIR/mock-pvesm" <<'MOCK'
#!/usr/bin/env bash
set -u
STATE="${MOCK_STATE_DIR:?}"
printf 'pvesm %s\n' "$*" >> "$STATE/calls.log"
if [[ "${1:-}" == "status" ]]; then
  echo "Name             Type     Status           Total            Used       Available        %"
  if [[ -f "$STATE/storage.txt" ]]; then
    while read -r n t avail _rest; do
      [[ -n "$n" ]] || continue
      avail="${avail:-50000000}"
      total=$((avail + 10000000))
      used=10000000
      echo "$n $t active $total $used $avail 25%"
    done < "$STATE/storage.txt"
  fi
fi
exit 0
MOCK
chmod +x "$WORK_DIR/mock-pvesm"
ln -sf "$WORK_DIR/mock-pvesm" "$HOSTBIN/pvesm"

cat > "$WORK_DIR/mock-pvesh" <<'MOCK'
#!/usr/bin/env bash
set -u
STATE="${MOCK_STATE_DIR:?}"
printf 'pvesh %s\n' "$*" >> "$STATE/calls.log"
if [[ "$*" == *"nextid"* ]]; then printf '"200"\n'; fi
exit 0
MOCK
chmod +x "$WORK_DIR/mock-pvesh"
ln -sf "$WORK_DIR/mock-pvesh" "$HOSTBIN/pvesh"

cat > "$WORK_DIR/mock-curl" <<'MOCK'
#!/usr/bin/env bash
set -u
STATE="${MOCK_STATE_DIR:?}"
printf 'curl %s\n' "$*" >> "$STATE/calls.log"
if [[ "$*" == *"%{http_code}"* ]]; then
  if [[ -f "$STATE/host_curl_fail" || -f "$STATE/health_fail" ]]; then echo "000"; else echo "200"; fi
  exit 0
fi
out=""; prev=""
for a in "$@"; do
  if [[ "$prev" == "-o" ]]; then out="$a"; fi
  prev="$a"
done
if [[ -n "$out" && "$out" != "/dev/null" ]]; then
  echo "dummy" > "$out"
fi
exit 0
MOCK
chmod +x "$WORK_DIR/mock-curl"
ln -sf "$WORK_DIR/mock-curl" "$HOSTBIN/curl"

export PATH="$HOSTBIN:$PATH"
if [[ "$(id -u)" -ne 0 ]] && command -v unshare >/dev/null 2>&1 && unshare -rm true 2>/dev/null; then
  RUN_PREFIX=(unshare -rm bash "$INSTALLER")
else
  RUN_PREFIX=(bash "$INSTALLER")
fi
# Saubere Umgebung: Installer-Env (PORT, STORAGE, UI_PASSWORD, …) aus der
# Aufrufer-Umgebung darf die Testfälle nicht beeinflussen.
CLEAN_ENV=(env -i "PATH=$PATH" "HOME=${HOME:-/root}" "TMPDIR=${TMPDIR:-/tmp}" "LANG=C" "LC_ALL=C" \
  "MOCK_STATE_DIR=$STATE" "REPO_ROOT=$REPO_ROOT")

# ── Zustand & Assertions ────────────────────────────────────────────────────
reset_state() {
  rm -rf "$STATE"
  mkdir -p "$STATE/templates"
  : > "$STATE/list.txt"
  : > "$STATE/qm-list.txt"
  : > "$STATE/calls.log"
  : > "$STATE/templates.list"
  printf 'debian-12-standard_12.12-1_amd64.tar.zst\ndebian-13-standard_13.2-1_amd64.tar.zst\n' > "$STATE/templates.avail"
  printf 'local dir\nlocal-lvm lvmthin\n' > "$STATE/storage.txt"
}

seed_templates() {
  local tpl
  while IFS= read -r tpl; do
    [[ -n "$tpl" ]] || continue
    echo "local:vztmpl/$tpl" >> "$STATE/templates.list"
    touch "$STATE/templates/$tpl"
  done <<'TPL'
debian-12-standard_12.12-1_amd64.tar.zst
debian-13-standard_13.2-1_amd64.tar.zst
TPL
}

seed_ct() { # <id> <hostname> [state]
  local id="$1" hn="$2" st="${3:-running}"
  echo "$st" > "$STATE/$id.status"
  echo "10.120.5.$((id % 250 + 1))" > "$STATE/$id.ip"
  echo "$id $st - $hn" >> "$STATE/list.txt"
}

seed_installed() { # <id> [port] [password]
  local id="$1" port="${2:-8785}" pw="${3:-BestPw12345}"
  seed_ct "$id" honeypot
  printf 'HONEYPOT_PORT=%s\nHONEYPOT_UI_PASSWORD=%s\nHONEYPOT_ALERT_URLS=\n' "$port" "$pw" > "$STATE/$id.env"
  printf 'COWRIE_VERSION=3.1.12\nOPENCANARY_VERSION=0.9.10\n' > "$STATE/$id.versions"
  touch "$STATE/$id.service-active" "$STATE/$id.cowrie-active" "$STATE/$id.opencanary-active"
}

run() {
  OUT="$CASE_DIR/out-$RANDOM.log"
  set +e
  "${CLEAN_ENV[@]}" "${RUN_PREFIX[@]}" "$@" >"$OUT" 2>&1 </dev/null
  RC=$?
  set -e
}

assert_exit() {
  if [[ "$RC" == "$1" ]]; then pass "exit=$RC"; else fail "exit=$RC (erwartet $1)"; fi
}
assert_nonzero() {
  if [[ "$RC" != "0" ]]; then pass "exit=$RC (≠0)"; else fail "exit=0 (Fehler erwartet)"; fi
}
assert_out() {
  if grep -qF -- "$1" "$OUT" 2>/dev/null; then pass "Ausgabe enthält: $1"; else fail "Ausgabe enthält NICHT: $1"; fi
}
assert_no_out() {
  if grep -qF -- "$1" "$OUT" 2>/dev/null; then fail "Ausgabe enthält (sollte nicht): $1"; else pass "Ausgabe enthält nicht: $1"; fi
}
assert_calls() {
  local want="$1" needle="$2" got
  got=$(grep -cF -- "$needle" "$STATE/calls.log" 2>/dev/null || true)
  if [[ "$got" -ge "$want" ]]; then pass "Calls ≥$want: $needle (ist $got)"; else fail "Calls <$want: $needle (ist $got)"; fi
}
assert_no_calls() {
  local needle="$1" got
  got=$(grep -cF -- "$needle" "$STATE/calls.log" 2>/dev/null || true)
  if [[ "$got" -eq 0 ]]; then pass "Keine Calls: $needle"; else fail "Calls vorhanden (sollte 0): $needle (ist $got)"; fi
}
assert_file() {
  if [[ -f "$1" ]]; then pass "Datei: ${1#"$STATE"/}"; else fail "Datei fehlt: ${1#"$STATE"/}"; fi
}
assert_fcontains() {
  if [[ -f "$1" ]] && grep -qF -- "$2" "$1"; then pass "$(basename "$1") enthält: $2"; else fail "$(basename "$1") enthält NICHT: $2"; fi
}
assert_fnotcontains() {
  if [[ -f "$1" ]] && grep -qF -- "$2" "$1"; then fail "$(basename "$1") enthält (sollte nicht): $2"; else pass "$(basename "$1") enthält nicht: $2"; fi
}

# ── Cases ───────────────────────────────────────────────────────────────────
reset_state
t "help"
run --help
assert_exit 0
assert_out "HoneyPotServer – Proxmox-VE-Installer"
assert_out "--update"
assert_out "--alert-url"
assert_out "--ui-password"
assert_out "--non-interactive"

t "invalid port"
run --non-interactive --port 80
assert_nonzero
assert_out "Ungültiger Port"

t "invalid ctid"
run --non-interactive --id abc
assert_nonzero
assert_out "muss numerisch"

t "invalid static ip"
run --non-interactive --ip 10.0.0.50
assert_nonzero
assert_out "Ungültige statische IP"

t "invalid static ip octets/cidr"
run --non-interactive --ip 999.999.999.999/99
assert_nonzero
assert_out "Ungültige statische IP"
run --non-interactive --ip 10.0.0.50/33
assert_nonzero
assert_out "Ungültige statische IP"
run --non-interactive --ip 10.0.0.256/24
assert_nonzero
assert_out "Ungültige statische IP"

t "invalid gateway octets"
run --non-interactive --ip 10.0.0.50/24 --gateway 999.999.999.999
assert_nonzero
assert_out "Ungültiges Gateway"

t "gateway without ip"
run --non-interactive --gateway 10.0.0.1
assert_nonzero
assert_out "erfordert eine statische IP"

t "invalid alert url"
run --non-interactive --alert-url "kein url"
assert_nonzero
assert_out "Ungültige Alert-URL"

t "invalid ui password"
run --non-interactive --ui-password "kurz"
assert_nonzero
assert_out "Ungültiges UI-Passwort"

t "invalid hostname"
run --non-interactive --hostname "Bad Name"
assert_nonzero
assert_out "Ungültiger Hostname"
run --non-interactive --hostname "$(printf 'a%.0s' {1..64})"
assert_nonzero
assert_out "Ungültiger Hostname"

t "unknown option"
run --nope
assert_nonzero
assert_out "Unbekannte Option"

t "status without container"
reset_state
run --status
assert_exit 0
assert_out "Kein Container mit Hostname"
assert_out "Installieren:"

t "uninstall without container"
run --uninstall
assert_exit 0
assert_out "nichts zu tun"

t "install happy path"
reset_state
run --non-interactive
assert_exit 0
assert_out "Container 200 erstellt"
assert_out "HoneyPotServer ist bereit!"
assert_out "Web-UI:        http://10.120.5.201:8785"
assert_out "Cowrie 3.1.12"
assert_out "OpenCanary 0.9.10"
assert_out "UI-Passwort:"
assert_out "Login-Datei:   /root/honeypot-server-login.txt"
assert_calls 1 "pct create 200 local:vztmpl/debian-12-standard_12.12-1_amd64.tar.zst"
assert_calls 1 "--hostname honeypot"
assert_calls 1 "--cores 2"
assert_calls 1 "--memory 2048"
assert_calls 1 "--swap 512"
assert_calls 1 "--rootfs local-lvm:8"
assert_calls 1 "--unprivileged 1"
assert_calls 1 "--features nesting=1,keyctl=1"
assert_calls 1 "--onboot 1"
assert_calls 1 "--net0 name=eth0,bridge=vmbr0,ip=dhcp"
assert_calls 1 "pveam download local debian-12-standard_12.12-1_amd64.tar.zst"
assert_file "$STATE/pushed/setup-inner.sh"
assert_fcontains "$STATE/pushed/setup-inner.sh" "python3 -m venv /opt/honeypot-server/.venv"
assert_fcontains "$STATE/pushed/setup-inner.sh" "--no-install-recommends"
assert_fcontains "$STATE/pushed/setup-inner.sh" "deb.nodesource.com/setup_22.x"
assert_fcontains "$STATE/pushed/setup-inner.sh" "pip install --quiet cowrie"
assert_fcontains "$STATE/pushed/setup-inner.sh" "pip install --quiet opencanary"
assert_fcontains "$STATE/pushed/setup-inner.sh" "npm ci --no-audit --no-fund"
assert_fcontains "$STATE/pushed/setup-inner.sh" "npm run build"
assert_fcontains "$STATE/pushed/setup-inner.sh" "cowrie init"
assert_fcontains "$STATE/pushed/setup-inner.sh" "opencanary.conf"
assert_fcontains "$STATE/pushed/setup-inner.sh" "cowrie.cfg"
assert_fcontains "$STATE/pushed/setup-inner.sh" "openssl req -x509 -newkey rsa:2048"
assert_fcontains "$STATE/pushed/setup-inner.sh" "systemctl enable honeypot-opencanary honeypot-cowrie honeypot-server"
assert_fcontains "$STATE/pushed/setup-inner.sh" "HONEYPOT_UI_PASSWORD"
assert_fcontains "$STATE/pushed/setup-inner.sh" "HONEYPOT_ALERT_URLS"
assert_fcontains "$STATE/pushed/setup-inner.sh" "HONEYPOT_HTTP_DECOY_PORTS=80,443"
assert_fcontains "$STATE/pushed/setup-inner.sh" "HONEYPOT_HTTP_DECOY_LOG="
assert_fcontains "$STATE/pushed/setup-inner.sh" "/root/honeypot-server-login.txt"
assert_fcontains "$STATE/pushed/setup-inner.sh" "useradd --system"
assert_fcontains "$STATE/pushed/setup-inner.sh" "UPSTREAM_TARBALL_URL"
assert_fcontains "$STATE/pushed/setup-inner.sh" "ssh.socket ssh.service"
assert_fcontains "$STATE/pushed/setup-inner.sh" "Köder-Ports lauschen nicht"
assert_fcontains "$STATE/pushed/setup-inner.sh" "Healthcheck"
assert_calls 1 "pct exec 200 -- env PORT=8785"
assert_file "$STATE/200.env"
assert_fcontains "$STATE/200.env" "HONEYPOT_PORT=8785"
assert_fcontains "$STATE/200.env" "HONEYPOT_COLLECTOR_ENABLED=1"
assert_calls 1 "pct exec 200 -- systemctl is-active --quiet honeypot-cowrie"
assert_calls 1 "pct exec 200 -- systemctl is-active --quiet honeypot-opencanary"

t "explicit options + alert url"
reset_state
run --non-interactive --id 250 --hostname hp-test --port 9000 --rootfs 12 --cores 4 \
  --memory 3072 --swap 1024 --ip 10.0.0.50/24 --gateway 10.0.0.1 --password secretpw \
  --alert-url ntfy://ntfy.sh/thema --ui-password MeinGeheim123
assert_exit 0
assert_out "Container 250 erstellt"
assert_out "http://10.0.0.50:9000"
assert_out "MeinGeheim123"
assert_out "Root-PW (CT):  secretpw"
assert_calls 1 "--hostname hp-test"
assert_calls 1 "--cores 4"
assert_calls 1 "--memory 3072"
assert_calls 1 "--swap 1024"
assert_calls 1 "--rootfs local-lvm:12"
assert_calls 1 "--net0 name=eth0,bridge=vmbr0,ip=10.0.0.50/24,gw=10.0.0.1"
assert_fcontains "$STATE/250.env" "HONEYPOT_PORT=9000"
assert_fcontains "$STATE/250.env" "HONEYPOT_UI_PASSWORD=MeinGeheim123"
assert_fcontains "$STATE/250.env" "HONEYPOT_ALERT_URLS=ntfy://ntfy.sh/thema"
assert_fcontains "$STATE/250.setup-env" "PORT=9000"
assert_fcontains "$STATE/250.setup-env" "UI_PASSWORD=MeinGeheim123"
assert_fcontains "$STATE/250.setup-env" "ALERT_URL=ntfy://ntfy.sh/thema"

t "storage thin preferred over dir"
reset_state
run --non-interactive
assert_exit 0
assert_calls 1 "--rootfs local-lvm:8"
assert_no_calls "--rootfs local:8"

t "storage thin pool too full falls back to dir"
reset_state
printf 'local dir 30000000\nlocal-lvm lvmthin 2000000\n' > "$STATE/storage.txt"
run --non-interactive
assert_exit 0
assert_calls 1 "--rootfs local:8"
assert_no_calls "--rootfs local-lvm:8"
assert_out "zu wenig Platz übersprungen"
assert_out "local-lvm (lvmthin,"

t "storage no pool with enough space"
reset_state
printf 'local-lvm lvmthin 1000000\n' > "$STATE/storage.txt"
run --non-interactive
assert_nonzero
assert_out "Kein Storage hat genug freien Platz"

t "storage explicit warns when nearly full"
reset_state
printf 'local dir 1000\nlocal-lvm lvmthin 50000000\n' > "$STATE/storage.txt"
run --non-interactive --storage local
assert_exit 0
assert_out "Installation könnte den Storage füllen"
assert_calls 1 "--rootfs local:8"

t "storage explicit dir"
reset_state
run --non-interactive --storage local
assert_exit 0
assert_calls 1 "--rootfs local:8"

t "template debian-13 fallback when 12 missing"
reset_state
: > "$STATE/templates.avail"
echo "debian-13-standard_13.2-1_amd64.tar.zst" > "$STATE/templates.avail"
run --non-interactive
assert_exit 0
assert_calls 1 "pveam download local debian-13-standard_13.2-1_amd64.tar.zst"
assert_calls 1 "--rootfs local-lvm:8"

t "existing template reused without download"
reset_state
seed_templates
run --non-interactive
assert_exit 0
assert_out "Template (vorhanden): local:vztmpl/debian-12-standard_12.12-1_amd64.tar.zst"
assert_no_calls "pveam download"

t "existing hostname blocks install"
reset_state
seed_ct 205 honeypot
run --non-interactive
assert_nonzero
assert_out "existiert bereits"
assert_out "--update"
assert_no_calls "pct create"

t "force recreates existing container"
reset_state
seed_ct 200 honeypot
run --non-interactive --force
assert_exit 0
assert_calls 1 "pct destroy 200 --purge"
assert_calls 1 "pct create 200"

t "env overrides (CTID, CPU, RAM, DISK, PORT)"
reset_state
OUT="$CASE_DIR/out-$RANDOM.log"
set +e
"${CLEAN_ENV[@]}" CTID=221 CPU=1 RAM=1024 DISK=6 PORT=8899 ALERT_URL=ntfy://ntfy.sh/env CT_HOSTNAME=hp-env \
  "${RUN_PREFIX[@]}" --non-interactive >"$OUT" 2>&1 </dev/null
RC=$?
set -e
assert_exit 0
assert_calls 1 "pct create 221"
assert_calls 1 "--cores 1"
assert_calls 1 "--memory 1024"
assert_calls 1 "--rootfs local-lvm:6"
assert_calls 1 "pct exec 221 -- env PORT=8899"
assert_fcontains "$STATE/221.env" "HONEYPOT_ALERT_URLS=ntfy://ntfy.sh/env"

t "ambient installer env does not leak"
reset_state
PORT=3030 STORAGE=local UI_PASSWORD=LeakPass123 run --non-interactive
assert_exit 0
assert_calls 1 "pct exec 200 -- env PORT=8785"
assert_fcontains "$STATE/200.env" "HONEYPOT_PORT=8785"
assert_fnotcontains "$STATE/200.env" "LeakPass123"

t "update existing installation keeps port + password"
reset_state
seed_installed 200 8785 BestPw12345
run --update --id 200
assert_exit 0
assert_out "Update abgeschlossen"
assert_out "http://10.120.5.201:8785"
assert_out "BestPw12345"
assert_no_calls "pct create"
assert_calls 1 "pct exec 200 -- env PORT=8785"
assert_fcontains "$STATE/200.setup-env" "UI_PASSWORD=BestPw12345"

t "update resolves by hostname"
reset_state
seed_installed 204 8786 KeepMe999
run --update
assert_exit 0
assert_calls 1 "pct exec 204 -- env PORT=8786"
assert_fcontains "$STATE/204.env" "HONEYPOT_PORT=8786"

t "update with explicit new port"
reset_state
seed_installed 204 8786 KeepMe999
run --update --id 204 --port 9100
assert_exit 0
assert_calls 1 "pct exec 204 -- env PORT=9100"
assert_fcontains "$STATE/204.env" "HONEYPOT_PORT=9100"
assert_fcontains "$STATE/204.setup-env" "UI_PASSWORD=KeepMe999"

t "status running"
reset_state
seed_installed 200 8785 BestPw12345
run --status
assert_exit 0
assert_out "Container:  200 (honeypot) – running"
assert_out "Service:    honeypot-server läuft"
assert_out "Service:    honeypot-cowrie läuft"
assert_out "Service:    honeypot-opencanary läuft"
assert_out "Cowrie 3.1.12 · OpenCanary 0.9.10"
assert_out "Web-UI:     http://10.120.5.201:8785  (HTTP 200)"

t "status stopped"
reset_state
seed_ct 200 honeypot stopped
run --status
assert_exit 0
assert_out "ist nicht gestartet"
assert_no_calls "systemctl"

t "uninstall needs confirmation"
reset_state
seed_installed 200 8785 BestPw12345
run --uninstall --id 200
assert_nonzero
assert_out "Keine Bestätigung"
assert_no_calls "pct destroy"

t "uninstall --yes deletes"
reset_state
seed_installed 200 8785 BestPw12345
run --uninstall --id 200 --yes
assert_exit 0
assert_out "gelöscht"
assert_calls 1 "pct stop 200"
assert_calls 1 "pct destroy 200 --purge"

t "DNS fallback"
reset_state
touch "$STATE/dns-broken"
run --non-interactive
assert_exit 0
assert_out "DNS-Fallback aktiv"
assert_calls 1 "resolv.conf"

t "setup failure shows error chain"
reset_state
touch "$STATE/setup_fail"
run --non-interactive
assert_nonzero
assert_out "FEHLER"
assert_out "Phase     : App-Installation"
assert_out "setup-inner.sh fehlgeschlagen"

t "create failure shows error chain"
reset_state
touch "$STATE/create_fail"
run --non-interactive
assert_nonzero
assert_out "pct create"
assert_out "Phase     : Container-Erstellung"

t "health failure detected"
reset_state
touch "$STATE/health_fail"
run --non-interactive
assert_nonzero
assert_out "antwortet nicht"
assert_out "Web-UI/API antwortet nicht"

t "inactive honeypot service detected"
reset_state
touch "$STATE/service_inactive"
run --non-interactive
assert_nonzero
assert_out "Diese Services laufen nicht:"
assert_out "honeypot-cowrie"

t "non-interactive does not prompt"
reset_state
run --non-interactive
assert_exit 0
assert_no_out "Einstellungen (Enter = Standardwert)"

t "host not reachable only warns"
reset_state
touch "$STATE/host_curl_fail"
run --non-interactive
assert_exit 0
assert_out "Im Container OK, aber vom Proxmox-Host nicht erreichbar"

echo
echo "════════════════════════════════════════════════════════════"
if (( FAIL == 0 )); then
  echo "✅ Harness: ${PASS}/${PASS} Checks grün"
  exit 0
else
  echo "❌ Harness: ${PASS} grün, ${FAIL} rot"
  exit 1
fi
