# 🍯 HoneyPotServer (HonigWacht) – Honeypot-LXC für Proxmox

Ein-Klick-Installer für einen **unprivilegierten LXC-Container** auf Proxmox VE,
der Köder-Dienste im Netz anbietet, Angriffe aufzeichnet und per Push meldet:
**wer** (Quell-IP) **was** (Dienst, Zugangsdaten, Befehle, HTTP-Pfade,
Payloads) versucht hat – inklusive **ARTEX-Hinweisen** für autonome
LLM-Angreifer. Konzept und Bewertung: [`docs/KONZEPT.md`](docs/KONZEPT.md).

> **Ehrliche Einordnung:** Ein Honeypot fängt keine Einbrecher im echten LAN –
> er zeigt nur, was Angreifer mit den Ködern machen. Über einen privaten
> Heimanschluss kommt überwiegend Standard-Rauschen (SSH-Bruteforce, Web-Scans).
> ARTEX ist kein selbstständig durchs Internet ziehendes Botnetz, sondern ein
> LLM-gesteuerter Pentest-Agent, den jemand gezielt auf ein Ziel ansetzt.
> Die Erkennungsmerkmale (User-Agents `artex-enrich/1.0`, `norma/0.4` sowie
> mehrstufiges Verhalten) sind **nur Indizien, kein Beweis**. Wer echte
> Einbrüche in eigene Dienste erkennen will, braucht zusätzlich Logs/IDS
> (CrowdSec, Fail2ban, Suricata, Wazuh …).

**Schnellzugriff:** [Schnellstart](#schnellstart-auf-dem-proxmox-host-als-root) ·
[**Produktiv einrichten (Schritt für Schritt)**](#produktiv-einrichten-schritt-für-schritt) ·
[Sicherheit & Isolation](#sicherheit--isolation-wichtig) ·
[Chancen & Grenzen](#chancen--grenzen) · [Betrieb](#betrieb) ·
[Tests](#tests--entwicklungsstand)

## Community-Scripts-Check

`community-scripts/ProxmoxVE` hat **kein** Honeypot-/OpenCanary-/Cowrie-Script
(Stand 17.12.2026: nur `ct/wazuh.sh`, ein anderes Thema). Deshalb dieses eigene
Projekt im Community-Scripts-Stil. **Kein Docker** – Cowrie und OpenCanary
laufen nativ in Python-venvs.

## Schnellstart (auf dem Proxmox-Host als root)

```bash
bash -c "$(wget -qLO - https://raw.githubusercontent.com/HatchetMan111/HoneyPotServer/main/install/honeypot.sh)"
```

Mit Optionen direkt hinter dem schließenden Anführungszeichen:

```bash
bash -c "$(wget -qLO - https://raw.githubusercontent.com/HatchetMan111/HoneyPotServer/main/install/honeypot.sh)" \
  --id 250 --memory 2048 --rootfs 8 --ip 10.120.1.250/24 --gateway 10.120.1.1 \
  --alert-url ntfy://ntfy.sh/mein-geheimes-thema
```

**Was das Script tut:**

1. lädt das Debian-12/13-Template (12 bevorzugt, sonst 13), legt einen
   **unprivilegierten** LXC an (Standard: 2 vCPU, 2048 MB RAM, 8 GB Disk,
   `onboot=1`). Bei der Storage-Wahl werden Thin-Pools bevorzugt, aber nur mit
   genug freiem Platz (Disk + 1 GB Reserve); sonst fällt es mit Warnung auf den
   nächsten Storage mit genug Platz zurück (z. B. `local`, wenn `local-lvm`
   fast voll ist).
2. installiert im Container die Pakete **ohne Recommends** (`python3-venv`,
   Build-Tools, curl, openssl, gnupg) und **Node.js 22 über NodeSource**
   (statt Debian-`npm` mit hunderten Paketen), dann Python-venvs für
   HoneyPotServer, **Cowrie** und **OpenCanary** sowie den React/Vite-Build
   (`npm ci && npm run build`).
3. initialisiert Cowrie (`cowrie init`), schreibt die Köder-Configs
   (`/var/lib/honeypot-server/cowrie/etc/cowrie.cfg`, `/etc/opencanaryd/opencanary.conf`),
   erzeugt ein Self-Signed-Zertifikat für den HTTPS-Köder und deaktiviert/maskiert
   den **Template-sshd** (`ssh.service`/`ssh.socket`), damit Port 22 Cowrie gehört.
4. richtet die systemd-Units `honeypot-server`, `honeypot-cowrie` und
   `honeypot-opencanary` ein (eigener Systemuser `honeypot`, `Restart=always`,
   `COWRIE_STDOUT=yes` für Vordergrundbetrieb, `AmbientCapabilities` für Ports < 1024).
5. prüft `/health` (HTTP 200), alle drei Services, **alle Köder-Ports per `ss`**
   (21, 22, 23, 80, 443, 1433, 3306, 3389, 5900, 6379, 27017) und die
   Erreichbarkeit vom Host.
6. gibt URL, UI-Passwort, CT-ID, Portliste und nächste Schritte aus.

**Schritt für Schritt nach dem Paste:** Abfragen (Enter = Standard) → Template →
CT-Erstellung → Pakete/venvs/Frontend-Build im CT (dauert einige Minuten) →
Köder-Dienste starten → Verifikation → Zusammenfassung mit UI-Passwort.
Danach: UI öffnen, Alert-URL setzen, im Router nur die gewünschten Köder-Ports
auf die CT-IP weiterleiten (siehe [Sicherheit](#sicherheit--isolation-wichtig)).

Am Ende steht z. B. (das **UI-Passwort wird immer angezeigt** und zusätzlich in
`/root/honeypot-server-login.txt` im Container mit `chmod 600` gespeichert):

```text
  ════════════════════════════════════════════════════════════
    🌐 Web-UI:        http://10.120.1.250:8785
    🔑 UI-Passwort:   AbC123… (wird hier im Klartext ausgegeben)
    📝 Login-Datei:   /root/honeypot-server-login.txt (im CT, chmod 600)
    🔌 API-Health:    http://10.120.1.250:8785/health
    🐚 Terminal:      pct enter 250
    🔑 Root-PW (CT):  …
    🕸  Honeypots:     Cowrie 3.1.12 · OpenCanary 0.9.10
    📊 Ressourcen:    2 vCPU, 2048 MB RAM, 8 GB Disk (local)
    📁 App:           /opt/honeypot-server
    💾 Daten:         /var/lib/honeypot-server (im CT, bleibt bei --update)
    🔧 Installer:     v1.0.6
  ════════════════════════════════════════════════════════════
```

## Ressourcen

| Lastprofil | vCPU | RAM | Disk |
|---|---|---|---|
| Standard (dieses Projekt: Collector + Cowrie + OpenCanary + UI) | 2 | 2048 MB | 8 GB |
| Knapp (wenig Traffic, `--memory 1024 --rootfs 6`) | 1 | 1024 MB | 6 GB |
| Mehr Logs/Payloads | 2 | 2048 MB | 12–16 GB |

Swap-Default: 512 MB (Puffer für den einmaligen npm-Build).

## Optionen

```bash
bash -c "$(wget -qLO - .../install/honeypot.sh)" --id 250 --port 8785
```

| Option | Default | Bedeutung |
|---|---|---|
| `--id ID` | nächste freie ID (`pvesh nextid`) | Container-ID (prüft `pct` **und** `qm`) |
| `--hostname NAME` | `honeypot` | CT-Hostname |
| `--storage NAME` | automatisch | Rootfs-Storage; **Thin-Pools** (`lvmthin`, `zfspool`, `btrfs`) vor `dir`/`lvm`, aber nur wenn genug frei ist (Disk + 1 GB Reserve), sonst Fallback mit Warnung |
| `--rootfs GB` | 8 | Disk-Größe |
| `--cores N` | 2 | vCPUs |
| `--memory MB` | 2048 | RAM |
| `--swap MB` | 512 | Swap |
| `--bridge BR` | `vmbr0` | Linux-Bridge |
| `--ip CIDR` | DHCP | statische IP, z. B. `--ip 10.120.1.250/24` |
| `--gateway GW` | – | Gateway (nur mit `--ip`) |
| `--password PW` | generiert | Root-Passwort des CTs |
| `--privileged` | unprivileged | Privileged Container (nicht empfohlen) |
| `--force` | – | vorhandenen CT gleichen Hostnamens löschen + neu anlegen |
| `--port PORT` | 8785 | Web-UI/API-Port (≥ 1024) |
| `--alert-url URL` | – | Apprise-URL für Alerts (weitere in der UI) |
| `--ui-password PW` | generiert | UI-Passwort (min. 8 Zeichen, keine Leerzeichen) |
| `--update` | – | Code + Frontend neu bauen, **Daten bleiben** |
| `--uninstall` | – | CT stoppen + löschen (**Daten gehen verloren**) |
| `--status` | – | CT-/Service-/Version-/HTTP-Status |
| `--non-interactive`, `--yes` | – | keine Rückfragen (Defaults + Env-Vars) |
| `--debug` | – | vollständiges `bash -x`-Trace |

Umgebungsvariablen: `CTID CPU RAM DISK SWAP UNPRIV BRIDGE STATIC_IP GATEWAY
STORAGE CT_PASSWORD PORT ALERT_URL UI_PASSWORD`.

## Was im Container läuft

| Komponente | Aufgabe | Ports |
|---|---|---|
| **Cowrie** (venv, User `honeypot`) | SSH-/Telnet-Honeypot mit Shell-Emulation: Login-Versuche, Befehle, Session-TTY-Logs, Uploads/Downloads (werden **nie ausgeführt**) | 22 (SSH), 23 (Telnet) |
| **OpenCanary** (venv, droppt von root auf `honeypot`) | Low-Interaction-Köder (HTTP/HTTPS sind dort deaktiviert) | 21 FTP · 1433 MSSQL · 3306 MySQL · 3389 RDP · 5900 VNC · 6379 Redis · 27017 MongoDB |
| **Eigener HTTP/HTTPS-Köder** (im Backend-Prozess) | loggt **alle** Pfade/Methoden/Header/Zugangsdaten (Formular, JSON, Query, Basic-Auth)/User-Agents und antwortet mit einer Fake-Login-Seite (GET 200, POST 401, andere Methoden 405) – so landen auch `/.env`, `/wp-login.php`, `/admin` usw. im Feed | 80 HTTP · 443 HTTPS (Self-Signed) |
| **HoneyPotServer** (FastAPI + SQLite + React-UI) | Collector (tailt JSON-Logs von Cowrie, OpenCanary und HTTP-Köder), Normalisierung, ARTEX-Heuristik, Alerts, REST-API, Web-UI | 8785 (nur LAN/VPN!) |
| **Alert-Dispatcher** | Apprise: ntfy, Telegram, E-Mail, Gotify, Discord, Webhook … | ausgehend |

Dateien im Container:

- App/Code: `/opt/honeypot-server` (Daten bleiben bei `--update`)
- Datenbank, Logs, Payloads: `/var/lib/honeypot-server` (SQLite `honeypot.sqlite3`,
  OpenCanary-Log, Cowrie-State inkl. Downloads)
- Runtime-Env: `/opt/honeypot-server/.env.runtime` (enthält `HONEYPOT_UI_PASSWORD`)
- Units: `honeypot-server.service`, `honeypot-cowrie.service`, `honeypot-opencanary.service`

Der Container hat **kein** Admin-SSH: der sshd des Debian-Templates wird
deaktiviert und maskiert (`ssh.service`/`ssh.socket`), Port 22 gehört Cowrie.
Verwaltung über `pct enter/exec` auf dem Host oder die Web-UI.

### Web-UI

- **Login** mit UI-Passwort (`HONEYPOT_UI_PASSWORD`, beim Install generiert).
- **Übersicht:** Ereignisse gesamt/24 h, Angreifer-IPs, ARTEX-Hinweise,
  Stunden-Timeline, Dienste-Verteilung, Top-Angreifer, letzte Ereignisse.
- **Ereignisse:** Suche (IP, Benutzer, Befehl, URL, UA), Filter (Dienst,
  Schwere, Zeitraum, nur ARTEX-Hinweise), Detailansicht mit Rohdaten-JSON,
  CSV-Export, Pagination, Auto-Refresh.
- **Angreifer:** aggregierte IP-Liste, Profil mit Top-Benutzernamen,
  Dienste-Verteilung und Ereignissen; Export einer IP-Liste (ab N Ereignissen).
- **Einstellungen:** Alert-URLs (Apprise), Sofortalarm-Schwelle
  (high/medium/low), Digest-Intervall, Aufbewahrung, Testalarm, Alarm-Protokoll.

### ARTEX-Hinweise

Zwei Stufen, beide nur als Indiz markiert (`ARTEX-Hinweis`-Badge, Filter):

1. **User-Agent-Fingerprint:** `artex-enrich/`, `norma/`,
   `artex-selfupdate` in HTTP-User-Agent bzw. Logdaten.
2. **Verhaltens-Korrelation:** mindestens 3 Ereignisse über mindestens 2
   Dienste derselben IP innerhalb von 10 Minuten → alle Ereignisse dieser IP
   im Fenster werden markiert.

Betreiber können User-Agents ändern; `norma/` wird auch von anderen
norma-basierten Tools benutzt. Deshalb nie als Attribution behandeln.

## Benachrichtigungen (Apprise)

Eine Apprise-URL pro Zeile in der UI unter **Einstellungen** oder beim Install
per `--alert-url`:

- **ntfy:** `ntfy://ntfy.sh/mein-geheimes-thema`
- **E-Mail:** `mailto://user:pass@gmail.com`
- **Telegram:** `tgram://bot-token/chat-id` (Apprise-Schema)
- **Webhook:** `json://192.168.1.20:8080/hook`

Verhalten: **Sofortalarm** ab gewählter Schwere (Default `high`: Login
akzeptiert, Befehle, Uploads/Downloads, destruktive Redis-Befehle);
**Digest** für leichtere Ereignisse alle X Minuten (Default 10, gruppiert nach
IPs/Diensten); **Testalarm** in der UI. URLs/Tokens werden in Protokollen
maskiert. Die Zustellung läuft direkt aus dem Container (Egress beachten).

## Sicherheit & Isolation (WICHTIG)

Der Container ist absichtlich exponiert – bitte **nicht** einfach ins LAN
stellen und alle Ports freigeben:

1. **Keine echten Zugangsdaten, keine Host-Mounts, keine SSH-Keys, kein
   Proxmox-API-Token** im Container. Kein Hoch-Interaktions-Modus (kein QEMU,
   kein Proxy-Modus) – Cowrie/OpenCanary sind Emulatoren und geben keine echte
   Shell. Payloads werden nur gespeichert und nach `payload_retention_days`
   (Default 7) gelöscht, nie ausgeführt.
2. **Netz-Isolation:** Ideal ist eine eigene Bridge/VLAN/SDN ohne Route ins LAN
   (DMZ). Ist das mit der FRITZ!Box als Router nicht umsetzbar, mindestens die
   **Proxmox-Firewall** für den CT aktivieren:
   - im CT-Netzwerk `net0` das Flag `firewall=1` setzen (GUI: CT → Netzwerk →
     `net0` bearbeiten → Firewall; CLI: `net0`-Zeile mit `pct config <CTID>`
     ansehen und mit `pct set <CTID> --net0 …,firewall=1` neu setzen);
   - pro-CT-Regeln in `/etc/pve/firewall/<CTID>.fw` (`[OPTIONS] enable: 1`,
     `[RULES]`), Details und Beispiel siehe Schritt 5 im Abschnitt
     [Produktiv einrichten](#produktiv-einrichten-schritt-für-schritt);
   - die Datacenter-Firewall muss global aktiviert sein (`enable: 1` in
     `/etc/pve/firewall/cluster.fw`). **Achtung:** Damit gilt auch die
     Host-Policy (Default eingehend DROP) – vorher Host-Regeln für SSH/8006/
     Cluster/Backup planen oder die Datacenter-Firewall deaktiviert lassen;
   - **eingehend:** nur gewünschte Köder-Ports erlauben; UI-Port 8785 **nur**
     von der Admin-IP/VPN, **nie** aus dem Internet;
   - **ausgehend:** Default DROP; Zugriff aufs LAN (`10.120.1.0/24`) außer
     Admin-IP und gewünschtem Alert-Ziel (z. B. Apprise-Hub/HA) blockieren;
     Internet nur für Updates/Alerts erlauben (oder ganz sperren, dann müssen
     Alerts über ein erlaubtes Ziel laufen).
3. **Router-Portfreigaben:** nur die Köder-Ports auf die CT-IP weiterleiten,
   die wirklich gewünscht sind – Empfehlung für den Start: SSH 22, HTTP 80,
   optional 443/3306/6379. Port 25 wird von vielen Providern blockiert und ist
   nicht konfiguriert. UI 8785 und Admin-Zugänge **nicht** freigeben.
4. **Kein Hackback:** kein aktives Gegen-scannen, kein Ausnutzen von
   Gegenlücken, keine Vergeltung – nur protokollieren und lokal blockieren.
5. **Updates:** Image/Pakete aktuell halten (`--update` baut Code/Frontend neu,
   installiert die aktuellen PyPI-Versionen von Cowrie/OpenCanary und legt die
   Configs neu aus; Daten bleiben). Bei Sicherheitslücken in Cowrie/OpenCanary
   hilft nur ein Update – oder den CT isolieren.
6. **Backups:** vor der Installation Snapshot/Backup der bestehenden CTs/VMs
   bzw. der PVE-Konfiguration machen. Der Honeypot-CT selbst braucht keine
   Backups (Daten sind entbehrlich), außer man will Logs archivieren.
7. **Recht/Datenschutz (keine Rechtsberatung):** Das Protokollieren von
   Angreifer-IPs und -Versuchen zum Zweck der Netzsicherheit ist regelmäßig
   über berechtigtes Interesse (Art. 6 Abs. 1 lit. f DSGVO) bzw. § 32 BDSG
   argumentierbar. Datenminimierung beachten, Zugriff schützen, feste
   Löschfrist setzen (`retention_days`, Default 30), keine Rohdaten
   veröffentlichen, keine Köder, die Unbeteiligte zu Straftaten verleiten.

## Produktiv einrichten (Schritt für Schritt)

**Ablauf auf einen Blick** (ca. 15 min Planung + 5–10 min Installations-Build):

1. Vorbereitung & Planung (Storage, IP, Netz-/Isolationsweg, Backup)
2. Installation mit fester IP starten
3. Erstcheck: Login-Datei, Services, UI-Login
4. Alerts konfigurieren + Testalarm
5. Exposition & Isolation: VLAN/DMZ oder Proxmox-Firewall, dann Router-Freigaben
6. Von außen testen und Ereignisse in der UI prüfen
7. Betrieb: Updates, Backups, Monitoring, Passwortwechsel, Retention
8. Datenschutz/Recht prüfen + Checkliste abhaken

### 1. Vorbereitung & Planung

- **Backup/Snapshot** der bestehenden CTs/VMs bzw. der PVE-Konfiguration machen
  (z. B. `vzdump`) und **Notfallzugang** zum Proxmox-Host sicherstellen
  (SSH/physikalische Konsole), bevor Firewall-Regeln geändert werden.
- **Storage prüfen:** `pvesm status --content rootdir`. Der Installer braucht
  für den CT `Disk + 1 GB` frei und nimmt bevorzugt einen Thin-Pool; ist der zu
  voll, weicht er mit Warnung auf einen anderen Storage aus. Storage bei Bedarf
  explizit setzen: `--storage local` (oder `local-lvm`, wenn dort genug frei ist).
- **Netz planen:** Bevorzugt eine eigene Bridge/VLAN/SDN (DMZ) ohne Route ins
  normale LAN. Falls das der Heimrouter nicht hergibt: Proxmox-Firewall für den
  CT einplanen (Schritt 5) – inklusive Host-Regeln, siehe Warnung dort.
- **Admin-Zugriff planen:** UI nur aus LAN/VPN (z. B. VPN/Tailscale oder
  Reverse Proxy mit TLS im LAN) – **nie** Port 8785 ins Internet freigeben.
  Admin-SSH gibt es im CT nicht (Port 22 gehört Cowrie).
- **CT-ID/IP/Hostname** festlegen (z. B. `--id 250 --hostname honeypot --ip
  10.120.1.250/24 --gateway 10.120.1.1`) oder DHCP nutzen.
- **Nur für den Honeypot:** keine echten Zugangsdaten, Host-Mounts, SSH-Keys
  oder Proxmox-Tokens in diesem CT – und keine echten Dienste im selben Segment.

### 2. Installation (Beispiel produktiv)

```bash
bash -c "$(wget -qLO - https://raw.githubusercontent.com/HatchetMan111/HoneyPotServer/main/install/honeypot.sh)" \
  --id 250 --hostname honeypot --storage local --rootfs 8 --cores 2 --memory 2048 \
  --ip 10.120.1.250/24 --gateway 10.120.1.1
```

- Werte (`--id`, `--ip`, `--gateway`, `--storage`, `--rootfs`) an die eigene
  Umgebung anpassen; für DHCP `--ip`/`--gateway` weglassen. Ohne
  `--non-interactive` kommen die üblichen Abfragen (Enter = Standard).
- **UI-Passwort nicht per `--ui-password` auf die Kommandozeile schreiben**
  (Landet in Shell-History/Prozessliste). Ohne Option wird ein Passwort
  generiert und **am Ende der Installation im Klartext angezeigt**.
- Nach dem Lauf prüfen: Web-UI, **UI-Passwort**, Login-Datei
  `/root/honeypot-server-login.txt` (chmod 600), Services aktiv, alle
  Köder-Ports offen.

### 3. Erstcheck & Zugangsdaten sichern

```bash
# Installer-Zusammenfassung / Status
bash -c "$(wget -qLO - https://raw.githubusercontent.com/HatchetMan111/HoneyPotServer/main/install/honeypot.sh)" --status --id 250

# Login-Datei im CT (enthält Web-UI-URL + UI-Passwort)
pct exec 250 -- cat /root/honeypot-server-login.txt
pct exec 250 -- stat -c '%a %U:%G %n' /root/honeypot-server-login.txt

# Dienste + Ports im CT
pct exec 250 -- systemctl is-active honeypot-server honeypot-cowrie honeypot-opencanary
pct exec 250 -- ss -tln
```

- Im Browser `http://<CT-IP>:8785` öffnen und mit dem Passwort einloggen
  (nur aus LAN/VPN). Passwort in den Passwortmanager übernehmen; nicht in Git,
  Tickets oder Chats.
- Die Übersicht muss leer sein (keine Testdaten aus der Installation).
- Passwort jederzeit abrufen:
  ```bash
  pct exec 250 -- cat /root/honeypot-server-login.txt
  # oder:
  pct exec 250 -- grep HONEYPOT_UI_PASSWORD /opt/honeypot-server/.env.runtime
  ```

### 4. Alerts konfigurieren

- UI → **Einstellungen**: Apprise-URLs (eine pro Zeile), z. B.
  `ntfy://ntfy.sh/dein-langes-zufaelliges-thema`, `mailto://user:pass@gmail.com`,
  `tgram://bot-token/chat-id`, `json://192.168.1.20:8080/hook`; Sofortalarm-
  Schwelle (Default `high`), Digest aktivieren + Intervall (Default 10 min),
  Aufbewahrung.
- **Testalarm senden** und Zustellung prüfen (Alert-Protokoll in der UI).
- Egress beachten: Wenn ausgehend blockiert ist, das Alert-Ziel explizit
  erlauben (Schritt 5). Alert-Kanäle/Tokens nicht in Git; sie liegen in der
  SQLite im CT.
- Empfehlung: `high` sofort (Login akzeptiert, Befehle, Uploads), Rest als
  Digest – verhindert Alarm-Flut durch SSH-Bruteforce.

### 5. Exposition, Isolation & Firewall

**Weg A – DMZ/VLAN/SDN (bevorzugt):** CT in ein eigenes VLAN/Segment ohne
Route ins normale LAN legen; im Router nur die gewünschten Köder-Ports aus dem
Internet auf die CT-IP weiterleiten, UI 8785 nur per VPN/Admin-Zugang.

**Weg B – Proxmox-Firewall am CT:** wenn kein getrenntes VLAN möglich ist.

1. **CT-Regeln anlegen** – `/etc/pve/firewall/<CTID>.fw` (Beispiel für
   `CTID=250`, Admin-Netz `10.120.1.0/24`, Alert-Ziel im LAN `10.120.1.20`):

   ```ini
   [OPTIONS]
   enable: 1
   policy_in: DROP
   policy_out: DROP

   [RULES]
   # Admin-UI nur aus dem Admin-Netz/VPN
   IN ACCEPT -p tcp --dport 8785 -source 10.120.1.0/24

   # Köder-Ports aus dem Internet – nur die gewünschten!
   IN ACCEPT -p tcp --dport 22
   IN ACCEPT -p tcp --dport 80
   # optional: 23, 21, 443, 3306, 1433, 3389, 5900, 6379, 27017

   # Ausgehend: DNS über den Router sowie LAN-Ziele (Alert/Admin) erlauben,
   # danach den Rest ins LAN blockieren
   OUT ACCEPT -dest 10.120.1.1 -p udp --dport 53
   OUT ACCEPT -dest 10.120.1.1 -p tcp --dport 53
   OUT ACCEPT -dest 10.120.1.20 -p tcp --dport 8123
   OUT DROP -dest 10.120.1.0/24

   # Internet nur für DNS/HTTP/HTTPS (Updates, ntfy/Telegram/E-Mail)
   OUT ACCEPT -p udp --dport 53
   OUT ACCEPT -p tcp --dport 53
   OUT ACCEPT -p tcp --dport 80
   OUT ACCEPT -p tcp --dport 443
   ```

   - Bei **DHCP** statt fester IP zusätzlich `OUT ACCEPT -p udp --dport 67`
     (bzw. 68→67) erlauben; mit fester IP nicht nötig. DNS-Server/adressen an
     die eigene Umgebung anpassen (wenn der Router die DNS-Auflösung macht,
     `10.120.1.1` entsprechend ersetzen).
   - E-Mail-Versand über Port 587/465 braucht eine weitere `OUT ACCEPT`-Zeile
     für den Mailserver; Alert-Ziele im LAN vor dem `OUT DROP -dest 10.120.1.0/24`
     eintragen.
   - Regeln werden in Proxmox **von oben nach unten** ausgewertet: erst
     Ausnahmen, dann DROP; die Default-Policy (`policy_in`/`policy_out`) greift
     erst danach für nicht passende Pakete.

2. **CT-Netzwerk-Firewall-Flag setzen** (`firewall=1` auf `net0`):
   - GUI: CT → **Netzwerk** → `net0` bearbeiten → **Firewall** aktivieren → OK.
   - CLI: bestehende `net0`-Zeile übernehmen (behält MAC/IP/Bridge/Tag) und
     `firewall=1` anhängen:
     ```bash
     NET0=$(pct config 250 | sed -n 's/^net0: //p')
     pct set 250 --net0 "${NET0%,firewall=*},firewall=1"
     pct config 250 | grep '^net0:'   # Kontrolle: ...firewall=1
     ```
3. **Datacenter-Firewall global aktivieren** (falls noch nicht aktiv):
   `/etc/pve/firewall/cluster.fw` mit `[OPTIONS]` und `enable: 1` (GUI:
   Datacenter → Firewall → Optionen → Firewall: Enable).
   **Wichtig:** Ohne Host-Regeln (`/etc/pve/firewall/host.fw`) gilt die
   Host-Policy standardmäßig **eingehend DROP** – dann sind SSH/Web-UI (8006)
   und ggf. Cluster/Backup nicht mehr erreichbar. Vorher Host-Regeln für
   Admin-Netz, 22, 8006, Cluster-/Backup-Ports planen oder die
   Datacenter-Firewall deaktiviert lassen und stattdessen Weg A nutzen.
   Änderungen immer mit vorhandener Konsole/Notfallzugang testen.
4. **Router (FRITZ!Box o. ä.):** Nur die Köder-Ports auf die CT-IP weiterleiten
   (Internet → Freigaben → Portfreigaben → Gerät/CT-IP). Empfehlung zum Start:
   **22 (SSH), 80 (HTTP)**; optional 23, 443, 21, 3306, 1433, 3389, 5900,
   6379, 27017. Keine Freigabe für 8785, kein Admin-SSH.
5. **Isolation testen:**
   - vom Admin-Host: `curl http://<CT-IP>:8785/health` muss funktionieren;
   - von einem Nicht-Admin-Host: UI 8785 muss blockiert sein;
   - aus dem CT: LAN-Zugriff muss scheitern, z. B.
     `pct exec 250 -- curl -sS --max-time 3 http://10.120.1.11:8006` (je nach
     Regelwerk Timeout/„Connection refused“);
   - Köder-Ports von außen (Handy im Mobilfunknetz, `nc -vz <öffentliche-IP> 22`
     bzw. Browser `http://<öffentliche-IP>`) prüfen.
6. **LXC-Grundregeln:** unprivileged, kein Docker, keine Host-Mounts, keine
   SSH-Keys/Proxmox-Tokens/echten Zugangsdaten im CT; keine echten Dienste im
   selben Segment wie der Köder. Der Container teilt den Host-Kernel – bei
   Fehlkonfiguration ist das ein Risiko, deshalb Isolation ernst nehmen.

### 6. Von außen testen & Ereignisse prüfen

- Von einem Mobilfunk-Hotspot (nicht aus dem eigenen LAN, sonst greifen
  ggf. Router-/NAT-Regeln nicht): Port 22/80 gegen die öffentliche IP prüfen
  (z. B. `ssh -o ConnectTimeout=5 root@<öffentliche-IP>` → Banner von Cowrie,
  `curl -I http://<öffentliche-IP>` → Fake-Login-Seite).
- In der UI unter **Ereignisse** müssen die Treffer mit Quell-IP, Dienst und
  Rohdaten erscheinen (HTTP-Köder loggt auch `/.env`, `/wp-login.php` usw.).
- Optional ARTEX-Hinweis testen:
  `curl -A 'artex-enrich/1.0' http://<CT-IP>/.env` (aus dem erlaubten Netz) →
  Ereignis mit ARTEX-Badge in der UI.
- Testdaten danach bei Bedarf löschen (UI bietet keine Löschfunktion für
  einzelne Events; Test-CT neu installieren oder DB nach Backup zurücksetzen).
- **Wichtig:** Portfreigaben nur so lange aktiv lassen, wie gewünscht; keine
  Freigabe für 8785.

### 7. Betrieb, Updates, Backups

- **Status:** `…/install/honeypot.sh --status --id 250` (Services, Versionen,
  Web-UI-Health). Nach Änderungen einen **Reboot-Test** machen:
  `pct reboot 250`, danach Status/Ports prüfen (`onboot=1` ist gesetzt).
- **Update:** `… --update --id 250` – baut Code/Frontend neu, aktualisiert die
  venv-Pakete (Cowrie, OpenCanary, FastAPI, Apprise), schreibt Configs/Units
  neu; **Ereignisse, Einstellungen, UI-Passwort und Downloads bleiben erhalten**.
  Vorher `vzdump 250` oder Snapshot; danach `--status`.
- **Basis-Updates im CT:** Template-Pakete nicht vergessen:
  `pct exec 250 -- apt-get update && pct exec 250 -- apt-get upgrade -y`
  (oder `unattended-upgrades`), danach Dienste/Reboot prüfen.
- **Logs & Disk:** OpenCanary rotiert (5×10 MB); Cowrie-Logs
  (`cowrie.log`/`cowrie.json`) und `http-decoy.jsonl` wachsen mit dem Traffic –
  `df -h` im CT beobachten, bei Dauerbetrieb Logrotate/Retention ergänzen.
  Events werden nach `retention_days` (Default 30) gelöscht, Payloads nach
  `payload_retention_days` (Default 7).
- **Backup:** `/var/lib/honeypot-server/honeypot.sqlite3` (Events/Einstellungen),
  `/opt/honeypot-server/.env.runtime` (UI-Passwort), optional Downloads;
  einfachste Variante: `vzdump 250`.
- **Monitoring:** `/health` in Uptime-Kuma/Home Assistant überwachen; die
  Alert-Zustellung regelmäßig per Testalarm prüfen.
- **UI-Passwort ändern:** am einfachsten per Update (schreibt `.env.runtime` und
  Login-Datei neu):
  ```bash
  bash -c "$(wget -qLO - https://raw.githubusercontent.com/HatchetMan111/HoneyPotServer/main/install/honeypot.sh)" --update --id 250 --ui-password 'NeuesPasswort123'
  ```
  Oder manuell beide Dateien anpassen und neu starten:
  ```bash
  pct exec 250 -- sed -i 's|^HONEYPOT_UI_PASSWORD=.*|HONEYPOT_UI_PASSWORD=NeuesPasswort123|' /opt/honeypot-server/.env.runtime
  pct exec 250 -- sed -i 's|^UI-Passwort: .*|UI-Passwort: NeuesPasswort123|' /root/honeypot-server-login.txt
  pct exec 250 -- systemctl restart honeypot-server
  ```
- **Zeit:** Logs werden in UTC gespeichert, die UI zeigt lokale Zeit; Host/CT
  sollten per NTP synchron sein (wichtig für Korrelation und Log-Vergleiche).

### 8. Datenschutz & Recht

- Loggen von Angreifer-IPs und -Versuchen zum Zweck der Netzsicherheit ist
  regelmäßig über berechtigtes Interesse (Art. 6 Abs. 1 lit. f DSGVO) bzw.
  § 32 BDSG argumentierbar – **keine Rechtsberatung**; bei Bedarf Datenschutz-
  beauftragten/Rechtsbeistand einbeziehen.
- Datenminimierung: kürzere Retention wenn möglich; UI/DB nur für Admins
  erreichbar; keine Rohdaten veröffentlichen; keine Köder, die Unbeteiligte zu
  Straftaten verleiten; **kein Hackback**.
- Logs können personenbezogene Daten (IPs, Credentials) enthalten – Zugriff
  beschränken, Löschfristen dokumentieren.

### 9. Produktiv-Checkliste

- [ ] Backup/Snapshot vor der Installation, Notfallzugang zum Host geklärt
- [ ] Storage hat genug Platz (Disk + 1 GB Reserve)
- [ ] CT unprivileged, isoliert (VLAN/DMZ oder PVE-Firewall mit Egress-Sperre)
- [ ] Host-Regeln vor Aktivierung der Datacenter-Firewall getestet
- [ ] UI-Passwort am Installationsende notiert / in Login-Datei gesichert
- [ ] Router: nur gewünschte Köder-Ports auf CT-IP, **nie 8785**
- [ ] Alerts konfiguriert und Testalarm erfolgreich
- [ ] Von außen getestet, Ereignisse in der UI sichtbar, ARTEX-Hinweis geprüft
- [ ] `--status` grün, Reboot-Test gemacht
- [ ] Update- und Backup-Routine festgelegt, Retention geprüft
- [ ] Monitoring auf `/health`

## Betrieb

```bash
# Update (Code + Frontend + venv-Pakete neu, Daten/DB bleiben)
bash -c "$(wget -qLO - https://raw.githubusercontent.com/HatchetMan111/HoneyPotServer/main/install/honeypot.sh)" --update --id <CTID>

# Status
bash -c "$(wget -qLO - https://raw.githubusercontent.com/HatchetMan111/HoneyPotServer/main/install/honeypot.sh)" --status --id <CTID>

# Deinstallieren (löscht CT und alle Daten; --yes überspringt Rückfrage)
bash -c "$(wget -qLO - https://raw.githubusercontent.com/HatchetMan111/HoneyPotServer/main/install/honeypot.sh)" --uninstall --id <CTID>
```

Nützliche Befehle im Betrieb:

```bash
pct enter <CTID>                                                   # Konsole
pct exec <CTID> -- journalctl -u honeypot-server -f                # Collector/API/UI
pct exec <CTID> -- journalctl -u honeypot-cowrie -f                # SSH/Telnet-Köder
pct exec <CTID> -- journalctl -u honeypot-opencanary -f            # Low-Interaction-Köder
pct exec <CTID> -- grep HONEYPOT_UI_PASSWORD /opt/honeypot-server/.env.runtime
pct reboot <CTID>                                                  # Reboot-Test (onboot=1)
```

**UI-Passwort ändern:**

```bash
pct exec <CTID> -- sed -i 's|^HONEYPOT_UI_PASSWORD=.*|HONEYPOT_UI_PASSWORD=NeuesPasswort123|' /opt/honeypot-server/.env.runtime
pct exec <CTID> -- systemctl restart honeypot-server
```

**Daten sichern:** `/var/lib/honeypot-server/honeypot.sqlite3` (Backup per
`pct exec <CTID> -- sqlite3 ... ".backup ..."` oder Dateikopie bei gestopptem
Service); Downloads liegen unter
`/var/lib/honeypot-server/cowrie/var/lib/cowrie/downloads`.

## Chancen & Grenzen

### Chancen – was ein Honeypot realistisch bringt

- **Frühwarnung:** Man sieht Scans, Brute-Force-Wellen und neue Angriffsmuster
  auf den Ködern, bevor sie (hoffentlich) echte Dienste treffen.
- **Angreiferprofile & TTPs:** Quell-IPs, Versuchte Zugangsdaten, Befehle,
  HTTP-Pfade/User-Agents, Payload-Hashes und Session-Zusammenhänge – als
  Grundlage für eigene Auswertung und Detection-Regeln.
- **ARTEX-/LLM-Agent-Hinweise:** Die UA-Fingerprints (`artex-enrich/`, `norma/`,
  `artex-selfupdate`) und die Multi-Dienst-Verhaltenskorrelation machen
  automatisierte, mehrstufige Angriffe sichtbar – als Indiz, nicht als Beweis.
- **Datenbasis für Abwehr:** CSV-Export der Ereignisse und IP-Listen-Export
  (ab N Ereignissen) zur lokalen Weiterverarbeitung (z. B. Fail2ban/CrowdSec/
  Firewall – nur nach eigener Prüfung, keine ungeprüften Fremdlisten).
- **Lern- und Übungsfeld:** Realistische Angriffsdaten für Detection-
  Engineering, Incident-Response-Übungen und Verständnis von Bot-/LLM-Angriffen.
- **Ablenkung/Tripwire:** Köder binden Aufmerksamkeit und liefern ein
  zusätzliches Signal in einem segmentierten Netz.
- **Geringer Ressourcenbedarf:** 2 vCPU / 2 GB RAM / 8 GB Disk, kein Docker,
  kein Cloud-Dienst, alles lokal.

### Grenzen – wo der Honeypot endet

- **Kein Schutzschild und kein IDS für echte Dienste:** Der Honeypot schützt
  nichts – er beobachtet nur die Köder. Wer Einbrüche in die eigenen Dienste
  erkennen und blockieren will, braucht Logs/IDS auf den echten Systemen
  (CrowdSec, Fail2ban, Suricata, Wazuh, zentrale Logs) und Patchmanagement.
- **Heimanschluss = überwiegend Rauschen:** Ohne beworbene Domain/Ports kommen
  meist Standard-Bots (SSH-Bruteforce, Web-Scans); gezielte Angriffe sind
  selten. Die Datenmenge ist mit einem exponierten VPS/T-Pot nicht vergleichbar.
- **Low-/Medium-Interaction:** Cowrie/OpenCanary/der HTTP-Köder sind
  Emulatoren – keine echte Shell, keine Malware-Ausführung, kein High-
  Interaction-Modus. Erfahrene Angreifer können Köder erkennen; verschlüsselte
  Protokolle/Payloads werden nur begrenzt erfasst.
- **ARTEX & Co. sind nur Indizien:** User-Agents sind änderbar, `norma/` teilen
  sich andere Tools, Verhaltensmuster können False Positives erzeugen.
  Es gibt keine Attribution, kein Geo/ASN (noch nicht eingebaut) und keine
  Gewähr, dass ein Treffer wirklich ein LLM-Agent ist.
- **Keine automatische Reaktion:** Es wird nur protokolliert und exportiert;
  kein automatisches Blockieren, kein Tarpit, kein aktives Gegen-Scannen.
- **LXC teilt den Host-Kernel:** Unprivilegiert + isoliert betreiben; keine
  echten Zugänge/Secrets im CT; High-Interaction gehört in eine VM mit
  separatem Netz, nicht in diesen Container.
- **Betriebsaufwand:** Alerts müssen konfiguriert/getunt werden (sonst Flut);
  Logs wachsen (Cowrie/HTTP-Köder); Updates (Cowrie/OpenCanary/Basis-OS)
  müssen eingeplant werden; Retention und Disk im Blick behalten.
- **Beweiswert & Recht:** Logs können personenbezogene Daten enthalten; vor
  Gericht ist ein Honeypot-Log nicht automatisch ein Beweis; kein Hackback;
  Datenschutz-/Löschpflichten beachten. Keine Rechtsberatung.
- **Kein Ersatz für Basishygiene:** Patchmanagement, MFA, starke Passwörter,
  Segmentierung, Backups und minimale Rechte bleiben die eigentliche Verteidigung.

### Wann lohnt sich was?

| Ziel | Empfehlung |
|---|---|
| Frühwarnung/Lernen im Homelab, günstig | **HoneyPotServer-LXC** (dieses Projekt) |
| Gezielte LLM-/ARTEX-Angriffe sichtbar machen | Honeypot + Log-/IDS-Auswertung auf echten Diensten; Honeypot allein sieht nur Köder |
| Einbrüche in eigene Dienste erkennen/blocken | CrowdSec/Fail2ban/Suricata/Wazuh + zentrale Logs; Honeypot ergänzt als Tripwire |
| Breite Internet-Threat-Intel (viele Angreifer) | VPS/VM mit T-Pot – mehr Exposition, mehr Daten, mehr Aufwand |
| Hohe Interaktion/Malware-Analyse | Isolierte VM mit High-Interaction im eigenen Netz – nicht dieses LXC |
| Interner Tripwire ohne Exposition | Canarytokens/Tripwire-Dateien oder Honeypot nur im LAN-Segment |

### Ausbauideen (bewusst noch nicht eingebaut)

- Lokale GeoIP/ASN-Anreicherung (DB-IP Lite/GeoLite) und Reverse-DNS.
- Direkte Exporte/Adapter für Fail2ban, nftables, CrowdSec (bisher CSV/IP-Liste).
- Cowrie-TTY-Replay und Session-Timeline in der UI.
- Mehrere Sensoren/zentrale Auswertung, E-Mail-Digests, Webhook-Aktionen.
- Optionale High-Interaction-VM oder VPS-Sensor als zweiter Standort.

## Bekannte Stolpersteine (LXC)

- **Ports < 1024:** Cowrie und HoneyPotServer laufen als User `honeypot` mit
  `AmbientCapabilities=CAP_NET_BIND_SERVICE` (22/23 bzw. 80/443); OpenCanary
  startet als root und droppt per `--uid=honeypot --gid=honeypot`. Debian-Template
  mit systemd nötig.
- **Kein Docker:** Cowrie/OpenCanary/Backend laufen nativ in venvs – das ist
  Absicht (unprivilegierter LXC, weniger Angriffsfläche).
- **Python ≥ 3.11** wird für Cowrie verlangt (Debian 12/13 erfüllen das);
  **Node 22** kommt über NodeSource (Debian-`npm` würde hunderte Pakete ziehen).
- **Kein Admin-SSH im CT:** Der `sshd` des Debian-Templates belegt sonst Port 22
  und wird vom Installer deaktiviert und maskiert (`ssh.service`/`ssh.socket`);
  Port 22 gehört Cowrie. Verwaltung nur über `pct enter/exec` und die UI; kein
  `openssh-server` im Container installieren.
- **Cowrie-Vordergrund:** Cowrie 3.1.12 kennt kein `cowrie start -n`; die Unit
  nutzt `COWRIE_STDOUT=yes` und legt `venvs/cowrie/bin` in den `PATH` (Cowrie
  startet `twistd` per `execvp`).
- **HTTP/HTTPS-Köder:** OpenCanary loggt HTTP nur auf `/index.html`; deshalb
  übernimmt der eigene Decoy im Backend die Ports 80/443 (OpenCanary-`http`/`https`
  sind deaktiviert) und protokolliert jeden Pfad. HTTPS nutzt das bei der
  Installation erzeugte Self-Signed-Zertifikat unter `/etc/ssl/opencanary/`.
- **Storage voll:** `local-lvm` ist auf manchen Hosts > 90 % belegt; der Installer
  prüft freien Platz (Disk + 1 GB Reserve) und weicht automatisch auf einen
  Storage mit genug Platz aus (z. B. `local`), mit Warnung im Log. Explizit
  wählbar per `--storage NAME`.
- **DNS im CT:** Der Installer prüft die Auflösung dreimal und setzt bei Bedarf
  Fallback-Nameserver + DHCP-Hook (wie in den anderen Proxmox-Projekten).
- **FRITZ!Box & VLAN:** Wenn kein eigenes DMZ-VLAN möglich ist, unbedingt die
  Proxmox-Firewall-Regeln aus [Sicherheit](#sicherheit--isolation-wichtig)
  setzen – sonst kann ein kompromittierter Köder-CT seitlich ins LAN.
- **Reboot-Test:** `pct config <CTID> | grep onboot` muss `1` zeigen;
  `honeypot-*`-Services sind enabled.
- **Logs wachsen:** OpenCanary rotiert (5×10 MB), Cowrie-Logs werden über die
  Retention des Collectors nicht beschnitten – bei Dauerbetrieb Logrotate oder
  Retention im Blick behalten.

## Tests & Entwicklungsstand

**Automatisiert:**

- **Backend/Python:** `pip install -r requirements-dev.txt` (enthält neben
  `app/requirements.txt` auch `pytest`, `httpx2` und `httpx`), dann
  `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python3 -m pytest -q tests`
  → **34/34 grün** (Parser Cowrie/OpenCanary/HTTP-Köder, ARTEX-Heuristik,
  Collector-Offsets/Dedupe/Retention, Alert-Digest/Sofortalarm inkl.
  ID-Cursor/Retry, komplette REST-API inkl. Auth, Filter, Exporte inkl.
  CSV-Formel-Neutralisierung, Einstellungen, HTTP-Köder-Server inkl.
  Credentials/Basic-Auth, unbekannte Methoden und Fehler-Health).
- **Installer:** `bash harness/run.sh` → **192/192 Checks grün** (Mock-pct/
  pveam/pvesm/pvesh/qm/curl: Help, Validierung inkl. IPv4-Oktette/CIDR/
  Hostname-Länge, Happy Path, Storage-/Template-Wahl inkl. Voll-Fallback,
  Idempotenz, `--force`, Update mit Port-/Passwort-Erhalt, Status, Uninstall,
  DNS-Fallback, Fehlerkette, Health-/Service-Fehler; läuft mit sauberer
  Umgebung unabhängig von `PORT`/`STORAGE`/`UI_PASSWORD` des Aufrufers).
- **Frontend:** Vite **6.4.6** (`npm audit`: 0 Schwachstellen), Build
  erfolgreich; Playwright-Smoke-Test gegen lokalen uvicorn (Login, Übersicht,
  Ereignisse inkl. Detail-Modal, Angreiferprofil, Einstellungen, Mobile-
  390-px-Overflow = 0) – bestanden.
- **Bugfix-Runde 18.12.2026:** Digest-Cursor verliert keine Ereignisse mehr
  (ID-Cursor, Retry nach Fehlschlag, gleiche Sekunde, verspätete Events);
  CSV-Formel-Injection neutralisiert; Unicode-Passwörter liefern 401 statt
  500 und zählen ins Rate-Limit; HTTP-Köder loggt alle Methoden (PROPFIND,
  CONNECT, …) und meldet Schreibfehler (Journal + `/health`); Basic-Auth wird
  mit Teil-Credentials zusammengeführt; Alert-URLs vollständig maskiert
  (keine Keys im Hostnamen); CSV-Export ohne 10k-Limit; Angreiferliste und
  -profil mit Paginierung statt stiller Kürzung; Installer validiert
  IPv4-Oktette, CIDR 0–32, Gateway und Hostname ≤ 63 Zeichen.

**Echter Lauf auf ProxSmartHome (17.12.2026):**

- Host: **Proxmox VE 9.1.1** (Kernel 6.17.2), Installer per GitHub-One-Liner
  (v1.0.6). CT **210 (`honeypot`)**, 2 vCPU / 2048 MB / 8 GB auf `local`
  (Auto-Fallback, weil `local-lvm` nur ~4 GB frei hatte), Debian 12,
  IP `10.120.1.93`, UI-Port 8785.
- **Installation** nach den unten dokumentierten Fixes erfolgreich; **`--update`**
  mehrfach erfolgreich (Port, UI-Passwort, Daten blieben erhalten); **`--status`**
  grün; **Reboot-Test** (`pct reboot 210`, `onboot=1`): alle drei Services,
  alle 12 Köder-Ports und `/health` waren nach wenigen Sekunden wieder aktiv.
- **Echte Köder-Treffer** erzeugt und per API/SQLite/UI geprüft:
  - OpenCanary: Redis `FLUSHALL` → `redis_command` (high)
  - Cowrie: Telnet `root / admin123` → `login_success` (high), `uname -a` →
    `command` (high); SSH-Banner/Bannererkennung & Port 22 sauber
  - Eigener HTTP/HTTPS-Köder: `GET /.env` mit `artex-enrich/1.0` →
    `http_request` + ARTEX-Hinweis; `GET /wp-login.php`; `HTTPS GET /admin`
    mit `norma/0.4`; `POST /index.html` mit Zugangsdaten → `login_failed`
    (medium); `PUT /api-test` → `http_method` (405)
- UI-Smoke-Test (Playwright) gegen die echte Instanz (`http://10.120.1.93:8785`)
  bestanden (Login, Übersicht, Ereignisse, Angreifer, Einstellungen, 0 Fehler).
- Installer **v1.0.6**: UI-Passwort wird am Ende der Installation/Updates
  sichtbar in der Zusammenfassung ausgegeben und zusätzlich als
  `/root/honeypot-server-login.txt` (chmod 600, nur im CT) hinterlegt; die
  Bugfix-Runde vom 18.12.2026 ist auf CT 210 per `--update` eingespielt.
- Testdaten/-logs wurden danach geleert; die Instanz läuft sauber weiter.
- **Nicht real getestet:** `--uninstall` (nur Mock-Harness), Zustellung an einen
  echten ntfy-/Home-Assistant-Kanal (Endpoint/Testlogik getestet), Router-
  Portfreigaben und Proxmox-Firewall-Isolation (bewusst nicht automatisch
  geändert, siehe [Sicherheit](#sicherheit--isolation-wichtig)).
- **Beim echten Lauf gefundene und behobene Probleme:** `apt` ohne
  `--no-install-recommends` zog hunderte Pakete; `local-lvm` (95 % belegt)
  wurde trotzdem gewählt; Cowrie 3.1.12 lehnt `start -n` ab (Vordergrund über
  `COWRIE_STDOUT=yes`, `twistd` braucht venv-`PATH`); Template-`sshd` belegte
  Port 22; OpenCanary-HTTP loggte nur `/index.html` → eigener HTTP/HTTPS-Köder.

## Projektstruktur

```
HoneyPotServer/
├── app/                 FastAPI-Backend: main.py, parsers.py, artex.py,
│                        collector.py, alerts.py, db.py, config.py
├── web/                 React/Vite-Frontend (baut nach app/static/)
├── deploy/              systemd-Units, opencanary.conf, cowrie.cfg
├── install/honeypot.sh  Host-Installer (One-Liner, Update/Status/Uninstall)
├── harness/run.sh       Mock-Harness für den Installer
├── tests/               pytest-Suite für Backend/API
├── docs/KONZEPT.md      Konzept & Bewertung (Plannotator-reviewed)
└── README.md
```

## Lizenz

MIT – siehe [`LICENSE`](LICENSE). Cowrie (BSD-3-Clause) und OpenCanary
(MIT/BSD – siehe Upstream) werden zur Laufzeit aus PyPI installiert.
