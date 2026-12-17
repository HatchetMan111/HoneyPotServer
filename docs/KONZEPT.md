# HoneyPotServer (HonigWacht) – Honeypot-LXC für Proxmox

**Konzept & Bewertung · Stand 17.12.2026 · Status: Vorschlag vor Implementierung**

> Arbeitstitel „HonigWacht". Ziel: ein unprivilegierter Proxmox-LXC, der
> Köder-Dienste im Internet (und optional im LAN) anbietet, Angriffe
> aufzeichnet und per Push meldet, **wer** (IP/Netz/Geo) **was** (Dienst,
> Zugangsdaten, Befehle, Payloads) versucht hat – mit besonderem Augenmerk
> auf Hinweise auf autonome LLM-Angreifer wie ARTEX.

---

## 1. Kurzantwort

**Machbar? Ja.** OpenCanary (Low-Interaction, viele Protokolle) und Cowrie
(SSH/Telnet-Emulator mit Shell, Zugangsdaten- und Befehlsaufzeichnung) laufen
nativ in einer Python-venv im Debian-LXC – **ohne Docker**, mit ca.
1 vCPU / 1–2 GB RAM / 8–10 GB Disk und unprivilegiertem Container.

**Sinnvoll? Bedingt ja – als Köder, Frühwarnsystem und Lernprojekt.**
Ehrliche Erwartung:

- Ein Honeypot fängt **keine** Einbrecher im echten LAN. Er zeigt nur, was
  Angreifer mit **den Ködern** machen. Für „wer ist in mein System
  eingedrungen" braucht es Logs/IDS auf den echten Diensten (CrowdSec,
  Fail2ban, Suricata, Wazuh & Co.).
- Über einen privaten Heimanschluss kommt überwiegend **Standard-Rauschen**:
  SSH-Bruteforce, Web-Scans, Massen-Bots. Gezielte Angriffe sind selten,
  solange keine auffälligen Dienste/Domains beworben werden.
- **ARTEX ist kein Botnetz.** Es ist ein autonomer, LLM-getriebener
  Pentest-Agent (AGPL-Fork von Autumn-27/ARTEX), den eine Person bewusst
  auf ein Ziel ansetzt. Laut Repo-Warnung gab es 2026 Meldungen, dass die
  Upstream-Software bei Datenschutzvorfällen in Südkorea missbraucht wurde.
  Trifft so ein Agent dein System, ist das also eher ein **gezielter**
  Test/Angriff als Zufall – der Honeypot kann ihn sichtbar machen.
  Die im ARTEX-Repo veröffentlichten Erkennungsmerkmale (u. a. User-Agents
  `artex-enrich/1.0`, `norma/0.4` und Verhaltensmuster) sind ein nützliches
  Bonus-Tagging, aber **kein Beweis**: Der Betreiber kann sie ändern, und
  `norma/` ist nicht ARTEX-exklusiv.
- Nutzen entsteht vor allem, wenn man die Köder **wirklich exponiert**
  (Portfreigabe) und die Alerts auch anschaut. Der Aufwand ist überschaubar,
  das Risiko wird durch Isolation (unprivileged LXC, eigenes Netz,
  Egress-Sperre, keine echten Dienste) klein gehalten.

**Empfehlung:** Kleine, hart isolierte Variante bauen (Stufe 1: OpenCanary +
Cowrie + Collector + ntfy/Apprise-Alert). Kein High-Interaction, kein Docker,
keine echten Zugangsdaten, kein Zugriff auf LAN-Ressourcen. Wer primär
Schutz will, ergänzt das um Log-Auswertung der echten Dienste; wer primär
breite Internet-Threat-Intel will, ist mit einem VPS/T-Pot besser bedient
(T-Pot ist für einen LXC zu schwer: Docker, ≥ 8 GB RAM).

---

## 2. Hintergrund: ARTEX und was davon für den Honeypot relevant ist

- **Was es ist:** Autonomes Penetration-Testing-System mit LLM-Multi-Agenten
  (Planer, Worker, Hauptagent), Go-Backend, PostgreSQL, MITM-Recording-Proxy.
  Betreiber geben ein Ziel vor; die Agenten zerlegen Ziele selbst, führen
  echte Tools aus und bauen Asset-/Exploration-Graphen auf.
- **Bedrohungsbild:** Kein selbstständiges Scannen des Internets. Gefährlich
  wird es, wenn jemand den Agenten auf deine öffentlichen Dienste ansetzt –
  dann verhält er sich wie ein ausdauernder, sich an Antworten anpassender
  Angreifer (Recon → Enumeration → Parameter-Probing → Auth-/Injection).
- **Netzwerk-Fingerprints (laut Defense-Guide/IoC-Liste):**
  - `artex-enrich/1.0` – Asset-Enrichment: kurze Verbindung, ein GET,
    keine Redirects, Keep-Alive aus, nur Titel lesen, Concurrency 4;
    Bursts über mehrere Assets sind ein starkes Indiz.
  - `norma/0.4` – WebFetch-Tool der Worker (norma-SDK); auch von anderen
    norma-basierten Tools nutzbar.
  - `artex-selfupdate` – Self-Updater (nur auf Betreiber-Hosts sichtbar).
  - Host-Indizien (Port 8787/8788, MITM-CA, PostgreSQL-Schema,
    Audit-Marker) spielen für einen externen Honeypot keine Rolle.
- **Verhaltens-Indizien (wichtiger als Signaturen):** zusammenhängende
  mehrstufige Session in kurzem Zeitfenster, an Antworten angepasste
  Requests statt Zufalls-Fuzzing, Fortsetzen trotz 401/403/429,
  Nachtstunden, Rotation weniger Quell-IPs.
- **Konsequenz für uns:** Honeypot-Tagging nur als **„ARTEX-Hinweis"**
  (Konfidenz niedrig/mittel) ausweisen, nie als Attribution. Immer auch
  UA-lose/generische Angriffe sauber erfassen.

---

## 3. Was der Honeypot kann – und was nicht

| Kann | Kann nicht |
|---|---|
| Angriffe auf die Köder-Dienste sehen und vollständig protokollieren | Angriffe auf echte Dienste erkennen (dafür Logs/IDS nötig) |
| Zugangsdaten-Versuche, Shell-Befehle, Uploads, HTTP-Pfade/Header sammeln | Angreifer „festhalten" oder bestrafen (kein Hackback!) |
| Frühwarnung bei Flut/neuen Angriffswellen, Alerts mit IP/ASN/Geo | gezielte Angriffe garantieren (Heim-IP = meist Rauschen) |
| ARTEX-Hinweise (UA + Verhalten) markieren | ARTEX zweifelsfrei identifizieren (UA änderbar) |
| Angreifer-TTPs und Payload-Hashes als Lern-/Blockgrundlage liefern | Malware analysieren/ausführen (Payloads werden nur gespeichert) |
| Als Ablenkung/Tripwire im Netz dienen | Einbruch in anderen Segmenten verhindern |

---

## 4. Architektur

```
 Internet / WAN
      │  Portfreigabe (FRITZ!Box) nur für Köder-Ports
      ▼
 Proxmox-Firewall / dediziertes VLAN bzw. Bridge (DMZ)
      ▼
 ┌───────────────────────────── LXC (unprivileged, Debian 12/13) ─────────────────────────────┐
 │                                                                                             │
 │  Cowrie (venv, systemd)          OpenCanary (venv, systemd)        optional: Web-Köder     │
 │  SSH/Telnet-Emulation            Low-Interaction: FTP, HTTP,       (kleine Fake-Admin-     │
 │  → Creds, Befehle, Uploads       MySQL, MSSQL, Redis, VNC, SMB …   Seite, z. B. /wp-login) │
 │         │                                  │                              │                 │
 │         └────────── JSON-Logs ─────────────┴──────────────────────────────┘                 │
 │                              ▼                                                              │
 │           honigwacht-collector (Python/FastAPI, systemd)                                    │
 │           • tailt + normalisiert Events  • SQLite (events, attacker, settings)              │
 │           • Dedupe/Rate-Limit            • Severity + ARTEX-Heuristik                       │
 │           • Retention (z. B. 30 Tage)    • optional GeoIP/ASN lokal (DB-IP Lite)            │
 │                    │                                   │                                    │
 │                    ▼                                   ▼                                    │
 │      honigwacht-ui (Port 8785, nur Admin)   Alert-Dispatcher (Apprise / ntfy / HA-Webhook)  │
 │      Live-Feed, Angreiferprofile,           sofort bei Creds/Commands, sonst Digest         │
 │      Statistiken, Filter, Export            (keine Alert-Flut)                              │
 └─────────────────────────────────────────────────────────────────────────────────────────────┘
```

### Komponenten

| Komponente | Aufgabe | Ports (Beispiel, konfigurierbar) |
|---|---|---|
| **Cowrie** (venv) | SSH-/Telnet-Honeypot mit emuliertem Dateisystem: Login-Versuche, Shell-Befehle, Session-Replay, hochgeladene Dateien (nur speichern, nie ausführen) | 22 (SSH), 23 (Telnet) – oder WAN-Forward 22→CT:2222 |
| **OpenCanary** (venv) | Low-Interaction-Köder für viele Protokolle; meldet Verbindungen + Credentials + HTTP-Requests | z. B. 21 (FTP), 80 (HTTP), 445 (SMB, braucht Samba), 1433 (MSSQL), 3306 (MySQL), 5900 (VNC), 6379 (Redis); SSH/Telnet dort deaktiviert, weil Cowrie zuständig ist |
| **Collector** | JSON-Logs von Cowrie/OpenCanary einlesen, normalisieren, in SQLite schreiben, Severity, Dedupe, ARTEX-Tagging, Retention | interner Dienst |
| **UI** | FastAPI + React/Vite (oder leichtgewichtige eingebettete Seite – offen, s. § 8) mit Login; Live-Feed, Filter, Täterprofile, Statistiken, Export | 8785, nur aus Admin-Netz/VPN |
| **Dispatcher** | Apprise (ntfy, Telegram, E-Mail, Home-Assistant-Webhook, Gotify …) mit Queue, Batch/Digest, Rate-Limit | ausgehend |

**Ressourcen:** 1 vCPU, 1–2 GB RAM, 8–10 GB Disk (Payloads/Logs), unprivilegierter
LXC, Debian-12/13-Template, keine Docker-Abhängigkeit. Kein Admin-SSH im
Container: Verwaltung über `pct enter` auf dem Host bzw. UI.

### Beispiel-Event (normalisiert)

```json
{
  "ts": "2026-12-17T14:22:11Z",
  "source_ip": "203.0.113.7",
  "service": "ssh",
  "port": 22,
  "action": "login_attempt",
  "username": "root",
  "password": "admin123",
  "session_id": "4f2a…",
  "client": "SSH-2.0-Go",
  "artex_lead": false,
  "severity": "medium",
  "raw_ref": "cowrie.json"
}
```

### Beispiel-Alert

```
🕵️ HonigWacht · SSH-Login-Versuch
IP:     203.0.113.7 (NL · AS12345 · host.example)
Zeit:   2026-12-17 15:22:11 CET
Was:    root / admin123 (Session 4f2a…, SSH-Client: SSH-2.0-Go)
Hinweis: – (kein ARTEX-Muster)
```

---

## 5. Erkennung & Benachrichtigung (wer/was)

**„Wer":** Quell-IP, optional Reverse-DNS, Geo/ASN – **lokal** über
DB-IP-Lite/GeoLite-Datenbank, keine Anfrage pro Angreifer an Dritte
(Datenschutz, kein Leak der Angreifer-IP an Drittdienste). Keine
unzuverlässigen Community-Blocklisten übernehmen.

**„Was":** Dienst/Port, Aktion (Scan, Login-Versuch, Befehl, Upload,
HTTP-Request, Shell-Session), Credentials, Befehle, HTTP-Methode/Pfad/
User-Agent, Payload-Hash (SHA-256), Session-ID, Rohtext-Referenz.

**Alert-Politik gegen Flut:**

- **Sofort:** erfolgreicher/interaktiver Shell-Login (Cowrie), ausgeführte
  Befehle, Datei-Upload/-Download, neue Technik.
- **Digest (z. B. alle 5–15 min):** Brute-Force- und Scan-Wellen,
  gruppiert pro IP + Dienst.
- **Täglich:** Zusammenfassung, Top-IPs, neue Credentials-Muster.
- Dedupe/Rate-Limit: max. 1 Sofort-Alert pro IP+Dienst pro Zeitfenster;
  Stummschaltung bei Sturm; konfigurierbar.

**ARTEX-Heuristik (nur Hinweis, nie Gewissheit):**

1. User-Agent enthält `artex-enrich/` oder `norma/` (Prefix-Match).
2. Verhaltens-Korrelation: dieselbe IP/kleine IP-Gruppe trifft in kurzem
   Fenster mehrere Köder-Dienste/Pfade, wiederholt mit angepassten Requests,
   trotz 401/403/429, ggf. nachts.
3. Ergebnis als `artex_lead: true` + Konfidenz `low|medium`, im UI filterbar
   und im Alert als „ARTEX-Hinweis (kein Beweis)" ausgewiesen.

---

## 6. Sicherheit, Isolation, Recht

Der LXC ist absichtlich **im Internet erreichbar** – deshalb gilt:

- **Unprivileged LXC**, schlankes Debian, AppArmor aktiv, kein Docker,
  keine Host-Mounts, keine Proxmox-API-Tokens, keine SSH-Keys, kein
  echtes SSH-Passwort (Admin nur über `pct enter`/UI).
- **Netz-Isolation:** eigenes Bridge/VLAN bzw. Proxmox-SDN mit **keinem
  Route-Zugang zum LAN** (10.120.1.0/24). Falls das mit der FRITZ!Box als
  Router nicht geht: CT im LAN belassen, aber Proxmox-Firewall-Regeln:
  - `in`: nur Köder-Ports von WAN (per Portfreigabe) + UI-Port nur von
    Admin-IP/VPN;
  - `out`: default deny; nur NTP/DNS, Paketquellen und **ein** Alert-Ziel
    (z. B. Apprise-LXC:8789 oder ntfy/HA-Endpoint) erlauben;
  - kein Zugriff auf NAS, HA, Datenbanken, andere CTs.
- **Kein High-Interaction:** OpenCanary/Cowrie sind Emulatoren und geben
  keine echte Shell. Payloads werden nur gespeichert (nie ausgeführt) und
  nach Retention gelöscht; Quarantäne-Verzeichnis ohne Ausführungsrecht.
  Server-LXC statt VM ist für Low/Medium-Interaction vertretbar; wer
  High-Interaction (echte VMs/QEMU, Proxy-Modus) will, braucht eine VM.
- **Keine Gegenwehr:** kein Hackback, kein aktives Scannen, kein
  Ausnutzen von Gegenlücken; nur protokollieren und (lokal) blockieren.
- **Datenschutz/Recht (keine Rechtsberatung):** Loggen von Angreifer-IPs
  und -Versuchen zum Zweck der Netzsicherheit ist regelmäßig über
  berechtigtes Interesse (Art. 6 Abs. 1 lit. f DSGVO) und ggf. § 32 BDSG
  / § 25 Abs. 2 TDDDG argumentierbar. Datenminimierung, Zugriffsschutz,
  feste Löschfrist (z. B. 30 Tage), keine Veröffentlichung von Rohdaten.
  Keine Köder, die Unbeteiligte zu Straftaten verleiten (keine echten
  Zugänge, keine „Lockvogel"-Daten Dritter).
- **Hinweis:** Portfreigaben im Heimrouter erhöhen die Angriffsfläche für
  genau dieses Segment – deshalb Isolation + Egress-Sperre + Updates.

---

## 7. Sinnvolle Alternativen / Ergänzungen

| Ziel | Besser geeignet |
|---|---|
| Einbrüche in eigene Dienste erkennen & blocken | CrowdSec/Fail2ban auf echten Diensten, Suricata/Wazuh/Zeek, zentrale Logs |
| Datei-/URL-Zugriff als Falle (intern) | Canarytokens / Tripwire-Dateien |
| Breite Internet-Threat-Intel (viele Angreifer) | T-Pot auf VPS/VM (Docker, ≥ 8 GB RAM) – nicht als LXC |
| Lernen/Spielwiese + Frühwarnung mit Ködern | **HonigWacht als LXC** (dieses Konzept) |
| Gezielte LLM-Agenten wie ARTEX sichtbar machen | HonigWacht-Tagging **plus** Verhaltens-/Logkorrelation; ARTEX-Sigma/Suricata-Regeln auf echten Systemen |

---

## 8. Vorgeschlagene Umsetzung in Stufen

**Stufe 1 – MVP (Kern)**
- Einzeiler-Installer im Stil der anderen Proxmox-Projekte:
  `install/honigwacht.sh` legt unprivilegierten LXC an (Debian 12/13,
  1 vCPU, 2 GB RAM, 8 GB Disk, Thin-Pool bevorzugt), richtet venvs +
  systemd-Units für OpenCanary, Cowrie und Collector ein, konfiguriert
  Ports/Logs und aktiviert `honigwacht-collector`.
- SQLite-Schema + Parser für Cowrie-JSON und OpenCanary-JSON, Dedupe,
  Severity, Retention.
- Alert-Versand per Apprise/ntfy/HA-Webhook (konfigurierbar über
  `/etc/honigwacht/config.yaml`), Test-Alert beim Install.
- `/health`-Endpoint, Installer-Ausgabe mit CT-ID, IP, Ports, nächsten
  Schritten (Router-Portfreigabe, Firewall-Empfehlung).
- Harness/Trockentests mit Beispiel-Logs (wie bei den anderen Projekten):
  Parser, Dedupe, ARTEX-Prefix-Test, Retention.

**Stufe 2 – Oberfläche & Komfort**
- FastAPI + React/Vite: Live-Feed, Filter (Dienst, IP, ARTEX-Hinweis,
  Zeitraum), Angreiferprofil, Top-Listen, Session-Replay-Link (Cowrie),
  CSV-/Blocklisten-Export (fail2ban/nftables), Login.
- Einstellungen (Retention, Alert-Kanäle, Schwellen) in der UI.

**Stufe 3 – Ausbau**
- ARTEX-Verhaltenskorrelation (Multi-Dienst-Bursts, Zeitfenster),
  optionale lokale GeoIP/ASN-Datenbank.
- Home-Assistant-Webhook/Sensor, Digest per E-Mail, optional Suricata-/
  CrowdSec-Export.
- Weitere Köder (Fake-Adminpanel mit Standard-Pfaden wie `/.env`,
  `/wp-login.php`, `/admin`), optionaler LAN-Köder.

**Offene Entscheidungen für Phil**
1. Name: **HonigWacht** oder einfacher „Honeypot-Proxmox"?
2. Welche WAN-Ports freigeben? (Empfehlung Stufe 1: SSH 22→Cowrie,
   HTTP 80, optional 21/23/3306/6379 – nur was man wirklich will.)
3. Netz-Isolation: vorhandenes VLAN/SDN nutzen oder Proxmox-Firewall im
   LAN? Welche Admin-IP darf an die UI?
4. Alert-Kanal: ntfy, Apprise-Hub (vorhanden), Home Assistant, E-Mail?
5. UI-Aufwand: React/Vite (wie andere Projekte) oder minimales
   eingebettetes HTML?
6. Retention: 30 Tage? Payload-Aufbewahrung kürzer (z. B. 7 Tage)?
7. Nur WAN-Köder oder zusätzlich LAN-Köder?

---

## 9. Quellen

- ARTEX (jiwoochris/artex-global): README, `docs/defense-en.md`,
  `detections/indicators/artex_indicators.csv` – u. a. UAs `artex-enrich/1.0`,
  `norma/0.4`, `artex-selfupdate`, Verhaltens-/Korrelationshinweise,
  Warnung vor unautorisiertem Einsatz und Meldungen zu Missbrauch.
- OpenCanary (thinkst/opencanary): Low-Interaction-Multiprotokoll-Honeypot,
  Python 3.10+, pip/uv, sehr geringe Ressourcen, Alerts über konfigurierbare
  Handler.
- Cowrie (cowrie/cowrie): SSH-/Telnet-Honeypot (Shell-Emulation,
  Proxy-/LLM-Modus), JSON-Logs (`var/log/cowrie/cowrie.json`), Downloads,
  Python 3.11+, venv-Installation möglich.
