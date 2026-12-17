import { useEffect, useState } from "react";
import { api } from "../api.js";
import { fmtDateTime } from "../format.js";
import { ErrorBanner, Panel } from "./ui.jsx";

function fromSettings(settings) {
  return {
    alert_enabled: Boolean(settings.alert_enabled),
    alert_urls: (settings.alert_urls || []).join("\n"),
    instant_severity: settings.instant_severity || "high",
    digest_enabled: Boolean(settings.digest_enabled),
    digest_interval_minutes: settings.digest_interval_minutes ?? 10,
    retention_days: settings.retention_days ?? 30,
    payload_retention_days: settings.payload_retention_days ?? 7,
  };
}

export default function Settings() {
  const [form, setForm] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [testResult, setTestResult] = useState(null);
  const [busy, setBusy] = useState(false);

  async function loadLog() {
    try {
      const result = await api("/api/alert-log");
      setAlerts(result.items || []);
    } catch (err) {
      setError(err.message || "Alarm-Protokoll konnte nicht geladen werden.");
    }
  }

  useEffect(() => {
    let alive = true;
    api("/api/settings")
      .then((settings) => {
        if (alive) setForm(fromSettings(settings));
      })
      .catch((err) => {
        if (alive) setError(err.message || "Einstellungen konnten nicht geladen werden.");
      });
    loadLog();
    return () => {
      alive = false;
    };
  }, []);

  function setField(key, value) {
    setForm((prev) => ({ ...prev, [key]: value }));
    setMessage("");
  }

  async function save() {
    if (!form) return;
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const payload = {
        alert_enabled: form.alert_enabled,
        alert_urls: form.alert_urls
          .split(/\r?\n/)
          .map((line) => line.trim())
          .filter(Boolean),
        instant_severity: form.instant_severity,
        digest_enabled: form.digest_enabled,
        digest_interval_minutes: Number(form.digest_interval_minutes),
        retention_days: Number(form.retention_days),
        payload_retention_days: Number(form.payload_retention_days),
      };
      const saved = await api("/api/settings", {
        method: "PUT",
        body: JSON.stringify(payload),
      });
      setForm(fromSettings(saved));
      setMessage("Einstellungen gespeichert.");
      await loadLog();
    } catch (err) {
      setError(err.message || "Speichern fehlgeschlagen.");
    } finally {
      setBusy(false);
    }
  }

  async function sendTest() {
    setBusy(true);
    setError("");
    setTestResult(null);
    try {
      const result = await api("/api/settings/test-alert", {
        method: "POST",
        body: JSON.stringify({}),
      });
      setTestResult(result);
      await loadLog();
    } catch (err) {
      setError(err.message || "Testalarm fehlgeschlagen.");
    } finally {
      setBusy(false);
    }
  }

  if (!form) {
    return (
      <div className="stack">
        <ErrorBanner message={error} />
        {!error && <p className="muted">Lade Einstellungen …</p>}
      </div>
    );
  }

  return (
    <div className="stack">
      <ErrorBanner message={error} />
      {message && <div className="banner success">{message}</div>}

      <Panel
        title="Benachrichtigungen"
        subtitle="Apprise-URLs – eine pro Zeile (ntfy, Telegram, E-Mail, Gotify, Discord, Webhook …)"
        actions={
          <>
            <button className="btn ghost small" onClick={sendTest} disabled={busy}>
              Testalarm senden
            </button>
            <button className="btn primary small" onClick={save} disabled={busy}>
              Speichern
            </button>
          </>
        }
      >
        <label className="check">
          <input
            type="checkbox"
            checked={form.alert_enabled}
            onChange={(event) => setField("alert_enabled", event.target.checked)}
          />
          Alarme aktiv
        </label>

        <label className="field">
          <span>Alert-URLs (Apprise)</span>
          <textarea
            rows={4}
            spellCheck={false}
            placeholder={"ntfy://ntfy.sh/mein-geheimes-thema\njson://192.168.1.20:8123/webhook"}
            value={form.alert_urls}
            onChange={(event) => setField("alert_urls", event.target.value)}
          />
        </label>
        <p className="hint">
          Jede Zeile ist eine eigenständige Apprise-URL. Tokens und Pfade werden nur maskiert
          protokolliert. Beispiel ntfy: <code>ntfy://ntfy.sh/dein-thema</code> · E-Mail:{" "}
          <code>mailto://user:pass@gmail.com</code>
        </p>

        <div className="form-grid">
          <label className="field">
            <span>Sofortalarm ab Schwere</span>
            <select
              value={form.instant_severity}
              onChange={(event) => setField("instant_severity", event.target.value)}
            >
              <option value="high">high – nur Shell-Logins, Befehle, Uploads</option>
              <option value="medium">medium – auch Login-Versuche</option>
              <option value="low">low – alles sofort</option>
            </select>
          </label>
          <label className="field">
            <span>Digest-Intervall (Minuten)</span>
            <input
              type="number"
              min={1}
              max={1440}
              value={form.digest_interval_minutes}
              onChange={(event) => setField("digest_interval_minutes", event.target.value)}
            />
          </label>
          <label className="check">
            <input
              type="checkbox"
              checked={form.digest_enabled}
              onChange={(event) => setField("digest_enabled", event.target.checked)}
            />
            Digest für leichtere Ereignisse senden
          </label>
        </div>

        {testResult && (
          <div className={`banner ${testResult.ok ? "success" : "error"}`}>
            {testResult.ok ? "Testalarm zugestellt." : testResult.message || "Testalarm fehlgeschlagen."}
            <ul className="result-list">
              {(testResult.results || []).map((item, index) => (
                <li key={index}>
                  {item.ok ? "✓" : "✗"} {item.target}
                  {item.error ? ` – ${item.error}` : ""}
                </li>
              ))}
            </ul>
          </div>
        )}
      </Panel>

      <Panel title="Aufbewahrung" subtitle="Alte Daten werden automatisch bereinigt">
        <div className="form-grid">
          <label className="field">
            <span>Ereignisse &amp; Alarm-Protokoll (Tage)</span>
            <input
              type="number"
              min={1}
              max={3650}
              value={form.retention_days}
              onChange={(event) => setField("retention_days", event.target.value)}
            />
          </label>
          <label className="field">
            <span>Heruntergeladene Payloads (Tage)</span>
            <input
              type="number"
              min={1}
              max={3650}
              value={form.payload_retention_days}
              onChange={(event) => setField("payload_retention_days", event.target.value)}
            />
          </label>
        </div>
        <p className="hint">
          Payloads werden nie ausgeführt. Löschung erfolgt stündlich im Collector; für die
          meisten Setups sind 30 Tage Events und 7 Tage Payloads sinnvoll.
        </p>
      </Panel>

      <Panel title="Letzte Alarme" subtitle="Was wurde wann wohin gemeldet?">
        {alerts.length === 0 ? (
          <p className="muted small">Noch keine Alarme ausgelöst.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Zeit</th>
                  <th>Art</th>
                  <th>Titel</th>
                  <th>Zustellung</th>
                  <th>Ziele</th>
                </tr>
              </thead>
              <tbody>
                {alerts.map((item) => (
                  <tr key={item.id}>
                    <td className="nowrap">{fmtDateTime(item.ts)}</td>
                    <td>{item.kind}</td>
                    <td className="truncate" title={item.title}>
                      {item.title}
                    </td>
                    <td>{item.ok ? "✓" : "✗"}</td>
                    <td className="mono small truncate">{(item.targets || []).join(", ")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <Panel title="Sicherheit &amp; Betrieb" subtitle="Wichtig, weil der Container exponiert ist">
        <div className="security-notes">
          <p>
            <strong>UI-Passwort ändern:</strong>{" "}
            <code>pct exec &lt;CTID&gt; -- nano /opt/honeypot-server/.env.runtime</code>{" "}
            (Wert <code>HONEYPOT_UI_PASSWORD=…</code>), danach{" "}
            <code>systemctl restart honeypot-server</code>. Die UI darf niemals ins Internet
            freigegeben werden – nur LAN/VPN.
          </p>
          <p>
            <strong>Köder-Ports:</strong> Cowrie lauscht auf 22 (SSH) und 23 (Telnet), OpenCanary auf
            21 (FTP), 80/443 (HTTP/HTTPS), 1433 (MSSQL), 3306 (MySQL), 3389 (RDP), 5900 (VNC),
            6379 (Redis), 27017 (MongoDB). Nur die gewünschten Ports im Router auf die CT-IP
            weiterleiten.
          </p>
          <p>
            <strong>Isolation:</strong> Keine echten Zugangsdaten im Container, kein Zugriff auf
            LAN-Ressourcen (Egress-Sperre per Proxmox-Firewall), keine Payloads ausführen, kein
            Hackback. Siehe README-Abschnitt „Sicherheit“.
          </p>
        </div>
      </Panel>
    </div>
  );
}
