import { useState } from "react";
import { api, setToken } from "../api.js";

export default function Login({ onLogin }) {
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(event) {
    event.preventDefault();
    if (!password) {
      setError("Bitte Passwort eingeben.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      const result = await api("/api/login", {
        method: "POST",
        body: JSON.stringify({ password }),
      });
      setToken(result.token);
      onLogin();
    } catch (err) {
      setError(err.message || "Anmeldung fehlgeschlagen.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login-page">
      <form className="login-card" onSubmit={submit}>
        <div className="login-mark">⬡</div>
        <h1>HoneyPotServer</h1>
        <p className="muted">HonigWacht · Köder, Angreifer-Profile und Alarmierung</p>
        <label className="field">
          <span>UI-Passwort</span>
          <input
            type="password"
            autoFocus
            autoComplete="current-password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            placeholder="Passwort aus .env.runtime"
          />
        </label>
        {error && <div className="banner error">{error}</div>}
        <button className="btn primary wide" type="submit" disabled={busy}>
          {busy ? "Prüfe …" : "Anmelden"}
        </button>
        <p className="hint">
          Passwort vergessen? Im Container:{" "}
          <code>grep HONEYPOT_UI_PASSWORD /opt/honeypot-server/.env.runtime</code>
        </p>
      </form>
    </div>
  );
}
