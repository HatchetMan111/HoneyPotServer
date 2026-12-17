import { useEffect, useState } from "react";
import { api, getToken, setToken } from "./api.js";
import Attackers from "./components/Attackers.jsx";
import Events from "./components/Events.jsx";
import Login from "./components/Login.jsx";
import Overview from "./components/Overview.jsx";
import Settings from "./components/Settings.jsx";

const TABS = [
  { id: "overview", label: "Übersicht", icon: "◎", hint: "Angreifer, Dienste und Aktivität auf einen Blick" },
  { id: "events", label: "Ereignisse", icon: "≣", hint: "Alle Köder-Treffer mit Suche, Filtern und CSV-Export" },
  { id: "attackers", label: "Angreifer", icon: "◉", hint: "Quell-IPs, Profile, Top-Benutzernamen und IP-Export" },
  { id: "settings", label: "Einstellungen", icon: "⚙", hint: "Alerts, Aufbewahrung und Sicherheitshinweise" },
];

export default function App() {
  const [authed, setAuthed] = useState(() => Boolean(getToken()));
  const [tab, setTab] = useState("overview");

  useEffect(() => {
    const handler = () => setAuthed(false);
    window.addEventListener("hp-unauthorized", handler);
    return () => window.removeEventListener("hp-unauthorized", handler);
  }, []);

  useEffect(() => {
    if (!authed) return;
    api("/api/me").catch(() => {
      /* 401 wird zentral behandelt */
    });
  }, [authed]);

  if (!authed) {
    return (
      <Login
        onLogin={() => {
          setAuthed(true);
          setTab("overview");
        }}
      />
    );
  }

  const active = TABS.find((item) => item.id === tab) || TABS[0];

  async function logout() {
    try {
      await api("/api/logout", { method: "POST" });
    } catch {
      /* egal */
    }
    setToken("");
    setAuthed(false);
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">⬡</div>
          <div>
            <div className="brand-name">HoneyPotServer</div>
            <div className="brand-sub">HonigWacht</div>
          </div>
        </div>
        <nav className="nav">
          {TABS.map((item) => (
            <button
              key={item.id}
              className={`nav-btn ${tab === item.id ? "active" : ""}`}
              onClick={() => setTab(item.id)}
            >
              <span className="nav-icon">{item.icon}</span>
              {item.label}
            </button>
          ))}
        </nav>
        <div className="sidebar-foot">
          <div className="sensor-state">
            <span className="dot" />
            Honeypot-Sensor
          </div>
          <button className="btn ghost small wide" onClick={logout}>
            Abmelden
          </button>
        </div>
      </aside>

      <main className="main">
        <header className="topbar">
          <div>
            <h1>{active.label}</h1>
            <p className="muted small">{active.hint}</p>
          </div>
        </header>
        <div className="content">
          {tab === "overview" && <Overview />}
          {tab === "events" && <Events />}
          {tab === "attackers" && <Attackers />}
          {tab === "settings" && <Settings />}
        </div>
      </main>
    </div>
  );
}
