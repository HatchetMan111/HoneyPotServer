import { useEffect, useState } from "react";
import { api } from "../api.js";
import { actionLabel, fmtDateTime } from "../format.js";
import { ArtexBadge, SeverityBadge } from "./ui.jsx";

function prettyRaw(raw) {
  if (!raw) return "";
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

export default function EventDetail({ eventId, onClose }) {
  const [event, setEvent] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => {
    let alive = true;
    setEvent(null);
    setError("");
    api(`/api/events/${eventId}`)
      .then((data) => {
        if (alive) setEvent(data);
      })
      .catch((err) => {
        if (alive) setError(err.message || "Ereignis konnte nicht geladen werden.");
      });
    return () => {
      alive = false;
    };
  }, [eventId]);

  useEffect(() => {
    const onKey = (ev) => {
      if (ev.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const rows = event
    ? [
        ["Zeit", fmtDateTime(event.ts)],
        ["Quell-IP", event.source_port ? `${event.source_ip}:${event.source_port}` : event.source_ip],
        ["Dienst", event.dest_port ? `${event.service} (Port ${event.dest_port})` : event.service],
        ["Aktion", `${actionLabel(event.action)} (${event.action})`],
        ["Meldung", event.message],
        ["Benutzer", event.username],
        ["Passwort", event.password],
        ["Befehl", event.command],
        ["URL", event.url],
        ["User-Agent", event.user_agent],
        ["Session", event.session_id],
        ["Client", event.client],
        ["Payload-SHA-256", event.payload_hash],
        ["Payload-Pfad", event.payload_path],
        ["ARTEX-Hinweis", event.artex_lead ? event.artex_reason || "Muster erkannt" : null],
      ].filter(([, value]) => value !== null && value !== undefined && value !== "")
    : [];

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" onClick={(ev) => ev.stopPropagation()}>
        <header className="modal-head">
          <div>
            <h2>Ereignis #{eventId}</h2>
            {event && (
              <div className="badge-row">
                <SeverityBadge severity={event.severity} />
                {event.artex_lead && <ArtexBadge reason={event.artex_reason} />}
              </div>
            )}
          </div>
          <button className="icon-btn" onClick={onClose} aria-label="Schließen">
            ✕
          </button>
        </header>
        {error && <div className="banner error">{error}</div>}
        {!event && !error && <p className="muted">Lade Ereignis …</p>}
        {event && (
          <div className="modal-body">
            <dl className="detail-grid">
              {rows.map(([label, value]) => (
                <div className="detail-row" key={label}>
                  <dt>{label}</dt>
                  <dd>{String(value)}</dd>
                </div>
              ))}
            </dl>
            <details className="raw-block" open={false}>
              <summary>Rohdaten (JSON)</summary>
              <pre>{prettyRaw(event.raw)}</pre>
            </details>
          </div>
        )}
      </div>
    </div>
  );
}
