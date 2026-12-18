import { useEffect, useState } from "react";
import { api, apiDownload } from "../api.js";
import { actionLabel, detailText, fmtDateTime, fmtTime, severityLabel } from "../format.js";
import EventDetail from "./EventDetail.jsx";
import { ArtexBadge, Empty, ErrorBanner, Panel, SeverityBadge } from "./ui.jsx";

const LIMIT = 50;
const PROFILE_EVENT_LIMIT = 100;

export default function Attackers() {
  const [data, setData] = useState({ items: [], total: 0 });
  const [offset, setOffset] = useState(0);
  const [error, setError] = useState("");
  const [profile, setProfile] = useState(null);
  const [profileError, setProfileError] = useState("");
  const [profileLoadingMore, setProfileLoadingMore] = useState(false);
  const [selectedEvent, setSelectedEvent] = useState(null);
  const [minEvents, setMinEvents] = useState(1);

  useEffect(() => {
    let alive = true;
    const load = () => {
      api(`/api/attackers?limit=${LIMIT}&offset=${offset}`)
        .then((result) => {
          if (!alive) return;
          setData(result);
          setError("");
        })
        .catch((err) => {
          if (alive) setError(err.message || "Angreifer konnten nicht geladen werden.");
        });
    };
    load();
    const timer = setInterval(load, 5000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [offset]);

  async function openProfile(ip) {
    setProfileError("");
    setProfileLoadingMore(false);
    try {
      const result = await api(
        `/api/attackers/${encodeURIComponent(ip)}?event_limit=${PROFILE_EVENT_LIMIT}&event_offset=0`
      );
      setProfile(result);
    } catch (err) {
      setProfileError(err.message || "Profil konnte nicht geladen werden.");
    }
  }

  async function loadMoreProfileEvents() {
    if (!profile || profileLoadingMore) return;
    setProfileError("");
    setProfileLoadingMore(true);
    try {
      const result = await api(
        `/api/attackers/${encodeURIComponent(profile.ip)}?event_limit=${PROFILE_EVENT_LIMIT}&event_offset=${profile.events.length}`
      );
      setProfile((prev) =>
        prev ? { ...result, events: [...prev.events, ...result.events] } : result
      );
    } catch (err) {
      setProfileError(err.message || "Weitere Ereignisse konnten nicht geladen werden.");
    } finally {
      setProfileLoadingMore(false);
    }
  }

  async function exportIps() {
    try {
      await apiDownload(`/api/export/ips.txt?min_events=${minEvents}`, "honeypot-attacker-ips.txt");
    } catch (err) {
      setError(err.message || "Export fehlgeschlagen.");
    }
  }

  const maxService = profile
    ? Math.max(1, ...profile.services.map((item) => item.count))
    : 1;

  return (
    <div className="stack">
      <ErrorBanner message={error} />
      <ErrorBanner message={profileError} />
      <Panel
        title="Angreifer"
        subtitle={`${data.total} eindeutige Quell-IPs`}
        actions={
          <>
            <select
              className="compact"
              value={minEvents}
              onChange={(event) => setMinEvents(Number(event.target.value))}
              title="Mindestanzahl Ereignisse für IP-Export"
            >
              <option value={1}>ab 1 Ereignis</option>
              <option value={2}>ab 2 Ereignissen</option>
              <option value={5}>ab 5 Ereignissen</option>
              <option value={10}>ab 10 Ereignissen</option>
              <option value={25}>ab 25 Ereignissen</option>
            </select>
            <button className="btn ghost small" onClick={exportIps}>
              ⭳ IP-Liste
            </button>
          </>
        }
      >
        {data.items.length === 0 ? (
          <Empty>Noch keine Angreifer erfasst.</Empty>
        ) : (
          <div className="table-wrap">
            <table className="clickable">
              <thead>
                <tr>
                  <th>Quell-IP</th>
                  <th>Ereignisse</th>
                  <th>Dienste</th>
                  <th>Schwere</th>
                  <th>ARTEX</th>
                  <th>Zuletzt</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((attacker) => (
                  <tr key={attacker.source_ip} onClick={() => openProfile(attacker.source_ip)}>
                    <td className="mono nowrap">{attacker.source_ip}</td>
                    <td>{attacker.events}</td>
                    <td className="truncate" title={attacker.services.join(", ")}>
                      {attacker.services.map((service) => (
                        <span className="svc" key={service}>
                          {service}
                        </span>
                      ))}
                    </td>
                    <td>
                      <SeverityBadge severity={severityLabel(attacker.severity_rank)} />
                    </td>
                    <td>
                      {attacker.artex_leads > 0 ? (
                        <ArtexBadge reason={`${attacker.artex_leads} Ereignisse markiert`} />
                      ) : (
                        <span className="muted">–</span>
                      )}
                    </td>
                    <td className="nowrap">{fmtTime(attacker.last_seen)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {data.total > 0 && (
          <div className="pager">
            <button
              className="btn ghost small"
              disabled={offset === 0}
              onClick={() => setOffset(Math.max(0, offset - LIMIT))}
            >
              ← Zurück
            </button>
            <span className="muted small">
              Seite {Math.floor(offset / LIMIT) + 1} von{" "}
              {Math.max(1, Math.ceil(data.total / LIMIT))} · {data.total} IPs
            </span>
            <button
              className="btn ghost small"
              disabled={offset + LIMIT >= data.total}
              onClick={() => setOffset(offset + LIMIT)}
            >
              Weiter →
            </button>
          </div>
        )}
      </Panel>

      {profile && (
        <div className="modal-backdrop" onClick={() => setProfile(null)}>
          <div className="modal wide" onClick={(event) => event.stopPropagation()}>
            <header className="modal-head">
              <div>
                <h2 className="mono">{profile.ip}</h2>
                <p className="muted small">
                  {fmtDateTime(profile.summary.first_seen)} – {fmtDateTime(profile.summary.last_seen)}
                </p>
              </div>
              <button className="icon-btn" onClick={() => setProfile(null)} aria-label="Schließen">
                ✕
              </button>
            </header>
            <div className="modal-body">
              <div className="stats-grid small">
                <div className="stat-card">
                  <div className="stat-value">{profile.summary.events}</div>
                  <div className="stat-label">Ereignisse</div>
                </div>
                <div className="stat-card accent-teal">
                  <div className="stat-value">{profile.summary.artex_leads}</div>
                  <div className="stat-label">ARTEX-Hinweise</div>
                </div>
                <div className="stat-card">
                  <div className="stat-value">{profile.services.length}</div>
                  <div className="stat-label">Dienste</div>
                </div>
                <div className="stat-card accent-amber">
                  <div className="stat-value">
                    <SeverityBadge severity={severityLabel(profile.summary.severity_rank)} />
                  </div>
                  <div className="stat-label">Höchste Schwere</div>
                </div>
              </div>

              <div className="grid-2">
                <div>
                  <h3>Dienste</h3>
                  <div className="bar-list">
                    {profile.services.map((item) => (
                      <div className="bar-row" key={item.service}>
                        <div className="bar-label">
                          <span className="mono">{item.service}</span>
                          <span className="muted">{item.count}</span>
                        </div>
                        <div className="bar-track">
                          <div
                            className="bar-fill"
                            style={{ width: `${(item.count / maxService) * 100}%` }}
                          />
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
                <div>
                  <h3>Top-Benutzernamen</h3>
                  {profile.top_usernames.length === 0 ? (
                    <p className="muted small">Keine Benutzernamen protokolliert.</p>
                  ) : (
                    <ul className="plain-list">
                      {profile.top_usernames.map((item) => (
                        <li key={item.username}>
                          <span className="mono">{item.username}</span>
                          <span className="muted">{item.count}×</span>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>

              <h3>Ereignisse dieses Angreifers ({profile.events_total})</h3>
              <div className="table-wrap">
                <table className="clickable">
                  <thead>
                    <tr>
                      <th>Zeit</th>
                      <th>Dienst</th>
                      <th>Aktion</th>
                      <th>Schwere</th>
                      <th>Details</th>
                      <th>ARTEX</th>
                    </tr>
                  </thead>
                  <tbody>
                    {profile.events.map((item) => (
                      <tr key={item.id} onClick={() => setSelectedEvent(item.id)}>
                        <td className="nowrap">{fmtTime(item.ts)}</td>
                        <td>
                          <span className="svc">{item.service}</span>
                        </td>
                        <td className="nowrap">{actionLabel(item.action)}</td>
                        <td>
                          <SeverityBadge severity={item.severity} />
                        </td>
                        <td className="truncate" title={detailText(item)}>
                          {detailText(item)}
                        </td>
                        <td>{item.artex_lead ? <ArtexBadge reason={item.artex_reason} /> : <span className="muted">–</span>}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {profile.events_truncated && (
                <div className="pager">
                  <span className="muted small">
                    {profile.events.length} von {profile.events_total} Ereignissen geladen
                  </span>
                  <button
                    className="btn ghost small"
                    disabled={profileLoadingMore}
                    onClick={loadMoreProfileEvents}
                  >
                    {profileLoadingMore ? "Lade …" : "Weitere laden"}
                  </button>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {selectedEvent && <EventDetail eventId={selectedEvent} onClose={() => setSelectedEvent(null)} />}
    </div>
  );
}
