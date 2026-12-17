import { useEffect, useState } from "react";
import { api } from "../api.js";
import { actionLabel, detailText, fmtTime, severityLabel } from "../format.js";
import EventDetail from "./EventDetail.jsx";
import { ArtexBadge, Empty, ErrorBanner, Panel, SeverityBadge } from "./ui.jsx";

function StatCard({ label, value, hint, accent }) {
  return (
    <div className={`stat-card ${accent || ""}`}>
      <div className="stat-value">{value}</div>
      <div className="stat-label">{label}</div>
      {hint && <div className="stat-hint">{hint}</div>}
    </div>
  );
}

export default function Overview() {
  const [stats, setStats] = useState(null);
  const [error, setError] = useState("");
  const [selected, setSelected] = useState(null);

  useEffect(() => {
    let alive = true;
    const load = () => {
      api("/api/stats")
        .then((data) => {
          if (!alive) return;
          setStats(data);
          setError("");
        })
        .catch((err) => {
          if (alive) setError(err.message || "Statistik konnte nicht geladen werden.");
        });
    };
    load();
    const timer = setInterval(load, 5000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, []);

  if (error && !stats) return <ErrorBanner message={error} />;
  if (!stats) return <p className="muted">Lade Übersicht …</p>;

  const maxService = Math.max(1, ...stats.services_24h.map((item) => item.count));
  const maxTimeline = Math.max(1, ...stats.timeline.map((item) => item.count));
  const timelineSum = stats.timeline.reduce((sum, item) => sum + item.count, 0);

  return (
    <div className="stack">
      <ErrorBanner message={error} />
      <div className="stats-grid">
        <StatCard label="Ereignisse gesamt" value={stats.total} hint="alle gespeicherten Köder-Treffer" />
        <StatCard label="Ereignisse · 24 h" value={stats.events_24h} hint="letzte 24 Stunden" accent="accent-amber" />
        <StatCard label="Angreifer-IPs · 24 h" value={stats.unique_ips_24h} hint="eindeutige Quell-IPs" />
        <StatCard
          label="ARTEX-Hinweise"
          value={stats.artex_leads_total}
          hint="Indizien, kein Beweis"
          accent="accent-teal"
        />
      </div>

      <div className="grid-2">
        <Panel title="Aktivität · letzte 24 h" subtitle={`${timelineSum} Ereignisse im Stundenverlauf`}>
          <div className="timeline">
            {stats.timeline.map((bucket) => (
              <div
                key={bucket.hour}
                className="timeline-col"
                title={`${fmtTime(bucket.hour)} · ${bucket.count} Ereignisse`}
              >
                <div
                  className="timeline-bar"
                  style={{ height: `${Math.max(3, (bucket.count / maxTimeline) * 100)}%` }}
                />
              </div>
            ))}
          </div>
          <div className="timeline-axis">
            <span>{fmtTime(stats.timeline[0]?.hour)}</span>
            <span>jetzt</span>
          </div>
        </Panel>

        <Panel title="Dienste · 24 h" subtitle="Welche Köder angesprochen wurden">
          {stats.services_24h.length === 0 ? (
            <Empty>Noch keine Treffer in den letzten 24 Stunden.</Empty>
          ) : (
            <div className="bar-list">
              {stats.services_24h.map((item) => (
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
          )}
        </Panel>
      </div>

      <div className="grid-2">
        <Panel title="Top-Angreifer · 24 h" subtitle="Nach Anzahl der Ereignisse">
          {stats.top_attackers_24h.length === 0 ? (
            <Empty>Keine Angreifer-IPs in den letzten 24 Stunden.</Empty>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>IP</th>
                    <th>Ereignisse</th>
                    <th>Schwere</th>
                    <th>ARTEX</th>
                    <th>Zuletzt</th>
                  </tr>
                </thead>
                <tbody>
                  {stats.top_attackers_24h.map((attacker) => (
                    <tr key={attacker.source_ip}>
                      <td className="mono">{attacker.source_ip}</td>
                      <td>{attacker.events}</td>
                      <td>
                        <SeverityBadge severity={severityLabel(attacker.severity_rank)} />
                      </td>
                      <td>{attacker.artex_leads > 0 ? <ArtexBadge /> : <span className="muted">–</span>}</td>
                      <td className="nowrap">{fmtTime(attacker.last_seen)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>

        <Panel title="Letzte Ereignisse" subtitle="Klicken für Details">
          {stats.recent.length === 0 ? (
            <Empty>Noch keine Ereignisse. Sobald ein Köder getroffen wird, erscheint es hier.</Empty>
          ) : (
            <div className="table-wrap">
              <table className="clickable">
                <thead>
                  <tr>
                    <th>Zeit</th>
                    <th>IP</th>
                    <th>Dienst</th>
                    <th>Details</th>
                  </tr>
                </thead>
                <tbody>
                  {stats.recent.map((event) => (
                    <tr key={event.id} onClick={() => setSelected(event.id)}>
                      <td className="nowrap">{fmtTime(event.ts)}</td>
                      <td className="mono nowrap">{event.source_ip}</td>
                      <td>
                        <span className="svc">{event.service}</span>
                      </td>
                      <td className="truncate" title={detailText(event)}>
                        {actionLabel(event.action)} · {detailText(event)}
                        {event.artex_lead ? " " : ""}
                        {event.artex_lead && <ArtexBadge />}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      </div>

      {selected && <EventDetail eventId={selected} onClose={() => setSelected(null)} />}
    </div>
  );
}
