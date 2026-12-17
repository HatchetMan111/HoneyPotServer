import { useEffect, useMemo, useState } from "react";
import { api, apiDownload } from "../api.js";
import { actionLabel, detailText, fmtTime } from "../format.js";
import EventDetail from "./EventDetail.jsx";
import { ArtexBadge, Empty, ErrorBanner, Panel, SeverityBadge } from "./ui.jsx";

const LIMIT = 50;
const SERVICES = [
  "ssh",
  "telnet",
  "http",
  "https",
  "ftp",
  "mysql",
  "mssql",
  "redis",
  "vnc",
  "rdp",
  "mongodb",
  "smb",
  "httpproxy",
  "portscan",
  "tcpbanner",
  "unknown",
];

export default function Events() {
  const [filters, setFilters] = useState({
    q: "",
    service: "",
    severity: "",
    hours: "",
    artex: false,
  });
  const [offset, setOffset] = useState(0);
  const [auto, setAuto] = useState(true);
  const [reloadKey, setReloadKey] = useState(0);
  const [data, setData] = useState({ items: [], total: 0 });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [selected, setSelected] = useState(null);

  const params = useMemo(() => {
    const query = new URLSearchParams();
    if (filters.q.trim()) query.set("q", filters.q.trim());
    if (filters.service) query.set("service", filters.service);
    if (filters.severity) query.set("severity", filters.severity);
    if (filters.hours) query.set("hours", filters.hours);
    if (filters.artex) query.set("artex", "true");
    return query;
  }, [filters]);

  useEffect(() => {
    let alive = true;
    const load = async () => {
      try {
        const query = new URLSearchParams(params);
        query.set("limit", String(LIMIT));
        query.set("offset", String(offset));
        const result = await api(`/api/events?${query.toString()}`);
        if (!alive) return;
        setData(result);
        setError("");
      } catch (err) {
        if (alive) setError(err.message || "Ereignisse konnten nicht geladen werden.");
      } finally {
        if (alive) setLoading(false);
      }
    };
    load();
    let timer = null;
    if (auto) timer = setInterval(load, 5000);
    return () => {
      alive = false;
      if (timer) clearInterval(timer);
    };
  }, [params, offset, auto, reloadKey]);

  function update(key, value) {
    setFilters((prev) => ({ ...prev, [key]: value }));
    setOffset(0);
  }

  async function exportCsv() {
    try {
      await apiDownload(`/api/export/events.csv?${params.toString()}`, "honeypot-events.csv");
    } catch (err) {
      setError(err.message || "Export fehlgeschlagen.");
    }
  }

  const from = data.total === 0 ? 0 : offset + 1;
  const to = Math.min(offset + LIMIT, data.total);

  return (
    <div className="stack">
      <ErrorBanner message={error} />
      <Panel
        title="Ereignisse"
        subtitle={`${data.total} Treffer · ${from}–${to} angezeigt`}
        actions={
          <>
            <button className="btn ghost small" onClick={() => setReloadKey((key) => key + 1)}>
              ⟳ Aktualisieren
            </button>
            <button className="btn ghost small" onClick={exportCsv}>
              ⭳ CSV-Export
            </button>
          </>
        }
      >
        <div className="filters">
          <input
            type="search"
            placeholder="Suche: IP, Benutzer, Befehl, URL, UA …"
            value={filters.q}
            onChange={(event) => update("q", event.target.value)}
          />
          <select value={filters.service} onChange={(event) => update("service", event.target.value)}>
            <option value="">Alle Dienste</option>
            {SERVICES.map((service) => (
              <option key={service} value={service}>
                {service}
              </option>
            ))}
          </select>
          <select value={filters.severity} onChange={(event) => update("severity", event.target.value)}>
            <option value="">Alle Schweregrade</option>
            <option value="high">high</option>
            <option value="medium">medium</option>
            <option value="low">low</option>
          </select>
          <select value={filters.hours} onChange={(event) => update("hours", event.target.value)}>
            <option value="">Gesamter Zeitraum</option>
            <option value="1">letzte Stunde</option>
            <option value="6">letzte 6 Stunden</option>
            <option value="24">letzte 24 Stunden</option>
            <option value="168">letzte 7 Tage</option>
          </select>
          <label className="check">
            <input
              type="checkbox"
              checked={filters.artex}
              onChange={(event) => update("artex", event.target.checked)}
            />
            nur ARTEX-Hinweise
          </label>
          <label className="check">
            <input type="checkbox" checked={auto} onChange={(event) => setAuto(event.target.checked)} />
            Auto-Aktualisierung
          </label>
        </div>

        {loading && data.items.length === 0 ? (
          <p className="muted">Lade Ereignisse …</p>
        ) : data.items.length === 0 ? (
          <Empty>Keine Ereignisse für diesen Filter.</Empty>
        ) : (
          <div className="table-wrap">
            <table className="clickable">
              <thead>
                <tr>
                  <th>Zeit</th>
                  <th>Quell-IP</th>
                  <th>Dienst</th>
                  <th>Aktion</th>
                  <th>Schwere</th>
                  <th>Details</th>
                  <th>ARTEX</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((event) => (
                  <tr key={event.id} onClick={() => setSelected(event.id)}>
                    <td className="nowrap">{fmtTime(event.ts)}</td>
                    <td className="mono nowrap">
                      {event.source_ip}
                      {event.source_port ? `:${event.source_port}` : ""}
                    </td>
                    <td>
                      <span className="svc">
                        {event.service}
                        {event.dest_port ? `:${event.dest_port}` : ""}
                      </span>
                    </td>
                    <td className="nowrap">{actionLabel(event.action)}</td>
                    <td>
                      <SeverityBadge severity={event.severity} />
                    </td>
                    <td className="truncate" title={detailText(event)}>
                      {detailText(event)}
                    </td>
                    <td>{event.artex_lead ? <ArtexBadge reason={event.artex_reason} /> : <span className="muted">–</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <div className="pager">
          <button
            className="btn ghost small"
            disabled={offset === 0}
            onClick={() => setOffset(Math.max(0, offset - LIMIT))}
          >
            ← Zurück
          </button>
          <span className="muted small">
            Seite {Math.floor(offset / LIMIT) + 1} von {Math.max(1, Math.ceil(data.total / LIMIT))}
          </span>
          <button
            className="btn ghost small"
            disabled={offset + LIMIT >= data.total}
            onClick={() => setOffset(offset + LIMIT)}
          >
            Weiter →
          </button>
        </div>
      </Panel>
      {selected && <EventDetail eventId={selected} onClose={() => setSelected(null)} />}
    </div>
  );
}
