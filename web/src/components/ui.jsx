export function SeverityBadge({ severity }) {
  const value = severity || "low";
  return <span className={`badge sev-${value}`}>{value}</span>;
}

export function ArtexBadge({ reason }) {
  return (
    <span className="badge artex" title={reason || "ARTEX-Muster – nur ein Indiz"}>
      ARTEX-Hinweis
    </span>
  );
}

export function ErrorBanner({ message }) {
  if (!message) return null;
  return <div className="banner error">{message}</div>;
}

export function Empty({ children }) {
  return <div className="empty">{children}</div>;
}

export function Panel({ title, subtitle, actions, children, className = "" }) {
  return (
    <section className={`panel ${className}`}>
      {(title || actions) && (
        <header className="panel-head">
          <div>
            {title && <h2>{title}</h2>}
            {subtitle && <p className="muted small">{subtitle}</p>}
          </div>
          {actions && <div className="panel-actions">{actions}</div>}
        </header>
      )}
      <div className="panel-body">{children}</div>
    </section>
  );
}
