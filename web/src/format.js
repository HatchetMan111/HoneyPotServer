export const ACTION_LABELS = {
  login_failed: "Login-Versuch",
  login_success: "Login akzeptiert",
  login_attempt: "Login-Versuch",
  command: "Befehl",
  command_failed: "Befehl (unbekannt)",
  http_request: "HTTP-Anfrage",
  http_method: "HTTP-Methode",
  http_redirect: "HTTP-Redirect",
  connect: "Verbindung",
  client_version: "Client-Version",
  file_download: "Datei-Download",
  file_upload: "Datei-Upload",
  tcp_forward: "TCP-Weiterleitung",
  redis_command: "Redis-Befehl",
  proxy_request: "Proxy-Anfrage",
  scan: "Portscan",
  event: "Ereignis",
};

export function actionLabel(action) {
  return ACTION_LABELS[action] || action || "–";
}

export function fmtTime(ts) {
  if (!ts) return "–";
  const date = new Date(ts);
  if (Number.isNaN(date.getTime())) return ts;
  return date.toLocaleString("de-DE", {
    day: "2-digit",
    month: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function fmtDateTime(ts) {
  if (!ts) return "–";
  const date = new Date(ts);
  if (Number.isNaN(date.getTime())) return ts;
  return date.toLocaleString("de-DE", {
    day: "2-digit",
    month: "2-digit",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function detailText(event) {
  if (!event) return "";
  if (event.message) return event.message;
  if (event.command) return `Befehl: ${event.command}`;
  if (event.url) return `URL: ${event.url}`;
  if (event.username || event.password) return `${event.username || "?"} / ${event.password || "?"}`;
  return event.action || "";
}

export function severityLabel(rank) {
  if (rank >= 3) return "high";
  if (rank === 2) return "medium";
  return "low";
}
