"use strict";

const $ = (id) => document.getElementById(id);

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function badgeClass(level) {
  switch (level) {
    case "OK": return "green";
    case "WARN-30D":
    case "WARN-14D": return "yellow";
    case "ALERT-3D": return "orange";
    case "ERROR": return "grey";
    default: return "red"; // PAGE-* and EXPIRED
  }
}

function formatRemaining(seconds) {
  if (!seconds) return "-";
  const abs = Math.abs(seconds);
  const days = Math.floor(abs / 86400);
  const hours = Math.floor((abs % 86400) / 3600);
  const text = days > 0 ? days + "d " + hours + "h" : hours + "h";
  return seconds < 0 ? text + " ago" : text;
}

function formatDate(iso) {
  if (!iso || iso.startsWith("0001-")) return "-";
  return new Date(iso).toLocaleString();
}

async function fetchJSON(path) {
  const resp = await fetch(path);
  if (!resp.ok) throw new Error(path + " returned " + resp.status);
  return resp.json();
}

async function refresh() {
  try {
    const [status, history] = await Promise.all([
      fetchJSON("/api/status"),
      fetchJSON("/api/history?limit=50"),
    ]);
    $("error").hidden = true;
    $("updated").textContent = "Updated " + new Date(status.generatedAt).toLocaleTimeString() + ".";

    const counts = $("counts");
    counts.replaceChildren();
    for (const [level, count] of Object.entries(status.counts)) {
      const chip = el("span", "chip");
      chip.append(el("span", "badge " + badgeClass(level), level));
      chip.append(document.createTextNode(" " + count));
      counts.append(chip);
    }

    const body = $("endpoints-body");
    body.replaceChildren();
    $("endpoints-empty").hidden = status.endpoints.length > 0;
    for (const endpoint of status.endpoints) {
      const row = el("tr");
      const levelCell = el("td");
      levelCell.append(el("span", "badge " + badgeClass(endpoint.level), endpoint.level));
      row.append(levelCell);
      row.append(el("td", "mono", endpoint.endpoint));
      row.append(el("td", "", endpoint.owner || "-"));
      row.append(el("td", "mono", formatDate(endpoint.notAfter)));
      row.append(el("td", "mono", formatRemaining(endpoint.remainingSeconds)));
      row.append(el("td", "mono", formatDate(endpoint.lastSeen)));
      body.append(row);
    }

    const historyBody = $("history-body");
    historyBody.replaceChildren();
    $("history-empty").hidden = history.length > 0;
    for (const record of history) {
      const row = el("tr");
      row.append(el("td", "mono", formatDate(record.time)));
      row.append(el("td", "mono", record.endpoint));
      const levelCell = el("td");
      levelCell.append(el("span", "badge " + badgeClass(record.level), record.level));
      row.append(levelCell);
      row.append(el("td", "", record.notified ? "yes" : "-"));
      historyBody.append(row);
    }
  } catch (err) {
    const banner = $("error");
    banner.textContent = "Dashboard data failed to load: " + err.message;
    banner.hidden = false;
  }
}

refresh();
setInterval(refresh, 30000);
