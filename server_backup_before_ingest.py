#!/usr/bin/env python3
# Flask dashboard + SQLite ingest API

import os
import json
import sqlite3
from flask import Flask, request, jsonify, render_template_string, abort

# --- Config ---
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH  = os.path.join(BASE_DIR, "events.db")
API_KEY  = os.getenv("DASHBOARD_API_KEY", "REPLACE_ME")  # must match your .env / service

app = Flask(__name__)

# --- DB setup ---
def init_db():
    with sqlite3.connect(DB_PATH) as c:
        c.execute("""
        CREATE TABLE IF NOT EXISTS events(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            time TEXT,
            end_time TEXT,
            duration_seconds INTEGER,
            event TEXT,
            ip TEXT,
            mac TEXT,
            hostname TEXT,
            vendor_class TEXT,
            domain TEXT,
            severity TEXT,
            trusted INTEGER,
            tags TEXT,
            raw JSON
        )
        """)
        c.execute("CREATE INDEX IF NOT EXISTS idx_events_time ON events(time)")
init_db()

# --- Auth helper ---
def auth_ok(req) -> bool:
    auth = req.headers.get("Authorization", "")
    # Expect "Bearer <API_KEY>"
    return auth == f"Bearer {API_KEY}"

# --- Ingest endpoint (called by sniffers) ---
@app.post("/api/events/ingest")
def ingest():
    if not auth_ok(request):
        abort(401)

    ev = request.get_json(force=True, silent=True) or {}

    row = {
        "time":              ev.get("time"),
        "end_time":          ev.get("end_time"),
        "duration_seconds":  ev.get("duration_seconds"),
        "event":             ev.get("event") or ev.get("type"),
        "ip":                ev.get("ip"),
        "mac":               ev.get("mac"),
        "hostname":          ev.get("hostname"),
        "vendor_class":      ev.get("vendor_class"),
        "domain":            ev.get("domain"),
        "severity":          ev.get("severity"),
        "trusted":           1 if ev.get("trusted") else 0,
        "tags":              ",".join(ev.get("tags", [])) if isinstance(ev.get("tags"), list) else (ev.get("tags") or ""),
        "raw":               json.dumps(ev)
    }

    with sqlite3.connect(DB_PATH) as c:
        c.execute("""
            INSERT INTO events(
                time, end_time, duration_seconds, event, ip, mac, hostname,
                vendor_class, domain, severity, trusted, tags, raw
            ) VALUES(
                :time, :end_time, :duration_seconds, :event, :ip, :mac, :hostname,
                :vendor_class, :domain, :severity, :trusted, :tags, :raw
            )
        """, row)

    return jsonify({"ok": True})

# --- Read API (simple search) ---
@app.get("/api/events")
def api_events():
    q = request.args.get("q", "").strip()
    where = "1=1"
    params = []
    if q:
        where += " AND (ip LIKE ? OR mac LIKE ? OR domain LIKE ? OR event LIKE ? OR hostname LIKE ? OR tags LIKE ?)"
        params = [f"%{q}%"] * 6

    with sqlite3.connect(DB_PATH) as c:
        c.row_factory = sqlite3.Row
        cur = c.execute(
            f"SELECT * FROM events WHERE {where} ORDER BY id DESC LIMIT 500",
            params
        )
        rows = [dict(r) for r in cur.fetchall()]
    return jsonify(rows)

# --- Minimal dashboard UI ---
@app.get("/")
def dashboard():
    html = """
<!doctype html>
<meta charset="utf-8">
<title>FYP Network Events</title>
<style>
  body{font-family:system-ui,-apple-system,Segoe UI,Roboto,Ubuntu,Cantarell,'Helvetica Neue',Arial,sans-serif;margin:24px}
  h2{margin:0 0 12px}
  input{padding:8px 10px;width:360px;max-width:90%}
  table{border-collapse:collapse;margin-top:12px;width:100%}
  th,td{border:1px solid #ddd;padding:8px;font-size:14px}
  th{background:#f5f5f5;text-align:left}
  tr:nth-child(even){background:#fafafa}
  .muted{color:#666}
</style>
<h2>FYP Network Events</h2>
<input id="q" placeholder="search ip/mac/domain/event/host/tags" oninput="load()" autofocus>
<div id="t" class="muted">Loading…</div>
<script>
async function load(){
  const q = document.getElementById('q').value;
  const r = await fetch('/api/events' + (q ? ('?q=' + encodeURIComponent(q)) : ''));
  const data = await r.json();
  let rows = data.map(d => `
    <tr>
      <td>${d.id}</td>
      <td>${d.time || ''}</td>
      <td>${d.event || ''}</td>
      <td>${d.ip || ''}</td>
      <td>${d.mac || ''}</td>
      <td>${d.hostname || d.domain || ''}</td>
      <td>${d.severity || ''}</td>
      <td>${d.trusted ? 'Yes' : 'No'}</td>
      <td>${d.tags || ''}</td>
    </tr>`).join('');
  document.getElementById('t').innerHTML = `
    <table>
      <tr>
        <th>ID</th><th>Time</th><th>Event</th><th>IP</th><th>MAC</th>
        <th>Host/Domain</th><th>Severity</th><th>Trusted</th><th>Tags</th>
      </tr>
      ${rows || '<tr><td colspan="9" class="muted">No data yet</td></tr>'}
    </table>`;
}
setInterval(load, 4000);
load();
</script>
"""
    return render_template_string(html)

if __name__ == "__main__":
    # bind on all interfaces so other hosts can reach it
    app.run(host="0.0.0.0", port=8000, debug=False)
 
