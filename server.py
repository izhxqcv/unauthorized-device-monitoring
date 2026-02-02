import sqlite3
from datetime import datetime
from flask import Flask, request, redirect, render_template_string

app = Flask(__name__)

PIHOLE_DB = "/etc/pihole/pihole-FTL.db"
EVENTS_DB = "events.db"

# ==============================
# Helper functions
# ==============================

def format_time(ts):
    try:
        return datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return ts

def ip_to_mac(ip):
    try:
        with open("/proc/net/arp", "r") as f:
            lines = f.readlines()[1:]
        for line in lines:
            parts = line.split()
            if parts[0] == ip:
                return parts[3].lower()
    except Exception:
        pass
    return "Unknown"

def get_connected_devices():
    devices = []
    try:
        with open("/proc/net/arp", "r") as f:
            lines = f.readlines()[1:]  # skip header
        for line in lines:
            parts = line.split()
            if len(parts) >= 6:
                ip = parts[0].strip()
                mac = parts[3].strip().lower()
                iface = parts[5].strip()
                if mac != "00:00:00:00:00:00":
                    devices.append({"ip": ip, "mac": mac, "iface": iface})
    except Exception:
        pass

    devices.sort(key=lambda x: x["ip"])
    return devices


# ==============================
# Routes
# ==============================

@app.route("/")
def index():
    return redirect("/events")

@app.route("/events")
def events():
    q = request.args.get("q", "")

    conn = sqlite3.connect(EVENTS_DB)
    cur = conn.cursor()

    if q:
        like = f"%{q}%"
        cur.execute("""
            SELECT id, time, event, ip, mac, hostname, timestamp
            FROM events
            WHERE ip LIKE ? OR mac LIKE ? OR hostname LIKE ? OR event LIKE ?
            ORDER BY timestamp DESC
            LIMIT 100
        """, (like, like, like, like))
    else:
        cur.execute("""
            SELECT id, time, event, ip, mac, hostname, timestamp
            FROM events
            ORDER BY timestamp DESC
            LIMIT 100
        """)

    rows = cur.fetchall()
    conn.close()

    data = []
    for r in rows:
        data.append({
            "time": format_time(r[6] if r[6] else r[1]),
            "event": r[2],
            "ip": r[3],
            "mac": r[4],
            "hostname": r[5]
        })

    return render_template_string(EVENTS_HTML, rows=data, q=q)

@app.route("/dns")
def dns_activity():
    q = request.args.get("q", "").strip()

    sql = """
        SELECT timestamp, client, domain
        FROM queries
    """
    params = []

    if q:
        sql += " WHERE client LIKE ? OR domain LIKE ? "
        like = f"%{q}%"
        params.extend([like, like])

    sql += " ORDER BY timestamp DESC LIMIT 50;"

    conn = sqlite3.connect(PIHOLE_DB)
    cur = conn.cursor()
    cur.execute(sql, params)
    rows = cur.fetchall()
    conn.close()

    data = []
    for r in rows:
        data.append({
            "time": format_time(r[0]),
            "client": r[1],
            "mac": ip_to_mac(r[1]),
            "domain": r[2]
        })

    return render_template_string(DNS_HTML, rows=data, q=q)

@app.route("/clients")
def clients():
    devices = get_connected_devices()
    return render_template_string(CLIENTS_HTML, devices=devices)


# ==============================
# HTML TEMPLATES (INLINE)
# ==============================

EVENTS_HTML = """
<!DOCTYPE html>
<html>
<head>
<title>Events</title>
<style>
body { background:#0b0b0b; color:#eee; font-family:Arial; }
table { width:100%; border-collapse:collapse; }
th,td { padding:10px; border-bottom:1px solid #333; }
th { background:#1a1a1a; }
a { color:#66aaff; text-decoration:none; }
</style>
</head>
<body>

<h1>Event Logs</h1>
<a href="/events">Events</a> | <a href="/dns">DNS Activity</a> | <a href="/clients">Connected Devices</a>

<form method="get">
<input type="text" name="q" placeholder="Search..." value="{{ q }}">
<button type="submit">Search</button>
</form>

<table>
<tr>
<th>Time</th><th>Event</th><th>IP</th><th>MAC</th><th>Hostname</th>
</tr>
{% for r in rows %}
<tr>
<td>{{ r.time }}</td>
<td>{{ r.event }}</td>
<td>{{ r.ip }}</td>
<td>{{ r.mac }}</td>
<td>{{ r.hostname }}</td>
</tr>
{% endfor %}
</table>

</body>
</html>
"""

DNS_HTML = """
<!DOCTYPE html>
<html>
<head>
<title>DNS Activity</title>
<style>
body { background:#0b0b0b; color:#eee; font-family:Arial; }
table { width:100%; border-collapse:collapse; table-layout: fixed;}
th,td { padding:10px; border-bottom:1px solid #333; text-align: left; white-space: nowrap;  overflow: hidden; text-overflow: ellipsis;}
th { background:#1a1a1a; }
a { color:#66aaff; text-decoration:none; }
</style>
</head>
<body>

<h1>DNS Activity</h1>
<a href="/events">Events</a> | <a href="/dns">DNS Activity</a> | <a href="/clients">Connected Devices</a>

<form method="get">
<input type="text" name="q" placeholder="Search IP / domain" value="{{ q }}">
<button type="submit">Search</button>
</form>

<table>
<tr>
<th style="width:20%;">Time</th>
<th style="width:18%;">Client IP</th>
<th style="width:22%;">MAC Address</th>
<th style="width:40%;">Domain</th>
</tr>
{% for r in rows %}
<tr>
<td>{{ r.time }}</td>
<td>{{ r.client }}</td>
<td>{{ r.mac }}</td>
<td>{{ r.domain }}</td>
</tr>
{% endfor %}
</table>

</body>
</html>
"""


CLIENTS_HTML = """
<!DOCTYPE html>
<html>
<head>
<title>Connected Devices</title>
<style>
body { background:#0b0b0b; color:#eee; font-family:Arial; }
table { width:100%; border-collapse:collapse; table-layout: fixed;}
th,td { padding:10px; border-bottom:1px solid #333; text-align:left; white-space: nowrap; overflow: hidden;text-overflow: ellipsis;}
th { background:#1a1a1a; }
a { color:#66aaff; text-decoration:none; }
</style>
</head>
<body>

<h1>Connected Devices</h1>
<a href="/events">Events</a> | <a href="/dns">DNS Activity</a> | <a href="/clients">Connected Devices</a>

<p style="color:#bbb;">Shows devices recently active on the LAN (ARP table).</p>

<table>
<tr>
<th style="width:30%;">IP Address</th>
<th style="width:40%;">MAC Address</th>
<th style="width:30%;">Interface</th>
</tr>
{% for d in devices %}
<tr>
<td>{{ d.ip }}</td>
<td>{{ d.mac }}</td>
<td>{{ d.iface }}</td>
</tr>
{% endfor %}
</table>

</body>
</html>
"""


# ==============================
# Run
# ==============================

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
