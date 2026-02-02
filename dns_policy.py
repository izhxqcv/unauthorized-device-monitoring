import sqlite3
import time
import requests
import datetime

# ---- PATHS ----
PIHOLE_DB = "/etc/pihole/pihole-FTL.db"              # Pi-hole DNS log
LOCAL_DB = "/home/kali/fyp/detector/events.db"       # your project DB

# ---- TELEGRAM SETTINGS (EDIT THESE) ----
TELEGRAM_TOKEN = "8581082498:AAE7cIN7OSkK8AcK0snpbSZ7u7Zjo-vutz8"
CHAT_ID = "1827213064"

# ---- POLICY: forbidden / risky keywords in domains ----
FORBIDDEN_DOMAINS = [
    "tiktok",
    "shopee",
    "lazada",
    "instagram",
    "facebook",
    "youtube",
    "netflix",
    "porn",
    "casino",
    "bet",
    "gambling",
]

def send_telegram(msg: str):
    """Send a simple text message to Telegram."""
    url = f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage"
    data = {"chat_id": CHAT_ID, "text": msg}
    try:
        r = requests.post(url, data=data, timeout=5)
        print(f"[TELEGRAM] Status: {r.status_code}")
    except Exception as e:
        print(f"[TELEGRAM ERROR] {e}")

def init_local_db():
    """Create dns_logs table in your events.db if it doesn’t exist."""
    conn = sqlite3.connect(LOCAL_DB)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS dns_logs(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            client_ip TEXT,
            domain TEXT,
            action TEXT
        )
    """)
    conn.commit()
    conn.close()

def get_latest_queries():
    """Read latest DNS queries from Pi-hole database."""
    conn = sqlite3.connect(PIHOLE_DB)
    c = conn.cursor()
    # last 50 queries, newest first
    c.execute("""
        SELECT timestamp, client, domain
        FROM queries
        ORDER BY timestamp DESC
        LIMIT 50
    """)
    rows = c.fetchall()
    conn.close()
    return rows

def process_queries():
    """Copy new DNS queries into events.db and alert if forbidden."""
    rows = get_latest_queries()

    conn = sqlite3.connect(LOCAL_DB)
    c = conn.cursor()

    for ts, ip, domain in rows:
        # Pi-hole timestamp is UNIX seconds → convert to ISO string
        ts_str = datetime.datetime.utcfromtimestamp(ts).isoformat()

        # skip if already logged (avoid duplicates)
        c.execute(
            "SELECT 1 FROM dns_logs WHERE timestamp=? AND domain=?",
            (ts_str, domain),
        )
        if c.fetchone():
            continue

        # Default action
        action = "ALLOWED"

        # Check against policy keywords
        for word in FORBIDDEN_DOMAINS:
            if word in domain.lower():
                action = "FORBIDDEN"
                msg = (
                    "⚠️ Policy Alert: Forbidden Domain Detected\n"
                    f"Time: {ts_str} UTC\n"
                    f"Client IP: {ip}\n"
                    f"Domain: {domain}\n"
                    f"Reason: matches keyword '{word}'"
                )
                send_telegram(msg)
                break

        # Insert into your local DB
        c.execute(
            "INSERT INTO dns_logs(timestamp, client_ip, domain, action) "
            "VALUES (?, ?, ?, ?)",
            (ts_str, ip, domain, action),
        )

    conn.commit()
    conn.close()

if __name__ == "__main__":
    init_local_db()
    print("[DNS Policy] Monitoring started… (Ctrl+C to stop)")

    while True:
        process_queries()
        time.sleep(5)  # check every 5 seconds
