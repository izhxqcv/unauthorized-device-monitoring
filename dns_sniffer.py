import json, sqlite3, os
from datetime import datetime, time as dtime
import pyshark
from domain_matcher import is_allowed

IFACE = "eth0"                 # your interface
POLICY_FILE = "policy.json"

def load_policy():
    with open(POLICY_FILE,"r") as f: return json.load(f)

def in_work_hours(cfg):
    now = datetime.now(); wd = now.isoweekday()
    wh = cfg["work_hours"]
    if wd not in wh["days"]: return False
    t0 = dtime.fromisoformat(wh["start"]); t1 = dtime.fromisoformat(wh["end"])
    return t0 <= now.time() <= t1

def store_event(kind, domain, ip, mac, host, raw=None):
    ts = datetime.utcnow().isoformat()
    conn = sqlite3.connect("events.db"); cur = conn.cursor()
    cur.execute("""INSERT INTO events (time,event,ip,mac,hostname,raw,timestamp,tags,trusted)
                   VALUES (?,?,?,?,?,?,?,?,0)""",
                (ts, domain, ip or "unknown", mac or "unknown",
                 host or "Unknown Device", json.dumps(raw) if raw else None, ts, kind))
    conn.commit(); conn.close()

def should_log(policy, domain, mac):
    if policy["mode"] == "allowlist":
        if mac and mac.lower() in [m.lower() for m in policy.get("trusted_macs",[])]:
            return False
        if in_work_hours(policy):
            return not is_allowed(domain, policy["whitelist_domains"])
        else:
            return False
    return True

def run_dns(policy):
    cap = pyshark.LiveCapture(interface=IFACE, bpf_filter='udp port 53')
    print("[DNS] sniffing on", IFACE)
    for pkt in cap.sniff_continuously():
        try:
            if hasattr(pkt,'dns') and hasattr(pkt.dns,'qry_name'):
                domain = pkt.dns.qry_name
                ip  = pkt.ip.src if hasattr(pkt,'ip') else None
                mac = pkt.eth.src if hasattr(pkt,'eth') else None
                if should_log(policy, domain, mac):
                    store_event("dns", domain, ip, mac, None, {"layer":"dns"})
                    print("[DNS] logged", domain, ip, mac)
        except Exception:
            continue

def run_tls_sni(policy):
    # parse SNI from TLS ClientHello (works even when DNS is DoH/DoT)
    cap = pyshark.LiveCapture(interface=IFACE, display_filter='tls.handshake.extensions_server_name')
    print("[TLS-SNI] fallback on", IFACE)
    for pkt in cap.sniff_continuously():
        try:
            sni = None
            if hasattr(pkt,'tls') and hasattr(pkt.tls,'handshake_extensions_server_name'):
                sni = pkt.tls.handshake_extensions_server_name
            elif hasattr(pkt,'ssl') and hasattr(pkt.ssl,'handshake_extensions_server_name'):
                sni = pkt.ssl.handshake_extensions_server_name
            if sni:
                domain = sni
                ip  = pkt.ip.src if hasattr(pkt,'ip') else None
                mac = pkt.eth.src if hasattr(pkt,'eth') else None
                if should_log(policy, domain, mac):
                    store_event("tls_sni", domain, ip, mac, None, {"layer":"tls_sni"})
                    print("[TLS] logged", domain, ip, mac)
        except Exception:
            continue

if __name__ == "__main__":
    policy = load_policy()
    if policy.get("dns_required", True):
        run_dns(policy)
    else:
        pid = os.fork()
        if pid == 0: run_dns(policy)
        else:        run_tls_sni(policy)
