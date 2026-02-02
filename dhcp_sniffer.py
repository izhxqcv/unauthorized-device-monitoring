#!/usr/bin/env python3
# DHCP sniffer with policy and webhook integration

import os, re, json, time
from datetime import datetime
from scapy.all import sniff, BOOTP, DHCP
import requests
from pathlib import Path

# ---------------------------------------------------
# Load environment variables (.env file)
# ---------------------------------------------------
def load_env(path=".env"):
    env = {}
    p = Path(path)
    if p.exists():
        for line in p.read_text().splitlines():
            line=line.strip()
            if not line or line.startswith("#") or "=" not in line: 
                continue
            k,v = line.split("=",1)
            env[k.strip()] = v.strip()
    return env

ENV = load_env()
TELEGRAM_BOT_TOKEN = ENV.get("TELEGRAM_BOT_TOKEN","")
TELEGRAM_CHAT_ID   = ENV.get("TELEGRAM_CHAT_ID","")
IFACE              = ENV.get("IFACE", None)
API_URL            = ENV.get("DASHBOARD_API_URL","")
API_KEY            = ENV.get("DASHBOARD_API_KEY","")

DATA_FILE       = "detects.json"
WHITELIST_FILE  = "whitelist.json"
POLICY_FILE     = "policy.json"

SEVERITY_ORDER = ["INFO","LOW","MED","HIGH"]

# ---------------------------------------------------
# Helper functions
# ---------------------------------------------------
def send_telegram(text):
    if not (TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID): 
        return False
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
    try:
        r = requests.post(url, json={"chat_id": TELEGRAM_CHAT_ID, "text": text}, timeout=8)
        return r.ok
    except Exception as e:
        print("[err] Telegram send:", e)
        return False

def load_json(path, default):
    try:
        with open(path, "r") as f:
            return json.load(f)
    except:
        return default

def save_json(path, data):
    with open(path, "w") as f:
        json.dump(data, f, indent=2)

def append_detection(record):
    data = load_json(DATA_FILE, [])
    data.append(record)
    if len(data) > 2000:
        data = data[-2000:]
    save_json(DATA_FILE, data)

def norm_mac(b6):
    return ":".join(f"{b:02x}" for b in b6)

def dhcp_type_name(code):
    names = {
        1:"DISCOVER",2:"OFFER",3:"REQUEST",4:"DECLINE",
        5:"ACK",6:"NAK",7:"RELEASE",8:"INFORM"
    }
    return names.get(code, str(code))

def extract_opts(dhcp_opts):
    out = {}
    for opt in dhcp_opts:
        if isinstance(opt, tuple):
            k,v = opt
            out[k] = v
    return out

def is_whitelisted(mac, hostname, wl):
    macs = set(m.lower() for m in wl.get("mac", []))
    hns  = set(h.lower() for h in wl.get("hostname", []))
    if mac.lower() in macs: return True
    if hostname and hostname.lower() in hns: return True
    return False

def bump_sev(sev, steps=1):
    idx = SEVERITY_ORDER.index(sev) if sev in SEVERITY_ORDER else 0
    idx = max(0, min(len(SEVERITY_ORDER)-1, idx + steps))
    return SEVERITY_ORDER[idx]

def post_to_dashboard(event):
    if not API_URL: 
        return False
    headers = {"Content-Type":"application/json"}
    if API_KEY:
        headers["Authorization"] = f"Bearer {API_KEY}"
    try:
        r = requests.post(API_URL, headers=headers, json=event, timeout=8)
        if not r.ok:
            print("[warn] Dashboard HTTP", r.status_code, r.text[:200])
        return r.ok
    except Exception as e:
        print("[err] Dashboard POST:", e)
        return False

# ---------------------------------------------------
# Policy Engine
# ---------------------------------------------------
def apply_policy(base_event):
    policy = load_json(POLICY_FILE, {})
    default = policy.get("default", {
        "send_to_dashboard": True,
        "alert_telegram": True,
        "min_severity_to_alert": "MED"
    })
    rules = policy.get("rules", [])

    event = dict(base_event)
    event.setdefault("tags", [])

    sev = event.get("severity", "LOW")

    def match_rule(rule, e):
        m = rule.get("match", {})
        if "trusted" in m and bool(e.get("trusted")) != bool(m["trusted"]): return False
        if "event_in" in m and e.get("event") not in m["event_in"]: return False
        if "vendor_contains" in m:
            v = (e.get("vendor_class") or "").lower()
            if m["vendor_contains"].lower() not in v: return False
        if "hostname_regex" in m:
            hn = e.get("hostname") or ""
            if not re.search(m["hostname_regex"], hn): return False
        if "mac_in" in m:
            if e.get("mac","").lower() not in [x.lower() for x in m["mac_in"]]:
                return False
        return True

    for rule in rules:
        if match_rule(rule, event):
            actions = rule.get("actions", {})
            if "severity_override" in actions:
                sev = actions["severity_override"]
            if "severity_bump" in actions:
                sev = bump_sev(sev, int(actions["severity_bump"]))
            if "tag" in actions:
                event["tags"].append(actions["tag"])

    event["severity"] = sev

    send_to_dashboard = default.get("send_to_dashboard", True)
    alert_telegram = default.get("alert_telegram", True)
    min_alert = default.get("min_severity_to_alert", "MED")

    for rule in rules:
        if match_rule(rule, event):
            actions = rule.get("actions", {})
            if "send_to_dashboard" in actions: send_to_dashboard = bool(actions["send_to_dashboard"])
            if "alert_telegram" in actions:    alert_telegram    = bool(actions["alert_telegram"])

    event["_actions"] = {
        "send_to_dashboard": send_to_dashboard,
        "alert_telegram": alert_telegram and (
            SEVERITY_ORDER.index(event["severity"]) >= SEVERITY_ORDER.index(min_alert)
        )
    }
    return event

# ---------------------------------------------------
# Packet Capture and Event Processing
# ---------------------------------------------------
SEEN = {}

def handle_pkt(pkt):
    if not (pkt.haslayer(BOOTP) and pkt.haslayer(DHCP)):
        return
    bootp = pkt[BOOTP]
    dhcp  = pkt[DHCP]
    opts  = extract_opts(dhcp.options)

    mtype = opts.get('message-type', None)
    mname = dhcp_type_name(mtype) if isinstance(mtype, int) else str(mtype)

    mac = norm_mac(bootp.chaddr[:6])
    assigned_ip = bootp.yiaddr if getattr(bootp, "yiaddr", "0.0.0.0") else "0.0.0.0"

    hostname = None
    h = opts.get('hostname', None)
    if isinstance(h, bytes):
        try: hostname = h.decode(errors="ignore")
        except: hostname = None
    elif isinstance(h, str):
        hostname = h

    vendor = None
    vcid = opts.get('vendor_class_id', None)
    if isinstance(vcid, bytes):
        try: vendor = vcid.decode(errors="ignore")
        except: vendor = None
    elif isinstance(vcid, str):
        vendor = vcid

    now = datetime.now().isoformat(timespec="seconds")

    if mname not in ("DISCOVER","REQUEST","OFFER","ACK"):
        return

    key = (mac, assigned_ip, mname)
    last = SEEN.get(key, 0)
    if time.time() - last < 15:
        return
    SEEN[key] = time.time()

    wl = load_json(WHITELIST_FILE, {"mac":[], "hostname":[]})
    trusted = is_whitelisted(mac, hostname, wl)

    base = {
        "time": now,
        "event": f"DHCP {mname}",
        "ip": assigned_ip,
        "mac": mac,
        "hostname": hostname,
        "vendor_class": vendor,
        "severity": "LOW" if trusted else ("MED" if mname in ("DISCOVER","REQUEST") else "HIGH"),
        "trusted": trusted
    }

    final = apply_policy(base)

    append_detection(final)

    if final["_actions"]["send_to_dashboard"]:
        post_to_dashboard(final)

    if final["_actions"]["alert_telegram"]:
        lines = [
            f"🔔 {final['event']} ({'Trusted' if final['trusted'] else 'Unknown'})",
            f"MAC: {final['mac']}   IP: {final['ip']}",
            f"Severity: {final['severity']}"
        ]
        if final.get("hostname"):     lines.append(f"Hostname: {final['hostname']}")
        if final.get("vendor_class"): lines.append(f"Vendor: {final['vendor_class']}")
        if final.get('tags'):         lines.append(f"Tags: {', '.join(final['tags'])}")
        send_telegram("\n".join(lines))

    print(f"[{now}] {final['event']} mac={mac} ip={assigned_ip} sev={final['severity']} trusted={trusted} tags={final.get('tags',[])}")

# ---------------------------------------------------
# Main Function
# ---------------------------------------------------
def main():
    print("=== DHCP Detector (Policy + Webhook) ===")
    print("Interface:", IFACE or "(auto)")
    print("API URL  :", API_URL or "(disabled)")
    bpf = "udp and (port 67 or port 68)"
    sniff(filter=bpf, iface=IFACE, store=False, prn=handle_pkt)

if __name__ == "__main__":
    main()
