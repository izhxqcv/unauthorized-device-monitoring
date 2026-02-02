# tcp_sniffer.py  —  CLEAN VERSION
# No auto-block, no ACK waiting, no second message.

from scapy.all import sniff, DHCP, Ether, IP
import json
import requests
import datetime
import os

INTERFACE = "eth0"
WHITELIST_FILE = "/home/kali/fyp/detector/whitelist.json"

TELEGRAM_TOKEN = "8581082498:AAE7cIN7OSkK8AcK0snpbSZ7u7Zjo-vutz8"
TELEGRAM_CHAT_ID = "1827213064"

def load_whitelist():
    if not os.path.exists(WHITELIST_FILE):
        return {}
    try:
        with open(WHITELIST_FILE, "r") as f:
            data = json.load(f)
        trusted = data.get("trusted_devices", {})
        return {m.lower(): name for m, name in trusted.items()}
    except:
        return {}

def send_telegram(text):
    try:
        url = f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage"
        requests.post(url, data={"chat_id": TELEGRAM_CHAT_ID, "text": text})
    except:
        pass

def handle(pkt, whitelist):
    if not pkt.haslayer(DHCP):
        return

    mac = pkt[Ether].src.lower()
    ip_addr = pkt[IP].src if IP in pkt else "0.0.0.0"

    hostname = "Unknown"
    dhcp_type = None

    for opt in pkt[DHCP].options:
        if isinstance(opt, tuple):
            if opt[0] == "hostname":
                hostname = opt[1]
            if opt[0] == "message-type":
                dhcp_type = opt[1]

    ts = datetime.datetime.now().isoformat()

    if mac in whitelist:
        return  # No message for trusted device

    message = (
        "⚠️ UNAUTHORIZED DEVICE DETECTED ⚠️\n"
        f"Time: {ts}\n"
        f"MAC: {mac}\n"
        f"IP (from packet): {ip_addr}\n"
        f"Host: {hostname}\n"
        f"DHCP message: {dhcp_type}"
    )

    send_telegram(message)

def main():
    wl = load_whitelist()
    sniff(iface=INTERFACE,
          filter="udp and port 67 or port 68",
          prn=lambda pkt: handle(pkt, wl),
          store=False)

if __name__ == "__main__":
    main()
