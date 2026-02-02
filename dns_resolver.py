#!/usr/bin/env python3
from dnslib import DNSRecord, DNSHeader, RR, A, QTYPE, RCODE
import socketserver
import socket
import datetime

# ========== CONFIG ==========
LISTEN_IP = "0.0.0.0"       # Listen on all interfaces
LISTEN_PORT = 5353            # Standard DNS port (needs sudo)
UPSTREAM_DNS = ("1.1.1.1", 53)  # Upstream DNS (Cloudflare / can change)

# Blocked domains (you can extend this)
BLOCKED_DOMAINS = [
    "tiktok.com",
    "youtube.com",
    "instagram.com",
    "facebook.com",
    "twitter.com",
]

def is_office_hours() -> bool:
    """
    Office hour policy: Monday–Friday, 9:00–17:00
    Adjust if you want different time windows.
    """
    now = datetime.datetime.now()
    # Monday=0, Sunday=6
    if now.weekday() > 4:
        return False
    if 9 <= now.hour < 17:
        return True
    return False

def is_blocked_domain(qname: str) -> bool:
    """
    Check if queried name matches any blocked domain
    (exact or subdomain, e.g. www.tiktok.com).
    """
    qname = qname.lower().rstrip(".")
    for domain in BLOCKED_DOMAINS:
        d = domain.lower().strip(".")
        if qname == d or qname.endswith("." + d):
            return True
    return False


class DNSHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        client_ip, client_port = self.client_address

        try:
            request = DNSRecord.parse(data)
        except Exception as e:
            print(f"[ERROR] Failed to parse DNS packet from {client_ip}: {e}")
            return

        q = request.q
        qname = str(q.qname)
        qtype = QTYPE.get(q.qtype, "UNKNOWN")

        print(f"[DNS] {client_ip} asked for {qname} ({qtype})")

        # 1) Check policy: block only during office hours
        if is_office_hours() and is_blocked_domain(qname):
            print(f"[BLOCK] Policy block: {qname} for {client_ip} (office hours)")

            # Build fake reply with 0.0.0.0
            reply = DNSRecord(
                DNSHeader(
                    id=request.header.id,
                    qr=1,
                    aa=1,
                    ra=1,
                    rcode=RCODE.NOERROR
                ),
                q=q
            )
            reply.add_answer(
                RR(
                    rname=q.qname,
                    rtype=QTYPE.A,
                    rclass=1,
                    ttl=60,
                    rdata=A("0.0.0.0")
                )
            )

            sock.sendto(reply.pack(), self.client_address)
            return

        # 2) Not blocked → forward to upstream DNS
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream:
                upstream.settimeout(3)
                upstream.sendto(data, UPSTREAM_DNS)
                resp, _ = upstream.recvfrom(4096)
                sock.sendto(resp, self.client_address)
        except socket.timeout:
            print(f"[WARN] Upstream DNS timeout for {qname}")
            # Respond with SERVFAIL so client knows something went wrong
            fail_reply = DNSRecord(
                DNSHeader(
                    id=request.header.id,
                    qr=1,
                    aa=1,
                    ra=1,
                    rcode=RCODE.SERVFAIL
                ),
                q=q
            )
            sock.sendto(fail_reply.pack(), self.client_address)


if __name__ == "__main__":
    print(f"[*] Starting DNS Policy Resolver on {LISTEN_IP}:{LISTEN_PORT}")
    print(f"[*] Upstream DNS: {UPSTREAM_DNS[0]}:{UPSTREAM_DNS[1]}")
    print(f"[*] Blocked domains: {', '.join(BLOCKED_DOMAINS)}")
    with socketserver.ThreadingUDPServer((LISTEN_IP, LISTEN_PORT), DNSHandler) as server:
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\n[!] Shutting down DNS resolver.")

