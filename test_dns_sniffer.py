import pyshark

def capture_dns():
    print("Starting DNS sniffing...")
    capture = pyshark.LiveCapture(interface='wlan0', bpf_filter='udp port 53')  # Capture DNS traffic on wlan0
    
    # Capture 10 packets for testing
    capture.sniff(timeout=10)  # 10 seconds

    for packet in capture:
        if hasattr(packet, 'dns'):
            domain = packet.dns.qry_name
            print(f"Domain requested: {domain}")

capture_dns()
