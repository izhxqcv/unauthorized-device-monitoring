import os

BLOCKLIST = "/home/kali/fyp/detector/blocklist.txt"
DNS_CONF  = "/etc/dnsmasq.d/custom_block.conf"

def main():
    print("[INFO] Loading blocklist.txt...")

    # Load domains
    try:
        with open(BLOCKLIST, "r") as f:
            domains = [d.strip() for d in f.readlines() if d.strip()]
    except FileNotFoundError:
        print("[ERROR] blocklist.txt not found!")
        return

    if not domains:
        print("[INFO] No domains found in blocklist.txt")
        return

    print("\n[INFO] Domains to block:")
    for d in domains:
        print("  -", d)

    # Write dnsmasq config file
    print("\n[INFO] Writing DNS blocking rules...")
    try:
        with open(DNS_CONF, "w") as f:
            for d in domains:
                f.write(f"address=/{d}/0.0.0.0\n")
    except PermissionError:
        print("[ERROR] Permission denied writing config!")
        return

    print("[INFO] Restarting Pi-hole DNS service...")
    os.system("sudo systemctl restart pihole-FTL")

    print("\n[DONE] Custom blocking applied successfully!")
    print("[INFO] Try opening blocked sites from your phone to test.")

if __name__ == "__main__":
    main()
