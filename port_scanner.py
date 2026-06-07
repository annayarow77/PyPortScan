#!/usr/bin/env python3
"""
PyPortScan - A Multi-threaded Port Scanner
Author: Sanjar
Description: Scans TCP ports on a target, detects services/banners,
             supports threading for speed, and exports results.
"""

import socket
import argparse
import threading
import json
import sys
import os
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

# ─────────────────────────────────────────────
# SECTION 1: Common port → service name mapping
# ─────────────────────────────────────────────
COMMON_SERVICES = {
    21: "FTP",        22: "SSH",         23: "Telnet",
    25: "SMTP",       53: "DNS",         80: "HTTP",
    110: "POP3",      143: "IMAP",       443: "HTTPS",
    445: "SMB",       3306: "MySQL",     3389: "RDP",
    5432: "PostgreSQL", 6379: "Redis",   8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 27017: "MongoDB"
}

# ─────────────────────────────────────────────
# SECTION 2: Banner grabbing
# Tries to read the first bytes a service sends
# ─────────────────────────────────────────────
def grab_banner(ip, port, timeout=2):
    """
    Connect to the port and read any data the service sends immediately.
    Many services (FTP, SSH, SMTP) announce themselves with a banner.
    Returns the banner string or None.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))
            # Send a generic HTTP request as a probe — useful for web servers
            s.send(b"HEAD / HTTP/1.0\r\n\r\n")
            banner = s.recv(1024).decode("utf-8", errors="ignore").strip()
            # Only return first line to keep output clean
            return banner.split("\n")[0] if banner else None
    except Exception:
        return None


# ─────────────────────────────────────────────
# SECTION 3: Single port scan
# Core logic — tries to connect to one port
# ─────────────────────────────────────────────
def scan_port(ip, port, grab_banners=True):
    """
    Attempt a TCP connection to ip:port.
    TCP connect scan: if the 3-way handshake completes → port is OPEN.
    Returns a result dict or None if port is closed/filtered.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(1)
            result = s.connect_ex((ip, port))  # Returns 0 if port is open
            if result == 0:
                service = COMMON_SERVICES.get(port, "Unknown")
                banner = grab_banner(ip, port) if grab_banners else None
                return {
                    "port": port,
                    "state": "OPEN",
                    "service": service,
                    "banner": banner
                }
    except socket.error:
        pass
    return None


# ─────────────────────────────────────────────
# SECTION 4: Multi-threaded scan engine
# Runs many port checks in parallel for speed
# ─────────────────────────────────────────────
def run_scan(ip, ports, threads=100, grab_banners=True):
    """
    Uses ThreadPoolExecutor to scan multiple ports at the same time.
    Without threading, scanning 1000 ports × 1s timeout = 1000 seconds.
    With 100 threads, that drops to ~10 seconds.
    """
    open_ports = []
    lock = threading.Lock()  # Prevents race conditions when printing

    def worker(port):
        result = scan_port(ip, port, grab_banners)
        if result:
            with lock:
                open_ports.append(result)
                # Print result as soon as it's found (live output)
                service_str = f"[{result['service']}]" if result['service'] != "Unknown" else ""
                banner_str = f" → {result['banner']}" if result['banner'] else ""
                print(f"  [+] Port {result['port']:>5}/TCP  OPEN  {service_str}{banner_str}")

    print(f"\n  Scanning {ip} — {len(ports)} ports | {threads} threads\n")
    with ThreadPoolExecutor(max_workers=threads) as executor:
        executor.map(worker, ports)

    # Sort results by port number before returning
    return sorted(open_ports, key=lambda x: x["port"])


# ─────────────────────────────────────────────
# SECTION 5: Export results
# Saves scan output to txt or json file
# ─────────────────────────────────────────────
def export_results(target, results, fmt="txt"):
    """
    Saves results to disk.
    TXT: human-readable report
    JSON: machine-readable, good for integration with other tools
    """
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"scan_{target}_{timestamp}.{fmt}"

    if fmt == "json":
        data = {
            "target": target,
            "scan_time": timestamp,
            "open_ports": results
        }
        with open(filename, "w") as f:
            json.dump(data, f, indent=4)

    elif fmt == "txt":
        with open(filename, "w") as f:
            f.write(f"PyPortScan Report\n")
            f.write(f"Target   : {target}\n")
            f.write(f"Scanned  : {timestamp}\n")
            f.write(f"Open ports: {len(results)}\n")
            f.write("=" * 50 + "\n")
            for r in results:
                banner = f" | {r['banner']}" if r['banner'] else ""
                f.write(f"  {r['port']:>5}/TCP  {r['service']:<15}{banner}\n")

    print(f"\n  [✓] Results saved to: {filename}")
    return filename


# ─────────────────────────────────────────────
# SECTION 6: Port range parser
# Handles formats like "80", "1-1000", "top100"
# ─────────────────────────────────────────────
TOP_100_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
    993, 995, 1723, 3306, 3389, 5900, 8080, 8443, 8888, 27017,
    6379, 5432, 1433, 1521, 2049, 2181, 4444, 5000, 6000, 7001,
    7070, 8000, 8081, 8888, 9000, 9090, 9200, 9300, 10000, 27017,
    50000, 50070, 50090, 60000
]

def parse_ports(port_arg):
    """Parse port argument into a list of integers."""
    if port_arg == "top100":
        return TOP_100_PORTS
    elif "-" in port_arg:
        start, end = port_arg.split("-")
        return list(range(int(start), int(end) + 1))
    else:
        return [int(p) for p in port_arg.split(",")]


# ─────────────────────────────────────────────
# SECTION 7: Resolve hostname to IP
# ─────────────────────────────────────────────
def resolve_target(target):
    """Convert a hostname like 'scanme.nmap.org' to an IP address."""
    try:
        ip = socket.gethostbyname(target)
        if ip != target:
            print(f"  [i] Resolved {target} → {ip}")
        return ip
    except socket.gaierror:
        print(f"  [!] Could not resolve host: {target}")
        sys.exit(1)


# ─────────────────────────────────────────────
# SECTION 8: Interactive menu mode
# ─────────────────────────────────────────────
def menu_mode():
    """Simple text menu for users who prefer not to use CLI flags."""
    print("\n" + "=" * 50)
    print("       PyPortScan — Interactive Mode")
    print("=" * 50)

    target = input("\n  Enter target IP or hostname: ").strip()

    print("\n  Port options:")
    print("    1) Top 100 common ports")
    print("    2) Range (e.g. 1-1000)")
    print("    3) Custom list (e.g. 80,443,8080)")
    choice = input("\n  Choose [1/2/3]: ").strip()

    if choice == "1":
        ports = TOP_100_PORTS
    elif choice == "2":
        r = input("  Enter range (start-end): ").strip()
        ports = parse_ports(r)
    else:
        custom = input("  Enter ports (comma-separated): ").strip()
        ports = parse_ports(custom)

    threads = input("\n  Threads [default 100]: ").strip()
    threads = int(threads) if threads.isdigit() else 100

    banners = input("  Grab service banners? [y/n, default y]: ").strip().lower()
    grab = banners != "n"

    export = input("  Export results? [txt/json/no, default no]: ").strip().lower()

    ip = resolve_target(target)
    start_time = datetime.now()
    results = run_scan(ip, ports, threads=threads, grab_banners=grab)
    elapsed = (datetime.now() - start_time).total_seconds()

    print(f"\n  ─────────────────────────────")
    print(f"  Scan complete: {len(results)} open port(s) found")
    print(f"  Time elapsed : {elapsed:.2f}s")

    if export in ("txt", "json"):
        export_results(target, results, fmt=export)


# ─────────────────────────────────────────────
# SECTION 9: CLI argument mode
# For scripting and automation
# ─────────────────────────────────────────────
def cli_mode():
    parser = argparse.ArgumentParser(
        description="PyPortScan — Multi-threaded TCP Port Scanner",
        epilog="Example: python port_scanner.py -t scanme.nmap.org -p 1-1000 -T 150 --export json"
    )
    parser.add_argument("-t", "--target",   required=True, help="Target IP or hostname")
    parser.add_argument("-p", "--ports",    default="top100", help="Ports: 'top100', '1-1024', '80,443'")
    parser.add_argument("-T", "--threads",  type=int, default=100, help="Number of threads (default: 100)")
    parser.add_argument("--no-banners",     action="store_true", help="Skip banner grabbing")
    parser.add_argument("--export",         choices=["txt", "json"], help="Export results format")

    args = parser.parse_args()

    ip = resolve_target(args.target)
    ports = parse_ports(args.ports)

    start_time = datetime.now()
    results = run_scan(ip, ports, threads=args.threads, grab_banners=not args.no_banners)
    elapsed = (datetime.now() - start_time).total_seconds()

    print(f"\n  ─────────────────────────────")
    print(f"  Scan complete: {len(results)} open port(s) found")
    print(f"  Time elapsed : {elapsed:.2f}s")

    if args.export:
        export_results(args.target, results, fmt=args.export)


# ─────────────────────────────────────────────
# SECTION 10: Entry point
# Decides which mode to launch
# ─────────────────────────────────────────────
if __name__ == "__main__":
    print("""
  ██████╗ ██╗   ██╗██████╗  ██████╗ ██████╗ ████████╗███████╗ ██████╗ █████╗ ███╗  ██╗
  ██╔══██╗╚██╗ ██╔╝██╔══██╗██╔═══██╗██╔══██╗╚══██╔══╝██╔════╝██╔════╝██╔══██╗████╗ ██║
  ██████╔╝ ╚████╔╝ ██████╔╝██║   ██║██████╔╝   ██║   ███████╗██║     ███████║██╔██╗██║
  ██╔═══╝   ╚██╔╝  ██╔═══╝ ██║   ██║██╔══██╗   ██║   ╚════██║██║     ██╔══██║██║╚████║
  ██║        ██║   ██║      ╚██████╔╝██║  ██║   ██║   ███████║╚██████╗██║  ██║██║ ╚███║
  ╚═╝        ╚═╝   ╚═╝       ╚═════╝ ╚═╝  ╚═╝   ╚═╝   ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚══╝
  Multi-threaded TCP Port Scanner | For authorized use only
    """)

    # If arguments are passed → CLI mode, otherwise → interactive menu
    if len(sys.argv) > 1:
        cli_mode()
    else:
        menu_mode()
