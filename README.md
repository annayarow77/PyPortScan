# PyPortScan 🔍

A multi-threaded TCP port scanner built in Python.

## Features
- TCP connect scanning
- Service & banner detection
- Multi-threading (100x faster than single-threaded)
- DNS hostname resolution
- Export results to TXT or JSON
- Interactive menu + CLI mode

## Usage

# Interactive menu
python port_scanner.py

# CLI mode
python port_scanner.py -t scanme.nmap.org -p top100
python port_scanner.py -t 192.168.1.1 -p 1-1024 -T 200 --export json

## Sample Output
Port    22/TCP  OPEN  [SSH]  → SSH-2.0-OpenSSH_6.6.1p1 Ubuntu
Port    80/TCP  OPEN  [HTTP] → HTTP/1.1 200 OK

## ⚠️ Legal Disclaimer
Only scan targets you own or have explicit permission to scan.

## Skills Demonstrated
- Python socket programming
- TCP/IP networking
- Multi-threading & concurrency
- Cybersecurity reconnaissance techniques
