# Network Scanner Project

## Description
A feature-rich network scanner built using Python and the Scapy library. This tool can scan networks, identify hosts, perform OS detection via TTL analysis, and export results to CSV.

## Features
- **ARP Network Scan** — Discover active hosts on your local network
- **OS Detection** — Guess operating system from TTL values (Linux/macOS ~64, Windows ~128, Cisco ~255)
- **Mock Test Mode** — Test without a real network using simulated data
- **CSV Export** — Save scan results to a timestamped CSV file
- **Interactive CLI** — User-friendly prompts with input validation

## Requirements
- Python 3.6+
- Scapy library
- Root/administrator privileges (required for real network scans)

## Installation

1. Clone the repository:
   ```sh
   git clone https://github.com/xipponk/net_scanner.git
   cd net_scanner
   ```

2. Install dependencies:
   ```sh
   pip install -r requirements.txt
   ```

## Usage

### Run the scanner
```sh
# Real network scan (requires root)
sudo python src/main.py

# Or without root (only mock mode will work)
python src/main.py
```

### Interactive walkthrough
When you run the program, you'll be guided through:
1. **Select mode**: Choose `1` for real scan or `2` for mock (test) mode
2. **Enter IP range**: Provide a CIDR-notation range (e.g. `192.168.1.0/24`)
3. **View results**: See a formatted table with IP, MAC, TTL, and OS guess
4. **Save results**: Optionally export to a CSV file

### Example session
```
$ sudo python src/main.py
==================================================
     Network Scanner v2.0
     ARP Scan + OS Detection
==================================================

[?] Select scan mode:
    1. Real network scan (requires root/admin)
    2. Mock test mode (simulated data, no network required)
    Enter choice (1 or 2): 2

[?] Enter IP range to scan (e.g. 192.168.1.0/24): 192.168.1.0/24

[*] Scanning 192.168.1.0/24 ...
[*] Using mock mode (simulated data).

================================================================================
IP Address         MAC Address          TTL      OS Guess
================================================================================
192.168.1.1        00:1A:2B:3C:4D:5E   255      Cisco / Solaris (TTL ~255)
192.168.1.10       00:1B:44:3C:4D:5E   64       Linux / macOS / Unix (TTL ~64)
192.168.1.20       00:23:5E:3C:4D:5E   128      Windows (TTL ~128)
...

[+] Total hosts found: 8

[?] Save results to CSV file? (y/N): y
[+] Results saved to: scan_results_20260429_151000.csv
```

## OS Detection Reference

| TTL Range | Likely OS |
|-----------|-----------|
| ≤ 32 | Embedded Device / Old System |
| 33 – 64 | Linux, macOS, FreeBSD, Android |
| 65 – 128 | Windows family |
| 129 – 255 | Cisco IOS, Solaris, AIX |

> **Note**: OS detection via TTL is best-effort and can be fooled by custom configurations or NAT devices.

## Testing

Run the test suite (no root/network required — uses mock mode):
```sh
pytest tests/ -v
```

Or with unittest directly:
```sh
python -m unittest tests.test_scanner -v
```

### Test coverage
- Mock scan returns proper data structures
- OS detection logic (all TTL ranges)
- IP/CIDR input validation
- CSV export creates valid files

## Project Structure

```
Net_Scanner/
├── src/
│   └── main.py          # Main scanner with all features
├── tests/
│   └── test_scanner.py  # Unit tests (mock mode only)
├── requirements.txt     # Python dependencies
├── README.md            # This file
└── .gitignore           # Git ignore rules
```

## License
MIT License
