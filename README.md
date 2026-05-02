# Network Scanner

## Overview
Network Scanner is a tool that performs ARP scans on a specified IP range, detects operating systems based on TTL values, and provides additional features like port scanning. The scanner can operate in real mode (requires root/admin privileges) or mock/test mode (simulated data).

## Features
- **ARP Scan**: Discover devices on the network.
- **OS Detection**: Guess the operating system of discovered devices based on TTL values.
- **Port Scanning**: Scan specified ports for each discovered host.
  - Default ports: `21, 22, 23, 25, 53, 80, 443, 3306, 3389, 5900, 8080, 8443`
  - Custom port ranges: `--ports <port_list>` (e.g., `--ports 1-1024` or `--ports 80,443,8080`)
  - Port scan timeout: `--timeout <seconds>` (default: 1)
  - Skip port scanning: `--no-portscan`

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

### Real Mode (requires root/admin privileges)
1. Run the scanner:
   ```sh
   sudo python src/main.py
   ```
2. Follow the prompts to enter IP range, choose scan mode, and specify port scanning options if desired.

### Mock Mode (simulated data)
1. Run the scanner in mock mode:
   ```sh
   python src/main.py
   ```
2. Choose `mock` when prompted for scan mode.

## Output
- **Terminal**: Displays a table of discovered devices with IP, MAC, TTL, OS guess, open ports, and service banners.
- **CSV File**: Saves results to a CSV file if requested.

## Example Output
```
===========================================================================================
IP Address       MAC Address        TTL    OS Guess                     Open Ports           Service Banners
===========================================================================================
192.168.1.1      00:1A:2B:3C:4D:5E  64     Linux / macOS / Unix (TTL ~64) 22, 80               ssh: OpenSSH, http: Apache
192.168.1.10     00:1B:44:3C:4D:5E  128    Windows (TTL ~128)             None                 None
...
===========================================================================================

[+] Total hosts found: 2
```

## Contributing
Feel free to contribute by opening issues or pull requests.