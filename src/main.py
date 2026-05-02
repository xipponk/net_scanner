#!/usr/bin/env python3
# src/main.py
# Network Scanner with OS Detection, Mock Mode, and CSV Export

import sys
import csv
import random
import ipaddress
from datetime import datetime
from scapy.all import ARP, Ether, srp, IP, ICMP, sr1
import nmap


# ──────────────────────────────────────────────
# OS Detection: Guess OS from TTL value
# ──────────────────────────────────────────────

def detect_os(ttl):
    """
    Guess the operating system based on the initial TTL value.
    Common default TTL values:
      - 32     : Some embedded devices / older systems
      - 64     : Linux, macOS, FreeBSD, Android
      - 128    : Windows family
      - 255    : Cisco IOS, Solaris, AIX
    """
    if ttl is None:
        return "Unknown"

    if ttl <= 32:
        return "Embedded Device / Old System (TTL ≤ 32)"
    elif ttl <= 64:
        return "Linux / macOS / Unix (TTL ~64)"
    elif ttl <= 128:
        return "Windows (TTL ~128)"
    elif ttl <= 255:
        return "Cisco / Solaris (TTL ~255)"
    else:
        return "Unknown"


# ──────────────────────────────────────────────
# IP / CIDR Validation
# ──────────────────────────────────────────────

def validate_ip_range(ip_range):
    """
    Validate that the input is a proper IP/CIDR notation (e.g. 192.168.1.0/24).
    Requires the CIDR suffix (e.g. /24). Returns True if valid, False otherwise.
    """
    if "/" not in ip_range:
        return False
    try:
        ipaddress.ip_network(ip_range, strict=False)
        return True
    except ValueError:
        return False


# ──────────────────────────────────────────────
# Real Network Scan (uses Scapy and Nmap)
# ──────────────────────────────────────────────

def scan_real(ip_range, port_scan=True, ports=None, timeout=1):
    """
    Perform a real ARP scan on the given IP range.
    Returns a list of dicts with: ip, mac, ttl, os, open_ports, service_banners
    """
    # Initialize Nmap PortScanner
    nm = nmap.PortScanner()

    # ARP discovery
    arp = ARP(pdst=ip_range)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether / arp
    result = srp(packet, timeout=3, verbose=0)[0]

    clients_list = []
    for sent, received in result:
        ip_addr = received.psrc
        mac_addr = received.hwsrc

        # Send ICMP Echo Request to get TTL for OS detection
        ttl = None
        os_guess = "Unknown"
        try:
            icmp_packet = IP(dst=ip_addr) / ICMP()
            ping_response = sr1(icmp_packet, timeout=2, verbose=0)
            if ping_response:
                ttl = ping_response.ttl
                os_guess = detect_os(ttl)
        except Exception:
            # If ICMP fails (e.g. host blocks ping), fall back to MAC-based guess
            os_guess = "Unknown (ICMP blocked)"

        open_ports = []
        service_banners = {}

        if port_scan:
            try:
                nm.scan(ip_addr, ports=ports, arguments=f"-sT -p {ports} --open --timeout={timeout}s")
                for proto in nm[ip_addr].all_protocols():
                    lport = nm[ip_addr][proto].keys()
                    for port in lport:
                        open_ports.append(int(port))
                        service_banners[port] = nm[ip_addr][proto][port]['name']
            except Exception as e:
                print(f"[!] Port scanning failed for {ip_addr}: {e}")

        client_dict = {
            "ip": ip_addr,
            "mac": mac_addr,
            "ttl": ttl,
            "os": os_guess,
            "open_ports": open_ports,
            "service_banners": service_banners
        }
        clients_list.append(client_dict)

    return clients_list


# ──────────────────────────────────────────────
# Mock (Test) Scan — returns simulated data
# ──────────────────────────────────────────────

def scan_mock(ip_range):
    """
    Generate simulated scan results for testing purposes.
    Returns a list of dicts with: ip, mac, ttl, os, open_ports, service_banners
    """
    # Generate a few fake hosts with realistic-looking data
    fake_oui = [
        "00:1A:2B",  # Cisco
        "00:1B:44",  # Dell
        "00:23:5E",  # Intel
        "3C:5A:B4",  # Intel
        "B8:27:EB",  # Raspberry Pi
        "00:50:56",  # VMware
        "08:00:27",  # VirtualBox
        "FC:AA:14",  # Google
    ]

    fake_ttls = [64, 64, 128, 64, 255, 128, 64, 64]
    fake_os_list = [
        "Linux / macOS / Unix (TTL ~64)",
        "Linux / macOS / Unix (TTL ~64)",
        "Windows (TTL ~128)",
        "Linux / macOS / Unix (TTL ~64)",
        "Cisco / Solaris (TTL ~255)",
        "Windows (TTL ~128)",
        "Linux / macOS / Unix (TTL ~64)",
        "Linux / macOS / Unix (TTL ~64)",
    ]
    fake_ips = [
        "192.168.1.1",
        "192.168.1.10",
        "192.168.1.20",
        "192.168.1.50",
        "192.168.1.100",
        "192.168.1.105",
        "192.168.1.150",
        "192.168.1.200",
    ]

    clients_list = []
    for i in range(min(len(fake_ips), len(fake_oui))):
        client_dict = {
            "ip": fake_ips[i],
            "mac": fake_oui[i] + f":{random.randint(0x00, 0xFF):02X}:{random.randint(0x00, 0xFF):02X}:{random.randint(0x00, 0xFF):02X}",
            "ttl": fake_ttls[i],
            "os": fake_os_list[i],
            "open_ports": [],
            "service_banners": {}
        }
        clients_list.append(client_dict)

    return clients_list


# ──────────────────────────────────────────────
# Display Results
# ──────────────────────────────────────────────

def display_result(results):
    """Print scan results as a formatted table."""
    if not results:
        print("\n[!] No hosts found.")
        return

    print("\n" + "=" * 108)
    print(f"{'IP Address':<18} {'MAC Address':<20} {'TTL':<8} {'OS Guess':<30} {'Open Ports':<40} {'Service Banners'}")
    print("=" * 108)
    for client in results:
        ttl_str = str(client["ttl"]) if client["ttl"] else "N/A"
        open_ports_str = ', '.join(map(str, client["open_ports"])) if client["open_ports"] else "None"
        service_banners_str = ', '.join(f"{port}: {service}" for port, service in client["service_banners"].items()) if client["service_banners"] else "None"
        print(f"{client['ip']:<18} {client['mac']:<20} {ttl_str:<8} {client['os']:<30} {open_ports_str:<40} {service_banners_str}")
    print("=" * 108)
    print(f"\n[+] Total hosts found: {len(results)}")


# ──────────────────────────────────────────────
# CSV Export
# ──────────────────────────────────────────────

def save_to_csv(results, filename=None):
    """Save scan results to a CSV file."""
    if not results:
        print("[!] No results to save.")
        return

    if filename is None:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"scan_results_{timestamp}.csv"

    try:
        with open(filename, mode="w", newline="") as csvfile:
            fieldnames = ["ip", "mac", "ttl", "os", "open_ports", "service_banners"]
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            writer.writeheader()
            for client in results:
                open_ports_str = ', '.join(map(str, client["open_ports"])) if client["open_ports"] else ""
                service_banners_str = ', '.join(f"{port}:{service}" for port, service in client["service_banners"].items()) if client["service_banners"] else ""
                writer.writerow({
                    "ip": client["ip"],
                    "mac": client["mac"],
                    "ttl": str(client["ttl"]) if client["ttl"] is not None else "",
                    "os": client["os"],
                    "open_ports": open_ports_str,
                    "service_banners": service_banners_str
                })
        print(f"[+] Results saved to: {filename}")
    except IOError as e:
        print(f"[!] Error writing CSV file: {e}")


# ──────────────────────────────────────────────
# User Input Helpers
# ──────────────────────────────────────────────

def get_ip_range_from_user():
    """Prompt user for IP range and validate it."""
    while True:
        ip_range = input("\n[?] Enter IP range to scan (e.g. 192.168.1.0/24): ").strip()
        if not ip_range:
            print("[!] IP range cannot be empty. Please try again.")
            continue
        if validate_ip_range(ip_range):
            return ip_range
        else:
            print("[!] Invalid IP range format. Use CIDR notation (e.g. 192.168.1.0/24).")


def get_mode_from_user():
    """Let user choose between real scan and mock/test mode."""
    print("\n[?] Select scan mode:")
    print("    1. Real network scan (requires root/admin)")
    print("    2. Mock test mode (simulated data, no network required)")
    while True:
        choice = input("    Enter choice (1 or 2): ").strip()
        if choice == "1":
            return "real"
        elif choice == "2":
            return "mock"
        else:
            print("[!] Invalid choice. Please enter 1 or 2.")


def get_ports_from_user():
    """Prompt user for ports to scan."""
    while True:
        ports = input("\n[?] Enter ports to scan (e.g., 80,443,8080 or 1-1024): ").strip()
        if not ports:
            return "21,22,23,25,53,80,443,3306,3389,5900,8080,8443"
        try:
            # Validate port format
            for part in ports.split(','):
                if '-' in part:
                    start, end = map(int, part.split('-'))
                    if not (1 <= start < end <= 65535):
                        raise ValueError
                elif not (1 <= int(part) <= 65535):
                    raise ValueError
            return ports
        except ValueError:
            print("[!] Invalid port format. Use e.g., 80,443,8080 or 1-1024.")


def get_timeout_from_user():
    """Prompt user for scan timeout."""
    while True:
        try:
            timeout = int(input("\n[?] Enter port scan timeout in seconds (default: 1): ").strip() or 1)
            if timeout > 0:
                return timeout
            else:
                print("[!] Timeout must be a positive integer.")
        except ValueError:
            print("[!] Invalid input. Please enter a valid number.")


def get_port_scan_flag():
    """Prompt user to skip port scanning."""
    choice = input("\n[?] Skip port scanning? (y/N): ").strip().lower()
    return choice in ("y", "yes")


def ask_save_csv():
    """Ask user if they want to save results to CSV."""
    choice = input("\n[?] Save results to CSV file? (y/N): ").strip().lower()
    return choice in ("y", "yes")


# ──────────────────────────────────────────────
# Main Entry Point
# ──────────────────────────────────────────────

def main():
    print("=" * 50)
    print("     Network Scanner v2.1")
    print("     ARP Scan + OS Detection + Port Scanning")
    print("=" * 50)

    try:
        # Step 1: Choose mode
        mode = get_mode_from_user()

        # Step 2: Get IP range
        target_ip = get_ip_range_from_user()

        # Step 3: Get scan options
        port_scan = not get_port_scan_flag()
        ports = get_ports_from_user() if port_scan else None
        timeout = get_timeout_from_user() if port_scan else None

        # Step 4: Perform scan
        print(f"\n[*] Scanning {target_ip} ...")
        if mode == "real":
            try:
                results = scan_real(target_ip, port_scan=port_scan, ports=ports, timeout=timeout)
            except PermissionError:
                print("[!] Permission denied. Scapy requires root/admin privileges.")
                print("    Try running with: sudo python src/main.py")
                sys.exit(1)
            except Exception as e:
                print(f"[!] Scan failed: {e}")
                sys.exit(1)
        else:
            results = scan_mock(target_ip, port_scan=port_scan, ports=ports, timeout=timeout)
            print("[*] Using mock mode (simulated data).")

        # Step 5: Display results
        display_result(results)

        # Step 6: Ask to save CSV
        if results and ask_save_csv():
            save_to_csv(results)

    except KeyboardInterrupt:
        print("\n[!] Scan cancelled by user.")
        sys.exit(0)
    except Exception as e:
        print(f"\n[!] Unexpected error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()