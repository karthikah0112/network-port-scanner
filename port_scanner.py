#!/usr/bin/env python3
"""
Network Port Scanner
====================
A multi-threaded TCP port scanner inspired by Nmap.
Discovers open ports, identifies services, and flags high-risk exposure.

Usage:
    python port_scanner.py 192.168.1.1
    python port_scanner.py 192.168.1.0/24 -p common
    python port_scanner.py scanme.nmap.org -p 1-1024 --save
    python port_scanner.py 10.0.0.1 -p 22,80,443

Requirements: Python 3.8+ (standard library only)
"""

import socket
import ipaddress
import argparse
import csv
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

# -------------------------------------------------
# Service dictionary: port -> service name
# -------------------------------------------------
SERVICES = {
    21: "FTP",       22: "SSH",        23: "Telnet",    25: "SMTP",
    53: "DNS",       67: "DHCP",       69: "TFTP",      80: "HTTP",
    110: "POP3",     119: "NNTP",      123: "NTP",      135: "RPC",
    137: "NetBIOS",  139: "NetBIOS",   143: "IMAP",     161: "SNMP",
    389: "LDAP",     443: "HTTPS",     445: "SMB",      465: "SMTPS",
    514: "Syslog",   587: "SMTP",      636: "LDAPS",    993: "IMAPS",
    995: "POP3S",    1433: "MSSQL",    1521: "Oracle",  3306: "MySQL",
    3389: "RDP",     5432: "PostgreSQL", 5900: "VNC",   6379: "Redis",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB",
}

# Ports associated with known security risks
HIGH_RISK_PORTS = {23, 21, 135, 137, 139, 445, 1433, 3389, 5900}


# -------------------------------------------------
# Core scanning logic
# -------------------------------------------------

def scan_port(host, port, timeout=1.0):
    """
    Attempt a TCP 3-way handshake to host:port.
    Returns a result dict if the port is open, None otherwise.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((host, port)) == 0:
                return {
                    "host": host,
                    "port": port,
                    "service": SERVICES.get(port, "Unknown"),
                    "risk": "HIGH RISK" if port in HIGH_RISK_PORTS else "Normal",
                }
    except (socket.timeout, socket.error, OSError):
        pass
    return None


def scan_host(host, ports, threads=100, timeout=1.0):
    """Scan all specified ports on a single host using a thread pool."""
    print(f"\n  [*] Scanning {host}  ({len(ports)} ports, {threads} threads)...")
    open_ports = []

    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(scan_port, host, p, timeout): p for p in ports}
        for future in as_completed(futures):
            result = future.result()
            if result:
                open_ports.append(result)

    return sorted(open_ports, key=lambda x: x["port"])


# -------------------------------------------------
# Target resolution & port parsing
# -------------------------------------------------

def resolve_target(target):
    """
    Expand CIDR notation into a list of host IPs,
    or resolve a hostname to its IP address.
    """
    try:
        network = ipaddress.ip_network(target, strict=False)
        hosts = [str(ip) for ip in network.hosts()]
        if len(hosts) > 254:
            confirm = input(f"  [!] {len(hosts)} hosts found. Continue? (y/N): ")
            if confirm.lower() != "y":
                return []
        return hosts
    except ValueError:
        try:
            return [socket.gethostbyname(target)]
        except socket.gaierror:
            print(f"  [!] Cannot resolve target: {target}")
            return []


def parse_ports(arg):
    """
    Parse port argument into a list of integers.
    Supports: 'common', '1-1024', '22,80,443', or a single port.
    """
    if arg == "common":
        return sorted(SERVICES.keys())
    if "-" in arg and "," not in arg:
        start, end = arg.split("-")
        return list(range(int(start), int(end) + 1))
    if "," in arg:
        return [int(p.strip()) for p in arg.split(",")]
    return [int(arg)]


# -------------------------------------------------
# Output helpers
# -------------------------------------------------

def print_banner():
    print()
    print("=" * 50)
    print("        Network Port Scanner v1.0")
    print("   Multi-threaded TCP/IP Security Scanner")
    print("=" * 50)


def print_host_results(host, open_ports):
    """Display open port results for a single host."""
    if not open_ports:
        print(f"  [=] No open ports found on {host}")
        return

    print(f"\n  Host: {host}  |  Open ports: {len(open_ports)}")
    print(f"  {'PORT':<7} {'SERVICE':<16} {'RISK LEVEL'}")
    print(f"  {'-' * 42}")
    for r in open_ports:
        flag = "<<< HIGH RISK >>>" if r["risk"] == "HIGH RISK" else ""
        print(f"  {r['port']:<7} {r['service']:<16} {flag}")


def save_report(results, filename):
    """Export all results to a CSV file."""
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["host", "port", "service", "risk"])
        writer.writeheader()
        writer.writerows(results)
    print(f"\n  [+] Report saved: {filename}")


# -------------------------------------------------
# Entry point
# -------------------------------------------------

def main():
    print_banner()

    parser = argparse.ArgumentParser(
        description="Multi-threaded Network Port Scanner",
        epilog=(
            "Examples:\n"
            "  python port_scanner.py 192.168.1.1\n"
            "  python port_scanner.py 192.168.1.0/24 -p common\n"
            "  python port_scanner.py scanme.nmap.org -p 1-1024\n"
            "  python port_scanner.py 10.0.0.1 -p 22,80,443 --save\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("target",
                        help="IP address, hostname, or CIDR subnet (e.g. 192.168.1.0/24)")
    parser.add_argument("-p", "--ports", default="common",
                        help="Ports to scan: 'common', '1-1024', '22,80,443' (default: common)")
    parser.add_argument("-t", "--threads", type=int, default=100,
                        help="Concurrent threads (default: 100)")
    parser.add_argument("--timeout", type=float, default=1.0,
                        help="Connection timeout per port in seconds (default: 1.0)")
    parser.add_argument("--save", action="store_true",
                        help="Export results to a timestamped CSV report")
    args = parser.parse_args()

    start_time = datetime.now()
    print(f"\n  Target  : {args.target}")
    print(f"  Ports   : {args.ports}")
    print(f"  Threads : {args.threads}")
    print(f"  Started : {start_time.strftime('%Y-%m-%d %H:%M:%S')}")

    # Resolve target
    hosts = resolve_target(args.target)
    if not hosts:
        return

    # Parse ports
    ports = parse_ports(args.ports)
    all_results = []

    # Scan each host
    for host in hosts:
        found = scan_host(host, ports, args.threads, args.timeout)
        print_host_results(host, found)
        all_results.extend(found)

    # Summary
    elapsed = (datetime.now() - start_time).total_seconds()
    risky = [r for r in all_results if r["risk"] == "HIGH RISK"]

    print(f"\n  {'=' * 40}")
    print(f"  SCAN COMPLETE")
    print(f"  {'=' * 40}")
    print(f"  Hosts scanned    : {len(hosts)}")
    print(f"  Open ports found : {len(all_results)}")
    print(f"  High-risk ports  : {len(risky)}")
    print(f"  Time elapsed     : {elapsed:.2f}s")
    print(f"  {'=' * 40}")

    if risky:
        print(f"\n  [!] HIGH RISK PORTS DETECTED:")
        for r in risky:
            print(f"      -> {r['host']}:{r['port']} ({r['service']})")

    if args.save:
        filename = f"scan_{start_time.strftime('%Y%m%d_%H%M%S')}.csv"
        save_report(all_results, filename)

    print()


if __name__ == "__main__":
    main()
