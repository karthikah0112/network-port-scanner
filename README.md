# 🔍 Network Port Scanner

A multi-threaded TCP port scanner built in Python, inspired by Nmap.
Discovers open ports, identifies running services, and flags high-risk exposure.

## ⚡ Features
- Multi-threaded scanning (100 concurrent threads)
- Supports single IPs, hostnames, and entire subnets (CIDR)
- Identifies services: SSH, HTTP, RDP, DNS, MySQL and more
- Flags high-risk ports: Telnet, RDP, SMB, VNC
- Export results to CSV with `--save`
- No external libraries required (Python standard library only)

## 🚀 Usage
```bash
# Scan common ports on a host
python port_scanner.py scanme.nmap.org

# Scan a port range
python port_scanner.py scanme.nmap.org -p 1-1024

# Scan specific ports
python port_scanner.py 192.168.1.1 -p 22,80,443

# Scan a subnet
python port_scanner.py 192.168.1.0/24 -p common

# Save results to CSV
python port_scanner.py scanme.nmap.org --save
```

## 🧠 Concepts Demonstrated
- TCP 3-way handshake and raw socket programming
- Multi-threading with `concurrent.futures`
- CIDR subnet addressing
- Network security: port exposure and risk assessment

## ⚠️ Legal Notice
Only scan networks and hosts you own or have explicit permission to test.
