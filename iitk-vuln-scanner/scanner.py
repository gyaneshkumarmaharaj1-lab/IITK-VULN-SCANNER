#!/usr/bin/env python3
import socket
import argparse
import sys
from datetime import datetime
from threading import Thread, Lock

# Thread lock to prevent scrambled terminal output
print_lock = Lock()

# A small dictionary simulating a CVE signature database for outdated service banners
VULN_SIGNATURES = {
    "SSH-1.99": "Protocol version 1.99 is obsolete and vulnerable to MITM attacks.",
    "vsFTPd 2.3.4": "Contains a notorious built-in backdoor (CVE-2011-2523).",
    "Apache/2.4.41": "Vulnerable to path traversal and remote code execution (CVE-2021-41773).",
    "bad_mock_banner": "Simulated vulnerability detected."
}

def grab_banner(s):
    """Attempts to retrieve the software banner from an open port."""
    try:
        s.settimeout(2.0)
        # Send a generic newline to trigger a response if the service waits for input
        s.send(b"\r\n")
        banner = s.recv(1024).decode(errors='ignore').strip()
        return banner
    except:
        return None

def check_vulnerabilities(banner):
    """Cross-references the gathered banner with known vulnerable signatures."""
    if not banner:
        return None
    for sig, desc in VULN_SIGNATURES.items():
        if sig.lower() in banner.lower():
            return desc
    return None

def scan_port(target, port):
    """Connects to a specific port and performs banner grabbing and vulnerability checks."""
    try:
        # Establish TCP socket stream
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.5)
        
        result = s.connect_ex((target, port))
        
        if result == 0:
            banner = grab_banner(s)
            vuln_alert = check_vulnerabilities(banner)
            
            # Safely print to terminal using Thread Lock
            with print_lock:
                print(f"[+] Port {port:<5} | OPEN")
                if banner:
                    print(f"    └── [Banner] {banner}")
                if vuln_alert:
                    print(f"    └── ⚠️  [VULNERABILITY] {vuln_alert}")
        s.close()
    except Exception:
        pass

def main():
    parser = argparse.ArgumentParser(description="Multi-Threaded Vulnerability Scanner & Recon Tool")
    parser.add_argument("-t", "--target", required=True, help="Target IP address or Domain (e.g., 127.0.0.1)")
    parser.add_argument("-p", "--ports", default="21,22,80,443,8080", help="Comma-separated ports to scan")
    args = parser.parse_args()

    # Resolve target domain to IP
    try:
        target_ip = socket.gethostbyname(args.target)
    except socket.gaierror:
        print(f"[-] Error: Could not resolve hostname {args.target}")
        sys.exit(1)

    # Parse ports list
    try:
        port_list = [int(p.strip()) for p in args.ports.split(",")]
    except ValueError:
        print("[-] Error: Invalid port list format. Use numbers separated by commas (e.g., 22,80,443).")
        sys.exit(1)

    print("=" * 60)
    print(f" PyRecon Scanner v1.0 | Target: {target_ip} ({args.target})")
    print(f" Scan Started at      : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 60)

    threads = []
    
    # Spawn a unique thread for every port to execute concurrent scanning
    for port in port_list:
        t = Thread(target=scan_port, args=(target_ip, port))
        threads.append(t)
        t.start()

    # Wait for all background threads to complete execution
    for t in threads:
        t.join()

    print("\n[INFO] Scan sequence completed successfully.")

if __name__ == "__main__":
    main()
