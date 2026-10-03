"""
N3XA Demo Traffic Simulator
============================
Generates realistic fake network traffic on localhost so the dashboard
lights up with detections during a live presentation.

Usage:
    py demo_simulate.py           # Run all attack scenarios
    py demo_simulate.py --quick   # Quick burst of 3 attacks
"""

import socket
import time
import random
import sys
import os

# Force UTF-8 output on Windows
if sys.platform == 'win32':
    os.environ['PYTHONIOENCODING'] = 'utf-8'
    try:
        sys.stdout.reconfigure(encoding='utf-8')
        sys.stderr.reconfigure(encoding='utf-8')
    except Exception:
        pass

TARGET_HOST = "127.0.0.1"

def send_udp_burst(target_port, count=50, payload_size=64, delay=0.01):
    """Send a burst of UDP packets to trigger flow detection."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    payload = random.randbytes(payload_size)
    for _ in range(count):
        try:
            sock.sendto(payload, (TARGET_HOST, target_port))
        except Exception:
            pass
        time.sleep(delay)
    sock.close()

def send_tcp_connections(target_port, count=20, delay=0.05):
    """Open rapid TCP connections to simulate scanning/attacks."""
    for _ in range(count):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.5)
            sock.connect_ex((TARGET_HOST, target_port))
            sock.send(b"GET / HTTP/1.1\r\nHost: target\r\n\r\n")
            sock.close()
        except Exception:
            pass
        time.sleep(delay)

def simulate_dos_attack():
    """Simulate a DoS/SYN Flood targeting port 80."""
    print("[ATTACK] Simulating DoS Hulk attack on port 80...")
    send_udp_burst(target_port=80, count=200, payload_size=512, delay=0.005)
    print("     >> DoS simulation complete (200 packets)")

def simulate_port_scan():
    """Simulate a port scan across multiple ports."""
    print("[ATTACK] Simulating Port Scan across 50 ports...")
    ports = random.sample(range(1, 1024), 50)
    for port in ports:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.1)
            sock.connect_ex((TARGET_HOST, port))
            sock.close()
        except Exception:
            pass
        time.sleep(0.02)
    print("     >> Port scan simulation complete (50 ports)")

def simulate_sql_injection():
    """Simulate web attack traffic on port 80."""
    print("[ATTACK] Simulating SQL Injection attack on port 80...")
    payloads = [
        b"GET /login?user=admin'%20OR%201=1-- HTTP/1.1\r\nHost: target\r\n\r\n",
        b"POST /api/auth HTTP/1.1\r\nHost: target\r\nContent-Type: application/json\r\n\r\n{\"user\":\"' UNION SELECT * FROM users--\"}",
        b"GET /search?q=1%20AND%20SLEEP(5) HTTP/1.1\r\nHost: target\r\n\r\n",
    ]
    for i in range(15):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.5)
            sock.connect_ex((TARGET_HOST, 80))
            sock.send(random.choice(payloads))
            sock.close()
        except Exception:
            pass
        time.sleep(0.1)
    print("     >> SQL Injection simulation complete (15 requests)")

def simulate_botnet_traffic():
    """Simulate heavy botnet-like traffic with high bandwidth."""
    print("[ATTACK] Simulating Botnet C2 traffic on port 443...")
    send_udp_burst(target_port=443, count=100, payload_size=2048, delay=0.003)
    print("     >> Botnet traffic simulation complete (100 large packets)")

def simulate_ssh_brute_force():
    """Simulate SSH brute force attempts."""
    print("[ATTACK] Simulating SSH Brute Force on port 22...")
    send_tcp_connections(target_port=22, count=30, delay=0.03)
    print("     >> SSH brute force simulation complete (30 attempts)")

def simulate_rdp_exploit():
    """Simulate RDP exploitation attempts (BlueKeep-style)."""
    print("[ATTACK] Simulating RDP Exploit (BlueKeep) on port 3389...")
    send_udp_burst(target_port=3389, count=80, payload_size=1024, delay=0.008)
    print("     >> RDP exploit simulation complete (80 packets)")

def simulate_smb_attack():
    """Simulate SMB/EternalBlue exploit on port 445."""
    print("[ATTACK] Simulating SMB EternalBlue attack on port 445...")
    send_udp_burst(target_port=445, count=60, payload_size=768, delay=0.01)
    print("     >> SMB attack simulation complete (60 packets)")

def simulate_benign_traffic():
    """Generate some benign background traffic."""
    print("[BENIGN] Generating benign background traffic...")
    for port in [80, 443, 8080]:
        send_udp_burst(target_port=port, count=10, payload_size=32, delay=0.1)
    print("     >> Benign traffic generation complete")


def run_full_demo():
    """Run all attack scenarios with pauses for presentation flow."""
    print()
    print("=" * 55)
    print("   N3XA DEMO TRAFFIC SIMULATOR v2.0")
    print("   Generating realistic attack traffic for demo")
    print("=" * 55)
    print()

    scenarios = [
        ("Phase 1: Reconnaissance", [
            simulate_benign_traffic,
            simulate_port_scan,
        ]),
        ("Phase 2: Initial Access", [
            simulate_sql_injection,
            simulate_ssh_brute_force,
        ]),
        ("Phase 3: Exploitation", [
            simulate_rdp_exploit,
            simulate_smb_attack,
        ]),
        ("Phase 4: Impact", [
            simulate_dos_attack,
            simulate_botnet_traffic,
        ]),
    ]

    for phase_name, attacks in scenarios:
        print(f"\n{'='*55}")
        print(f"  {phase_name}")
        print(f"{'='*55}")
        for attack_fn in attacks:
            attack_fn()
            time.sleep(1.5)
        print(f"\n  Waiting 5s for N3XA to process flows...")
        time.sleep(5)

    print("\n" + "="*55)
    print("  ALL DEMO SCENARIOS COMPLETE")
    print("  Open http://localhost:5000 to see the dashboard")
    print("="*55 + "\n")


def run_quick_demo():
    """Quick burst - 3 fast attack scenarios."""
    print()
    print("=" * 55)
    print("   N3XA QUICK DEMO BURST")
    print("=" * 55)
    print()

    simulate_dos_attack()
    time.sleep(2)
    simulate_port_scan()
    time.sleep(2)
    simulate_sql_injection()
    time.sleep(2)

    print("\n  Quick demo complete. Check http://localhost:5000")


if __name__ == "__main__":
    if "--quick" in sys.argv:
        run_quick_demo()
    else:
        run_full_demo()
