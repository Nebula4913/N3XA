import time
import random
import logging
import os
from scapy.all import IP, TCP, UDP, ICMP, send

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(message)s')

TARGET_IP = "127.0.0.1"
IFACE = "\\Device\\NPF_Loopback"

def simulate_syn_flood(count=200):
    logging.info(f"--- Simulating SYN FLOOD ({count} packets) ---")
    fake_src = "127.0.0.1" if TARGET_IP == "127.0.0.1" else f"{random.randint(45, 180)}.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}"
    for i in range(count):
        src_port = random.randint(1024, 65535)
        packet = IP(src=fake_src, dst=TARGET_IP)/TCP(sport=src_port, dport=80, flags="S")
        send(packet, verbose=0, iface=IFACE)
        if i % 50 == 0:
            logging.info(f"Sent {i} packets from {fake_src}...")
        time.sleep(0.01)

def simulate_port_scan(count=50):
    logging.info(f"--- Simulating PORT SCAN ({count} ports) ---")
    fake_src = "127.0.0.1" if TARGET_IP == "127.0.0.1" else f"{random.randint(20, 40)}.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}"
    for i in range(count):
        target_port = random.randint(20, 1000)
        packet = IP(src=fake_src, dst=TARGET_IP)/TCP(dport=target_port, flags="S")
        send(packet, verbose=0, iface=IFACE)
        time.sleep(0.05)

def simulate_heavy_traffic(duration=10):
    logging.info(f"--- Simulating HEAVY TRAFFIC ({duration}s) ---")
    end_time = time.time() + duration
    fake_src = "127.0.0.1" if TARGET_IP == "127.0.0.1" else "203.0.113.5"
    while time.time() < end_time:
        payload = "X" * 1400
        packet = IP(src=fake_src, dst=TARGET_IP)/UDP(dport=443)/payload
        send(packet, verbose=0, iface=IFACE)

def simulate_file_attack():
    logging.info("--- Simulating FILE ATTACK (FIM Test) ---")
    target_file = os.path.join(os.path.dirname(__file__), "..", "test_file.txt")
    try:
        with open(target_file, "a") as f:
            f.write(f"\n[DETECT_ME] Malicious injection at {time.time()}")
        logging.info(f"Modified {target_file}")
    except Exception as e:
        logging.error(f"Failed to modify file: {e}")

if __name__ == "__main__":
    print("========================================")
    print("   N3XA THREAT SIMULATOR (SPOOFED)")
    print("========================================")
    print("1. simulate SYN Flood (DoS)")
    print("2. Simulate Port Scan")
    print("3. Simulate High Bandwidth / Anomaly")
    print("4. Simulate File Modification (FIM)")
    print("5. Run All (Sequential)")

    choice = input("Select Attack Type (1-5): ")
    target = input(f"Target IP [Default: {TARGET_IP}]: ")
    if target:
        TARGET_IP = target
        IFACE = "\\Device\\NPF_Loopback" if TARGET_IP == "127.0.0.1" else None

    if choice == '1':
        simulate_syn_flood()
    elif choice == '2':
        simulate_port_scan()
    elif choice == '3':
        simulate_heavy_traffic()
    elif choice == '4':
        simulate_file_attack()
    elif choice == '5':
        simulate_syn_flood()
        time.sleep(2)
        simulate_port_scan()
        time.sleep(2)
        simulate_heavy_traffic()
        time.sleep(2)
        simulate_file_attack()

    print("Simulation Complete.")
