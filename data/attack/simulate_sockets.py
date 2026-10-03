import socket
import time
import threading

def scan_port(port):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.05)
        s.connect(("127.0.0.1", port))
        s.close()
    except:
        pass

def simulate_port_scan():
    print("--- Simulating PORT SCAN (Ports 20-500) ---")
    threads = []
    for port in range(20, 500):
        t = threading.Thread(target=scan_port, args=(port,))
        threads.append(t)
        t.start()
        time.sleep(0.005)
    for t in threads:
        t.join()
    print("Port Scan Simulation Complete.")

def flood_worker():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.0)
        s.connect(("127.0.0.1", 5000))
        # Send large payload to trigger heavy traffic (bytes/sec)
        s.sendall(b"X" * 128000)
        s.close()
    except:
        pass

def simulate_heavy_traffic(count=200):
    print(f"--- Simulating HEAVY TRAFFIC ({count} requests) ---")
    threads = []
    for _ in range(count):
        t = threading.Thread(target=flood_worker)
        threads.append(t)
        t.start()
        time.sleep(0.01)
    for t in threads:
        t.join()
    print("Heavy Traffic Simulation Complete.")

if __name__ == "__main__":
    print("========================================")
    print("   N3XA SOCKET-BASED THREAT SIMULATOR")
    print("========================================")
    print("1. Simulate Port Scan (Ports 20-500)")
    print("2. Simulate Heavy Traffic / Load Anomaly")
    print("3. Run Both Sequentially")

    choice = input("Select Action (1-3): ")
    if choice == '1':
        simulate_port_scan()
    elif choice == '2':
        simulate_heavy_traffic()
    elif choice == '3':
        simulate_port_scan()
        time.sleep(2)
        simulate_heavy_traffic()
