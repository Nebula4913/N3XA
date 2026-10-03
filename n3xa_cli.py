#!/usr/bin/env python3
"""
N3XA Autonomous Cybersecurity Mesh — Command Line Interface (CLI)
=================================================================
Unified management interface for installation, initialization, diagnostics,
service lifecycle, and validation of the N3XA platform.

Usage:
    n3xa init        Initialize configuration, environment secrets, and model integrity
    n3xa doctor      Diagnose dependencies, compilers, models, and system privileges
    n3xa start       Build (if necessary) and launch the N3XA core platform & SOC dashboard
    n3xa stop        Gracefully stop running N3XA services
    n3xa status      Display real-time engine metrics, active flows, and defense status
    n3xa test        Execute regression and validation test suites
    n3xa logs        Inspect recent security audit records and alerts
    n3xa version     Print version metadata and model artifact provenance
"""

import os
import sys
import argparse
import subprocess
import shutil
import hashlib
import json
import secrets
import socket
import time
import urllib.request
import urllib.error

# Ensure UTF-8 output on Windows consoles
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
        sys.stderr.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass

# Resolve Repository Paths
CLI_FILE = os.path.abspath(__file__)
REPO_ROOT = os.path.dirname(CLI_FILE)
CORE_DIR = os.path.join(REPO_ROOT, "n3xa-core") if os.path.exists(os.path.join(REPO_ROOT, "n3xa-core")) else REPO_ROOT
MODELS_DIR = os.path.join(CORE_DIR)

PID_FILE = os.path.join(CORE_DIR, "n3xa.pid")
ENV_FILE = os.path.join(CORE_DIR, ".env")
ROOT_ENV_FILE = os.path.join(REPO_ROOT, ".env")

EXPECTED_MODEL_HASHES = {
    "n3xa_live_xgb_model.pkl": "4f087d05bfe0df33ff9dffba1d0f425310a01b4cb55996b09b4cda97157f1697",
    "n3xa_live_anomaly_model.pkl": "4c34515997c24b5bf571f3b82fcaee5fdd7b5652a837d8ac52662e3a7d519398",
    "n3xa_live_label_encoder.pkl": "604bab2bd600c8e9449c6ee03f679a63043fd2b64dd837b44a939273846f8417",
}

VERSION = "1.0.0"

# ANSI Colors
CYAN = "\033[96m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
BOLD = "\033[1m"
DIM = "\033[2m"
RESET = "\033[0m"


def print_banner():
    banner = f"""{CYAN}{BOLD}
    ███╗   ██╗██████╗ ██╗  ██╗ █████╗
    ████╗  ██║╚════██╗╚██╗██╔╝██╔══██╗
    ██╔██╗ ██║ █████╔╝ ╚███╔╝ ███████║
    ██║╚██╗██║ ╚═══██╗ ██╔██╗ ██╔══██║
    ██║ ╚████║██████╔╝██╔╝ ██╗██║  ██║
    ╚═╝  ╚═══╝╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝
    Autonomous Threat Detection & Defense Mesh (v{VERSION})
    {RESET}"""
    print(banner)


def calculate_sha256(filepath):
    if not os.path.exists(filepath):
        return None
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest().lower()


def load_env(env_path):
    env_vars = {}
    if os.path.exists(env_path):
        with open(env_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    env_vars[k.strip()] = v.strip().strip("\"'")
    return env_vars


def cmd_version(args):
    print_banner()
    print(f"{BOLD}N3XA Core Engine:{RESET}   v{VERSION}")
    print(f"{BOLD}Runtime Targets:{RESET}   Rust Core (Tokio/Axum/PyO3) + Python ML Engine")
    print(f"{BOLD}Cryptographic Ledger:{RESET} Post-Quantum Dilithium3 + SHA-256 Merkle Chain")
    print(f"{BOLD}Zero-Trust Architecture:{RESET} 4-Vector Risk Scoring with Dynamic Behavioral Tracking")
    print(f"\n{BOLD}Frozen Model Checkpoints:{RESET}")
    for fname, expected in EXPECTED_MODEL_HASHES.items():
        p = os.path.join(CORE_DIR, fname)
        curr = calculate_sha256(p)
        if curr == expected:
            status = f"{GREEN}VERIFIED (SHA-256 matches release candidate){RESET}"
        elif curr is None:
            status = f"{RED}MISSING{RESET}"
        else:
            status = f"{RED}CORRUPTED / TAMPERED (Hash mismatch){RESET}"
        print(f"  • {fname:<28} : {status}")
        print(f"    Expected: {expected}")
        if curr and curr != expected:
            print(f"    Actual:   {curr}")


def cmd_init(args):
    print_banner()
    print(f"{BOLD}[*] Initializing N3XA Platform Environment...{RESET}\n")

    # 1. Check or generate .env
    target_env = ENV_FILE
    if os.path.exists(target_env) and not args.force:
        print(f"{GREEN}[✓]{RESET} Environment configuration exists at: {target_env}")
    else:
        # Generate secure 256-bit random JWT secret
        jwt_secret = secrets.token_hex(32)
        env_content = f"""# N3XA Autonomous Defense Mesh — Environment Configuration
# Generated automatically by `n3xa init`

# [SECURITY CONFIGURATION]
# HMAC-SHA256 JWT Secret used to sign administrative SOC session tokens (64 hex characters)
N3XA_JWT_SECRET={jwt_secret}

# [OPERATIONAL DEFENSE MODE]
# false = IDS mode (passive detection and forensic ledger logging)
# true  = IPS mode (active biological firewall isolation; requires elevated privileges)
N3XA_IPS_MODE=false

# [SERVICE BINDING]
N3XA_HOST=127.0.0.1
N3XA_PORT=5000

# [LOGGING]
N3XA_LOG_LEVEL=INFO
"""
        with open(target_env, "w", encoding="utf-8") as f:
            f.write(env_content)
        # Also copy to root if different
        if REPO_ROOT != CORE_DIR:
            try:
                with open(ROOT_ENV_FILE, "w", encoding="utf-8") as f:
                    f.write(env_content)
            except Exception:
                pass
        print(f"{GREEN}[✓]{RESET} Created secure .env with high-entropy JWT secret (256-bit)")

    # 2. Check model artifacts
    print(f"\n{BOLD}[*] Verifying Shipped ML Model Artifacts...{RESET}")
    models_ok = True
    for fname, expected in EXPECTED_MODEL_HASHES.items():
        fpath = os.path.join(CORE_DIR, fname)
        h = calculate_sha256(fpath)
        if h == expected:
            print(f"  {GREEN}[✓]{RESET} {fname} (SHA-256: {h[:16]}...)")
        else:
            models_ok = False
            print(f"  {RED}[✗]{RESET} {fname}: " + ("Missing" if h is None else "Integrity mismatch!"))

    if not models_ok:
        print(f"\n{RED}[!] Warning: One or more model artifacts are missing or corrupted.{RESET}")
        print("    Ensure models are located in n3xa-core/ before launching.")
        return 1

    print(f"\n{GREEN}{BOLD}[SUCCESS]{RESET} N3XA successfully initialized.")
    print(f"Next steps:")
    print(f"  1. Run {CYAN}n3xa doctor{RESET} to verify system dependencies.")
    print(f"  2. Run {CYAN}n3xa start{RESET} to launch the detection engine and SOC dashboard.")
    return 0


def cmd_doctor(args):
    print_banner()
    print(f"{BOLD}[*] Running N3XA Pre-Flight System Diagnostics...{RESET}\n")
    all_ok = True

    # 1. OS & Platform
    print(f"{BOLD}1. Platform Environment:{RESET}")
    print(f"   OS:       {sys.platform} ({os.name})")
    print(f"   Python:   {sys.version.split()[0]} ({sys.executable})")
    if sys.version_info < (3, 10):
        print(f"   {RED}[✗]{RESET} Python 3.10 or higher is required. Found: {sys.version.split()[0]}")
        all_ok = False
    else:
        print(f"   {GREEN}[✓]{RESET} Python version supported.")

    # 2. Python Packages
    print(f"\n{BOLD}2. Python Inference Dependencies:{RESET}")
    required_pkgs = ["numpy", "pandas", "sklearn", "xgboost", "joblib"]
    for pkg in required_pkgs:
        try:
            mod = __import__(pkg)
            ver = getattr(mod, "__version__", "installed")
            print(f"   {GREEN}[✓]{RESET} {pkg:<14} (v{ver})")
        except ImportError:
            print(f"   {RED}[✗]{RESET} {pkg:<14} NOT FOUND (Install with: pip install -r requirements.txt)")
            all_ok = False

    # 3. Rust & Cargo
    print(f"\n{BOLD}3. Rust Core Build Toolchain:{RESET}")
    cargo_path = shutil.which("cargo")
    rustc_path = shutil.which("rustc")
    if cargo_path and rustc_path:
        try:
            ver = subprocess.check_output(["cargo", "--version"], text=True).strip()
            print(f"   {GREEN}[✓]{RESET} Cargo:   {ver}")
        except Exception:
            print(f"   {YELLOW}[?]{RESET} Cargo detected at: {cargo_path}")
    else:
        # Check if prebuilt binary exists
        bin_candidates = [
            os.path.join(CORE_DIR, "target", "release", "n3xa.exe"),
            os.path.join(CORE_DIR, "target", "debug", "n3xa.exe"),
            os.path.join(CORE_DIR, "target", "release", "n3xa"),
            os.path.join(CORE_DIR, "target", "debug", "n3xa"),
        ]
        has_binary = any(os.path.exists(b) for b in bin_candidates)
        if has_binary:
            print(f"   {GREEN}[✓]{RESET} Pre-compiled N3XA core binary found in target/.")
        else:
            print(f"   {RED}[✗]{RESET} Rust/Cargo compiler not detected in PATH, and no prebuilt binary found.")
            print("       Install Rust via https://rustup.rs")
            all_ok = False

    # 4. Packet Capture Library
    print(f"\n{BOLD}4. Network Capture Infrastructure:{RESET}")
    if sys.platform == "win32":
        npcap_dir = os.path.join(REPO_ROOT, "npcap-sdk")
        sys_npcap = os.path.exists("C:\\Windows\\System32\\Npcap") or os.path.exists("C:\\Windows\\System32\\wpcap.dll")
        if os.path.exists(npcap_dir) or sys_npcap:
            print(f"   {GREEN}[✓]{RESET} Npcap driver / SDK detected.")
        else:
            print(f"   {YELLOW}[WARN]{RESET} Npcap driver not found in standard system locations.")
            print("          Live raw packet capture requires Npcap (https://npcap.com).")
    else:
        libpcap = shutil.which("pcap-config") or os.path.exists("/usr/include/pcap.h")
        if libpcap:
            print(f"   {GREEN}[✓]{RESET} libpcap headers / configuration detected.")
        else:
            print(f"   {YELLOW}[WARN]{RESET} libpcap not found. Install via: apt install libpcap-dev")

    # 5. Model Integrity
    print(f"\n{BOLD}5. Machine Learning Model Checkpoints:{RESET}")
    for fname, expected in EXPECTED_MODEL_HASHES.items():
        fpath = os.path.join(CORE_DIR, fname)
        h = calculate_sha256(fpath)
        if h == expected:
            print(f"   {GREEN}[✓]{RESET} {fname:<28} SHA-256 Verified")
        elif h is None:
            print(f"   {RED}[✗]{RESET} {fname:<28} MISSING")
            all_ok = False
        else:
            print(f"   {RED}[✗]{RESET} {fname:<28} TAMPERED / HASH MISMATCH")
            all_ok = False

    # 6. Configuration & Secrets
    print(f"\n{BOLD}6. Configuration & Security Tokens:{RESET}")
    if os.path.exists(ENV_FILE):
        env_vars = load_env(ENV_FILE)
        jwt = env_vars.get("N3XA_JWT_SECRET", "")
        if len(jwt) >= 32 and jwt != "replace_with_a_secure_random_64_character_hex_secret_here":
            print(f"   {GREEN}[✓]{RESET} .env configured with valid high-entropy JWT secret ({len(jwt)} chars)")
        else:
            print(f"   {RED}[✗]{RESET} .env found but N3XA_JWT_SECRET is placeholder or < 32 chars.")
            print("       Run `n3xa init --force` to generate a secure secret.")
            all_ok = False
    else:
        print(f"   {YELLOW}[WARN]{RESET} .env not found. Run `n3xa init` to create one.")
        all_ok = False

    # 7. Port Binding Availability
    print(f"\n{BOLD}7. Network Service Ports:{RESET}")
    port = 5000
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        in_use = (s.connect_ex(("127.0.0.1", port)) == 0)
    if in_use:
        print(f"   {YELLOW}[WARN]{RESET} Port {port} is currently bound. (N3XA may already be running)")
    else:
        print(f"   {GREEN}[✓]{RESET} Port {port} is available for SOC Dashboard / REST API.")

    print("\n" + "=" * 50)
    if all_ok:
        print(f"{GREEN}{BOLD}DOCTOR STATUS: ALL SYSTEMS OPERATIONAL{RESET}")
        return 0
    else:
        print(f"{YELLOW}{BOLD}DOCTOR STATUS: ACTION REQUIRED ON ONE OR MORE ITEMS{RESET}")
        return 1


def find_n3xa_binary():
    candidates = [
        os.path.join(CORE_DIR, "target", "release", "n3xa.exe"),
        os.path.join(CORE_DIR, "target", "debug", "n3xa.exe"),
        os.path.join(CORE_DIR, "target", "release", "n3xa"),
        os.path.join(CORE_DIR, "target", "debug", "n3xa"),
    ]
    for c in candidates:
        if os.path.exists(c):
            return c
    return None


def cmd_start(args):
    print_banner()

    # Verify .env exists, or auto-init
    if not os.path.exists(ENV_FILE):
        print(f"{YELLOW}[*] .env configuration not found. Running initialization...{RESET}")
        cmd_init(argparse.Namespace(force=False))

    # Check for binary
    bin_path = find_n3xa_binary()
    if not bin_path or args.build:
        print(f"{BOLD}[*] Building N3XA Core (Cargo)...{RESET}")
        env = os.environ.copy()
        env["PYO3_PYTHON"] = sys.executable
        cargo_args = ["cargo", "build"]
        if args.release:
            cargo_args.append("--release")
        res = subprocess.run(cargo_args, cwd=CORE_DIR, env=env)
        if res.returncode != 0:
            print(f"{RED}[✗] Build failed. Please inspect cargo errors.{RESET}")
            return 1
        bin_path = find_n3xa_binary()

    if not bin_path:
        print(f"{RED}[✗] N3XA binary not found after build attempt.{RESET}")
        return 1

    # Check if already running
    if os.path.exists(PID_FILE):
        try:
            with open(PID_FILE, "r") as f:
                old_pid = int(f.read().strip())
            # Check if alive
            if sys.platform == "win32":
                proc_check = subprocess.run(["tasklist", "/FI", f"PID eq {old_pid}"], capture_output=True, text=True)
                if str(old_pid) in proc_check.stdout:
                    print(f"{YELLOW}[!] N3XA is already running (PID: {old_pid}).{RESET}")
                    print(f"    SOC Dashboard: http://localhost:5000")
                    return 0
            else:
                os.kill(old_pid, 0)
                print(f"{YELLOW}[!] N3XA is already running (PID: {old_pid}).{RESET}")
                return 0
        except Exception:
            pass

    print(f"{BOLD}[*] Starting N3XA NextGen Cyber Mesh...{RESET}")
    print(f"    Binary:        {bin_path}")
    print(f"    Python Engine: {sys.executable}")
    print(f"    SOC Dashboard: {CYAN}http://localhost:5000{RESET}")

    env = os.environ.copy()
    env["PYO3_PYTHON"] = sys.executable
    # Load .env into process environment
    env_vars = load_env(ENV_FILE)
    env.update(env_vars)

    if args.daemon:
        if sys.platform == "win32":
            p = subprocess.Popen([bin_path], cwd=CORE_DIR, env=env, creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
        else:
            p = subprocess.Popen([bin_path], cwd=CORE_DIR, env=env, start_new_session=True)
        with open(PID_FILE, "w") as f:
            f.write(str(p.pid))
        print(f"{GREEN}[✓]{RESET} N3XA running in background (PID: {p.pid}).")
        print(f"    To monitor: {CYAN}n3xa status{RESET}")
        print(f"    To stop:    {CYAN}n3xa stop{RESET}")
    else:
        try:
            subprocess.run([bin_path], cwd=CORE_DIR, env=env)
        except KeyboardInterrupt:
            print(f"\n{YELLOW}[*] N3XA terminated by user.{RESET}")

    return 0


def cmd_stop(args):
    print(f"{BOLD}[*] Stopping N3XA Platform...{RESET}")
    stopped = False
    if os.path.exists(PID_FILE):
        try:
            with open(PID_FILE, "r") as f:
                pid = int(f.read().strip())
            if sys.platform == "win32":
                subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True)
            else:
                import signal
                os.kill(pid, signal.SIGTERM)
            stopped = True
            print(f"{GREEN}[✓]{RESET} Terminated process PID {pid}.")
        except Exception as e:
            print(f"{YELLOW}[!] Notice: PID {pid} was not active ({e}).{RESET}")
        finally:
            try:
                os.remove(PID_FILE)
            except Exception:
                pass

    # Also kill any lingering n3xa.exe instances if requested with --force
    if args.force:
        if sys.platform == "win32":
            subprocess.run(["taskkill", "/F", "/IM", "n3xa.exe"], capture_output=True)
        else:
            subprocess.run(["pkill", "-f", "n3xa"], capture_output=True)
        stopped = True
        print(f"{GREEN}[✓]{RESET} Terminated any matching N3XA processes.")

    if not stopped:
        print(f"{YELLOW}[!] No running N3XA PID file found.{RESET}")
    return 0


def cmd_status(args):
    print_banner()
    api_url = "http://127.0.0.1:5000/api/stats"
    print(f"{BOLD}[*] Querying N3XA Service State ({api_url})...{RESET}\n")
    try:
        req = urllib.request.Request(api_url, headers={"User-Agent": "N3XA-CLI/1.0"})
        with urllib.request.urlopen(req, timeout=2.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))

        print(f"{GREEN}{BOLD}● N3XA ENGINE ACTIVE & PROTECTING{RESET}\n")
        print(f"  {BOLD}Threat Confidence:{RESET}  {data.get('threat_confidence', 0.0) * 100:.1f}%")
        print(f"  {BOLD}Anomaly Status:{RESET}     {data.get('anomaly_status', 'Unknown')}")
        print(f"  {BOLD}Kill Chain Stage:{RESET}   {data.get('kill_chain_stage', 'Normal')}")
        print(f"  {BOLD}Traffic State:{RESET}      {data.get('traffic_state', 'Normal')}")
        print(f"  {BOLD}Blocked IPs Count:{RESET}  {data.get('blocked_ips_count', 0)}")
        print(f"  {BOLD}Active Alerts:{RESET}      {data.get('active_alerts_count', 0)}")
        print(f"  {BOLD}IPS Mode:{RESET}           {'ACTIVE (Biological Quarantine)' if data.get('ips_mode') else 'PASSIVE (IDS/Forensics)'}")
        print(f"\n{CYAN}SOC Dashboard available at: http://localhost:5000{RESET}")
        return 0
    except Exception as e:
        print(f"{YELLOW}○ N3XA engine is not responding on http://127.0.0.1:5000{RESET}")
        print(f"  ({e})")
        print(f"\nTo launch: {CYAN}n3xa start{RESET}")
        return 1


def cmd_test(args):
    print_banner()
    print(f"{BOLD}[*] Running N3XA Test Suites...{RESET}\n")

    # 1. Run Python unit tests
    print(f"{BOLD}--- 1. Python Unit Regression Suite (Tests & Tracker Hardening) ---{RESET}")
    py_args = [sys.executable, "-m", "unittest", "discover", "-s", os.path.join(CORE_DIR, "tests"), "-p", "test_*.py"]
    res_py = subprocess.run(py_args, cwd=CORE_DIR)

    # 2. Run Comprehensive Empirical Detection Suite if --all is specified
    if args.all:
        print(f"\n{BOLD}--- 2. Comprehensive Empirical Detection Suite (62 attack & benign profiles) ---{RESET}")
        suite_script = os.path.join(CORE_DIR, "tests", "test_detection_suite.py")
        if os.path.exists(suite_script):
            res_suite = subprocess.run([sys.executable, suite_script], cwd=CORE_DIR)
        else:
            print(f"{YELLOW}[!] test_detection_suite.py not found in tests/{RESET}")

    # 3. Run Rust tests if --rust or --all
    if args.rust or args.all:
        print(f"\n{BOLD}--- 3. Rust Core Architecture & Security Tests (Cargo) ---{RESET}")
        env = os.environ.copy()
        env["PYO3_PYTHON"] = sys.executable
        subprocess.run(["cargo", "test", "--lib"], cwd=CORE_DIR, env=env)

    return res_py.returncode


def cmd_logs(args):
    log_file = os.path.join(CORE_DIR, "n3xa_security.log")
    if not os.path.exists(log_file):
        print(f"{YELLOW}[!] No security log file found at: {log_file}{RESET}")
        return 0
    print(f"{BOLD}[*] Showing last {args.lines} lines of {log_file}:{RESET}\n")
    try:
        with open(log_file, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
            for l in lines[-args.lines:]:
                print(l.rstrip())
    except Exception as e:
        print(f"{RED}[✗] Failed to read logs: {e}{RESET}")
    return 0


def main():
    parser = argparse.ArgumentParser(
        prog="n3xa",
        description="N3XA Autonomous Cyber Threat Detection & Defense Mesh CLI",
    )
    subparsers = parser.add_subparsers(dest="command", help="Command to execute")

    # init
    p_init = subparsers.add_parser("init", help="Initialize environment, JWT secrets, and verify models")
    p_init.add_argument("--force", action="store_true", help="Force overwrite existing .env configuration")

    # doctor
    p_doc = subparsers.add_parser("doctor", help="Run pre-flight dependency and system diagnostics")

    # start
    p_start = subparsers.add_parser("start", help="Build (if needed) and start N3XA platform")
    p_start.add_argument("--daemon", "-d", action="store_true", help="Run in background daemon mode")
    p_start.add_argument("--build", "-b", action="store_true", help="Force rebuild before starting")
    p_start.add_argument("--release", "-r", action="store_true", help="Build/run in release mode")

    # stop
    p_stop = subparsers.add_parser("stop", help="Stop running N3XA platform")
    p_stop.add_argument("--force", "-f", action="store_true", help="Force kill any matching process instances")

    # status
    p_status = subparsers.add_parser("status", help="Display operational status and live metrics")

    # test
    p_test = subparsers.add_parser("test", help="Execute regression and robustness test suites")
    p_test.add_argument("--all", action="store_true", help="Run all suites including empirical detection and Rust core")
    p_test.add_argument("--rust", action="store_true", help="Run Rust core tests")

    # logs
    p_logs = subparsers.add_parser("logs", help="View recent security and audit logs")
    p_logs.add_argument("-n", "--lines", type=int, default=30, help="Number of lines to display (default: 30)")

    # version
    p_ver = subparsers.add_parser("version", help="Print version and model verification status")

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(0)

    handlers = {
        "init": cmd_init,
        "doctor": cmd_doctor,
        "start": cmd_start,
        "stop": cmd_stop,
        "status": cmd_status,
        "test": cmd_test,
        "logs": cmd_logs,
        "version": cmd_version,
    }

    handler = handlers.get(args.command)
    if handler:
        sys.exit(handler(args))
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
