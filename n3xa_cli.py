#!/usr/bin/env python3
"""
N3XA Autonomous Cybersecurity Mesh — Command Line Interface (CLI)
=================================================================
Unified management interface for initialization, diagnostics, service
lifecycle, ML-DSA-65 cryptographic key operations, ledger auditing, and
test execution on the N3XA v1.0.1 platform.

Usage:
    n3xa init        Initialize configuration, JWT secrets, Argon2id admin store, and verify integrity
    n3xa doctor      Diagnose dependencies, embedded PyO3 runtime, permissions, models, rules, and privileges
    n3xa start       Build (if needed) and launch the N3XA core engine & SOC dashboard
    n3xa stop        Gracefully stop running N3XA services
    n3xa restart     Gracefully restart the N3XA core service
    n3xa status      Query liveness health (and authenticated telemetry when N3XA_API_TOKEN is set)
    n3xa admin       Initialize, check, or rotate Argon2id administrator credentials
    n3xa rules       Validate, sign, apply, rollback, or inspect declarative detection rules
    n3xa keys        Manage FIPS 204 ML-DSA-65 ledger signing keys
    n3xa ledger      Audit cryptographic ledger integrity
    n3xa test        Execute regression, rule-engine, independent evaluation, and Rust test suites
    n3xa logs        Inspect recent security audit records
    n3xa version     Print version metadata, ruleset digest, and model artifact provenance
"""

import argparse
import hashlib
import json
import os
import secrets
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

# Ensure UTF-8 output on Windows consoles
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# Resolve Repository Paths
CLI_FILE = os.path.abspath(__file__)
REPO_ROOT = os.path.dirname(CLI_FILE)
CORE_DIR = (
    os.path.join(REPO_ROOT, "n3xa-core")
    if os.path.exists(os.path.join(REPO_ROOT, "n3xa-core"))
    else REPO_ROOT
)

PID_FILE = os.path.join(CORE_DIR, "n3xa.pid")
DAEMON_LOG_FILE = os.path.join(CORE_DIR, "n3xa_daemon.log")
ENV_FILE = os.path.join(CORE_DIR, ".env")
ROOT_ENV_FILE = os.path.join(REPO_ROOT, ".env")

EXPECTED_V101_MODEL_HASHES = {
    "n3xa_v101_xgb_model.json": "8c4d46e688407a6582759fbc9e86789796e986ad1b6eb7a9e3ddfc10d035200c",
    "n3xa_v101_if_model.json": "01029c8609f7223ad70000a874d3d5ab5bc6edec6a8bfd4f199d1db502e18927",
    "n3xa_v101_labels.json": "eed659b8a707841bb630556d6ea1dd4a298fb89d0d20933b2dd36a86db62c331",
}

EXPECTED_BASELINE_HASHES = {
    "n3xa_live_xgb_model.pkl": "4f087d05bfe0df33ff9dffba1d0f425310a01b4cb55996b09b4cda97157f1697",
    "n3xa_live_anomaly_model.pkl": "4c34515997c24b5bf571f3b82fcaee5fdd7b5652a837d8ac52662e3a7d519398",
    "n3xa_live_label_encoder.pkl": "604bab2bd600c8e9449c6ee03f679a63043fd2b64dd837b44a939273846f8417",
}

EXPECTED_RULE_HASHES = {
    "rules/default_rules.toml": "0460235fa050e51303db1b43d00214f7a0a1ddee88cf8ebf64c6645278fc2336",
}

AUTH_FILE = os.path.join(CORE_DIR, "n3xa_auth.json")
PLACEHOLDER_JWT = "replace_with_a_secure_random_64_character_hex_secret_here"
VERSION = "1.0.1"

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


def effective_env():
    merged = {}
    if os.path.exists(ROOT_ENV_FILE):
        merged.update(load_env(ROOT_ENV_FILE))
    if os.path.exists(ENV_FILE):
        merged.update(load_env(ENV_FILE))
    merged.update(os.environ)
    return merged


def resolve_host_port(env_vars):
    bind_addr = env_vars.get("N3XA_BIND_ADDR", "").strip()
    if bind_addr and ":" in bind_addr:
        host, _, port_s = bind_addr.rpartition(":")
        host = host.strip("[]") or "127.0.0.1"
        try:
            return host, int(port_s)
        except ValueError:
            pass
    host = env_vars.get("N3XA_HOST", "127.0.0.1").strip() or "127.0.0.1"
    try:
        port = int(env_vars.get("N3XA_PORT", "5000"))
    except ValueError:
        port = 5000
    return host, port


def find_n3xa_binary():
    if sys.platform == "win32":
        candidates = [
            os.path.join(CORE_DIR, "target", "release", "n3xa.exe"),
            os.path.join(CORE_DIR, "target", "debug", "n3xa.exe"),
        ]
    else:
        candidates = [
            os.path.join(CORE_DIR, "target", "release", "n3xa"),
            os.path.join(CORE_DIR, "target", "debug", "n3xa"),
        ]
    for c in candidates:
        if os.path.isfile(c):
            return c
    return None


def is_pid_alive(pid):
    try:
        if sys.platform == "win32":
            res = subprocess.run(
                ["tasklist", "/FI", f"PID eq {pid}"],
                capture_output=True,
                text=True,
            )
            return str(pid) in res.stdout
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except Exception:
        return False


def check_linux_capture_caps(bin_path):
    """Return (is_root, caps_string_or_none) on Linux."""
    if sys.platform == "win32":
        return False, None
    is_root = os.geteuid() == 0
    if not bin_path or not os.path.exists(bin_path):
        return is_root, None
    getcap = shutil.which("getcap") or ("/sbin/getcap" if os.path.exists("/sbin/getcap") else None)
    if not getcap:
        return is_root, None
    try:
        out = subprocess.check_output([getcap, bin_path], text=True, stderr=subprocess.STDOUT).strip()
        return is_root, out
    except Exception:
        return is_root, None


def verify_artifact_group(title, hashes):
    print(f"\n{BOLD}{title}{RESET}")
    all_valid = True
    for fname, expected in hashes.items():
        fpath = os.path.join(CORE_DIR, fname)
        curr = calculate_sha256(fpath)
        if curr == expected:
            print(f"  {GREEN}[✓]{RESET} {fname:<30} SHA-256 Verified ({curr[:16]}...)")
        elif curr is None:
            all_valid = False
            print(f"  {RED}[✗]{RESET} {fname:<30} MISSING")
        else:
            all_valid = False
            print(f"  {RED}[✗]{RESET} {fname:<30} CORRUPTED / HASH MISMATCH")
            print(f"      Expected: {expected}")
            print(f"      Actual:   {curr}")
    return all_valid


def cmd_version(args):
    print_banner()
    print(f"{BOLD}N3XA Core Engine:{RESET}        v{VERSION}")
    print(f"{BOLD}Runtime Targets:{RESET}         Rust Core (Tokio/Axum/PyO3 0.29) + Python ML Engine")
    print(f"{BOLD}Detection Engine:{RESET}        Declarative TOML Rule Engine + XGBoost/IF + Behavioral")
    print(f"{BOLD}Cryptographic Ledger:{RESET}    FIPS 204 ML-DSA-65 + SHA-256 Chain (Legacy Dilithium3 verify)")
    print(f"{BOLD}Zero-Trust Engine:{RESET}       ZTA + VQS + CVSS 3.1 Fusion + Protocol/Temporal Correlation")
    v101_ok = verify_artifact_group("v1.0.1 Safe JSON Model Checkpoints (Primary):", EXPECTED_V101_MODEL_HASHES)
    v100_ok = verify_artifact_group("v1.0.0 Preserved Baseline Checkpoints (.pkl):", EXPECTED_BASELINE_HASHES)
    rules_ok = verify_artifact_group("Declarative Detection Ruleset (Schema 1.0):", EXPECTED_RULE_HASHES)
    return 0 if (v101_ok and v100_ok and rules_ok) else 1


def _check_safe_log_parent(path):
    parent = os.path.dirname(os.path.abspath(path)) or "."
    if os.path.islink(parent) or not os.path.isdir(parent):
        raise RuntimeError(f"Unsafe parent directory for '{path}': symlink or non-directory.")
    if sys.platform != "win32":
        st = os.stat(parent)
        mode = stat.S_IMODE(st.st_mode)
        if mode & stat.S_IWOTH:
            raise RuntimeError(f"Refusing world-writable directory '{parent}' ({oct(mode)}).")
        if st.st_uid not in (0, os.geteuid()):
            raise RuntimeError(f"Refusing directory '{parent}' owned by untrusted UID {st.st_uid}.")


def safe_rotate_and_open_daemon_log(log_path, max_bytes=10 * 1024 * 1024, max_files=5):
    """Safely rotate daemon log if oversized and open with O_NOFOLLOW + 0600 permissions."""
    _check_safe_log_parent(log_path)
    max_bytes = max(int(max_bytes), 4096)
    max_files = max(1, min(int(max_files), 20))

    for i in range(1, max_files + 1):
        bp = f"{log_path}.{i}"
        if os.path.islink(bp):
            raise RuntimeError(f"Refusing symlink backup log path '{bp}'.")
    if os.path.islink(log_path):
        raise RuntimeError(f"Refusing symlink daemon log path '{log_path}'.")

    if os.path.exists(log_path):
        lst = os.lstat(log_path)
        if not stat.S_ISREG(lst.st_mode):
            raise RuntimeError(f"Daemon log '{log_path}' is not a regular file.")
        if lst.st_size >= max_bytes:
            oldest = f"{log_path}.{max_files}"
            if os.path.exists(oldest):
                os.remove(oldest)
            for i in range(max_files - 1, 0, -1):
                src = f"{log_path}.{i}"
                dst = f"{log_path}.{i + 1}"
                if os.path.exists(src):
                    os.replace(src, dst)
            os.replace(log_path, f"{log_path}.1")

    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(log_path, flags, 0o600)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise RuntimeError(f"Opened log '{log_path}' is not a regular file.")
        if sys.platform != "win32":
            if fst.st_uid not in (0, os.geteuid()):
                raise RuntimeError(f"Log '{log_path}' owned by untrusted UID {fst.st_uid}.")
            os.chmod(log_path, 0o600)
    except Exception:
        os.close(fd)
        raise
    return fd


def _write_pid_file_safe(pid_path, pid_val):
    if os.path.islink(pid_path):
        raise RuntimeError(f"Refusing symlink PID path '{pid_path}'.")
    _check_safe_log_parent(pid_path)
    tmp_path = f"{pid_path}.tmp.{os.getpid()}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp_path, flags, 0o600)
    try:
        os.write(fd, str(pid_val).encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    if sys.platform != "win32":
        os.chmod(tmp_path, 0o600)
    os.replace(tmp_path, pid_path)


def _build_api_scheme_and_ssl_context(env):
    cert = env.get("N3XA_TLS_CERT", "").strip()
    key = env.get("N3XA_TLS_KEY", "").strip()
    if cert and key:
        ctx = None
        if os.path.isfile(cert):
            try:
                ctx = ssl.create_default_context(cafile=cert)
            except Exception:
                ctx = None
        return "https", ctx
    return "http", None


def _safe_http_urlopen(url_or_req, **kwargs):
    target_url = (
        url_or_req.full_url if isinstance(url_or_req, urllib.request.Request) else str(url_or_req)
    )
    parsed = urllib.parse.urlparse(target_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Refusing non-HTTP(S) API URL scheme: {target_url!r}")
    return urllib.request.urlopen(url_or_req, **kwargs)


def write_restricted_env(path, content):
    _check_safe_log_parent(path)
    if os.path.islink(path):
        raise RuntimeError(f"Refusing symlink .env path '{path}'.")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.write(fd, content.encode("utf-8"))
    finally:
        os.close(fd)
    if sys.platform != "win32":
        os.chmod(path, 0o600)


def cmd_init(args):
    print_banner()
    print(f"{BOLD}[*] Initializing N3XA v{VERSION} Platform Environment...{RESET}\n")
    env_mode = getattr(args, "env", "production")
    allow_unenc = bool(getattr(args, "allow_unencrypted_keys", False))

    if os.path.exists(ENV_FILE) and not args.force:
        print(f"{GREEN}[✓]{RESET} Environment configuration exists at: {ENV_FILE}")
        if sys.platform != "win32":
            mode = stat.S_IMODE(os.stat(ENV_FILE).st_mode)
            if mode & 0o077:
                os.chmod(ENV_FILE, 0o600)
                print(f"{GREEN}[✓]{RESET} Tightened .env permissions to 0600")
    else:
        jwt_secret = secrets.token_hex(32)
        unenc_line = (
            "N3XA_ALLOW_UNENCRYPTED_KEYS=true"
            if allow_unenc
            else "# N3XA_ALLOW_UNENCRYPTED_KEYS=false"
        )
        env_content = f"""# N3XA Autonomous Defense Mesh — Environment Configuration
# Generated automatically by `n3xa init`

# [DEPLOYMENT MODE]
N3XA_ENV={env_mode}

# [SECURITY CONFIGURATION]
# HMAC-SHA256 JWT Secret used to sign administrative SOC session tokens (64 hex characters)
N3XA_JWT_SECRET={jwt_secret}

# [POST-QUANTUM KEY PROTECTION]
# In production, export N3XA_KEY_PASSPHRASE (>= 12 chars) before starting N3XA.
# Never write N3XA_KEY_PASSPHRASE into Git or world-readable config files.
{unenc_line}

# [OPERATIONAL DEFENSE MODE]
# false = IDS mode (passive detection and forensic ledger logging)
# true  = IPS mode (active host firewall isolation; requires root or CAP_NET_ADMIN)
N3XA_IPS_MODE=false

# [SERVICE BINDING]
N3XA_HOST=127.0.0.1
N3XA_PORT=5000

# [FLOW & LEDGER OPTIONS]
N3XA_FLOW_TIMEOUT=5.0
N3XA_BLOCKLIST_TTL_SECS=3600
N3XA_LEDGER_LOG_ALL_FLOWS=false
N3XA_LOG_LEVEL=INFO
"""
        write_restricted_env(ENV_FILE, env_content)
        if REPO_ROOT != CORE_DIR:
            try:
                write_restricted_env(ROOT_ENV_FILE, env_content)
            except Exception:
                pass
        print(f"{GREEN}[✓]{RESET} Created restricted-permission .env (0600, mode={env_mode}) with 256-bit JWT secret")
        if allow_unenc:
            print(f"{YELLOW}[⚠️]{RESET} Explicit opt-in enabled: unencrypted ML-DSA-65 private keys allowed (--allow-unencrypted-keys).")

    # Provision unique CSPRNG Argon2id administrator credentials (never a static default password)
    bin_path = find_n3xa_binary()
    if os.path.exists(AUTH_FILE) and not args.force:
        print(f"{GREEN}[✓]{RESET} Argon2id admin credential store exists at: {AUTH_FILE}")
        if sys.platform != "win32":
            amode = stat.S_IMODE(os.stat(AUTH_FILE).st_mode)
            if amode & 0o077:
                os.chmod(AUTH_FILE, 0o600)
                print(f"{GREEN}[✓]{RESET} Tightened n3xa_auth.json permissions to 0600")
    elif bin_path:
        env_run = effective_env()
        env_run["PYO3_PYTHON"] = sys.executable
        res = subprocess.run(
            [bin_path, "admin", "set-password", "--generate", "--auth-file", AUTH_FILE],
            cwd=CORE_DIR,
            env=env_run,
            capture_output=True,
            text=True,
        )
        if res.returncode == 0:
            try:
                data = json.loads(res.stdout.strip())
                print(f"\n{GREEN}[✓]{RESET} Provisioned unique Argon2id admin credentials in {AUTH_FILE} (0600).")
                print(f"    {BOLD}Username:{RESET}         {data.get('username', 'admin')}")
                print(f"    {BOLD}Initial Password:{RESET} {CYAN}{data.get('initial_password')}{RESET}")
                print(f"    {YELLOW}[!] Save this one-time password securely; it is stored ONLY as an Argon2id hash.{RESET}")
            except Exception:
                print(f"{GREEN}[✓]{RESET} Admin credentials initialized: {res.stdout.strip()}")
        else:
            print(f"{RED}[✗]{RESET} Failed initializing admin credentials: {res.stderr.strip()}")
            return 1
    else:
        print(f"{YELLOW}[WARN]{RESET} Core binary not built yet; after building run:")
        print(f"       {CYAN}./n3xa admin set-password --generate{RESET}")

    v101_ok = verify_artifact_group("[*] Verifying v1.0.1 Safe JSON Model Artifacts:", EXPECTED_V101_MODEL_HASHES)
    v100_ok = verify_artifact_group("[*] Checking Preserved v1.0.0 Baseline Artifacts:", EXPECTED_BASELINE_HASHES)
    rules_ok = verify_artifact_group("[*] Verifying Declarative Detection Ruleset:", EXPECTED_RULE_HASHES)

    if not v101_ok or not rules_ok:
        print(f"\n{RED}[!] Critical: Primary v1.0.1 artifacts or default_rules.toml failed verification.{RESET}")
        return 1
    if not v100_ok:
        print(f"\n{YELLOW}[!] Warning: One or more legacy v1.0.0 .pkl baseline artifacts are missing or changed.{RESET}")

    print(f"\n{GREEN}{BOLD}[SUCCESS]{RESET} N3XA v{VERSION} initialized.")
    print("Next steps:")
    if env_mode == "production" and not allow_unenc:
        print(f"  1. Export key encryption passphrase: {CYAN}export N3XA_KEY_PASSPHRASE='<strong-passphrase>'{RESET}")
        print(f"  2. Run {CYAN}./n3xa doctor{RESET} to verify dependencies, rules, and security posture.")
        print(f"  3. Run {CYAN}./n3xa start{RESET} to launch the detection engine and SOC dashboard.")
    else:
        print(f"  1. Run {CYAN}./n3xa doctor{RESET} to verify system dependencies and embedded PyO3.")
        print(f"  2. Run {CYAN}./n3xa start{RESET} to launch the detection engine and SOC dashboard.")
    return 0


def cmd_doctor(args):
    print_banner()
    print(f"{BOLD}[*] Running N3XA v{VERSION} Pre-Flight System Diagnostics...{RESET}\n")
    all_ok = True
    bin_path = find_n3xa_binary()
    env_vars = effective_env()

    # 1. OS & Python
    print(f"{BOLD}1. Platform Environment:{RESET}")
    print(f"   OS:       {sys.platform} ({os.name})")
    print(f"   Python:   {sys.version.split()[0]} ({sys.executable})")
    if sys.version_info < (3, 10):
        print(f"   {RED}[✗]{RESET} Python 3.10+ required. Found: {sys.version.split()[0]}")
        all_ok = False
    else:
        print(f"   {GREEN}[✓]{RESET} Python version supported.")

    # 2. Standalone Python Packages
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

    # 3. Rust Binary & Embedded PyO3 Runtime
    print(f"\n{BOLD}3. Rust Core Toolchain & Embedded PyO3 Runtime:{RESET}")
    cargo_path = shutil.which("cargo")
    rustc_path = shutil.which("rustc")
    if cargo_path and rustc_path:
        try:
            ver = subprocess.check_output(["cargo", "--version"], text=True).strip()
            print(f"   {GREEN}[✓]{RESET} Cargo:   {ver}")
        except Exception:
            print(f"   {YELLOW}[?]{RESET} Cargo detected at: {cargo_path}")
    else:
        print(f"   {YELLOW}[WARN]{RESET} Rust/Cargo not detected in PATH (prebuilt binary needed to run).")

    if bin_path:
        print(f"   {GREEN}[✓]{RESET} Core binary: {bin_path}")
        probe_env = os.environ.copy()
        probe_env["PYO3_PYTHON"] = sys.executable
        try:
            res = subprocess.run(
                [bin_path, "--check-ml"],
                cwd=CORE_DIR,
                env=probe_env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            if res.returncode == 0:
                print(f"   {GREEN}[✓]{RESET} Embedded PyO3 ML probe passed ({res.stdout.strip()})")
            else:
                print(f"   {RED}[✗]{RESET} Embedded PyO3 ML probe failed (exit {res.returncode}):")
                for line in (res.stderr or res.stdout).strip().splitlines()[:6]:
                    print(f"       {line}")
                all_ok = False
        except Exception as e:
            print(f"   {RED}[✗]{RESET} Failed executing --check-ml probe: {e}")
            all_ok = False
    else:
        print(f"   {YELLOW}[WARN]{RESET} Core binary not built yet. Run: ./n3xa start --build")
        if not (cargo_path and rustc_path):
            all_ok = False

    # 4. Network Capture & Privileges
    print(f"\n{BOLD}4. Network Capture Infrastructure & Permissions:{RESET}")
    if sys.platform == "win32":
        npcap_dir = env_vars.get("NPCAP_SDK_PATH") or os.path.join(REPO_ROOT, "npcap-sdk")
        sys_npcap = (
            os.path.exists("C:\\Windows\\System32\\Npcap\\wpcap.dll")
            or os.path.exists("C:\\Windows\\System32\\wpcap.dll")
        )
        if sys_npcap:
            print(f"   {GREEN}[✓]{RESET} Npcap runtime driver (wpcap.dll) detected.")
        else:
            print(f"   {YELLOW}[WARN]{RESET} Npcap runtime driver not found (live capture requires https://npcap.com).")
        if os.path.exists(npcap_dir):
            print(f"   {GREEN}[✓]{RESET} Npcap SDK detected at: {npcap_dir}")
        else:
            print(f"   {YELLOW}[WARN]{RESET} Npcap SDK not found (required when compiling from source; set NPCAP_SDK_PATH).")
    else:
        libpcap_ok = (
            shutil.which("pcap-config") is not None
            or os.path.exists("/usr/include/pcap.h")
            or os.path.exists("/usr/include/pcap/pcap.h")
            or any(
                os.path.exists(p)
                for p in (
                    "/usr/lib/x86_64-linux-gnu/libpcap.so",
                    "/usr/lib/libpcap.so",
                    "/usr/lib64/libpcap.so",
                )
            )
        )
        if libpcap_ok:
            print(f"   {GREEN}[✓]{RESET} libpcap shared library / headers detected.")
        else:
            print(f"   {YELLOW}[WARN]{RESET} libpcap dev library not found in standard paths (install libpcap-dev / libpcap-devel).")

        is_root, caps = check_linux_capture_caps(bin_path)
        if is_root:
            print(f"   {GREEN}[✓]{RESET} Running as root (packet capture & firewall privileges active).")
        elif caps and ("cap_net_raw" in caps):
            ips_note = ""
            if env_vars.get("N3XA_IPS_MODE", "").lower() == "true" and "cap_net_admin" not in caps:
                ips_note = f" {YELLOW}(add cap_net_admin for IPS mode){RESET}"
            if caps:
                bmode = stat.S_IMODE(os.stat(bin_path).st_mode)
                if bmode & 0o007:
                    print(
                        f"   {YELLOW}[WARN]{RESET} Core binary has capabilities ({caps}) AND world permissions ({oct(bmode)})."
                    )
                    print(f"          Harden with: sudo chown root:n3xa \"{bin_path}\" && sudo chmod 0750 \"{bin_path}\"")
        else:
            print(f"   {YELLOW}[WARN]{RESET} Non-root process without CAP_NET_RAW on core binary.")
            if bin_path:
                print(f"          Least-privilege IDS capture: sudo setcap cap_net_raw=eip \"{bin_path}\"")
                print(f"          Least-privilege IPS + capture: sudo setcap cap_net_raw,cap_net_admin=eip \"{bin_path}\"")

    # 4b. Python Directory & Interpreter Hardening (AUD-V101-003)
    if sys.platform != "win32":
        py_module_dir = os.path.join(CORE_DIR, "python")
        for label, dpath in [("n3xa-core/python", py_module_dir), ("Python sys.prefix", sys.prefix)]:
            if os.path.exists(dpath):
                dmode = stat.S_IMODE(os.stat(dpath).st_mode)
                if dmode & 0o022:
                    print(f"   {RED}[✗]{RESET} {label} ({dpath}) is group/world-writable ({oct(dmode)}); run `chmod go-w`")
                    all_ok = False
                else:
                    print(f"   {GREEN}[✓]{RESET} {label} permissions are hardened ({oct(dmode)})")

    # 5. Model & Declarative Rules Integrity
    print(f"\n{BOLD}5. Machine Learning Checkpoints & Detection Rules:{RESET}")
    v101_ok = True
    for fname, expected in EXPECTED_V101_MODEL_HASHES.items():
        fpath = os.path.join(CORE_DIR, fname)
        h = calculate_sha256(fpath)
        if h == expected:
            print(f"   {GREEN}[✓]{RESET} {fname:<30} SHA-256 Verified (v1.0.1)")
        else:
            v101_ok = False
            print(f"   {RED}[✗]{RESET} {fname:<30} {'MISSING' if h is None else 'TAMPERED'}")
    for fname, expected in EXPECTED_BASELINE_HASHES.items():
        fpath = os.path.join(CORE_DIR, fname)
        h = calculate_sha256(fpath)
        if h == expected:
            print(f"   {GREEN}[✓]{RESET} {fname:<30} SHA-256 Verified (v1.0.0 baseline)")
        else:
            print(f"   {YELLOW}[WARN]{RESET} {fname:<30} {'MISSING' if h is None else 'MODIFIED'}")
    for rname, expected in EXPECTED_RULE_HASHES.items():
        rpath = os.path.join(CORE_DIR, rname)
        rh = calculate_sha256(rpath)
        sig_path = rpath + ".sig.json"
        if rh == expected:
            print(f"   {GREEN}[✓]{RESET} {rname:<30} SHA-256 Verified (Schema 1.0)")
        elif os.path.exists(sig_path):
            print(f"   {YELLOW}[INFO]{RESET} {rname:<30} Custom signed ruleset (.sig.json present)")
        else:
            v101_ok = False
            print(f"   {RED}[✗]{RESET} {rname:<30} {'MISSING' if rh is None else 'UNVERIFIED / TAMPERED'}")
    if bin_path:
        env_probe = effective_env()
        env_probe["PYO3_PYTHON"] = sys.executable
        rres = subprocess.run([bin_path, "rules", "status"], cwd=CORE_DIR, env=env_probe, capture_output=True, text=True)
        if rres.returncode == 0:
            print(f"   {GREEN}[✓]{RESET} Rust rule engine verification passed.")
        else:
            print(f"   {RED}[✗]{RESET} Rust rule engine verification failed: {(rres.stderr or rres.stdout).strip()}")
            all_ok = False
    if not v101_ok:
        all_ok = False

    # 6. Configuration, Admin Credentials & Key Protection
    print(f"\n{BOLD}6. Configuration, Admin Credentials & PQC Key Protection:{RESET}")
    if os.path.exists(ENV_FILE):
        file_env = load_env(ENV_FILE)
        jwt = file_env.get("N3XA_JWT_SECRET", "")
        if len(jwt) >= 32 and jwt != PLACEHOLDER_JWT:
            print(f"   {GREEN}[✓]{RESET} .env configured with valid high-entropy JWT secret ({len(jwt)} chars)")
        else:
            print(f"   {RED}[✗]{RESET} .env N3XA_JWT_SECRET is placeholder or < 32 chars (run ./n3xa init --force)")
            all_ok = False
        if sys.platform != "win32":
            mode = stat.S_IMODE(os.stat(ENV_FILE).st_mode)
            if mode & 0o077:
                print(f"   {YELLOW}[WARN]{RESET} .env permissions ({oct(mode)}) are readable by group/others; run chmod 600 \"{ENV_FILE}\"")
            else:
                print(f"   {GREEN}[✓]{RESET} .env permissions are restrictive ({oct(mode)})")
    else:
        print(f"   {YELLOW}[WARN]{RESET} .env not found in n3xa-core/. Run: ./n3xa init")
        all_ok = False

    if os.path.exists(AUTH_FILE):
        if sys.platform != "win32":
            amode = stat.S_IMODE(os.stat(AUTH_FILE).st_mode)
            if amode & 0o077:
                print(f"   {RED}[✗]{RESET} n3xa_auth.json permissions ({oct(amode)}) must be 0600")
                all_ok = False
            else:
                print(f"   {GREEN}[✓]{RESET} n3xa_auth.json Argon2id store present ({oct(amode)})")
    elif bin_path:
        env_probe = effective_env()
        env_probe["PYO3_PYTHON"] = sys.executable
        ares = subprocess.run([bin_path, "admin", "check"], cwd=CORE_DIR, env=env_probe, capture_output=True, text=True)
        if ares.returncode == 0:
            print(f"   {GREEN}[✓]{RESET} Admin auth check passed.")
        else:
            print(f"   {RED}[✗]{RESET} Admin credentials not initialized (run: ./n3xa admin set-password --generate)")
            all_ok = False
    else:
        print(f"   {YELLOW}[WARN]{RESET} n3xa_auth.json missing (run ./n3xa init after building).")
        all_ok = False

    env_mode = env_vars.get("N3XA_ENV", "production").strip().lower()
    has_passphrase = len(env_vars.get("N3XA_KEY_PASSPHRASE", "")) >= 12
    allow_unenc = env_vars.get("N3XA_ALLOW_UNENCRYPTED_KEYS", "").lower() in ("1", "true", "yes")
    if env_mode == "production" and not has_passphrase and not allow_unenc:
        print(f"   {YELLOW}[WARN]{RESET} Production mode active without N3XA_KEY_PASSPHRASE (>= 12 chars).")
        print("          Export N3XA_KEY_PASSPHRASE or pass --allow-unencrypted-keys during init.")
    elif has_passphrase:
        print(f"   {GREEN}[✓]{RESET} N3XA_KEY_PASSPHRASE set (AES-256-GCM PQC key protection active)")
    else:
        print(f"   {YELLOW}[INFO]{RESET} PQC private keys running in {'dev' if env_mode != 'production' else 'explicit opt-in unencrypted'} mode")

    keys_dir = os.path.join(CORE_DIR, "keys")
    if os.path.isdir(keys_dir) and sys.platform != "win32":
        for kname in os.listdir(keys_dir):
            if kname.endswith((".sec", ".sec.enc")):
                km = stat.S_IMODE(os.stat(os.path.join(keys_dir, kname)).st_mode)
                if km & 0o077:
                    print(f"   {RED}[✗]{RESET} Secret key file keys/{kname} permissions too permissive ({oct(km)}; expected 0600)")
                    all_ok = False

    # 7. Network Service Ports & TLS Exposure Policy
    host, port = resolve_host_port(env_vars)
    print(f"\n{BOLD}7. Network Service Binding & TLS ({host}:{port}):{RESET}")
    tls_cert = env_vars.get("N3XA_TLS_CERT", "").strip()
    tls_key = env_vars.get("N3XA_TLS_KEY", "").strip()
    allow_loop_http = env_vars.get("N3XA_ALLOW_LOOPBACK_HTTP", "").strip().lower() in ("1", "true", "yes", "on")
    is_loopback = host in ("127.0.0.1", "::1", "localhost")
    if tls_cert and tls_key:
        if os.path.isfile(tls_cert) and os.path.isfile(tls_key):
            print(f"   {GREEN}[✓]{RESET} HTTPS TLS certificate and private key configured.")
        else:
            print(f"   {RED}[✗]{RESET} N3XA_TLS_CERT or N3XA_TLS_KEY path missing.")
            all_ok = False
    elif not is_loopback:
        print(f"   {RED}[✗]{RESET} Non-loopback bind '{host}' requires N3XA_TLS_CERT and N3XA_TLS_KEY.")
        all_ok = False
    elif env_mode == "production" and not allow_loop_http:
        print(f"   {YELLOW}[WARN]{RESET} N3XA_ENV=production on loopback without TLS requires N3XA_TLS_CERT/KEY or N3XA_ALLOW_LOOPBACK_HTTP=true (e.g. behind a local reverse proxy).")
    else:
        print(f"   {GREEN}[✓]{RESET} Loopback HTTP permitted ({'development' if env_mode == 'development' else 'N3XA_ALLOW_LOOPBACK_HTTP=true'}).")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        in_use = s.connect_ex((host if host != "0.0.0.0" else "127.0.0.1", port)) == 0
    if in_use:
        print(f"   {YELLOW}[WARN]{RESET} {host}:{port} is currently bound. (N3XA or another service is listening)")
    else:
        print(f"   {GREEN}[✓]{RESET} {host}:{port} is available for SOC Dashboard / REST API.")

    print("\n" + "=" * 56)
    if all_ok:
        print(f"{GREEN}{BOLD}DOCTOR STATUS: ALL CRITICAL CHECKS PASSED{RESET}")
        return 0
    print(f"{YELLOW}{BOLD}DOCTOR STATUS: ACTION REQUIRED ON ONE OR MORE ITEMS{RESET}")
    return 1


def cmd_start(args):
    print_banner()

    if not os.path.exists(ENV_FILE):
        print(f"{YELLOW}[*] .env configuration not found. Running initialization...{RESET}")
        if cmd_init(argparse.Namespace(force=False, env="production", allow_unencrypted_keys=False)) != 0:
            return 1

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
        if sys.platform != "win32":
            for profile in ("release", "debug"):
                tdir = os.path.join(CORE_DIR, "target", profile)
                if os.path.isdir(tdir):
                    try:
                        os.chmod(tdir, stat.S_IMODE(os.stat(tdir).st_mode) & ~0o022)
                        for fname in ("n3xa", "libn3xa_core.so", "libn3xa_core.dylib"):
                            fpath = os.path.join(tdir, fname)
                            if os.path.isfile(fpath) and not os.path.islink(fpath):
                                os.chmod(fpath, stat.S_IMODE(os.stat(fpath).st_mode) & ~0o022)
                    except Exception:
                        pass

    if not bin_path:
        print(f"{RED}[✗] N3XA binary not found after build attempt.{RESET}")
        return 1

    # Check existing PID safely and clean up stale PID files
    if os.path.exists(PID_FILE):
        try:
            with open(PID_FILE, "r", encoding="utf-8") as f:
                old_pid = int(f.read().strip())
            if is_pid_alive(old_pid):
                host, port = resolve_host_port(effective_env())
                print(f"{YELLOW}[!] N3XA is already running (PID: {old_pid}).{RESET}")
                print(f"    SOC Dashboard: http://{host}:{port}")
                return 0
            os.remove(PID_FILE)
        except Exception:
            try:
                os.remove(PID_FILE)
            except Exception:
                pass

    env = effective_env()
    env["PYO3_PYTHON"] = sys.executable
    host, port = resolve_host_port(env)
    probe_host = "127.0.0.1" if host == "0.0.0.0" else host
    scheme, ssl_ctx = _build_api_scheme_and_ssl_context(env)

    if sys.platform != "win32":
        is_root, caps = check_linux_capture_caps(bin_path)
        if not is_root and (not caps or "cap_net_raw" not in caps):
            print(
                f"{YELLOW}[!] Privilege Notice:{RESET} Live packet capture requires root or CAP_NET_RAW.\n"
                f"    Grant least-privilege capability: sudo setcap cap_net_raw=eip \"{bin_path}\""
            )

    print(f"{BOLD}[*] Starting N3XA Cyber Mesh v{VERSION}...{RESET}")
    print(f"    Binary:        {bin_path}")
    print(f"    Python Engine: {sys.executable}")
    print(f"    SOC Dashboard: {CYAN}{scheme}://{probe_host}:{port}{RESET}")

    if args.daemon:
        try:
            max_d_bytes = int(env.get("N3XA_DAEMON_LOG_MAX_BYTES", str(10 * 1024 * 1024)))
        except ValueError:
            max_d_bytes = 10 * 1024 * 1024
        try:
            max_d_files = int(env.get("N3XA_DAEMON_LOG_MAX_FILES", "5"))
        except ValueError:
            max_d_files = 5
        log_fd = safe_rotate_and_open_daemon_log(DAEMON_LOG_FILE, max_d_bytes, max_d_files)
        log_file = os.fdopen(log_fd, "ab")
        env["N3XA_DAEMON_LOG_FILE"] = DAEMON_LOG_FILE
        try:
            popen_kwargs = {
                "cwd": CORE_DIR,
                "env": env,
                "stdin": subprocess.DEVNULL,
                "stdout": log_file,
                "stderr": subprocess.STDOUT,
            }
            if sys.platform == "win32":
                popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
            else:
                popen_kwargs["start_new_session"] = True
            proc = subprocess.Popen([bin_path], **popen_kwargs)
        finally:
            log_file.close()

        # Wait up to 8 seconds to verify daemon did not crash/fail-closed immediately
        health_url = f"{scheme}://{probe_host}:{port}/api/health"
        ready = False
        for _ in range(32):
            if proc.poll() is not None:
                print(f"{RED}[✗] N3XA daemon exited early (code {proc.returncode}). Last log lines:{RESET}")
                try:
                    with open(DAEMON_LOG_FILE, "r", encoding="utf-8", errors="replace") as lf:
                        for line in lf.readlines()[-15:]:
                            print("    " + line.rstrip())
                except Exception:
                    pass
                return 1
            try:
                urlopen_kwargs = {"timeout": 0.5}
                if ssl_ctx is not None:
                    urlopen_kwargs["context"] = ssl_ctx
                with _safe_http_urlopen(health_url, **urlopen_kwargs) as resp:
                    if resp.status == 200:
                        ready = True
                        break
            except Exception:
                pass
            time.sleep(0.25)

        _write_pid_file_safe(PID_FILE, proc.pid)

        if ready:
            print(f"{GREEN}[✓]{RESET} N3XA running and healthy in background (PID: {proc.pid}).")
        else:
            print(f"{YELLOW}[!]{RESET} N3XA background process started (PID: {proc.pid}), API still warming up.")
        print(f"    Log file:   {DAEMON_LOG_FILE}")
        print(f"    To monitor: {CYAN}./n3xa status{RESET}")
        print(f"    To stop:    {CYAN}./n3xa stop{RESET}")
        return 0

    try:
        res = subprocess.run([bin_path], cwd=CORE_DIR, env=env)
        return res.returncode
    except KeyboardInterrupt:
        print(f"\n{YELLOW}[*] N3XA terminated by user.{RESET}")
        return 0


def cmd_stop(args):
    print(f"{BOLD}[*] Stopping N3XA Platform...{RESET}")
    stopped = False

    if os.path.exists(PID_FILE):
        pid = None
        try:
            with open(PID_FILE, "r", encoding="utf-8") as f:
                pid = int(f.read().strip())
            if is_pid_alive(pid):
                if sys.platform == "win32":
                    subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True)
                else:
                    os.kill(pid, signal.SIGTERM)
                    for _ in range(25):
                        if not is_pid_alive(pid):
                            break
                        time.sleep(0.2)
                    if is_pid_alive(pid) and args.force:
                        os.kill(pid, signal.SIGKILL)
                stopped = True
                print(f"{GREEN}[✓]{RESET} Stopped N3XA process PID {pid}.")
            else:
                print(f"{YELLOW}[!] Removed stale PID file for inactive PID {pid}.{RESET}")
        except Exception as e:
            print(f"{YELLOW}[!] Could not signal PID {pid}: {e}{RESET}")
        finally:
            try:
                os.remove(PID_FILE)
            except Exception:
                pass

    if getattr(args, "force", False):
        if sys.platform == "win32":
            res = subprocess.run(["taskkill", "/F", "/IM", "n3xa.exe"], capture_output=True)
            if res.returncode == 0:
                stopped = True
        else:
            # Match exact binary name only (never pkill -f "n3xa" which matches the CLI/repo path!)
            res = subprocess.run(["pkill", "-x", "n3xa"], capture_output=True)
            if res.returncode == 0:
                stopped = True
        if stopped:
            print(f"{GREEN}[✓]{RESET} Force-stopped lingering N3XA binary instances.")

    if not stopped:
        print(f"{YELLOW}[!] No active N3XA daemon process found.{RESET}")
    return 0


def cmd_restart(args):
    cmd_stop(argparse.Namespace(force=getattr(args, "force", False)))
    time.sleep(0.4)
    return cmd_start(args)


def cmd_status(args):
    print_banner()
    env = effective_env()
    host, port = resolve_host_port(env)
    probe_host = "127.0.0.1" if host == "0.0.0.0" else host
    scheme, ssl_ctx = _build_api_scheme_and_ssl_context(env)
    base_url = f"{scheme}://{probe_host}:{port}"
    print(f"{BOLD}[*] Querying N3XA Service State ({base_url})...{RESET}\n")

    pid_info = "Not tracked"
    if os.path.exists(PID_FILE):
        try:
            with open(PID_FILE, "r", encoding="utf-8") as f:
                pid = int(f.read().strip())
            pid_info = f"{pid} (alive)" if is_pid_alive(pid) else f"{pid} (stale)"
        except Exception:
            pass

    urlopen_kwargs = {"timeout": 2.0}
    if ssl_ctx is not None:
        urlopen_kwargs["context"] = ssl_ctx

    try:
        hreq = urllib.request.Request(f"{base_url}/api/health", headers={"User-Agent": f"N3XA-CLI/{VERSION}"})
        with _safe_http_urlopen(hreq, **urlopen_kwargs) as hresp:
            health = json.loads(hresp.read().decode("utf-8"))
    except Exception as e:
        print(f"{YELLOW}○ N3XA engine is not responding on {base_url}{RESET} (PID file: {pid_info})")
        print(f"  ({e})")
        print(f"\nTo launch: {CYAN}./n3xa start{RESET}")
        return 1

    token = getattr(args, "token", None) or env.get("N3XA_API_TOKEN", "").strip()
    if not token:
        print(f"{GREEN}{BOLD}● N3XA ENGINE ONLINE (Liveness Healthy){RESET}\n")
        print(f"  {BOLD}API Version:{RESET} {health.get('version', VERSION)}")
        print(f"  {BOLD}PID:{RESET}         {pid_info}")
        print(f"\n  {DIM}Telemetry (/api/stats, /api/alerts, /api/rules/status) is authentication-protected.{RESET}")
        print(f"  {DIM}Set N3XA_API_TOKEN=<jwt> (or pass --token) to inspect authenticated metrics here.{RESET}")
        print(f"\n{CYAN}SOC Dashboard available at: {base_url}{RESET}")
        return 0

    auth_headers = {
        "User-Agent": f"N3XA-CLI/{VERSION}",
        "Authorization": f"Bearer {token}",
    }
    try:
        req = urllib.request.Request(f"{base_url}/api/stats", headers=auth_headers)
        with _safe_http_urlopen(req, **urlopen_kwargs) as resp:
            data = json.loads(resp.read().decode("utf-8"))

        alerts_count = 0
        try:
            areq = urllib.request.Request(f"{base_url}/api/alerts", headers=auth_headers)
            with _safe_http_urlopen(areq, **urlopen_kwargs) as aresp:
                alerts_data = json.loads(aresp.read().decode("utf-8"))
                if isinstance(alerts_data, list):
                    alerts_count = len(alerts_data)
        except Exception:
            pass

        rules_info = "Unknown"
        try:
            rreq = urllib.request.Request(f"{base_url}/api/rules/status", headers=auth_headers)
            with _safe_http_urlopen(rreq, **urlopen_kwargs) as rresp:
                rdata = json.loads(rresp.read().decode("utf-8"))
                rules_info = f"v{rdata.get('rulesetVersion', '?')} ({rdata.get('totalRules', 0)} rules)"
        except Exception:
            pass

        metrics = data.get("metrics", {})
        blocked_ips = data.get("blockedIps", [])
        ips_mode = bool(data.get("ipsMode", False))

        print(f"{GREEN}{BOLD}● N3XA ENGINE ACTIVE & MONITORING{RESET}\n")
        print(f"  {BOLD}PID:{RESET}                {pid_info}")
        print(f"  {BOLD}Ruleset:{RESET}            {rules_info}")
        print(f"  {BOLD}Threat Confidence:{RESET}  {float(metrics.get('threatConfidence', 0.0)):.1f}%")
        print(f"  {BOLD}Anomaly Status:{RESET}     {metrics.get('anomalyStatus', 'Unknown')}")
        print(f"  {BOLD}Kill Chain Stage:{RESET}   {metrics.get('killChainStage', 'Normal')}")
        print(f"  {BOLD}Traffic State:{RESET}      {metrics.get('trafficState', 'Low')}")
        print(f"  {BOLD}Blocked IPs Count:{RESET}  {len(blocked_ips)}")
        print(f"  {BOLD}Recent Alerts:{RESET}      {alerts_count}")
        print(f"  {BOLD}IPS Mode:{RESET}           {'ACTIVE (Firewall Isolation)' if ips_mode else 'PASSIVE (IDS/Forensics)'}")
        if data.get("systemNarrative"):
            print(f"\n  {BOLD}Narrative:{RESET} {data['systemNarrative']}")
        print(f"\n{CYAN}SOC Dashboard available at: {base_url}{RESET}")
        return 0
    except urllib.error.HTTPError as he:
        print(f"{YELLOW}[!] Liveness healthy on {base_url}, but telemetry auth failed (HTTP {he.code}).{RESET}")
        return 1
    except Exception as e:
        print(f"{YELLOW}[!] Telemetry query error on {base_url}: {e}{RESET}")
        return 1


def _run_core_subcommand(subargs):
    bin_path = find_n3xa_binary()
    if not bin_path:
        print(f"{RED}[✗]{RESET} N3XA core binary not built yet. Run: ./n3xa start --build")
        return 1
    env = effective_env()
    env["PYO3_PYTHON"] = sys.executable
    res = subprocess.run([bin_path] + subargs, cwd=CORE_DIR, env=env)
    return res.returncode


def cmd_keys(args):
    subargs = ["keys", args.keys_cmd]
    if args.keys_cmd == "revoke":
        subargs.append(args.kid)
        if args.reason:
            subargs.extend(["--reason", args.reason])
    elif args.keys_cmd == "rotate" and args.reason:
        subargs.extend(["--reason", args.reason])
    elif args.keys_cmd == "export" and args.kid:
        subargs.extend(["--kid", args.kid])
    if args.ledger:
        subargs.extend(["--ledger", args.ledger])
    return _run_core_subcommand(subargs)


def cmd_ledger(args):
    subargs = ["ledger", args.ledger_cmd]
    if args.ledger_cmd == "verify" and getattr(args, "all_archives", False):
        subargs.append("--all-archives")
    elif args.ledger_cmd == "archive" and getattr(args, "reason", None):
        subargs.extend(["--reason", args.reason])
    if args.ledger:
        subargs.extend(["--ledger", args.ledger])
    return _run_core_subcommand(subargs)


def cmd_admin(args):
    subargs = ["admin", args.admin_cmd]
    if args.admin_cmd == "set-password" and getattr(args, "generate", False):
        subargs.append("--generate")
    if getattr(args, "auth_file", None):
        subargs.extend(["--auth-file", args.auth_file])
    return _run_core_subcommand(subargs)


def cmd_rules(args):
    subargs = ["rules", args.rules_cmd]
    if args.rules_cmd in ("validate", "sign", "apply") and getattr(args, "path", None):
        subargs.append(args.path)
    if getattr(args, "target", None):
        subargs.extend(["--target", args.target])
    if getattr(args, "ledger", None):
        subargs.extend(["--ledger", args.ledger])
    return _run_core_subcommand(subargs)


def cmd_test(args):
    print_banner()
    print(f"{BOLD}[*] Running N3XA v{VERSION} Test Suites...{RESET}\n")
    rc = 0

    print(f"{BOLD}--- 1. Python Unit & Independent Evaluation Suites ---{RESET}")
    py_args = [
        sys.executable,
        "-m",
        "unittest",
        "discover",
        "-v",
        "-s",
        os.path.join(CORE_DIR, "tests"),
        "-p",
        "test_*.py",
    ]
    res_py = subprocess.run(py_args, cwd=CORE_DIR)
    if res_py.returncode != 0:
        rc = res_py.returncode

    if args.all:
        print(f"\n{BOLD}--- 2. Empirical Baseline Detection Suite (62 vectors) ---{RESET}")
        suite_script = os.path.join(CORE_DIR, "tests", "test_detection_suite.py")
        if os.path.exists(suite_script):
            res_suite = subprocess.run([sys.executable, suite_script], cwd=CORE_DIR)
            if res_suite.returncode != 0:
                rc = res_suite.returncode
        else:
            print(f"{YELLOW}[!] test_detection_suite.py not found in tests/{RESET}")

    if args.rust or args.all:
        print(f"\n{BOLD}--- 3. Rust Core Architecture & Security Tests (Cargo) ---{RESET}")
        env = os.environ.copy()
        env["PYO3_PYTHON"] = sys.executable
        res_rust = subprocess.run(["cargo", "test", "--lib"], cwd=CORE_DIR, env=env)
        if res_rust.returncode != 0:
            rc = res_rust.returncode

    return rc


def cmd_logs(args):
    log_file = os.path.join(CORE_DIR, "n3xa_security.log")
    if not os.path.exists(log_file):
        print(f"{YELLOW}[!] No security log file found at: {log_file}{RESET}")
        return 0
    print(f"{BOLD}[*] Showing last {args.lines} lines of {log_file}:{RESET}\n")
    try:
        with open(log_file, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
            for line in lines[-args.lines:]:
                print(line.rstrip())
    except Exception as e:
        print(f"{RED}[✗] Failed to read logs: {e}{RESET}")
        return 1
    return 0


def main():
    parser = argparse.ArgumentParser(
        prog="n3xa",
        description=f"N3XA v{VERSION} Autonomous Cyber Threat Detection & Defense Mesh CLI",
    )
    subparsers = parser.add_subparsers(dest="command", help="Command to execute")

    p_init = subparsers.add_parser("init", help="Initialize environment, JWT secrets, Argon2id admin store, and verify integrity")
    p_init.add_argument("--force", action="store_true", help="Force overwrite existing .env / regenerate admin store")
    p_init.add_argument("--env", choices=["production", "development"], default="production", help="Target deployment environment (default: production)")
    p_init.add_argument("--allow-unencrypted-keys", action="store_true", help="Explicitly allow unencrypted ML-DSA-65 private keys in production")

    subparsers.add_parser("doctor", help="Run pre-flight dependency, PyO3, and privilege diagnostics")

    p_start = subparsers.add_parser("start", help="Build (if needed) and start N3XA platform")
    p_start.add_argument("--daemon", "-d", action="store_true", help="Run in background daemon mode")
    p_start.add_argument("--build", "-b", action="store_true", help="Force rebuild before starting")
    p_start.add_argument("--release", "-r", action="store_true", help="Build/run in release mode")

    p_stop = subparsers.add_parser("stop", help="Stop running N3XA platform")
    p_stop.add_argument("--force", "-f", action="store_true", help="Force kill lingering n3xa binary instances")

    p_restart = subparsers.add_parser("restart", help="Gracefully restart N3XA platform")
    p_restart.add_argument("--daemon", "-d", action="store_true", help="Run restarted instance in background daemon mode")
    p_restart.add_argument("--build", "-b", action="store_true", help="Force rebuild before restarting")
    p_restart.add_argument("--release", "-r", action="store_true", help="Build/run in release mode")
    p_restart.add_argument("--force", "-f", action="store_true", help="Force stop if unresponsive")

    p_status = subparsers.add_parser("status", help="Display liveness health and authenticated telemetry")
    p_status.add_argument("--token", help="Bearer JWT token for authenticated /api/stats telemetry")

    p_admin = subparsers.add_parser("admin", help="Manage Argon2id administrator credentials")
    admin_sub = p_admin.add_subparsers(dest="admin_cmd", required=True)
    sp_aset = admin_sub.add_parser("set-password")
    sp_aset.add_argument("--generate", action="store_true", help="Generate random CSPRNG admin password")
    sp_aset.add_argument("--auth-file", help="Path to Argon2id credential store (default: n3xa-core/n3xa_auth.json)")
    sp_achk = admin_sub.add_parser("check")
    sp_achk.add_argument("--auth-file", help="Path to Argon2id credential store")

    p_rules = subparsers.add_parser("rules", help="Validate, sign, apply, rollback, or inspect declarative detection rules")
    rules_sub = p_rules.add_subparsers(dest="rules_cmd", required=True)
    for rname in ("status", "validate", "sign", "apply", "rollback"):
        sp_r = rules_sub.add_parser(rname)
        if rname in ("validate", "sign", "apply"):
            nargs = "?" if rname == "validate" else None
            sp_r.add_argument("path", nargs=nargs, help="Path to TOML ruleset")
        if rname in ("status", "apply", "rollback", "validate"):
            sp_r.add_argument("--target", help="Target active ruleset path")
        sp_r.add_argument("--ledger", help="Path to ledger log file (default: n3xa-core/ledger.log)")

    p_keys = subparsers.add_parser("keys", help="Manage FIPS 204 ML-DSA-65 ledger keys")
    keys_sub = p_keys.add_subparsers(dest="keys_cmd", required=True)
    for kname in ("status", "rotate", "export"):
        sp = keys_sub.add_parser(kname)
        sp.add_argument("--ledger", help="Path to ledger log file (default: n3xa-core/ledger.log)")
        if kname == "rotate":
            sp.add_argument("--reason", help="Reason recorded in keystore and ledger")
        if kname == "export":
            sp.add_argument("--kid", help="Specific key ID to export (default: active key)")
    sp_rev = keys_sub.add_parser("revoke")
    sp_rev.add_argument("kid", help="Key ID to revoke")
    sp_rev.add_argument("--reason", default="operator-revocation", help="Revocation reason")
    sp_rev.add_argument("--ledger", help="Path to ledger log file")

    p_ledger = subparsers.add_parser("ledger", help="Audit or archive cryptographic security ledger")
    ledger_sub = p_ledger.add_subparsers(dest="ledger_cmd", required=True)
    sp_lver = ledger_sub.add_parser("verify")
    sp_lver.add_argument("--all-archives", action="store_true", help="Verify active ledger plus all signed archived segments")
    sp_lver.add_argument("--ledger", help="Path to ledger log file (default: n3xa-core/ledger.log)")
    sp_larc = ledger_sub.add_parser("archive")
    sp_larc.add_argument("--reason", default="operator-archive", help="Archival reason recorded in seal entry")
    sp_larc.add_argument("--ledger", help="Path to ledger log file (default: n3xa-core/ledger.log)")

    p_test = subparsers.add_parser("test", help="Execute regression and robustness test suites")
    p_test.add_argument("--all", action="store_true", help="Run all suites including empirical detection and Rust core")
    p_test.add_argument("--rust", action="store_true", help="Run Rust core tests")

    p_logs = subparsers.add_parser("logs", help="View recent security and audit logs")
    p_logs.add_argument("-n", "--lines", type=int, default=30, help="Number of lines to display (default: 30)")

    subparsers.add_parser("version", help="Print version and model verification status")

    args = parser.parse_args()
    if not args.command:
        parser.print_help()
        sys.exit(0)

    handlers = {
        "init": cmd_init,
        "doctor": cmd_doctor,
        "start": cmd_start,
        "stop": cmd_stop,
        "restart": cmd_restart,
        "status": cmd_status,
        "admin": cmd_admin,
        "rules": cmd_rules,
        "keys": cmd_keys,
        "ledger": cmd_ledger,
        "test": cmd_test,
        "logs": cmd_logs,
        "version": cmd_version,
    }
    sys.exit(handlers[args.command](args))


if __name__ == "__main__":
    main()
