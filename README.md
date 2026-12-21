<div align="center">

# N3XA
### Autonomous Threat Detection & Defense Mesh (v1.0.1)

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Rust 1.75+](https://img.shields.io/badge/Rust-1.75+-orange.svg)](https://www.rust-lang.org/)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10--3.14-blue.svg)](https://www.python.org/)
[![Post-Quantum FIPS 204 ML-DSA-65](https://img.shields.io/badge/Post--Quantum-FIPS_204_ML--DSA--65-purple.svg)](docs/key-management.md)
[![Zero-Trust Architecture](https://img.shields.io/badge/Architecture-Zero--Trust-green.svg)](ARCHITECTURE.md)

**An open-source security monitoring and response platform combining Rust network processing, embedded PyO3 machine learning, behavioral and cleartext HTTP correlation, Zero Trust decisioning, host firewall isolation, and FIPS 204 post-quantum security logging.**

[Quickstart](#5-quickstart) • [Architecture](#3-architecture) • [Measured Capabilities](#8-empirically-measured-capabilities) • [Key Management](docs/key-management.md) • [Limitations](docs/limitations.md)

</div>

---

## 1. What is N3XA?

**N3XA** is an open-source host-level network threat detection and automated response platform combining a memory-safe Rust core with embedded Python machine-learning inference and bounded behavioral analytics.

### Core capabilities in v1.0.1

- **Linktype-Aware Flow & Telemetry Capture** — Captures raw traffic via `libpcap`/`Npcap`, normalizes 5-tuple bidirectional flows (bounded at 50k active flows with background expiration pruning), extracts TCP flags, computes online Welford packet inter-arrival variance (`IAT CV`), and inspects bounded 512-byte cleartext HTTP payloads.
- **Portable Safe JSON ML Engine & Declarative Rule Engine** — Loads SHA-256 verified, pickle-free JSON exports of the frozen CIC-IDS2017 XGBoost and Isolation Forest classifiers via embedded **PyO3 0.29** (`rule_engine.py` + `src/rules.rs`), combining versioned TOML detection rules, protocol/behavioral/statistical thresholds, and protected infrastructure safety controls.
- **Multi-Window Behavioral & Multi-Flow Correlation** — Tracks unique port sweeps, concurrent slow-rate HTTP connections, zero-ACK SYN floods, periodic/jittered C2 beacons (`CV <= 0.28`), and multi-stage APT transitions within bounded per-source sliding windows (`300s` TTL, `1,000` source LRU).
- **Zero Trust & CVSS v3.1 Decisioning** — Fuses ML probabilities, anomaly scores, ZTA identity/port risk, and VQS scoring into confidence-weighted security actions with full rule/ML explainability.
- **Automated Host Isolation** — Supports Linux (`nftables` atomic sets with configurable TTL + `iptables`/`ip6tables` fallback) and Windows (`NetSecurity`) firewall quarantine with fail-safe non-overridable infrastructure allowlists (`127.0.0.1`, `::1`, `169.254.0.0/16`, `fe80::/10`, gateways, DNS).
- **FIPS 204 Post-Quantum Ledger & Key Lifecycle** — Protects audit records with SHA-256 hash chaining and NIST FIPS 204 `ML-DSA-65` signatures (`fips204`), requiring passphrase encryption (`AES-256-GCM`) by default in production (`N3XA_KEY_PASSPHRASE`), rotation, revocation, export, and legacy v1.0.0 `Dilithium3` verification compatibility.
- **Authenticated SOC REST API & Dashboard** — Local Axum server (`127.0.0.1:5000`) with Argon2id administrator credentials (no default passwords), `jsonwebtoken 10.4` HS256 strict claim verification, per-IP rate limiting, authenticated telemetry (`/api/stats`, `/api/alerts`, `/api/rules/*`), and responsive HTML dashboard.

---

## 2. What Changed in v1.0.1

1. **Detection & Rule Engine Redesign**: Resolved false-negative blind spots across port sweeps, micro-probes, high-volume DDoS probability splits, cleartext HTTP SQLi/XSS/Slowloris, SYN floods, and intra/multi-flow C2 beacons while dropping median inference latency on the 62-vector baseline (**81.58% recall / 100.00% precision**) and achieving **90.83% recall / 99.09% precision** on an independent 240-flow held-out corpus. Moved scattered thresholds into the signed declarative rule engine ([docs/detection-rules.md](docs/detection-rules.md)) with 4-state verdicts (`MALICIOUS`, `SUSPICIOUS`, `INSUFFICIENT_EVIDENCE`, `BENIGN`) and per-alert explainability.
2. **FIPS 204 `ML-DSA-65` Key Lifecycle**: Replaced unrotated static Dilithium keys with standards-conformant `ML-DSA-65`, `n3xa_keystore.json` (`0700`/`0600`), production-enforced `PBKDF2` + `AES-256-GCM` encryption (`N3XA_KEY_PASSPHRASE`), rotation, revocation, expiration, public-key export, and strict chain-break tamper accounting.
3. **Security Hardening & Linux Runtime Reliability**: Fixed PyO3 virtual-environment discovery (`0.29.3`), privileged execution hardening (`AT_SECURE` / `CAP_NET_RAW` env-override stripping & permission validation), removed default dev password in favor of Argon2id credential provisioning, upgraded `jsonwebtoken` (`10.4.0`), authenticated all sensitive telemetry endpoints, switched Linux ML requirements to CPU-only `xgboost-cpu` + pinned `requirements.lock`, and added IPv6 extension-header parsing & bounded log rotation.

---

## 3. Architecture

```text
[Raw Network Packets] (Linux libpcap / Windows Npcap)
          │
          ▼
┌─────────────────────────────────────────────┐
│   Packet Capture & Telemetry (capture.rs)   │
│ Ethernet / Linux SLL / Raw IP + TCP Flags   │
│ + Bounded 512B Cleartext HTTP Payload       │
└──────────────────────┬──────────────────────┘
                       ▼
┌─────────────────────────────────────────────┐
│     Flow Aggregator (flow.rs, <=50k cap)    │
│ 5-Tuple + Welford IAT + HTTP SQLi/XSS/Slow  │
└──────────────────────┬──────────────────────┘
           ┌───────────┴───────────┐
           ▼                       ▼
┌───────────────────┐   ┌────────────────────────────┐
│ Zero-Trust Scorer │   │ Embedded PyO3 0.29 Engine  │
│ (zta.rs IPv4/6)   │   │ SHA-256 Safe JSON XGB + IF │
└─────────┬─────────┘   │ + Declarative Rule Engine  │
          │             └─────────────┬──────────────┘
          └──────────────┬────────────┘
                         ▼
               ┌───────────────────┐
               │  Decision Engine  │ (VQS + CVSS v3.1)
               └─────────┬─────────┘
             ┌───────────┴───────────┐
             ▼                       ▼
┌──────────────────────┐   ┌───────────────────────────┐
│ Host Isolation       │   │ Forensic Ledger           │
│ nftables / iptables  │   │ FIPS 204 ML-DSA-65        │
│ Windows NetSecurity  │   │ SHA-256 Chain + Keystore  │
└──────────────────────┘   └───────────────────────────┘
                         │
                         ▼
               ┌───────────────────┐
               │ Axum SOC API / UI │
               └───────────────────┘
```

For detailed specifications, see [ARCHITECTURE.md](ARCHITECTURE.md).

---

## 4. Technologies

- **Rust Core**: Rust 2021 (1.75+, tested on 1.100.0), Tokio (`1.54`), Axum (`0.7`), PyO3 `0.29.3` (`auto-initialize`), `pcap`, `toml`, `argon2` (`0.5`), `fips204` (`ML-DSA-65`), `ring`, `zeroize`, `jsonwebtoken` (`10.4.0` HS256-only `ring` provider), optional `pqcrypto-dilithium` (legacy verification).
- **Python Inference**: Python 3.10–3.14 (tested on Linux Python 3.14.10), NumPy, Pandas, Scikit-learn, CPU-only XGBoost (`xgboost-cpu` on Linux, `inplace_predict`), Joblib.
- **Interface**: Authenticated REST API & static HTML/JS SOC Dashboard (`n3xa-core/static/n3xa-dashboard.html`).

---

## 5. Quickstart

### Prerequisites

- **Python**: 3.10 to 3.14 (`venv` enabled)
- **Rust & Cargo**: 1.75+ ([rustup.rs](https://rustup.rs))
- **Packet Capture Library**:
  - **Linux (tested)**: `sudo apt install libpcap-dev` (or `libpcap-devel` on RHEL/Fedora)
  - **Windows (preserved, not runtime-tested on v1.0.1)**: Npcap runtime and Npcap SDK (`NPCAP_SDK_PATH` or `../npcap-sdk`)

### Linux Installation (Tested)

```bash
git clone https://github.com/Nebula4913/N3XA.git
cd N3XA

# 1. Create and populate the virtual environment (or install pinned lockfile)
python3 -m venv .venv
.venv/bin/pip install -r requirements.lock

# 2. Build the release binary (links embedded PyO3 against .venv)
PYO3_PYTHON="$PWD/.venv/bin/python" cargo build --manifest-path n3xa-core/Cargo.toml --release

# 3. Initialize restricted .env (0600), provision CSPRNG Argon2id admin password, and verify checksums
./n3xa init

# 4. Export key encryption passphrase (required in production unless explicitly opted out)
export N3XA_KEY_PASSPHRASE="replace-with-high-entropy-passphrase"

# 5. Configure HTTPS TLS certificates (required in production and on all non-loopback interfaces),
#    or set N3XA_ALLOW_LOOPBACK_HTTP=true for loopback-only local reverse-proxy setups:
export N3XA_TLS_CERT="/path/to/server.crt"
export N3XA_TLS_KEY="/path/to/server.key"   # must have chmod 0600

# 6. Run full pre-flight diagnostics (Python deps, PyO3, libpcap, permissions, TLS, rules, admin auth)
./n3xa doctor
```

#### Granting Least-Privilege Packet Capture on Linux (Optional)
Instead of running permanently as `root`, assign restricted group ownership + `CAP_NET_RAW` (and `CAP_NET_ADMIN` for active IPS firewall quarantine) so unprivileged users cannot abuse elevated capabilities:

```bash
# Create a dedicated operator group and restrict capability-enabled binary permissions (0750):
sudo groupadd -r n3xa
sudo chown root:n3xa ./n3xa-core/target/release/n3xa
sudo chmod 0750 ./n3xa-core/target/release/n3xa

# Passive IDS live capture:
sudo setcap cap_net_raw=eip ./n3xa-core/target/release/n3xa

# Active IPS firewall + live capture:
sudo setcap cap_net_raw,cap_net_admin=eip ./n3xa-core/target/release/n3xa
```

Without `CAP_NET_RAW` or `root`, N3XA runs cleanly with its ML engine, API server, and cryptographic ledger enabled while logging a permission notice in the packet capture thread.

### Windows Installation

1. Install **Npcap** (with WinPcap API compatibility) and download the **Npcap SDK** (extract to `./npcap-sdk` or set `$env:NPCAP_SDK_PATH`).
2. Create `.venv`, install `requirements.txt`, run `.\n3xa.bat init`, `.\n3xa.bat start --build --release`, and run `.\n3xa.bat doctor`. *(Note: v1.0.1 Windows scripts and Win32 NTFS protected DACL controls in `security_acl.rs` were verified by code inspection and cross-platform SDDL unit tests; live Windows runtime execution was unavailable during Linux v1.0.1 release validation and remains unverified.)*

---

## 6. Configuration

Copy or generate `.env` via `./n3xa init`:

```ini
N3XA_ENV=production                          # Production fail-closed defaults
N3XA_JWT_SECRET=<64-hex-char-random-secret>  # Required >=32 chars, placeholder rejected
N3XA_KEY_PASSPHRASE=<passphrase>             # Required >=12 chars in production (or opt out explicitly)
N3XA_TLS_CERT=/etc/n3xa/tls/server.crt       # Required for non-loopback or production direct serving
N3XA_TLS_KEY=/etc/n3xa/tls/server.key        # Must be mode 0600 (Unix) or owner-only DACL (Windows)
# N3XA_ALLOW_LOOPBACK_HTTP=true              # Optional: permit loopback HTTP behind local TLS reverse proxy
# N3XA_TRUSTED_PROXIES=127.0.0.1             # Only these peer IPs may set X-Forwarded-For / X-Real-IP
N3XA_IPS_MODE=false                          # true enables active host firewall blocking
N3XA_HOST=127.0.0.1
N3XA_PORT=5000
N3XA_FLOW_TIMEOUT=5.0
N3XA_BLOCKLIST_TTL_SECS=3600                 # nftables automatic blocklist expiry TTL
N3XA_LEDGER_LOG_ALL_FLOWS=false
# N3XA_INTERFACE=eth0
```

Never commit `.env`, `n3xa_auth.json`, `keys/`, `ledger_archives/`, `n3xa_keystore.json`, `*.sig.json`, or `*.sec` files.

---

## 7. CLI Commands & Local Testing

```bash
./n3xa start [-d] [-b] [-r]     # Start daemon (-d background, -b rebuild, -r release)
./n3xa status [--token JWT]     # Query public /api/health & authenticated /api/stats telemetry
./n3xa restart [-d]             # Graceful stop + start
./n3xa stop [--force]           # Graceful SIGTERM stop
./n3xa doctor                   # Verify deps, PyO3, permissions, TLS, rules, auth store & checksums
./n3xa admin set-password       # Rotate/set Argon2id administrator credentials cleanly
./n3xa rules status|validate    # Inspect or schema-validate declarative TOML rules
./n3xa rules sign|apply|rollback # Sign (ML-DSA-65), atomically promote, or roll back rulesets
./n3xa keys status|export|rotate|revoke # Manage FIPS 204 ML-DSA-65 ledger signing keys
./n3xa ledger verify [--all-archives] # Verify SHA-256 chain, signatures & sealed archives
./n3xa ledger archive [--reason TXT]  # Cryptographically seal & archive active ledger segment
./n3xa test [--all]             # Run unit, rule-engine & independent eval (--all adds 62-vector & cargo tests)
./n3xa version                  # Show version, ruleset digest & SHA-256 model status
```

### Controlled Local Demonstration

For safe, authorized loopback demonstration:

1. Start N3XA locally in IDS mode (`./n3xa start -d`).
2. Inspect dashboard health and logs (`./n3xa status`, `./n3xa logs`).
3. Run offline evaluation and synthetic controlled test harnesses (`./n3xa test --all` or `.venv/bin/python data/attack/simulate_sockets.py` against a controlled test target you own). **Do not run attack simulators against external or unauthorized hosts.**

---

## 8. Empirically Measured Capabilities

### Unmodified 62-Vector v1.0.0 Baseline Regression (`test_detection_suite.py`)

| Metric | v1.0.0 Baseline | v1.0.1 Measured | Delta |
|---|---:|---:|---:|
| Passed / Total | 49 / 62 (79.03%) | **55 / 62 (88.71%)** | +6 tests |
| True Positives / False Negatives | 25 TP / 13 FN | **31 TP / 7 FN** | +6 TP / -6 FN |
| False Positives / True Negatives | 0 FP / 24 TN | **0 FP / 24 TN** | 0 FP |
| Precision | 100.00% | **100.00%** | Maintained |
| Recall | 65.79% | **81.58%** | **+15.79%** |
| F1-Score | 79.37% | **89.86%** | +10.49% |
| Model Inference Latency (Median / P95) | 55.00 ms / — | **7.64 ms / 16.40 ms** | **~7.2x faster** |
| End-to-End Pipeline Latency (Median / P95) | 55.88 ms / — | **8.05 ms / 17.12 ms** | ~6.9x faster |
| Defense Decision Latency (Median / P95) | 138.05 us / — | **90.15 us / 174.40 us** | -34.7% |
| Peak Traced Python Memory | 1.16 MB | **0.48 MB** | -58.6% |

### Independent 240-Flow Held-Out Evaluation (`test_independent_eval.py`, `seed=2026`)

| Metric | Measured Result | Scope |
|---|---:|---|
| **Precision** | **99.09%** | `TP=109, FP=1` (`Benign-gRPC` `IND-074`) |
| **Recall** | **90.83%** | `TP=109, FN=11` (multi-flow campaign cold-start warmup flows) |
| **F1-Score / Accuracy** | **94.78% / 95.00%** | 120 benign flows (6 workloads), 120 attack flows (13 types) |
| **False Positive Rate** | **0.83%** | 119 / 120 benign correctly cleared |
| **Predict Latency (Median / P95)** | **1.57 ms / 8.54 ms** | Measured on Linux x86_64 `.venv/bin/python` (Python 3.14.10) |

---

## 9. Known Limitations

N3XA v1.0.1 transparently documents remaining boundaries in [docs/limitations.md](docs/limitations.md):
- **Encrypted HTTPS / TLS Payloads**: L7 HTTP SQLi/XSS/Slowloris inspection covers cleartext traffic only (`N3XA-DET-032/033/047` without payload telemetry miss). Deploy a reverse-proxy WAF for encrypted web inspection.
- **Multi-Flow Quorum Warmup**: Multi-flow scanners/beacons/slowloris avoid false positives on the initial 1–3 connections (`11` cold-start FNs in independent evaluation).
- **Frozen Model Tree Boundaries**: Unusual short benign microservice RPC bursts (`IND-074`) or isolated 1-flow slow probes without telemetry (`N3XA-DET-022/042/043/044`) hit frozen CIC-IDS2017 tree splits.
- **Temporal & Scale Horizons**: 300s sliding window, 1,000 tracked IPs, and $CV \le 0.28$ periodic beacon envelope.

---

## 10. Shipped Models & Integrity Checksums

| Artifact | Role | Size | SHA-256 |
|---|---|---:|---|
| `n3xa_v101_xgb_model.json` | v1.0.1 Safe JSON XGBoost | 6.31 MB | `8c4d46e688407a6582759fbc9e86789796e986ad1b6eb7a9e3ddfc10d035200c` |
| `n3xa_v101_if_model.json` | v1.0.1 Safe JSON Isolation Forest | 242 KB | `01029c8609f7223ad70000a874d3d5ab5bc6edec6a8bfd4f199d1db502e18927` |
| `n3xa_v101_labels.json` | v1.0.1 UTF-8 Label List | 695 B | `eed659b8a707841bb630556d6ea1dd4a298fb89d0d20933b2dd36a86db62c331` |
| `n3xa_live_xgb_model.pkl` | v1.0.0 Preserved Baseline | 4.45 MB | `4f087d05bfe0df33ff9dffba1d0f425310a01b4cb55996b09b4cda97157f1697` |
| `n3xa_live_anomaly_model.pkl` | v1.0.0 Preserved Baseline | 966 KB | `4c34515997c24b5bf571f3b82fcaee5fdd7b5652a837d8ac52662e3a7d519398` |
| `n3xa_live_label_encoder.pkl` | v1.0.0 Preserved Baseline | 646 B | `604bab2bd600c8e9449c6ee03f679a63043fd2b64dd837b44a939273846f8417` |

---

## 11. Documentation Index

- [ARCHITECTURE.md](ARCHITECTURE.md) — Subsystem architecture and pipeline boundaries
- [docs/detection-rules.md](docs/detection-rules.md) — Declarative TOML rule engine schema, safety controls & signed updates
- [docs/key-management.md](docs/key-management.md) — FIPS 204 `ML-DSA-65` key generation, encryption, rotation, revocation & recovery
- [docs/model.md](docs/model.md) — Model provenance, feature canonicalization & empirical comparisons
- [docs/limitations.md](docs/limitations.md) — Detailed operational & adversarial boundaries
- [SECURITY.md](SECURITY.md) — Security guarantees & responsible disclosure
- [CHANGELOG.md](CHANGELOG.md) — v1.0.1 and v1.0.0 release notes
- [CONTRIBUTING.md](CONTRIBUTING.md) — Developer environment setup & validation standards

---

## 12. License

N3XA is licensed under the **Apache License, Version 2.0**. See [LICENSE](LICENSE).
