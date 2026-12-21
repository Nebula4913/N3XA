# Contributing to N3XA

Thank you for contributing to the **N3XA Autonomous Threat Detection & Defense Mesh**!

N3XA combines high-throughput packet processing and cryptography in Rust with machine learning and multi-window behavioral analytics in Python.

---

## Code of Conduct

All contributors and maintainers are expected to follow standard respectful, constructive open-source collaboration practices.

---

## Architecture & Repository Organization

```text
n3xa/
├── n3xa                     # POSIX shell CLI wrapper (+x)
├── n3xa.bat                 # Windows batch CLI wrapper
├── run_n3xa.sh / run_n3xa.bat
├── n3xa_cli.py              # Unified CLI (`init`, `doctor`, `start`, `stop`, `restart`, `status`, `admin`, `rules`, `keys`, `ledger`, `test`, `logs`, `version`)
├── pyproject.toml           # Python packaging metadata (v1.0.1)
├── requirements.txt         # Core Python dependencies (`xgboost-cpu` on Linux)
├── requirements.lock        # Pinned reproducible Python dependency versions (Linux x86_64 CPU)
├── CHANGELOG.md             # Release changelog (v1.0.1, v1.0.0)
├── ARCHITECTURE.md          # Detailed system architecture specification
├── SECURITY.md              # Security policy & threat assumptions
├── n3xa-core/               # Core Rust + Python engine
│   ├── Cargo.toml           # Rust package configuration (v1.0.1)
│   ├── build.rs             # Npcap SDK path linker (Windows)
│   ├── checksums.sha256     # Model SHA-256 manifest (v1.0.1 JSON & v1.0.0 baseline .pkl)
│   ├── rules/               # Declarative detection rules & SHA-256 manifest
│   │   ├── default_rules.toml
│   │   └── rules_checksums.sha256
│   ├── src/                 # Rust core modules
│   │   ├── main.rs          # Runtime orchestrator, log rotation & CLI subcommands (`admin`, `rules`, `keys`, `ledger`)
│   │   ├── capture.rs       # Packet sniffer (Ethernet, Linux SLL/SLL2, Raw/Null IPv4/IPv6 + ext headers)
│   │   ├── flow.rs          # Bounded 5-tuple flow aggregator, Welford IAT, configurable cleartext HTTP inspection
│   │   ├── rules.rs         # Declarative TOML rule validator, ML-DSA-65 PyO3 verifier, atomic reload & rollback
│   │   ├── security_acl.rs  # Cross-platform Unix 0600/0700 & Windows protected NTFS DACL (D:P) + O_NOFOLLOW helpers
│   │   ├── safe_log.rs      # Mutex-serialized bounded log rotation & daemon log truncation protection
│   │   ├── zta.rs           # Zero-Trust Identity & Port scorer (IPv4/IPv6)
│   │   ├── vqs.rs           # Variational Quantum Simulator confidence fusion
│   │   ├── brain.rs         # PyO3 0.29 privilege-hardened runtime discovery, ABI check & FFI bridge
│   │   ├── bio_isolation.rs # Firewall quarantine (Linux nftables+TTL/iptables, Windows NetSecurity, bounded 10k JSON)
│   │   ├── ledger.rs        # FIPS 204 ML-DSA-65 + SHA-256 ledger, key lifecycle & authenticated segment archival
│   │   ├── decision.rs      # CVSS v3.1 severity scoring & risk fusion
│   │   ├── server.rs        # Mandatory-TLS Axum/Hyper API, trusted-proxy handling & per-IP rate limiting
│   │   ├── auth.rs          # Argon2id admin lifecycle, session_generation revocation & jsonwebtoken 10.4
│   │   └── admin_session.rs # Privileged admin session anomaly & generation-bound lifecycle tracker
│   ├── python/              # Python ML & statistical inference
│   │   ├── brain.py         # N3xaBrain (SHA-256 JSON/pkl loader), BehavioralAutoencoder, SourceRiskTracker, RAG
│   │   ├── rule_engine.py   # Declarative TOML rule parser, safety invariant validator & 4-state evaluator
│   │   └── n3xa_kb.json     # MITRE ATT&CK / CWE / NIST control mappings
│   └── tests/               # Regression & evaluation suites
│       ├── test_feature_pipeline.py    # Feature canonicalization & sanitization unit tests
│       ├── test_robustness.py          # Admin abuse & behavioral robustness tests
│       ├── test_behavioral_tracker.py  # PortScan, C2 jitter, thread-safety & TTL/LRU tests
│       ├── test_rule_engine.py         # Declarative rule schema, injection, tamper, reload & verdict tests
│       ├── test_independent_eval.py    # Seeded 240-flow independent eval & fail-closed checks
│       └── test_detection_suite.py     # Unmodified 62-vector v1.0.0 baseline empirical comparison
├── docs/
│   ├── detection-rules.md   # Declarative TOML rule engine schema, safety & signed update guide
│   ├── key-management.md    # FIPS 204 ML-DSA-65 lifecycle, backup & recovery guide
│   ├── limitations.md       # Empirical operational boundaries
│   └── model.md             # Model checkpoints, provenance & evaluation metrics
└── tools/
    ├── demo_traffic.py      # Controlled localhost test traffic helper
    └── export_safe_models.py # Pickle-free JSON model exporter (verified equivalence)
```

---

## Development Setup

### Prerequisites

1. **Python**: Version 3.10 to 3.14 (with `venv` support).
2. **Rust & Cargo**: Version 1.75+ ([rustup.rs](https://rustup.rs)).
3. **Packet Capture Libraries**:
   - **Linux**: `sudo apt install libpcap-dev` (Debian/Ubuntu) or `libpcap-devel` (Fedora/RHEL).
   - **Windows**: Install Npcap and the Npcap SDK (`NPCAP_SDK_PATH` or `../npcap-sdk`).

### Local Setup (Linux)

```bash
git clone https://github.com/Nebula4913/N3XA.git
cd N3XA
python3 -m venv .venv
.venv/bin/pip install -r requirements.lock

# Build release binary first, then initialize restricted .env (0600) & CSPRNG Argon2id admin store
PYO3_PYTHON="$PWD/.venv/bin/python" cargo build --manifest-path n3xa-core/Cargo.toml --release
./n3xa init

# Export passphrase (required by production keystore defaults unless opting out explicitly)
export N3XA_KEY_PASSPHRASE="dev-local-strong-passphrase"

# Verify system health, permissions, rules, auth readiness & embedded PyO3 probe
./n3xa doctor
```

---

## Running Test Suites

### 1. Python Unit, Rule-Engine & Independent Evaluation Suites (54 tests)
```bash
./n3xa test
```

### 2. Full Validation Suite (Unit + Independent Eval + 62-Vector Baseline + Rust Core)
```bash
./n3xa test --all
```

### 3. Rust Core Checks & Feature Matrix
```bash
cd n3xa-core
PYO3_PYTHON=../.venv/bin/python cargo clippy --all-targets -- -D warnings
PYO3_PYTHON=../.venv/bin/python cargo test --lib
PYO3_PYTHON=../.venv/bin/python cargo test --lib --no-default-features
```

---

## Frozen Detection Models Policy

> [!IMPORTANT]
> **Underlying CIC-IDS2017 model weights are frozen for the 1.0.x release line.**

- **Do NOT** retrain or modify `n3xa_live_*.pkl` baseline checkpoints or alter `n3xa_v101_*.json` exported checkpoints without an approved release RFC.
- Improvements to v1.0.x should focus on protocol-aware telemetry, flow normalization, multi-flow behavioral correlation, Zero-Trust scoring, cryptographic hardening, and platform reliability.

---

## Coding Standards

- **Rust**: Zero warnings under `cargo clippy --all-targets -- -D warnings`, `cargo fmt`, fail-closed security error handling, bounded state collections, and explicit mutex/RwLock scoping around blocking syscalls.
- **Python**: Fail-closed dependency/hash checks in production mode, thread-safe state trackers (`threading.Lock`), finite numeric sanitization, and no `pickle` usage on untrusted paths.
