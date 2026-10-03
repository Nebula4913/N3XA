# Contributing to N3XA

Thank you for your interest in contributing to the **N3XA Autonomous Threat Detection & Defense Mesh**!

N3XA is an open-source cybersecurity project combining high-throughput low-latency packet processing in Rust with real-time machine learning and behavioral anomaly detection in Python.

---

## Code of Conduct

All contributors, maintainers, and community members are expected to interact respectfully, collaborate constructively, and adhere to standard open-source best practices.

---

## Architecture & Repository Organization

The repository is structured into focused components:

```text
n3xa/
├── n3xa_cli.py              # Unified cross-platform CLI tool
├── pyproject.toml           # Python packaging configuration
├── requirements.txt         # Core Python dependencies
├── n3xa.bat / n3xa          # Shell wrappers for Windows & POSIX
├── n3xa-core/               # Core Rust + Python engine
│   ├── Cargo.toml           # Rust package configuration
│   ├── build.rs             # Npcap / libpcap native build linker
│   ├── checksums.sha256     # Cryptographic model checksums manifest
│   ├── src/                 # Rust Core implementation
│   │   ├── main.rs          # Runtime orchestrator entrypoint
│   │   ├── capture.rs       # Zero-copy packet sniffer (Npcap/libpcap)
│   │   ├── flow.rs          # 5-tuple flow aggregator & duration normalizer
│   │   ├── zta.rs           # Zero-Trust Architecture scoring engine
│   │   ├── brain.rs         # PyO3 FFI bridge to Python inference
│   │   ├── bio_isolation.rs # Sub-millisecond firewall quarantine
│   │   ├── ledger.rs        # Post-quantum Dilithium3 forensic ledger
│   │   ├── decision.rs      # CVSS risk engine & alert dispatch
│   │   ├── server.rs        # Axum REST API & WebSocket SOC stream
│   │   ├── auth.rs          # HMAC-SHA256 JWT authorization
│   │   └── admin_session.rs # Privileged admin session anomaly tracker
│   ├── python/              # Python ML & Statistical Inference
│   │   ├── brain.py         # N3xaBrain, BehavioralAutoencoder, RAG engine
│   │   └── n3xa_kb.json     # MITRE ATT&CK and CWE threat knowledge base
│   └── tests/               # Comprehensive regression & validation suites
│       ├── test_feature_pipeline.py    # Unit canonicalization tests
│       ├── test_robustness.py          # Admin abuse & evasion tests
│       ├── test_behavioral_tracker.py  # PortScan, C2 jitter & state bounds
│       └── test_detection_suite.py     # 62-case empirical validation suite
├── docs/                    # Architecture, limitations, and operational guides
│   ├── ARCHITECTURE.md
│   ├── limitations.md
│   └── model.md
└── tools/                   # Safe threat traffic simulators for testing
```

---

## Development Setup

### Prerequisites

1. **Python**: Version 3.10 to 3.14.
2. **Rust**: Version 1.75+ (Install from [rustup.rs](https://rustup.rs)).
3. **Capture Driver**:
   - **Windows**: [Npcap SDK](https://npcap.com/#download) (headers placed in `../npcap-sdk` or standard system path).
   - **Linux**: `apt install libpcap-dev` / `dnf install libpcap-devel`.

### Quick Setup

Clone the repository and install development dependencies:

```bash
git clone https://github.com/n3xa-security/n3xa.git
cd n3xa

# Install Python requirements
pip install -r requirements.txt

# Or install N3XA CLI in editable mode
pip install -e .

# Run pre-flight checks
n3xa doctor

# Initialize configuration
n3xa init
```

---

## Running Test Suites

N3XA maintains an extensive test suite across both Rust and Python components. Before submitting a pull request, ensure all tests pass:

### 1. Python Unit & Behavioral Tests
Tests feature canonicalization, behavioral tracker bounds, anti-poisoning, and benign polling immunity:

```bash
n3xa test
# Or directly via unittest:
py -m unittest discover -s n3xa-core/tests -p "test_*.py"
```

### 2. Full Empirical Validation Suite
Runs the 62-scenario end-to-end evaluation suite measuring Precision, Recall, F1, and Latency:

```bash
n3xa test --all
```

### 3. Rust Unit Tests
Tests packet parsing, flow aggregation, JWT authentication, atomic file persistence, Dilithium3 signature verification, and firewall safety allowlists:

```bash
cd n3xa-core
cargo test --lib
```

---

## Frozen Detection Models Policy

> [!IMPORTANT]
> **Model weights and serialization formats are strictly frozen for version 1.0.x.**

- **Do NOT** retrain or regenerate `n3xa_live_xgb_model.pkl`, `n3xa_live_anomaly_model.pkl`, or `n3xa_live_label_encoder.pkl`.
- **Do NOT** modify model hyperparameters, label encodings, or tree split structures without opening an RFC first.
- Any pull request modifying the model pickle files or altering their SHA-256 checksums will be automatically rejected.
- Enhancements to detection capabilities should focus on runtime behavioral heuristics, pre-aggregation statistics, or Zero-Trust scoring rules.

---

## Coding Standards

### Rust Core
- Format code with `cargo fmt`.
- Address all clippy warnings: `cargo clippy -- -D warnings`.
- Fail-Closed: Never ignore unhandled cryptographic or security errors.
- Memory & Concurrency: Protect all shared state with `Arc<RwLock<T>>` or `Arc<Mutex<T>>`. Bound all caches and collections with maximum size limits.

### Python Engine
- Enforce PEP 8 style guidelines.
- Clean Typing: Add type hints where practical.
- Thread Safety: Ensure any stateful trackers use `threading.Lock()` when modifying shared structures.
- Performance: Inference routines must execute under 60 ms. Avoid heavy dynamic imports inside per-flow hot loops.

---

## Submitting Pull Requests

1. **Fork the repository** and create a feature branch (`git checkout -b feature/amazing-improvement`).
2. **Write tests** covering new behavior or verifying the bug fix.
3. **Run the full test suite** (`n3xa test --all` and `cargo test --lib`).
4. **Commit changes** with clear, descriptive commit messages.
5. **Open a Pull Request** explaining the problem, the solution, and referencing any relevant issues.
