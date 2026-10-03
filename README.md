<div align="center">

# N3XA
### Autonomous Threat Detection & Defense Mesh

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Rust 1.75+](https://img.shields.io/badge/Rust-1.75+-orange.svg)](https://www.rust-lang.org/)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10+-blue.svg)](https://www.python.org/)
[![Post-Quantum Dilithium3](https://img.shields.io/badge/Post--Quantum-Dilithium3-purple.svg)](ARCHITECTURE.md)
[![Zero-Trust Architecture](https://img.shields.io/badge/Architecture-Zero--Trust-green.svg)](ARCHITECTURE.md)

**An open-source security monitoring and response platform combining network flow analysis, machine learning, behavioral detection, Zero Trust decisioning, automated host isolation, and cryptographic security logging.**

[Quickstart](#5-quickstart) • [Architecture](#3-architecture) • [Measured Capabilities](#8-empirically-measured-capabilities) • [Limitations](#9-known-limitations) • [Documentation](docs/)

</div>

---

## 1. What is N3XA?

**N3XA** is an open-source security monitoring and response platform focused on network threat detection, behavioral analysis, Zero Trust decisioning, and automated response.

The platform combines a Rust-based network processing core with Python machine-learning inference and a bounded behavioral tracking layer.

### Core capabilities

- **Network Flow Monitoring** — Captures and aggregates network traffic into bidirectional 5-tuple flows.
- **Hybrid Detection Engine** — Combines XGBoost classification, Isolation Forest anomaly detection, and temporal behavioral analysis.
- **Zero Trust Decisioning** — Incorporates connection and destination context into security decisions.
- **Automated Host Isolation** — Can quarantine validated malicious source addresses through native operating-system firewall controls.
- **Cryptographic Security Ledger** — Records security events using SHA-256 hash chaining and Dilithium3 signatures.
- **SOC Interface** — Provides a local REST API, WebSocket telemetry stream, and browser-based security dashboard.

N3XA is designed as a foundation that can be extended with additional telemetry, detection models, integrations, and response capabilities.

---

## 2. What Problem Does It Solve?

Network security systems need to distinguish malicious activity from legitimate traffic while providing useful response and forensic capabilities.

N3XA focuses on several practical challenges:

1. **Behavioral variation** — Malicious activity can appear across different traffic patterns and time windows.
2. **False positives** — Periodic infrastructure traffic and health checks should not automatically trigger defensive actions.
3. **Response latency** — Detection is more useful when validated threats can be acted upon quickly.
4. **Forensic integrity** — Security events should provide tamper-evident records for investigation.
5. **Resource efficiency** — High-throughput network processing benefits from a memory-safe systems layer.

N3XA addresses these areas through:

- Rust-based packet capture and flow aggregation.
- Machine-learning classification and anomaly detection.
- Bounded multi-window behavioral tracking.
- Zero Trust risk evaluation.
- Automated firewall-based isolation.
- Cryptographically protected security records.

---

## 3. Architecture

```text
[Raw Network Packets]
          │
          ▼
┌──────────────────────────────┐
│     Packet Capture Layer     │
│       Npcap / libpcap        │
└──────────────┬───────────────┘
               │
               ▼
┌──────────────────────────────┐
│       Flow Aggregator        │
│  5-Tuple + Temporal Metrics  │
└──────────────┬───────────────┘
               │
       ┌───────┴────────┐
       │                │
       ▼                ▼
┌───────────────┐  ┌────────────────────┐
│ Zero Trust    │  │ Python ML Engine   │
│ Decisioning   │  │                    │
│               │  │ XGBoost            │
│ Risk scoring  │  │ Isolation Forest   │
│ Port context  │  │ Behavioral Tracker │
└───────┬───────┘  └─────────┬──────────┘
        │                     │
        └──────────┬──────────┘
                   ▼
        ┌──────────────────────┐
        │    Decision Engine   │
        │ Threat Classification│
        │ Risk & Response      │
        └──────────┬───────────┘
                   │
          ┌────────┴────────┐
          │                 │
          ▼                 ▼
┌─────────────────┐  ┌────────────────────┐
│ Host Isolation  │  │ Security Ledger   │
│                 │  │                    │
│ OS Firewall     │  │ Dilithium3         │
│ Quarantine      │  │ SHA-256 chaining   │
└─────────────────┘  └────────────────────┘
                   │
                   ▼
        ┌──────────────────────┐
        │ REST API / WebSocket │
        │ SOC Dashboard        │
        └──────────────────────┘
```

For detailed technical specifications, see [ARCHITECTURE.md](ARCHITECTURE.md).

---

## 4. Technologies

### Systems Core

- Rust 2021
- Tokio
- Axum
- PyO3
- `pcap`
- `pqcrypto-dilithium`

### Detection & Inference

- Python 3.10+
- NumPy
- Pandas
- Scikit-learn
- XGBoost
- Joblib

### Security

- HMAC-SHA256 JWT authentication
- Dilithium3 post-quantum signatures
- SHA-256 hash chaining
- Zero Trust decisioning
- Native host firewall isolation

### Interface

- HTML5
- CSS
- JavaScript
- REST API
- WebSockets
- Local SOC dashboard

---

## 5. Quickstart

### Prerequisites

- **Python:** 3.10 or newer
- **Rust & Cargo:** 1.75 or newer
- **Packet capture driver**
  - Windows: Npcap and the Npcap SDK
  - Linux: `libpcap-dev`

### Windows

Install Npcap and the Npcap SDK separately.

If the SDK is not installed in the standard location, set:

```powershell
$env:NPCAP_SDK_PATH="C:\Path\To\Npcap SDK"
```

### Linux

Install the packet capture development library:

```bash
sudo apt install libpcap-dev
```

### Install N3XA

Clone the repository:

```bash
git clone https://github.com/n3xa-security/n3xa.git
cd n3xa
```

Install the Python package:

```bash
pip install -e .
```

Initialize the environment:

```bash
n3xa init
```

Run system diagnostics:

```bash
n3xa doctor
```

Start N3XA:

```bash
n3xa start
```

N3XA starts in passive IDS mode by default.

---

## 6. Configuration

N3XA uses a `.env` file for local configuration.

Start from the provided template:

```bash
cp .env.example .env
```

On Windows PowerShell:

```powershell
Copy-Item .env.example .env
```

### JWT Authentication

Generate a cryptographically secure secret:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

Set the resulting value:

```ini
N3XA_JWT_SECRET=your_generated_secret
```

N3XA requires a sufficiently long high-entropy secret for protected administrative operations.

### Operating Mode

Passive IDS mode:

```ini
N3XA_IPS_MODE=false
```

Active IPS mode:

```ini
N3XA_IPS_MODE=true
```

IPS mode enables automated host isolation and requires appropriate Administrator/root privileges.

### Service Configuration

```ini
N3XA_HOST=127.0.0.1
N3XA_PORT=5000
```

### Network Interface

An interface can optionally be specified:

```ini
N3XA_INTERFACE=eth0
```

If omitted, N3XA attempts to select an appropriate active interface.

---

## 7. Usage

Once N3XA is running, the local SOC dashboard is available at:

```text
http://localhost:5000
```

### CLI Commands

| Command | Description |
|---|---|
| `n3xa init` | Initializes environment configuration and verifies model integrity. |
| `n3xa doctor` | Checks system dependencies, packet capture configuration, models, and service requirements. |
| `n3xa start` | Builds and starts the N3XA core platform. |
| `n3xa start -d` | Starts N3XA in background mode. |
| `n3xa status` | Displays current platform and security telemetry. |
| `n3xa stop` | Gracefully stops N3XA. |
| `n3xa test` | Runs the core regression and behavioral tracker tests. |
| `n3xa test --all` | Runs the complete empirical validation suite and Rust tests. |
| `n3xa version` | Displays the N3XA version and model checksums. |

### Local Traffic Simulation

N3XA includes safe local traffic simulation utilities for development and testing.

```bash
python data/attack/simulate_sockets.py
```

These utilities are intended for controlled local testing.

---

## 8. Empirically Measured Capabilities

The following measurements were recorded during N3XA release validation using the frozen production models.

### Detection & Defense

| Metric | Measured Value | Scope |
|---|---:|---|
| **Benign False Positive Rate** | **0.00%** | 0 false positives across 33 evaluated benign profiles |
| **Binary Detection Precision** | **100.00%** | Evaluated empirical attack scenarios |
| **Binary Detection Recall** | **65.79%** | Frozen production models without retraining |
| **Binary F1-Score** | **79.37%** | Precision 100.00%, Recall 65.79% |
| **Empirical Suite Pass Rate** | **79.03%** | 49 passed, 13 accepted limitations out of 62 tests |

The false-positive measurement is limited to the evaluated benign profiles and should not be interpreted as a universal real-world FPR.

### System Latency

| Pipeline Component | Median | P95 |
|---|---:|---:|
| **Biological Isolation** | **119.65 μs** | **171.03 μs** |
| **Model Inference** | **53.86 ms** | **62.86 ms** |
| **End-to-End Pipeline** | **54.87 ms** | **63.81 ms** |

> These measurements were recorded in the N3XA release validation environment. Actual performance varies with hardware, operating system, traffic characteristics, workload, and configuration.

### Validation Scope

The release validation was performed without:

- Model retraining
- Model fine-tuning
- Model weight modification
- Detection threshold changes
- Test-vector modification

The shipped model artifacts are frozen and protected by SHA-256 integrity checks.

---

## 9. Known Limitations

N3XA is intentionally transparent about its current detection boundaries.

### Layer 7 Payload Blindness

N3XA primarily analyzes Layer 3/4 flow metadata.

Application-layer payload attacks such as SQL injection or XSS embedded inside otherwise valid HTTP traffic require complementary application-layer inspection such as a Web Application Firewall.

### Frozen Model Boundaries

The shipped XGBoost and Isolation Forest models are frozen.

Certain traffic representations can fall into regions of the learned model where attack and benign classes overlap or where the model does not generalize reliably.

No model retraining is performed as part of the v1.0.x release line.

### Port-Scan Detection Horizon

Behavioral port-scan tracking uses bounded temporal windows.

Activity distributed beyond the configured temporal horizon may not produce sufficient evidence for detection.

### C2 Jitter

The behavioral tracker detects a range of periodic and jittered communication patterns, but sufficiently randomized or irregular beaconing can reduce periodicity evidence and evade behavioral detection.

### Network Telemetry Scope

N3XA currently focuses on network-flow telemetry rather than providing complete endpoint telemetry, process monitoring, file monitoring, or full application-layer inspection.

For detailed limitations and operational boundaries, see [docs/limitations.md](docs/limitations.md).

---

## 10. Shipped Models & Integrity Checksums

N3XA includes three frozen production model artifacts.

| Artifact | Size | SHA-256 |
|---|---:|---|
| `n3xa_live_xgb_model.pkl` | 4.66 MB | `4f087d05bfe0df33ff9dffba1d0f425310a01b4cb55996b09b4cda97157f1697` |
| `n3xa_live_anomaly_model.pkl` | 989 KB | `4c34515997c24b5bf571f3b82fcaee5fdd7b5652a837d8ac52662e3a7d519398` |
| `n3xa_live_label_encoder.pkl` | 646 B | `604bab2bd600c8e9449c6ee03f679a63043fd2b64dd837b44a939273846f8417` |

The models are validated against their SHA-256 checksums before loading.

See [docs/model.md](docs/model.md) for model provenance, feature schema, and dataset information.

---

## 11. Security

N3XA includes several security controls:

- Fail-closed JWT authentication for protected administrative operations.
- SHA-256 model integrity verification.
- Dilithium3-signed security ledger entries.
- SHA-256 chained forensic records.
- Bounded behavioral state.
- Infrastructure IP protection.
- Input validation and sanitization.
- Native firewall-based quarantine.
- Separation of passive IDS and active IPS modes.

For vulnerability reporting and the complete security model, see [SECURITY.md](SECURITY.md).

---

## 12. Contributing

N3XA is intended to be extended by the security and open-source community.

Potential contribution areas include:

- New detection techniques
- Behavioral analytics
- Additional telemetry sources
- Endpoint integrations
- SIEM integrations
- Threat-intelligence integrations
- Detection visualization
- Performance improvements
- Cross-platform support
- Testing and validation
- Documentation

Please read [CONTRIBUTING.md](CONTRIBUTING.md) before submitting changes.

### Model Policy

The production model artifacts are frozen for the **1.0.x** release line.

Contributors can improve the surrounding detection, telemetry, infrastructure, and response layers without modifying the shipped model artifacts.

---

## 13. Project Structure

```text
n3xa/
├── n3xa-core/
│   ├── src/
│   ├── python/
│   ├── tests/
│   ├── static/
│   ├── Cargo.toml
│   └── Cargo.lock
│
├── data/
│   └── attack/
│
├── docs/
│   ├── limitations.md
│   └── model.md
│
├── models/
│   └── checksums.sha256
│
├── tools/
│   └── demo_traffic.py
│
├── n3xa_cli.py
├── pyproject.toml
├── requirements.txt
├── .env.example
├── ARCHITECTURE.md
├── CONTRIBUTING.md
├── SECURITY.md
└── LICENSE
```

The Npcap SDK is intentionally **not included in the repository** and must be installed separately.

---

## 14. Roadmap

The initial release establishes the core network monitoring and response foundation.

Potential future development areas include:

- Expanded Layer 7 telemetry
- Additional network detection models
- Endpoint telemetry
- Cross-host event correlation
- Threat-intelligence integrations
- SIEM integrations
- Extended SOC workflows
- Additional operating-system support
- Distributed deployment
- Expanded detection coverage
- Community-developed detection modules

The roadmap is intentionally open to community contributions.

---

## 15. License

N3XA is licensed under the **Apache License, Version 2.0**.

See [LICENSE](LICENSE) for the complete license text.

---

## 16. Project Status

**N3XA v1.0.0**

The v1.0.0 release contains the frozen production detection models, Rust security core, Python inference engine, behavioral tracking, Zero Trust decisioning, automated host isolation, cryptographic security ledger, local SOC interface, documentation, and public regression tests.

The release documents both validated capabilities and known detection limitations rather than claiming complete network threat coverage.