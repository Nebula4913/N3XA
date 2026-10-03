# N3XA System Architecture

N3XA (Next-Generation Autonomous Threat Detection & Defense Mesh) combines high-throughput network processing in Rust with machine-learning inference, statistical behavioral analysis, Zero Trust decisioning, automated host isolation, and cryptographic security logging.

---

## Architectural Overview

```text
               +-------------------------------------------------------+
               |            Raw Network Packets (Npcap/libpcap)        |
               +-------------------------------------------------------+
                                           |
                                           v
               +-------------------------------------------------------+
               |          Capture Layer (Packet Sniffer)               |
               +-------------------------------------------------------+
                                           |
                                           v
               +-------------------------------------------------------+
               |    Flow Manager (5-Tuple Keying & Temporal Aggregation)|
               |    - Duration Canonicalization (sec -> microsec)       |
               +-------------------------------------------------------+
                                           |
                    +----------------------+----------------------+
                    |                                             |
                    v                                             v
  +-----------------------------------+         +-----------------------------------+
  |   Zero-Trust Architecture (ZTA)   |         |      PyO3 Bridge to ML Engine     |
  |   - Port Risk & Context Scoring    |         |   - XGBoost Threat Classifier     |
  |   - Connection Risk Evaluation     |         |   - Isolation Forest Anomaly Det. |
  |   - Multi-Vector Trust Reduction   |         |   - Multi-Window Behavioral Track |
  +-----------------------------------+         +-----------------------------------+
                    |                                             |
                    +----------------------+----------------------+
                                           |
                                           v
               +-------------------------------------------------------+
               |                   Decision Engine                     |
               |   - Threat Risk & Classification                      |
               |   - Security Response Decisioning                      |
               +-------------------------------------------------------+
                                           |
                    +----------------------+----------------------+
                    |                                             |
                    v                                             v
  +-----------------------------------+         +-----------------------------------+
  |      Host Isolation               |         |   Cryptographic Security Ledger   |
  |   - Sub-ms Host Firewall Drop     |         |   - Dilithium3 Signatures         |
  |   - Loopback/Gateway Safe Filter  |         |   - SHA-256 Hash Chain Integrity  |
  |   - Automated Rule Quarantine     |         |   - Crash-Resilient fsync Flush   |
  +-----------------------------------+         +-----------------------------------+
                                           |
                                           v
               +-------------------------------------------------------+
               |           Axum REST API & Real-Time SOC Stream        |
               |   - HMAC-SHA256 JWT Token Authentication               |
               |   - Real-time WebSockets Dashboard                    |
               +-------------------------------------------------------+
```

---

## Core Pipeline Subsystems

### 1. Ingestion & Packet Capture (`src/capture.rs`)

- Uses the `pcap` crate to interface with packet capture drivers.
- **Windows:** Npcap.
- **Linux:** libpcap.
- Parses Ethernet, IPv4, IPv6, TCP, and UDP headers.
- Handles malformed, truncated, or non-IP packets without crashing or panicking.

---

### 2. Flow Aggregation & Unit Canonicalization (`src/flow.rs`, `python/brain.py`)

Packets are dynamically grouped into bidirectional network flows using a standard 5-tuple:

```text
(src_ip, src_port, dst_ip, dst_port, protocol)
```

The flow layer calculates:

- Total Forward Packets
- Total Backward Packets
- Flow Duration
- Flow Bytes per Second
- Flow Packets per Second

### Canonicalization Boundary

The CIC-IDS2017 training data expects Flow Duration in **microseconds**.

Runtime flow aggregation records duration in seconds. The model bridge therefore converts runtime seconds into microseconds before passing feature vectors to the XGBoost and Isolation Forest models.

The production boundary also preserves values already represented in microseconds and sanitizes invalid numerical values before inference.

---

## 3. Zero Trust Architecture Engine (`src/zta.rs`)

The Zero Trust layer evaluates connection context before the final security decision.

It incorporates factors including:

- Destination port context
- Port-hopping behavior
- Connection characteristics
- Source trust state
- Protocol context

Port diversity and repeated suspicious connection behavior can reduce the effective trust level of a source.

The ZTA layer operates alongside the ML inference pipeline rather than replacing the detection models.

---

## 4. Hybrid AI & Behavioral Detection Core (`python/brain.py`)

The detection pipeline combines machine-learning and statistical behavioral components.

### A. Multiclass XGBoost Classifier

The XGBoost model evaluates a five-feature flow representation:

- Flow Duration
- Total Forward Packets
- Total Backward Packets
- Flow Bytes/s
- Flow Packets/s

The released model contains learned classifications for traffic categories including:

- `DoS Hulk`
- `PortScan`
- `DDoS`
- `FTP-Patator`
- `SSH-Patator`
- `Botnet`
- `Benign`

The classifier produces a predicted class and associated confidence.

---

### B. Isolation Forest Anomaly Detector

The Isolation Forest model provides an unsupervised anomaly signal.

It evaluates whether observed flow characteristics differ from learned normal traffic distributions.

The anomaly score contributes to the broader N3XA risk and decision pipeline.

---

### C. Multi-Window Statistical Behavioral Tracker

The behavioral tracker maintains bounded per-source temporal state.

Production characteristics include:

- **300-second state TTL**
- **1,000-source LRU capacity limit**
- Multiple temporal observation windows
- Unique-port tracking
- Source-isolated behavioral state
- Explicit concurrency protection
- Bounded memory behavior

The tracker is designed to identify behavioral patterns that may not be reliably represented by a single network flow.

### Port-Scan Detection

Unique-port diversity is evaluated across multiple temporal windows.

This provides resistance against:

- Rapid port scans
- Interleaved port scans
- Pre-padded benign traffic
- Low-and-slow reconnaissance
- Distributed scan timing

The bounded observation horizon means activity sufficiently distributed beyond the configured temporal windows may not generate enough evidence for detection.

### Benign Periodic Traffic

The tracker evaluates inter-arrival timing and traffic volume to distinguish periodic benign polling from suspicious beaconing.

Examples of potentially benign periodic traffic include:

- Cloud agents
- Health checks
- Infrastructure polling
- Kubernetes probes

Behavioral evidence is evaluated together with traffic volume, destination consistency, and other contextual signals.

### C2 Jitter Detection

The behavioral layer evaluates periodic and jittered communication patterns.

The released configuration uses a **CV threshold of `<= 0.28`** for the primary behavioral C2 detection boundary, together with additional contextual conditions such as:

- Periodicity
- Destination consistency
- Connection persistence
- Traffic volume
- Forward-packet limits

Highly randomized or irregular communication can reduce periodicity evidence and represents a documented detection limitation.

---

### D. Threat Intelligence Retrieval

The N3XA knowledge layer provides contextual retrieval for detected security events.

The knowledge base can associate detected incidents with information such as:

- CWE identifiers
- NIST security controls
- Defensive remediation guidance
- Threat categories

This contextual information is used to support security analysis and response workflows.

---

## 5. Administrative Session Anomaly Detection (`src/admin_session.rs`, `src/auth.rs`)

N3XA also evaluates security-sensitive administrative activity.

Protected administrative operations include actions involving:

- Firewall rules
- Quarantine
- Break-glass operations
- Security telemetry
- Forensic information

Administrative actions can be transformed into behavioral representations and evaluated for anomalous activity.

The authentication layer uses HMAC-SHA256 JWT tokens for protected operations.

---

## 6. Host Isolation & Firewall Response (`src/bio_isolation.rs`)

When operating in IPS mode:

```ini
N3XA_IPS_MODE=true
```

validated malicious source addresses can be automatically isolated using native operating-system firewall mechanisms.

### Windows

N3XA interacts with the Windows firewall through the `NetSecurity` PowerShell module.

Example response mechanism:

```text
New-NetFirewallRule
-Direction Inbound
-Action Block
```

### Linux

N3XA supports host-level packet filtering through:

```text
iptables
nftables
```

Appropriate Administrator/root privileges are required.

### Infrastructure Safety

The isolation layer contains fail-safe protections against blocking critical infrastructure addresses, including:

- `127.0.0.1`
- `::1`
- Default gateways
- Active DNS resolvers
- Broadcast addresses
- Multicast addresses

The isolation subsystem is designed to fail safely when presented with malformed or invalid address input.

### Measured Isolation Latency

Release validation measured:

- Median: **119.65 μs**
- P95: **171.03 μs**

These are benchmark measurements from the release validation environment and are not universal performance guarantees.

---

## 7. Cryptographic Security Ledger (`src/ledger.rs`)

N3XA maintains a cryptographically protected security ledger for security events.

Ledger entries can include:

- Security alerts
- Quarantine events
- Administrative actions
- Break-glass events

### Digital Signatures

Security records are signed using **CRYSTALS-Dilithium3**, standardized as part of the NIST post-quantum cryptography standards.

### Hash Chaining

Records are linked using SHA-256 hash chaining:

```text
Hash_N = SHA256(Hash_(N-1) || Payload)
```

This provides tamper-evident relationships between successive ledger entries.

### Crash Resilience

Critical ledger operations use explicit filesystem synchronization to improve durability during unexpected system termination or power-loss scenarios.

Private cryptographic keys are generated locally and must be protected with appropriate operating-system permissions.

---

## 8. Authentication & API (`src/auth.rs`, `src/server.rs`)

N3XA provides a local REST API and real-time WebSocket telemetry.

### Authentication

Administrative operations require a valid JWT signed using HMAC-SHA256.

The production configuration requires:

- A configured JWT secret
- Sufficient secret length
- High-entropy secret material
- Token expiration
- Fail-closed initialization when required security configuration is missing

### API

The server exposes security and operational functionality through REST endpoints and a WebSocket stream.

Representative endpoints include:

```text
/api/stats
/api/alerts
/api/quarantine
/api/break-glass
/ws
```

The local SOC dashboard consumes the same security telemetry.

---

## 9. Model Integrity

N3XA ships three frozen production model artifacts:

```text
n3xa_live_xgb_model.pkl
n3xa_live_anomaly_model.pkl
n3xa_live_label_encoder.pkl
```

Before model loading, N3XA validates the artifacts against their expected SHA-256 checksums.

The release model hashes are maintained in:

```text
models/checksums.sha256
```

The production release does not perform:

- Model retraining
- Model fine-tuning
- Model weight modification
- Runtime model modification

The frozen models are treated as immutable release artifacts.

---

## 10. Runtime Data Flow

The complete detection path is:

```text
Network Packet
      │
      ▼
Packet Capture
      │
      ▼
Flow Aggregation
      │
      ▼
Feature Canonicalization
      │
      ├───────────────► Zero Trust Context
      │
      ▼
PyO3 ML Bridge
      │
      ├───────────────► XGBoost Classification
      │
      ├───────────────► Isolation Forest
      │
      └───────────────► Behavioral Tracker
                              │
                              ▼
                      Evidence Aggregation
                              │
                              ▼
                       Decision Engine
                              │
                ┌─────────────┴─────────────┐
                │                           │
                ▼                           ▼
        Host Isolation              Security Ledger
                │                           │
                └─────────────┬─────────────┘
                              ▼
                       SOC API / Dashboard
```

---

## 11. Security Boundaries

N3XA separates several security responsibilities:

### Network Boundary

Packet capture and flow aggregation operate at the network telemetry layer.

### Detection Boundary

Machine-learning models and behavioral analytics generate detection evidence.

### Decision Boundary

The decision engine combines available security evidence before determining the appropriate response.

### Response Boundary

The isolation subsystem performs host-level defensive actions only when operating in IPS mode.

### Audit Boundary

The cryptographic ledger records security events independently from the active response mechanism.

This separation allows detection, decisioning, response, and forensic recording to remain independently testable.

---

## 12. Performance Characteristics

N3XA uses Rust for packet capture, flow aggregation, API handling, and security-critical runtime operations.

Python is used for machine-learning inference through the PyO3 integration.

This architecture allows:

- Native packet processing
- Memory-safe systems programming
- Python ML ecosystem compatibility
- Bounded behavioral state
- Concurrent API processing
- Local deployment without requiring a remote inference service

Actual performance depends on hardware, operating system, network volume, packet characteristics, and deployment configuration.

---

## 13. Deployment Model

N3XA is designed primarily for local deployment.

A typical deployment consists of:

```text
              Network Interface
                     │
                     ▼
              ┌─────────────┐
              │    N3XA     │
              │             │
              │ Rust Core   │
              │ Python ML   │
              │ Behavioral  │
              │ ZTA         │
              │ Response    │
              │ Ledger      │
              └──────┬──────┘
                     │
             ┌───────┴────────┐
             ▼                ▼
        SOC Dashboard    Host Firewall
```

The architecture can be extended toward distributed telemetry and centralized security operations in future releases.

---

## 14. Known Architectural Limitations

N3XA v1.0 has several documented boundaries.

### Layer 7 Payload Inspection

The primary detection pipeline operates on network-flow metadata rather than complete application payload inspection.

Consequently, payload-specific attacks such as SQL injection and XSS may require complementary Layer 7 security controls.

### Frozen Model Coverage

The production models are frozen and therefore retain their learned decision boundaries.

Some traffic representations can fall outside reliable learned regions.

### Behavioral Horizon

Behavioral tracking uses bounded temporal state.

Extremely slow activity distributed beyond the configured observation horizon may not accumulate sufficient evidence.

### Endpoint Visibility

N3XA's current architecture focuses on network telemetry and host-level response.

It is not currently a complete endpoint detection and response platform providing comprehensive process, file, registry, or kernel telemetry.

---

## 15. Future Architecture Extensions

Potential future extensions include:

- Layer 7 telemetry
- Endpoint telemetry
- Cross-host correlation
- Additional machine-learning models
- Threat-intelligence integrations
- SIEM integrations
- Distributed sensor deployment
- Centralized SOC management
- Additional operating-system support
- Community-developed detection modules

These extensions are outside the scope of the current frozen v1.0 release.

---

## 16. Summary

N3XA combines:

```text
Rust Network Processing
        +
Machine Learning
        +
Behavioral Detection
        +
Zero Trust Decisioning
        +
Automated Host Isolation
        +
Cryptographic Security Logging
        =
Open-Source Security Monitoring & Response Platform
```

The architecture intentionally separates telemetry collection, detection, behavioral analysis, decisioning, response, and forensic recording so that each layer can evolve independently.

The v1.0 release prioritizes a stable, auditable foundation while explicitly documenting the detection and telemetry limitations of the current system.