# N3XA Known Limitations & Operational Boundaries

This document provides transparent, empirically verified technical boundaries of N3XA **v1.0.1**. No model retraining or benchmark manipulation is used to mask unsupported scenarios.

---

## 1. Frozen Core ML Model Boundaries

### A. 5-Feature Flow Representation
- The underlying XGBoost and Isolation Forest checkpoints operate on five aggregated Layer 3/4 numeric features (`Flow Duration` in microseconds, `Total Fwd Packets`, `Total Backward Packets`, `Flow Bytes/s`, `Flow Packets/s`).
- Tree boundaries trained on CIC-IDS2017 can misclassify short, unusual microservice RPC bursts (for example, `IND-074` `Benign-gRPC` in independent evaluation scored `DoS Hulk: 0.525, DDoS: 0.418`), or miss isolated single-flow probes lacking multi-flow context or L7/TCP telemetry (`N3XA-DET-022`, `N3XA-DET-042`, `N3XA-DET-043`, `N3XA-DET-044` in the 62-vector baseline suite).

### B. Adversarial Evasion & Feature Perturbation Limits
- Because the core classifier uses 5 aggregate flow statistics, an attacker who shapes malicious flows to match benign packet/byte distributions **without** triggering TCP SYN-only floods, multi-flow port scans, intra-flow periodicity, or cleartext HTTP signatures can reduce ML confidence.
- N3XA v1.0.1 is **not** claimed to be immune to all adversarial evasion attacks.

---

## 2. Encrypted TLS vs. Cleartext Layer-7 Payload Inspection

- **Cleartext HTTP (`src/flow.rs`)**: N3XA v1.0.1 inspects up to `max_payload_inspect_bytes` (default `512` bytes, configured via `default_rules.toml`) of captured cleartext TCP payloads for SQL injection, XSS, and incomplete HTTP headers (`Slowloris`) including `%XX` URL-decoding.
- **Encrypted HTTPS / TLS Traffic**: N3XA does **not** perform TLS interception or MITM decryption. SQL injection, XSS, and Slowloris payloads inside TLS-encrypted streams cannot be inspected at L7 (`N3XA-DET-032`, `N3XA-DET-033`, `N3XA-DET-047` demonstrate metadata-only blindness when no cleartext payload telemetry is present). For web-port flows lacking L7 payload availability (`HttpPayloadAvailable == 0`), rule `PROT-TLS-OPAQUE-L7-006` explicitly tags the verdict as `INSUFFICIENT_EVIDENCE` (monitor-only) rather than falsely claiming payload cleanliness. Complementary reverse-proxy WAF or TLS-terminating inspection is required for encrypted web traffic.

---

## 3. Multi-Flow Cold-Start & Observation Windows

### A. Multi-Flow Quorum Warmup
- Multi-flow correlation (`PortScan-MultiFlow`, `DoS-Slowloris-MultiConn`, `C2-MultiFlowBeacon`) intentionally avoids flagging the very first 1–3 connections from a benign host in order to keep false positives near zero (`test_behavioral_tracker_isolated_single_flow_safe`).
- Consequently, the initial warmup flows before reaching the detection threshold (`4` unique ports for scans, `3` concurrent slow flows, `3–4` regular intervals for beacons) are recorded as misses until correlation completes (`11` cold-start FNs across multi-flow campaigns in `test_independent_eval.py`).

### B. Temporal Horizon & Capacity Bounds
- The per-source sliding tracker window is capped at **300 seconds (5 minutes)** and **1,000 concurrent source IPs** (LRU eviction), and the Rust flow table is bounded at **50,000 active flows**.
- Extremely slow scans with inter-probe intervals > 300s, distributed attacks across thousands of distinct source IPs (single packet per IP), or beacon channels with high jitter ($CV > 0.28$, e.g. > $\pm 15\text{ s}$ on a 60s cadence) fall outside the behavioral detection boundary.

---

## 4. Platform, Privilege & Runtime Scope

### A. Live Packet Capture & Firewall Quarantine Privileges
- **Linux**: Raw packet capture requires `root` or `CAP_NET_RAW` capability on the compiled `n3xa` binary; active firewall isolation via `nftables` / `iptables` requires `root` or `CAP_NET_ADMIN`. Without `CAP_NET_RAW`, the API, ML engine, and forensic ledger remain operational, while live capture cannot open raw sockets.
- **Windows**: Live capture requires Npcap runtime and Npcap SDK for compilation from source; active firewall quarantine requires Administrator privileges. Code verification in v1.0.1 ran natively on Linux; Windows launcher/firewall paths were preserved by code inspection and require Windows runtime execution for end-to-end host verification.
- **Virtual Environment & Privilege Isolation Dependency**: N3XA embeds CPython via PyO3 0.29 (`libpython` ABI coupled at compile time). Under privileged Linux execution (`AT_SECURE`, SUID/SGID, `CAP_NET_RAW`, `CAP_NET_ADMIN`), untrusted environment overrides (`N3XA_PYTHON_DIR`, `PYTHONPATH`, `PYTHONHOME`, `N3XA_RULES_FILE`) are ignored and group/world-writable Python paths are rejected. Moving the binary to a system without compatible `libpython` or Python ML packages fails closed at startup.

### B. Endpoint & Network Deployment Scope
- N3XA v1.0.1 is a local/host-level network monitoring and response platform rather than a full Endpoint Detection and Response (EDR) agent or multi-node distributed controller (v2.0 scope).

---

## 5. Summary Capability Matrix

| Threat Category | Primary Mechanism | v1.0.1 Verified Status |
| --- | --- | --- |
| Port Scans (Fast burst, micro-probe, $\le$ 300s multi-flow) | Behavioral Tracker + Micro-Probe Rule + ZTA | Detected & Isolated |
| Port Scans (> 300s probe interval or 1-pkt single-flow only) | Temporal Cache Horizon | Outside 300s window |
| Cleartext HTTP SQLi / XSS / Slowloris | `flow.rs` 512B HTTP Inspector + Multi-Conn Rule | Detected (Cleartext only) |
| Encrypted HTTPS SQLi / XSS / Slowloris payloads | L3/L4 Flow Metadata Only | Requires complementary WAF / TLS proxy |
| C2 Beacons (Intra-flow IAT or $\le \pm 15\text{s}$ / $CV \le 0.28$) | Welford IAT + Multi-Window Periodicity | Detected & Isolated (after quorum) |
| C2 Beacons (High jitter $CV > 0.28$) | Behavioral Periodicity Detector | Outside periodicity boundary |
| Volumetric SYN / UDP / DoS Hulk / Exfil | XGBoost + SYN-Only Rule + Isolation Forest | Detected & Isolated |
| Benign Cloud Polling & HTTPS Downloads | Behavioral Guard + Download Safeguard | 0–0.83% FPR across tested sets |
