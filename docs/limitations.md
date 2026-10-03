# N3XA Known Limitations & Operational Boundaries

This document provides transparent, verified technical limitations of the N3XA platform (version 1.0.x). These boundaries were empirically measured during the Audit 2 detection and defense validation process and reflect intentional architectural trade-offs.

---

## 1. Machine Learning & Frozen Model Boundaries

### A. 5-Feature Flow Representation
- The shipped frozen models (XGBoost and Isolation Forest) operate on five aggregated Layer 3/4 flow features:
  1. `Flow Duration` (normalized to microseconds)
  2. `Total Forward Packets`
  3. `Total Backward Packets`
  4. `Flow Bytes/s`
  5. `Flow Packets/s`
- Fine-grained packet attributes such as TCP window scaling, initial sequence numbers, inter-arrival variance within a single flow, or TCP flag ratios are not represented in the primary classification vector.

### B. Frozen-Model Decision Tree Blind Regions
The trained tree structures of the frozen CIC-IDS2017 models exhibit known split boundaries:
- **DDoS Hulk Variants with Atypical Flow Rates**: Certain high-volume DoS Hulk patterns with atypical packet sizes or packet rates falling outside the training distribution splits may receive lower probability scores from the frozen XGBoost classifier.
- **Slowloris with Normal Keep-Alive Volume**: Slowloris flows maintaining very low packet counts and low byte rates mimic standard slow HTTP keep-alive connections. Without payload inspection, flow duration and packet count alone are insufficient for reliable statistical separation from sluggish mobile clients.

---

## 2. Deep Application-Layer (L7) Payload Blindness

- **Web Application Attacks (SQL Injection & XSS)**:
  - N3XA is a network flow and behavioral detection system; it is **not** a Web Application Firewall (WAF).
  - Malicious SQL injection strings (`' UNION SELECT --`) or Cross-Site Scripting payloads (`<script>`) embedded within standard HTTP GET/POST bodies conform entirely to valid TCP/HTTP flow structures.
  - Such attacks cannot be detected by flow metadata alone and require complementary application-layer filtering or a dedicated reverse-proxy WAF.

---

## 3. Scope of Single-Flow vs. Multi-Flow Correlation

### A. Single-Flow Horizon
- The primary classifier evaluates flows independently upon completion. While the runtime behavioral tracker correlates events per source IP across a **300-second sliding window**, attacks that distribute individual actions across disparate source IPs (distributed botnets with no single IP repeating) are evaluated solely on their individual single-flow metadata.

### B. Long-Horizon Reconnaissance (> 300 Seconds)
- Port scans or probing activities where the interval between probes exceeds the **300-second (5-minute)** tracker TTL will fall out of the sliding window cache. Such long-horizon, low-and-slow reconnaissance will not accumulate sufficient port diversity to trigger the behavioral tracker.

### C. High-Jitter C2 Beaconing
- Command-and-Control (C2) communication channels utilizing randomized sleep jitter greater than $\pm 15$ seconds exhibit a high coefficient of variation ($CV > 0.40$), causing them to appear statistically non-periodic. Such beacons fall outside the calibrated periodic-beacon detection window.

---

## 4. Platform & Host Defense Limitations

### A. Biological Quarantine Requirements
- **Privilege Requirements**: Enacting active firewall drop rules requires elevated permissions:
  - **Windows**: Requires Administrator privileges to execute PowerShell `New-NetFirewallRule`.
  - **Linux**: Requires root or `CAP_NET_ADMIN` to manage `iptables` / `nftables`.
- If started without elevated privileges, N3XA automatically operates in **IDS (passive audit) mode**, logging alerts and signing ledger entries while suppressing active firewall modifications.

### B. Ephemeral Host Firewall Rules
- Active quarantine rules injected into the host firewall are designed for rapid containment. Host firewall rules do not replace perimeter network firewalls or hardware edge routers.

---

## 5. Summary Matrix of Validated Capabilities

| Threat Category | Detection Mechanism | Status / Capability Boundary |
| --------------- | ------------------- | ---------------------------- |
| **Port Scans (Fast/Medium)** | Behavioral Tracker + ZTA | :white_check_mark: Detected & Isolated |
| **Port Scans (Low & Slow <= 300s)** | Multi-Window Tracker | :white_check_mark: Detected & Isolated |
| **Port Scans (> 300s interval)** | Temporal Window Cache | :x: Exceeds 300s TTL cache boundary |
| **Volumetric SYN / UDP Flood** | XGBoost + Flow Aggregator | :white_check_mark: Detected & Isolated |
| **C2 Beacons (Jitter <= 15s)** | Inter-arrival CV Analysis | :white_check_mark: Detected & Isolated |
| **C2 Beacons (Jitter > 15s)** | Behavioral Tracker | :x: Classified as non-periodic |
| **SQLi / XSS (L7 Payloads)** | Layer 3/4 Flow Vector | :x: Requires complementary WAF |
| **Benign Polling (30s, 60s, 300s)** | Behavioral Autoencoder | :white_check_mark: 0.00% False Positive Rate |
