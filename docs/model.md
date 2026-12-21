# N3XA Machine Learning Models Specification

This document details the machine learning models distributed with N3XA, including their provenance, v1.0.1 portable JSON artifacts, preserved v1.0.0 baseline `.pkl` artifacts, cryptographic checksums, feature schema, and empirical evaluation methodology.

---

## 1. Shipped Model Checkpoints & Cryptographic Manifest

All model weights remain **frozen** from the v1.0.0 CIC-IDS2017 training baseline (zero weight modification or retraining). To eliminate cross-version `pickle`/`scikit-learn` deserialization failures (for example `sklearn >= 1.8` Cython tree ABI incompatibility when loading older `.pkl` artifacts), N3XA v1.0.1 exports exact tree structures and parameters to portable, pickle-free JSON (`tools/export_safe_models.py`, verified max output difference `0.0` on XGBoost probabilities and `1.11e-16` on Isolation Forest scores).

### Primary v1.0.1 Safe JSON Artifacts

| Artifact Name | Format / Algorithm | Size | SHA-256 Checksum |
| ------------- | ------------------ | ---: | ---------------- |
| `n3xa_v101_xgb_model.json` | XGBoost native UBJSON/JSON Booster | 6.31 MB (`6,616,774` B) | `8c4d46e688407a6582759fbc9e86789796e986ad1b6eb7a9e3ddfc10d035200c` |
| `n3xa_v101_if_model.json` | Exported Isolation Forest Trees JSON | 242 KB (`248,072` B) | `01029c8609f7223ad70000a874d3d5ab5bc6edec6a8bfd4f199d1db502e18927` |
| `n3xa_v101_labels.json` | UTF-8 Normalized Class List JSON | 695 B | `eed659b8a707841bb630556d6ea1dd4a298fb89d0d20933b2dd36a86db62c331` |

### Preserved v1.0.0 Baseline Artifacts (Legacy Fallback Only)

| Artifact Name | Algorithm | Size | SHA-256 Checksum |
| ------------- | --------- | ---: | ---------------- |
| `n3xa_live_xgb_model.pkl` | XGBoost Gradient Boosted Classifier | 4.45 MB (`4,665,192` B) | `4f087d05bfe0df33ff9dffba1d0f425310a01b4cb55996b09b4cda97157f1697` |
| `n3xa_live_anomaly_model.pkl` | Scikit-Learn Isolation Forest | 966 KB (`989,353` B) | `4c34515997c24b5bf571f3b82fcaee5fdd7b5652a837d8ac52662e3a7d519398` |
| `n3xa_live_label_encoder.pkl` | Scikit-Learn LabelEncoder | 646 B | `604bab2bd600c8e9449c6ee03f679a63043fd2b64dd837b44a939273846f8417` |

### Integrity Verification at Startup
Before loading any model artifact, `N3xaBrain` computes the file's SHA-256 digest and verifies it against the hardcoded release manifest (`n3xa-core/python/brain.py` and `n3xa-core/checksums.sha256`). If verification fails or required artifacts/libraries are missing, N3XA **fails closed** immediately and raises `RuntimeError` rather than running with degraded dummy rules (fallback mode is disabled unless `allow_fallback=True` is explicitly passed in isolated tests).

---

## 2. Dataset Provenance & Encoded Classes

- **Training Corpus**: Canadian Institute for Cybersecurity (CIC) — **CIC-IDS2017** dataset (University of New Brunswick, Fredericton, Canada).
- **12 Encoded Classes (`n3xa_v101_labels.json`)**:
  - `BENIGN`
  - `Bot`
  - `DDoS`
  - `DoS GoldenEye`
  - `DoS Hulk`
  - `DoS Slowhttptest`
  - `DoS slowloris`
  - `FTP-Patator`
  - `PortScan`
  - `SSH-Patator`
  - `Web Attack - Brute Force`
  - `Web Attack - XSS` (UTF-8 replacement character artifact from legacy encoder normalized cleanly)

---

## 3. Feature Vector Schema & Telemetry Augmentation

The core frozen XGBoost and Isolation Forest models evaluate a 5-dimensional canonicalized numerical vector:

```python
[
    flow_duration_us,        # Float: Flow duration in MICROSECONDS
    total_fwd_packets,       # Float: Forward packet count
    total_bwd_packets,       # Float: Backward packet count
    flow_bytes_per_sec,      # Float: Total flow bytes / duration (seconds)
    flow_packets_per_sec     # Float: Total packets / duration (seconds)
]
```

### Canonicalization Rules (`canonicalize_features_for_model`)
- Live Rust flows track duration in seconds and convert to **microseconds** ($\text{seconds} \times 1\,000\,000$).
- Values already $\ge 10\,000$ are treated as pre-converted microseconds to maintain replay compatibility.
- Non-finite (`NaN`, `Inf`) inputs are sanitized; durations $\le 0$ are clamped to $1.0\ \mu\text{s}$.

### v1.0.1 Runtime Declarative Rules & Telemetry Interaction
Around the frozen core models, N3XA v1.0.1 integrates a shared declarative TOML rule engine (`n3xa-core/rules/default_rules.toml`, documented in [docs/detection-rules.md](detection-rules.md)) with telemetry signals computed in `n3xa-core/src/flow.rs`:
- **Protocol/L7 Telemetry**: TCP flags (`Syn Only Count`, `Ack Count`), configurable cleartext HTTP `Http SQLi Score`, `Http XSS Score`, `Http Incomplete Headers`, and intra-flow Welford inter-arrival statistics (`IAT Count`, `IAT Mean`, `IAT CV`), plus explicit `INSUFFICIENT_EVIDENCE` marking when web flows lack cleartext L7 payload inspection.
- **Multi-Flow Behavioral Correlation**: Bounded 300s sliding window tracking unique port scans, SYN-only floods, concurrent slow HTTP keep-alives, and periodic/jittered C2 beacons ($CV \le 0.28$).
- **Inference & Safeguard Rules**: Multiclass XGBoost match (`XgbIsBenign == 0`), split attack probability mass (`1 - P(BENIGN) >= 0.55`), micro-probe sweep detection (`pps >= 25,000`, low byte/pkt), scale-perturbation consistency checks for sparse high-MTU forward floods (`Dynamic-ML` class recovery), and the protected `ML-SAFEGUARD-DOWNSTREAM-004` rule suppressing false-positive Isolation Forest triggers on benign server-to-client HTTPS downloads.

---

## 4. Empirical Evaluation Methodology & Measurements

### A. Unmodified v1.0.0 Baseline Regression (`n3xa-core/tests/test_detection_suite.py`, 62 tests)

| Metric | v1.0.0 Baseline | v1.0.1 Upgrade | Delta |
| --- | ---: | ---: | ---: |
| Passed / Total | 49 / 62 (79.03%) | **55 / 62 (88.71%)** | +6 tests (+9.68%) |
| True Positives / False Negatives | 25 TP / 13 FN | **31 TP / 7 FN** | +6 TP / -6 FN |
| False Positives / True Negatives | 0 FP / 24 TN | **0 FP / 24 TN** | Unchanged (0 FP) |
| Precision | 100.00% | **100.00%** | Maintained |
| Recall | 65.79% | **81.58%** | **+15.79%** |
| F1-Score | 79.37% | **89.86%** | +10.49% |
| Median Inference Latency | 54.995 ms | **7.784 ms** | **~7.1x faster** |
| Peak Traced Memory | 1.16 MB | **0.48 MB** | -58% |

Fixed false negatives in the unmodified 62-vector baseline: `N3XA-DET-021`, `N3XA-DET-036`, `N3XA-DET-038`, `N3XA-DET-039`, `N3XA-DET-041`, `N3XA-DET-045`.

### B. Independent Held-Out Evaluation Dataset (`n3xa-core/tests/test_independent_eval.py`, 240 flows, `seed=2026`)

Evaluated independently from the 62-vector regression corpus across 6 benign workload profiles (120 flows) and 13 attack campaigns including cleartext L7 attacks, multi-flow sequences, intra-flow C2 IATs, SYN floods, DoS Hulk, brute-force, and zero-day volumes (120 flows):

- **TP**: 109 | **FP**: 1 (`Benign-gRPC` `IND-074`) | **TN**: 119 | **FN**: 11 (initial cold-start flows of multi-flow campaigns before quorum threshold)
- **Precision**: **99.09%** | **Recall**: **90.83%** | **F1-Score**: **94.78%** | **Accuracy**: **95.00%** | **FPR**: **0.83%**
- **Median Predict Latency**: **1.570 ms** (`P95 = 8.539 ms`)

*Note*: Benchmark measurements were captured on Linux using `.venv/bin/python` (Python 3.14.10, `numpy 2.5.5`, `xgboost-cpu 3.4.1`, `scikit-learn 1.10.0`). Performance and detection metrics depend on deployment hardware, OS, TLS usage, and traffic mix.

---

## 5. Supported Runtime Environments

- **Python**: 3.10, 3.11, 3.12, 3.13, 3.14 (tested on Linux Python 3.14.10)
- **Rust**: 1.75+ (tested on Rust / Cargo 1.100.0)
- **xgboost-cpu / xgboost**: $\ge 1.7.0$ (tested `xgboost-cpu 3.4.1` on Linux)
- **scikit-learn**: $\ge 1.2.0$ (tested on 1.10.0)
- **joblib**: $\ge 1.2.0$ (tested on 1.6.0)
- **numpy**: $\ge 1.24.0$ (tested on 2.5.5)
- **pandas**: $\ge 2.0.0$ (tested on 3.1.2)
