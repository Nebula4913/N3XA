# N3XA Machine Learning Models Specification

This document details the machine learning models distributed with N3XA, including their provenance, cryptographic checksums, feature schema, and supported runtime versions.

---

## Shipped Model Checkpoints & Cryptographic Manifest

The release artifacts include three frozen models serialized using `joblib` / `pickle`:

| Artifact Name | Algorithm | Size | SHA-256 Checksum |
| ------------- | --------- | ---- | ---------------- |
| `n3xa_live_xgb_model.pkl` | XGBoost Gradient Boosted Classifier | 4.66 MB | `4f087d05bfe0df33ff9dffba1d0f425310a01b4cb55996b09b4cda97157f1697` |
| `n3xa_live_anomaly_model.pkl` | Scikit-Learn Isolation Forest | 989 KB | `4c34515997c24b5bf571f3b82fcaee5fdd7b5652a837d8ac52662e3a7d519398` |
| `n3xa_live_label_encoder.pkl` | Scikit-Learn LabelEncoder | 646 B | `604bab2bd600c8e9449c6ee03f679a63043fd2b64dd837b44a939273846f8417` |

### Integrity Verification at Startup
N3XA automatically computes the SHA-256 digest of each model file before deserialization (`joblib.load()`). If any hash differs from the expected release candidate hash, N3XA fails closed and halts execution to protect against model poisoning.

---

## Dataset Provenance

- **Training Corpus**: Canadian Institute for Cybersecurity (CIC) — **CIC-IDS2017** dataset.
- **Provider**: University of New Brunswick (UNB), Fredericton, Canada.
- **Licensing & Usage**: Publicly released for cybersecurity research and educational benchmarking.
- **Classes Encoded**:
  - `BENIGN`
  - `DoS Hulk`
  - `PortScan`
  - `DDoS`
  - `FTP-Patator`
  - `SSH-Patator`
  - `Botnet`

---

## Feature Vector Schema

Both the classifier and the anomaly detector accept a 5-dimensional numerical feature vector:

```python
[
    flow_duration_us,        # Float: Flow duration in MICROSECONDS
    total_fwd_packets,       # Float: Count of forward packets
    total_bwd_packets,       # Float: Count of backward packets
    flow_bytes_per_sec,      # Float: Total flow bytes divided by duration in seconds
    flow_packets_per_sec     # Float: Total packets divided by duration in seconds
]
```

### Canonicalization Requirement
- The live Rust flow engine measures flow durations with nanosecond precision and produces seconds.
- Prior to inference, `canonicalize_features_for_model()` converts duration to **microseconds** ($\text{seconds} \times 1\,000\,000$).
- If flow duration is zero or negative (e.g. single-packet flows), it is clamped to a minimum of $1.0\ \mu\text{s}$ to prevent division-by-zero or numerical singularities.

---

## Supported Runtime Environments

- **Python**: 3.10, 3.11, 3.12, 3.13, 3.14
- **xgboost**: $\ge 1.7.0$ (compatible with 2.x and 3.x)
- **scikit-learn**: $\ge 1.2.0$
- **joblib**: $\ge 1.2.0$
- **numpy**: $\ge 1.24.0$
- **pandas**: $\ge 2.0.0$
