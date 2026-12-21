#!/usr/bin/env python3
"""
N3XA v1.0.1 Safe Model Exporter & Parity Verifier
==================================================
Exports the frozen v1.0.0 CIC-IDS2017-trained models from pickle (.pkl) into
version-independent, non-executable JSON formats (eliminating CWE-502 unsafe
deserialization and scikit-learn Cython version fragility across 1.8.0 -> 1.10.0+).

Requires scikit-learn==1.8.0 to read the v1.0.0 IsolationForest pickle, after which
runtime inference requires only xgboost + numpy (zero pickle, zero sklearn version lock).
"""

import hashlib
import json
import os
import sys
import warnings

import joblib
import numpy as np
import pandas as pd
import xgboost as xgb

EXPECTED_V100_HASHES = {
    "n3xa_live_xgb_model.pkl": "4f087d05bfe0df33ff9dffba1d0f425310a01b4cb55996b09b4cda97157f1697",
    "n3xa_live_anomaly_model.pkl": "4c34515997c24b5bf571f3b82fcaee5fdd7b5652a837d8ac52662e3a7d519398",
    "n3xa_live_label_encoder.pkl": "604bab2bd600c8e9449c6ee03f679a63043fd2b64dd837b44a939273846f8417",
}

FEATURE_NAMES = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
]

LABEL_NORMALIZATION = {
    "Web Attack \ufffd Brute Force": "Web Attack - Brute Force",
    "Web Attack \ufffd XSS": "Web Attack - XSS",
}


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest().lower()


def export_models(core_dir: str) -> dict:
    for fname, exp_hash in EXPECTED_V100_HASHES.items():
        fpath = os.path.join(core_dir, fname)
        actual = sha256_file(fpath)
        if actual != exp_hash:
            raise RuntimeError(f"v1.0.0 baseline checksum mismatch for {fpath}: {actual} != {exp_hash}")

    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        clf = joblib.load(os.path.join(core_dir, "n3xa_live_xgb_model.pkl"))
        le = joblib.load(os.path.join(core_dir, "n3xa_live_label_encoder.pkl"))
        if_model = joblib.load(os.path.join(core_dir, "n3xa_live_anomaly_model.pkl"))

    # 1. Export XGBoost Booster to native JSON
    xgb_json_path = os.path.join(core_dir, "n3xa_v101_xgb_model.json")
    clf.get_booster().save_model(xgb_json_path)

    # 2. Export normalized class labels JSON
    raw_classes = [str(c) for c in le.classes_]
    clean_classes = [LABEL_NORMALIZATION.get(c, c) for c in raw_classes]
    labels_payload = {
        "format": "n3xa-labels-v1.0.1",
        "feature_names": FEATURE_NAMES,
        "classes": clean_classes,
        "raw_v100_classes": raw_classes,
    }
    labels_json_path = os.path.join(core_dir, "n3xa_v101_labels.json")
    with open(labels_json_path, "w", encoding="utf-8") as f:
        json.dump(labels_payload, f, indent=2)
        f.write("\n")

    # 3. Export IsolationForest trees + metadata to JSON
    trees_data = []
    for est, feat_idx in zip(if_model.estimators_, if_model.estimators_features_):
        t = est.tree_
        trees_data.append({
            "features": [int(x) for x in feat_idx.tolist()],
            "children_left": [int(x) for x in t.children_left.tolist()],
            "children_right": [int(x) for x in t.children_right.tolist()],
            "feature": [int(x) for x in t.feature.tolist()],
            "threshold": [float(x) for x in t.threshold.tolist()],
            "n_node_samples": [int(x) for x in t.n_node_samples.tolist()],
        })

    if_payload = {
        "format": "n3xa-isolation-forest-v1.0.1",
        "feature_names": FEATURE_NAMES,
        "n_estimators": int(if_model.n_estimators),
        "max_samples": int(if_model.max_samples_),
        "offset": float(if_model.offset_),
        "contamination": float(if_model.contamination),
        "trees": trees_data,
    }
    if_json_path = os.path.join(core_dir, "n3xa_v101_if_model.json")
    with open(if_json_path, "w", encoding="utf-8") as f:
        json.dump(if_payload, f, separators=(",", ":"))
        f.write("\n")

    # 4. Verify numerical parity against v1.0.0 pickles
    rng = np.random.default_rng(42)
    X_probe = np.vstack([
        np.array([
            [450000.0, 4.0, 5.0, 4200.0, 20.0],
            [30000000.0, 5.0, 8.0, 1000000.0, 0.1],
            [30000000.0, 200.0, 150.0, 80000.0, 11.6],
            [10000000.0, 2000.0, 100.0, 25000000.0, 210.0],
            [5.0, 1.0, 1.0, 200000.0, 200000.0],
            [1.0, 1.0, 0.0, 0.0, 0.0],
        ]),
        np.column_stack([
            10.0 ** rng.uniform(0.0, 7.5, 50),
            rng.integers(1, 500, 50).astype(float),
            rng.integers(0, 500, 50).astype(float),
            10.0 ** rng.uniform(0.0, 7.0, 50),
            10.0 ** rng.uniform(0.0, 5.0, 50),
        ]),
    ])
    df_probe = pd.DataFrame(X_probe, columns=FEATURE_NAMES)

    booster = xgb.Booster()
    booster.load_model(xgb_json_path)
    p_pkl = clf.predict_proba(df_probe)
    p_json = booster.predict(xgb.DMatrix(X_probe, feature_names=FEATURE_NAMES))
    max_xgb_diff = float(np.max(np.abs(p_pkl - p_json)))
    if max_xgb_diff > 1e-5:
        raise RuntimeError(f"XGBoost JSON parity failed: max_diff={max_xgb_diff}")

    # Verify IF parity
    sk_scores = if_model.score_samples(df_probe)
    n_samples = X_probe.shape[0]
    max_samples = if_payload["max_samples"]
    c_max = 2.0 * (np.log(max_samples - 1.0) + 0.5772156649015329) - 2.0 * (max_samples - 1.0) / max_samples
    depths = np.zeros(n_samples, dtype=np.float64)
    for tr in trees_data:
        f_map = tr["features"]
        cl = tr["children_left"]
        cr = tr["children_right"]
        feat = tr["feature"]
        thr = tr["threshold"]
        ns = tr["n_node_samples"]
        for i in range(n_samples):
            node = 0
            depth = 0.0
            while cl[node] != -1:
                if X_probe[i, f_map[feat[node]]] <= thr[node]:
                    node = cl[node]
                else:
                    node = cr[node]
                depth += 1.0
            n_leaf = ns[node]
            if n_leaf > 2:
                c_leaf = 2.0 * (np.log(n_leaf - 1.0) + 0.5772156649015329) - 2.0 * (n_leaf - 1.0) / n_leaf
            elif n_leaf == 2:
                c_leaf = 1.0
            else:
                c_leaf = 0.0
            depths[i] += depth + c_leaf
    np_scores = -(2.0 ** (-(depths / len(trees_data)) / c_max))
    max_if_diff = float(np.max(np.abs(sk_scores - np_scores)))
    if max_if_diff > 1e-12:
        raise RuntimeError(f"IsolationForest JSON parity failed: max_diff={max_if_diff}")

    hashes = {
        "n3xa_v101_xgb_model.json": sha256_file(xgb_json_path),
        "n3xa_v101_if_model.json": sha256_file(if_json_path),
        "n3xa_v101_labels.json": sha256_file(labels_json_path),
    }
    print(f"Exported safe v1.0.1 JSON models to {core_dir}")
    print(f"  XGBoost max prob diff:         {max_xgb_diff:.3e}")
    print(f"  IsolationForest max score diff:{max_if_diff:.3e}")
    for k, v in hashes.items():
        print(f"  {k}: {v}")
    return hashes


if __name__ == "__main__":
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    core_dir = os.path.join(repo_root, "n3xa-core")
    export_models(core_dir)
