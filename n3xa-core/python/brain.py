"""
N3XA Detection & Reasoning Brain (v1.0.1 Hardened + Declarative Rule Engine)
=============================================================================
Integrates:
1. Verified safe JSON XGBoost + Isolation Forest ML inference (frozen baseline weights).
2. Schema-validated, integrity-checked declarative rule engine (`rule_engine.RuleEngine`)
   covering Protocol, Behavioral, Statistical, ML Fusion, and Protected Safety rules.
3. Bounded multi-window `BehavioralAutoencoder` and `SourceRiskTracker` APT correlation.
4. Full alert explainability distinguishing deterministic rules from ML triggers.
"""

import hashlib
import json
import logging
import math
import os
import threading
import time
from collections import Counter, OrderedDict

from rule_engine import RuleEngine

os.environ["TF_CPP_MIN_LOG_LEVEL"] = "2"

TF_AVAILABLE = False
HF_AVAILABLE = False
SENTENCE_TRANSFORMERS_AVAILABLE = False

MISSING_DEPS = []
try:
    import numpy as np
except ImportError:
    np = None
    MISSING_DEPS.append("numpy")

try:
    import pandas as pd
except ImportError:
    pd = None
    MISSING_DEPS.append("pandas")

try:
    import xgboost as xgb
except ImportError:
    xgb = None
    MISSING_DEPS.append("xgboost")

try:
    import joblib
except ImportError:
    joblib = None

LIBS_AVAILABLE = len(MISSING_DEPS) == 0

KB_FILE_PATH = os.path.join(os.path.dirname(__file__), "n3xa_kb.json")

EXPECTED_MODEL_HASHES = {
    "n3xa_live_xgb_model.pkl": "4f087d05bfe0df33ff9dffba1d0f425310a01b4cb55996b09b4cda97157f1697",
    "n3xa_live_label_encoder.pkl": "604bab2bd600c8e9449c6ee03f679a63043fd2b64dd837b44a939273846f8417",
    "n3xa_live_anomaly_model.pkl": "4c34515997c24b5bf571f3b82fcaee5fdd7b5652a837d8ac52662e3a7d519398",
}

EXPECTED_V101_MODEL_HASHES = {
    "n3xa_v101_xgb_model.json": "8c4d46e688407a6582759fbc9e86789796e986ad1b6eb7a9e3ddfc10d035200c",
    "n3xa_v101_if_model.json": "01029c8609f7223ad70000a874d3d5ab5bc6edec6a8bfd4f199d1db502e18927",
    "n3xa_v101_labels.json": "eed659b8a707841bb630556d6ea1dd4a298fb89d0d20933b2dd36a86db62c331",
}

FEATURE_NAMES = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
]


def _mean_std_diff(values):
    """Pure-Python / NumPy-safe interval diff, mean, and population std."""
    if len(values) < 2:
        return [], 0.0, 0.0
    if np is not None:
        arr = np.asarray(values, dtype=np.float64)
        deltas = np.diff(arr)
        pos = deltas[deltas > 0.1]
        if len(pos) == 0:
            return [], 0.0, 0.0
        return pos.tolist(), float(np.mean(pos)), float(np.std(pos))
    pos = [values[i + 1] - values[i] for i in range(len(values) - 1) if (values[i + 1] - values[i]) > 0.1]
    if not pos:
        return [], 0.0, 0.0
    mean_v = sum(pos) / len(pos)
    var_v = sum((x - mean_v) ** 2 for x in pos) / len(pos)
    return pos, mean_v, math.sqrt(var_v)


def _mean(values):
    if not values:
        return 0.0
    if np is not None:
        return float(np.mean(values))
    return float(sum(values) / len(values))


def verify_file_sha256(filepath, expected_hash):
    """Verify cryptographic SHA-256 hash of a file before deserialization."""
    if not os.path.exists(filepath):
        return False
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest().lower() == expected_hash.lower()


def canonicalize_features_for_model(features: dict) -> dict:
    """Canonicalize live N3XA features into CIC-IDS2017 microsecond schema."""
    def _sanitize_float(val, default=0.0):
        try:
            f = float(val)
            return f if math.isfinite(f) else default
        except (ValueError, TypeError):
            return default

    raw_dur = _sanitize_float(features.get("Flow Duration", 0.0), default=0.0)
    if raw_dur <= 0.0:
        model_dur = 1.0
    elif raw_dur < 10000.0:
        model_dur = max(1.0, raw_dur * 1_000_000.0)
    else:
        model_dur = raw_dur

    return {
        "Flow Duration": float(model_dur),
        "Total Fwd Packets": max(0.0, _sanitize_float(features.get("Total Fwd Packets", 0.0))),
        "Total Backward Packets": max(0.0, _sanitize_float(features.get("Total Backward Packets", 0.0))),
        "Flow Bytes/s": max(0.0, _sanitize_float(features.get("Flow Bytes/s", 0.0))),
        "Flow Packets/s": max(0.0, _sanitize_float(features.get("Flow Packets/s", 0.0))),
    }


class _IsolationForestJsonModel:
    """Version-independent, pickle-free Isolation Forest evaluator."""

    def __init__(self, payload: dict):
        self.n_estimators = int(payload["n_estimators"])
        self.max_samples = int(payload["max_samples"])
        self.offset_ = float(payload["offset"])
        self.trees = payload["trees"]
        n = self.max_samples
        self._c_max = 2.0 * (math.log(n - 1.0) + 0.5772156649015329) - 2.0 * (n - 1.0) / n

    def score_samples(self, X):
        rows = X.to_numpy(dtype=np.float64) if (pd is not None and isinstance(X, pd.DataFrame)) else np.asarray(X, dtype=np.float64)
        n_samples = rows.shape[0]
        depths = np.zeros(n_samples, dtype=np.float64)
        for tr in self.trees:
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
                    if rows[i, f_map[feat[node]]] <= thr[node]:
                        node = cl[node]
                    else:
                        node = cr[node]
                    depth += 1.0
                n_leaf = ns[node]
                if n_leaf > 2:
                    c_leaf = 2.0 * (math.log(n_leaf - 1.0) + 0.5772156649015329) - 2.0 * (n_leaf - 1.0) / n_leaf
                elif n_leaf == 2:
                    c_leaf = 1.0
                else:
                    c_leaf = 0.0
                depths[i] += depth + c_leaf
        avg_depths = depths / len(self.trees)
        return -(2.0 ** (-avg_depths / self._c_max))

    def predict(self, X):
        scores = self.score_samples(X)
        return np.where(scores < self.offset_, -1, 1)


class N3xaRAGEngine:
    def __init__(self, kb_path=KB_FILE_PATH):
        self.kb_path = kb_path
        self.kb_data = []
        if os.path.exists(kb_path):
            try:
                with open(kb_path, "r", encoding="utf-8") as f:
                    self.kb_data = json.load(f)
                logging.info(f"RAG Knowledge Base loaded: {len(self.kb_data)} threat records.")
            except Exception as e:
                logging.error(f"Failed to load RAG Knowledge Base from {kb_path}: {e}")

    def retrieve(self, query, top_k=1):
        if not self.kb_data:
            return []
        results = []
        query_tokens = set(query.lower().split())
        for item in self.kb_data:
            kb_text = f"{item['threat_type']} {item['description']} {item['cve_mapping']}".lower()
            kb_tokens = set(kb_text.split())
            intersection = query_tokens.intersection(kb_tokens)
            union = query_tokens.union(kb_tokens)
            score = len(intersection) / len(union) if union else 0.0
            if item["threat_type"].lower() in query.lower():
                score += 0.5
            item_copy = item.copy()
            item_copy["similarity_score"] = score
            results.append(item_copy)
        results.sort(key=lambda x: x["similarity_score"], reverse=True)
        return results[:top_k]


class SourceRiskTracker:
    """Bounded, source-isolated per-IP multi-stage APT trajectory correlation."""

    def __init__(self, max_tracked_ips=1000, ttl_seconds=300.0):
        self.max_tracked_ips = max_tracked_ips
        self.ttl_seconds = ttl_seconds
        self._records = OrderedDict()
        self._lock = threading.Lock()

    def record_event(self, src_ip: str, label: str, is_attack: bool, current_time=None):
        with self._lock:
            now = current_time if current_time is not None else time.time()
            if src_ip in self._records:
                entry = self._records.pop(src_ip)
                if now - entry["last_seen"] > self.ttl_seconds:
                    entry = {"last_seen": now, "stages": [], "attack_count": 0}
                entry["last_seen"] = now
            else:
                if len(self._records) >= self.max_tracked_ips:
                    self._records.popitem(last=False)
                entry = {"last_seen": now, "stages": [], "attack_count": 0}

            if is_attack and label != "BENIGN":
                entry["attack_count"] += 1
                entry["stages"] = [(t, s) for t, s in entry["stages"] if now - t <= self.ttl_seconds]
                entry["stages"].append((now, label))
                if len(entry["stages"]) > 50:
                    entry["stages"].pop(0)

            self._records[src_ip] = entry
            distinct_stages = len({s for _, s in entry["stages"]})
            return distinct_stages, entry["attack_count"]

    def get_context(self, src_ip: str, current_time=None):
        with self._lock:
            now = current_time if current_time is not None else time.time()
            entry = self._records.get(src_ip)
            if not entry or (now - entry["last_seen"] > self.ttl_seconds):
                return 0, 0
            recent = [(t, s) for t, s in entry["stages"] if now - t <= self.ttl_seconds]
            return len({s for _, s in recent}), entry["attack_count"]


class BehavioralAutoencoder:
    """
    Bounded multi-window behavioral feature extractor and declarative rule evaluator.
    All detection thresholds live in `rules/default_rules.toml` (`BEH-*` rules).
    """

    def __init__(self, input_dim=8, sequence_len=5, max_tracked_ips=None, ttl_seconds=None, rule_engine=None):
        self.input_dim = input_dim
        self.sequence_len = sequence_len
        self.rule_engine = rule_engine if rule_engine is not None else RuleEngine()
        defaults = self.rule_engine.defaults()
        self.max_tracked_ips = max_tracked_ips if max_tracked_ips is not None else int(defaults["max_tracked_sources"])
        self.ttl_seconds = ttl_seconds if ttl_seconds is not None else float(defaults["behavior_window_ttl_sec"])
        self.short_window_sec = float(defaults["behavior_short_window_sec"])
        self.burst_window_sec = float(defaults["behavior_burst_window_sec"])
        self.window_buffer = OrderedDict()
        self.lock = threading.Lock()

    def _compute_behavioral_metrics(self, vector, src_ip, now, telemetry):
        meta = telemetry or {}
        if src_ip in self.window_buffer:
            entry = self.window_buffer.pop(src_ip)
            entry["last_seen"] = now
            entry["vectors"].append((now, vector, meta))
            entry["vectors"] = [e for e in entry["vectors"] if now - e[0] <= self.ttl_seconds]
            if len(entry["vectors"]) > 100:
                entry["vectors"].pop(0)
            self.window_buffer[src_ip] = entry
        else:
            if len(self.window_buffer) >= self.max_tracked_ips:
                self.window_buffer.popitem(last=False)
            self.window_buffer[src_ip] = {"last_seen": now, "vectors": [(now, vector, meta)]}

        events = self.window_buffer[src_ip]["vectors"]
        n_events = len(events)

        def _window_port_stats(win_events):
            if not win_events:
                return 0.0, 0.0, 0.0, 0.0
            ports = [int(e[1][7]) for e in win_events]
            counts = Counter(ports)
            uniq = len(counts)
            _, dom_cnt = counts.most_common(1)[0]
            non_dom = uniq - (1 if dom_cnt >= 1 else 0)
            ratio = uniq / len(ports)
            return float(len(ports)), float(uniq), float(non_dom), float(ratio)

        ev60 = [e for e in events if now - e[0] <= self.short_window_sec]
        e60, u60, nd60, r60 = _window_port_stats(ev60)
        e300, u300, nd300, r300 = _window_port_stats(events)

        unanswered = [
            e for e in events
            if (
                (e[1][3] == 0.0 and 0.0 < e[1][2] <= 2.0 and float(e[1][5]) == 6.0)
                or (float(e[2].get("Syn Only Count", 0.0)) >= 1.0 and float(e[2].get("Ack Count", 0.0)) == 0.0)
            )
        ]
        slow_http = [
            e for e in events
            if int(e[1][7]) in (80, 443, 8080, 8443)
            and float(e[1][0]) >= 30.0
            and float(e[1][1]) <= 100.0
            and float(e[1][2]) <= 10.0
        ]
        ev10 = [e for e in events if now - e[0] <= self.burst_window_sec]
        flood_bursts = [
            e for e in ev10
            if (float(e[2].get("Syn Only Count", 0.0)) >= 5.0 and float(e[2].get("Ack Count", 0.0)) == 0.0)
            or (float(e[1][4]) >= 1000.0 and float(e[1][2]) >= 10.0)
        ]

        timestamps = [e[0] for e in events]
        pos_deltas, mean_delta, std_delta = _mean_std_diff(timestamps)
        beacon_cv = (std_delta / (mean_delta + 1e-6)) if pos_deltas else 999.0
        mean_bps = _mean([e[1][1] for e in events])
        mean_fwd = _mean([e[1][2] for e in events])
        port_div = float(len({int(e[1][7]) for e in events}))

        ctx = {
            "Events60s": e60,
            "UniquePorts60s": u60,
            "NonDomUniquePorts60s": nd60,
            "UniquePortRatio60s": r60,
            "Events300s": e300,
            "UniquePorts300s": u300,
            "NonDomUniquePorts300s": nd300,
            "UniquePortRatio300s": r300,
            "UnansweredProbesCount": float(len(unanswered)),
            "UnansweredProbePorts": float(len({int(e[1][7]) for e in unanswered})),
            "SlowHttpConnsCount": float(len(slow_http)),
            "FloodBurstFlows10s": float(len(flood_bursts)),
            "BeaconDeltaCount": float(len(pos_deltas)) if n_events >= 4 else 0.0,
            "BeaconMeanDelta": float(mean_delta),
            "BeaconCV": float(beacon_cv),
            "BeaconMeanBps": float(mean_bps),
            "BeaconMeanFwd": float(mean_fwd),
            "BeaconPortDiversity": port_div,
            "IATCount": float(meta.get("IAT Count", 0.0)),
            "IATMean": float(meta.get("IAT Mean", 0.0)),
            "IATCV": float(meta.get("IAT CV", 0.0)),
            "FlowBytesPerSec": float(vector[1]) if len(vector) > 1 else 0.0,
            "FwdPackets": float(vector[2]) if len(vector) > 2 else 0.0,
        }
        return n_events, ctx

    def evaluate_behavioral(self, vector, src_ip, current_time=None, telemetry=None):
        with self.lock:
            now = current_time if current_time is not None else time.time()
            n_events, ctx = self._compute_behavioral_metrics(vector, src_ip, now, telemetry)

        # Evaluate declarative `behavioral` rules only; single events can still match IAT rule
        res = self.rule_engine.evaluate(ctx, categories={"behavioral"})
        score = 0.0
        if res["classification_state"] == "MALICIOUS":
            matched_ids = set(res["triggered_rule_ids"])
            if "BEH-C2-INTRAFLOW-IAT-008" in matched_ids:
                score = max(score, min(0.70 + (1.0 - ctx["IATCV"]) * 0.20, 0.90))
            if "BEH-C2-MULTIFLOW-BEACON-009" in matched_ids:
                score = max(score, min(0.65 + (1.0 - ctx["BeaconCV"]) * 0.25, 0.90))
            if "BEH-PORTSCAN-60S-001" in matched_ids or "BEH-PORTSCAN-300S-003" in matched_ids:
                u = max(ctx["UniquePorts60s"], ctx["UniquePorts300s"])
                score = max(score, min(0.60 + max(0.0, u - 4.0) * 0.08, 0.95))
            if "BEH-PORTSCAN-60S-SPARSE-002" in matched_ids or "BEH-PORTSCAN-300S-SPARSE-004" in matched_ids:
                u = max(ctx["UniquePorts60s"], ctx["UniquePorts300s"])
                score = max(score, min(0.60 + max(0.0, u - 3.0) * 0.08, 0.95))
            if score == 0.0:
                score = float(res["confidence"])

        # For n_events < 2 and no intra-flow IAT match, keep isolated single-flow score 0.0
        if n_events < 2 and res["classification_state"] != "MALICIOUS":
            score = 0.0

        return float(score), ctx, res

    def detect_anomaly(self, vector, src_ip, current_time=None, telemetry=None):
        score, _, _ = self.evaluate_behavioral(vector, src_ip, current_time=current_time, telemetry=telemetry)
        return score


class N3xaBrain:
    def __init__(self, allow_fallback=None, rules_path=None, verify_rules_integrity=True):
        self.rule_engine = RuleEngine(rules_path=rules_path, verify_integrity=verify_rules_integrity)
        defaults = self.rule_engine.defaults()
        self.autoencoder = BehavioralAutoencoder(
            input_dim=8,
            max_tracked_ips=int(defaults["max_tracked_sources"]),
            ttl_seconds=float(defaults["behavior_window_ttl_sec"]),
            rule_engine=self.rule_engine,
        )
        self.source_tracker = SourceRiskTracker(
            max_tracked_ips=int(defaults["max_tracked_sources"]),
            ttl_seconds=float(defaults["behavior_window_ttl_sec"]),
        )
        self.learning_buffer = []
        self.rag_engine = N3xaRAGEngine()
        self.hf_pipeline = None

        if allow_fallback is None:
            allow_fallback = os.environ.get("N3XA_ALLOW_FALLBACK", "").strip().lower() in ("1", "true", "yes")
        self.allow_fallback = bool(allow_fallback)

        self.clf = None
        self.xgb_booster = None
        self.classes = None
        self.le = None
        self.anomaly_model = None
        self.model_mode = "uninitialized"

        if not LIBS_AVAILABLE:
            msg = f"Required ML dependencies unavailable ({', '.join(MISSING_DEPS)}). Install with: pip install -r requirements.txt"
            if self.allow_fallback:
                logging.warning(msg + " Running in explicit fallback test mode.")
                self.model_mode = "fallback"
                return
            raise RuntimeError(msg)

        trusted_dirs = []
        if "N3XA_MODEL_DIR" in os.environ and os.environ["N3XA_MODEL_DIR"].strip():
            trusted_dirs.append(os.path.abspath(os.environ["N3XA_MODEL_DIR"]))
        script_dir = os.path.abspath(os.path.dirname(__file__))
        trusted_dirs.append(os.path.abspath(os.path.join(script_dir, "..")))
        trusted_dirs.append(os.path.abspath(os.path.join(script_dir, "../..")))
        trusted_dirs.append(os.path.abspath(os.path.join(script_dir, "../../models")))

        loaded = False
        for t_dir in trusted_dirs:
            xgb_json = os.path.join(t_dir, "n3xa_v101_xgb_model.json")
            if_json = os.path.join(t_dir, "n3xa_v101_if_model.json")
            lbl_json = os.path.join(t_dir, "n3xa_v101_labels.json")
            if os.path.exists(xgb_json) and os.path.exists(if_json) and os.path.exists(lbl_json):
                for fname, exp_hash in EXPECTED_V101_MODEL_HASHES.items():
                    fpath = os.path.join(t_dir, fname)
                    if not verify_file_sha256(fpath, exp_hash):
                        raise RuntimeError(
                            f"[SECURITY ALERT] Integrity verification failed for model artifact {fpath}! Refusing to load."
                        )
                booster = xgb.Booster()
                booster.load_model(xgb_json)
                with open(lbl_json, "r", encoding="utf-8") as f:
                    lbl_payload = json.load(f)
                with open(if_json, "r", encoding="utf-8") as f:
                    if_payload = json.load(f)
                self.xgb_booster = booster
                self.classes = list(lbl_payload["classes"])
                self.anomaly_model = _IsolationForestJsonModel(if_payload)
                self.model_mode = "v1.0.1-json"
                logging.info(f"Safe v1.0.1 JSON ML models verified (SHA-256) and loaded from {t_dir}")
                loaded = True
                break

            xgb_p = os.path.join(t_dir, "n3xa_live_xgb_model.pkl")
            le_p = os.path.join(t_dir, "n3xa_live_label_encoder.pkl")
            anom_p = os.path.join(t_dir, "n3xa_live_anomaly_model.pkl")
            if os.path.exists(xgb_p) and os.path.exists(le_p) and os.path.exists(anom_p):
                if joblib is None:
                    raise RuntimeError("joblib is required to load legacy .pkl models.")
                for fname, exp_hash in EXPECTED_MODEL_HASHES.items():
                    fpath = os.path.join(t_dir, fname)
                    if not verify_file_sha256(fpath, exp_hash):
                        raise RuntimeError(
                            f"[SECURITY ALERT] Integrity verification failed for model {fpath}! Refusing to load."
                        )
                try:
                    self.clf = joblib.load(xgb_p)
                    self.le = joblib.load(le_p)
                    self.classes = [str(c) for c in self.le.classes_]
                    self.anomaly_model = joblib.load(anom_p)
                    self.model_mode = "v1.0.0-pkl"
                    logging.info(f"v1.0.0 ML models verified (SHA-256) and loaded from {t_dir}")
                    loaded = True
                    break
                except Exception as e:
                    raise RuntimeError(
                        f"Failed to deserialize verified v1.0.0 models from {t_dir}: {e}"
                    ) from e

        if not loaded:
            msg = f"Verified production ML models not found in {trusted_dirs}."
            if self.allow_fallback:
                logging.warning(msg + " Running in explicit fallback test mode.")
                self.model_mode = "fallback"
            else:
                raise RuntimeError(msg)

    def reload_rules(self, rules_path=None):
        """Atomically validate, verify, and reload the active detection ruleset."""
        return self.rule_engine.reload(candidate_path=rules_path)

    def canonicalize_features(self, features):
        return canonicalize_features_for_model(features)

    def _predict_xgb_proba(self, canon_dict: dict):
        row = np.array(
            [[
                canon_dict["Flow Duration"],
                canon_dict["Total Fwd Packets"],
                canon_dict["Total Backward Packets"],
                canon_dict["Flow Bytes/s"],
                canon_dict["Flow Packets/s"],
            ]],
            dtype=np.float32,
        )
        if self.xgb_booster is not None:
            return self.xgb_booster.inplace_predict(row)[0]
        df = pd.DataFrame([canon_dict])
        return self.clf.predict_proba(df)[0]

    def _score_if_row(self, canon_dict: dict):
        if self.anomaly_model is None:
            return 1, 0.0
        if isinstance(self.anomaly_model, _IsolationForestJsonModel):
            row = np.array(
                [[
                    canon_dict["Flow Duration"],
                    canon_dict["Total Fwd Packets"],
                    canon_dict["Total Backward Packets"],
                    canon_dict["Flow Bytes/s"],
                    canon_dict["Flow Packets/s"],
                ]],
                dtype=np.float64,
            )
            raw = float(self.anomaly_model.score_samples(row)[0])
            score = -1 if raw < self.anomaly_model.offset_ else 1
            return score, raw
        df = pd.DataFrame([canon_dict])
        score = int(self.anomaly_model.predict(df)[0])
        raw = float(self.anomaly_model.score_samples(df)[0]) if hasattr(self.anomaly_model, "score_samples") else 0.0
        return score, raw

    def _inspect_ml_outputs(self, canon):
        proba = self._predict_xgb_proba(canon)
        pred_idx = int(np.argmax(proba))
        top_label = str(self.classes[pred_idx])
        top_prob = float(proba[pred_idx])
        benign_idx = self.classes.index("BENIGN") if "BENIGN" in self.classes else 0
        p_benign = float(proba[benign_idx])
        attack_mass = 1.0 - p_benign
        best_non_benign_idx = max(
            (i for i in range(len(self.classes)) if i != benign_idx),
            key=lambda i: float(proba[i]),
        )
        best_non_benign_label = str(self.classes[best_non_benign_idx])
        effective_xgb_label = top_label if top_label != "BENIGN" else best_non_benign_label

        iso_score, raw_if = self._score_if_row(canon)
        return {
            "xgb_is_benign": 1.0 if top_label == "BENIGN" else 0.0,
            "xgb_top_prob": top_prob,
            "xgb_attack_mass": attack_mass,
            "xgb_top_label": top_label,
            "effective_xgb_label": effective_xgb_label,
            "if_anomaly_flag": 1.0 if iso_score == -1 else 0.0,
            "if_raw": raw_if,
        }

    def predict(self, features, src_ip="unknown", current_time=None):
        canon = canonicalize_features_for_model(features)
        dur_s = canon["Flow Duration"] / 1_000_000.0
        fwd = canon["Total Fwd Packets"]
        bwd = canon["Total Backward Packets"]
        bps = canon["Flow Bytes/s"]
        pps = canon["Flow Packets/s"]
        avg_bpp = (bps / pps) if pps > 1e-6 else 0.0

        # Assemble normalized rule field map
        rule_fields = {
            "FlowDurationSec": dur_s,
            "FwdPackets": fwd,
            "BwdPackets": bwd,
            "TotalPackets": fwd + bwd,
            "FlowBytesPerSec": bps,
            "FlowPacketsPerSec": pps,
            "AvgBytesPerPacket": avg_bpp,
            "FwdBwdRatio": fwd / max(bwd, 1.0),
            "Protocol": float(features.get("Protocol", 0.0)),
            "SrcPort": float(features.get("Src Port", 0.0)),
            "DstPort": float(features.get("Dst Port", 0.0)),
            "SparseHighBwFlag": 1.0 if ((fwd + bwd <= 6.0) and (bps >= 500_000.0)) else 0.0,
        }

        # Populate protocol telemetry only when actually observed / provided
        for feat_k, rule_k in (
            ("Http SQLi Score", "HttpSQLiScore"),
            ("Http XSS Score", "HttpXSSScore"),
            ("Http Incomplete Headers", "HttpIncompleteHeaders"),
            ("Http Payload Available", "HttpPayloadAvailable"),
            ("Syn Count", "SynCount"),
            ("Ack Count", "AckCount"),
            ("Syn Only Count", "SynOnlyCount"),
        ):
            if feat_k in features:
                rule_fields[rule_k] = float(features[feat_k])

        if "HttpPayloadAvailable" not in rule_fields:
            if "Http SQLi Score" in features or "Http XSS Score" in features or "Http Incomplete Headers" in features:
                rule_fields["HttpPayloadAvailable"] = 1.0
            elif int(rule_fields["DstPort"]) in (80, 443, 8080, 8443):
                rule_fields["HttpPayloadAvailable"] = 0.0

        xgb_label_candidate = "BENIGN"
        ml_conf_candidate = 0.0
        if LIBS_AVAILABLE and (self.xgb_booster is not None or self.clf is not None):
            ml = self._inspect_ml_outputs(canon)
            rule_fields["XgbIsBenign"] = ml["xgb_is_benign"]
            rule_fields["XgbTopProb"] = ml["xgb_top_prob"]
            rule_fields["XgbAttackMass"] = ml["xgb_attack_mass"]
            rule_fields["IfAnomalyFlag"] = ml["if_anomaly_flag"]
            rule_fields["IfRawScore"] = ml["if_raw"]
            xgb_label_candidate = ml["effective_xgb_label"]
            ml_conf_candidate = ml["xgb_top_prob"] if ml["xgb_is_benign"] == 0.0 else ml["xgb_attack_mass"]

            # Bounded scale-perturbation probe inputs for statistical rule STAT-DOS-PERTURB-002
            perturbed_conf = 0.0
            if (
                ml["xgb_is_benign"] == 1.0
                and avg_bpp >= 2000.0
                and fwd >= bwd
                and (rule_fields["FwdBwdRatio"] >= 2.0 or rule_fields["SparseHighBwFlag"] == 1.0)
            ):
                for probe_fwd in (1.0, 2.0, max(1.0, math.floor(fwd / 4.0))):
                    if probe_fwd == fwd:
                        continue
                    probe_canon = dict(canon)
                    probe_canon["Total Fwd Packets"] = probe_fwd
                    p_ml = self._inspect_ml_outputs(probe_canon)
                    if p_ml["xgb_is_benign"] == 0.0 and p_ml["xgb_top_prob"] >= 0.85 and ("DoS" in p_ml["xgb_top_label"] or "DDoS" in p_ml["xgb_top_label"]):
                        perturbed_conf = p_ml["xgb_top_prob"]
                        xgb_label_candidate = p_ml["xgb_top_label"]
                        ml_conf_candidate = max(ml_conf_candidate, perturbed_conf)
                        break
                    if p_ml["xgb_attack_mass"] >= 0.85 and ("DoS" in p_ml["effective_xgb_label"] or "DDoS" in p_ml["effective_xgb_label"]):
                        perturbed_conf = p_ml["xgb_attack_mass"]
                        xgb_label_candidate = p_ml["effective_xgb_label"]
                        ml_conf_candidate = max(ml_conf_candidate, perturbed_conf)
                        break
            rule_fields["XgbPerturbedAttackConf"] = perturbed_conf
        elif self.allow_fallback:
            if pps > 15 and fwd > 5 and rule_fields["DstPort"] == 80:
                xgb_label_candidate, ml_conf_candidate = "DoS Hulk", 0.96
                rule_fields["XgbIsBenign"], rule_fields["XgbTopProb"], rule_fields["IfAnomalyFlag"] = 0.0, 0.96, 1.0
            elif rule_fields["DstPort"] == 80 and 0.2 <= pps < 10.0:
                xgb_label_candidate, ml_conf_candidate = "Web Attack - SQL Injection", 0.92
                rule_fields["XgbIsBenign"], rule_fields["XgbTopProb"], rule_fields["IfAnomalyFlag"] = 0.0, 0.92, 1.0
            elif pps > 10 and fwd < 4:
                xgb_label_candidate, ml_conf_candidate = "Port Scan", 0.91
                rule_fields["XgbIsBenign"], rule_fields["XgbTopProb"], rule_fields["IfAnomalyFlag"] = 0.0, 0.91, 1.0
            elif bps > 50000:
                xgb_label_candidate, ml_conf_candidate = "Bot", 0.88
                rule_fields["XgbIsBenign"], rule_fields["XgbTopProb"], rule_fields["IfAnomalyFlag"] = 0.0, 0.88, 1.0
            else:
                rule_fields["XgbIsBenign"], rule_fields["XgbTopProb"], rule_fields["IfAnomalyFlag"] = 1.0, 0.99, 0.0
        else:
            raise RuntimeError("N3xaBrain has no verified ML models loaded.")

        raw_dur_val = features.get("Flow Duration", 0.0)
        try:
            raw_dur_f = float(raw_dur_val)
            if not math.isfinite(raw_dur_f):
                raw_dur_f = 0.0
        except (ValueError, TypeError):
            raw_dur_f = 0.0

        vector = [
            raw_dur_f,
            bps,
            fwd,
            bwd,
            pps,
            float(features.get("Protocol", 0.0)),
            float(features.get("Src Port", 0.0)),
            float(features.get("Dst Port", 0.0)),
        ]
        beh_score, beh_ctx, _ = self.autoencoder.evaluate_behavioral(
            vector, src_ip, current_time=current_time, telemetry=features
        )
        rule_fields.update(beh_ctx)
        rule_fields["BehavioralError"] = beh_score

        eval_res = self.rule_engine.evaluate(
            rule_fields,
            xgb_label=xgb_label_candidate,
            ml_conf=ml_conf_candidate,
        )

        # Resolve final outputs consistently for downstream DecisionEngine/VQS/Agent & explainability
        attack_label = "BENIGN"
        xgb_conf = float(rule_fields.get("XgbTopProb", 0.99))
        iso_score = 1
        final_beh_error = beh_score

        if eval_res["classification_state"] == "MALICIOUS":
            matched_ids = set(eval_res["triggered_rule_ids"])
            matched_cats = {r["category"] for r in eval_res["matched_rules"]}

            # Isolation Forest anomaly flag strictly reflects IF match (unless cleared by safeguard)
            if "ML-IF-ANOMALY-003" in matched_ids:
                iso_score = -1

            if "ML-XGB-DIRECT-001" in matched_ids or "ML-XGB-ATTACKMASS-002" in matched_ids:
                attack_label = eval_res["attack_family"]
                xgb_conf = float(eval_res["confidence"])
            elif matched_cats & {"protocol", "statistical"}:
                attack_label = eval_res["attack_family"]
                xgb_conf = float(eval_res["confidence"])
                if "STAT-MICROPROBE-001" in matched_ids:
                    final_beh_error = max(final_beh_error, 0.78)
            elif "behavioral" in matched_cats and iso_score == 1:
                # Pure multi-flow / IAT behavioral threat detected without XGB signature
                final_beh_error = max(final_beh_error, float(eval_res["confidence"]))

        return {
            "label": attack_label,
            "confidence": xgb_conf,
            "anomaly_score": iso_score,
            "behavioral_error": final_beh_error,
            "triggered_rule_ids": eval_res["triggered_rule_ids"],
            "detection_method": eval_res["detection_method"],
            "classification_state": eval_res["classification_state"],
            "observed_evidence": eval_res["observed_evidence"],
            "recommended_response": eval_res["recommended_response"],
        }

    def agent_evaluate(self, metrics):
        ml_label = metrics.get("ml_label", "BENIGN")
        ml_confidence = float(metrics.get("ml_confidence", 0.0))
        anomaly_score = int(metrics.get("anomaly_score", 1))
        behavioral_error = float(metrics.get("behavioral_error", 0.0))
        zta_score = float(metrics.get("zta_score", 0.5))
        vqs_confidence = float(metrics.get("vqs_confidence", 0.0))
        src_ip = metrics.get("src_ip", "unknown")
        dst_port = metrics.get("dst_port", 0)
        triggered_rules = list(metrics.get("triggered_rule_ids", []))
        detection_method = metrics.get("detection_method", "")
        classification_state = metrics.get("classification_state", "")
        observed_evidence = metrics.get("observed_evidence", "")
        recommended_response = metrics.get("recommended_response", "allow")

        is_anomaly = anomaly_score == -1 or behavioral_error > 0.5
        is_attack = ml_label != "BENIGN" or is_anomaly
        is_zero_day = is_anomaly and ml_label == "BENIGN"

        if not detection_method:
            if is_zero_day and behavioral_error > 0.5 and anomaly_score == 1:
                detection_method = "behavioral_correlation_rule"
            elif is_zero_day:
                detection_method = "ml_isolation_forest"
            elif ml_label != "BENIGN":
                detection_method = "ml_xgboost_classifier"
            else:
                detection_method = "hybrid_benign_verified"

        stage_label = "Zero-Day Anomaly" if is_zero_day else ml_label
        distinct_stages, prior_attacks = self.source_tracker.record_event(src_ip, stage_label, is_attack)

        query_label = "Port Scan" if ml_label == "PortScan" else stage_label
        rag_hits = self.rag_engine.retrieve(f"{query_label} targeting port {dst_port}", top_k=1)

        cve_info = "N/A"
        mitigation_strategy = "Default monitoring."
        nist_ctrl = "N/A"
        if rag_hits:
            hit = rag_hits[0]
            cve_info = hit.get("cve_mapping", "N/A")
            mitigation_strategy = hit.get("mitigation", "No specific mitigation.")
            nist_ctrl = hit.get("nist_control", "N/A")

        blended_conf = vqs_confidence
        if is_attack:
            zta_boost = max(0.0, (zta_score - 0.5)) * 0.15
            apt_boost = 0.08 if distinct_stages >= 2 else 0.0
            blended_conf = min(1.0, max(vqs_confidence, ml_confidence * 0.5) + zta_boost + apt_boost)

        apt_note = (
            f" [APT Multi-Stage Trajectory: {distinct_stages} distinct stages, {prior_attacks} events]"
            if (is_attack and distinct_stages >= 2)
            else ""
        )
        rules_str = ", ".join(triggered_rules) if triggered_rules else "none"
        ev_note = f" Evidence: {observed_evidence}." if observed_evidence else ""

        if ml_label != "BENIGN":
            should_block = True
            source_tag = (
                f"[Rule Engine: {detection_method}]"
                if "rule" in detection_method and "ml" not in detection_method
                else (f"[Hybrid Rule+ML: {detection_method}]" if "hybrid" in detection_method else f"[ML Engine: {detection_method}]")
            )
            reason = (
                f"{source_tag} Threat '{ml_label}' detected "
                f"(Rules: {rules_str}; CVSS score: {blended_conf * 10.0:.1f}; Threat Level: {blended_conf * 100.0:.1f}%; ZTA: {zta_score:.2f})."
                f"{ev_note}{apt_note} CVE: {cve_info}. NIST Control: {nist_ctrl}. Mitigation: {mitigation_strategy}"
            )
            final_state = "MALICIOUS"
            rec_resp = "block" if recommended_response == "allow" else recommended_response
        elif is_anomaly:
            should_block = True
            source_tag = (
                f"[Rule Engine: {detection_method}]"
                if "behavioral" in detection_method
                else f"[ML Anomaly: {detection_method}]"
            )
            reason = (
                f"{source_tag} Zero-day behavioral/statistical anomaly detected "
                f"(Rules: {rules_str}; CVSS score: {blended_conf * 10.0:.1f}; Threat Level: {blended_conf * 100.0:.1f}%; ZTA: {zta_score:.2f}; "
                f"Behavioral error: {behavioral_error:.2f}).{ev_note}{apt_note} CVE: {cve_info}. NIST Control: {nist_ctrl}. Mitigation: {mitigation_strategy}"
            )
            final_state = "MALICIOUS"
            rec_resp = "block" if recommended_response == "allow" else recommended_response
        else:
            should_block = False
            final_state = classification_state or "BENIGN"
            rec_resp = recommended_response or "allow"
            if final_state == "INSUFFICIENT_EVIDENCE":
                reason = f"[Telemetry Coverage: {detection_method}] Flow allowed (missing L7/encrypted TLS telemetry; Rules: {rules_str})."
            elif final_state == "SUSPICIOUS":
                reason = f"[Behavioral Monitor: {detection_method}] Low-confidence suspicious activity observed (Rules: {rules_str}); monitoring without isolation."
            else:
                reason = f"[Verified Benign: {detection_method}] Traffic nominal. Zero Trust posture compliance verified."

        return {
            "should_block": should_block,
            "confidence": blended_conf,
            "reason": reason,
            "is_zero_day": is_zero_day,
            "detection_method": detection_method,
            "triggered_rule_ids": triggered_rules,
            "classification_state": final_state,
            "recommended_response": rec_resp,
        }

    def predict_admin_session(self, features, session_id="unknown"):
        ADMIN_SESSION_ANOMALY_THRESHOLD = -0.56
        iso_score = 1

        if LIBS_AVAILABLE and self.anomaly_model is not None:
            canon = canonicalize_features_for_model(features)
            if isinstance(self.anomaly_model, _IsolationForestJsonModel):
                row = np.array(
                    [[
                        canon["Flow Duration"],
                        canon["Total Fwd Packets"],
                        canon["Total Backward Packets"],
                        canon["Flow Bytes/s"],
                        canon["Flow Packets/s"],
                    ]],
                    dtype=np.float64,
                )
                raw_score = float(self.anomaly_model.score_samples(row)[0])
            else:
                df = pd.DataFrame([canon])
                raw_score = float(self.anomaly_model.score_samples(df)[0])
            iso_score = -1 if raw_score < ADMIN_SESSION_ANOMALY_THRESHOLD else 1
            logging.info(f"Admin session {session_id} IF raw score: {raw_score:.4f}, anomaly: {iso_score}")
        elif self.allow_fallback:
            pkts_per_sec = float(features.get("Flow Packets/s", 0.0))
            fwd_pkts = float(features.get("Total Fwd Packets", 0.0))
            if pkts_per_sec > 5 or fwd_pkts > 50:
                iso_score = -1
        else:
            raise RuntimeError("N3xaBrain has no verified anomaly model loaded for admin session scoring.")

        return {
            "label": "ADMIN_SESSION",
            "confidence": 0.0,
            "anomaly_score": iso_score,
            "behavioral_error": 0.0,
        }
