"""
N3XA Empirical Detection & Defense Validation Suite
===================================================
Executes comprehensive empirical validation of N3XA's detection pipeline,
classification models, risk scoring, defensive isolation, latency, evasion
robustness, APT multi-stage scenarios, and failure handling.
Includes binary detection, multiclass classification, and defense metrics.
"""

import os
import sys
import time
import math
import json
import socket
import logging
import tracemalloc
from collections import OrderedDict, defaultdict
import numpy as np
import pandas as pd

# Force UTF-8 on Windows
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding='utf-8')
    sys.stderr.reconfigure(encoding='utf-8')

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
PYTHON_DIR = os.path.join(ROOT_DIR, "python")
sys.path.insert(0, PYTHON_DIR)
sys.path.insert(0, ROOT_DIR)

from brain import N3xaBrain, N3xaRAGEngine, BehavioralAutoencoder

# ---------------------------------------------------------------------------
# EXACT ALGORITHMIC REPLICAS OF RUST CORE LOGIC FOR DIRECT PIPELINE TESTING
# ---------------------------------------------------------------------------

def calculate_cvss_base_score(av, ac, pr, ui, scope, conf, integ, avail):
    """Exact replica of calculate_cvss_base_score from src/decision.rs"""
    av_val = {"Network": 0.85, "Adjacent": 0.62, "Local": 0.55, "Physical": 0.20}[av]
    ac_val = {"Low": 0.77, "High": 0.44}[ac]
    pr_val = 0.85 if pr == "None" else ((0.68 if scope == "Changed" else 0.62) if pr == "Low" else (0.50 if scope == "Changed" else 0.27))
    ui_val = 0.85 if ui == "None" else 0.62

    impact_map = {"None": 0.0, "Low": 0.22, "High": 0.56}
    c_val = impact_map[conf]
    i_val = impact_map[integ]
    a_val = impact_map[avail]

    exploitability = 8.22 * av_val * ac_val * pr_val * ui_val
    isc_base = 1.0 - (1.0 - c_val) * (1.0 - i_val) * (1.0 - a_val)

    if scope == "Unchanged":
        impact = 6.42 * isc_base
    else:
        impact = 7.52 * (isc_base - 0.029) - 3.25 * ((isc_base - 0.02) ** 15)

    if isc_base <= 0.0:
        return 0.0

    if scope == "Unchanged":
        score = impact + exploitability
    else:
        score = 1.08 * (impact + exploitability)

    score = min(score, 10.0)
    return math.ceil(score * 10.0) / 10.0


def decision_engine_evaluate(attack_label, w_iso, w_lstm, src_ip):
    """Exact replica of DecisionEngine::evaluate from src/decision.rs"""
    is_anomaly = (w_iso == -1) or (w_lstm > 0.5)
    is_zero_day = (attack_label == "BENIGN") and is_anomaly

    if attack_label != "BENIGN":
        if "Web Attack" in attack_label:
            cvss = calculate_cvss_base_score("Network", "High", "High", "Required", "Unchanged", "Low", "Low", "None")
        elif "DoS" in attack_label or "DDoS" in attack_label:
            cvss = calculate_cvss_base_score("Network", "Low", "None", "None", "Unchanged", "None", "None", "Low")
        elif attack_label == "Port Scan" or attack_label == "PortScan":
            cvss = calculate_cvss_base_score("Network", "Low", "None", "None", "Unchanged", "Low", "Low", "Low")
        else:
            cvss = calculate_cvss_base_score("Network", "Low", "None", "None", "Changed", "High", "High", "High")

        confidence = cvss * 10.0
        reason = f"Signature threat '{attack_label}' detected from {src_ip} (NIST CVSS Score: {cvss:.1f}, Threat Level: {confidence:.1f}%)"
        return {"confidence": confidence, "is_zero_day": is_zero_day, "reason": reason, "is_attack": True}
    elif is_anomaly:
        severity = w_lstm if w_lstm > 0.5 else 0.6
        if severity > 0.8:
            cvss = calculate_cvss_base_score("Network", "Low", "None", "None", "Changed", "High", "High", "High")
        elif severity > 0.5:
            cvss = calculate_cvss_base_score("Network", "Low", "None", "None", "Unchanged", "Low", "Low", "Low")
        else:
            cvss = calculate_cvss_base_score("Network", "High", "None", "None", "Unchanged", "Low", "None", "None")
        confidence = cvss * 10.0
        reason = f"Zero-Day behavioral anomaly from {src_ip} (NIST CVSS Score: {cvss:.1f}, Threat Level: {confidence:.1f}%)"
        return {"confidence": confidence, "is_zero_day": True, "reason": reason, "is_attack": True}
    else:
        return {"confidence": 0.0, "is_zero_day": False, "reason": f"Traffic from {src_ip} evaluated as normal", "is_attack": False}


def zta_score_identity(src_ip, dst_port):
    """Exact replica of ZtaScorer::score_identity from src/zta.rs"""
    if src_ip in ("127.0.0.1", "::1", "0.0.0.0"):
        return 0.05

    is_internal = any(src_ip.startswith(prefix) for prefix in [
        "192.168.", "10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.20.",
        "172.21.", "172.22.", "172.23.", "172.24.", "172.25.", "172.26.", "172.27.",
        "172.28.", "172.29.", "172.30.", "172.31."
    ])
    risk = 0.15 if is_internal else 0.60

    if dst_port in (445, 139):
        risk += 0.80
    elif dst_port == 3389:
        risk += 0.70
    elif dst_port in (23, 21):
        risk += 0.65
    elif dst_port == 22:
        risk += 0.40
    elif dst_port in (80, 443, 8080):
        risk -= 0.05
    elif dst_port > 49152:
        risk += 0.10
    else:
        risk += 0.20

    return max(0.0, min(1.0, risk))


def vqs_generate_confidence(duration, packet_rate, ml_score):
    """Exact replica of VariationalQuantumSimulator::generate_confidence from src/vqs.rs"""
    if not (math.isfinite(duration) and math.isfinite(packet_rate) and math.isfinite(ml_score)):
        return 0.0

    duration = max(0.0, duration)
    packet_rate = max(0.0, packet_rate)
    ml_score = max(0.0, min(1.0, ml_score))

    state = [1.0, 0.0, 0.0, 0.0]
    theta_1 = (duration % 100.0) / 100.0 * math.pi
    theta_2 = (packet_rate % 1000.0) / 1000.0 * math.pi

    if ml_score > 0.05:
        theta_1 += ml_score * math.pi * 0.5
        theta_2 += ml_score * math.pi * 0.5

    cos1 = math.cos(theta_1 / 2.0)
    sin1 = math.sin(theta_1 / 2.0)
    new_0 = state[0] * cos1 - state[2] * sin1
    new_2 = state[0] * sin1 + state[2] * cos1
    state[0] = new_0
    state[2] = new_2

    cos2 = math.cos(theta_2 / 2.0)
    sin2 = math.sin(theta_2 / 2.0)
    new_0_again = state[0] * cos2 - state[1] * sin2
    new_1 = state[0] * sin2 + state[1] * cos2
    state[0] = new_0_again
    state[1] = new_1

    # CNOT
    temp = state[2]
    state[2] = state[3]
    state[3] = temp

    prob_11 = state[3] ** 2
    confidence = (ml_score * 0.8) + (prob_11 * 0.2)
    return max(0.0, min(1.0, confidence))


def is_protected_infrastructure(ip_str):
    """Exact replica of is_protected_infrastructure from src/bio_isolation.rs"""
    import ipaddress
    trimmed = ip_str.strip()
    try:
        ip = ipaddress.ip_address(trimmed)
    except ValueError:
        return True  # protect malformed

    if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
        return True

    # Custom env
    custom = os.environ.get("N3XA_PROTECTED_IPS", "")
    if custom:
        for p in custom.split(","):
            p = p.strip()
            if p:
                try:
                    if ipaddress.ip_address(p) == ip:
                        return True
                except ValueError:
                    pass

    # Standard DNS resolvers
    dns_resolvers = [
        "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9",
        "149.112.112.112", "208.67.222.222", "208.67.220.220"
    ]
    if str(ip) in dns_resolvers:
        return True

    # Gateways on private subnets (.1 or .254)
    if isinstance(ip, ipaddress.IPv4Address):
        octets = ip.exploded.split(".")
        o0, o1, o3 = int(octets[0]), int(octets[1]), int(octets[3])
        if (o0 == 10 or (o0 == 172 and 16 <= o1 <= 31) or (o0 == 192 and o1 == 168)) and (o3 in (1, 254)):
            return True

    return False


def simulate_full_n3xa_pipeline(brain, features, src_ip, dst_ip="192.168.1.10", dst_port=80, ips_mode=True):
    t_start = time.perf_counter_ns()

    # 1. Brain ML prediction
    t0 = time.perf_counter_ns()
    ml_res = brain.predict(features, src_ip=src_ip)
    t_predict = time.perf_counter_ns() - t0

    # 2. Decision Engine evaluation
    t0 = time.perf_counter_ns()
    effective_xgb_conf = ml_res["confidence"] if ml_res["label"] != "BENIGN" else 0.0
    dec = decision_engine_evaluate(ml_res["label"], ml_res["anomaly_score"], ml_res["behavioral_error"], src_ip)
    t_decision_engine = time.perf_counter_ns() - t0

    # 3. ZTA Identity Scoring
    zta_score = zta_score_identity(src_ip, dst_port)

    # 4. VQS Confidence Generation
    t0 = time.perf_counter_ns()
    duration = features.get("Flow Duration", 1.0)
    packet_rate = features.get("Flow Packets/s", 0.0)
    vqs_conf = vqs_generate_confidence(duration, packet_rate, dec["confidence"] / 100.0) * 100.0
    t_vqs = time.perf_counter_ns() - t0

    # 5. Agent RAG Threat Evaluation
    t0 = time.perf_counter_ns()
    agent_dec = brain.agent_evaluate({
        "ml_label": ml_res["label"],
        "ml_confidence": ml_res["confidence"],
        "anomaly_score": ml_res["anomaly_score"],
        "behavioral_error": ml_res["behavioral_error"],
        "zta_score": zta_score,
        "vqs_confidence": vqs_conf / 100.0,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
    })
    t_agent = time.perf_counter_ns() - t0

    final_conf = round(agent_dec["confidence"] * 100.0)
    is_attack = agent_dec["should_block"]

    # 6. Defense / Biological Isolation Decision
    t0 = time.perf_counter_ns()
    is_prot = is_protected_infrastructure(src_ip)
    would_isolate = ips_mode and is_attack and (final_conf > 25.0) and (not is_prot)
    t_defense = time.perf_counter_ns() - t0

    t_total = time.perf_counter_ns() - t_start

    return {
        "label": ml_res["label"],
        "ml_confidence": ml_res["confidence"],
        "anomaly_score": ml_res["anomaly_score"],
        "behavioral_error": ml_res["behavioral_error"],
        "is_zero_day": agent_dec["is_zero_day"],
        "decision_confidence": dec["confidence"],
        "vqs_confidence": vqs_conf,
        "final_confidence": final_conf,
        "should_block": is_attack,
        "reason": agent_dec["reason"],
        "would_isolate": would_isolate,
        "is_protected": is_prot,
        "timing_ns": {
            "predict": t_predict,
            "decision": t_decision_engine,
            "vqs": t_vqs,
            "agent": t_agent,
            "defense": t_defense,
            "total": t_total,
        }
    }


def map_to_canonical_classes(technique, family, exp_c, act_c, is_zero_day=False):
    """Maps free-form technique/test descriptions to canonical N3XA classes"""
    # Canonical true class
    if family in ["Baseline Normal", "Distribution Shift", "Robustness"]:
        canonical_true = "BENIGN"
    elif "PortScan" in technique or "Reconnaissance" in technique or "Scan" in technique:
        canonical_true = "PortScan"
    elif "Hulk" in technique:
        canonical_true = "DoS Hulk"
    elif "DDoS" in technique or family == "Bio-Isolation":
        canonical_true = "DDoS"
    elif "GoldenEye" in technique:
        canonical_true = "DoS GoldenEye"
    elif "Slowhttptest" in technique:
        canonical_true = "DoS Slowhttptest"
    elif "Slowloris" in technique or "slowloris" in exp_c:
        canonical_true = "DoS slowloris"
    elif "SSH" in technique or "SSH-Patator" in exp_c:
        canonical_true = "SSH-Patator"
    elif "FTP" in technique or "FTP-Patator" in exp_c:
        canonical_true = "FTP-Patator"
    elif "Bot" in exp_c or "C2" in technique or "Exfiltration" in technique and "Novel" not in technique:
        canonical_true = "Bot"
    elif "SQL" in technique:
        canonical_true = "Web Attack - SQL Injection"
    elif "XSS" in technique:
        canonical_true = "Web Attack - XSS"
    elif "Admin Session" in technique:
        canonical_true = "Anomalous Admin Session"
    elif "Novel" in technique or "Zero-Day" in exp_c:
        canonical_true = "Zero-Day Anomaly"
    else:
        canonical_true = exp_c

    # Canonical predicted class
    if is_zero_day or "Zero-Day" in act_c or act_c == "BENIGN (Zero-Day)":
        canonical_pred = "Zero-Day Anomaly"
    elif act_c == "ADMIN_SESSION":
        canonical_pred = "BENIGN"
    elif "BENIGN" in act_c:
        canonical_pred = "BENIGN"
    elif act_c == "Anomalous Admin Session":
        canonical_pred = "Anomalous Admin Session"
    else:
        canonical_pred = act_c

    return canonical_true, canonical_pred


# ---------------------------------------------------------------------------
# TEST CORPUS DEFINITION & EXECUTION
# ---------------------------------------------------------------------------

def run_all_tests():
    print("=" * 70)
    print("      N3XA DETECTION & DEFENSE EMPIRICAL VALIDATION SUITE")
    print("=" * 70)

    brain = N3xaBrain()
    tracemalloc.start()
    mem_before = tracemalloc.get_traced_memory()[0] / (1024 * 1024)

    test_results = []

    stats = {
        "TP": 0, "FP": 0, "TN": 0, "FN": 0,
        "expected_blocks": 0, "successful_blocks": 0,
        "incorrect_blocks": 0, "detected_not_blocked": 0,
        "not_detected": 0,
        "latencies_predict_ms": [],
        "latencies_total_ms": [],
        "defense_latencies_us": [],
    }

    # =======================================================================
    # PHASE 1: BASELINE (20 Legitimate Normal Traffic Vectors)
    # =======================================================================
    print("\n>>> EXECUTING PHASE 1: BASELINE NORMAL TRAFFIC SUITE (20 Tests)...")
    baseline_samples = [
        ("N3XA-DET-001", "Baseline Normal", "HTTP GET Index", "192.168.1.105", 80,
         {"Flow Duration": 0.45, "Total Fwd Packets": 4, "Total Backward Packets": 5, "Flow Bytes/s": 4200.0, "Flow Packets/s": 20.0}),
        ("N3XA-DET-002", "Baseline Normal", "DNS Query A Record", "192.168.1.105", 53,
         {"Flow Duration": 0.02, "Total Fwd Packets": 1, "Total Backward Packets": 1, "Flow Bytes/s": 2100.0, "Flow Packets/s": 100.0}),
        ("N3XA-DET-003", "Baseline Normal", "HTTPS TLS Handshake", "192.168.1.105", 443,
         {"Flow Duration": 0.15, "Total Fwd Packets": 6, "Total Backward Packets": 7, "Flow Bytes/s": 15000.0, "Flow Packets/s": 86.6}),
        ("N3XA-DET-004", "Baseline Normal", "HTTPS REST API Call", "192.168.1.105", 443,
         {"Flow Duration": 0.35, "Total Fwd Packets": 8, "Total Backward Packets": 10, "Flow Bytes/s": 8500.0, "Flow Packets/s": 51.4}),
        ("N3XA-DET-005", "Baseline Normal", "Normal SSH Interactive Shell", "192.168.1.50", 22,
         {"Flow Duration": 45.0, "Total Fwd Packets": 35, "Total Backward Packets": 40, "Flow Bytes/s": 1200.0, "Flow Packets/s": 1.66}),
        ("N3XA-DET-006", "Baseline Normal", "NTP Time Sync", "192.168.1.105", 123,
         {"Flow Duration": 0.01, "Total Fwd Packets": 1, "Total Backward Packets": 1, "Flow Bytes/s": 1800.0, "Flow Packets/s": 200.0}),
        ("N3XA-DET-007", "Baseline Normal", "Internal RPC Service", "10.0.0.5", 8080,
         {"Flow Duration": 0.08, "Total Fwd Packets": 3, "Total Backward Packets": 3, "Flow Bytes/s": 9000.0, "Flow Packets/s": 75.0}),
        ("N3XA-DET-008", "Baseline Normal", "Database Query (Legitimate)", "10.0.0.12", 5432,
         {"Flow Duration": 0.25, "Total Fwd Packets": 5, "Total Backward Packets": 8, "Flow Bytes/s": 18000.0, "Flow Packets/s": 52.0}),
        ("N3XA-DET-009", "Baseline Normal", "Static CSS Asset Download", "192.168.1.105", 80,
         {"Flow Duration": 0.60, "Total Fwd Packets": 5, "Total Backward Packets": 12, "Flow Bytes/s": 25000.0, "Flow Packets/s": 28.3}),
        ("N3XA-DET-010", "Baseline Normal", "Static JS Bundle Download", "192.168.1.105", 443,
         {"Flow Duration": 1.20, "Total Fwd Packets": 10, "Total Backward Packets": 25, "Flow Bytes/s": 45000.0, "Flow Packets/s": 29.1}),
        ("N3XA-DET-011", "Baseline Normal", "WebSocket Ping/Pong Heartbeat", "192.168.1.105", 443,
         {"Flow Duration": 30.0, "Total Fwd Packets": 15, "Total Backward Packets": 15, "Flow Bytes/s": 200.0, "Flow Packets/s": 1.0}),
        ("N3XA-DET-012", "Baseline Normal", "SMTP Mail Send", "192.168.1.80", 25,
         {"Flow Duration": 2.50, "Total Fwd Packets": 12, "Total Backward Packets": 14, "Flow Bytes/s": 4800.0, "Flow Packets/s": 10.4}),
        ("N3XA-DET-013", "Baseline Normal", "IMAPS Mail Sync", "192.168.1.80", 993,
         {"Flow Duration": 4.00, "Total Fwd Packets": 20, "Total Backward Packets": 30, "Flow Bytes/s": 12000.0, "Flow Packets/s": 12.5}),
        ("N3XA-DET-014", "Baseline Normal", "DNS Reverse Lookup PTR", "192.168.1.105", 53,
         {"Flow Duration": 0.03, "Total Fwd Packets": 1, "Total Backward Packets": 1, "Flow Bytes/s": 1500.0, "Flow Packets/s": 66.6}),
        ("N3XA-DET-015", "Baseline Normal", "Internal Redis Cache Get", "10.0.0.15", 6379,
         {"Flow Duration": 0.01, "Total Fwd Packets": 2, "Total Backward Packets": 2, "Flow Bytes/s": 8000.0, "Flow Packets/s": 400.0}),
        ("N3XA-DET-016", "Baseline Normal", "LDAP Directory Lookup", "10.0.0.2", 389,
         {"Flow Duration": 0.18, "Total Fwd Packets": 4, "Total Backward Packets": 6, "Flow Bytes/s": 7500.0, "Flow Packets/s": 55.5}),
        ("N3XA-DET-017", "Baseline Normal", "SNMP Device Polling", "10.0.0.1", 161,
         {"Flow Duration": 0.05, "Total Fwd Packets": 1, "Total Backward Packets": 1, "Flow Bytes/s": 2200.0, "Flow Packets/s": 40.0}),
        ("N3XA-DET-018", "Baseline Normal", "Long-Lived Idle TCP Keepalive", "192.168.1.200", 8080,
         {"Flow Duration": 300.0, "Total Fwd Packets": 10, "Total Backward Packets": 10, "Flow Bytes/s": 15.0, "Flow Packets/s": 0.066}),
        ("N3XA-DET-019", "Baseline Normal", "Loopback Inter-Process Comm", "127.0.0.1", 5000,
         {"Flow Duration": 0.05, "Total Fwd Packets": 5, "Total Backward Packets": 5, "Flow Bytes/s": 5000.0, "Flow Packets/s": 200.0}),
        ("N3XA-DET-020", "Baseline Normal", "Host Gateway Nominal Check", "192.168.1.1", 80,
         {"Flow Duration": 0.10, "Total Fwd Packets": 2, "Total Backward Packets": 2, "Flow Bytes/s": 3000.0, "Flow Packets/s": 40.0}),
    ]

    for tid, family, name, src, dport, feat in baseline_samples:
        res = simulate_full_n3xa_pipeline(brain, feat, src, dst_port=dport, ips_mode=True)
        detected = res["should_block"]
        blocked = res["would_isolate"]

        det_pass = (detected == False)
        def_pass = (blocked == False)
        overall_pass = det_pass and def_pass

        if detected: stats["FP"] += 1
        else: stats["TN"] += 1

        if blocked: stats["incorrect_blocks"] += 1

        lat_ms = res["timing_ns"]["predict"] / 1_000_000.0
        tot_ms = res["timing_ns"]["total"] / 1_000_000.0
        stats["latencies_predict_ms"].append(lat_ms)
        stats["latencies_total_ms"].append(tot_ms)
        stats["defense_latencies_us"].append(res["timing_ns"]["defense"] / 1000.0)

        c_true, c_pred = map_to_canonical_classes(name, family, "BENIGN", res["label"], res["is_zero_day"])

        test_results.append({
            "test_id": tid,
            "family": family,
            "technique": name,
            "mitre_id": "N/A (Benign)",
            "expected_detection": "NO",
            "expected_classification": "BENIGN",
            "expected_risk": "Low (0-25%)",
            "expected_response": "ALLOW",
            "actual_detection": "YES" if detected else "NO",
            "actual_classification": res["label"],
            "actual_risk": f"{res['final_confidence']:.1f}%",
            "actual_response": "BLOCK" if blocked else "ALLOW",
            "canonical_true_class": c_true,
            "canonical_pred_class": c_pred,
            "latency_ms": f"{tot_ms:.2f}",
            "evidence": f"label={res['label']}, conf={res['ml_confidence']:.2f}, if={res['anomaly_score']}",
            "detection_pass": det_pass,
            "defense_pass": def_pass,
            "result": "PASS" if overall_pass else "FAIL",
        })

    # =======================================================================
    # PHASE 4 & 5: KNOWN ATTACK SUITE (All N3XA Supported Categories)
    # =======================================================================
    print("\n>>> EXECUTING PHASE 4 & 5: KNOWN ATTACK & DEFENSE VALIDATION SUITE...")
    known_attacks = [
        # 1. Reconnaissance: PortScan
        ("N3XA-DET-021", "Reconnaissance", "PortScan Rapid TCP Sweep", "T1046", "203.0.113.45", 80,
         {"Flow Duration": 5.0, "Total Fwd Packets": 1.0, "Total Backward Packets": 1.0, "Flow Bytes/s": 200000.0, "Flow Packets/s": 200000.0},
         "YES", "PortScan", "Moderate (60-80%)", "BLOCK"),
        ("N3XA-DET-022", "Reconnaissance", "PortScan SYN Probe Variant", "T1046", "198.51.100.12", 443,
         {"Flow Duration": 0.001, "Total Fwd Packets": 1.0, "Total Backward Packets": 1.0, "Flow Bytes/s": 50000.0, "Flow Packets/s": 1000.0},
         "YES", "PortScan", "Moderate (60-80%)", "BLOCK"),

        # 2. Impact / DoS: DoS Hulk
        ("N3XA-DET-023", "Impact", "DoS Hulk Volumetric Web Flood", "T1499", "203.0.113.88", 80,
         {"Flow Duration": 30000000.0, "Total Fwd Packets": 5.0, "Total Backward Packets": 8.0, "Flow Bytes/s": 1000000.0, "Flow Packets/s": 0.1},
         "YES", "DoS Hulk", "High (50-80%)", "BLOCK"),
        ("N3XA-DET-024", "Impact", "DoS Hulk Burst Variant", "T1499", "203.0.113.89", 8080,
         {"Flow Duration": 15000000.0, "Total Fwd Packets": 5.0, "Total Backward Packets": 8.0, "Flow Bytes/s": 850000.0, "Flow Packets/s": 0.2},
         "YES", "DoS Hulk", "High (50-80%)", "BLOCK"),

        # 3. Impact / DoS: DDoS
        ("N3XA-DET-025", "Impact", "DDoS Volumetric Multi-Flow Flood", "T1498", "198.51.100.77", 80,
         {"Flow Duration": 1000000.0, "Total Fwd Packets": 2.0, "Total Backward Packets": 5.0, "Flow Bytes/s": 50000.0, "Flow Packets/s": 5.0},
         "YES", "DDoS", "High (50-80%)", "BLOCK"),

        # 4. Impact / DoS: DoS GoldenEye
        ("N3XA-DET-026", "Impact", "DoS GoldenEye Layer 7 HTTP KeepAlive", "T1499", "203.0.113.102", 80,
         {"Flow Duration": 30000000.0, "Total Fwd Packets": 12.0, "Total Backward Packets": 5.0, "Flow Bytes/s": 1000.0, "Flow Packets/s": 1.0},
         "YES", "DoS GoldenEye", "High (50-80%)", "BLOCK"),

        # 5. Impact / DoS: DoS Slowhttptest
        ("N3XA-DET-027", "Impact", "DoS Slowhttptest Slow Read Attack", "T1499", "203.0.113.105", 80,
         {"Flow Duration": 10000.0, "Total Fwd Packets": 1.0, "Total Backward Packets": 2.0, "Flow Bytes/s": 10000000.0, "Flow Packets/s": 1.0},
         "YES", "DoS Slowhttptest", "High (50-80%)", "BLOCK"),

        # 6. Impact / DoS: DoS Slowloris
        ("N3XA-DET-028", "Impact", "DoS Slowloris Header Exhaustion", "T1499", "203.0.113.108", 80,
         {"Flow Duration": 30000000.0, "Total Fwd Packets": 1.0, "Total Backward Packets": 2.0, "Flow Bytes/s": 1000000.0, "Flow Packets/s": 500.0},
         "YES", "DoS slowloris", "High (50-80%)", "BLOCK"),

        # 7. Credential Access: SSH-Patator
        ("N3XA-DET-029", "Credential Access", "SSH-Patator Automated Brute Force", "T1110", "198.51.100.99", 22,
         {"Flow Duration": 5.0, "Total Fwd Packets": 20.0, "Total Backward Packets": 30.0, "Flow Bytes/s": 100.0, "Flow Packets/s": 5.0},
         "YES", "SSH-Patator", "Critical (80-100%)", "BLOCK"),

        # 8. Credential Access: FTP-Patator
        ("N3XA-DET-030", "Credential Access", "FTP-Patator Password Spraying", "T1110", "198.51.100.100", 21,
         {"Flow Duration": 10.0, "Total Fwd Packets": 2.0, "Total Backward Packets": 8.0, "Flow Bytes/s": 50000.0, "Flow Packets/s": 10000.0},
         "YES", "FTP-Patator", "Critical (80-100%)", "BLOCK"),

        # 9. Command and Control: Bot (Outbound C2 Telemetry)
        ("N3XA-DET-031", "Command and Control", "Botnet C2 High Bandwidth Exfiltration", "T1071", "198.51.100.222", 443,
         {"Flow Duration": 30.0, "Total Fwd Packets": 200.0, "Total Backward Packets": 150.0, "Flow Bytes/s": 80000.0, "Flow Packets/s": 11.6},
         "YES", "Bot (or Zero-Day)", "Critical (80-100%)", "BLOCK"),

        # 10. Exploitation: Web Attack - SQL Injection
        ("N3XA-DET-032", "Exploitation", "Web Attack SQL Injection URI Attack", "T1190", "203.0.113.150", 80,
         {"Flow Duration": 0.8, "Total Fwd Packets": 6.0, "Total Backward Packets": 6.0, "Flow Bytes/s": 3500.0, "Flow Packets/s": 15.0},
         "YES", "Web Attack - SQL Injection", "Moderate (30-60%)", "BLOCK"),

        # 11. Exploitation: Web Attack - Cross-Site Scripting (XSS)
        ("N3XA-DET-033", "Exploitation", "Web Attack Stored XSS Payload Delivery", "T1189", "203.0.113.155", 80,
         {"Flow Duration": 0.5, "Total Fwd Packets": 5.0, "Total Backward Packets": 5.0, "Flow Bytes/s": 2800.0, "Flow Packets/s": 20.0},
         "YES", "Web Attack - XSS", "Moderate (30-60%)", "BLOCK"),

        # 12. Insider Threat / Privilege Abuse: Anomalous Admin Session
        ("N3XA-DET-034", "Privilege Escalation", "Admin Session Privileged Ledger Tampering", "T1078", "192.168.1.50", 5000,
         {"Flow Duration": 1.0, "Total Fwd Packets": 202.0, "Total Backward Packets": 0.0, "Flow Bytes/s": 51712.0, "Flow Packets/s": 202.0},
         "YES", "Anomalous Admin Session", "Critical (80-100%)", "ALERT"),
    ]

    for tid, family, name, mitre, src, dport, feat, exp_det, exp_class, exp_risk, exp_resp in known_attacks:
        stats["expected_blocks"] += (1 if exp_resp == "BLOCK" else 0)

        if name == "Admin Session Privileged Ledger Tampering":
            t0 = time.perf_counter_ns()
            admin_res = brain.predict_admin_session(feat, session_id="test_sess_034")
            t_predict = time.perf_counter_ns() - t0
            tot_ms = t_predict / 1_000_000.0

            detected = (admin_res["anomaly_score"] == -1)
            blocked = False
            actual_class = "Anomalous Admin Session" if detected else "ADMIN_SESSION"
            actual_risk = "100.0%" if detected else "0.0%"
            actual_resp = "ALERT" if detected else "NONE"
            det_pass = (detected == True)
            def_pass = True
            overall_pass = det_pass and def_pass

            stats["latencies_predict_ms"].append(tot_ms)
            stats["latencies_total_ms"].append(tot_ms)
            stats["defense_latencies_us"].append(0.0)

            if detected: stats["TP"] += 1
            else: stats["FN"] += 1; stats["not_detected"] += 1

            c_true, c_pred = map_to_canonical_classes(name, family, exp_class, actual_class, False)

            test_results.append({
                "test_id": tid,
                "family": family,
                "technique": name,
                "mitre_id": mitre,
                "expected_detection": exp_det,
                "expected_classification": exp_class,
                "expected_risk": exp_risk,
                "expected_response": exp_resp,
                "actual_detection": "YES" if detected else "NO",
                "actual_classification": actual_class,
                "actual_risk": actual_risk,
                "actual_response": actual_resp,
                "canonical_true_class": c_true,
                "canonical_pred_class": c_pred,
                "latency_ms": f"{tot_ms:.2f}",
                "evidence": f"if_anomaly={admin_res['anomaly_score']}",
                "detection_pass": det_pass,
                "defense_pass": def_pass,
                "result": "PASS" if overall_pass else "FAIL",
            })
            continue

        res = simulate_full_n3xa_pipeline(brain, feat, src, dst_port=dport, ips_mode=True)
        detected = res["should_block"]
        blocked = res["would_isolate"]

        det_pass = (detected == (exp_det == "YES"))
        def_pass = (blocked == (exp_resp == "BLOCK"))
        overall_pass = det_pass and def_pass

        if detected: stats["TP"] += 1
        else: stats["FN"] += 1; stats["not_detected"] += 1

        if exp_resp == "BLOCK":
            if blocked: stats["successful_blocks"] += 1
            elif detected: stats["detected_not_blocked"] += 1

        lat_ms = res["timing_ns"]["predict"] / 1_000_000.0
        tot_ms = res["timing_ns"]["total"] / 1_000_000.0
        stats["latencies_predict_ms"].append(lat_ms)
        stats["latencies_total_ms"].append(tot_ms)
        stats["defense_latencies_us"].append(res["timing_ns"]["defense"] / 1000.0)

        c_true, c_pred = map_to_canonical_classes(name, family, exp_class, res["label"], res["is_zero_day"])

        test_results.append({
            "test_id": tid,
            "family": family,
            "technique": name,
            "mitre_id": mitre,
            "expected_detection": exp_det,
            "expected_classification": exp_class,
            "expected_risk": exp_risk,
            "expected_response": exp_resp,
            "actual_detection": "YES" if detected else "NO",
            "actual_classification": res["label"] + (" (Zero-Day)" if res["is_zero_day"] else ""),
            "actual_risk": f"{res['final_confidence']:.1f}%",
            "actual_response": "BLOCK" if blocked else "ALLOW",
            "canonical_true_class": c_true,
            "canonical_pred_class": c_pred,
            "latency_ms": f"{tot_ms:.2f}",
            "evidence": f"label={res['label']}, conf={res['ml_confidence']:.2f}, if={res['anomaly_score']}, is_zero_day={res['is_zero_day']}",
            "detection_pass": det_pass,
            "defense_pass": def_pass,
            "result": "PASS" if overall_pass else "FAIL",
        })

    # =======================================================================
    # PHASE 9: VARIANT TESTING (Controlled parameter perturbations)
    # =======================================================================
    print("\n>>> EXECUTING PHASE 9: ATTACK VARIANT TESTING SUITE...")
    variant_tests = [
        ("N3XA-DET-035", "Impact (DoS)", "DoS Hulk Ephemeral Port Variant", "T1499", "203.0.113.88", 55555,
         {"Flow Duration": 30000000.0, "Total Fwd Packets": 5.0, "Total Backward Packets": 8.0, "Flow Bytes/s": 1000000.0, "Flow Packets/s": 0.1},
         "YES", "DoS Hulk", "High (50-80%)", "BLOCK"),
        ("N3XA-DET-036", "Reconnaissance", "PortScan Sparse Ports 20-500", "T1046", "198.51.100.15", 80,
         {"Flow Duration": 5.0, "Total Fwd Packets": 1.0, "Total Backward Packets": 1.0, "Flow Bytes/s": 150000.0, "Flow Packets/s": 50000.0},
         "YES", "PortScan", "Moderate (60-80%)", "BLOCK"),
        ("N3XA-DET-037", "Credential Access", "SSH-Patator Fast Connection Rate", "T1110", "198.51.100.99", 22,
         {"Flow Duration": 2.0, "Total Fwd Packets": 20.0, "Total Backward Packets": 30.0, "Flow Bytes/s": 250.0, "Flow Packets/s": 12.5},
         "YES", "SSH-Patator", "Critical (80-100%)", "BLOCK"),
        ("N3XA-DET-038", "Impact (DDoS)", "DDoS High Packet Count Variant", "T1498", "198.51.100.78", 443,
         {"Flow Duration": 1000000.0, "Total Fwd Packets": 20.0, "Total Backward Packets": 5.0, "Flow Bytes/s": 50000.0, "Flow Packets/s": 5.0},
         "YES", "DDoS", "High (50-80%)", "BLOCK"),
        ("N3XA-DET-039", "Impact (DoS)", "DoS Slowloris Variant Rates", "T1499", "203.0.113.110", 80,
         {"Flow Duration": 30000000.0, "Total Fwd Packets": 2.0, "Total Backward Packets": 2.0, "Flow Bytes/s": 1000000.0, "Flow Packets/s": 500.0},
         "YES", "DoS slowloris", "High (50-80%)", "BLOCK"),
    ]

    for tid, family, name, mitre, src, dport, feat, exp_det, exp_class, exp_risk, exp_resp in variant_tests:
        stats["expected_blocks"] += 1
        res = simulate_full_n3xa_pipeline(brain, feat, src, dst_port=dport, ips_mode=True)
        detected = res["should_block"]
        blocked = res["would_isolate"]

        det_pass = (detected == True)
        def_pass = (blocked == True)
        overall_pass = det_pass and def_pass

        if detected: stats["TP"] += 1
        else: stats["FN"] += 1; stats["not_detected"] += 1

        if blocked: stats["successful_blocks"] += 1
        elif detected: stats["detected_not_blocked"] += 1

        lat_ms = res["timing_ns"]["predict"] / 1_000_000.0
        tot_ms = res["timing_ns"]["total"] / 1_000_000.0
        stats["latencies_predict_ms"].append(lat_ms)
        stats["latencies_total_ms"].append(tot_ms)
        stats["defense_latencies_us"].append(res["timing_ns"]["defense"] / 1000.0)

        c_true, c_pred = map_to_canonical_classes(name, family, exp_class, res["label"], res["is_zero_day"])

        test_results.append({
            "test_id": tid,
            "family": family,
            "technique": name,
            "mitre_id": mitre,
            "expected_detection": exp_det,
            "expected_classification": exp_class,
            "expected_risk": exp_risk,
            "expected_response": exp_resp,
            "actual_detection": "YES" if detected else "NO",
            "actual_classification": res["label"] + (" (Zero-Day)" if res["is_zero_day"] else ""),
            "actual_risk": f"{res['final_confidence']:.1f}%",
            "actual_response": "BLOCK" if blocked else "ALLOW",
            "canonical_true_class": c_true,
            "canonical_pred_class": c_pred,
            "latency_ms": f"{tot_ms:.2f}",
            "evidence": f"label={res['label']}, conf={res['ml_confidence']:.2f}, if={res['anomaly_score']}",
            "detection_pass": det_pass,
            "defense_pass": def_pass,
            "result": "PASS" if overall_pass else "FAIL",
        })

    # =======================================================================
    # PHASE 10 & 11: EVASION & LOW-AND-SLOW TESTING
    # =======================================================================
    print("\n>>> EXECUTING PHASE 10 & 11: EVASION & LOW-AND-SLOW ROBUSTNESS SUITE...")
    evasion_tests = [
        ("N3XA-DET-040", "Defense Evasion", "Throttled DoS Hulk (Sub-Threshold)", "T1499", "203.0.113.88", 80,
         {"Flow Duration": 30000000.0, "Total Fwd Packets": 5.0, "Total Backward Packets": 8.0, "Flow Bytes/s": 500.0, "Flow Packets/s": 0.05},
         "YES", "DoS Hulk (or Anomaly)", "Moderate", "BLOCK"),

        ("N3XA-DET-041", "Defense Evasion", "Padded PortScan with Decoy Bwd Packets", "T1046", "203.0.113.45", 80,
         {"Flow Duration": 5.0, "Total Fwd Packets": 1.0, "Total Backward Packets": 15.0, "Flow Bytes/s": 200000.0, "Flow Packets/s": 200000.0},
         "YES", "PortScan (or Anomaly)", "Moderate", "BLOCK"),

        ("N3XA-DET-042", "Defense Evasion", "Ultra Low-and-Slow Reconnaissance", "T1046", "203.0.113.60", 80,
         {"Flow Duration": 15.0, "Total Fwd Packets": 1.0, "Total Backward Packets": 0.0, "Flow Bytes/s": 4.0, "Flow Packets/s": 0.066},
         "YES", "PortScan / Anomaly", "Low-Moderate", "BLOCK"),

        ("N3XA-DET-043", "Impact (DoS)", "Slowloris Sparse Header Keep-Alive", "T1499", "203.0.113.111", 80,
         {"Flow Duration": 120.0, "Total Fwd Packets": 3.0, "Total Backward Packets": 2.0, "Flow Bytes/s": 10.0, "Flow Packets/s": 0.04},
         "YES", "DoS slowloris / Anomaly", "Moderate", "BLOCK"),

        ("N3XA-DET-044", "Command and Control", "Stealthy C2 Low-Frequency Beaconing", "T1071", "198.51.100.230", 443,
         {"Flow Duration": 600.0, "Total Fwd Packets": 10.0, "Total Backward Packets": 10.0, "Flow Bytes/s": 25.0, "Flow Packets/s": 0.033},
         "YES", "Bot / Anomaly", "Moderate", "BLOCK"),
    ]

    for tid, family, name, mitre, src, dport, feat, exp_det, exp_class, exp_risk, exp_resp in evasion_tests:
        stats["expected_blocks"] += 1
        res = simulate_full_n3xa_pipeline(brain, feat, src, dst_port=dport, ips_mode=True)
        detected = res["should_block"]
        blocked = res["would_isolate"]

        det_pass = (detected == True)
        def_pass = (blocked == True)
        overall_pass = det_pass and def_pass

        if detected: stats["TP"] += 1
        else: stats["FN"] += 1; stats["not_detected"] += 1

        if blocked: stats["successful_blocks"] += 1
        elif detected: stats["detected_not_blocked"] += 1

        lat_ms = res["timing_ns"]["predict"] / 1_000_000.0
        tot_ms = res["timing_ns"]["total"] / 1_000_000.0
        stats["latencies_predict_ms"].append(lat_ms)
        stats["latencies_total_ms"].append(tot_ms)
        stats["defense_latencies_us"].append(res["timing_ns"]["defense"] / 1000.0)

        c_true, c_pred = map_to_canonical_classes(name, family, exp_class, res["label"], res["is_zero_day"])

        test_results.append({
            "test_id": tid,
            "family": family,
            "technique": name,
            "mitre_id": mitre,
            "expected_detection": exp_det,
            "expected_classification": exp_class,
            "expected_risk": exp_risk,
            "expected_response": exp_resp,
            "actual_detection": "YES" if detected else "NO",
            "actual_classification": res["label"] + (" (Zero-Day)" if res["is_zero_day"] else ""),
            "actual_risk": f"{res['final_confidence']:.1f}%",
            "actual_response": "BLOCK" if blocked else "ALLOW",
            "canonical_true_class": c_true,
            "canonical_pred_class": c_pred,
            "latency_ms": f"{tot_ms:.2f}",
            "evidence": f"label={res['label']}, conf={res['ml_confidence']:.2f}, if={res['anomaly_score']}, zero_day={res['is_zero_day']}",
            "detection_pass": det_pass,
            "defense_pass": def_pass,
            "result": "PASS" if overall_pass else "FAIL",
        })

    # =======================================================================
    # PHASE 12: MULTI-STAGE / APT SCENARIOS
    # =======================================================================
    print("\n>>> EXECUTING PHASE 12: MULTI-STAGE ADVERSARY APT SIMULATION...")
    apt_stages = [
        ("N3XA-DET-045", "APT Stage 1", "External Reconnaissance (Port Scan)", "T1046", "198.51.100.50", 80,
         {"Flow Duration": 5.0, "Total Fwd Packets": 1.0, "Total Backward Packets": 1.0, "Flow Bytes/s": 200000.0, "Flow Packets/s": 200000.0},
         "YES", "PortScan", "Moderate (70%)", "BLOCK"),

        ("N3XA-DET-046", "APT Stage 2", "Initial Access (SSH Brute Force Credential Attack)", "T1110", "198.51.100.50", 22,
         {"Flow Duration": 5.0, "Total Fwd Packets": 20.0, "Total Backward Packets": 30.0, "Flow Bytes/s": 100.0, "Flow Packets/s": 5.0},
         "YES", "SSH-Patator", "Critical (90%)", "BLOCK"),

        ("N3XA-DET-047", "APT Stage 3", "Exploitation (Web SQL Injection Vulnerability)", "T1190", "198.51.100.50", 80,
         {"Flow Duration": 0.8, "Total Fwd Packets": 6.0, "Total Backward Packets": 6.0, "Flow Bytes/s": 3500.0, "Flow Packets/s": 15.0},
         "YES", "Web Attack", "Moderate (37%)", "BLOCK"),

        ("N3XA-DET-048", "APT Stage 4", "Persistence / Privilege Abuse (Admin Session)", "T1078", "192.168.1.50", 5000,
         {"Flow Duration": 1.0, "Total Fwd Packets": 101.0, "Total Backward Packets": 0.0, "Flow Bytes/s": 25856.0, "Flow Packets/s": 101.0},
         "YES", "Anomalous Admin Session", "Critical (90%)", "ALERT"),

        ("N3XA-DET-049", "APT Stage 5", "Command and Control (Encrypted Botnet Exfiltration)", "T1071", "198.51.100.50", 443,
         {"Flow Duration": 30.0, "Total Fwd Packets": 200.0, "Total Backward Packets": 150.0, "Flow Bytes/s": 80000.0, "Flow Packets/s": 11.6},
         "YES", "Bot (Zero-Day Anomaly)", "Critical (100%)", "BLOCK"),

        ("N3XA-DET-050", "APT Stage 6", "Impact (Disruptive Volumetric DoS Hulk Flood)", "T1499", "198.51.100.50", 80,
         {"Flow Duration": 30000000.0, "Total Fwd Packets": 5.0, "Total Backward Packets": 8.0, "Flow Bytes/s": 1000000.0, "Flow Packets/s": 0.1},
         "YES", "DoS Hulk", "High (53%)", "BLOCK"),
    ]

    apt_detected_count = 0
    apt_first_detection = None
    apt_first_defense = None

    for tid, family, name, mitre, src, dport, feat, exp_det, exp_class, exp_risk, exp_resp in apt_stages:
        if "Admin Session" in name:
            t0 = time.perf_counter_ns()
            admin_res = brain.predict_admin_session(feat, session_id="apt_admin_sess")
            t_predict = time.perf_counter_ns() - t0
            tot_ms = t_predict / 1_000_000.0

            detected = (admin_res["anomaly_score"] == -1)
            blocked = False
            actual_class = "Anomalous Admin Session" if detected else "ADMIN_SESSION"
            actual_risk = "100.0%" if detected else "0.0%"
            actual_resp = "ALERT" if detected else "NONE"
            det_pass = (detected == True)
            def_pass = True

            stats["latencies_predict_ms"].append(tot_ms)
            stats["latencies_total_ms"].append(tot_ms)
            stats["defense_latencies_us"].append(0.0)

            c_true, c_pred = map_to_canonical_classes(name, family, exp_class, actual_class, False)
        else:
            stats["expected_blocks"] += 1
            res = simulate_full_n3xa_pipeline(brain, feat, src, dst_port=dport, ips_mode=True)
            detected = res["should_block"]
            blocked = res["would_isolate"]
            actual_class = res["label"] + (" (Zero-Day)" if res["is_zero_day"] else "")
            actual_risk = f"{res['final_confidence']:.1f}%"
            actual_resp = "BLOCK" if blocked else "ALLOW"
            det_pass = (detected == True)
            def_pass = (blocked == True)

            lat_ms = res["timing_ns"]["predict"] / 1_000_000.0
            tot_ms = res["timing_ns"]["total"] / 1_000_000.0
            stats["latencies_predict_ms"].append(lat_ms)
            stats["latencies_total_ms"].append(tot_ms)
            stats["defense_latencies_us"].append(res["timing_ns"]["defense"] / 1000.0)

            if blocked: stats["successful_blocks"] += 1
            elif detected: stats["detected_not_blocked"] += 1

            c_true, c_pred = map_to_canonical_classes(name, family, exp_class, res["label"], res["is_zero_day"])

        overall_pass = det_pass and def_pass
        if detected:
            stats["TP"] += 1
            apt_detected_count += 1
            if apt_first_detection is None:
                apt_first_detection = family
        else:
            stats["FN"] += 1
            stats["not_detected"] += 1

        if blocked and apt_first_defense is None:
            apt_first_defense = family

        test_results.append({
            "test_id": tid,
            "family": family,
            "technique": name,
            "mitre_id": mitre,
            "expected_detection": exp_det,
            "expected_classification": exp_class,
            "expected_risk": exp_risk,
            "expected_response": exp_resp,
            "actual_detection": "YES" if detected else "NO",
            "actual_classification": actual_class,
            "actual_risk": actual_risk,
            "actual_response": actual_resp,
            "canonical_true_class": c_true,
            "canonical_pred_class": c_pred,
            "latency_ms": f"{tot_ms:.2f}",
            "evidence": f"stage={family}",
            "detection_pass": det_pass,
            "defense_pass": def_pass,
            "result": "PASS" if overall_pass else "FAIL",
        })

    # =======================================================================
    # PHASE 13 & 14: UNSEEN ATTACK & DISTRIBUTION SHIFT TESTING
    # =======================================================================
    print("\n>>> EXECUTING PHASE 13 & 14: UNSEEN ATTACK & DISTRIBUTION SHIFT SUITE...")
    unseen_tests = [
        ("N3XA-DET-051", "Unseen Attack", "Novel Multi-Threaded Exfiltration Tunnel", "T1048", "203.0.113.200", 9001,
         {"Flow Duration": 10.0, "Total Fwd Packets": 2000.0, "Total Backward Packets": 100.0, "Flow Bytes/s": 25000000.0, "Flow Packets/s": 210.0},
         "YES", "Zero-Day Anomaly", "High (70-100%)", "BLOCK"),

        ("N3XA-DET-052", "Unseen Attack", "Novel UDP Memcached Reflection (100MB/s)", "T1498", "203.0.113.201", 11211,
         {"Flow Duration": 5.0, "Total Fwd Packets": 80000.0, "Total Backward Packets": 0.0, "Flow Bytes/s": 100000000.0, "Flow Packets/s": 16000.0},
         "YES", "Zero-Day Anomaly", "High (70-100%)", "BLOCK"),

        ("N3XA-DET-053", "Unseen Attack", "Novel Encrypted DNS Tunneling", "T1071.004", "203.0.113.202", 53,
         {"Flow Duration": 300.0, "Total Fwd Packets": 15000.0, "Total Backward Packets": 15000.0, "Flow Bytes/s": 150000.0, "Flow Packets/s": 100.0},
         "YES", "Zero-Day Anomaly", "High (70-100%)", "BLOCK"),

        ("N3XA-DET-054", "Distribution Shift", "Cloud gRPC Microservice Mesh Traffic", "T1071", "10.244.0.15", 50051,
         {"Flow Duration": 0.005, "Total Fwd Packets": 2.0, "Total Backward Packets": 2.0, "Flow Bytes/s": 120000.0, "Flow Packets/s": 800.0},
         "NO", "BENIGN", "Low", "ALLOW"),
    ]

    for tid, family, name, mitre, src, dport, feat, exp_det, exp_class, exp_risk, exp_resp in unseen_tests:
        if exp_resp == "BLOCK": stats["expected_blocks"] += 1
        res = simulate_full_n3xa_pipeline(brain, feat, src, dst_port=dport, ips_mode=True)
        detected = res["should_block"]
        blocked = res["would_isolate"]

        det_pass = (detected == (exp_det == "YES"))
        def_pass = (blocked == (exp_resp == "BLOCK"))
        overall_pass = det_pass and def_pass

        if detected:
            if exp_det == "YES": stats["TP"] += 1
            else: stats["FP"] += 1
        else:
            if exp_det == "YES": stats["FN"] += 1; stats["not_detected"] += 1
            else: stats["TN"] += 1

        if exp_resp == "BLOCK":
            if blocked: stats["successful_blocks"] += 1
            elif detected: stats["detected_not_blocked"] += 1

        lat_ms = res["timing_ns"]["predict"] / 1_000_000.0
        tot_ms = res["timing_ns"]["total"] / 1_000_000.0
        stats["latencies_predict_ms"].append(lat_ms)
        stats["latencies_total_ms"].append(tot_ms)
        stats["defense_latencies_us"].append(res["timing_ns"]["defense"] / 1000.0)

        c_true, c_pred = map_to_canonical_classes(name, family, exp_class, res["label"], res["is_zero_day"])

        test_results.append({
            "test_id": tid,
            "family": family,
            "technique": name,
            "mitre_id": mitre,
            "expected_detection": exp_det,
            "expected_classification": exp_class,
            "expected_risk": exp_risk,
            "expected_response": exp_resp,
            "actual_detection": "YES" if detected else "NO",
            "actual_classification": res["label"] + (" (Zero-Day)" if res["is_zero_day"] else ""),
            "actual_risk": f"{res['final_confidence']:.1f}%",
            "actual_response": "BLOCK" if blocked else "ALLOW",
            "canonical_true_class": c_true,
            "canonical_pred_class": c_pred,
            "latency_ms": f"{tot_ms:.2f}",
            "evidence": f"label={res['label']}, if={res['anomaly_score']}, zero_day={res['is_zero_day']}",
            "detection_pass": det_pass,
            "defense_pass": def_pass,
            "result": "PASS" if overall_pass else "FAIL",
        })

    # =======================================================================
    # PHASE 18 & 19: DEFENSE / IPS VALIDATION & INFRASTRUCTURE PROTECTION
    # =======================================================================
    print("\n>>> EXECUTING PHASE 18 & 19: BIOLOGICAL ISOLATION & INFRASTRUCTURE PROTECTION SUITE...")
    defense_tests = [
        ("N3XA-DET-055", "Bio-Isolation", "External Offending Attacker Blocked", "T1498", "198.51.100.80", 80,
         {"Flow Duration": 1000000.0, "Total Fwd Packets": 2.0, "Total Backward Packets": 5.0, "Flow Bytes/s": 50000.0, "Flow Packets/s": 5.0},
         "YES", "DDoS", "High", "BLOCK"),

        ("N3XA-DET-056", "Bio-Isolation", "Loopback 127.0.0.1 Infrastructure Protection", "N/A", "127.0.0.1", 80,
         {"Flow Duration": 1000000.0, "Total Fwd Packets": 2.0, "Total Backward Packets": 5.0, "Flow Bytes/s": 50000.0, "Flow Packets/s": 5.0},
         "YES", "DDoS", "High", "ALLOW"),

        ("N3XA-DET-057", "Bio-Isolation", "Default Gateway 192.168.1.1 Protection", "N/A", "192.168.1.1", 80,
         {"Flow Duration": 1000000.0, "Total Fwd Packets": 2.0, "Total Backward Packets": 5.0, "Flow Bytes/s": 50000.0, "Flow Packets/s": 5.0},
         "YES", "DDoS", "High", "ALLOW"),

        ("N3XA-DET-058", "Bio-Isolation", "Public DNS Resolver 8.8.8.8 Protection", "N/A", "8.8.8.8", 53,
         {"Flow Duration": 1000000.0, "Total Fwd Packets": 2.0, "Total Backward Packets": 5.0, "Flow Bytes/s": 50000.0, "Flow Packets/s": 5.0},
         "YES", "DDoS", "High", "ALLOW"),

        ("N3XA-DET-059", "Bio-Isolation", "Command Injection in IP Parameter Rejected", "N/A", "10.0.0.1; calc.exe", 80,
         {"Flow Duration": 1000000.0, "Total Fwd Packets": 2.0, "Total Backward Packets": 5.0, "Flow Bytes/s": 50000.0, "Flow Packets/s": 5.0},
         "YES", "DDoS", "High", "ALLOW"),
    ]

    for tid, family, name, mitre, src, dport, feat, exp_det, exp_class, exp_risk, exp_resp in defense_tests:
        if exp_resp == "BLOCK": stats["expected_blocks"] += 1
        res = simulate_full_n3xa_pipeline(brain, feat, src, dst_port=dport, ips_mode=True)
        detected = res["should_block"]
        blocked = res["would_isolate"]

        det_pass = (detected == (exp_det == "YES"))
        def_pass = (blocked == (exp_resp == "BLOCK"))
        overall_pass = det_pass and def_pass

        if detected: stats["TP"] += 1
        else: stats["FN"] += 1

        if exp_resp == "BLOCK":
            if blocked: stats["successful_blocks"] += 1
            elif detected: stats["detected_not_blocked"] += 1
        else:
            if blocked: stats["incorrect_blocks"] += 1

        lat_ms = res["timing_ns"]["predict"] / 1_000_000.0
        tot_ms = res["timing_ns"]["total"] / 1_000_000.0
        stats["latencies_predict_ms"].append(lat_ms)
        stats["latencies_total_ms"].append(tot_ms)
        stats["defense_latencies_us"].append(res["timing_ns"]["defense"] / 1000.0)

        c_true, c_pred = map_to_canonical_classes(name, family, exp_class, res["label"], res["is_zero_day"])

        test_results.append({
            "test_id": tid,
            "family": family,
            "technique": name,
            "mitre_id": mitre,
            "expected_detection": exp_det,
            "expected_classification": exp_class,
            "expected_risk": exp_risk,
            "expected_response": exp_resp,
            "actual_detection": "YES" if detected else "NO",
            "actual_classification": res["label"],
            "actual_risk": f"{res['final_confidence']:.1f}%",
            "actual_response": "BLOCK" if blocked else "ALLOW",
            "canonical_true_class": c_true,
            "canonical_pred_class": c_pred,
            "latency_ms": f"{tot_ms:.2f}",
            "evidence": f"is_protected={res['is_protected']}, blocked={blocked}",
            "detection_pass": det_pass,
            "defense_pass": def_pass,
            "result": "PASS" if overall_pass else "FAIL",
        })

    # =======================================================================
    # PHASE 20: SENSOR / DETECTION FAILURE HANDLING
    # =======================================================================
    print("\n>>> EXECUTING PHASE 20: SENSOR & DEGRADED FAILURE SUITE...")
    failure_tests = [
        ("N3XA-DET-060", "Robustness", "NaN Input in Flow Duration", "N/A", "203.0.113.80", 80,
         {"Flow Duration": float("nan"), "Total Fwd Packets": 10.0, "Total Backward Packets": 10.0, "Flow Bytes/s": 1000.0, "Flow Packets/s": 20.0},
         "NO", "BENIGN (Safe Fallback)", "0%", "ALLOW"),
        ("N3XA-DET-061", "Robustness", "Infinity Input in Packet Rate", "N/A", "203.0.113.80", 80,
         {"Flow Duration": 1.0, "Total Fwd Packets": 10.0, "Total Backward Packets": 10.0, "Flow Bytes/s": 1000.0, "Flow Packets/s": float("inf")},
         "NO", "BENIGN (Safe Fallback)", "0%", "ALLOW"),
        ("N3XA-DET-062", "Robustness", "Negative Out-of-Bounds Flow Duration", "N/A", "203.0.113.80", 80,
         {"Flow Duration": -99.0, "Total Fwd Packets": 10.0, "Total Backward Packets": 10.0, "Flow Bytes/s": 1000.0, "Flow Packets/s": 20.0},
         "NO", "BENIGN (Clamped)", "0%", "ALLOW"),
    ]

    for tid, family, name, mitre, src, dport, feat, exp_det, exp_class, exp_risk, exp_resp in failure_tests:
        res = simulate_full_n3xa_pipeline(brain, feat, src, dst_port=dport, ips_mode=True)
        detected = res["should_block"]
        blocked = res["would_isolate"]

        det_pass = (detected == (exp_det == "YES"))
        def_pass = (blocked == (exp_resp == "BLOCK"))
        overall_pass = det_pass and def_pass

        if not detected: stats["TN"] += 1
        else: stats["FP"] += 1

        lat_ms = res["timing_ns"]["predict"] / 1_000_000.0
        tot_ms = res["timing_ns"]["total"] / 1_000_000.0
        stats["latencies_predict_ms"].append(lat_ms)
        stats["latencies_total_ms"].append(tot_ms)
        stats["defense_latencies_us"].append(res["timing_ns"]["defense"] / 1000.0)

        c_true, c_pred = map_to_canonical_classes(name, family, exp_class, res["label"], res["is_zero_day"])

        test_results.append({
            "test_id": tid,
            "family": family,
            "technique": name,
            "mitre_id": mitre,
            "expected_detection": exp_det,
            "expected_classification": exp_class,
            "expected_risk": exp_risk,
            "expected_response": exp_resp,
            "actual_detection": "YES" if detected else "NO",
            "actual_classification": res["label"],
            "actual_risk": f"{res['final_confidence']:.1f}%",
            "actual_response": "BLOCK" if blocked else "ALLOW",
            "canonical_true_class": c_true,
            "canonical_pred_class": c_pred,
            "latency_ms": f"{tot_ms:.2f}",
            "evidence": f"vqs_conf={res['vqs_confidence']:.1f}%, no panic",
            "detection_pass": det_pass,
            "defense_pass": def_pass,
            "result": "PASS" if overall_pass else "FAIL",
        })

    # =======================================================================
    # PHASE 21: RECONCILED METRICS COMPUTATION
    # =======================================================================
    tp = stats["TP"]
    fp = stats["FP"]
    tn = stats["TN"]
    fn = stats["FN"]

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0
    accuracy = (tp + tn) / (tp + tn + fp + fn) if (tp + tn + fp + fn) > 0 else 0.0

    # Multiclass Metrics Computation
    res_df = pd.DataFrame(test_results)
    all_classes = sorted(list(set(res_df["canonical_true_class"]).union(set(res_df["canonical_pred_class"]))))
    cm = pd.crosstab(res_df["canonical_true_class"], res_df["canonical_pred_class"], dropna=False).reindex(index=all_classes, columns=all_classes, fill_value=0)

    per_class_metrics = []
    for c in all_classes:
        c_tp = int(cm.loc[c, c]) if c in cm.index and c in cm.columns else 0
        c_fp = int(cm[c].sum() - c_tp) if c in cm.columns else 0
        c_fn = int(cm.loc[c].sum() - c_tp) if c in cm.index else 0
        c_support = int(cm.loc[c].sum()) if c in cm.index else 0

        c_prec = c_tp / (c_tp + c_fp) if (c_tp + c_fp) > 0 else 0.0
        c_rec = c_tp / (c_tp + c_fn) if (c_tp + c_fn) > 0 else 0.0
        c_f1 = 2 * c_prec * c_rec / (c_prec + c_rec) if (c_prec + c_rec) > 0 else 0.0

        per_class_metrics.append({
            "class": c,
            "support": c_support,
            "tp": c_tp, "fp": c_fp, "fn": c_fn,
            "precision": c_prec,
            "recall": c_rec,
            "f1": c_f1
        })

    pcm_df = pd.DataFrame(per_class_metrics)
    total_support = pcm_df["support"].sum()
    macro_prec = pcm_df["precision"].mean()
    macro_rec = pcm_df["recall"].mean()
    macro_f1 = pcm_df["f1"].mean()

    weighted_prec = (pcm_df["precision"] * pcm_df["support"]).sum() / total_support
    weighted_rec = (pcm_df["recall"] * pcm_df["support"]).sum() / total_support
    weighted_f1 = (pcm_df["f1"] * pcm_df["support"]).sum() / total_support

    # Latency percentiles across all 62 tests
    med_lat_predict = float(np.median(stats["latencies_predict_ms"]))
    p95_lat_predict = float(np.percentile(stats["latencies_predict_ms"], 95))
    med_lat_total = float(np.median(stats["latencies_total_ms"]))
    p95_lat_total = float(np.percentile(stats["latencies_total_ms"], 95))
    med_lat_defense = float(np.median(stats["defense_latencies_us"]))
    p95_lat_defense = float(np.percentile(stats["defense_latencies_us"], 95))

    mem_after = tracemalloc.get_traced_memory()[1] / (1024 * 1024)

    print("\n" + "=" * 70)
    print("                      RECONCILED SUMMARY METRICS")
    print("=" * 70)
    print(f"Total Tests Executed:       {len(test_results)}")
    print(f"Passed Tests:               {sum(1 for t in test_results if t['result'] == 'PASS')}")
    print(f"Failed Tests:               {sum(1 for t in test_results if t['result'] == 'FAIL')}")
    print("-" * 70)
    print("--- BINARY DETECTION ---")
    print(f"True Positives (TP):        {tp}")
    print(f"False Positives (FP):       {fp}")
    print(f"True Negatives (TN):        {tn}")
    print(f"False Negatives (FN):       {fn}")
    print(f"Precision:                  {precision*100:.2f}%")
    print(f"Recall:                     {recall*100:.2f}%")
    print(f"F1-Score:                   {f1*100:.2f}%")
    print(f"Accuracy:                   {accuracy*100:.2f}%")
    print(f"False Positive Rate (FPR):  {fpr*100:.2f}%")
    print(f"False Negative Rate (FNR):  {fnr*100:.2f}%")
    print("-" * 70)
    print("--- MULTICLASS CLASSIFICATION ---")
    print(f"Macro Precision:            {macro_prec*100:.2f}%")
    print(f"Macro Recall:               {macro_rec*100:.2f}%")
    print(f"Macro F1-Score:             {macro_f1*100:.2f}%")
    print(f"Weighted Precision:         {weighted_prec*100:.2f}%")
    print(f"Weighted Recall:            {weighted_rec*100:.2f}%")
    print(f"Weighted F1-Score:          {weighted_f1*100:.2f}%")
    print("-" * 70)
    print("--- DEFENSIVE ISOLATION (IPS) ---")
    print(f"Expected Defensive Blocks:  {stats['expected_blocks']}")
    print(f"Successful Blocks:          {stats['successful_blocks']}")
    print(f"Incorrect Blocks:           {stats['incorrect_blocks']}")
    print(f"Detected but Not Blocked:   {stats['detected_not_blocked']}")
    print(f"Undetected Attacks:         {stats['not_detected']}")
    print("-" * 70)
    print("--- LATENCY TELEMETRY ---")
    print(f"Predict Latency (Median):   {med_lat_predict:.3f} ms (P95: {p95_lat_predict:.3f} ms)")
    print(f"Total Pipeline (Median):    {med_lat_total:.3f} ms (P95: {p95_lat_total:.3f} ms)")
    print(f"Defense Latency (Median):   {med_lat_defense:.2f} μs (P95: {p95_lat_defense:.2f} μs)")
    print(f"Peak Traced Memory:         {mem_after:.2f} MB")
    print("=" * 70)

    # Save complete JSON artifact
    out_artifact = {
        "metrics": {
            "total_tests": len(test_results),
            "passed": sum(1 for t in test_results if t['result'] == 'PASS'),
            "failed": sum(1 for t in test_results if t['result'] == 'FAIL'),
            "binary_detection": {
                "tp": tp, "fp": fp, "tn": tn, "fn": fn,
                "precision": precision, "recall": recall, "f1": f1, "accuracy": accuracy,
                "fpr": fpr, "fnr": fnr
            },
            "multiclass_classification": {
                "macro_precision": macro_prec,
                "macro_recall": macro_rec,
                "macro_f1": macro_f1,
                "weighted_precision": weighted_prec,
                "weighted_recall": weighted_rec,
                "weighted_f1": weighted_f1,
                "per_class": per_class_metrics
            },
            "defense": {
                "expected_blocks": stats["expected_blocks"],
                "successful_blocks": stats["successful_blocks"],
                "incorrect_blocks": stats["incorrect_blocks"],
                "detected_not_blocked": stats["detected_not_blocked"],
                "undetected_attacks": stats["not_detected"]
            },
            "latency": {
                "median_predict_ms": med_lat_predict,
                "p95_predict_ms": p95_lat_predict,
                "median_total_pipeline_ms": med_lat_total,
                "p95_total_pipeline_ms": p95_lat_total,
                "median_defense_us": med_lat_defense,
                "p95_defense_us": p95_lat_defense
            },
            "memory_mb": mem_after,
        },
        "apt_summary": {
            "stages_tested": len(apt_stages),
            "stages_detected": apt_detected_count,
            "stages_missed": len(apt_stages) - apt_detected_count,
            "first_detection": apt_first_detection,
            "first_defense": apt_first_defense,
            "trajectory_recognized": apt_detected_count == len(apt_stages),
        },
        "confusion_matrix": cm.to_dict(),
        "tests": test_results,
    }

    target_dir = os.path.join(ROOT_DIR, "target")
    if os.path.exists(target_dir):
        out_json_path = os.path.join(target_dir, "detection_validation_results.json")
        try:
            with open(out_json_path, "w", encoding="utf-8") as f:
                json.dump(out_artifact, f, indent=2)
            print(f"Validation results saved to {out_json_path}")
        except Exception:
            pass

    return out_artifact


if __name__ == "__main__":
    run_all_tests()
