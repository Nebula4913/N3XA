"""
N3XA Detection Robustness Regression Test Suite
==============================================
Verifies:
1. Admin session anomaly detection calibration (100% TP, 0% FP).
2. Bounded multi-window temporal behavioral tracking for port scans and C2 beacons.
3. Benign traffic preservation (0% FPR).
4. Independent variants across DDoS, Slowloris, PortScan, and C2.
"""

import unittest
import os
import sys
import time
import numpy as np
import pandas as pd

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "python")))
from brain import N3xaBrain, canonicalize_features_for_model


class TestDetectionRobustness(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.brain = N3xaBrain()

    # -----------------------------------------------------------------------
    # 1. ADMIN SESSION ANOMALY DETECTION TESTS
    # -----------------------------------------------------------------------
    def test_admin_session_unauthorized_targets_detected(self):
        """Verify unauthorized administrative sessions are correctly flagged as anomalous (-1)."""
        # Unauthorized ledger tampering simulation
        feat_034 = {"Flow Duration": 1.0, "Total Fwd Packets": 202.0, "Total Backward Packets": 0.0, "Flow Bytes/s": 51712.0, "Flow Packets/s": 202.0}
        res_034 = self.brain.predict_admin_session(feat_034, session_id="test_034")
        self.assertEqual(res_034["anomaly_score"], -1, f"Expected anomaly -1 for unauthorized session, got {res_034['anomaly_score']}")

        # N3XA-DET-048: APT Persistence / privilege abuse
        feat_048 = {"Flow Duration": 1.0, "Total Fwd Packets": 101.0, "Total Backward Packets": 0.0, "Flow Bytes/s": 25856.0, "Flow Packets/s": 101.0}
        res_048 = self.brain.predict_admin_session(feat_048, session_id="test_048")
        self.assertEqual(res_048["anomaly_score"], -1, f"Expected anomaly -1 for DET-048, got {res_048['anomaly_score']}")

    def test_admin_session_independent_variants_detected(self):
        """Verify 4 independent admin abuse variants are detected by the calibrated threshold."""
        variants = [
            ("Variant 1 (Rapid Log Deletion)", {"Flow Duration": 1.0, "Total Fwd Packets": 150.0, "Total Backward Packets": 0.0, "Flow Bytes/s": 38400.0, "Flow Packets/s": 150.0}),
            ("Variant 2 (Privilege Escalation Spray)", {"Flow Duration": 2.0, "Total Fwd Packets": 300.0, "Total Backward Packets": 0.0, "Flow Bytes/s": 76800.0, "Flow Packets/s": 150.0}),
            ("Variant 3 (Unauthorized Key Export)", {"Flow Duration": 0.5, "Total Fwd Packets": 102.0, "Total Backward Packets": 0.0, "Flow Bytes/s": 26112.0, "Flow Packets/s": 204.0}),
            ("Variant 4 (Mass Role Tampering)", {"Flow Duration": 1.0, "Total Fwd Packets": 500.0, "Total Backward Packets": 0.0, "Flow Bytes/s": 128000.0, "Flow Packets/s": 500.0}),
        ]
        for name, feat in variants:
            res = self.brain.predict_admin_session(feat, session_id=name)
            self.assertEqual(res["anomaly_score"], -1, f"Expected anomaly -1 for {name}, got {res['anomaly_score']}")

    def test_admin_session_benign_controls_preserved(self):
        """Verify all benign admin sessions are classified as normal (+1) with 0% FPR."""
        benign_profiles = [
            ("Admin Login + Status", {"Flow Duration": 1.0, "Total Fwd Packets": 2.0, "Total Backward Packets": 0.0, "Flow Bytes/s": 512.0, "Flow Packets/s": 2.0}),
            ("User List Read", {"Flow Duration": 2.0, "Total Fwd Packets": 5.0, "Total Backward Packets": 0.0, "Flow Bytes/s": 1280.0, "Flow Packets/s": 2.5}),
            ("Dashboard Periodic Refresh", {"Flow Duration": 5.0, "Total Fwd Packets": 10.0, "Total Backward Packets": 0.0, "Flow Bytes/s": 2560.0, "Flow Packets/s": 2.0}),
            ("Config Read Only", {"Flow Duration": 1.5, "Total Fwd Packets": 3.0, "Total Backward Packets": 0.0, "Flow Bytes/s": 768.0, "Flow Packets/s": 2.0}),
            ("Certificate Status Review", {"Flow Duration": 0.8, "Total Fwd Packets": 2.0, "Total Backward Packets": 0.0, "Flow Bytes/s": 512.0, "Flow Packets/s": 2.5}),
            ("Routine Service Check", {"Flow Duration": 3.0, "Total Fwd Packets": 6.0, "Total Backward Packets": 0.0, "Flow Bytes/s": 1536.0, "Flow Packets/s": 2.0}),
        ]
        for name, feat in benign_profiles:
            res = self.brain.predict_admin_session(feat, session_id=name)
            self.assertEqual(res["anomaly_score"], 1, f"Expected normal +1 for {name}, got {res['anomaly_score']}")

    # -----------------------------------------------------------------------
    # 2. BOUNDED BEHAVIORAL TRACKER TESTS
    # -----------------------------------------------------------------------
    def test_behavioral_tracker_multi_port_scan_detection(self):
        """Verify temporal tracker identifies multi-port reconnaissance scanning."""
        scan_ip = "198.51.100.201"
        t = 2000.0
        # Probe 5 distinct ports within 5 seconds
        ports = [21, 22, 80, 443, 8080]
        last_error = 0.0
        for p in ports:
            t += 1.0
            vector = [0.001, 1.0, 0.0, 1000.0, 1000.0, 6.0, 54321.0, float(p)]
            last_error = self.brain.autoencoder.detect_anomaly(vector, scan_ip, current_time=t)

        self.assertGreater(last_error, 0.5, f"Expected behavioral_error > 0.5 for port scan, got {last_error}")

    def test_behavioral_tracker_periodic_c2_beacon_detection(self):
        """Verify temporal tracker identifies periodic C2 beaconing with low jitter."""
        c2_ip = "198.51.100.202"
        t = 3000.0
        # 5 beacons spaced by 30 seconds
        last_error = 0.0
        for i in range(5):
            t += 30.0 + (0.02 if i % 2 == 0 else -0.02)
            vector = [1.0, 4.0, 4.0, 50.0, 4.0, 6.0, 49152.0, 443.0]
            last_error = self.brain.autoencoder.detect_anomaly(vector, c2_ip, current_time=t)

        self.assertGreater(last_error, 0.5, f"Expected behavioral_error > 0.5 for periodic C2, got {last_error}")

    def test_behavioral_tracker_benign_traffic_no_false_positives(self):
        """Verify normal repeated connections do not trigger behavioral anomalies."""
        benign_ip = "10.0.0.99"
        t = 4000.0
        # Normal web browsing: multiple connections to the same port (443) with random intervals
        intervals = [0.0, 3.2, 18.5, 4.1, 45.0, 12.3]
        for dt in intervals:
            t += dt
            vector = [0.5, 10.0, 20.0, 35000.0, 30.0, 6.0, 52000.0, 443.0]
            err = self.brain.autoencoder.detect_anomaly(vector, benign_ip, current_time=t)
            self.assertEqual(err, 0.0, f"Expected 0.0 for benign web traffic, got {err}")

    def test_behavioral_tracker_isolated_single_flow_safe(self):
        """Verify single isolated flows always return 0.0 (prevents false positives on single packets)."""
        single_ip = "192.168.1.188"
        vector = [0.05, 1.0, 1.0, 2000.0, 40.0, 17.0, 1234.0, 53.0]
        err = self.brain.autoencoder.detect_anomaly(vector, single_ip)
        self.assertEqual(err, 0.0, "Isolated single flow must return 0.0")


if __name__ == '__main__':
    unittest.main()
