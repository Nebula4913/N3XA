"""
Regression Test Suite for N3XA Feature Pipeline

Validates:
1. Duration conversion (zero, sub-second, 1s, multi-second, long-duration)
2. Derived rates (Flow Bytes/s, Flow Packets/s) preservation
3. Model input canonicalization and invariance across representation units
4. Boundary behavior (missing features, NaN, Inf, negative out-of-bounds)
"""

import os
import sys
import math
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "python")))
from brain import N3xaBrain, canonicalize_features_for_model


class TestFeaturePipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.brain = N3xaBrain()

    # ---------------------------------------------------------
    # 1. DURATION CONVERSIONS
    # ---------------------------------------------------------
    def test_zero_duration_handling(self):
        """Zero duration should be clamped to minimum 1.0 microsecond."""
        raw = {"Flow Duration": 0.0, "Total Fwd Packets": 1.0, "Total Backward Packets": 0.0, "Flow Bytes/s": 0.0, "Flow Packets/s": 0.0}
        canon = canonicalize_features_for_model(raw)
        self.assertEqual(canon["Flow Duration"], 1.0)

    def test_negative_duration_handling(self):
        """Negative duration (clock drift) should be clamped to 1.0 microsecond."""
        raw = {"Flow Duration": -5.0, "Total Fwd Packets": 1.0, "Total Backward Packets": 0.0, "Flow Bytes/s": 0.0, "Flow Packets/s": 0.0}
        canon = canonicalize_features_for_model(raw)
        self.assertEqual(canon["Flow Duration"], 1.0)

    def test_sub_second_duration_conversion(self):
        """Sub-second flow (0.05s = 50ms) must convert to 50,000 microseconds."""
        raw = {"Flow Duration": 0.05, "Total Fwd Packets": 10.0, "Total Backward Packets": 5.0, "Flow Bytes/s": 1000.0, "Flow Packets/s": 150.0}
        canon = canonicalize_features_for_model(raw)
        self.assertAlmostEqual(canon["Flow Duration"], 50_000.0, places=1)

    def test_one_second_duration_conversion(self):
        """1-second flow (1.0s) must convert to 1,000,000 microseconds."""
        raw = {"Flow Duration": 1.0, "Total Fwd Packets": 20.0, "Total Backward Packets": 10.0, "Flow Bytes/s": 2000.0, "Flow Packets/s": 30.0}
        canon = canonicalize_features_for_model(raw)
        self.assertAlmostEqual(canon["Flow Duration"], 1_000_000.0, places=1)

    def test_multi_second_duration_conversion(self):
        """Multi-second flow (30.0s) must convert to 30,000,000 microseconds."""
        raw = {"Flow Duration": 30.0, "Total Fwd Packets": 200.0, "Total Backward Packets": 150.0, "Flow Bytes/s": 80000.0, "Flow Packets/s": 11.6}
        canon = canonicalize_features_for_model(raw)
        self.assertAlmostEqual(canon["Flow Duration"], 30_000_000.0, places=1)

    def test_long_duration_conversion(self):
        """Long duration flow (3600.0s = 1 hour) must convert to 3,600,000,000 microseconds."""
        raw = {"Flow Duration": 3600.0, "Total Fwd Packets": 500.0, "Total Backward Packets": 500.0, "Flow Bytes/s": 100.0, "Flow Packets/s": 0.27}
        canon = canonicalize_features_for_model(raw)
        self.assertAlmostEqual(canon["Flow Duration"], 3_600_000_000.0, places=1)

    def test_legacy_microsecond_preservation(self):
        """Pre-converted microsecond values (e.g. from dataset replay >= 10,000 us) must be preserved."""
        raw = {"Flow Duration": 30_000_000.0, "Total Fwd Packets": 200.0, "Total Backward Packets": 150.0, "Flow Bytes/s": 80000.0, "Flow Packets/s": 11.6}
        canon = canonicalize_features_for_model(raw)
        self.assertEqual(canon["Flow Duration"], 30_000_000.0)

    # ---------------------------------------------------------
    # 2. DERIVED RATE PRESERVATION
    # ---------------------------------------------------------
    def test_derived_rates_preserved(self):
        """Flow Bytes/s and Flow Packets/s are per-second rates in both live and model pipelines."""
        raw = {
            "Flow Duration": 2.5,
            "Total Fwd Packets": 100.0,
            "Total Backward Packets": 50.0,
            "Flow Bytes/s": 45678.9,
            "Flow Packets/s": 60.0
        }
        canon = canonicalize_features_for_model(raw)
        self.assertEqual(canon["Flow Bytes/s"], 45678.9)
        self.assertEqual(canon["Flow Packets/s"], 60.0)
        self.assertEqual(canon["Total Fwd Packets"], 100.0)
        self.assertEqual(canon["Total Backward Packets"], 50.0)

    # ---------------------------------------------------------
    # 3. BOUNDARY & ROBUSTNESS BEHAVIOR
    # ---------------------------------------------------------
    def test_missing_features_default_safely(self):
        """Missing features in dictionary must default to 0.0 (or 1.0 us duration)."""
        raw = {}
        canon = canonicalize_features_for_model(raw)
        self.assertEqual(canon["Flow Duration"], 1.0)
        self.assertEqual(canon["Total Fwd Packets"], 0.0)
        self.assertEqual(canon["Total Backward Packets"], 0.0)
        self.assertEqual(canon["Flow Bytes/s"], 0.0)
        self.assertEqual(canon["Flow Packets/s"], 0.0)

    def test_nan_features_sanitized(self):
        """NaN values must be safely sanitized to finite defaults."""
        raw = {
            "Flow Duration": float("nan"),
            "Total Fwd Packets": float("nan"),
            "Total Backward Packets": 10.0,
            "Flow Bytes/s": float("nan"),
            "Flow Packets/s": 5.0
        }
        canon = canonicalize_features_for_model(raw)
        self.assertEqual(canon["Flow Duration"], 1.0)
        self.assertEqual(canon["Total Fwd Packets"], 0.0)
        self.assertEqual(canon["Total Backward Packets"], 10.0)
        self.assertEqual(canon["Flow Bytes/s"], 0.0)
        self.assertEqual(canon["Flow Packets/s"], 5.0)

    def test_infinity_features_sanitized(self):
        """Infinity values must be safely clamped."""
        raw = {
            "Flow Duration": float("inf"),
            "Total Fwd Packets": 1.0,
            "Total Backward Packets": 0.0,
            "Flow Bytes/s": float("inf"),
            "Flow Packets/s": 1000.0
        }
        canon = canonicalize_features_for_model(raw)
        self.assertEqual(canon["Flow Duration"], 1.0)
        self.assertEqual(canon["Flow Bytes/s"], 0.0)

    # ---------------------------------------------------------
    # 4. MODEL INGESTION & PREDICTION EQUIVALENCE
    # ---------------------------------------------------------
    def test_prediction_equivalence_seconds_vs_microseconds(self):
        """Predictions must be identical whether live flows are supplied in seconds or microseconds."""
        test_flows = [
            # Legitimate web traffic
            {"Flow Duration": 1.2, "Total Fwd Packets": 10.0, "Total Backward Packets": 25.0, "Flow Bytes/s": 45000.0, "Flow Packets/s": 29.1},
            # SSH Patator
            {"Flow Duration": 5.0, "Total Fwd Packets": 20.0, "Total Backward Packets": 30.0, "Flow Bytes/s": 100.0, "Flow Packets/s": 5.0},
            # DDoS variant
            {"Flow Duration": 10.0, "Total Fwd Packets": 2.0, "Total Backward Packets": 8.0, "Flow Bytes/s": 50000.0, "Flow Packets/s": 10000.0},
            # High bandwidth C2
            {"Flow Duration": 30.0, "Total Fwd Packets": 200.0, "Total Backward Packets": 150.0, "Flow Bytes/s": 80000.0, "Flow Packets/s": 11.6},
        ]

        for flow_s in test_flows:
            flow_us = dict(flow_s)
            flow_us["Flow Duration"] = flow_s["Flow Duration"] * 1_000_000.0

            res_s = self.brain.predict(flow_s)
            res_us = self.brain.predict(flow_us)

            self.assertEqual(res_s["label"], res_us["label"], f"Mismatch for flow {flow_s}")
            self.assertAlmostEqual(res_s["confidence"], res_us["confidence"], places=4)
            self.assertEqual(res_s["anomaly_score"], res_us["anomaly_score"])


if __name__ == "__main__":
    unittest.main()
