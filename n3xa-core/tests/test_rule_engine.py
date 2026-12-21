"""
N3XA v1.0.1 Declarative Rule Engine & Integrity Regression Suite
================================================================
Tests schema validation, safety control invariants, signature/SHA-256 integrity,
four-state verdict resolution, missing telemetry semantics, explainability
separation (deterministic rules vs ML), malformed inputs, and atomic reloads.
"""

import copy
import hashlib
import json
import os
import shutil
import sys
import tempfile
import threading
import tomllib
import unittest

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
PYTHON_DIR = os.path.join(ROOT_DIR, "python")
sys.path.insert(0, PYTHON_DIR)
sys.path.insert(0, ROOT_DIR)

from brain import N3xaBrain
from rule_engine import (
    EXPECTED_DEFAULT_RULES_SHA256,
    MANDATORY_PROTECTED_IDS,
    RuleEngine,
    RuleValidationError,
    validate_ruleset_dict,
)


def _load_default_toml_dict():
    path = os.path.join(ROOT_DIR, "rules", "default_rules.toml")
    with open(path, "rb") as f:
        raw = f.read()
    return raw, tomllib.loads(raw.decode("utf-8"))


class TestRuleEngineValidationAndIntegrity(unittest.TestCase):
    def test_default_ruleset_integrity_and_rule_categories(self):
        engine = RuleEngine()
        self.assertEqual(engine.sha256, EXPECTED_DEFAULT_RULES_SHA256)
        cats = {r["category"] for r in engine.config["rules"]}
        self.assertEqual(cats, {"protocol", "behavioral", "statistical", "ml", "safety"})
        prot_ids = {r["id"] for r in engine.config["rules"] if r.get("protected")}
        self.assertTrue(MANDATORY_PROTECTED_IDS.issubset(prot_ids))

    def test_rejects_unsupported_schema_version(self):
        _, cfg = _load_default_toml_dict()
        cfg["schema_version"] = "9.9"
        with self.assertRaises(RuleValidationError):
            validate_ruleset_dict(cfg)

    def test_rejects_duplicate_rule_ids(self):
        _, cfg = _load_default_toml_dict()
        dup = copy.deepcopy(cfg["rules"][0])
        cfg["rules"].append(dup)
        with self.assertRaises(RuleValidationError):
            validate_ruleset_dict(cfg)

    def test_rejects_code_injection_unknown_field_and_nan(self):
        _, cfg = _load_default_toml_dict()
        bad_field = copy.deepcopy(cfg)
        bad_field["rules"][0]["conditions_all"][0]["field"] = "__import__('os').system('id')"
        with self.assertRaises(RuleValidationError):
            validate_ruleset_dict(bad_field)

        bad_op = copy.deepcopy(cfg)
        bad_op["rules"][0]["conditions_all"][0]["op"] = "eval"
        with self.assertRaises(RuleValidationError):
            validate_ruleset_dict(bad_op)

        bad_val = copy.deepcopy(cfg)
        bad_val["rules"][0]["conditions_all"][0]["value"] = "float('inf')"
        with self.assertRaises(RuleValidationError):
            validate_ruleset_dict(bad_val)

        bad_nan = copy.deepcopy(cfg)
        bad_nan["rules"][0]["conditions_all"][0]["value"] = float("nan")
        with self.assertRaises(RuleValidationError):
            validate_ruleset_dict(bad_nan)

        extra_key = copy.deepcopy(cfg)
        extra_key["rules"][0]["conditions_all"][0]["shell_cmd"] = "rm -rf /"
        with self.assertRaises(RuleValidationError):
            validate_ruleset_dict(extra_key)

    def test_rejects_safety_control_override_or_deletion(self):
        _, cfg = _load_default_toml_dict()

        # Disable protected rule -> rejected
        disabled = copy.deepcopy(cfg)
        for r in disabled["rules"]:
            if r["id"] == "SAFE-INFRA-LOOPBACK-001":
                r["enabled"] = False
        with self.assertRaises(RuleValidationError):
            validate_ruleset_dict(disabled)

        # Unprotect protected rule -> rejected
        unprot = copy.deepcopy(cfg)
        for r in unprot["rules"]:
            if r["id"] == "ML-SAFEGUARD-DOWNSTREAM-004":
                r["protected"] = False
        with self.assertRaises(RuleValidationError):
            validate_ruleset_dict(unprot)

        # Change safety rule verdict away from allowlist -> rejected
        wrong_verdict = copy.deepcopy(cfg)
        for r in wrong_verdict["rules"]:
            if r["id"] == "SAFE-INFRA-GATEWAY-003":
                r["verdict_effect"] = "malicious"
        with self.assertRaises(RuleValidationError):
            validate_ruleset_dict(wrong_verdict)

        # Delete mandatory safety rule -> rejected
        deleted = copy.deepcopy(cfg)
        deleted["rules"] = [r for r in deleted["rules"] if r["id"] != "SAFE-INFRA-DNS-CUSTOM-004"]
        with self.assertRaises(RuleValidationError):
            validate_ruleset_dict(deleted)

    def test_tampered_ruleset_fails_closed_on_reload(self):
        from rule_engine import _load_native_n3xa_core

        raw, _ = _load_default_toml_dict()
        tmp_dir = tempfile.mkdtemp(prefix="n3xa_rule_mldsa_")
        os.chmod(tmp_dir, 0o700)
        old_env = os.environ.get("N3XA_ENV")
        old_req = os.environ.get("N3XA_REQUIRE_SIGNED_RULES")
        old_kd = os.environ.get("N3XA_KEY_DIR")
        try:
            os.environ["N3XA_ENV"] = "development"
            os.environ.pop("N3XA_KEY_PASSPHRASE", None)
            native = _load_native_n3xa_core()

            # Initialize isolated primary keystore ledger and second rogue keystore ledger
            key_dir_a = os.path.join(tmp_dir, "ks_a")
            os.makedirs(key_dir_a, mode=0o700)
            os.chmod(key_dir_a, 0o700)
            ledger_a = native.MerkleTreeLedger(os.path.join(key_dir_a, "ledger.log"))

            key_dir_b = os.path.join(tmp_dir, "ks_b")
            os.makedirs(key_dir_b, mode=0o700)
            os.chmod(key_dir_b, 0o700)
            ledger_b = native.MerkleTreeLedger(os.path.join(key_dir_b, "ledger.log"))

            rules_p = os.path.join(tmp_dir, "rules.toml")
            with open(rules_p, "wb") as f:
                f.write(raw)
            engine = RuleEngine(rules_path=rules_p, verify_integrity=True, key_dir=key_dir_a)
            self.assertEqual(engine.config["ruleset_version"], "1.0.1")

            # Prepare valid v1.0.2 update and CRLF v1.0.1 backup for rollback
            v1_crlf = os.path.join(tmp_dir, "rules_v1_crlf.toml")
            with open(v1_crlf, "wb") as f:
                f.write(raw.replace(b"\n", b"\r\n"))
            ledger_a.sign_ruleset(v1_crlf)

            v2_text = raw.decode("utf-8").replace('ruleset_version = "1.0.1"', 'ruleset_version = "1.0.2"')
            with open(rules_p, "w", encoding="utf-8") as f:
                f.write(v2_text)

            # 1. Missing signature -> rejected
            with self.assertRaises(RuleValidationError):
                engine.reload()
            self.assertEqual(engine.config["ruleset_version"], "1.0.1")

            # 2. Hash-only fake .sig.json MUST NEVER bypass signature verification (AUD-V101R-001)
            fake_digest = hashlib.sha256(v2_text.encode("utf-8")).hexdigest()
            with open(rules_p + ".sig.json", "w", encoding="utf-8") as sf:
                json.dump({"ruleset_sha256": fake_digest}, sf)
            with self.assertRaises(RuleValidationError):
                engine.reload()

            # 3. Valid ML-DSA-65 signature succeeds
            bundle_v2 = json.loads(ledger_a.sign_ruleset(rules_p))
            with open(rules_p + ".sig.json", "r", encoding="utf-8") as sf:
                valid_sig_data = json.load(sf)
            engine.reload()
            self.assertEqual(engine.config["ruleset_version"], "1.0.2")
            self.assertTrue(engine.verified_source.startswith("ml-dsa-65:"))

            # 4. Modified ruleset after valid signing -> rejected
            with open(rules_p, "w", encoding="utf-8") as f:
                f.write(v2_text.replace("1.0.2", "1.0.99"))
            with self.assertRaises(RuleValidationError):
                engine.reload()
            with open(rules_p, "w", encoding="utf-8") as f:
                f.write(v2_text)

            # 5. Modified signature bytes -> rejected
            bad_sig = copy.deepcopy(valid_sig_data)
            bad_sig["signature_b64"] = ("B" if bad_sig["signature_b64"][0] == "A" else "A") + bad_sig["signature_b64"][1:]
            with open(rules_p + ".sig.json", "w", encoding="utf-8") as sf:
                json.dump(bad_sig, sf)
            with self.assertRaises(RuleValidationError):
                engine.reload()

            # 6. Wrong public key (signed by ledger_b, verified against key_dir_a) -> rejected
            with open(rules_p + ".sig.json", "w", encoding="utf-8") as sf:
                json.dump(valid_sig_data, sf)
            rogue_p = os.path.join(tmp_dir, "rogue.toml")
            with open(rogue_p, "w", encoding="utf-8") as f:
                f.write(v2_text)
            ledger_b.sign_ruleset(rogue_p)
            shutil.copyfile(rogue_p + ".sig.json", rules_p + ".sig.json")
            with self.assertRaises(RuleValidationError):
                engine.reload()

            # 7. Wrong algorithm -> rejected
            wrong_alg = copy.deepcopy(valid_sig_data)
            wrong_alg["algorithm"] = "Ed25519"
            with open(rules_p + ".sig.json", "w", encoding="utf-8") as sf:
                json.dump(wrong_alg, sf)
            with self.assertRaises(RuleValidationError):
                engine.reload()

            # 8. Wrong domain-separation context -> rejected
            wrong_ctx = copy.deepcopy(valid_sig_data)
            wrong_ctx["context"] = "N3XA-LEDGER-v1.0.1"
            with open(rules_p + ".sig.json", "w", encoding="utf-8") as sf:
                json.dump(wrong_ctx, sf)
            with self.assertRaises(RuleValidationError):
                engine.reload()

            # 9. Malformed metadata (extra unknown field & corrupted JSON) -> rejected
            extra_meta = copy.deepcopy(valid_sig_data)
            extra_meta["downgrade"] = "sha256-only"
            with open(rules_p + ".sig.json", "w", encoding="utf-8") as sf:
                json.dump(extra_meta, sf)
            with self.assertRaises(RuleValidationError):
                engine.reload()
            with open(rules_p + ".sig.json", "w", encoding="utf-8") as sf:
                sf.write("{not-valid-json")
            with self.assertRaises(RuleValidationError):
                engine.reload()

            # 10. Ruleset substitution (different ruleset_id validly signed vs bundle swap) -> rejected
            sub_p = os.path.join(tmp_dir, "sub.toml")
            sub_text = raw.decode("utf-8").replace(
                'ruleset_id = "n3xa-default-rules"',
                'ruleset_id = "rogue-policy-v9"',
            )
            assert sub_text != raw.decode("utf-8")
            with open(sub_p, "w", encoding="utf-8") as f:
                f.write(sub_text)
            ledger_a.sign_ruleset(sub_p)
            with self.assertRaises(RuleValidationError):
                engine.reload(candidate_path=sub_p)
            # Also pair v2 file with sub_p.sig.json -> rejected
            shutil.copyfile(sub_p + ".sig.json", rules_p + ".sig.json")
            with self.assertRaises(RuleValidationError):
                engine.reload()

            # 11. Downgrade prevention: require_signature rejects shipped default without .sig.json
            default_copy = os.path.join(tmp_dir, "default_copy.toml")
            with open(default_copy, "wb") as f:
                f.write(raw)
            os.environ["N3XA_REQUIRE_SIGNED_RULES"] = "true"
            with self.assertRaises(RuleValidationError):
                engine.reload(candidate_path=default_copy)
            os.environ.pop("N3XA_REQUIRE_SIGNED_RULES", None)

            # 12. Valid rollback to older signed v1.0.1 ruleset (including CRLF canonicalization) succeeds
            with open(rules_p + ".sig.json", "w", encoding="utf-8") as sf:
                json.dump(valid_sig_data, sf)
            engine.reload(require_signature=True)
            engine.reload(candidate_path=v1_crlf, require_signature=True)
            self.assertEqual(engine.config["ruleset_version"], "1.0.1")
            self.assertEqual(engine.config["ruleset_id"], bundle_v2["ruleset_id"])
        finally:
            if old_env is None:
                os.environ.pop("N3XA_ENV", None)
            else:
                os.environ["N3XA_ENV"] = old_env
            if old_req is None:
                os.environ.pop("N3XA_REQUIRE_SIGNED_RULES", None)
            else:
                os.environ["N3XA_REQUIRE_SIGNED_RULES"] = old_req
            if old_kd is None:
                os.environ.pop("N3XA_KEY_DIR", None)
            else:
                os.environ["N3XA_KEY_DIR"] = old_kd
            shutil.rmtree(tmp_dir, ignore_errors=True)


class TestRuleEngineVerdictsAndExplainability(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.brain = N3xaBrain(allow_fallback=False)

    def test_four_verdict_states_and_missing_telemetry_semantics(self):
        # 1. MALICIOUS via deterministic SQLi protocol rule
        res_sqli = self.brain.predict(
            {
                "Flow Duration": 0.4,
                "Total Fwd Packets": 4,
                "Total Backward Packets": 4,
                "Flow Bytes/s": 3200.0,
                "Flow Packets/s": 20.0,
                "Protocol": 6,
                "Dst Port": 80,
                "Http SQLi Score": 2.0,
                "Http Payload Available": 1.0,
            },
            src_ip="203.0.113.201",
        )
        self.assertEqual(res_sqli["classification_state"], "MALICIOUS")
        self.assertIn("PROT-HTTP-SQLI-001", res_sqli["triggered_rule_ids"])
        self.assertNotIn("ml", res_sqli["detection_method"])
        self.assertEqual(res_sqli["detection_method"], "deterministic_protocol_rule")

        # 2. INSUFFICIENT_EVIDENCE on opaque port 443 when L7 HTTP payload unavailable & flow benign
        res_tls = self.brain.predict(
            {
                "Flow Duration": 0.5,
                "Total Fwd Packets": 8,
                "Total Backward Packets": 10,
                "Flow Bytes/s": 4000.0,
                "Flow Packets/s": 36.0,
                "Protocol": 6,
                "Dst Port": 443,
            },
            src_ip="192.168.10.55",
        )
        self.assertEqual(res_tls["classification_state"], "INSUFFICIENT_EVIDENCE")
        self.assertIn("PROT-TLS-OPAQUE-L7-006", res_tls["triggered_rule_ids"])
        self.assertEqual(res_tls["label"], "BENIGN")
        self.assertEqual(res_tls["recommended_response"], "monitor")

        # 3. BENIGN UDP/DNS flow without L7 HTTP ambiguity remains strictly BENIGN
        res_dns = self.brain.predict(
            {
                "Flow Duration": 0.02,
                "Total Fwd Packets": 1,
                "Total Backward Packets": 1,
                "Flow Bytes/s": 6000.0,
                "Flow Packets/s": 100.0,
                "Protocol": 17,
                "Dst Port": 53,
            },
            src_ip="192.168.10.56",
        )
        self.assertEqual(res_dns["classification_state"], "BENIGN")

        # 4. SUSPICIOUS verdict when early multi-port scan threshold triggers (BEH-SUSPICIOUS-EARLY-SCAN-010)
        res_susp = self.brain.rule_engine.evaluate(
            {
                "Events60s": 3.0,
                "Events300s": 3.0,
                "UniquePorts60s": 3.0,
                "NonDomUniquePorts60s": 3.0,
                "UniquePorts300s": 3.0,
                "BeaconCV": 999.0,
                "FlowDurationSec": 0.2,
                "DstPort": 22.0,
            }
        )
        self.assertEqual(res_susp["classification_state"], "SUSPICIOUS")
        self.assertIn("BEH-SUSPICIOUS-EARLY-SCAN-010", res_susp["triggered_rule_ids"])
        self.assertEqual(res_susp["recommended_response"], "monitor")

    def test_ml_detection_method_attribution_not_confused_with_rules(self):
        # SSH-Patator traffic profile detected directly by XGBoost (no L7 HTTP/SYN rules triggered)
        res_ssh = self.brain.predict(
            {
                "Flow Duration": 4.0,
                "Total Fwd Packets": 20.0,
                "Total Backward Packets": 30.0,
                "Flow Bytes/s": 180.0,
                "Flow Packets/s": 12.5,
                "Protocol": 6,
                "Dst Port": 22,
            },
            src_ip="203.0.113.202",
        )
        self.assertEqual(res_ssh["classification_state"], "MALICIOUS")
        self.assertEqual(res_ssh["detection_method"], "ml_xgboost_classifier")
        self.assertTrue(
            any(rid.startswith("ML-") for rid in res_ssh["triggered_rule_ids"])
        )

    def test_malformed_and_nan_fields_fail_safely(self):
        res = self.brain.rule_engine.evaluate(
            {
                "HttpSQLiScore": float("nan"),
                "SynOnlyCount": float("inf"),
                "Events60s": "not-a-number",
            }
        )
        self.assertIn(res["classification_state"], {"BENIGN", "INSUFFICIENT_EVIDENCE"})

    def test_concurrent_rule_evaluation_and_reload_thread_safety(self):
        raw, _ = _load_default_toml_dict()
        tmp_dir = tempfile.mkdtemp(prefix="n3xa_rule_conc_")
        errors = []
        try:
            rules_p = os.path.join(tmp_dir, "rules.toml")
            with open(rules_p, "wb") as f:
                f.write(raw)
            engine = RuleEngine(rules_path=rules_p, verify_integrity=True)

            def reader_worker():
                for _ in range(150):
                    try:
                        out = engine.evaluate({"HttpSQLiScore": 1.0, "HttpPayloadAvailable": 1.0})
                        if out["classification_state"] != "MALICIOUS":
                            errors.append(f"Unexpected state: {out}")
                    except Exception as exc:
                        errors.append(str(exc))

            def reloader_worker():
                for _ in range(25):
                    try:
                        engine.reload()
                    except Exception as exc:
                        errors.append(str(exc))

            threads = [threading.Thread(target=reader_worker) for _ in range(4)]
            threads.append(threading.Thread(target=reloader_worker))
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(errors, [])
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
