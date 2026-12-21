"""
N3XA Declarative Detection & Safety Rule Engine (Python Evaluator)
==================================================================
Reads and schema-validates `n3xa-core/rules/default_rules.toml` using
Python stdlib `tomllib` (zero arbitrary expressions or `eval`).

Guarantees parity with `n3xa-core/src/rules.rs`:
- Closed allowlists of telemetry fields and comparison operators.
- Mandatory protected safety/safeguard rules cannot be disabled or weakened.
- Cryptographic SHA-256 verification against release manifest / signed state.
- Distinguishes 4 verdict states: `MALICIOUS`, `SUSPICIOUS`,
  `INSUFFICIENT_EVIDENCE`, and `BENIGN`.
- Explicit explainability separating deterministic rule detections from ML.
"""

import hashlib
import importlib
import importlib.util
import json
import math
import os
import stat
import sys
import threading

try:
    import tomllib
except ImportError:  # pragma: no cover (Python < 3.11 fallback)
    tomllib = None

SUPPORTED_SCHEMA_VERSION = "1.0"
EXPECTED_DEFAULT_RULES_SHA256 = (
    "0460235fa050e51303db1b43d00214f7a0a1ddee88cf8ebf64c6645278fc2336"
)
EXPECTED_SIG_FORMAT = "N3XA-RULESIG-v1"
EXPECTED_SIG_ALGORITHM = "ML-DSA-65"
EXPECTED_SIG_CONTEXT = "N3XA-RULE-v1.0.1"
MAX_RULES_HARD_CAP = 512

_NATIVE_MODULE_LOCK = threading.Lock()
_CACHED_NATIVE_MODULE = None


def canonicalize_ruleset_bytes(raw_bytes: bytes) -> bytes:
    """Canonicalize UTF-8 TOML ruleset bytes (strip BOM + normalize CRLF to LF)."""
    text = raw_bytes.decode("utf-8")
    if text.startswith("\ufeff"):
        text = text[1:]
    return text.replace("\r\n", "\n").encode("utf-8")


def _check_trusted_module_path(path: str) -> None:
    """Verify native library and its parent dir are safe non-world-writable paths."""
    if os.path.islink(path):
        raise RuleValidationError(f"Refusing symlink native verifier path '{path}'.")
    if os.name == "posix":
        st = os.stat(path)
        if st.st_mode & stat.S_IWOTH:
            raise RuleValidationError(f"Refusing world-writable native verifier '{path}'.")
        parent = os.path.dirname(path)
        if parent:
            pst = os.stat(parent)
            if pst.st_mode & stat.S_IWOTH:
                raise RuleValidationError(
                    f"Refusing native verifier inside world-writable dir '{parent}'."
                )


def _load_native_n3xa_core():
    """Load the native Rust/PyO3 `n3xa_core` module providing FIPS 204 ML-DSA-65 verification."""
    global _CACHED_NATIVE_MODULE
    with _NATIVE_MODULE_LOCK:
        if _CACHED_NATIVE_MODULE is not None and hasattr(
            _CACHED_NATIVE_MODULE, "verify_signed_ruleset_py"
        ):
            return _CACHED_NATIVE_MODULE

        existing = sys.modules.get("n3xa_core")
        if existing is not None and hasattr(existing, "verify_signed_ruleset_py"):
            _CACHED_NATIVE_MODULE = existing
            return existing

        try:
            mod = importlib.import_module("n3xa_core")
            if hasattr(mod, "verify_signed_ruleset_py"):
                _CACHED_NATIVE_MODULE = mod
                return mod
        except ImportError:
            pass

        here = os.path.abspath(os.path.dirname(__file__))
        core_root = os.path.abspath(os.path.join(here, ".."))
        candidate_names = (
            "n3xa_core.so",
            "libn3xa_core.so",
            "n3xa_core.pyd",
            "n3xa_core.dll",
            "libn3xa_core.dylib",
        )
        candidates = []
        for profile in ("release", "debug"):
            target_dir = os.path.join(core_root, "target", profile)
            for fname in candidate_names:
                p = os.path.join(target_dir, fname)
                if os.path.isfile(p) and not os.path.islink(p):
                    candidates.append(p)

        # Prefer newest built artifact containing `verify_signed_ruleset_py`
        candidates.sort(key=lambda p: os.path.getmtime(p), reverse=True)
        for cand in candidates:
            _check_trusted_module_path(cand)
            spec = importlib.util.spec_from_file_location("n3xa_core", cand)
            if spec is None or spec.loader is None:
                continue
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            if hasattr(mod, "verify_signed_ruleset_py"):
                _CACHED_NATIVE_MODULE = mod
                return mod

        raise RuleValidationError(
            "Native ML-DSA-65 verifier module 'n3xa_core' with `verify_signed_ruleset_py` is unavailable. "
            "Build `n3xa-core` (`cargo build --release`) before loading signed rulesets."
        )

ALLOWED_CATEGORIES = {"protocol", "behavioral", "statistical", "ml", "safety"}
ALLOWED_SEVERITIES = {"info", "low", "medium", "high", "critical"}
ALLOWED_VERDICTS = {
    "malicious",
    "suspicious",
    "clear_ml_anomaly",
    "allowlist",
    "insufficient_evidence",
}
ALLOWED_MISSING_ACTIONS = {"insufficient_evidence", "skip_rule"}
ALLOWED_OPS = {"gt", "gte", "lt", "lte", "eq", "ne", "in", "between"}
ALLOWED_RESPONSES = {"block", "alert", "monitor", "allow", "deny_quarantine"}

ALLOWED_FIELDS = {
    "FlowDurationSec",
    "FwdPackets",
    "BwdPackets",
    "TotalPackets",
    "FlowBytesPerSec",
    "FlowPacketsPerSec",
    "AvgBytesPerPacket",
    "FwdBwdRatio",
    "Protocol",
    "SrcPort",
    "DstPort",
    "SynCount",
    "AckCount",
    "SynOnlyCount",
    "HttpSQLiScore",
    "HttpXSSScore",
    "HttpIncompleteHeaders",
    "HttpPayloadAvailable",
    "IATCount",
    "IATMean",
    "IATCV",
    "Events60s",
    "UniquePorts60s",
    "NonDomUniquePorts60s",
    "UniquePortRatio60s",
    "Events300s",
    "UniquePorts300s",
    "NonDomUniquePorts300s",
    "UniquePortRatio300s",
    "UnansweredProbesCount",
    "UnansweredProbePorts",
    "SlowHttpConnsCount",
    "FloodBurstFlows10s",
    "BeaconDeltaCount",
    "BeaconMeanDelta",
    "BeaconCV",
    "BeaconMeanBps",
    "BeaconMeanFwd",
    "BeaconPortDiversity",
    "BehavioralError",
    "XgbIsBenign",
    "XgbTopProb",
    "XgbAttackMass",
    "XgbPerturbedAttackConf",
    "SparseHighBwFlag",
    "IfAnomalyFlag",
    "IfRawScore",
    "IsLoopbackOrUnspecified",
    "IsLinkLocalOrSpecial",
    "IsGatewayOrSelfIp",
    "IsDnsOrProtectedEnv",
}

MANDATORY_PROTECTED_IDS = {
    "SAFE-INFRA-LOOPBACK-001",
    "SAFE-INFRA-LINKLOCAL-002",
    "SAFE-INFRA-GATEWAY-003",
    "SAFE-INFRA-DNS-CUSTOM-004",
    "ML-SAFEGUARD-DOWNSTREAM-004",
}


class RuleValidationError(ValueError):
    """Raised when a declarative rule configuration fails strict schema or safety checks."""


def _is_valid_rule_id(rule_id: str) -> bool:
    if not isinstance(rule_id, str) or not (3 <= len(rule_id) <= 48):
        return False
    return all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_" for c in rule_id)


def _validate_condition(cond: dict, rule_id: str) -> None:
    if not isinstance(cond, dict):
        raise RuleValidationError(f"Rule '{rule_id}' contains non-dict condition.")
    unknown_keys = set(cond.keys()) - {"field", "op", "value"}
    if unknown_keys:
        raise RuleValidationError(f"Rule '{rule_id}' condition has unknown keys: {unknown_keys}")
    field = cond.get("field")
    op = cond.get("op")
    val = cond.get("value")
    if field not in ALLOWED_FIELDS:
        raise RuleValidationError(f"Rule '{rule_id}' references unknown telemetry field '{field}'.")
    if op not in ALLOWED_OPS:
        raise RuleValidationError(f"Rule '{rule_id}' uses disallowed operator '{op}'.")
    if op in {"gt", "gte", "lt", "lte", "eq", "ne"}:
        if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(float(val)):
            raise RuleValidationError(f"Rule '{rule_id}' operator '{op}' requires finite number.")
    elif op == "in":
        if (
            not isinstance(val, list)
            or not (1 <= len(val) <= 64)
            or any(isinstance(x, bool) or not isinstance(x, (int, float)) or not math.isfinite(float(x)) for x in val)
        ):
            raise RuleValidationError(f"Rule '{rule_id}' 'in' operator requires 1..64 finite numbers.")
    elif op == "between":
        if (
            not isinstance(val, list)
            or len(val) != 2
            or any(isinstance(x, bool) or not isinstance(x, (int, float)) or not math.isfinite(float(x)) for x in val)
            or float(val[0]) > float(val[1])
        ):
            raise RuleValidationError(f"Rule '{rule_id}' 'between' operator requires [low, high] with low <= high.")


def validate_ruleset_dict(cfg: dict) -> None:
    if not isinstance(cfg, dict):
        raise RuleValidationError("Top-level TOML ruleset must be a table.")
    if cfg.get("schema_version") != SUPPORTED_SCHEMA_VERSION:
        raise RuleValidationError(
            f"Unsupported schema_version '{cfg.get('schema_version')}' (expected '{SUPPORTED_SCHEMA_VERSION}')."
        )
    if not str(cfg.get("ruleset_id", "")).strip() or not str(cfg.get("ruleset_version", "")).strip():
        raise RuleValidationError("ruleset_id and ruleset_version must be non-empty.")

    defaults = cfg.get("defaults")
    if not isinstance(defaults, dict):
        raise RuleValidationError("Missing [defaults] table.")
    max_rules = defaults.get("max_rules_allowed")
    if not isinstance(max_rules, int) or isinstance(max_rules, bool) or not (1 <= max_rules <= MAX_RULES_HARD_CAP):
        raise RuleValidationError("defaults.max_rules_allowed out of bounds (1..512).")

    rules = cfg.get("rules")
    if not isinstance(rules, list) or len(rules) > max_rules:
        raise RuleValidationError("Missing rules array or exceeds defaults.max_rules_allowed.")

    seen_ids = set()
    protected_seen = set()

    for rule in rules:
        if not isinstance(rule, dict):
            raise RuleValidationError("Each [[rules]] entry must be a table.")
        rid = rule.get("id", "")
        if not _is_valid_rule_id(rid):
            raise RuleValidationError(f"Invalid rule ID '{rid}'.")
        if rid in seen_ids:
            raise RuleValidationError(f"Duplicate rule ID '{rid}' detected.")
        seen_ids.add(rid)

        if rule.get("category") not in ALLOWED_CATEGORIES:
            raise RuleValidationError(f"Rule '{rid}' invalid category '{rule.get('category')}'.")
        if rule.get("severity") not in ALLOWED_SEVERITIES:
            raise RuleValidationError(f"Rule '{rid}' invalid severity '{rule.get('severity')}'.")
        if rule.get("verdict_effect") not in ALLOWED_VERDICTS:
            raise RuleValidationError(f"Rule '{rid}' invalid verdict_effect '{rule.get('verdict_effect')}'.")
        if rule.get("missing_telemetry_action") not in ALLOWED_MISSING_ACTIONS:
            raise RuleValidationError(f"Rule '{rid}' invalid missing_telemetry_action.")
        if rule.get("response_recommendation") not in ALLOWED_RESPONSES:
            raise RuleValidationError(f"Rule '{rid}' invalid response_recommendation.")

        conf = rule.get("confidence")
        if isinstance(conf, bool) or not isinstance(conf, (int, float)) or not (0.0 <= float(conf) <= 1.0):
            raise RuleValidationError(f"Rule '{rid}' confidence out of [0.0, 1.0].")

        win = rule.get("correlation_window_sec")
        if isinstance(win, bool) or not isinstance(win, (int, float)) or not (0.0 <= float(win) <= 3600.0):
            raise RuleValidationError(f"Rule '{rid}' correlation_window_sec out of [0.0, 3600.0].")

        for req_f in rule.get("required_telemetry", []):
            if req_f not in ALLOWED_FIELDS:
                raise RuleValidationError(f"Rule '{rid}' required_telemetry unknown field '{req_f}'.")

        c_all = rule.get("conditions_all", [])
        c_any = rule.get("conditions_any", [])
        if not c_all and not c_any:
            raise RuleValidationError(f"Rule '{rid}' must define at least one predicate.")
        for c in list(c_all) + list(c_any):
            _validate_condition(c, rid)

        min_any = rule.get("min_any_match", 0)
        if not isinstance(min_any, int) or isinstance(min_any, bool) or min_any > len(c_any):
            raise RuleValidationError(f"Rule '{rid}' min_any_match exceeds conditions_any count.")

        if rid in MANDATORY_PROTECTED_IDS:
            if not rule.get("enabled", False) or not rule.get("protected", False):
                raise RuleValidationError(
                    f"CRITICAL SAFETY VIOLATION: Mandatory safety rule '{rid}' cannot be disabled or unprotected."
                )
            if rule.get("category") == "safety" and rule.get("verdict_effect") != "allowlist":
                raise RuleValidationError(
                    f"CRITICAL SAFETY VIOLATION: Safety rule '{rid}' must keep verdict_effect='allowlist'."
                )
            protected_seen.add(rid)

    missing_safety = MANDATORY_PROTECTED_IDS - protected_seen
    if missing_safety:
        raise RuleValidationError(
            f"CRITICAL SAFETY VIOLATION: Mandatory protected rules omitted: {sorted(missing_safety)}"
        )


def _eval_condition(cond: dict, fields: dict) -> bool:
    field = cond["field"]
    if field not in fields:
        return False
    val = fields[field]
    try:
        fval = float(val)
    except (TypeError, ValueError):
        return False
    if not math.isfinite(fval):
        return False

    op = cond["op"]
    target = cond["value"]
    if op == "gt":
        return fval > float(target)
    if op == "gte":
        return fval >= float(target)
    if op == "lt":
        return fval < float(target)
    if op == "lte":
        return fval <= float(target)
    if op == "eq":
        return abs(fval - float(target)) <= 1e-9
    if op == "ne":
        return abs(fval - float(target)) > 1e-9
    if op == "in":
        return any(abs(fval - float(x)) <= 1e-9 for x in target)
    if op == "between":
        return float(target[0]) <= fval <= float(target[1])
    return False


class RuleEngine:
    """Thread-safe declarative rule validator and evaluator with atomic reload support."""

    def __init__(
        self,
        rules_path=None,
        verify_integrity=True,
        key_dir=None,
        require_signature=None,
    ):
        if tomllib is None:
            raise RuntimeError("Python 3.11+ stdlib 'tomllib' is required to load TOML rulesets.")
        self._lock = threading.RLock()
        self.rules_path = rules_path or self._resolve_default_path()
        self.verify_integrity = verify_integrity
        self.key_dir = key_dir
        self.require_signature = require_signature
        self.config = None
        self.sha256 = None
        self.verified_source = None
        self.sorted_rules = []
        self.reload()

    @staticmethod
    def _resolve_default_path() -> str:
        env_override = os.environ.get("N3XA_RULES_FILE", "").strip()
        if env_override:
            return os.path.abspath(env_override)
        here = os.path.abspath(os.path.dirname(__file__))
        candidates = [
            os.path.abspath(os.path.join(here, "..", "rules", "default_rules.toml")),
            os.path.abspath(os.path.join(os.getcwd(), "rules", "default_rules.toml")),
            os.path.abspath(os.path.join(os.getcwd(), "n3xa-core", "rules", "default_rules.toml")),
        ]
        for c in candidates:
            if os.path.exists(c):
                return c
        raise RuntimeError(f"Default N3XA rules file not found in {candidates}")

    def reload(
        self,
        candidate_path=None,
        key_dir=None,
        require_signature=None,
        sig_path=None,
        allow_ruleset_id_change=False,
    ) -> dict:
        target = candidate_path or self.rules_path
        if os.path.islink(target):
            raise RuleValidationError(f"Refusing symlink ruleset path '{target}'.")

        with open(target, "rb") as f:
            raw_bytes = f.read()

        raw_digest = hashlib.sha256(raw_bytes).hexdigest().lower()
        canon_bytes = canonicalize_ruleset_bytes(raw_bytes)
        canon_digest = hashlib.sha256(canon_bytes).hexdigest().lower()

        parsed = tomllib.loads(canon_bytes.decode("utf-8"))
        validate_ruleset_dict(parsed)

        with self._lock:
            prev_ruleset_id = self.config["ruleset_id"] if self.config is not None else None
        expected_ruleset_id = (
            prev_ruleset_id
            if (prev_ruleset_id is not None and not allow_ruleset_id_change)
            else None
        )
        if expected_ruleset_id is not None and parsed["ruleset_id"] != expected_ruleset_id:
            raise RuleValidationError(
                f"Ruleset substitution rejected: expected ruleset_id '{expected_ruleset_id}', "
                f"got '{parsed['ruleset_id']}'."
            )

        env_req = os.environ.get("N3XA_REQUIRE_SIGNED_RULES", "").strip().lower() in (
            "1",
            "true",
            "yes",
            "on",
        )
        must_require_sig = bool(
            require_signature
            if require_signature is not None
            else (self.require_signature if self.require_signature is not None else env_req)
        )
        eff_key_dir = key_dir if key_dir is not None else self.key_dir
        eff_sig_path = sig_path or (target + ".sig.json")

        verified_source = "unverified"
        if self.verify_integrity:
            if (
                not must_require_sig
                and raw_digest == EXPECTED_DEFAULT_RULES_SHA256
                and not os.path.exists(eff_sig_path)
            ):
                verified_source = "shipped-sha256"
            else:
                # Genuine asymmetric ML-DSA-65 verification over canonical bytes via Rust FIPS 204 engine;
                # matching SHA-256 metadata alone is NEVER treated as authenticity.
                try:
                    native = _load_native_n3xa_core()
                    ver_json = native.verify_signed_ruleset_py(
                        target,
                        eff_sig_path,
                        eff_key_dir,
                        must_require_sig,
                        expected_ruleset_id,
                    )
                    ver_meta = json.loads(ver_json)
                    verified_source = ver_meta["verified_source"]
                except RuleValidationError:
                    raise
                except Exception as exc:
                    raise RuleValidationError(
                        f"Cryptographic ML-DSA-65 verification failed for {target}: {exc}"
                    ) from exc

        enabled_sorted = sorted(
            (r for r in parsed["rules"] if r.get("enabled", True)),
            key=lambda r: int(r["priority"]),
        )
        with self._lock:
            self.rules_path = target
            self.config = parsed
            self.sha256 = canon_digest
            self.verified_source = verified_source
            self.sorted_rules = enabled_sorted
        return parsed

    def defaults(self) -> dict:
        with self._lock:
            return dict(self.config["defaults"])

    def evaluate(self, fields: dict, categories=None, xgb_label="BENIGN", ml_conf=0.0) -> dict:
        """
        Evaluate active declarative rules against telemetry & model metrics.
        Returns a structured, explainable verdict with `classification_state`,
        `triggered_rule_ids`, `detection_method`, and `observed_evidence`.
        """
        with self._lock:
            rules = list(self.sorted_rules)

        allowed_cats = set(categories) if categories is not None else None
        malicious_hits = []
        suspicious_hits = []
        insufficient_rules = []
        allowlisted = False
        ml_safeguard_cleared = False

        for rule in rules:
            if allowed_cats is not None and rule["category"] not in allowed_cats:
                continue

            req_fields = rule.get("required_telemetry", [])
            if any(rf not in fields for rf in req_fields):
                if rule.get("missing_telemetry_action") == "insufficient_evidence":
                    insufficient_rules.append(rule["id"])
                continue

            c_all = rule.get("conditions_all", [])
            if not all(_eval_condition(c, fields) for c in c_all):
                continue

            c_any = rule.get("conditions_any", [])
            if c_any:
                min_any = int(rule.get("min_any_match", 1))
                if sum(1 for c in c_any if _eval_condition(c, fields)) < min_any:
                    continue

            effect = rule["verdict_effect"]
            if effect == "allowlist":
                allowlisted = True
            elif effect == "clear_ml_anomaly":
                ml_safeguard_cleared = True
            elif effect == "insufficient_evidence":
                insufficient_rules.append(rule["id"])
            elif effect == "suspicious":
                suspicious_hits.append(rule)
            elif effect == "malicious":
                malicious_hits.append(rule)

        if ml_safeguard_cleared:
            malicious_hits = [r for r in malicious_hits if r["id"] != "ML-IF-ANOMALY-003"]

        if malicious_hits:
            top = malicious_hits[0]
            has_non_ml = any(r["category"] != "ml" for r in malicious_hits)
            has_ml = any(r["category"] == "ml" for r in malicious_hits)

            if has_non_ml and has_ml:
                method = "hybrid_rule_plus_ml"
            elif top["category"] == "protocol":
                method = "deterministic_protocol_rule"
            elif top["category"] == "behavioral":
                method = "behavioral_correlation_rule"
            elif top["category"] == "statistical":
                method = "statistical_rule"
            elif top["id"] == "ML-IF-ANOMALY-003":
                method = "ml_isolation_forest"
            else:
                method = "ml_xgboost_classifier"

            attack_family = (
                xgb_label
                if top["attack_family"] == "Dynamic-ML"
                else top["attack_family"]
            )
            eff_conf = max(
                float(ml_conf) if (top["category"] == "ml" or top["attack_family"] == "Dynamic-ML") else 0.0,
                max(float(r["confidence"]) for r in malicious_hits),
            )
            if top["id"] in ("ML-XGB-DIRECT-001", "ML-XGB-ATTACKMASS-002", "STAT-DOS-PERTURB-002") and ml_conf > 0.0:
                eff_conf = float(ml_conf)

            # Behavioral rule severity overrides for calibrated multi-window port sweeps/beacons
            rule_ids = [r["id"] for r in malicious_hits]
            observed_parts = [f"rules=[{','.join(rule_ids)}]"]
            for k in (
                "HttpSQLiScore",
                "HttpXSSScore",
                "HttpIncompleteHeaders",
                "SynOnlyCount",
                "UniquePorts60s",
                "UniquePorts300s",
                "IATCV",
                "BeaconCV",
                "SlowHttpConnsCount",
                "FloodBurstFlows10s",
            ):
                if k in fields and float(fields[k]) > 0.0:
                    if k == "BeaconCV" and float(fields[k]) >= 100.0:
                        continue
                    observed_parts.append(f"{k}={float(fields[k]):.3g}")

            return {
                "classification_state": "MALICIOUS",
                "attack_family": attack_family,
                "confidence": min(1.0, eff_conf),
                "detection_method": method,
                "triggered_rule_ids": rule_ids,
                "missing_telemetry_rules": insufficient_rules,
                "observed_evidence": ", ".join(observed_parts),
                "recommended_response": "deny_quarantine" if allowlisted else top["response_recommendation"],
                "anomaly_cleared_by_safeguard": ml_safeguard_cleared,
                "matched_rules": malicious_hits,
            }

        if suspicious_hits:
            first = suspicious_hits[0]
            return {
                "classification_state": "SUSPICIOUS",
                "attack_family": first["attack_family"],
                "confidence": float(first["confidence"]),
                "detection_method": "behavioral_suspicion_signal",
                "triggered_rule_ids": [r["id"] for r in suspicious_hits],
                "missing_telemetry_rules": insufficient_rules,
                "observed_evidence": f"suspicious_rules=[{first['id']}]",
                "recommended_response": first["response_recommendation"],
                "anomaly_cleared_by_safeguard": ml_safeguard_cleared,
                "matched_rules": suspicious_hits,
            }

        if insufficient_rules:
            return {
                "classification_state": "INSUFFICIENT_EVIDENCE",
                "attack_family": "BENIGN",
                "confidence": 0.0,
                "detection_method": "telemetry_coverage_check",
                "triggered_rule_ids": insufficient_rules,
                "missing_telemetry_rules": insufficient_rules,
                "observed_evidence": "L7 payload absent or encrypted TLS stream",
                "recommended_response": "monitor",
                "anomaly_cleared_by_safeguard": ml_safeguard_cleared,
                "matched_rules": [],
            }

        return {
            "classification_state": "BENIGN",
            "attack_family": "BENIGN",
            "confidence": float(fields.get("XgbTopProb", 0.99)),
            "detection_method": "hybrid_benign_verified",
            "triggered_rule_ids": ["ML-SAFEGUARD-DOWNSTREAM-004"] if ml_safeguard_cleared else [],
            "missing_telemetry_rules": [],
            "observed_evidence": "nominal",
            "recommended_response": "allow",
            "anomaly_cleared_by_safeguard": ml_safeguard_cleared,
            "matched_rules": [],
        }
