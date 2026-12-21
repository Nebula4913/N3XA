# N3XA Declarative Detection & Safety Rule Engine (`v1.0.1`)

N3XA replaces fragile, scattered hardcoded detection thresholds with a **versioned, schema-validated, cryptographically verified declarative TOML rule engine** synchronized identically across Rust (`n3xa-core/src/rules.rs`) and embedded Python (`n3xa-core/python/rule_engine.py`).

---

## 1. Rule Engine Architecture

```text
           [n3xa-core/rules/default_rules.toml] (+ optional .sig.json)
                                   │
             ┌─────────────────────┴─────────────────────┐
             ▼                                           ▼
  Rust Validator (src/rules.rs)              Python Validator (rule_engine.py)
  - SHA-256 / ML-DSA-65 verify              - SHA-256 / .sig.json verify
  - Closed-enum schema checks               - Stdlib tomllib (zero eval/exec)
  - Protected safety invariant check        - Protected safety invariant check
             │                                           │
             ├──> Configure flow.rs L7 HTTP patterns     ├──> Parameterize BehavioralAutoencoder
             └──> Atomic RuleEngineHandle snapshot       └──> Fuse rules + XGBoost + Isolation Forest
                                                                  │
                                                                  ▼
                                                 4-State Verdict + Explainability
                                      (MALICIOUS / SUSPICIOUS / INSUFFICIENT_EVIDENCE / BENIGN)
```

### Design Guarantees
- **Zero arbitrary code execution**: Only closed enums for telemetry fields (`RuleField`) and comparison operators (`gt`, `gte`, `lt`, `lte`, `eq`, `ne`, `in`, `between`) are permitted. Shell commands, dynamic scripts, `eval`, or unknown TOML keys fail schema validation immediately.
- **Wait-free atomic snapshots**: Active packet processing reads an immutable `Arc<CompiledRuleSet>` (`RuleEngineHandle`) in Rust and an `RLock`-guarded sorted snapshot in Python, so live flows are never interrupted during rule validation or reload.
- **Fail-closed configuration security**: Corrupted syntax, missing fields, duplicate rule IDs, unsupported schema versions, invalid SHA-256 checksums without valid ML-DSA-65 signatures, or attempts to weaken safety controls abort load/reload immediately while keeping the prior verified snapshot intact at runtime.

---

## 2. Rule Categories

Rules in `n3xa-core/rules/default_rules.toml` are organized into five distinct layers:

| Category | Priority Band | Purpose | Example Rule IDs |
| --- | --- | --- | --- |
| **`safety`** | `1–4` (Protected) | Mandatory infrastructure allowlists & downstream download safeguards preventing self-DoS | `SAFE-INFRA-LOOPBACK-001`, `SAFE-INFRA-LINKLOCAL-002`, `SAFE-INFRA-GATEWAY-003`, `SAFE-INFRA-DNS-CUSTOM-004` |
| **`protocol`** | `10–19`, `900` | Transport flags, L7 cleartext SQLi/XSS/Slowloris, DNS tunneling, and opaque-TLS blind-spot markers | `PROT-HTTP-SQLI-001`, `PROT-HTTP-XSS-002`, `PROT-HTTP-SLOWLORIS-003`, `PROT-TCP-SYNFLOOD-004`, `PROT-DNS-TUNNEL-005`, `PROT-TLS-OPAQUE-L7-006` |
| **`behavioral`** | `20–29`, `800` | Multi-window port diversity (`60s`/`300s`), unanswered probe tracking, slowloris concurrency, C2 IAT & beacon CV correlation, early suspicion alerts | `BEH-PORTSCAN-60S-001`, `BEH-PROBE-UNANSWERED-005`, `BEH-SLOWLORIS-MULTICONN-006`, `BEH-FLOOD-BURST-10S-007`, `BEH-C2-INTRAFLOW-IAT-008`, `BEH-C2-MULTIFLOW-BEACON-009`, `BEH-SUSPICIOUS-EARLY-SCAN-010` |
| **`statistical`** | `30–39` | Sub-millisecond micro-probe sweeps and forward-heavy high-MTU scale-perturbation checks | `STAT-MICROPROBE-001`, `STAT-DOS-PERTURB-002` |
| **`ml`** | `5` (Protected), `40–49` | Frozen XGBoost multiclass classifier, split attack probability mass (`>= 0.55`), Isolation Forest outlier scoring, and benign download safeguard | `ML-SAFEGUARD-DOWNSTREAM-004`, `ML-XGB-DIRECT-001`, `ML-XGB-ATTACKMASS-002`, `ML-IF-ANOMALY-003` |

---

## 3. Declarative Schema Specification (`schema_version = "1.0"`)

### Top-Level Tables
1. **Header metadata**: `schema_version` (`"1.0"`), `ruleset_id`, `ruleset_version`, `min_n3xa_version`, `change_note`.
2. **`[telemetry]`**:
   - `max_payload_inspect_bytes` (`64..4096`)
   - `http_sqli_patterns` (`1..64` lowercased non-empty literals)
   - `http_xss_patterns` (`1..64` lowercased non-empty literals)
3. **`[defaults]`**: Behavioral & anomaly bounds (`tracker_ttl_sec`, `tracker_max_tracked_ips`, `c2_max_cv`, `c2_min_mean_delta_sec`, `c2_max_bps`, `c2_max_fwd_packets`, `scan_60s_unique_ports`, `scan_60s_ratio_min_events`, `slow_http_max_bps`, `slow_http_min_duration_sec`, `flood_burst_min_flows`, `flow_max_active`, `max_rules_allowed` capped at `512`).
4. **`[[rules]]`**: Each rule specifies:
   - `id`: Uppercase identifier matching `[A-Z0-9_-]{3,48}` (strictly unique).
   - `name`, `description`, `version` (`>= 1`), `category`, `attack_family`, `mitre_id`, `severity` (`info|low|medium|high|critical`), `confidence` (`[0.0, 1.0]`), `priority` (`u32`).
   - `enabled` (`bool`), `protected` (`bool`).
   - `verdict_effect`: `malicious | suspicious | clear_ml_anomaly | allowlist | insufficient_evidence`.
   - `correlation_window_sec` (`[0.0, 3600.0]`).
   - `required_telemetry`: Array of closed-set field names required before evaluating the rule.
   - `missing_telemetry_action`: `skip_rule` or `insufficient_evidence`.
   - `min_signals` (`usize`), `response_recommendation` (`block | alert | monitor | allow | deny_quarantine`).
   - `conditions_all` / `conditions_any` + `min_any_match`: Predicates of `{ field, op, value }`.

### Valid Custom Rule Example

```toml
[[rules]]
id = "PROT-TELNET-CLEARTEXT-101"
name = "Repeated External Telnet Probe Burst"
description = "Flags >=3 half-open TCP SYN probes targeting cleartext Telnet port 23."
version = 1
category = "protocol"
attack_family = "PortScan"
mitre_id = "T1046"
severity = "medium"
confidence = 0.78
priority = 18
enabled = true
protected = false
verdict_effect = "malicious"
correlation_window_sec = 60.0
required_telemetry = ["DstPort", "SynOnlyCount", "AckCount"]
missing_telemetry_action = "skip_rule"
min_signals = 3
response_recommendation = "block"
conditions_all = [
    { field = "DstPort", op = "eq", value = 23.0 },
    { field = "SynOnlyCount", op = "gte", value = 3.0 },
    { field = "AckCount", op = "eq", value = 0.0 },
]
conditions_any = []
min_any_match = 0
```

---

## 4. Four-State Classification & Missing Telemetry

Instead of forcing missing or encrypted L7 context into a false binary `"BENIGN"` clean stamp, rule evaluation yields one of four explicit states:

1. **`MALICIOUS`**: One or more active `verdict_effect = "malicious"` rules satisfied all predicates.
2. **`SUSPICIOUS`**: Sub-quorum anomaly signals fired (`BEH-SUSPICIOUS-EARLY-SCAN-010`) warranting heightened SOC monitoring without automatic blocking.
3. **`INSUFFICIENT_EVIDENCE`**: No attack signature fired AND `PROT-TLS-OPAQUE-L7-006` observed web ports (`80`, `443`, `8080`, `8443`) lacking cleartext L7 payload inspection (`HttpPayloadAvailable == 0`). Maps safely to passive `"monitor"` recommendation without blocking benign HTTPS.
4. **`BENIGN`**: Evaluated predicates found nominal traffic (or benign download safeguard `ML-SAFEGUARD-DOWNSTREAM-004` cleared an anomalous Isolation Forest trigger alongside `XgbTopProb >= 0.995` BENIGN).

---

## 5. Protected Safety Controls (Non-Overridable)

The five rule IDs listed in `MANDATORY_PROTECTED_IDS` **cannot** be removed, disabled (`enabled = false`), unmarked (`protected = false`), or altered away from protective semantics in any custom ruleset:
- `SAFE-INFRA-LOOPBACK-001` (`127.0.0.0/8`, `::1`, unspecified addresses)
- `SAFE-INFRA-LINKLOCAL-002` (`169.254.0.0/16`, `fe80::/10`, multicast, broadcast)
- `SAFE-INFRA-GATEWAY-003` (default gateway and host interface IPs)
- `SAFE-INFRA-DNS-CUSTOM-004` (configured resolvers & `N3XA_PROTECTED_IPS`)
- `ML-SAFEGUARD-DOWNSTREAM-004` (protects high-confidence server->client HTTPS downloads)

Defense-in-depth enforcement guarantees `bio_isolation.rs` also independently enforces `is_protected_infrastructure(ip)` in compiled Rust before touching any OS firewall backend.

---

## 6. Rule Integrity, Signed Updates, Reload & Rollback

Unsigned edits to `n3xa-core/rules/default_rules.toml` immediately change its SHA-256 digest (`0460235fa050e51303db1b43d00214f7a0a1ddee88cf8ebf64c6645278fc2336`) and cause both Rust (`src/rules.rs`) and standalone Python (`python/rule_engine.py` via native `n3xa_core::verify_signed_ruleset_py`) to **fail closed**.

- **Genuine Asymmetric ML-DSA-65 Verification**: Both Rust and Python canonicalize ruleset bytes (valid UTF-8, strip optional BOM, normalize CRLF to LF) and verify `.sig.json` strictly (`format = "N3XA-RULESIG-v1"`, `algorithm = "ML-DSA-65"`, `context = "N3XA-RULE-v1.0.1"`, matching `ruleset_id`, `ruleset_version`, `ruleset_sha256`, trusted non-revoked `kid`, `signed_at_ms > 0`, strict unknown-field rejection). Matching `ruleset_sha256` metadata alone is **never** accepted as authenticity.
- **Downgrade & Substitution Prevention**: Setting `N3XA_REQUIRE_SIGNED_RULES=true` (or `require_signature=True`) enforces `ML-DSA-65` signature verification even on shipped default bytes, preventing hash-only fallback. Reloads enforce `ruleset_id` continuity against active state to block cross-policy substitution.

### Operator Rule Update Lifecycle

```bash
# 1. Edit a staged candidate file (never edit the live file directly first)
cp n3xa-core/rules/default_rules.toml /tmp/candidate_rules.toml

# 2. Schema-validate the candidate before signing
./n3xa rules validate /tmp/candidate_rules.toml

# 3. Sign with the node's active FIPS 204 ML-DSA-65 ledger key (writes candidate_rules.toml.sig.json)
./n3xa rules sign /tmp/candidate_rules.toml

# 4. Atomically validate, back up prior ruleset into n3xa-core/rules/history/,
#    install the new ruleset + signature, and append a RULE_UPDATE entry to ledger.log
./n3xa rules apply /tmp/candidate_rules.toml

# 5. Live hot-reload into the running daemon (requires admin JWT)
curl -X POST http://127.0.0.1:5000/api/rules/reload -H "Authorization: Bearer $N3XA_API_TOKEN"

# 6. Safe rollback to newest verified snapshot in rules/history/
./n3xa rules rollback
```

---

## 7. Explainability & ML Interaction

Every generated `Alert` carries structured provenance fields so deterministic protocol/behavioral blocks are never misattributed as ML detections:
- `triggeredRuleIds`: Ordered list of matching rule IDs (e.g., `["PROT-HTTP-SQLI-001"]` or `["ML-XGB-DIRECT-001"]`).
- `detectionMethod`: Exact source classification (`deterministic_protocol_rule`, `behavioral_correlation_rule`, `statistical_rule`, `hybrid_rule_plus_ml`, `ml_xgboost_classifier`, `ml_isolation_forest`, `behavioral_suspicion_signal`, `telemetry_coverage_check`, or `hybrid_benign_verified`).
- `classificationState`: `MALICIOUS`, `SUSPICIOUS`, `INSUFFICIENT_EVIDENCE`, or `BENIGN`.
- `recommendedResponse`: Rule/hybrid recommendation (`block`, `alert`, `monitor`, `deny_quarantine`, `allow`).
- `responseExecuted`: Boolean set `true` **only** when the host firewall backend actually added an active block rule (`false` in passive IDS mode, unprivileged execution, or protected infra).

---

## 8. Contributing & Testing Rules Safely

1. Never edit production safety controls (`SAFE-INFRA-*` / `ML-SAFEGUARD-DOWNSTREAM-004`) to fit synthetic vectors, and never tune rule thresholds against the held-out evaluation dataset (`test_independent_eval.py`) and claim the same dataset as independent validation.
2. Add unit and negative tests in `n3xa-core/tests/test_rule_engine.py` covering false positives on benign profiles, boundary conditions, missing telemetry, malformed values, and schema rejections.
3. Run the isolated test suite locally without touching live firewall rules or unauthorized hosts:
   ```bash
   ./n3xa test --all
   ```
