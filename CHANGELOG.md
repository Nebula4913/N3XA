# Changelog

All notable changes to **N3XA** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.0.1] - 2026-12-20

### Added
- **Declarative TOML Detection & Safety Rule Engine** (`n3xa-core/rules/default_rules.toml`, `n3xa-core/src/rules.rs`, `n3xa-core/python/rule_engine.py`, `docs/detection-rules.md`):
  - Replaced scattered hardcoded detection thresholds across `brain.py`, `rules`, and `flow.rs` with a schema-validated (`schema_version = "1.0"`), closed-enum TOML configuration across five rule categories (`safety`, `protocol`, `behavioral`, `statistical`, `ml`).
  - Added 4-state verdict resolution (`MALICIOUS`, `SUSPICIOUS`, `INSUFFICIENT_EVIDENCE`, `BENIGN`), explainability provenance (`triggeredRuleIds`, `detectionMethod`, `classificationState`, `recommendedResponse`, `responseExecuted`), configurable cleartext HTTP patterns, mandatory non-overridable safety controls (`SAFE-INFRA-*`, `ML-SAFEGUARD-DOWNSTREAM-004`), ML-DSA-65 signed updates, `rules/history/` rollback, atomic `RuleEngineHandle` reload, CLI `n3xa rules {status,validate,sign,apply,rollback}`, and authenticated API `/api/rules/{status,reload}`.
- **NIST FIPS 204 ML-DSA-65 Key Management & Lifecycle** (`n3xa-core/src/ledger.rs`, `docs/key-management.md`):
  - Upgraded active ledger signing from `pqcrypto-dilithium` pre-standard Dilithium3 to standardized FIPS 204 `ML-DSA-65` (`fips204` v0.5) with domain-separation context `N3XA-LEDGER-v1.0.1`, algorithm binding (`ALG:ML-DSA-65`), and key ID binding (`KID:<kid>`).
  - Enforced secure production defaults (`N3XA_ENV=production` requires `N3XA_KEY_PASSPHRASE >= 12` chars for `PBKDF2-HMAC-SHA256` + `AES-256-GCM` private-key encryption unless `N3XA_ALLOW_UNENCRYPTED_KEYS=true` is explicitly set; secret files with mode != `0600` fail closed), 90-day expiration, rotation (`rotate_key`), revocation (`revoke_key`), public-key export, and legacy v1.0.0 migration.
  - Added Rust/CLI subcommands `n3xa keys {status,rotate,revoke,export}`, `n3xa admin {set-password,check}`, and `n3xa ledger verify`.
- **Portable Safe JSON Model Serialization** (`tools/export_safe_models.py`, `n3xa-core/python/brain.py`):
  - Exported the frozen v1.0.0 baseline classifiers into version-independent, pickle-free JSON (`n3xa_v101_xgb_model.json`, `n3xa_v101_if_model.json`, `n3xa_v101_labels.json`) protected by SHA-256 verification and compatible across Python 3.10–3.14 and scikit-learn 1.2–1.10+. Preserved the original v1.0.0 `.pkl` files untouched as a recoverable baseline.
- **Protocol-Aware & Multi-Flow Telemetry** (`n3xa-core/src/capture.rs`, `n3xa-core/src/flow.rs`, `n3xa-core/python/brain.py`):
  - Added TCP flag extraction (`SYN`, `ACK`, `FIN`, `RST`, `PSH`, `Syn Only Count`), Welford intra-flow inter-arrival time statistics (`IAT Count`, `IAT Mean`, `IAT CV`), bounded IPv6 extension-header traversal (`walk_ipv6_ext_headers`), and bounded cleartext HTTP L7 inspection (`Http SQLi Score`, `Http XSS Score`, `Http Incomplete Headers`, URL `%XX`/`+` normalization).
  - Added Linktype-aware packet parsing supporting Ethernet, Linux Cooked Capture (`DLT_LINUX_SLL`, `DLT_LINUX_SLL2`), raw IP, and loopback headers (`DLT_NULL`/`DLT_LOOP`).
  - Added `BehavioralAutoencoder` multi-flow SYN flood and slow-rate HTTP connection correlation, C2 intra-flow IAT periodicity checks, `SourceRiskTracker` multi-stage APT escalation, multi-class probability mass aggregation, micro-probe port-scan checks, scale-perturbation consistency checks for sparse/forward-heavy DoS flows, and a downstream client-download safeguard against Isolation Forest scale bias.
- **Linux Runtime, Packaging & CLI Reliability** (`n3xa`, `run_n3xa.sh`, `n3xa_cli.py`, `requirements.lock`, `n3xa-core/src/brain.rs`, `n3xa-core/src/bio_isolation.rs`, `n3xa-core/src/main.rs`):
  - Upgraded to `pyo3 0.29.3`, `tokio 1.54.2`, `jsonwebtoken 10.4.0`, and CPU-only `xgboost-cpu` on Linux (eliminating `nvidia-nccl-cu13` proprietary wheel bloat) with pinned `requirements.lock`.
  - Added privilege-hardened PyO3 discovery (`AT_SECURE` / `CAP_NET_RAW` env-override stripping and `go-w` directory permission enforcement), Linux `nftables` set timeout TTL (`N3XA_BLOCKLIST_TTL_SECS`) + `iptables`/`ip6tables` backends, bounded 10 MiB `n3xa_security.log` rotation, and bounded `10,000`-entry `blocked_ips.json`.
- **FIPS 204 ML-DSA-65 Asymmetric Rule Verification in Python & Rust** (`n3xa-core/src/rules.rs`, `n3xa-core/python/rule_engine.py`, `n3xa-core/src/lib.rs`):
  - Fixed standalone Python `RuleEngine.reload()` trust weakness (`AUD-V101R-001`): Python now delegates non-default / `.sig.json` / `N3XA_REQUIRE_SIGNED_RULES=true` verification to native `n3xa_core::verify_signed_ruleset_py` (`fips204` ML-DSA-65 over canonicalized UTF-8 LF bytes with context `N3XA-RULE-v1.0.1`), enforcing strict `RuleSignatureBundle` metadata (`ruleset_id`, `ruleset_version`, `format`, `algorithm`, `context`, unknown-field rejection) and never trusting SHA-256 metadata alone.
- **Immediate Persistent Session Generation Revocation** (`n3xa-core/src/auth.rs`, `n3xa-core/src/admin_session.rs`, `n3xa-core/src/server.rs`):
  - Added monotonic `session_generation` persisted in `n3xa_auth.json` and required `auth_gen` JWT claim bound to active `AdminSessionManager` entries; rotating password immediately invalidates all prior sessions and persists across daemon restarts (`AUD-V101R-002`).
- **Mandatory Non-Loopback TLS & Reverse-Proxy Spoofing Defense** (`n3xa-core/src/server.rs`, `n3xa-core/src/main.rs`, `n3xa_cli.py`):
  - Integrated native TLS (`tokio-rustls` + `rustls` `ring` + `hyper` HTTP/1.1): binding any non-loopback interface without valid TLS fails closed in all modes, and `N3XA_ENV=production` requires TLS on loopback unless `N3XA_ALLOW_LOOPBACK_HTTP=true` is explicitly configured for local reverse-proxy deployments. Added `N3XA_TRUSTED_PROXIES` allowlist ignoring `X-Forwarded-For`/`X-Real-IP` from arbitrary clients.
- **Cross-Platform Protected NTFS DACLs & Safe Bounded Logging** (`n3xa-core/src/security_acl.rs`, `n3xa-core/src/safe_log.rs`, `n3xa-core/src/ledger.rs`, `n3xa_cli.py`):
  - Implemented Windows Win32 `SetNamedSecurityInfoW` + `PROTECTED_DACL_SECURITY_INFORMATION` (`D:P`, owner + `SYSTEM` + `Administrators`, inheritance stripped) with `GetNamedSecurityInfoW` readback verification for secrets (`AUD-V101-006`, static/SDDL-tested; live Windows runtime unverified).
  - Replaced ad-hoc file appends across `n3xa_security.log`, `n3xa_daemon.log`, and `alerts_history.json` with mutex-serialized `O_NOFOLLOW` + parent-dir safety + configurable bounded rotation (`safe_log.rs` / `n3xa_cli.py`), and implemented cryptographically sealed ledger segment archival (`ledger_archives/` with `LEDGER_ARCHIVE_SEAL`, ML-DSA-65 `.manifest.json`, and `LEDGER_ARCHIVE_CHECKPOINT`; `AUD-V101R-003`).
- **Dependency & Scanner Security Upgrades** (`n3xa-core/Cargo.toml`, `n3xa-core/Cargo.lock`, `n3xa-core/src/bio_isolation.rs`):
  - Upgraded `serde_json` `1.0.150 -> 1.0.157` (`RUSTSEC-2026-0649`, `RUSTSEC-2026-0650`, `RUSTSEC-2026-0659`), replaced unmaintained `rustls-pemfile` (`RUSTSEC-2025-0134`) with `rustls-pki-types::pem::PemObject`, updated yanked `pin-project-lite` (`0.2.17 -> 0.2.19`) and `spin` (`0.9.8 -> 0.9.9`), and disabled `avx2`/`neon` on optional legacy `pqcrypto-dilithium` (`RUSTSEC-2026-0593`).
- **Independent & Rule-Engine Test Suites** (`n3xa-core/tests/test_independent_eval.py`, `n3xa-core/tests/test_rule_engine.py`):
  - Added seeded 240-flow held-out evaluation suite plus comprehensive rule validation, safety-override, fail-closed integrity, 4-verdict, and explainability tests.
### Security Hardening and Audit Remediations
- **Original Security Audit Findings (`AUD-V101-001` through `AUD-V101-015`)**:
  - 12 resolved, 2 partially resolved, and 1 accepted risk, as detailed in `docs/security-audit-v1.0.1-final.md`.
  - Removed hardcoded `n3xa-dev-admin` fallback password; added CSPRNG `n3xa init` provisioning, `Argon2id` credential hashing (`n3xa_auth.json` at `0600`), fail-closed admin credential check on startup, and `POST /api/admin/change-password` / `n3xa admin set-password`.
  - Upgraded `jsonwebtoken` `9.3.1 -> 10.4.0` (`CVE-2026-25537`) with custom HS256-only `ring` `CryptoProvider` (avoiding `rsa 0.9` / `RUSTSEC-2023-0071`) and strict `iss`/`aud`/`exp`/`sub` validation.
  - Protected `/api/stats`, `/api/alerts`, and `/api/rules/status` behind JWT role-checked authentication; left only `/`, `/api/health`, and `/api/auth/login` public; updated dashboard auth handling and session cleanup on sign-out.
  - Replaced global `/api/auth/login` rate limiter with bounded per-source-IP buckets (`10 failures / 60s`, max `4,096` IPs).
  - **Critical Linux PyO3 & Dependency Fallbacks** (`n3xa-core/src/brain.rs`, `n3xa-core/python/brain.py`):
  - Fixed `NameError: name 'np' is not defined` inside fallback code paths and removed silent fallback degradation.
- **Cryptographic, Concurrency & Memory Safety Bugs** (`n3xa-core/src/ledger.rs`, `server.rs`, `main.rs`, `flow.rs`):
  - Fixed `append_event` float chain mismatch, delimiter injection, idle flow eviction (`prune_expired_flows`), `50,000`-flow capacity bounding, mutex-protected disk writes, and `SIGINT`/`SIGTERM` shutdown.

### Changed
- **Detection Performance (Unmodified 62-Vector Baseline Suite)**:
  - Recall improved from **65.79% -> 81.58%** (TP: 25 -> 31, FN: 13 -> 7, Precision: 100.00%, Pass Rate: 49/62 -> 55/62); median inference latency improved from **54.995 ms -> 7.784 ms**.
- **Detection Performance (Independent 240-Flow Evaluation Dataset, seed=2026)**:
  - Achieved **99.09% precision** (1 FP / 120 benign) and **90.83% recall** (109 TP / 120 attacks, F1: 94.78%, Accuracy: 95.00%, Median latency: 1.570 ms).

---

## [1.0.0] - 2026-10-04

### Added
- Initial public release of N3XA combining Rust core packet capture/flow aggregation, PyO3 bridge to frozen CIC-IDS2017 XGBoost + Isolation Forest models, Zero-Trust Architecture scoring, Variational Quantum Simulator confidence fusion, Dilithium3 forensic ledger, Windows firewall quarantine, and local Axum SOC web dashboard.
