# N3XA v1.0.1 — Final Security Hardening Implementation Report

- **Branch**: `release/v1.0.1`
- **Base Commit / Tag Preservation**: Parent `8659bb90ac42b9b73c5619566a1e5eebb670b14d`; immutable `v1.0.0` tag (`2988e0c5c1c8a9168757bc63eaefde18ed2f261f`) preserved untouched.
- **Prior Audit Documents**: `docs/security-audit-v1.0.1.md` and `docs/security-audit-v1.0.1-remediation.md` preserved unmodified.
- **Build & Execution Host**: Linux `x86_64`, `rustc`/`cargo 1.100.0`, Python `3.14.10` (`.venv`), `PyO3 0.29.3`.
- **Completion Status**: Stage 1 complete and frozen prior to independent Stage 2 audit.

---

## 1. Consolidated Security Hardening Summary

All remaining actionable findings from prior audits (`AUD-V101-006`, `AUD-V101-012`, `AUD-V101-014`, `AUD-V101R-001`, `AUD-V101R-002`, `AUD-V101R-003`) plus newly discovered scanner advisories (`RUSTSEC-2026-0649`, `RUSTSEC-2026-0650`, `RUSTSEC-2026-0659`, `RUSTSEC-2025-0134`, `RUSTSEC-2026-0593`, yanked `pin-project-lite` / `spin`) were implemented and validated in one consolidated phase without modifying model weights, detection thresholds, or `default_rules.toml`.

### A. Cross-Platform Protected Key ACLs & Symlink Defense (`AUD-V101-006`, `AUD-V101R-003`)
- **Module Created**: `n3xa-core/src/security_acl.rs`
- **Windows NTFS DACL Enforcement**:
  - Added `#[cfg(windows)] mod win_acl` via `windows-sys 0.52` (`OpenProcessToken`, `GetTokenInformation(TokenUser)`, `ConvertStringSecurityDescriptorToSecurityDescriptorW`, `SetNamedSecurityInfoW` with `DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION`, `GetNamedSecurityInfoW`).
  - Builds strict protected SDDL `D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;<user_sid>)` for secret files (`D:P(A;OICI;FA;;;...)` for directories), stripping inherited ACEs and rejecting `AI`, `ID`, `WD`, `BU`, or unexpected trustees on post-write readback.
  - Fails closed if DACL enforcement or readback owner/SDDL verification fails.
- **Unix & Cross-Platform File Hardening**:
  - Consolidated `validate_parent_dir_safe`, `ensure_secure_dir`, `verify_secret_file_permissions`, `open_no_follow_append` (`libc::O_NOFOLLOW` + regular-file & UID validation), and `write_restricted_atomic`.
  - Updated `ledger.rs` so `n3xa_keystore.json` writes with `secret = true` (`0600` + protected DACL), `keys/` and `ledger_archives/` validate strictly (`0700`), and ledger appends use `LEDGER_DISK_LOCK` + `O_NOFOLLOW`.
  - Updated `auth.rs` so `n3xa_auth.json` uses `write_restricted_atomic(..., secret = true)` and `verify_secret_file_permissions()`.
- **Tests**: `security_acl::tests` (`3/3` pass: SDDL builder validation, inheritance/permissive ACE rejection, symlink rejection on atomic write & append) and `ledger::tests::test_permissive_secret_file_fails_closed_aud_v101_006` pass. Live Windows runtime verification remains unverified on Linux.

### B. Standalone Python `RuleEngine` Asymmetric ML-DSA-65 Verification (`AUD-V101R-001`)
- **Modules Modified**: `n3xa-core/src/rules.rs`, `n3xa-core/src/ledger.rs`, `n3xa-core/src/lib.rs`, `n3xa-core/src/brain.rs`, `n3xa-core/python/rule_engine.py`, `n3xa-core/tests/test_rule_engine.py`.
- **Root Cause Fixed**: Python `RuleEngine.reload()` previously compared `sig_meta["ruleset_sha256"]` against the local file SHA-256 without invoking cryptographic signature verification.
- **Implementation**:
  - Added canonical UTF-8 LF ruleset normalization (`canonicalize_ruleset_bytes`) matching Rust and Python byte-for-byte.
  - Tightened `RuleSignatureBundle` with `#[serde(deny_unknown_fields)]`, binding `format = "N3XA-RULESIG-v1"`, `ruleset_id`, `ruleset_version`, `ruleset_sha256`, `kid`, `algorithm = "ML-DSA-65"`, `context = "N3XA-RULE-v1.0.1"`, `signature_b64`, and `signed_at_ms > 0`.
  - Added `MerkleTreeLedger::verify_detached_with_key_dir_ctx` checking `n3xa_keystore.json` permissions, `.pub` SHA-256 fingerprint, non-revoked key status, and FIPS 204 `ML-DSA-65` signature without requiring private-key decryption passphrases.
  - Exposed `verify_signed_ruleset_py` and `MerkleTreeLedger.sign_ruleset` on `n3xa_core` PyO3 module; registered `append_to_inittab!` in `Brain::new()` before `Python::initialize()` and implemented safe native library resolution (`_load_native_n3xa_core` rejecting world-writable dirs/files) in `rule_engine.py`.
  - Prevented hash-only downgrade when `require_signature=True` or `N3XA_REQUIRE_SIGNED_RULES=true` or when `.sig.json` is present, and enforced `ruleset_id` continuity on reloads to defeat policy-substitution attacks.
- **Tests**: `test_rule_engine.py` (`10/10` pass), explicitly exercising valid signature, modified ruleset, modified signature, wrong public key, wrong algorithm, wrong context, missing signature, malformed metadata, hash-only metadata forgery, cross-ruleset substitution, downgrade prevention (`N3XA_REQUIRE_SIGNED_RULES`), and rollback to an older CRLF signed v1.0.1 ruleset.

### C. Immediate & Persistent Session Invalidation on Password Change (`AUD-V101R-002`)
- **Modules Modified**: `n3xa-core/src/auth.rs`, `n3xa-core/src/admin_session.rs`, `n3xa-core/src/server.rs`, `n3xa-core/src/main.rs`.
- **Implementation**:
  - Added monotonic `session_generation: u64` to `AdminCredentialRecord`, persisted atomically in `n3xa_auth.json` and incremented under `AUTH_STORE_LOCK` on every password write/rotation.
  - Added required `auth_gen: u64` claim to JWT `Claims` and bound `AdminSession.auth_generation` in `AdminSessionManager`.
  - Serialized `login` and `change_admin_password` under identical lock ordering (`auth_store_mutex()` before `admin_sessions.write()`, dropped before `.await`); `change_admin_password` immediately clears all active sessions (`invalidate_all_sessions`) and updates `SharedState.current_auth_generation`.
  - `require_auth` verifies both `claims.auth_gen == active_gen` against persisted `n3xa_auth.json` generation and `sess.auth_generation == active_gen`, persisting invalidation across CLI rotations and daemon restarts.
- **Tests**: `server::tests::test_password_change_invalidates_sessions_immediately_and_persists_aud_v101r_002` verifies active pre-rotation sessions, immediate `401 Unauthorized` revocation on all prior tokens upon password rotation, concurrent polling + rotation safety, post-rotation login success, and generation mismatch enforcement after daemon restart.

### D. Bounded Symlink-Safe Logging & Authenticated Ledger Archival (`AUD-V101-012`, `AUD-V101R-003`)
- **Modules Created/Modified**: `n3xa-core/src/safe_log.rs`, `n3xa-core/src/ledger.rs`, `n3xa-core/src/main.rs`, `n3xa-core/src/server.rs`, `n3xa_cli.py`.
- **Implementation**:
  - Created `safe_log.rs` implementing mutex-serialized bounded log rotation (`N3XA_SECURITY_LOG_MAX_BYTES`, `N3XA_SECURITY_LOG_MAX_FILES`, `O_NOFOLLOW`, regular-file & UID validation, parent-dir checks, backup symlink checks, control-char stripping) for `n3xa_security.log`.
  - Added pre-spawn safe log validation/rotation (`safe_rotate_and_open_daemon_log` with `O_NOFOLLOW` + atomic `_write_pid_file_safe`) in `n3xa_cli.py` and in-process Unix `dup2` daemon log rotation (`rotate_daemon_log_if_needed`, `N3XA_DAEMON_LOG_MAX_BYTES`/`N3XA_DAEMON_LOG_MAX_FILES`) in `main.rs`.
  - Updated `save_alert_to_disk_atomic` (`server.rs`) to reject symlinks and write `alerts_history.json` via `write_restricted_atomic`.
  - Added cryptographically authenticated ledger segment archival in `ledger.rs` (`N3XA_LEDGER_MAX_BYTES` + CLI `./n3xa ledger archive` / `./n3xa ledger verify --all-archives`): appends hash-chained `LEDGER_ARCHIVE_SEAL`, moves sealed segment into `ledger_archives/`, signs detached `LedgerArchiveManifest` with `ML-DSA-65` (`context = b"N3XA-ARCHIVE-v1.0.1"`), and anchors new active ledger via `LEDGER_ARCHIVE_CHECKPOINT`.
- **Tests**: `safe_log::tests` (`3/3` pass) and `ledger::tests::test_authenticated_ledger_archival_and_tamper_detection_aud_v101r_003` pass; release CLI `ledger archive` + `ledger verify --all-archives` E2E verified.

### E. Mandatory Non-Loopback TLS, Production TLS Defaults & Reverse-Proxy Spoofing Defense (`AUD-V101R-002`)
- **Modules Modified**: `n3xa-core/Cargo.toml`, `n3xa-core/src/server.rs`, `n3xa-core/src/main.rs`, `n3xa_cli.py`, `.env.example`.
- **Implementation**:
  - Integrated pure-Rust `tokio-rustls 0.26.6`, `rustls 0.23.49` (`ring`, no C/`cmake` deps), `rustls-pki-types 1.16.0`, `hyper 1.10.0`, and `hyper-util 0.1.20`.
  - Implemented `resolve_server_transport_config()` fail-closed enforcement: non-loopback binds (`0.0.0.0`, LAN IPs) refuse plain HTTP in all modes; `N3XA_ENV=production` requires `N3XA_TLS_CERT` + `N3XA_TLS_KEY` even on loopback unless `N3XA_ALLOW_LOOPBACK_HTTP=true` is set explicitly for a local reverse proxy. `N3XA_TLS_KEY` permissions are validated fail-closed via `verify_secret_file_permissions`.
  - Implemented `extract_client_ip()` honoring `X-Forwarded-For` / `X-Real-IP` exclusively when TCP peer belongs to `N3XA_TRUSTED_PROXIES`, parsing XFF right-to-left skipping trusted hops to block prefix spoofing.
  - Updated `n3xa_cli.py` `cmd_start`/`cmd_status`/`cmd_doctor` for TLS scheme awareness, CA verification against configured `N3XA_TLS_CERT`, and URL scheme validation (`_safe_http_urlopen`).
- **Tests**: `server::tests::test_tls_exposure_policy_and_invalid_certs_fail_closed_aud_v101r_002` and `server::tests::test_live_tls_handshake_and_proxy_header_anti_spoofing_aud_v101r_002` (ephemeral P-256 Root CA -> Leaf X.509 cert chain, real `tokio-rustls` TLS 1.3 handshake + authenticated POST `/api/auth/login`), plus live release binary exit-1 verification when bound to `0.0.0.0` without TLS.

### F. Security Scanner Remediation (`AUD-V101-014`)
- Installed and executed all 7 tools into isolated userspace environments without modifying `requirements.lock` or `.venv`: `cargo-audit 0.23.0`, `cargo-deny 0.22.3`, `pip-audit 2.10.1`, `bandit 1.9.4`, `osv-scanner 2.8.0`, `semgrep 1.190.0`, and `gitleaks 8.30.1`.
- **Actionable Issues Fixed**:
  1. Upgraded `serde_json` `1.0.150 -> 1.0.157` in `Cargo.lock` (remediating `RUSTSEC-2026-0649`, `RUSTSEC-2026-0650`, `RUSTSEC-2026-0659`).
  2. Replaced unmaintained `rustls-pemfile 2.2.0` (`RUSTSEC-2025-0134`) with `rustls_pki_types::pem::PemObject` and removed `rustls-pemfile` from `Cargo.toml`/`Cargo.lock`.
  3. Updated yanked `pin-project-lite` (`0.2.17 -> 0.2.19`) and `spin` (`0.9.8 -> 0.9.9`).
  4. Disabled `avx2` and `neon` on optional legacy `pqcrypto-dilithium 0.5.0` (`default-features = false, features = ["std"]`), mitigating `RUSTSEC-2026-0593` while preserving v1.0.0 legacy read-only verification.
  5. Replaced `std::env::temp_dir()` in `bio_isolation.rs` unit test (Semgrep `temp-dir`), replaced hex dummy string in `server.rs` unit tests (Gitleaks entropy heuristic), and added `_safe_http_urlopen` scheme validation in `n3xa_cli.py` (`bandit` B310 / Semgrep `dynamic-urllib-use-detected`).

---

## 2. Files Created or Modified Since `v1.0.0` (`8659bb9`)

- **Created Core Security & Rule Modules**: `n3xa-core/src/security_acl.rs`, `n3xa-core/src/safe_log.rs`, `n3xa-core/src/rules.rs`, `n3xa-core/python/rule_engine.py`, `n3xa-core/rules/default_rules.toml`, `n3xa-core/rules/rules_checksums.sha256`, `n3xa-core/tests/test_rule_engine.py`, `n3xa-core/tests/test_independent_eval.py`, `tools/export_safe_models.py`, `requirements.lock`.
- **Created Safe JSON Model Checkpoints**: `n3xa-core/n3xa_v101_xgb_model.json`, `n3xa-core/n3xa_v101_if_model.json`, `n3xa-core/n3xa_v101_labels.json`.
- **Modified Core Engine & CLI**: `n3xa-core/Cargo.toml`, `n3xa-core/Cargo.lock`, `n3xa-core/src/{lib,main,auth,admin_session,ledger,server,rules,brain,flow,capture,bio_isolation,decision,zta,vqs,mitre}.rs`, `n3xa-core/python/brain.py`, `n3xa-core/static/n3xa-dashboard.html`, `n3xa_cli.py`, `n3xa`, `n3xa.bat`, `pyproject.toml`, `requirements.txt`, `models/checksums.sha256`, `n3xa-core/checksums.sha256`, `.env.example`, `.gitignore`, `n3xa-core/.gitignore`.
- **Updated / Added Documentation & Reports**: `README.md`, `ARCHITECTURE.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `docs/{detection-rules,key-management,limitations,model,security-audit-v1.0.1,security-audit-v1.0.1-remediation,final-hardening-report,security-audit-v1.0.1-final}.md`.

---

## 3. Verification Matrix & Baseline Metrics

| Check / Suite | Observed Result |
| --- | --- |
| `cargo clippy --all-targets --offline -- -D warnings` | **0 warnings, 0 errors** |
| `cargo test --lib --offline` | **81 passed, 0 failed** |
| `cargo test --lib --no-default-features --offline` | **80 passed, 0 failed** (legacy Dilithium feature disabled) |
| `cargo build --release --offline` | **Built cleanly** (`n3xa`, `libn3xa_core.so`, mode `0755`) |
| Python unit & rule/eval suites (`unittest discover -s tests`) | **54 passed, 0 failed** (`1.505s`, includes 10 `test_rule_engine.py` ML-DSA tests) |
| Unmodified 62-vector baseline (`test_detection_suite.py`) | **55 / 62 passed** (**TP=31, FP=0, TN=24, FN=7, Precision=100.00%, Recall=81.58%, F1=89.86%, Acc=88.71%, FPR=0.00%** vs v1.0.0 baseline Recall 65.79%; Median Predict Latency **10.805 ms** / P95 **20.987 ms** / Peak Mem **0.48 MB**) |
| Independent 240-flow held-out eval (`test_independent_eval.py`) | **TP=109, FP=1, TN=119, FN=11, Precision=99.09%, Recall=90.83%, F1=94.78%, Acc=95.00%, FPR=0.83%, Median Latency=0.622 ms (P95=3.279 ms)** |
| Artifact SHA-256 Checksums | All 6 `.pkl`/`.json` model files + `default_rules.toml` (`0460235fa050e51303db1b43d00214f7a0a1ddee88cf8ebf64c6645278fc2336`) verified `OK` |
| Live Release CLI & Fail-Closed Tests | Verified `--version`, `--check-ml`, `admin set-password`/`check`, `keys status`/`rotate`, `rules validate`, `ledger archive` + `verify --all-archives`, and exit-1 refusal on `N3XA_HOST=0.0.0.0` HTTP |
| Windows Host Runtime Validation | **Not Verified** at runtime on this Linux `x86_64` host (Win32 NTFS ACL code and SDDL unit tests validated cleanly via static code review and Linux test harness) |
